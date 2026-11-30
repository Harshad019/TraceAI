"""Opt-in, PostgreSQL-backed single-operator browser sessions.

No dotenv loader is used here. All database settings must be supplied to the
backend process explicitly. The random session ID is stored only as a SHA-256
verifier. A random CSRF token remains server-side with its session and is never
logged; it is returned only to an authenticated browser session.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import os
import re
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Callable
from urllib.parse import urlsplit

import psycopg


SESSION_COOKIE_NAME = "__Host-lightrca_session"
PASSWORD_HASH_MIN_ITERATIONS = 600_000
PASSWORD_HASH_MAX_ITERATIONS = 2_000_000
LOGIN_MAX_ATTEMPTS = 5
LOGIN_WINDOW_SECONDS = 900
OPERATOR_PERMISSIONS = ("incident:read", "incident:write", "failure-injection:run")
_PASSWORD_HASH_RE = re.compile(r"^pbkdf2_sha256\$(\d+)\$([A-Za-z0-9+/]+={0,2})\$([A-Za-z0-9+/]+={0,2})$")
_ALLOWED_OPERATOR_ORIGINS = frozenset({
    "https://localhost:5173",
})


class OperatorAuthError(Exception):
    """Base class for safe authentication failures."""


class OperatorAuthConfigurationError(OperatorAuthError):
    pass


class OperatorAuthStoreUnavailable(OperatorAuthError):
    pass


class InvalidCredentials(OperatorAuthError):
    pass


class LoginRateLimited(OperatorAuthError):
    pass


@dataclass(frozen=True)
class OperatorAuthConfig:
    enabled: bool
    password_hash: str | None = None
    allowed_origins: tuple[str, ...] = ()
    idle_seconds: int = 1800
    absolute_seconds: int = 28800

    @classmethod
    def from_env(cls, environ=None) -> "OperatorAuthConfig":
        env = os.environ if environ is None else environ
        enabled_raw = env.get("LIGHTRCA_OPERATOR_AUTH_ENABLED", "false").strip().lower()
        if enabled_raw not in {"true", "false"}:
            raise OperatorAuthConfigurationError("Operator authentication flag must be true or false.")
        if enabled_raw == "false":
            return cls(enabled=False)

        password_hash = env.get("LIGHTRCA_OPERATOR_PASSWORD_HASH", "")
        if not password_hash or not _valid_password_hash_format(password_hash):
            raise OperatorAuthConfigurationError("Operator password verifier is missing or invalid.")

        origin_values = tuple(part.strip() for part in env.get("LIGHTRCA_OPERATOR_ALLOWED_ORIGINS", "").split(",") if part.strip())
        if not origin_values or any(
            not _is_safe_https_loopback_origin(value) or value not in _ALLOWED_OPERATOR_ORIGINS
            for value in origin_values
        ):
            raise OperatorAuthConfigurationError("Operator auth requires exact HTTPS loopback origins.")
        if len(set(origin_values)) != len(origin_values):
            raise OperatorAuthConfigurationError("Operator auth origins must be unique.")

        idle = _bounded_int(env.get("LIGHTRCA_OPERATOR_SESSION_IDLE_SECONDS", "1800"), 300, 86_400)
        absolute = _bounded_int(env.get("LIGHTRCA_OPERATOR_SESSION_ABSOLUTE_SECONDS", "28800"), 900, 86_400)
        if idle > absolute:
            raise OperatorAuthConfigurationError("Idle session lifetime cannot exceed absolute lifetime.")
        return cls(True, password_hash, origin_values, idle, absolute)


@dataclass(frozen=True)
class OperatorSession:
    operator_id: str
    permissions: frozenset[str]
    session_id_hash: str
    csrf_token: str
    idle_expires_at: datetime
    absolute_expires_at: datetime


def _bounded_int(raw: str, minimum: int, maximum: int) -> int:
    try:
        value = int(raw)
    except (TypeError, ValueError) as exc:
        raise OperatorAuthConfigurationError("Operator session lifetime must be an integer.") from exc
    if not minimum <= value <= maximum:
        raise OperatorAuthConfigurationError("Operator session lifetime is outside the allowed range.")
    return value


def _is_safe_https_loopback_origin(origin: str) -> bool:
    if not isinstance(origin, str) or not origin or origin == "*":
        return False
    try:
        parsed = urlsplit(origin)
        if parsed.scheme != "https" or not parsed.netloc or parsed.path or parsed.query or parsed.fragment:
            return False
        if parsed.username or parsed.password:
            return False
        host = parsed.hostname
        parsed.port  # Force validation of any explicit port.
        if not host:
            return False
        try:
            local = ipaddress.ip_address(host).is_loopback
        except ValueError:
            local = host.lower() == "localhost"
        return local and origin == f"https://{parsed.netloc}"
    except ValueError:
        return False


def validate_browser_origin(*, origin: str | None, scheme: str, host: str,
                            forwarded: bool, allowed_origins: tuple[str, ...]) -> bool:
    """Require direct HTTPS and an exact configured origin/Host match."""
    if forwarded or scheme.lower() != "https" or not origin or origin not in allowed_origins:
        return False
    try:
        origin_host = urlsplit(origin).hostname
        request_host = urlsplit(f"//{host}").hostname
    except ValueError:
        return False
    return bool(origin_host and request_host and origin_host.lower() == request_host.lower())


def _valid_password_hash_format(encoded: str) -> bool:
    match = _PASSWORD_HASH_RE.fullmatch(encoded)
    if not match:
        return False
    iterations = int(match.group(1))
    if not PASSWORD_HASH_MIN_ITERATIONS <= iterations <= PASSWORD_HASH_MAX_ITERATIONS:
        return False
    try:
        salt = base64.b64decode(match.group(2), validate=True)
        digest = base64.b64decode(match.group(3), validate=True)
    except (ValueError, base64.binascii.Error):
        return False
    return len(salt) >= 16 and len(digest) == hashlib.sha256().digest_size


def hash_password(password: str, *, salt: bytes | None = None,
                  iterations: int = PASSWORD_HASH_MIN_ITERATIONS) -> str:
    """Create a PBKDF2-HMAC-SHA256 verifier for secure backend provisioning."""
    if not isinstance(password, str) or not password or len(password) > 1024:
        raise ValueError("Password must contain between 1 and 1024 characters.")
    if type(iterations) is not int or not PASSWORD_HASH_MIN_ITERATIONS <= iterations <= PASSWORD_HASH_MAX_ITERATIONS:
        raise ValueError("Password hash iteration count is outside the supported range.")
    salt = secrets.token_bytes(16) if salt is None else salt
    if len(salt) < 16:
        raise ValueError("Password salt must contain at least 16 bytes.")
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return "pbkdf2_sha256${}${}${}".format(
        iterations,
        base64.b64encode(salt).decode("ascii"),
        base64.b64encode(digest).decode("ascii"),
    )


def verify_password(password: str, encoded: str) -> bool:
    if not isinstance(password, str) or len(password) > 1024 or not _valid_password_hash_format(encoded):
        return False
    match = _PASSWORD_HASH_RE.fullmatch(encoded)
    iterations = int(match.group(1))
    salt = base64.b64decode(match.group(2), validate=True)
    expected = base64.b64decode(match.group(3), validate=True)
    actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return hmac.compare_digest(actual, expected)


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _connect_from_process_environment():
    """Connect from explicit process settings only; never load the project .env."""
    required = ("DB_HOST", "DB_NAME", "DB_USER", "DB_PASSWORD")
    missing = [key for key in required if not os.environ.get(key)]
    if missing:
        raise OperatorAuthStoreUnavailable("Operator session storage is not configured.")
    try:
        port = int(os.environ.get("DB_PORT", "5432"))
    except ValueError as exc:
        raise OperatorAuthStoreUnavailable("Operator session storage is not configured.") from exc
    try:
        return psycopg.connect(
            host=os.environ["DB_HOST"], dbname=os.environ["DB_NAME"],
            user=os.environ["DB_USER"], password=os.environ["DB_PASSWORD"], port=port,
        )
    except Exception as exc:
        raise OperatorAuthStoreUnavailable("Operator session storage is unavailable.") from exc


class PostgresOperatorSessionStore:
    """Shared session and throttling state; each operation is transactional."""

    def __init__(self, connection_factory: Callable = _connect_from_process_environment):
        self.connection_factory = connection_factory

    def _transaction(self, operation):
        try:
            connection = self.connection_factory()
            try:
                cursor = connection.cursor()
                try:
                    result = operation(cursor)
                    connection.commit()
                    return result
                except Exception:
                    connection.rollback()
                    raise
                finally:
                    cursor.close()
            finally:
                connection.close()
        except OperatorAuthStoreUnavailable:
            raise
        except Exception as exc:
            raise OperatorAuthStoreUnavailable("Operator session storage is unavailable.") from exc

    def consume_login_attempt(self, bucket_hash: str, now: datetime, window_seconds: int) -> int:
        def operation(cursor):
            cursor.execute(
                """INSERT INTO public.operator_login_attempts AS login_attempts
                       (bucket_hash, window_started_at, attempts)
                   VALUES (%s, %s, 1)
                   ON CONFLICT (bucket_hash) DO UPDATE SET
                       window_started_at = CASE
                         WHEN login_attempts.window_started_at <=
                              EXCLUDED.window_started_at - (%s * INTERVAL '1 second')
                         THEN EXCLUDED.window_started_at
                         ELSE login_attempts.window_started_at END,
                       attempts = CASE
                         WHEN login_attempts.window_started_at <=
                              EXCLUDED.window_started_at - (%s * INTERVAL '1 second')
                         THEN 1 ELSE login_attempts.attempts + 1 END
                   RETURNING attempts""",
                (bucket_hash, now, window_seconds, window_seconds),
            )
            return int(cursor.fetchone()[0])
        return self._transaction(operation)

    def create_session(self, *, session_id_hash: str, csrf_token: str,
                       operator_id: str, permissions: tuple[str, ...], now: datetime,
                       idle_expires_at: datetime, absolute_expires_at: datetime,
                       old_session_id_hash: str | None = None,
                       login_bucket_hash: str | None = None) -> None:
        def operation(cursor):
            if old_session_id_hash:
                cursor.execute(
                    "UPDATE public.operator_sessions SET revoked_at = COALESCE(revoked_at, %s) WHERE session_id_hash = %s",
                    (now, old_session_id_hash),
                )
            cursor.execute(
                """INSERT INTO public.operator_sessions
                       (session_id_hash, operator_id, permissions, csrf_token,
                        created_at, last_seen_at, idle_expires_at, absolute_expires_at)
                   VALUES (%s, %s, %s, %s, %s, %s, %s, %s)""",
                (session_id_hash, operator_id, list(permissions), csrf_token,
                 now, now, idle_expires_at, absolute_expires_at),
            )
            if login_bucket_hash:
                cursor.execute(
                    "DELETE FROM public.operator_login_attempts WHERE bucket_hash = %s",
                    (login_bucket_hash,),
                )
        self._transaction(operation)

    def get_and_touch_session(self, session_id_hash: str, *, now: datetime,
                              idle_seconds: int) -> dict | None:
        def operation(cursor):
            cursor.execute(
                """SELECT operator_id, permissions, csrf_token, idle_expires_at,
                          absolute_expires_at, revoked_at
                   FROM public.operator_sessions WHERE session_id_hash = %s FOR UPDATE""",
                (session_id_hash,),
            )
            row = cursor.fetchone()
            if row is None or row[5] is not None or now >= row[3] or now >= row[4]:
                if row is not None and row[5] is None:
                    cursor.execute(
                        "UPDATE public.operator_sessions SET revoked_at = %s WHERE session_id_hash = %s",
                        (now, session_id_hash),
                    )
                return None
            idle_expiry = min(now + timedelta(seconds=idle_seconds), row[4])
            cursor.execute(
                """UPDATE public.operator_sessions SET last_seen_at = %s,
                          idle_expires_at = %s WHERE session_id_hash = %s""",
                (now, idle_expiry, session_id_hash),
            )
            return {
                "operator_id": row[0], "permissions": tuple(row[1]),
                "csrf_token": row[2], "idle_expires_at": idle_expiry,
                "absolute_expires_at": row[4],
            }
        return self._transaction(operation)

    def revoke_session(self, session_id_hash: str, now: datetime) -> None:
        self._transaction(lambda cursor: cursor.execute(
            """UPDATE public.operator_sessions SET revoked_at = COALESCE(revoked_at, %s)
               WHERE session_id_hash = %s""",
            (now, session_id_hash),
        ))


class OperatorAuthService:
    def __init__(self, store: PostgresOperatorSessionStore | None = None,
                 config_provider: Callable[[], OperatorAuthConfig] = OperatorAuthConfig.from_env,
                 clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc)):
        self.store = store or PostgresOperatorSessionStore()
        self.config_provider = config_provider
        self.clock = clock

    def config(self) -> OperatorAuthConfig:
        try:
            return self.config_provider()
        except OperatorAuthConfigurationError:
            raise
        except Exception as exc:
            raise OperatorAuthConfigurationError("Operator authentication configuration is invalid.") from exc

    @staticmethod
    def require_enabled(config: OperatorAuthConfig) -> None:
        if not config.enabled:
            raise OperatorAuthConfigurationError("Operator authentication is disabled.")

    def login(self, password: str, *, bucket_key: str, old_session_id: str | None = None) -> tuple[str, str, OperatorSession]:
        config = self.config()
        self.require_enabled(config)
        now = self.clock()
        bucket_hash = token_hash(bucket_key)
        attempts = self.store.consume_login_attempt(bucket_hash, now, LOGIN_WINDOW_SECONDS)
        if attempts > LOGIN_MAX_ATTEMPTS:
            raise LoginRateLimited("Login attempts are temporarily rate limited.")
        if not verify_password(password, config.password_hash or ""):
            raise InvalidCredentials("Invalid operator credentials.")

        session_id = secrets.token_urlsafe(32)
        csrf_token = secrets.token_urlsafe(32)
        session_id_hash = token_hash(session_id)
        absolute_expiry = now + timedelta(seconds=config.absolute_seconds)
        idle_expiry = min(now + timedelta(seconds=config.idle_seconds), absolute_expiry)
        old_hash = token_hash(old_session_id) if old_session_id else None
        self.store.create_session(
            session_id_hash=session_id_hash, csrf_token=csrf_token,
            operator_id="local-operator", permissions=OPERATOR_PERMISSIONS,
            now=now, idle_expires_at=idle_expiry, absolute_expires_at=absolute_expiry,
            old_session_id_hash=old_hash, login_bucket_hash=bucket_hash,
        )
        return session_id, csrf_token, OperatorSession(
            "local-operator", frozenset(OPERATOR_PERMISSIONS), session_id_hash,
            csrf_token, idle_expiry, absolute_expiry,
        )

    def validate_session(self, session_id: str | None) -> OperatorSession | None:
        config = self.config()
        self.require_enabled(config)
        if not session_id or len(session_id) > 256:
            return None
        session_hash = token_hash(session_id)
        row = self.store.get_and_touch_session(
            session_hash, now=self.clock(), idle_seconds=config.idle_seconds,
        )
        if row is None:
            return None
        return OperatorSession(
            row["operator_id"], frozenset(row["permissions"]), session_hash,
            row["csrf_token"], row["idle_expires_at"], row["absolute_expires_at"],
        )

    def issue_csrf_token(self, session: OperatorSession) -> str:
        return session.csrf_token

    @staticmethod
    def verify_csrf(session: OperatorSession, supplied: str | None) -> bool:
        if not supplied or len(supplied) > 256:
            return False
        return hmac.compare_digest(session.csrf_token, supplied)

    def logout(self, session: OperatorSession) -> None:
        self.store.revoke_session(session.session_id_hash, self.clock())
