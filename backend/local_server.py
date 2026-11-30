"""Supported local-only launcher for the destructive demo controls."""

from __future__ import annotations

import ipaddress
import os
from pathlib import Path

import uvicorn


LOCAL_BIND_HOST = "127.0.0.1"
LOCAL_BIND_PORT = 8000
PROJECT_ROOT = Path(__file__).resolve().parents[1]
TLS_CERT_ENV = "LIGHTRCA_HTTPS_CERT_FILE"
TLS_KEY_ENV = "LIGHTRCA_HTTPS_KEY_FILE"


def validate_loopback_bind(host: str) -> str:
    """Reject wildcard, LAN, hostname, and otherwise unverifiable binds."""
    try:
        address = ipaddress.ip_address(host)
    except ValueError as error:
        raise ValueError("Failure Injection requires a literal loopback bind address.") from error
    if not address.is_loopback:
        raise ValueError("Failure Injection requires a loopback bind address.")
    return str(address)


def resolve_https_files(environ=None) -> tuple[Path, Path]:
    """Require explicit external TLS files; never silently launch this server over HTTP."""
    env = os.environ if environ is None else environ
    cert_value = env.get(TLS_CERT_ENV)
    key_value = env.get(TLS_KEY_ENV)
    if not cert_value or not key_value:
        raise RuntimeError("HTTPS certificate and key paths are required; refusing HTTP fallback.")

    paths = []
    for label, value in (("certificate", cert_value), ("private key", key_value)):
        candidate = Path(value)
        if not candidate.is_absolute():
            raise RuntimeError(f"HTTPS {label} path must be absolute.")
        try:
            resolved = candidate.resolve(strict=False)
            resolved.relative_to(PROJECT_ROOT)
        except ValueError:
            pass
        except OSError as exc:
            raise RuntimeError(f"HTTPS {label} file is unavailable.") from exc
        else:
            raise RuntimeError(f"HTTPS {label} must be stored outside the project repository.")
        if not resolved.is_file():
            raise RuntimeError(f"HTTPS {label} path must refer to a file.")
        paths.append(resolved)
    if paths[0] == paths[1]:
        raise RuntimeError("HTTPS certificate and private key must be separate files.")
    return paths[0], paths[1]


def main() -> None:
    from backend.main import app

    host = validate_loopback_bind(LOCAL_BIND_HOST)
    cert_file, key_file = resolve_https_files()
    config = uvicorn.Config(
        app, host=host, port=LOCAL_BIND_PORT, proxy_headers=False,
        ssl_certfile=str(cert_file), ssl_keyfile=str(key_file),
    )
    if config.host != host or not ipaddress.ip_address(config.host).is_loopback:
        raise RuntimeError("Refusing to launch Failure Injection on a non-loopback interface.")
    # Only this fixed launcher sets the app-level capability. Direct uvicorn
    # invocation, forwarded Host headers, and loopback clients cannot enable it.
    app.state.failure_injection_loopback_verified = True
    uvicorn.Server(config).run()


if __name__ == "__main__":
    main()
