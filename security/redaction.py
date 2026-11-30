"""Best-effort redaction for structured telemetry and common log formats."""

import json
import re


_SENSITIVE_KEYS = {
    "password", "passwd", "pwd", "secret", "client_secret", "secret_key",
    "token", "access_token", "refresh_token", "id_token", "api_key", "apikey",
    "x_api_key", "authorization", "proxy_authorization", "cookie", "set_cookie",
    "credit_card", "payment_card", "card_details", "credit_card_number",
    "card_number", "pan", "credit_card_cvv", "card_cvv", "cvv", "cvc",
    "security_code", "card_verification_value", "credit_card_expiration_month",
    "credit_card_expiration_year", "credit_card_expiry_month",
    "credit_card_expiry_year", "card_expiration_month", "card_expiration_year",
    "card_expiry_month", "card_expiry_year", "expiration_month", "expiration_year",
    "expiry_month", "expiry_year",
}

_SENSITIVE_KEY_PATTERN = "|".join(
    re.escape(key).replace("_", r"[_-]?")
    for key in sorted(_SENSITIVE_KEYS, key=len, reverse=True)
)
_KEY_VALUE_PATTERN = re.compile(
    r"(?i)(?P<prefix>\\*[\"']?(?:" + _SENSITIVE_KEY_PATTERN
    + r")\\*[\"']?\s*[:=]\s*)"
    r"(?P<value>\\*[\"'](?:\\.|[^\"\\])*\\*[\"']|"
    r"\\*['](?:\\.|[^'\\])*\\*[']|(?:Bearer\s+)?[^,\s}\]]+)"
)
_CARD_BRAND_PATTERN = re.compile(
    r"(?i)\b(?:visa|mastercard|amex|american\s+express|discover|visa_electron)"
    r"\s+(?:card\s+)?ending\s+\d{4}\b"
)
_CARD_NUMBER_PATTERN = re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)")
_BEARER_PATTERN = re.compile(r"(?i)(\bBearer\s+)[A-Za-z0-9._~+/=-]{8,}")


def _is_sensitive_key(key):
    normalized = re.sub(r"[^a-z0-9]", "", str(key).lower())
    return normalized in {
        re.sub(r"[^a-z0-9]", "", item) for item in _SENSITIVE_KEYS
    }


def _redact_text(text):
    text = _KEY_VALUE_PATTERN.sub(
        lambda match: match.group("prefix") + '"[REDACTED]"', text
    )
    text = _BEARER_PATTERN.sub(r"\1[REDACTED]", text)
    text = _CARD_BRAND_PATTERN.sub("[PAYMENT DETAILS REDACTED]", text)
    return _CARD_NUMBER_PATTERN.sub("[REDACTED]", text)


def _sanitize(value, depth=0):
    if isinstance(value, dict):
        return {
            key: "[REDACTED]" if _is_sensitive_key(key) else _sanitize(item, depth + 1)
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [_sanitize(item, depth + 1) for item in value]
    if not isinstance(value, str):
        return value

    if depth < 8:
        try:
            decoded = json.loads(value)
        except (json.JSONDecodeError, TypeError):
            pass
        else:
            if isinstance(decoded, (dict, list)):
                safe = _sanitize(decoded, depth + 1)
                return json.dumps(safe, ensure_ascii=False, separators=(",", ":"))
            if isinstance(decoded, str) and decoded != value:
                return _sanitize(decoded, depth + 1)

    return _redact_text(value)


def redact_sensitive_data(value):
    """Redact common secret fields while retaining surrounding diagnostics.

    Handles mappings, arrays, JSON text, nested JSON strings, and common
    key/value log fragments. This is best-effort and cannot cover arbitrary
    encodings, unknown secret names, or every free-form representation.
    """
    safe = _sanitize(value)
    if isinstance(safe, str):
        return safe
    return json.dumps(safe, ensure_ascii=False, separators=(",", ":"))
