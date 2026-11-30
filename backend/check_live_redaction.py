import json
import urllib.request

URL = "https://localhost:8000/incidents"

# Synthetic values used in our redaction tests only.
TEST_VALUES = (
    "123", "456", "789", "321", "654",
    "4111111111111111", "4000000000000002",
)

try:
    with urllib.request.urlopen(URL, timeout=10) as response:
        status = response.status
        data = json.loads(response.read().decode("utf-8"))

    serialized = json.dumps(data)
    redaction_markers = serialized.count("[REDACTED]")
    print(f"Redaction markers found: {redaction_markers}")
    sensitive_keys = (
        "credit_card_cvv",
        "credit_card_number",
        "credit_card_expiration_year",
        "credit_card_expiration_month",
    )

    key_counts = {
        key: serialized.lower().count(key)
        for key in sensitive_keys
    }

    print("Sensitive field-name occurrence counts:")
    for key, count in key_counts.items():
        print(f"{key}: {count}")

    print(f"API status: {status}")
    print(f"Incidents returned: {len(data) if isinstance(data, list) else 'unexpected format'}")

    found = [value for value in TEST_VALUES if value in serialized]
    print(f"Synthetic test values found in response: {len(found)}")
    print("Live check: REVIEW NEEDED" if found else "Synthetic-value scan: PASS")

except Exception as exc:
    print(f"Live check could not complete: {type(exc).__name__}")
