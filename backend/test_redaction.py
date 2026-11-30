
import json
from backend.main import redact_sensitive_data

tests = [
    ("plain CVV", 'cvv=123'),
    ("JSON CVV", '{"credit_card_cvv": "456"}'),
    ("escaped JSON CVV", r'{\"credit_card_cvv\": \"789\"}'),
    ("card number", '{"credit_card_number": "4111111111111111"}'),
    (
        "nested JSON",
        json.dumps({
            "message": json.dumps({
                "payment": {
                    "credit_card_cvv": "321",
                    "credit_card_number": "4000000000000002"
                }
            })
        })
    ),
    (
        "nested escaped JSON",
        r'{\"message\":\"{\\\"payment\\\":{\\\"credit_card_cvv\\\":\\\"654\\\"}}\"}',
    ),
]

for name, sample in tests:
    result = redact_sensitive_data(sample)
    leaked = any(
        value in result
        for value in (
            "123", "456", "789", "321", "654",
            "4111111111111111", "4000000000000002"
        )
    )
    print(f"{name}: {'FAIL' if leaked else 'PASS'}")

