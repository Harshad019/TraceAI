import json
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from collector.main import collect_logs
from rca_engine.ollama_client import generate_ai_explanation
from security.redaction import redact_sensitive_data


class SensitiveRedactionTests(unittest.TestCase):
    def test_common_fields_and_authorization_header(self):
        sample = json.dumps({
            "message": "request failed; Authorization: Bearer synthetic-bearer-secret",
            "credentials": {
                "password": "synthetic-password",
                "access_token": "synthetic-access-token",
                "api_key": "synthetic-api-key",
                "credit_card_number": "4111111111111111",
                "cvv": "synthetic-cvv",
            },
        })

        safe = redact_sensitive_data(sample)
        for value in (
            "synthetic-bearer-secret", "synthetic-password",
            "synthetic-access-token", "synthetic-api-key",
            "4111111111111111", "synthetic-cvv",
        ):
            self.assertNotIn(value, safe)
        self.assertIn("request failed", safe)
        self.assertIn("[REDACTED]", safe)

    def test_nested_arrays_and_json_encoded_string(self):
        sample = {
            "events": [
                {"detail": json.dumps({"authorization": "synthetic-header-secret"})},
                {"detail": {"payment_card": {"pan": "synthetic-pan-secret"}}},
            ],
            "diagnostic": "connection reset by peer",
        }

        safe = redact_sensitive_data(sample)
        self.assertNotIn("synthetic-header-secret", safe)
        self.assertNotIn("synthetic-pan-secret", safe)
        self.assertIn("connection reset by peer", safe)

    def test_escaped_nested_json_regression(self):
        sample = r'{\"message\":\"{\\\"payment\\\":{\\\"credit_card_cvv\\\":\\\"synthetic-escaped-cvv\\\"}}\"}'
        safe = redact_sensitive_data(sample)
        self.assertNotIn("synthetic-escaped-cvv", safe)
        self.assertIn("[REDACTED]", safe)

    def test_collector_redacts_before_database_insert(self):
        payload = json.dumps({
            "severity": "ERROR",
            "message": "request failed; api_key=synthetic-message-key",
            "password": "synthetic-persisted-password",
            "details": [{"credit_card_number": "4000000000000002"}],
        })
        pod = SimpleNamespace(metadata=SimpleNamespace(name="checkout-abc-123"))

        class FakeV1:
            def list_namespaced_pod(self, namespace):
                return SimpleNamespace(items=[pod])

            def read_namespaced_pod_log(self, **kwargs):
                return payload

        class FakeCursor:
            rowcount = 1

            def execute(self, query, params):
                self.params = params

        cursor = FakeCursor()
        self.assertEqual(
            collect_logs(FakeV1(), cursor, "default", [(pod, "checkout")]),
            1,
        )
        stored = f"{cursor.params[5]} {cursor.params[6]}"
        for value in (
            "synthetic-message-key", "synthetic-persisted-password",
            "4000000000000002",
        ):
            self.assertNotIn(value, stored)
        self.assertIn("request failed", stored)

    def test_ollama_prompt_and_response_are_redacted(self):
        captured = {}

        class FakeResponse:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self):
                return json.dumps({
                    "response": "Investigate failed request; api_key=synthetic-response-key"
                }).encode("utf-8")

        def fake_urlopen(request, timeout):
            captured["body"] = request.data.decode("utf-8")
            return FakeResponse()

        with patch("rca_engine.ollama_client.urllib.request.urlopen", fake_urlopen):
            result = generate_ai_explanation(
                "checkout",
                [{"service": "checkout", "severity": "error",
                  "message": "failed; password=synthetic-prompt-password"}],
                {"root_cause": "possible issue", "explanation": "timeout"},
            )

        self.assertNotIn("synthetic-prompt-password", captured["body"])
        self.assertNotIn("synthetic-response-key", result)
        self.assertIn("failed request", result)


if __name__ == "__main__":
    unittest.main()
