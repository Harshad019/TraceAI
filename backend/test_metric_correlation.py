import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from backend import main


_RCA_RESULT = {
    "root_cause": "Possible connectivity failure",
    "confidence": 0.5,
    "causal_chain": [],
    "explanation": "Synthetic test explanation",
    "ai_explanation": None,
    "analysis_method": "rules_only",
    "recommended_action": "Inspect service health",
}


def _log(now):
    return {
        "id": 41,
        "timestamp": now - timedelta(minutes=2),
        "service_name": "checkout",
        "pod_name": "checkout-abc-123",
        "namespace": "shop",
        "severity": "error",
        "message": "connection refused",
    }


def _metric(metric_id, timestamp, **overrides):
    value = {
        "id": metric_id,
        "timestamp": timestamp,
        "service_name": "checkout",
        "pod_name": "checkout-abc-123",
        "namespace": "shop",
        "cpu_usage": 125,
        "memory_usage": 65536,
    }
    value.update(overrides)
    return value


class MetricCorrelationTests(unittest.TestCase):
    def build(self, now, metrics):
        with (
            patch.object(main, "incident_window_minutes", return_value=15),
            patch.object(main, "fetch_logs", return_value=[_log(now)]),
            patch.object(main, "fetch_incident_metrics", return_value=metrics),
            patch.object(main, "analyze_root_cause", return_value=_RCA_RESULT),
        ):
            return main.build_incidents()[0]

    def test_matching_service_namespace_pod_and_window_attaches_sample(self):
        now = datetime.now(timezone.utc)
        incident = self.build(now, [_metric(73, now - timedelta(minutes=1))])

        self.assertEqual(len(incident["metrics"]), 1)
        sample = incident["metrics"][0]
        self.assertEqual(sample["metric_id"], 73)
        self.assertEqual(sample["cpu_usage"], 125)
        self.assertEqual(sample["memory_usage"], 65536)
        self.assertTrue(any(item.get("metric_id") == 73 for item in incident["evidence"]))
        self.assertTrue(any(item.get("metric_id") == 73 for item in incident["timeline"]))

    def test_unrelated_service_namespace_or_pod_is_not_correlated(self):
        now = datetime.now(timezone.utc)
        candidates = [
            _metric(1, now, service_name="catalog"),
            _metric(2, now, namespace="other"),
            _metric(3, now, pod_name="checkout-other-pod"),
        ]
        matched = main.correlate_metrics(
            candidates, "checkout", "shop", {"checkout-abc-123"},
            now - timedelta(minutes=5), now,
        )
        self.assertEqual(matched, [])

    def test_out_of_window_measurements_are_excluded(self):
        now = datetime.now(timezone.utc)
        matched = main.correlate_metrics(
            [_metric(4, now - timedelta(minutes=20))],
            "checkout", "shop", {"checkout-abc-123"},
            now - timedelta(minutes=15), now,
        )
        self.assertEqual(matched, [])

    def test_missing_timestamp_or_measurements_are_excluded(self):
        now = datetime.now(timezone.utc)
        matched = main.correlate_metrics(
            [
                _metric(5, None),
                _metric(6, now, cpu_usage=None, memory_usage=None),
            ],
            "checkout", "shop", {"checkout-abc-123"},
            now - timedelta(minutes=5), now,
        )
        self.assertEqual(matched, [])

    def test_no_metrics_keeps_incident_and_does_not_claim_health(self):
        now = datetime.now(timezone.utc)
        incident = self.build(now, [])

        self.assertEqual(incident["metrics"], [])
        self.assertEqual(incident["status"], "suspected")
        self.assertFalse(any(item["type"] == "metric" for item in incident["evidence"]))

    def test_cart_failure_attaches_matching_metric_provenance(self):
        now = datetime.now(timezone.utc)
        log = _log(now)
        log.update(
            service_name="cartservice",
            pod_name="cartservice-abc-123",
            message="Cart API timeout",
        )
        metric = _metric(
            74,
            now - timedelta(minutes=1),
            service_name="cartservice",
            pod_name="cartservice-abc-123",
        )
        with (
            patch.object(main, "incident_window_minutes", return_value=15),
            patch.object(main, "fetch_logs", return_value=[log]),
            patch.object(main, "fetch_incident_metrics", return_value=[metric]),
            patch.object(main, "analyze_root_cause", return_value=_RCA_RESULT),
        ):
            incident = main.build_incidents()[0]

        self.assertEqual(incident["affected_service"], "cartservice")
        self.assertEqual(incident["metrics"][0]["metric_id"], 74)
        self.assertTrue(any(item.get("metric_id") == 74 for item in incident["timeline"]))


if __name__ == "__main__":
    unittest.main()
