import unittest
from datetime import datetime, timedelta, timezone

from backend.main import calculate_evidence_trust


def _log(log_id, now, service, message="HTTP 503 unavailable", *, age_seconds=10,
         namespace="shop", correlated=False):
    item = {
        "type": "log",
        "log_id": log_id,
        "timestamp": (now - timedelta(seconds=age_seconds)).isoformat(),
        "service": service,
        "namespace": namespace,
        "pod_name": f"{service}-pod",
        "severity": "error",
        "message": message,
    }
    if correlated:
        item["correlation_type"] = "same_namespace_temporal_dependency"
    return item


def _metric(metric_id, now):
    return {
        "metric_id": metric_id,
        "timestamp": (now - timedelta(seconds=15)).isoformat(),
        "service_name": "productcatalogservice",
        "namespace": "shop",
        "pod_name": "productcatalogservice-pod",
        "cpu_usage": 120,
        "memory_usage": 4096,
    }


class EvidenceTrustTests(unittest.TestCase):
    def setUp(self):
        self.now = datetime(2026, 10, 28, 8, 0, tzinfo=timezone.utc)
        self.logs = [
            _log(1, self.now, "frontend", age_seconds=5),
            _log(2, self.now, "productcatalogservice", age_seconds=10, correlated=True),
            _log(3, self.now, "productcatalogservice", age_seconds=15, correlated=True),
        ]

    def score(self, logs=None, metrics=None, *, service="frontend", failure_type="unclassified"):
        return calculate_evidence_trust(
            service, failure_type, self.logs if logs is None else logs,
            metrics or [], namespace="shop", now=self.now,
        )

    def test_high_quality_evidence_scores_near_max_and_reports_sufficient(self):
        score, factors, status = self.score(metrics=[_metric(10, self.now)])
        self.assertGreaterEqual(score, 99)
        self.assertEqual(status, "sufficient")
        self.assertEqual(round(sum(factor["points"] for factor in factors)), score)

    def test_weak_single_log_is_lower_and_explicitly_insufficient(self):
        weak = [_log(20, self.now, "frontend", "request occurred")]
        score, factors, status = self.score(logs=weak)
        high_score, _, _ = self.score(metrics=[_metric(10, self.now)])
        self.assertLess(score, high_score)
        self.assertEqual(status, "insufficient")
        self.assertEqual(next(f["points"] for f in factors if f["name"] == "Specific technical signature"), 0)

    def test_stale_evidence_loses_freshness_and_is_insufficient(self):
        stale = [
            _log(30, self.now, "frontend", age_seconds=1200),
            _log(31, self.now, "productcatalogservice", age_seconds=1250, correlated=True),
        ]
        score, factors, status = self.score(logs=stale)
        self.assertEqual(status, "insufficient")
        self.assertEqual(next(f["points"] for f in factors if f["name"] == "Evidence freshness"), 0)
        self.assertLess(score, self.score(metrics=[_metric(10, self.now)])[0])

    def test_missing_logs_or_metrics_never_imply_health(self):
        score, factors, status = self.score(logs=[], metrics=[])
        self.assertEqual((score, status), (0, "insufficient"))
        self.assertIn("not evidence of health", next(f["detail"] for f in factors if f["name"] == "Telemetry completeness"))
        no_metrics_score, _, _ = self.score(metrics=[])
        with_metrics_score, _, _ = self.score(metrics=[_metric(10, self.now)])
        self.assertLess(no_metrics_score, with_metrics_score)

    def test_duplicate_logs_and_metrics_do_not_increase_score(self):
        base_score, _, _ = self.score(metrics=[_metric(10, self.now)])
        duplicate_logs = self.logs + [dict(self.logs[0]), dict(self.logs[1])]
        duplicate_metrics = [_metric(10, self.now), _metric(10, self.now)]
        duplicate_score, factors, _ = self.score(logs=duplicate_logs, metrics=duplicate_metrics)
        self.assertEqual(duplicate_score, base_score)
        event_factor = next(f for f in factors if f["name"] == "Distinct source events")
        self.assertIn("3 distinct log events", event_factor["detail"])

    def test_conflicting_correlated_dependencies_reduce_score_and_status(self):
        conflict = [
            _log(40, self.now, "frontend"),
            _log(41, self.now, "paymentservice", correlated=True),
            _log(42, self.now, "shippingservice", correlated=True),
        ]
        score, factors, status = self.score(logs=conflict, metrics=[_metric(10, self.now)])
        self.assertEqual(status, "insufficient")
        self.assertEqual(next(f["points"] for f in factors if f["name"] == "Conflicting dependency signals"), -15)
        self.assertLess(score, 100)


if __name__ == "__main__":
    unittest.main()
