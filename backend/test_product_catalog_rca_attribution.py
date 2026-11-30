"""Tests verifying accurate ProductCatalog RCA attribution and recovery verification.

Verifies:
1. Destination IP 10.96.179.37:3550 is resolved to productcatalogservice.
2. Root cause attribution distinguishes:
   - affected_service: frontend (caller experiencing/reporting failure)
   - suspected_service: productcatalogservice (failing downstream dependency)
3. Kubernetes deployment state (0/0 replicas) is correlated into evidence.
4. Post-incident readiness (1/1 replicas) marks recovery_state as verified.
5. Trust score vs evidence sufficiency decoupling.
"""

import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from backend import main
from rca_engine.analyzer import _analyze_root_cause_rules


def _log(log_id, timestamp, message, service="frontend", namespace="default", **extra):
    item = {
        "id": log_id,
        "log_id": log_id,
        "timestamp": timestamp.isoformat(),
        "service_name": service,
        "service": service,
        "namespace": namespace,
        "pod_name": f"{service}-pod-abc12",
        "severity": "error",
        "message": message,
    }
    item.update(extra)
    return item


def _status(status_id, timestamp, service, desired, ready, namespace="default"):
    return {
        "id": status_id,
        "timestamp": timestamp.isoformat(),
        "service_name": service,
        "deployment_name": service,
        "namespace": namespace,
        "desired_replicas": desired,
        "ready_replicas": ready,
    }


class ProductCatalogRCAAttributionTests(unittest.TestCase):
    def setUp(self):
        self.now = datetime.now(timezone.utc)
        self.event_time = self.now - timedelta(seconds=90)
        self.dial_error_msg = (
            'request error: could not retrieve product: rpc error: code = Unavailable '
            'desc = connection error: desc = "transport: Error while dialing: '
            'dial tcp 10.96.179.37:3550: connect: connection refused"'
        )
        self.frontend_log = _log(
            387088,
            self.event_time,
            self.dial_error_msg,
            service="frontend",
            request_path="/product/LS4PSXUNUM",
            log_data={
                "message": "request error: could not retrieve product",
                "http.req.path": "/product/LS4PSXUNUM",
                "error": 'rpc error: code = Unavailable desc = dial tcp 10.96.179.37:3550: connect: connection refused',
            },
        )
        self.statuses = [
            # Down sample during injection
            _status(51861, self.event_time + timedelta(seconds=3), "productcatalogservice", 0, 0),
            # Down sample mid-outage
            _status(51873, self.event_time + timedelta(seconds=41), "productcatalogservice", 0, 0),
            # Restored sample after 90s outage
            _status(51900, self.event_time + timedelta(seconds=109), "productcatalogservice", 1, 1),
        ]

    def test_correlate_unready_dependency_identifies_productcatalog(self):
        dep = main.correlate_unready_dependency(self.frontend_log, self.statuses, "default")
        self.assertEqual(dep, "productcatalogservice")

    def test_end_to_end_attribution_frontend_caller_productcatalog_cause(self):
        def analyze_without_ollama(service, evidence):
            res = _analyze_root_cause_rules(service, evidence)
            return {**res, "ai_explanation": None, "analysis_method": "rules_only"}

        with (
            patch.object(main, "incident_window_minutes", return_value=15),
            patch.object(main, "fetch_logs", return_value=[self.frontend_log]),
            patch.object(main, "fetch_service_status", return_value=self.statuses),
            patch.object(main, "fetch_incident_metrics", return_value=[]),
            patch.object(main, "analyze_root_cause", side_effect=analyze_without_ollama),
        ):
            incidents = main.build_incidents()

        self.assertEqual(len(incidents), 1)
        incident = incidents[0]

        # Affected service is frontend (error reporting caller)
        self.assertEqual(incident["affected_service"], "frontend")

        # Suspected root cause is productcatalogservice (the failing dependency)
        self.assertEqual(incident["suspected_service"], "productcatalogservice")

        # Failure type accurately names product catalog
        self.assertIn("product_catalog", incident["failure_type"])

        # Recovery state is verified because 1/1 replicas sample is present after outage
        self.assertEqual(incident["recovery_state"], "verified")
        self.assertIn("restored", incident["recovery_details"])
        self.assertIn("1/1", incident["recovery_details"])

        # Kubernetes state evidence is attached
        k8s_states = [e for e in incident["evidence"] if e["type"] == "kubernetes_state"]
        self.assertTrue(len(k8s_states) >= 1)
        self.assertEqual(k8s_states[0]["service"], "productcatalogservice")
        self.assertEqual(k8s_states[0]["ready_replicas"], 0)

        # Causal chain mentions downstream connection failure to productcatalogservice
        chain_text = " ".join(incident["causal_chain"])
        self.assertIn("productcatalogservice", chain_text)

        # Trust score vs sufficiency decoupling
        # Only 1 log event was detected, so trust_status is explicitly insufficient
        self.assertEqual(incident["trust_status"], "insufficient")
        self.assertTrue(any("source log" in lim.lower() or "repeated failure" in lim.lower() for lim in incident["investigation_limitations"]))

    def test_unrecovered_deployment_reports_not_verified(self):
        unrecovered_statuses = [
            _status(51861, self.event_time + timedelta(seconds=3), "productcatalogservice", 0, 0),
            _status(51873, self.event_time + timedelta(seconds=41), "productcatalogservice", 0, 0),
        ]
        def analyze_without_ollama(service, evidence):
            res = _analyze_root_cause_rules(service, evidence)
            return {**res, "ai_explanation": None, "analysis_method": "rules_only"}

        with (
            patch.object(main, "incident_window_minutes", return_value=15),
            patch.object(main, "fetch_logs", return_value=[self.frontend_log]),
            patch.object(main, "fetch_service_status", return_value=unrecovered_statuses),
            patch.object(main, "fetch_incident_metrics", return_value=[]),
            patch.object(main, "analyze_root_cause", side_effect=analyze_without_ollama),
        ):
            incidents = main.build_incidents()

        self.assertEqual(len(incidents), 1)
        self.assertEqual(incidents[0]["recovery_state"], "not_verified")


if __name__ == "__main__":
    unittest.main()
