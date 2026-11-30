"""Mandatory regression tests for LightRCA duplicate candidates, recovery verification, and preflight optimization."""

import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch, MagicMock

from backend.main import (
    _consolidate_caller_candidates,
    _is_compatible_generic_caller_error,
    build_incidents,
)
from backend.incident_lifecycle import canonical_dedup_key, IncidentLifecycleService
from backend.failure_injection import (
    FailureInjectionManager,
    read_deployment_snapshot,
    check_scale_permission,
    InjectionError,
)


class DuplicateCandidateAndRecoveryRegressionTests(unittest.TestCase):

    def setUp(self):
        self.now = datetime.now(timezone.utc)
        self.window_start = self.now - timedelta(minutes=15)

    def test_1_one_productcatalog_injection_produces_one_incident_not_two(self):
        """1. One ProductCatalog injection produces one incident, not two."""
        t1 = self.now - timedelta(minutes=2)
        candidates = {
            ("default", "frontend", "productcatalogservice"): [
                {
                    "id": 101,
                    "service_name": "frontend",
                    "namespace": "default",
                    "message": "request error: could not retrieve product: rpc error: code = Unavailable",
                    "timestamp": t1.isoformat(),
                    "severity": "error",
                }
            ],
            ("default", "frontend", None): [
                {
                    "id": 102,
                    "service_name": "frontend",
                    "namespace": "default",
                    "message": "request complete (HTTP response status 500)",
                    "timestamp": (t1 + timedelta(seconds=2)).isoformat(),
                    "severity": "error",
                }
            ],
        }
        candidates_meta = {
            ("default", "frontend", "productcatalogservice"): {
                "fault_time": t1 - timedelta(seconds=5),
                "ended_time": t1 + timedelta(seconds=90),
            }
        }

        _consolidate_caller_candidates(candidates, candidates_meta, self.window_start, self.now)

        # Verified: Only ONE candidate remains (no generic duplicate)
        self.assertEqual(len(candidates), 1)
        self.assertIn(("default", "frontend", "productcatalogservice"), candidates)
        self.assertNotIn(("default", "frontend", None), candidates)
        # Verified: Both logs are in the single candidate
        logs = candidates[("default", "frontend", "productcatalogservice")]
        self.assertEqual(len(logs), 2)

    def test_2_generic_frontend_http_500_evidence_is_attached_to_productcatalog_incident(self):
        """2. Generic frontend HTTP 500 evidence is attached to the correct ProductCatalog incident."""
        t1 = self.now - timedelta(minutes=3)
        rpc_log = {
            "id": 201,
            "service_name": "frontend",
            "namespace": "default",
            "message": "request error: could not retrieve product #9SIQT8TOJO: rpc error: code = Unavailable",
            "timestamp": t1.isoformat(),
            "severity": "error",
        }
        http_500_log = {
            "id": 202,
            "service_name": "frontend",
            "namespace": "default",
            "message": "request complete (HTTP response status 500)",
            "timestamp": (t1 + timedelta(seconds=1)).isoformat(),
            "severity": "error",
        }
        candidates = {
            ("default", "frontend", "productcatalogservice"): [rpc_log],
            ("default", "frontend", None): [http_500_log],
        }
        candidates_meta = {
            ("default", "frontend", "productcatalogservice"): {
                "fault_time": t1,
                "ended_time": t1 + timedelta(seconds=90),
            }
        }

        _consolidate_caller_candidates(candidates, candidates_meta, self.window_start, self.now)

        logs = candidates[("default", "frontend", "productcatalogservice")]
        log_ids = [l["id"] for l in logs]
        self.assertIn(201, log_ids)
        self.assertIn(202, log_ids)

    def test_3_unrelated_frontend_failures_are_not_incorrectly_merged(self):
        """3. Unrelated frontend failures are not incorrectly merged."""
        t_outage = self.now - timedelta(minutes=2)
        t_unrelated_early = self.now - timedelta(minutes=12)  # 10 minutes earlier
        cart_log = {
            "id": 303,
            "service_name": "frontend",
            "namespace": "default",
            "message": "failed to connect to cartservice: connection refused",
            "timestamp": t_outage.isoformat(),
            "severity": "error",
        }
        early_500 = {
            "id": 304,
            "service_name": "frontend",
            "namespace": "default",
            "message": "request complete (HTTP response status 500)",
            "timestamp": t_unrelated_early.isoformat(),
            "severity": "error",
        }
        candidates = {
            ("default", "frontend", "productcatalogservice"): [
                {
                    "id": 301,
                    "service_name": "frontend",
                    "namespace": "default",
                    "message": "could not retrieve product: unavailable",
                    "timestamp": t_outage.isoformat(),
                    "severity": "error",
                }
            ],
            ("default", "frontend", None): [cart_log, early_500],
        }
        candidates_meta = {
            ("default", "frontend", "productcatalogservice"): {
                "fault_time": t_outage,
                "ended_time": t_outage + timedelta(seconds=90),
            }
        }

        _consolidate_caller_candidates(candidates, candidates_meta, self.window_start, self.now)

        # Both the cart error (conflicting dependency) and early_500 (outside window) must NOT be merged
        self.assertIn(("default", "frontend", "productcatalogservice"), candidates)
        self.assertIn(("default", "frontend", None), candidates)
        unassociated_ids = [l["id"] for l in candidates[("default", "frontend", None)]]
        self.assertEqual(unassociated_ids, [303, 304])

    def test_4_unknown_dependencies_never_trigger_caller_based_recovery_verification(self):
        """4. Unknown dependencies never trigger caller-based recovery verification."""
        t1 = self.now - timedelta(minutes=1)
        mock_log = {
            "id": 401,
            "service_name": "frontend",
            "namespace": "default",
            "message": "request complete (HTTP response status 500)",
            "timestamp": t1.isoformat(),
            "severity": "error",
            "type": "log",
        }
        frontend_status = {
            "service_name": "frontend",
            "namespace": "default",
            "desired_replicas": 1,
            "ready_replicas": 1,
            "timestamp": t1.isoformat(),
        }

        with patch("backend.main.fetch_logs", return_value=[mock_log]), \
             patch("backend.main.fetch_service_status", return_value=[frontend_status]), \
             patch("backend.main.fetch_incident_metrics", return_value=[]), \
             patch("backend.main.FailureInjectionManager") as mock_fim:
            mock_fim.return_value.status.return_value = {"active": None, "latest_run": None}
            mock_fim.return_value.history.return_value = []
            incidents = build_incidents()

            self.assertEqual(len(incidents), 1)
            inc = incidents[0]
            # Since suspected dependency is undetermined/caller, recovery must be not_verified
            self.assertEqual(inc["recovery_state"], "not_verified")
            self.assertIn("undetermined", inc["recovery_details"].lower())

    def test_5_recovery_cannot_be_marked_verified_using_timestamp_preceding_fault_activation(self):
        """5. Recovery cannot be marked verified using a timestamp preceding fault activation."""
        now = datetime.now(timezone.utc)
        fault_start = now - timedelta(minutes=2)
        pre_fault_sample_time = fault_start - timedelta(seconds=5)  # 5s BEFORE fault
        err_time = fault_start + timedelta(seconds=20)

        mock_log = {
            "id": 501,
            "service_name": "frontend",
            "namespace": "default",
            "message": "could not retrieve product: unavailable",
            "timestamp": err_time.isoformat(),
            "severity": "error",
            "type": "log",
        }
        # Pre-fault status sample with 1/1 ready
        status_sample = {
            "service_name": "productcatalogservice",
            "deployment_name": "productcatalogservice",
            "namespace": "default",
            "desired_replicas": 1,
            "ready_replicas": 1,
            "timestamp": pre_fault_sample_time.isoformat(),
        }

        with patch("backend.main.fetch_logs", return_value=[mock_log]), \
             patch("backend.main.fetch_service_status", return_value=[status_sample]), \
             patch("backend.main.fetch_incident_metrics", return_value=[]), \
             patch("backend.main.FailureInjectionManager") as mock_fim:
            mock_fim.return_value.status.return_value = {
                "active": {
                    "scenario": "ProductCatalog",
                    "target_service": "productcatalogservice",
                    "fault_activated": True,
                    "fault_activated_at": fault_start.isoformat(),
                    "duration_completed": (fault_start + timedelta(seconds=90)).isoformat(),
                },
                "latest_run": None,
            }
            mock_fim.return_value.history.return_value = []
            incidents = build_incidents()

            self.assertEqual(len(incidents), 1)
            inc = incidents[0]
            # Pre-fault sample cannot verify recovery
            self.assertEqual(inc["recovery_state"], "not_verified")

    def test_6_productcatalog_recovery_can_be_verified_using_post_recovery_telemetry(self):
        """6. ProductCatalog recovery can be verified using post-recovery telemetry."""
        now = datetime.now(timezone.utc)
        fault_start = now - timedelta(minutes=3)
        err_time = fault_start + timedelta(seconds=15)
        unready_time = fault_start + timedelta(seconds=30)
        recovery_time = fault_start + timedelta(seconds=100)

        mock_log = {
            "id": 601,
            "service_name": "frontend",
            "namespace": "default",
            "message": "could not retrieve product: unavailable",
            "timestamp": err_time.isoformat(),
            "severity": "error",
            "type": "log",
        }
        unready_status = {
            "service_name": "productcatalogservice",
            "deployment_name": "productcatalogservice",
            "namespace": "default",
            "desired_replicas": 0,
            "ready_replicas": 0,
            "timestamp": unready_time.isoformat(),
        }
        post_recovery_status = {
            "service_name": "productcatalogservice",
            "deployment_name": "productcatalogservice",
            "namespace": "default",
            "desired_replicas": 1,
            "ready_replicas": 1,
            "timestamp": recovery_time.isoformat(),
        }

        with patch("backend.main.fetch_logs", return_value=[mock_log]), \
             patch("backend.main.fetch_service_status", return_value=[unready_status, post_recovery_status]), \
             patch("backend.main.fetch_incident_metrics", return_value=[]), \
             patch("backend.main.FailureInjectionManager") as mock_fim:
            mock_fim.return_value.status.return_value = {
                "active": {
                    "scenario": "ProductCatalog",
                    "target_service": "productcatalogservice",
                    "fault_activated": True,
                    "fault_activated_at": fault_start.isoformat(),
                    "duration_completed": (fault_start + timedelta(seconds=90)).isoformat(),
                },
                "latest_run": None,
            }
            mock_fim.return_value.history.return_value = []
            incidents = build_incidents()

            self.assertEqual(len(incidents), 1)
            inc = incidents[0]
            self.assertEqual(inc["recovery_state"], "verified")
            self.assertIn("restored", inc["recovery_details"])
            self.assertIn(recovery_time.strftime("%H:%M:%S"), inc["recovery_details"])

    def test_7_repeated_reconciliation_does_not_create_duplicate_incidents(self):
        """7. Repeated reconciliation does not create duplicate incidents."""
        t1 = self.now - timedelta(minutes=2)
        candidate = {
            "affected_service": "frontend",
            "affected_component": "productcatalogservice",
            "namespace": "default",
            "failure_type": "product_catalog_dependency_failure",
            "root_cause": "Possible Product Catalog service unavailability",
            "confidence": 0.6,
            "trust_score": 95,
            "trust_status": "sufficient",
            "detection_source": "telemetry_rules",
            "evidence": [
                {
                    "type": "log",
                    "log_id": 701,
                    "timestamp": t1.isoformat(),
                    "service": "frontend",
                    "message": "could not retrieve product",
                }
            ],
        }
        # First dedup key calculation
        key1 = canonical_dedup_key(candidate)
        key2 = canonical_dedup_key(candidate)
        self.assertEqual(key1, key2)

        # Mock DB reconciliation
        mock_cursor = MagicMock()
        mock_cursor.fetchone.return_value = (
            "82cc952b-856f-42c2-b34c-633f1aec67fa", key1, "frontend", "productcatalogservice",
            "default", t1, t1, "detected", "Hypothesis", 0.6, 95, "sufficient",
            "telemetry_rules", "not_verified", None, None, None, None, None, 1, t1, t1
        )
        service = IncidentLifecycleService(use_advisory_lock=False)
        res1 = service._upsert_candidate(mock_cursor, candidate, self.now)
        res2 = service._upsert_candidate(mock_cursor, candidate, self.now)
        self.assertEqual(res1["incident_id"], res2["incident_id"])
        self.assertFalse(res1["created"])
        self.assertFalse(res2["created"])

    def test_8_existing_productcatalog_detection_and_attribution_continue_working(self):
        """8. Existing ProductCatalog detection and attribution continue working."""
        t1 = self.now - timedelta(minutes=1)
        product_log = {
            "id": 801,
            "service_name": "frontend",
            "namespace": "default",
            "message": "request error: could not retrieve product #OLJCESPC7Z: rpc error: code = Unavailable",
            "timestamp": t1.isoformat(),
            "severity": "error",
            "type": "log",
        }
        with patch("backend.main.fetch_logs", return_value=[product_log]), \
             patch("backend.main.fetch_service_status", return_value=[]), \
             patch("backend.main.fetch_incident_metrics", return_value=[]), \
             patch("backend.main.FailureInjectionManager") as mock_fim:
            mock_fim.return_value.status.return_value = {"active": None, "latest_run": None}
            mock_fim.return_value.history.return_value = []
            incidents = build_incidents()

            self.assertEqual(len(incidents), 1)
            inc = incidents[0]
            self.assertEqual(inc["affected_service"], "frontend")
            self.assertEqual(inc["suspected_service"], "productcatalogservice")

    def test_9_existing_cart_checkout_payment_recommendation_detection_not_broken(self):
        """9. Existing Cart, Checkout, Payment and Recommendation detection behavior is not broken."""
        t1 = self.now - timedelta(minutes=1)
        cart_log = {
            "id": 901,
            "service_name": "frontend",
            "namespace": "default",
            "message": "failed to connect to cartservice: connection refused",
            "timestamp": t1.isoformat(),
            "severity": "error",
            "type": "log",
        }
        with patch("backend.main.fetch_logs", return_value=[cart_log]), \
             patch("backend.main.fetch_service_status", return_value=[]), \
             patch("backend.main.fetch_incident_metrics", return_value=[]), \
             patch("backend.main.FailureInjectionManager") as mock_fim:
            mock_fim.return_value.status.return_value = {"active": None, "latest_run": None}
            mock_fim.return_value.history.return_value = []
            incidents = build_incidents()

            self.assertEqual(len(incidents), 1)
            inc = incidents[0]
            self.assertEqual(inc["affected_service"], "frontend")
            self.assertEqual(inc["suspected_service"], "cartservice")

    def test_10_preflight_optimizations_do_not_bypass_safety_checks(self):
        """10. Preflight optimizations do not bypass safety checks."""
        mock_snapshot = MagicMock(return_value={"desired": 1, "ready": 1, "available": 1})
        mock_scale_perm = MagicMock(return_value=True)

        fim = FailureInjectionManager(
            enabled=True,
            snapshot=mock_snapshot,
            scale_permission=mock_scale_perm,
        )

        checks = [{"component": "Kubernetes API", "status": "READY", "detail": "ok"}]
        fim._runner_preflight("ProductCatalog", checks)

        # Verified: Runner preflight strictly forces fresh re-validation (force_refresh=True)
        # to ensure safety is NEVER compromised by cache before mutating operations
        calls_with_refresh = [c for c in mock_snapshot.call_args_list if c.kwargs.get("force_refresh") is True]
        self.assertGreaterEqual(len(calls_with_refresh), 1)
        perm_calls_with_refresh = [c for c in mock_scale_perm.call_args_list if c.kwargs.get("force_refresh") is True]
        self.assertGreaterEqual(len(perm_calls_with_refresh), 1)


if __name__ == "__main__":
    unittest.main()
