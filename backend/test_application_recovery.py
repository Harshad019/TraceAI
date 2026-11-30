import unittest
import uuid
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from backend.incident_lifecycle import IncidentConflict, IncidentLifecycleService
from backend.test_incident_lifecycle import _MemoryDatabase
from rca_engine.recovery_evaluator import (
    evaluate_application_recovery,
    evaluate_incident_recovery,
    evaluate_infrastructure_recovery,
    validate_probe_evidence,
    execute_application_probe,
)


class TestApplicationRecoveryVerification(unittest.TestCase):
    def setUp(self):
        self.now = datetime(2026, 11, 15, 12, 0, 0, tzinfo=timezone.utc)
        self.db = _MemoryDatabase()
        self.service = IncidentLifecycleService(
            connection_factory=self.db.connect,
            clock=lambda: self.now,
            use_advisory_lock=False,
        )

    # 1. Existing infrastructure recovery verified
    def test_01_existing_infrastructure_recovery_verified(self):
        first_fail = self.now - timedelta(minutes=5)
        latest_fail = self.now - timedelta(minutes=4)
        unready_time = self.now - timedelta(minutes=4, seconds=30)
        restored_time = self.now - timedelta(minutes=2)

        status_samples = [
            {
                "service_name": "productcatalogservice",
                "namespace": "default",
                "desired_replicas": 1,
                "ready_replicas": 0,
                "timestamp": unready_time.isoformat(),
            },
            {
                "service_name": "productcatalogservice",
                "namespace": "default",
                "desired_replicas": 1,
                "ready_replicas": 1,
                "timestamp": restored_time.isoformat(),
            },
        ]

        result = evaluate_infrastructure_recovery(
            target_dep="productcatalogservice",
            namespace="default",
            status_samples=status_samples,
            first_failure_time=first_fail,
            latest_failure_time=latest_fail,
        )

        self.assertTrue(result["verified"])
        self.assertEqual(result["recovery_type"], "infrastructure")
        self.assertIn("Kubernetes readiness restored", result["details"])
        self.assertIn(restored_time.strftime("%H:%M:%S"), result["details"])

    # 2. Infrastructure recovery rejected if no prior outage observed
    def test_02_infrastructure_recovery_rejected_if_no_prior_outage(self):
        first_fail = self.now - timedelta(minutes=5)
        latest_fail = self.now - timedelta(minutes=4)
        samples = [
            {
                "service_name": "adservice",
                "namespace": "default",
                "desired_replicas": 1,
                "ready_replicas": 1,
                "timestamp": (self.now - timedelta(minutes=1)).isoformat(),
            }
        ]

        result = evaluate_infrastructure_recovery(
            target_dep="adservice",
            namespace="default",
            status_samples=samples,
            first_failure_time=first_fail,
            latest_failure_time=latest_fail,
        )

        self.assertFalse(result["verified"])
        self.assertIn("not observed in an unready or failing state", result["reason"])

    # 3. Application-level recovery with sufficient correlated evidence
    def test_03_application_recovery_with_sufficient_correlated_evidence(self):
        first_fail = self.now - timedelta(minutes=5)
        latest_fail = self.now - timedelta(minutes=3)  # 180s ago (> 60s window)

        candidate_evidence = [
            {
                "service": "frontend",
                "message": "failed to retrieve ads: failed to get ads: rpc error: code = DeadlineExceeded desc = context deadline exceeded",
                "timestamp": latest_fail.isoformat(),
            }
        ]

        # Explicit storefront probe verifying 200 and ad payload
        probe_time = self.now - timedelta(minutes=1)
        probe = {
            "service": "frontend",
            "path": "/product/OLJCESPC7Z",
            "http_status": 200,
            "ad_rendered": True,
            "payload_verified": True,
            "timestamp": probe_time.isoformat(),
            "details": "Storefront probe confirmed ad banner rendered in product HTML.",
        }

        # Second correlated success from caller log
        caller_log = {
            "service_name": "frontend",
            "timestamp": (self.now - timedelta(seconds=30)).isoformat(),
            "message": "request complete: ads retrieved successfully",
            "log_data": {"http.req.path": "/product/OLJCESPC7Z", "http.resp.status": 200},
        }

        result = evaluate_application_recovery(
            caller_service="frontend",
            target_dep="adservice",
            candidate_evidence=candidate_evidence,
            telemetry_logs=[caller_log],
            first_failure_time=first_fail,
            latest_failure_time=latest_fail,
            min_observation_window_seconds=60,
            evaluation_time=self.now,
            application_probe_evidence=probe,
        )

        self.assertTrue(result["verified"])
        self.assertEqual(result["recovery_type"], "application_level")
        self.assertGreaterEqual(result["success_count"], 2)
        self.assertIn("Application-level recovery verified for adservice", result["details"])

    # 4. Missing successful response evidence (receipt logs only do not prove recovery)
    def test_04_missing_successful_response_evidence(self):
        first_fail = self.now - timedelta(minutes=5)
        latest_fail = self.now - timedelta(minutes=3)

        candidate_evidence = [
            {
                "service": "frontend",
                "message": "failed to retrieve ads: DeadlineExceeded",
                "timestamp": latest_fail.isoformat(),
            }
        ]

        # AdService receipt logs ONLY (e.g. "received ad request")
        receipt_logs = [
            {
                "service_name": "adservice",
                "timestamp": (self.now - timedelta(minutes=2)).isoformat(),
                "message": "received ad request (context_words=[accessories])",
            },
            {
                "service_name": "adservice",
                "timestamp": (self.now - timedelta(minutes=1)).isoformat(),
                "message": "received ad request (context_words=[kitchen])",
            },
        ]

        result = evaluate_application_recovery(
            caller_service="frontend",
            target_dep="adservice",
            candidate_evidence=candidate_evidence,
            telemetry_logs=receipt_logs,
            first_failure_time=first_fail,
            latest_failure_time=latest_fail,
            evaluation_time=self.now,
        )

        self.assertFalse(result["verified"])
        self.assertIn("response-level completion proof is missing", result["reason"])
        self.assertIn("receipt does not establish successful response delivery", result["reason"])
        self.assertIn("response_completion_proof_distinguished_from_receipt", result["missing_evidence"])

    # 5. Continued caller errors after an apparent recovery invalidates recovery
    def test_05_continued_caller_errors_after_apparent_recovery(self):
        first_fail = self.now - timedelta(minutes=10)
        initial_fail = self.now - timedelta(minutes=8)

        candidate_evidence = [
            {
                "service": "frontend",
                "message": "failed to retrieve ads: DeadlineExceeded",
                "timestamp": initial_fail.isoformat(),
            }
        ]

        probe = {
            "service": "frontend",
            "path": "/product/OLJCESPC7Z",
            "http_status": 200,
            "ad_rendered": True,
            "payload_verified": True,
            "timestamp": (self.now - timedelta(minutes=5)).isoformat(),
        }

        # A recurring failure happens at 2 minutes ago (> initial failure and > probe)
        recurring_fail = {
            "service_name": "frontend",
            "timestamp": (self.now - timedelta(minutes=2)).isoformat(),
            "message": "failed to retrieve ads: failed to get ads: rpc error: code = DeadlineExceeded",
        }

        result = evaluate_application_recovery(
            caller_service="frontend",
            target_dep="adservice",
            candidate_evidence=candidate_evidence,
            telemetry_logs=[recurring_fail],
            first_failure_time=first_fail,
            latest_failure_time=initial_fail,
            evaluation_time=self.now,
            application_probe_evidence=probe,
        )

        self.assertFalse(result["verified"])
        self.assertIn("subsequent failure observed", result["reason"])
        self.assertIn("absence_of_subsequent_errors", result["missing_evidence"])

    # 6. Stale evidence rejected
    def test_06_stale_evidence_rejected(self):
        first_fail = self.now - timedelta(minutes=5)
        latest_fail = self.now - timedelta(minutes=3)

        candidate_evidence = [
            {
                "service": "frontend",
                "message": "failed to retrieve ads: DeadlineExceeded",
                "timestamp": latest_fail.isoformat(),
            }
        ]

        # Probe timestamp is 10 minutes ago, preceding the failure
        stale_probe = {
            "service": "frontend",
            "path": "/product/OLJCESPC7Z",
            "http_status": 200,
            "ad_rendered": True,
            "payload_verified": True,
            "timestamp": (self.now - timedelta(minutes=10)).isoformat(),
        }

        result = evaluate_application_recovery(
            caller_service="frontend",
            target_dep="adservice",
            candidate_evidence=candidate_evidence,
            telemetry_logs=[],
            first_failure_time=first_fail,
            latest_failure_time=latest_fail,
            evaluation_time=self.now,
            application_probe_evidence=stale_probe,
        )

        self.assertFalse(result["verified"])
        self.assertIn("response-level completion proof is missing", result["reason"])

    # 7. Out-of-order timestamps rejected
    def test_07_out_of_order_timestamps_rejected(self):
        first_fail = self.now - timedelta(minutes=5)
        latest_fail = self.now - timedelta(minutes=2)

        candidate_evidence = [
            {
                "service": "frontend",
                "message": "failed to retrieve ads: DeadlineExceeded",
                "timestamp": latest_fail.isoformat(),
            }
        ]

        # Log timestamp exactly equals failure time (not strictly after)
        out_of_order_log = {
            "service_name": "adservice",
            "timestamp": latest_fail.isoformat(),
            "message": "ad response completed",
        }

        result = evaluate_application_recovery(
            caller_service="frontend",
            target_dep="adservice",
            candidate_evidence=candidate_evidence,
            telemetry_logs=[out_of_order_log],
            first_failure_time=first_fail,
            latest_failure_time=latest_fail,
            evaluation_time=self.now,
        )

        self.assertFalse(result["verified"])

    # 8. Insufficient healthy observation window rejected
    def test_08_insufficient_healthy_observation_window_rejected(self):
        first_fail = self.now - timedelta(seconds=40)
        latest_fail = self.now - timedelta(seconds=15)  # only 15 seconds elapsed

        candidate_evidence = [
            {
                "service": "frontend",
                "message": "failed to retrieve ads: DeadlineExceeded",
                "timestamp": latest_fail.isoformat(),
            }
        ]

        probe = {
            "service": "frontend",
            "path": "/product/OLJCESPC7Z",
            "http_status": 200,
            "ad_rendered": True,
            "payload_verified": True,
            "timestamp": (self.now - timedelta(seconds=5)).isoformat(),
        }

        result = evaluate_application_recovery(
            caller_service="frontend",
            target_dep="adservice",
            candidate_evidence=candidate_evidence,
            telemetry_logs=[],
            first_failure_time=first_fail,
            latest_failure_time=latest_fail,
            min_observation_window_seconds=60,
            evaluation_time=self.now,
            application_probe_evidence=probe,
        )

        self.assertFalse(result["verified"])
        self.assertIn("sustained healthy observation window (15s) is less than required threshold (60s)", result["reason"])
        self.assertIn("sufficient_observation_window", result["missing_evidence"])

    # 9. Unrelated successful frontend requests rejected
    def test_09_unrelated_successful_frontend_requests_rejected(self):
        first_fail = self.now - timedelta(minutes=5)
        latest_fail = self.now - timedelta(minutes=3)

        candidate_evidence = [
            {
                "service": "frontend",
                "message": "failed to retrieve ads: DeadlineExceeded",
                "timestamp": latest_fail.isoformat(),
            }
        ]

        # Requests succeed on /_healthz and /cart, which do NOT exercise adservice
        unrelated_logs = [
            {
                "service_name": "frontend",
                "timestamp": (self.now - timedelta(minutes=2)).isoformat(),
                "message": "request complete",
                "log_data": {"http.req.path": "/_healthz", "http.resp.status": 200},
            },
            {
                "service_name": "frontend",
                "timestamp": (self.now - timedelta(minutes=1)).isoformat(),
                "message": "request complete",
                "log_data": {"http.req.path": "/cart", "http.resp.status": 200},
            },
        ]

        result = evaluate_application_recovery(
            caller_service="frontend",
            target_dep="adservice",
            candidate_evidence=candidate_evidence,
            telemetry_logs=unrelated_logs,
            first_failure_time=first_fail,
            latest_failure_time=latest_fail,
            evaluation_time=self.now,
        )

        self.assertFalse(result["verified"])
        self.assertIn("correlated_route_coverage", result["missing_evidence"])

    # 10. Cross-incident evidence isolation
    def test_10_cross_incident_evidence_isolation(self):
        first_fail = self.now - timedelta(minutes=5)
        latest_fail = self.now - timedelta(minutes=3)

        ad_candidate_evidence = [
            {
                "service": "frontend",
                "message": "failed to retrieve ads: DeadlineExceeded",
                "timestamp": latest_fail.isoformat(),
            }
        ]

        # ProductCatalog status samples must NOT verify AdService recovery
        product_catalog_status = [
            {
                "service_name": "productcatalogservice",
                "namespace": "default",
                "desired_replicas": 1,
                "ready_replicas": 1,
                "timestamp": (self.now - timedelta(minutes=1)).isoformat(),
            }
        ]

        result = evaluate_incident_recovery(
            caller_service="frontend",
            target_dep="adservice",
            namespace="default",
            candidate_evidence=ad_candidate_evidence,
            status_samples=product_catalog_status,
            telemetry_logs=[],
            first_failure_time=first_fail,
            latest_failure_time=latest_fail,
        )

        self.assertEqual(result["recovery_state"], "not_verified")
        # Ensure ProductCatalog success did not bleed into AdService
        self.assertNotIn("productcatalogservice", result["recovery_details"])

    # 11. IncidentLifecycleService.record_recovery_verification auditable and version-guarded
    def test_11_incident_lifecycle_record_recovery_verification_auditable_and_version_guarded(self):
        now = self.now
        cand = {
            "affected_service": "frontend",
            "namespace": "default",
            "started_at": (now - timedelta(minutes=5)).isoformat(),
            "latest_event_at": (now - timedelta(minutes=3)).isoformat(),
            "root_cause": "AdService failure",
            "suspected_service": "adservice",
            "confidence": 0.60,
            "trust_score": 90,
            "trust_status": "sufficient",
            "detection_source": "telemetry_rules",
            "explanation": "AdService timeout",
            "evidence": [
                {
                    "log_id": 101,
                    "type": "log",
                    "service": "frontend",
                    "message": "failed to retrieve ads: DeadlineExceeded",
                    "timestamp": (now - timedelta(minutes=3)).isoformat(),
                }
            ],
        }

        reconciled = self.service.reconcile_candidates([cand])
        inc_id = reconciled["incidents"][0]["incident_id"]

        inc = self.service.get_incident(inc_id)
        self.assertEqual(inc["recovery_status"], "not_verified")
        self.assertEqual(inc["version"], 1)

        # Stale expected_version must be rejected
        with self.assertRaises(IncidentConflict):
            self.service.record_recovery_verification(
                incident_id=inc_id,
                expected_version=99,
                verified_at=now - timedelta(minutes=1),
                evidence={
                    "type": "application_request",
                    "source_kind": "application_request",
                    "verification_type": "application_level",
                    "message": "Storefront probe confirmed ad recovery",
                },
                idempotency_key="rec_ver_key_001_abc",
                actor="recovery_evaluator",
            )

        # Valid recovery verification succeeds and increments version
        verified = self.service.record_recovery_verification(
            incident_id=inc_id,
            expected_version=1,
            verified_at=now - timedelta(minutes=1),
            evidence={
                "type": "application_request",
                "source_kind": "application_request",
                "verification_type": "application_level",
                "message": "Storefront probe confirmed ad recovery",
            },
            idempotency_key="rec_ver_key_001_abc",
            actor="recovery_evaluator",
        )

        self.assertEqual(verified["recovery_status"], "verified")
        self.assertEqual(verified["version"], 2)
        self.assertIsNotNone(verified["recovery_verified_at"])

        # History audit event check
        history = self.service.get_history(inc_id)
        rec_events = [e for e in history if e.get("idempotency_key") == "recovery_verified:rec_ver_key_001_abc"]
        self.assertEqual(len(rec_events), 1)
        self.assertEqual(rec_events[0]["actor"], "recovery_evaluator")
        self.assertEqual(rec_events[0]["details"]["verification_type"], "application_level")

    # 12. Successful application probe ingestion verifies recovery
    def test_12_successful_probe_ingestion_verifies_recovery(self):
        now = self.now
        fail_time = now - timedelta(minutes=5)
        probe_time = now - timedelta(minutes=1)

        cand = {
            "affected_service": "frontend",
            "namespace": "default",
            "started_at": fail_time.isoformat(),
            "latest_event_at": fail_time.isoformat(),
            "root_cause": "AdService timeout",
            "suspected_service": "adservice",
            "confidence": 0.60,
            "trust_score": 90,
            "trust_status": "sufficient",
            "detection_source": "telemetry_rules",
            "explanation": "AdService timeout",
            "evidence": [
                {
                    "log_id": 201,
                    "type": "log",
                    "service": "frontend",
                    "message": "failed to retrieve ads: DeadlineExceeded",
                    "timestamp": fail_time.isoformat(),
                }
            ],
        }

        reconciled = self.service.reconcile_candidates([cand])
        inc_id = reconciled["incidents"][0]["incident_id"]

        probe_data = {
            "probe_id": "probe_test_success_001",
            "request_url": "http://frontend:80/product/OLJCESPC7Z",
            "request_path": "/product/OLJCESPC7Z",
            "caller_service": "frontend",
            "target_dependency": "adservice",
            "http_status": 200,
            "timestamp": probe_time.isoformat(),
            "content_verified": True,
            "details": "Storefront probe rendered ad markup successfully",
        }

        verified = self.service.ingest_application_probe(
            incident_id=inc_id,
            probe_data=probe_data,
            expected_version=1,
            actor="probe_runner",
            idempotency_key="probe_ingest_key_001_xyz",
            evaluation_time=now,
        )

        self.assertEqual(verified["recovery_status"], "verified")
        self.assertEqual(verified["version"], 2)
        self.assertEqual(verified["recovery_verified_at"], probe_time)

        # Audit event created
        history = self.service.get_history(inc_id)
        probe_events = [e for e in history if e.get("idempotency_key") == "recovery_probe:probe_ingest_key_001_xyz"]
        self.assertEqual(len(probe_events), 1)
        self.assertEqual(probe_events[0]["details"]["kind"], "application_probe_recovery_verification")
        self.assertEqual(probe_events[0]["details"]["probe_id"], "probe_test_success_001")

        # Evidence snapshot persisted
        evidence = self.service.get_evidence(inc_id)
        probe_ev = next(e for e in evidence if (e.get("snapshot") or {}).get("probe_id") == "probe_test_success_001")
        self.assertEqual(probe_ev["source_kind"], "service_status")
        self.assertEqual(probe_ev["snapshot"]["content_verified"], True)
        self.assertEqual(probe_ev["snapshot"]["request_path"], "/product/OLJCESPC7Z")

    # 13. Failed probe rejected (status != 200 or content_verified == False)
    def test_13_failed_probe_rejected(self):
        now = self.now
        fail_time = now - timedelta(minutes=5)
        probe_time = now - timedelta(minutes=1)

        cand = {
            "affected_service": "frontend",
            "namespace": "default",
            "started_at": fail_time.isoformat(),
            "latest_event_at": fail_time.isoformat(),
            "root_cause": "AdService timeout",
            "suspected_service": "adservice",
            "confidence": 0.60,
            "trust_score": 90,
            "trust_status": "sufficient",
            "detection_source": "telemetry_rules",
            "evidence": [
                {
                    "log_id": 202,
                    "type": "log",
                    "service": "frontend",
                    "message": "failed to retrieve ads: DeadlineExceeded",
                    "timestamp": fail_time.isoformat(),
                }
            ],
        }

        reconciled = self.service.reconcile_candidates([cand])
        inc_id = reconciled["incidents"][0]["incident_id"]

        # Case A: HTTP status 503
        bad_status_probe = {
            "probe_id": "probe_fail_status",
            "request_path": "/product/OLJCESPC7Z",
            "caller_service": "frontend",
            "target_dependency": "adservice",
            "http_status": 503,
            "timestamp": probe_time.isoformat(),
            "content_verified": True,
        }
        with self.assertRaises(ValueError) as ctx:
            self.service.ingest_application_probe(
                incident_id=inc_id,
                probe_data=bad_status_probe,
                expected_version=1,
                actor="probe_runner",
                idempotency_key="probe_fail_status_key_1",
                evaluation_time=now,
            )
        self.assertIn("http_status_not_200", str(ctx.exception))

        # Case B: content_verified False
        bad_content_probe = {
            "probe_id": "probe_fail_content",
            "request_path": "/product/OLJCESPC7Z",
            "caller_service": "frontend",
            "target_dependency": "adservice",
            "http_status": 200,
            "timestamp": probe_time.isoformat(),
            "content_verified": False,
        }
        with self.assertRaises(ValueError) as ctx:
            self.service.ingest_application_probe(
                incident_id=inc_id,
                probe_data=bad_content_probe,
                expected_version=1,
                actor="probe_runner",
                idempotency_key="probe_fail_content_key_2",
                evaluation_time=now,
            )
        self.assertIn("content_verification_failed", str(ctx.exception))

        inc = self.service.get_incident(inc_id)
        self.assertEqual(inc["recovery_status"], "not_verified")
        self.assertEqual(inc["version"], 1)

    # 14. Wrong route probe rejected
    def test_14_wrong_route_probe_rejected(self):
        now = self.now
        fail_time = now - timedelta(minutes=5)
        probe_time = now - timedelta(minutes=1)

        cand = {
            "affected_service": "frontend",
            "namespace": "default",
            "started_at": fail_time.isoformat(),
            "latest_event_at": fail_time.isoformat(),
            "root_cause": "AdService timeout",
            "suspected_service": "adservice",
            "confidence": 0.60,
            "trust_score": 90,
            "trust_status": "sufficient",
            "detection_source": "telemetry_rules",
            "evidence": [
                {
                    "log_id": 203,
                    "type": "log",
                    "service": "frontend",
                    "message": "failed to retrieve ads: DeadlineExceeded",
                    "timestamp": fail_time.isoformat(),
                }
            ],
        }

        reconciled = self.service.reconcile_candidates([cand])
        inc_id = reconciled["incidents"][0]["incident_id"]

        # Probe hits /cart or /_healthz which does not exercise adservice
        wrong_route_probe = {
            "probe_id": "probe_wrong_route",
            "request_path": "/cart",
            "caller_service": "frontend",
            "target_dependency": "adservice",
            "http_status": 200,
            "timestamp": probe_time.isoformat(),
            "content_verified": True,
        }

        with self.assertRaises(ValueError) as ctx:
            self.service.ingest_application_probe(
                incident_id=inc_id,
                probe_data=wrong_route_probe,
                expected_version=1,
                actor="probe_runner",
                idempotency_key="probe_wrong_route_key_3",
                evaluation_time=now,
            )
        self.assertIn("uncorrelated_route", str(ctx.exception))

        inc = self.service.get_incident(inc_id)
        self.assertEqual(inc["recovery_status"], "not_verified")

    # 15. Wrong dependency probe rejected
    def test_15_wrong_dependency_probe_rejected(self):
        now = self.now
        fail_time = now - timedelta(minutes=5)
        probe_time = now - timedelta(minutes=1)

        cand = {
            "affected_service": "frontend",
            "namespace": "default",
            "started_at": fail_time.isoformat(),
            "latest_event_at": fail_time.isoformat(),
            "root_cause": "AdService timeout",
            "suspected_service": "adservice",
            "confidence": 0.60,
            "trust_score": 90,
            "trust_status": "sufficient",
            "detection_source": "telemetry_rules",
            "evidence": [
                {
                    "log_id": 204,
                    "type": "log",
                    "service": "frontend",
                    "message": "failed to retrieve ads: DeadlineExceeded",
                    "timestamp": fail_time.isoformat(),
                }
            ],
        }

        reconciled = self.service.reconcile_candidates([cand])
        inc_id = reconciled["incidents"][0]["incident_id"]

        # Probe tests cartservice on an adservice incident
        cart_probe = {
            "probe_id": "probe_wrong_dep",
            "request_path": "/cart",
            "caller_service": "frontend",
            "target_dependency": "cartservice",
            "http_status": 200,
            "timestamp": probe_time.isoformat(),
            "content_verified": True,
        }

        with self.assertRaises(ValueError) as ctx:
            self.service.ingest_application_probe(
                incident_id=inc_id,
                probe_data=cart_probe,
                expected_version=1,
                actor="probe_runner",
                idempotency_key="probe_wrong_dep_key_4",
                evaluation_time=now,
            )
        self.assertIn("dependency_mismatch", str(ctx.exception))

    # 16. Stale probe rejected
    def test_16_stale_probe_rejected(self):
        now = self.now
        fail_time = now - timedelta(minutes=3)
        stale_probe_time = now - timedelta(minutes=5) # 2 minutes before the failure

        cand = {
            "affected_service": "frontend",
            "namespace": "default",
            "started_at": fail_time.isoformat(),
            "latest_event_at": fail_time.isoformat(),
            "root_cause": "AdService timeout",
            "suspected_service": "adservice",
            "confidence": 0.60,
            "trust_score": 90,
            "trust_status": "sufficient",
            "detection_source": "telemetry_rules",
            "evidence": [
                {
                    "log_id": 205,
                    "type": "log",
                    "service": "frontend",
                    "message": "failed to retrieve ads: DeadlineExceeded",
                    "timestamp": fail_time.isoformat(),
                }
            ],
        }

        reconciled = self.service.reconcile_candidates([cand])
        inc_id = reconciled["incidents"][0]["incident_id"]

        stale_probe = {
            "probe_id": "probe_stale",
            "request_path": "/product/OLJCESPC7Z",
            "caller_service": "frontend",
            "target_dependency": "adservice",
            "http_status": 200,
            "timestamp": stale_probe_time.isoformat(),
            "content_verified": True,
        }

        with self.assertRaises(ValueError) as ctx:
            self.service.ingest_application_probe(
                incident_id=inc_id,
                probe_data=stale_probe,
                expected_version=1,
                actor="probe_runner",
                idempotency_key="probe_stale_key_5",
                evaluation_time=now,
            )
        self.assertIn("stale_probe", str(ctx.exception))

    # 17. Insufficient observation window rejected
    def test_17_insufficient_observation_window_rejected(self):
        now = self.now
        fail_time = now - timedelta(seconds=20)
        premature_probe_time = now - timedelta(seconds=5) # only 15s after failure

        cand = {
            "affected_service": "frontend",
            "namespace": "default",
            "started_at": fail_time.isoformat(),
            "latest_event_at": fail_time.isoformat(),
            "root_cause": "AdService timeout",
            "suspected_service": "adservice",
            "confidence": 0.60,
            "trust_score": 90,
            "trust_status": "sufficient",
            "detection_source": "telemetry_rules",
            "evidence": [
                {
                    "log_id": 206,
                    "type": "log",
                    "service": "frontend",
                    "message": "failed to retrieve ads: DeadlineExceeded",
                    "timestamp": fail_time.isoformat(),
                }
            ],
        }

        reconciled = self.service.reconcile_candidates([cand])
        inc_id = reconciled["incidents"][0]["incident_id"]

        probe = {
            "probe_id": "probe_premature",
            "request_path": "/product/OLJCESPC7Z",
            "caller_service": "frontend",
            "target_dependency": "adservice",
            "http_status": 200,
            "timestamp": premature_probe_time.isoformat(),
            "content_verified": True,
        }

        with self.assertRaises(ValueError) as ctx:
            self.service.ingest_application_probe(
                incident_id=inc_id,
                probe_data=probe,
                expected_version=1,
                actor="probe_runner",
                idempotency_key="probe_premature_key_6",
                min_observation_window_seconds=60,
                evaluation_time=now,
            )
        self.assertIn("insufficient_observation_window", str(ctx.exception))

    # 18. Subsequent caller error invalidates probe
    def test_18_subsequent_caller_error_invalidates_probe(self):
        now = self.now
        fail_time = now - timedelta(minutes=5)
        probe_time = now - timedelta(minutes=1)
        subsequent_error_time = now - timedelta(minutes=2)

        cand = {
            "affected_service": "frontend",
            "namespace": "default",
            "started_at": fail_time.isoformat(),
            "latest_event_at": fail_time.isoformat(),
            "root_cause": "AdService timeout",
            "suspected_service": "adservice",
            "confidence": 0.60,
            "trust_score": 90,
            "trust_status": "sufficient",
            "detection_source": "telemetry_rules",
            "evidence": [
                {
                    "log_id": 207,
                    "type": "log",
                    "service": "frontend",
                    "message": "failed to retrieve ads: DeadlineExceeded",
                    "timestamp": fail_time.isoformat(),
                }
            ],
        }

        reconciled = self.service.reconcile_candidates([cand])
        inc_id = reconciled["incidents"][0]["incident_id"]

        telemetry_logs = [
            {
                "service_name": "frontend",
                "timestamp": subsequent_error_time.isoformat(),
                "message": "failed to retrieve ads: DeadlineExceeded",
            }
        ]

        probe = {
            "probe_id": "probe_with_subsequent_err",
            "request_path": "/product/OLJCESPC7Z",
            "caller_service": "frontend",
            "target_dependency": "adservice",
            "http_status": 200,
            "timestamp": probe_time.isoformat(),
            "content_verified": True,
        }

        with self.assertRaises(ValueError) as ctx:
            self.service.ingest_application_probe(
                incident_id=inc_id,
                probe_data=probe,
                expected_version=1,
                actor="probe_runner",
                idempotency_key="probe_subsequent_err_key_7",
                telemetry_logs=telemetry_logs,
                evaluation_time=now,
            )
        self.assertIn("subsequent_errors_detected", str(ctx.exception))

    # 19. Cross-incident evidence isolation
    def test_19_cross_incident_probe_evidence_isolation(self):
        now = self.now
        t_fail = now - timedelta(minutes=5)
        t_probe = now - timedelta(minutes=1)

        cand_ad = {
            "affected_service": "frontend",
            "namespace": "default",
            "started_at": t_fail.isoformat(),
            "latest_event_at": t_fail.isoformat(),
            "root_cause": "AdService timeout",
            "suspected_service": "adservice",
            "confidence": 0.60,
            "trust_score": 90,
            "trust_status": "sufficient",
            "detection_source": "telemetry_rules",
            "evidence": [{"log_id": 301, "type": "log", "service": "frontend", "message": "failed to retrieve ads: DeadlineExceeded", "timestamp": t_fail.isoformat()}],
        }

        cand_cart = {
            "affected_service": "frontend",
            "namespace": "default",
            "started_at": t_fail.isoformat(),
            "latest_event_at": t_fail.isoformat(),
            "root_cause": "CartService connection failure",
            "suspected_service": "cartservice",
            "confidence": 0.60,
            "trust_score": 90,
            "trust_status": "sufficient",
            "detection_source": "telemetry_rules",
            "evidence": [{"log_id": 302, "type": "log", "service": "frontend", "message": "failed to get cart: connection refused", "timestamp": t_fail.isoformat()}],
        }

        reconciled = self.service.reconcile_candidates([cand_ad, cand_cart])
        inc_ad_id = reconciled["incidents"][0]["incident_id"]
        inc_cart_id = reconciled["incidents"][1]["incident_id"]

        ad_probe = {
            "probe_id": "probe_ad_isolated",
            "request_path": "/product/OLJCESPC7Z",
            "caller_service": "frontend",
            "target_dependency": "adservice",
            "http_status": 200,
            "timestamp": t_probe.isoformat(),
            "content_verified": True,
        }

        # Submitting AdService probe to CartService incident must fail
        with self.assertRaises(ValueError):
            self.service.ingest_application_probe(
                incident_id=inc_cart_id,
                probe_data=ad_probe,
                expected_version=1,
                actor="probe_runner",
                idempotency_key="ad_probe_on_cart_incident",
                evaluation_time=now,
            )

        # Ingesting to AdService succeeds
        self.service.ingest_application_probe(
            incident_id=inc_ad_id,
            probe_data=ad_probe,
            expected_version=1,
            actor="probe_runner",
            idempotency_key="ad_probe_on_ad_incident",
            evaluation_time=now,
        )

        inc_ad = self.service.get_incident(inc_ad_id)
        inc_cart = self.service.get_incident(inc_cart_id)

        self.assertEqual(inc_ad["recovery_status"], "verified")
        self.assertEqual(inc_ad["version"], 2)
        # CartService incident remains completely untouched
        self.assertEqual(inc_cart["recovery_status"], "not_verified")
        self.assertEqual(inc_cart["version"], 1)

    # 20. execute_application_probe safe execution check
    def test_20_execute_application_probe_mocked(self):
        from unittest.mock import MagicMock, patch

        # Case A: Success with rendered ad content
        mock_resp = MagicMock()
        mock_resp.status = 200
        mock_resp.read.return_value = b'<html><body><div role="alert"><strong>Ad</strong> Watch for sale</div></body></html>'
        mock_resp.__enter__.return_value = mock_resp

        with patch("urllib.request.urlopen", return_value=mock_resp):
            result = execute_application_probe(
                target_dependency="adservice",
                base_url="http://frontend.mock:80",
                path="/product/OLJCESPC7Z",
            )

        self.assertEqual(result["http_status"], 200)
        self.assertTrue(result["content_verified"])
        self.assertEqual(result["target_dependency"], "adservice")
        self.assertIn("probe_", result["probe_id"])
        self.assertEqual(result["request_path"], "/product/OLJCESPC7Z")

        # Case B: Outage or 503 response
        mock_resp_err = MagicMock()
        mock_resp_err.status = 503
        mock_resp_err.read.return_value = b"<html>503 Service Unavailable</html>"
        mock_resp_err.__enter__.return_value = mock_resp_err

        with patch("urllib.request.urlopen", return_value=mock_resp_err):
            result_err = execute_application_probe(
                target_dependency="adservice",
                base_url="http://frontend.mock:80",
                path="/product/OLJCESPC7Z",
            )

        self.assertEqual(result_err["http_status"], 503)
        self.assertFalse(result_err["content_verified"])

    def test_21_cross_dependency_caller_error_does_not_invalidate_unrelated_target(self):
        now = self.now
        fail_time = now - timedelta(minutes=5)
        probe_time = now - timedelta(minutes=1)
        ad_error_time = now - timedelta(minutes=2)

        cand = {
            "affected_service": "frontend",
            "namespace": "default",
            "started_at": fail_time.isoformat(),
            "latest_event_at": fail_time.isoformat(),
            "root_cause": "RecommendationService failure",
            "suspected_service": "recommendationservice",
            "confidence": 0.60,
            "trust_score": 90,
            "trust_status": "sufficient",
            "detection_source": "telemetry_rules",
            "evidence": [
                {
                    "log_id": 401,
                    "type": "log",
                    "service": "frontend",
                    "message": "failed to get product recommendations: rpc error: code = Unavailable",
                    "timestamp": fail_time.isoformat(),
                }
            ],
        }

        reconciled = self.service.reconcile_candidates([cand])
        inc_id = reconciled["incidents"][0]["incident_id"]

        # Caller error belonging explicitly to AdService
        telemetry_logs = [
            {
                "service_name": "frontend",
                "timestamp": ad_error_time.isoformat(),
                "message": "failed to retrieve ads: failed to get ads: rpc error: code = DeadlineExceeded",
            }
        ]

        probe = {
            "probe_id": "probe_rec_isolated_from_ad",
            "request_path": "/product/OLJCESPC7Z",
            "caller_service": "frontend",
            "target_dependency": "recommendationservice",
            "http_status": 200,
            "timestamp": probe_time.isoformat(),
            "content_verified": True,
        }

        # Ingestion should succeed because AdService error must not fail RecommendationService recovery
        result = self.service.ingest_application_probe(
            incident_id=inc_id,
            probe_data=probe,
            expected_version=1,
            actor="probe_runner",
            idempotency_key="rec_isolated_from_ad_probe_key",
            telemetry_logs=telemetry_logs,
            evaluation_time=now,
        )
        self.assertEqual(result["recovery_status"], "verified")
        self.assertEqual(result["version"], 2)

    def test_22_currencyservice_application_recovery_verified(self):
        now = self.now
        fail_time = now - timedelta(minutes=5)
        probe_time = now - timedelta(minutes=1)

        cand = {
            "affected_service": "frontend",
            "namespace": "default",
            "started_at": fail_time.isoformat(),
            "latest_event_at": fail_time.isoformat(),
            "root_cause": "CurrencyService failure",
            "suspected_service": "currencyservice",
            "confidence": 0.60,
            "trust_score": 90,
            "trust_status": "sufficient",
            "detection_source": "telemetry_rules",
            "evidence": [
                {
                    "log_id": 501,
                    "type": "log",
                    "service": "frontend",
                    "message": "could not retrieve currencies: rpc error: code = Unavailable desc = connection refused",
                    "timestamp": fail_time.isoformat(),
                }
            ],
        }

        reconciled = self.service.reconcile_candidates([cand])
        inc_id = reconciled["incidents"][0]["incident_id"]

        probe = {
            "probe_id": "probe_currency_valid_01",
            "request_path": "/",
            "caller_service": "frontend",
            "target_dependency": "currencyservice",
            "http_status": 200,
            "timestamp": probe_time.isoformat(),
            "content_verified": True,
        }

        result = self.service.ingest_application_probe(
            incident_id=inc_id,
            probe_data=probe,
            expected_version=1,
            actor="probe_runner",
            idempotency_key="currency_valid_probe_key",
            telemetry_logs=[],
            evaluation_time=now,
        )
        self.assertEqual(result["recovery_status"], "verified")
        self.assertEqual(result["version"], 2)

        # Verify evidence and audit event persisted
        history = self.service.get_history(inc_id)
        probe_events = [e for e in history if e.get("idempotency_key") == "recovery_probe:currency_valid_probe_key"]
        self.assertEqual(len(probe_events), 1)
        self.assertEqual(probe_events[0]["details"]["kind"], "application_probe_recovery_verification")
        self.assertEqual(probe_events[0]["details"]["probe_id"], "probe_currency_valid_01")

        evidence = self.service.get_evidence(inc_id)
        probe_ev = next(e for e in evidence if (e.get("snapshot") or {}).get("probe_id") == "probe_currency_valid_01")
        self.assertEqual(probe_ev["service_name"], "currencyservice")
        self.assertEqual(probe_ev["snapshot"]["content_verified"], True)
        self.assertEqual(probe_ev["snapshot"]["request_path"], "/")

    def test_23_currencyservice_subsequent_error_invalidates_recovery(self):
        now = self.now
        fail_time = now - timedelta(minutes=5)
        probe_time = now - timedelta(minutes=1)
        subsequent_error_time = now - timedelta(minutes=2)

        cand = {
            "affected_service": "frontend",
            "namespace": "default",
            "started_at": fail_time.isoformat(),
            "latest_event_at": fail_time.isoformat(),
            "root_cause": "CurrencyService failure",
            "suspected_service": "currencyservice",
            "confidence": 0.60,
            "trust_score": 90,
            "trust_status": "sufficient",
            "detection_source": "telemetry_rules",
            "evidence": [
                {
                    "log_id": 502,
                    "type": "log",
                    "service": "frontend",
                    "message": "could not retrieve currencies: rpc error: code = Unavailable desc = connection refused",
                    "timestamp": fail_time.isoformat(),
                }
            ],
        }

        reconciled = self.service.reconcile_candidates([cand])
        inc_id = reconciled["incidents"][0]["incident_id"]

        telemetry_logs = [
            {
                "service_name": "frontend",
                "timestamp": subsequent_error_time.isoformat(),
                "message": "failed to convert currency: rpc error: code = DeadlineExceeded",
            }
        ]

        probe = {
            "probe_id": "probe_currency_with_err",
            "request_path": "/",
            "caller_service": "frontend",
            "target_dependency": "currencyservice",
            "http_status": 200,
            "timestamp": probe_time.isoformat(),
            "content_verified": True,
        }

        with self.assertRaises(ValueError) as ctx:
            self.service.ingest_application_probe(
                incident_id=inc_id,
                probe_data=probe,
                expected_version=1,
                actor="probe_runner",
                idempotency_key="currency_err_probe_key",
                telemetry_logs=telemetry_logs,
                evaluation_time=now,
            )
        self.assertIn("subsequent_errors_detected", str(ctx.exception))

    def test_24_currencyservice_insufficient_observation_window_rejected(self):
        now = self.now
        fail_time = now - timedelta(seconds=20)
        premature_probe_time = now - timedelta(seconds=5)

        cand = {
            "affected_service": "frontend",
            "namespace": "default",
            "started_at": fail_time.isoformat(),
            "latest_event_at": fail_time.isoformat(),
            "root_cause": "CurrencyService failure",
            "suspected_service": "currencyservice",
            "confidence": 0.60,
            "trust_score": 90,
            "trust_status": "sufficient",
            "detection_source": "telemetry_rules",
            "evidence": [
                {
                    "log_id": 503,
                    "type": "log",
                    "service": "frontend",
                    "message": "could not retrieve currencies: rpc error: code = Unavailable",
                    "timestamp": fail_time.isoformat(),
                }
            ],
        }

        reconciled = self.service.reconcile_candidates([cand])
        inc_id = reconciled["incidents"][0]["incident_id"]

        probe = {
            "probe_id": "probe_currency_premature",
            "request_path": "/",
            "caller_service": "frontend",
            "target_dependency": "currencyservice",
            "http_status": 200,
            "timestamp": premature_probe_time.isoformat(),
            "content_verified": True,
        }

        with self.assertRaises(ValueError) as ctx:
            self.service.ingest_application_probe(
                incident_id=inc_id,
                probe_data=probe,
                expected_version=1,
                actor="probe_runner",
                idempotency_key="currency_premature_probe_key",
                telemetry_logs=[],
                evaluation_time=now,
            )
        self.assertIn("insufficient_observation_window", str(ctx.exception))

    def test_25_currencyservice_infrastructure_recovery_verified(self):
        from rca_engine.recovery_evaluator import evaluate_infrastructure_recovery
        now = self.now
        fail_start = now - timedelta(minutes=4)
        fail_end = now - timedelta(minutes=2)
        restored_time = now - timedelta(minutes=1)

        status_samples = [
            {
                "service_name": "currencyservice",
                "namespace": "default",
                "desired_replicas": 1,
                "ready_replicas": 0,
                "timestamp": fail_start.isoformat(),
            },
            {
                "service_name": "currencyservice",
                "namespace": "default",
                "desired_replicas": 1,
                "ready_replicas": 0,
                "timestamp": fail_end.isoformat(),
            },
            {
                "service_name": "currencyservice",
                "namespace": "default",
                "desired_replicas": 1,
                "ready_replicas": 1,
                "timestamp": restored_time.isoformat(),
            },
        ]

        result = evaluate_infrastructure_recovery(
            target_dep="currencyservice",
            namespace="default",
            status_samples=status_samples,
            first_failure_time=fail_start,
            latest_failure_time=fail_end,
        )

        self.assertTrue(result["verified"])
        self.assertEqual(result["recovery_type"], "infrastructure")
        self.assertEqual(result["ready"], 1)
        self.assertEqual(result["desired"], 1)


if __name__ == "__main__":
    unittest.main()
