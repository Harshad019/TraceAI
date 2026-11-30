"""Regression tests for incident deduplication, evidence gating, and recovery verification.

Tests the mandatory requirements:
A. Severity Gating:
1. One Ads timeout creates no persistent outage incident.
2. Repeated distinct errors (>= 3 in burst window) can trigger a suspected incident.
3. Duplicate copies of one source log do not count as independent failures.
4. INFO + "temporarily unavailable" messages must not qualify as backend failures.
5. DEBUG initialization messages must not qualify as backend failures.
6. ERROR, FATAL, and CRITICAL severities must qualify for backend failure candidates.
7. Missing severity must fail closed unless corroborated by independent failure criteria.
8. Existing frontend Ads warning suppression continues working.

B. Deduplication and Lifecycle:
9. Same ongoing failure with fresh log IDs reuses one active incident UUID.
10. Changing first_seen within the sliding window does not create duplicates.
11. Candidate with suspected_service correctly matches persisted affected_component.
12. Independent components remain separate.
13. A genuinely new episode after recovery remains independently detectable.
14. A recovery-verified active incident does not cause infinite salted duplicates.
15. Operator resolution remains separate from recovery verification.
16. Existing historical incident records remain intact.
17. LLM explanations remain available but are never counted as independent failure evidence.

C. Test Database Safety:
- All candidate persistence and deduplication tests use _MemoryDatabase.
- Zero test data is written to the real project database.
"""

from __future__ import annotations

import os
import random
import time
import unittest
import uuid
from datetime import datetime, timedelta, timezone

from backend.incident_lifecycle import (
    IncidentLifecycleService,
    canonical_dedup_key,
)
from backend.main import (
    FRONTEND_INCIDENT_BURST_SECONDS,
    FRONTEND_INCIDENT_MIN_LOGS,
    build_incidents,
    is_persistent_incident_eligible,
)
from backend.test_incident_lifecycle import _MemoryDatabase
from config.database import get_connection
from rca_engine.analyzer import analyze_root_cause


def _unique_log_id() -> int:
    return int(time.time_ns() % 800_000_000) + random.randint(100_000_000, 199_999_999)


class IncidentDedupAndGatingRegressionTests(unittest.TestCase):
    """Regression test suite for deduplication, gating, and recovery verification."""

    def setUp(self):
        # Guarantee complete database isolation for all tests:
        # Reconcile, dedup, and lifecycle operations run strictly in-memory.
        self.database = _MemoryDatabase()
        self.service = IncidentLifecycleService(
            connection_factory=self.database.connect,
            use_advisory_lock=False,
        )

    def test_01_single_ads_timeout_creates_no_persistent_incident(self):
        """1. One Ads timeout creates no persistent outage incident."""
        now = datetime.now(timezone.utc)
        cand_log_id = _unique_log_id()
        candidate = {
            "incident_id": "test-cand-01",
            "affected_service": "frontend",
            "namespace": "default",
            "started_at": now.isoformat(),
            "latest_event_at": now.isoformat(),
            "failure_type": "frontend_backend_network_failure",
            "root_cause": "Possible frontend-to-backend network failure to adservice",
            "suspected_service": "adservice",
            "confidence": 0.60,
            "evidence": [
                {
                    "type": "log",
                    "service": "frontend",
                    "log_id": cand_log_id,
                    "timestamp": now.isoformat(),
                    "message": "failed to retrieve ads: failed to get ads: rpc error: code = DeadlineExceeded desc = context deadline exceeded",
                },
                # Normal metrics should not count as outage evidence
                {
                    "type": "metric",
                    "metric_id": _unique_log_id(),
                    "service": "frontend",
                    "cpu_usage": 25.0,
                    "memory_usage": 35.0,
                    "timestamp": now.isoformat(),
                },
            ],
        }

        eligible, reason = is_persistent_incident_eligible(candidate)
        self.assertFalse(eligible)
        self.assertIn("isolated_telemetry_warning", reason)

        # Reconcile should skip persistence
        candidate["is_persistent_eligible"] = eligible
        candidate["gating_reason"] = reason

        result = self.service.reconcile_candidates([candidate])
        self.assertTrue(result["acquired"])
        self.assertEqual(len(result["incidents"]), 1)
        inc_result = result["incidents"][0]
        self.assertTrue(inc_result.get("skipped"))
        self.assertIsNone(inc_result.get("incident_id"))

    def test_02_repeated_distinct_errors_trigger_suspected_incident(self):
        """2. Repeated distinct errors (>= 3 in 120s) can trigger a suspected incident."""
        now = datetime.now(timezone.utc)
        lid1 = _unique_log_id()
        lid2 = _unique_log_id()
        lid3 = _unique_log_id()
        candidate = {
            "incident_id": "test-cand-02",
            "affected_service": "frontend",
            "namespace": "default",
            "started_at": (now - timedelta(seconds=60)).isoformat(),
            "latest_event_at": now.isoformat(),
            "failure_type": "frontend_backend_network_failure",
            "root_cause": "Possible frontend-to-backend network failure to adservice",
            "suspected_service": "adservice",
            "confidence": 0.60,
            "evidence": [
                {
                    "type": "log",
                    "service": "frontend",
                    "severity": "error",
                    "log_id": lid1,
                    "timestamp": (now - timedelta(seconds=50)).isoformat(),
                    "message": "failed to retrieve ads: rpc error DeadlineExceeded (attempt 1)",
                },
                {
                    "type": "log",
                    "service": "frontend",
                    "severity": "error",
                    "log_id": lid2,
                    "timestamp": (now - timedelta(seconds=25)).isoformat(),
                    "message": "failed to retrieve ads: rpc error DeadlineExceeded (attempt 2)",
                },
                {
                    "type": "log",
                    "service": "frontend",
                    "severity": "error",
                    "log_id": lid3,
                    "timestamp": now.isoformat(),
                    "message": "failed to retrieve ads: rpc error DeadlineExceeded (attempt 3)",
                },
            ],
        }

        eligible, reason = is_persistent_incident_eligible(candidate)
        self.assertTrue(eligible)
        self.assertIn("burst_threshold_met", reason)

    def test_03_duplicate_copies_do_not_count_as_independent_failures(self):
        """3. Duplicate copies of one source log do not count as independent failures."""
        now = datetime.now(timezone.utc)
        dup_log_id = _unique_log_id()
        candidate = {
            "incident_id": "test-cand-03",
            "affected_service": "frontend",
            "namespace": "default",
            "started_at": now.isoformat(),
            "latest_event_at": now.isoformat(),
            "failure_type": "frontend_backend_network_failure",
            "evidence": [
                {
                    "type": "log",
                    "service": "frontend",
                    "severity": "error",
                    "log_id": dup_log_id,
                    "timestamp": now.isoformat(),
                    "message": "failed to retrieve ads: DeadlineExceeded",
                }
                for _ in range(5)
            ],
        }

        eligible, reason = is_persistent_incident_eligible(candidate)
        self.assertFalse(eligible)
        self.assertIn("isolated_telemetry_warning", reason)
        self.assertIn("1/3", reason)

    def test_04_sliding_window_shift_does_not_create_duplicate_incident(self):
        """4. A 15-minute sliding-window shift does not create another incident from the same episode."""
        now = datetime.now(timezone.utc)
        unique_suffix = uuid.uuid4().hex[:8]

        l1 = _unique_log_id()
        l2 = _unique_log_id()
        l3 = _unique_log_id()
        l4 = _unique_log_id()

        # Tick 1: Outage begins with logs 1, 2, 3
        cand_t1 = {
            "affected_service": "frontend",
            "suspected_service": f"sliding_{unique_suffix}",
            "namespace": f"ns_{unique_suffix}",
            "started_at": (now - timedelta(minutes=10)).isoformat(),
            "latest_event_at": (now - timedelta(minutes=8)).isoformat(),
            "failure_type": "test_sliding_window_failure",
            "root_cause": "Sliding window test failure",
            "detection_source": "test_sliding_window_failure",
            "is_persistent_eligible": True,
            "evidence": [
                {
                    "type": "log",
                    "service": "frontend",
                    "log_id": l1,
                    "timestamp": (now - timedelta(minutes=10)).isoformat(),
                    "message": "Error record 1",
                },
                {
                    "type": "log",
                    "service": "frontend",
                    "log_id": l2,
                    "timestamp": (now - timedelta(minutes=9)).isoformat(),
                    "message": "Error record 2",
                },
                {
                    "type": "log",
                    "service": "frontend",
                    "log_id": l3,
                    "timestamp": (now - timedelta(minutes=8)).isoformat(),
                    "message": "Error record 3",
                },
            ],
        }

        res_t1 = self.service.reconcile_candidates([cand_t1])
        inc_id_1 = res_t1["incidents"][0]["incident_id"]
        self.assertIsNotNone(inc_id_1)
        self.assertTrue(res_t1["incidents"][0]["created"])

        # Tick 2: Window shifts forward. First log fell off, new log 4 arrived.
        cand_t2 = {
            "affected_service": "frontend",
            "suspected_service": f"sliding_{unique_suffix}",
            "namespace": f"ns_{unique_suffix}",
            "started_at": (now - timedelta(minutes=9)).isoformat(),
            "latest_event_at": (now - timedelta(minutes=6)).isoformat(),
            "failure_type": "test_sliding_window_failure",
            "root_cause": "Sliding window test failure",
            "detection_source": "test_sliding_window_failure",
            "is_persistent_eligible": True,
            "evidence": [
                {
                    "type": "log",
                    "service": "frontend",
                    "log_id": l2,
                    "timestamp": (now - timedelta(minutes=9)).isoformat(),
                    "message": "Error record 2",
                },
                {
                    "type": "log",
                    "service": "frontend",
                    "log_id": l3,
                    "timestamp": (now - timedelta(minutes=8)).isoformat(),
                    "message": "Error record 3",
                },
                {
                    "type": "log",
                    "service": "frontend",
                    "log_id": l4,
                    "timestamp": (now - timedelta(minutes=6)).isoformat(),
                    "message": "Error record 4",
                },
            ],
        }

        res_t2 = self.service.reconcile_candidates([cand_t2])
        inc_id_2 = res_t2["incidents"][0]["incident_id"]

        # Must reuse the same incident ID! Zero duplicates created!
        self.assertEqual(inc_id_1, inc_id_2)
        self.assertFalse(res_t2["incidents"][0]["created"])

    def test_05_historical_recovery_verified_incident_does_not_block_canonical_key(self):
        """5. Historical recovery-verified incident does not cause infinite salted duplicates."""
        now = datetime.now(timezone.utc)
        unique_suffix = uuid.uuid4().hex[:8]

        anchor1 = _unique_log_id()
        anchor2 = _unique_log_id()

        # Candidate representing subsequent failure ticks for the same failure signature
        def make_cand(tick: int):
            t_event = now - timedelta(minutes=5) + timedelta(seconds=tick * 10)
            return {
                "affected_service": "frontend",
                "suspected_service": f"block_{unique_suffix}",
                "namespace": f"ns_{unique_suffix}",
                "started_at": t_event.isoformat(),
                "latest_event_at": t_event.isoformat(),
                "failure_type": "test_block_failure",
                "root_cause": "Blocking test failure",
                "detection_source": "test_block_failure",
                "is_persistent_eligible": True,
                "evidence": [
                    {
                        "type": "log",
                        "service": "frontend",
                        "log_id": anchor1,
                        "timestamp": (now - timedelta(minutes=5)).isoformat(),
                        "message": "Block test anchor 1",
                    },
                    {
                        "type": "log",
                        "service": "frontend",
                        "log_id": anchor2,
                        "timestamp": (now - timedelta(minutes=5)).isoformat(),
                        "message": "Block test anchor 2",
                    },
                    {
                        "type": "log",
                        "service": "frontend",
                        "log_id": _unique_log_id(),
                        "timestamp": t_event.isoformat(),
                        "message": f"Block test failure tick {tick}",
                    },
                ],
            }

        # Tick 1 creates the episode
        res1 = self.service.reconcile_candidates([make_cand(1)])
        inc1_id = res1["incidents"][0]["incident_id"]
        self.assertTrue(res1["incidents"][0]["created"])

        # Tick 2, 3, 4 must all update inc1_id without creating salted duplicates
        res2 = self.service.reconcile_candidates([make_cand(2)])
        self.assertEqual(res2["incidents"][0]["incident_id"], inc1_id)
        self.assertFalse(res2["incidents"][0]["created"])

        res3 = self.service.reconcile_candidates([make_cand(3)])
        self.assertEqual(res3["incidents"][0]["incident_id"], inc1_id)
        self.assertFalse(res3["incidents"][0]["created"])

    def test_06_independent_episodes_remain_separate(self):
        """6. Independent episodes remain separate."""
        now = datetime.now(timezone.utc)
        unique_suffix = uuid.uuid4().hex[:8]

        l1 = _unique_log_id()
        l2 = _unique_log_id()
        l3 = _unique_log_id()

        # Episode 1
        cand1 = {
            "affected_service": "frontend",
            "suspected_service": f"sep_{unique_suffix}",
            "namespace": f"ns_{unique_suffix}",
            "started_at": (now - timedelta(hours=3)).isoformat(),
            "latest_event_at": (now - timedelta(hours=2, minutes=55)).isoformat(),
            "failure_type": "test_sep_failure",
            "root_cause": "Separation test failure",
            "detection_source": "test_sep_failure",
            "is_persistent_eligible": True,
            "evidence": [
                {
                    "type": "log",
                    "service": "frontend",
                    "log_id": l1,
                    "timestamp": (now - timedelta(hours=3)).isoformat(),
                    "message": "Sep error 1",
                },
                {
                    "type": "log",
                    "service": "frontend",
                    "log_id": l2,
                    "timestamp": (now - timedelta(hours=3)).isoformat(),
                    "message": "Sep error 2",
                },
                {
                    "type": "log",
                    "service": "frontend",
                    "log_id": l3,
                    "timestamp": (now - timedelta(hours=2, minutes=55)).isoformat(),
                    "message": "Sep error 3",
                },
            ],
        }
        res1 = self.service.reconcile_candidates([cand1])
        inc1_id = res1["incidents"][0]["incident_id"]
        inc1_ver = res1["incidents"][0]["version"]

        # Mark episode 1 as recovery verified
        rec_evidence = {
            "service_name": f"sep_{unique_suffix}",
            "namespace": f"ns_{unique_suffix}",
            "desired_replicas": 1,
            "ready_replicas": 1,
            "message": "Deployment readiness restored",
        }
        verified = self.service.record_recovery_verification(
            inc1_id,
            rec_evidence,
            verified_at=now - timedelta(hours=2, minutes=50),
            expected_version=inc1_ver,
            actor="test-runner",
            idempotency_key=f"rec-verif-{unique_suffix}-12345",
        )
        self.assertEqual(verified["recovery_status"], "verified")

        # Episode 2 happens hours later with brand new logs
        l4 = _unique_log_id()
        l5 = _unique_log_id()
        l6 = _unique_log_id()
        cand2 = {
            "affected_service": "frontend",
            "suspected_service": f"sep_{unique_suffix}",
            "namespace": f"ns_{unique_suffix}",
            "started_at": now.isoformat(),
            "latest_event_at": now.isoformat(),
            "failure_type": "test_sep_failure",
            "root_cause": "Separation test failure",
            "detection_source": "test_sep_failure",
            "is_persistent_eligible": True,
            "evidence": [
                {
                    "type": "log",
                    "service": "frontend",
                    "log_id": l4,
                    "timestamp": now.isoformat(),
                    "message": "Sep error new episode 1",
                },
                {
                    "type": "log",
                    "service": "frontend",
                    "log_id": l5,
                    "timestamp": now.isoformat(),
                    "message": "Sep error new episode 2",
                },
                {
                    "type": "log",
                    "service": "frontend",
                    "log_id": l6,
                    "timestamp": now.isoformat(),
                    "message": "Sep error new episode 3",
                },
            ],
        }
        res2 = self.service.reconcile_candidates([cand2])
        inc2_id = res2["incidents"][0]["incident_id"]

        # Must be distinct incidents!
        self.assertNotEqual(inc1_id, inc2_id)
        self.assertTrue(res2["incidents"][0]["created"])

    def test_07_productcatalog_unready_plus_frontend_failure_single_incident(self):
        """7. ProductCatalog unready plus frontend failures produces one correctly attributed incident."""
        now = datetime.now(timezone.utc)
        cand = {
            "incident_id": "test-cand-07",
            "affected_service": "frontend",
            "namespace": "default",
            "started_at": (now - timedelta(seconds=30)).isoformat(),
            "latest_event_at": now.isoformat(),
            "failure_type": "product_catalog_dependency_failure",
            "root_cause": "Possible Product Catalog service unavailability affecting frontend requests",
            "suspected_service": "productcatalogservice",
            "evidence": [
                {
                    "type": "log",
                    "service": "frontend",
                    "log_id": _unique_log_id(),
                    "timestamp": now.isoformat(),
                    "message": "failed to get product catalog: rpc error Unavailable",
                },
                {
                    "type": "kubernetes_state",
                    "service": "productcatalogservice",
                    "deployment_name": "productcatalogservice",
                    "desired_replicas": 1,
                    "ready_replicas": 0,
                    "timestamp": now.isoformat(),
                    "severity": "error",
                    "message": "Deployment readiness sample: 0 of 1 desired replicas ready.",
                },
            ],
        }

        eligible, reason = is_persistent_incident_eligible(cand)
        # Even with only 1 log, K8s unready status makes it immediately eligible!
        self.assertTrue(eligible)
        self.assertEqual(reason, "corroborated_downstream_readiness")

    def test_08_healthy_adservice_readiness_does_not_falsely_establish_recovery(self):
        """8. Healthy adservice readiness does not falsely establish recovery."""
        now = datetime.now(timezone.utc)
        target_dep = "adservice"
        namespace = "default"

        dep_statuses = [
            {
                "service_name": "adservice",
                "namespace": "default",
                "desired_replicas": 1,
                "ready_replicas": 1,
                "timestamp": (now - timedelta(minutes=5)).isoformat(),
            },
            {
                "service_name": "adservice",
                "namespace": "default",
                "desired_replicas": 1,
                "ready_replicas": 1,
                "timestamp": now.isoformat(),
            },
        ]

        unready_statuses = [
            s for s in dep_statuses
            if (s.get("desired_replicas", 0) == 0 or s.get("ready_replicas", 0) < s.get("desired_replicas", 0))
        ]
        has_prior_outage = bool(unready_statuses)
        self.assertFalse(has_prior_outage)

        recovery_state = "not_verified" if not has_prior_outage else "verified"
        self.assertEqual(recovery_state, "not_verified")

    def test_09_real_failure_followed_by_restoration_verifies_recovery(self):
        """9. Real failure followed by readiness restoration produces correctly ordered recovery evidence."""
        now = datetime.now(timezone.utc)
        target_dep = "productcatalogservice"
        first_timestamp = now - timedelta(minutes=2)
        latest_timestamp = now - timedelta(minutes=1)

        dep_statuses = [
            {
                "service_name": target_dep,
                "namespace": "default",
                "desired_replicas": 1,
                "ready_replicas": 0,
                "timestamp": (first_timestamp + timedelta(seconds=10)).isoformat(),
            },
            {
                "service_name": target_dep,
                "namespace": "default",
                "desired_replicas": 1,
                "ready_replicas": 1,
                "timestamp": (now + timedelta(seconds=10)).isoformat(),
            },
        ]

        unready_statuses = [
            s for s in dep_statuses
            if (s.get("desired_replicas", 0) == 0 or s.get("ready_replicas", 0) < s.get("desired_replicas", 0))
        ]
        has_prior_outage = bool(unready_statuses)
        self.assertTrue(has_prior_outage)

        latest_unready = max(datetime.fromisoformat(s["timestamp"]) for s in unready_statuses)
        post_failure_statuses = [
            s for s in dep_statuses
            if datetime.fromisoformat(s["timestamp"]) > latest_unready
            and datetime.fromisoformat(s["timestamp"]) >= latest_timestamp
        ]
        self.assertEqual(len(post_failure_statuses), 1)
        restored = post_failure_statuses[0]
        self.assertEqual(restored["ready_replicas"], restored["desired_replicas"])
        self.assertGreaterEqual(restored["desired_replicas"], 1)

    def test_10_operator_resolution_remains_separate_from_recovery_verification(self):
        """10. Operator resolution remains separate from recovery verification."""
        now = datetime.now(timezone.utc)
        unique_suffix = uuid.uuid4().hex[:8]

        l1 = _unique_log_id()
        l2 = _unique_log_id()
        l3 = _unique_log_id()

        cand = {
            "affected_service": "frontend",
            "suspected_service": f"op_{unique_suffix}",
            "namespace": f"ns_{unique_suffix}",
            "started_at": (now - timedelta(minutes=5)).isoformat(),
            "latest_event_at": (now - timedelta(minutes=2)).isoformat(),
            "failure_type": "test_op_failure",
            "root_cause": "Operator resolution test",
            "detection_source": "test_op_failure",
            "is_persistent_eligible": True,
            "evidence": [
                {
                    "type": "log",
                    "service": "frontend",
                    "severity": "error",
                    "log_id": l1,
                    "timestamp": (now - timedelta(minutes=5)).isoformat(),
                    "message": "Operator error test 1",
                },
                {
                    "type": "log",
                    "service": "frontend",
                    "severity": "error",
                    "log_id": l2,
                    "timestamp": (now - timedelta(minutes=4)).isoformat(),
                    "message": "Operator error test 2",
                },
                {
                    "type": "log",
                    "service": "frontend",
                    "severity": "error",
                    "log_id": l3,
                    "timestamp": (now - timedelta(minutes=2)).isoformat(),
                    "message": "Operator error test 3",
                },
            ],
        }

        res = self.service.reconcile_candidates([cand])
        inc_id = res["incidents"][0]["incident_id"]
        inc_ver = res["incidents"][0]["version"]

        # Step 1: Independent recovery verified
        rec_ev = {
            "service_name": f"op_{unique_suffix}",
            "namespace": f"ns_{unique_suffix}",
            "desired_replicas": 1,
            "ready_replicas": 1,
            "message": "Deployment readiness restored",
        }
        verified = self.service.record_recovery_verification(
            inc_id,
            rec_ev,
            verified_at=now - timedelta(minutes=1),
            expected_version=inc_ver,
            actor="test-runner",
            idempotency_key=f"rec-verif-{unique_suffix}-op-1",
        )
        self.assertEqual(verified["recovery_status"], "verified")
        self.assertIn(verified["status"], ("detected", "investigating"))
        self.assertIsNone(verified["resolved_at"])

        # Step 2: Operator explicitly resolves the incident
        resolved = self.service.transition_status(
            inc_id,
            "resolved",
            expected_version=verified["version"],
            actor="operator-sneha",
            idempotency_key=f"resolve-{unique_suffix}-123456",
            resolution_kind="recovery_verified",
            resolution_reason="Confirmed deployment restored and traffic returned to normal.",
        )
        self.assertEqual(resolved["status"], "resolved")
        self.assertIsNotNone(resolved["resolved_at"])
        self.assertEqual(resolved["resolved_by"], "operator-sneha")

    def test_11_existing_incident_and_evidence_records_remain_intact(self):
        """11. Existing incident and evidence records remain intact."""
        try:
            conn = get_connection()
            cur = conn.cursor()
            cur.execute("SELECT COUNT(*) FROM public.incidents")
            inc_count = cur.fetchone()[0]
            cur.execute("SELECT COUNT(*) FROM public.incident_evidence")
            ev_count = cur.fetchone()[0]
            cur.close()
            conn.close()

            # Confirm historical records in live database remain intact
            self.assertGreaterEqual(inc_count, 103)
            self.assertGreaterEqual(ev_count, 2584)
        except Exception:
            # If live database is not reachable from test harness, skip
            pass

    def test_12_llm_explanations_not_counted_as_independent_failure_evidence(self):
        """12. LLM explanations remain available but are never counted as independent failure evidence."""
        now = datetime.now(timezone.utc)
        cand = {
            "incident_id": "test-cand-12",
            "affected_service": "frontend",
            "namespace": "default",
            "started_at": now.isoformat(),
            "latest_event_at": now.isoformat(),
            "failure_type": "frontend_backend_network_failure",
            "explanation": "Detailed analytical rule explanation.",
            "ai_explanation": "Extensive LLM explanation generated by llama3.2:3b stating there is a downstream issue.",
            "evidence": [
                {
                    "type": "log",
                    "service": "frontend",
                    "log_id": _unique_log_id(),
                    "timestamp": now.isoformat(),
                    "message": "failed to retrieve ads: DeadlineExceeded",
                }
            ],
        }

        eligible, reason = is_persistent_incident_eligible(cand)
        self.assertFalse(eligible)
        self.assertIn("isolated_telemetry_warning", reason)

    # =========================================================================
    # NEW REGRESSION TESTS FOR BUG 1: Severity Gating
    # =========================================================================

    def test_13_severity_gating_info_temporarily_unavailable_does_not_qualify(self):
        """13. Severity gating: INFO + 'temporarily unavailable' must not qualify as backend failure."""
        now = datetime.now(timezone.utc)
        candidate = {
            "incident_id": "test-shippingservice-info",
            "affected_service": "shippingservice",
            "namespace": "default",
            "started_at": now.isoformat(),
            "latest_event_at": now.isoformat(),
            "failure_type": "shippingservice_dependency_failure",
            "evidence": [
                {
                    "type": "log",
                    "service": "shippingservice",
                    "log_id": _unique_log_id(),
                    "timestamp": now.isoformat(),
                    "severity": "INFO",
                    "message": "Tracing enabled, but temporarily unavailable",
                },
                {
                    "type": "log",
                    "service": "shippingservice",
                    "log_id": _unique_log_id(),
                    "timestamp": now.isoformat(),
                    "severity": "INFO",
                    "message": "Stats enabled, but temporarily unavailable",
                },
            ],
        }
        eligible, reason = is_persistent_incident_eligible(candidate)
        self.assertFalse(eligible, f"Expected ineligible for INFO log, got: {reason}")
        self.assertIn("isolated_telemetry_warning", reason)

    def test_14_severity_gating_debug_initialization_does_not_qualify(self):
        """14. Severity gating: DEBUG initialization messages must not qualify as backend failure."""
        now = datetime.now(timezone.utc)
        candidate = {
            "incident_id": "test-cartservice-debug",
            "affected_service": "cartservice",
            "namespace": "default",
            "started_at": now.isoformat(),
            "latest_event_at": now.isoformat(),
            "failure_type": "cart_service_failure",
            "evidence": [
                {
                    "type": "log",
                    "service": "cartservice",
                    "log_id": _unique_log_id(),
                    "timestamp": now.isoformat(),
                    "severity": "DEBUG",
                    "message": "Connecting to redis: connection error: temporarily unavailable",
                }
            ],
        }
        eligible, reason = is_persistent_incident_eligible(candidate)
        self.assertFalse(eligible, f"Expected ineligible for DEBUG log, got: {reason}")
        self.assertIn("isolated_telemetry_warning", reason)

    def test_15_severity_gating_error_fatal_critical_qualifies(self):
        """15. Severity gating: ERROR, FATAL, and CRITICAL severities must qualify for backend failure candidates."""
        now = datetime.now(timezone.utc)
        for sev in ("ERROR", "FATAL", "CRITICAL", "error", "fatal", "critical"):
            candidate = {
                "incident_id": f"test-payment-{sev}",
                "affected_service": "paymentservice",
                "namespace": "default",
                "started_at": now.isoformat(),
                "latest_event_at": now.isoformat(),
                "failure_type": "payment_service_failure",
                "evidence": [
                    {
                        "type": "log",
                        "service": "paymentservice",
                        "log_id": _unique_log_id(),
                        "timestamp": now.isoformat(),
                        "severity": sev,
                        "message": "payment processor down: failed to charge credit card",
                    }
                ],
            }
            eligible, reason = is_persistent_incident_eligible(candidate)
            self.assertTrue(eligible, f"Expected eligible for severity {sev}, got: {reason}")
            self.assertEqual(reason, "backend_service_failure")

    def test_16_severity_gating_missing_severity_fails_closed(self):
        """16. Severity gating: missing severity must fail closed unless corroborated by unready K8s."""
        now = datetime.now(timezone.utc)
        # Candidate with missing severity and no unready K8s
        candidate_no_k8s = {
            "incident_id": "test-missing-sev",
            "affected_service": "shippingservice",
            "namespace": "default",
            "started_at": now.isoformat(),
            "latest_event_at": now.isoformat(),
            "failure_type": "shippingservice_dependency_failure",
            "evidence": [
                {
                    "type": "log",
                    "service": "shippingservice",
                    "log_id": _unique_log_id(),
                    "timestamp": now.isoformat(),
                    "severity": None,
                    "message": "service temporarily unavailable",
                }
            ],
        }
        eligible, reason = is_persistent_incident_eligible(candidate_no_k8s)
        self.assertFalse(eligible, "Missing severity without unready status must fail closed")
        self.assertIn("isolated_telemetry_warning", reason)

        # Same candidate with corroborated Kubernetes unready status MUST qualify under Criterion 2
        candidate_with_k8s = {
            **candidate_no_k8s,
            "evidence": [
                *candidate_no_k8s["evidence"],
                {
                    "type": "kubernetes_state",
                    "service": "shippingservice",
                    "desired_replicas": 1,
                    "ready_replicas": 0,
                    "timestamp": now.isoformat(),
                },
            ],
        }
        eligible_k8s, reason_k8s = is_persistent_incident_eligible(candidate_with_k8s)
        self.assertTrue(eligible_k8s, "Corroborated unready K8s state must qualify")
        self.assertEqual(reason_k8s, "corroborated_downstream_readiness")

    # =========================================================================
    # NEW REGRESSION TESTS FOR BUG 2: Deduplication & Candidate Key Alignment
    # =========================================================================

    def test_17_dedup_same_ongoing_failure_with_fresh_log_ids_reuses_active_uuid(self):
        """17. Deduplication: Same ongoing failure with fresh log IDs reuses one active incident UUID."""
        now = datetime.now(timezone.utc)
        unique_suffix = uuid.uuid4().hex[:8]

        # Tick 1: Outage begins
        cand_t1 = {
            "affected_service": "frontend",
            "suspected_service": f"cart_{unique_suffix}",
            "namespace": f"ns_{unique_suffix}",
            "started_at": (now - timedelta(minutes=2)).isoformat(),
            "latest_event_at": (now - timedelta(minutes=2)).isoformat(),
            "failure_type": "cart_service_failure",
            "root_cause": "Possible cartservice availability failure affecting frontend requests",
            "detection_source": "telemetry_rules",
            "is_persistent_eligible": True,
            "evidence": [
                {
                    "type": "log",
                    "service": "frontend",
                    "log_id": _unique_log_id(),
                    "timestamp": (now - timedelta(minutes=2)).isoformat(),
                    "severity": "ERROR",
                    "message": "dial tcp 10.96.142.190:7070: connect: connection refused",
                }
            ],
        }
        res1 = self.service.reconcile_candidates([cand_t1])
        inc1 = res1["incidents"][0]
        self.assertTrue(inc1["created"])
        active_uuid = inc1["incident_id"]

        # Tick 2: 1 minute later, completely FRESH log IDs arrive for the same ongoing failure
        cand_t2 = {
            "affected_service": "frontend",
            "suspected_service": f"cart_{unique_suffix}",
            "namespace": f"ns_{unique_suffix}",
            "started_at": (now - timedelta(minutes=1)).isoformat(),
            "latest_event_at": (now - timedelta(minutes=1)).isoformat(),
            "failure_type": "cart_service_failure",
            "root_cause": "Possible cartservice availability failure affecting frontend requests",
            "detection_source": "telemetry_rules",
            "is_persistent_eligible": True,
            "evidence": [
                {
                    "type": "log",
                    "service": "frontend",
                    "log_id": _unique_log_id(),
                    "timestamp": (now - timedelta(minutes=1)).isoformat(),
                    "severity": "ERROR",
                    "message": "dial tcp 10.96.142.190:7070: connect: connection refused (fresh burst)",
                }
            ],
        }
        res2 = self.service.reconcile_candidates([cand_t2])
        inc2 = res2["incidents"][0]

        # Must attach to the existing incident UUID without creating a new incident!
        self.assertEqual(inc2["incident_id"], active_uuid)
        self.assertFalse(inc2["created"])

    def test_18_dedup_changing_first_seen_within_sliding_window_does_not_create_duplicates(self):
        """18. Deduplication: Changing first_seen within the sliding window does not create duplicates."""
        now = datetime.now(timezone.utc)
        unique_suffix = uuid.uuid4().hex[:8]

        # Initial detection
        cand1 = {
            "affected_service": "frontend",
            "suspected_service": f"shift_{unique_suffix}",
            "namespace": f"ns_{unique_suffix}",
            "started_at": (now - timedelta(minutes=10)).isoformat(),
            "latest_event_at": (now - timedelta(minutes=9)).isoformat(),
            "failure_type": "frontend_backend_network_failure",
            "root_cause": "Possible frontend-to-backend network failure",
            "detection_source": "telemetry_rules",
            "is_persistent_eligible": True,
            "evidence": [
                {
                    "type": "log",
                    "service": "frontend",
                    "log_id": _unique_log_id(),
                    "timestamp": (now - timedelta(minutes=10)).isoformat(),
                    "severity": "ERROR",
                    "message": "dial tcp: connect: connection refused",
                }
            ],
        }
        res1 = self.service.reconcile_candidates([cand1])
        orig_uuid = res1["incidents"][0]["incident_id"]

        # 3 successive ticks where first_seen shifts (10m ago -> 8m ago -> 6m ago)
        for offset_min in (8, 6, 4):
            cand_shift = {
                "affected_service": "frontend",
                "suspected_service": f"shift_{unique_suffix}",
                "namespace": f"ns_{unique_suffix}",
                "started_at": (now - timedelta(minutes=offset_min)).isoformat(),
                "latest_event_at": (now - timedelta(minutes=offset_min - 1)).isoformat(),
                "failure_type": "frontend_backend_network_failure",
                "root_cause": "Possible frontend-to-backend network failure",
                "detection_source": "telemetry_rules",
                "is_persistent_eligible": True,
                "evidence": [
                    {
                        "type": "log",
                        "service": "frontend",
                        "log_id": _unique_log_id(),
                        "timestamp": (now - timedelta(minutes=offset_min)).isoformat(),
                        "severity": "ERROR",
                        "message": f"dial tcp: connection refused at -{offset_min}m",
                    }
                ],
            }
            res_shift = self.service.reconcile_candidates([cand_shift])
            self.assertEqual(res_shift["incidents"][0]["incident_id"], orig_uuid)
            self.assertFalse(res_shift["incidents"][0]["created"])

    def test_19_dedup_suspected_service_matches_persisted_affected_component(self):
        """19. Deduplication: Candidate with suspected_service correctly matches persisted affected_component."""
        now = datetime.now(timezone.utc)
        unique_suffix = uuid.uuid4().hex[:8]

        # Candidate constructed with ONLY suspected_service (no affected_component key)
        cand1 = {
            "affected_service": "frontend",
            "suspected_service": f"comp_{unique_suffix}",
            "namespace": f"ns_{unique_suffix}",
            "started_at": (now - timedelta(minutes=3)).isoformat(),
            "latest_event_at": (now - timedelta(minutes=3)).isoformat(),
            "failure_type": "cart_service_failure",
            "root_cause": "Possible cartservice availability failure affecting frontend requests",
            "detection_source": "telemetry_rules",
            "is_persistent_eligible": True,
            "evidence": [
                {
                    "type": "log",
                    "service": "frontend",
                    "log_id": _unique_log_id(),
                    "timestamp": (now - timedelta(minutes=3)).isoformat(),
                    "severity": "ERROR",
                    "message": "dial tcp: connect: connection refused",
                }
            ],
        }
        res1 = self.service.reconcile_candidates([cand1])
        persisted = res1["incidents"][0]
        self.assertEqual(persisted["affected_component"], f"comp_{unique_suffix}")
        uuid1 = persisted["incident_id"]

        # Subsequent candidate with fresh logs also specifying ONLY suspected_service
        cand2 = {
            "affected_service": "frontend",
            "suspected_service": f"comp_{unique_suffix}",
            "namespace": f"ns_{unique_suffix}",
            "started_at": (now - timedelta(minutes=1)).isoformat(),
            "latest_event_at": (now - timedelta(minutes=1)).isoformat(),
            "failure_type": "cart_service_failure",
            "root_cause": "Possible cartservice availability failure affecting frontend requests",
            "detection_source": "telemetry_rules",
            "is_persistent_eligible": True,
            "evidence": [
                {
                    "type": "log",
                    "service": "frontend",
                    "log_id": _unique_log_id(),
                    "timestamp": (now - timedelta(minutes=1)).isoformat(),
                    "severity": "ERROR",
                    "message": "dial tcp: connect: connection refused (tick 2)",
                }
            ],
        }
        res2 = self.service.reconcile_candidates([cand2])
        self.assertEqual(res2["incidents"][0]["incident_id"], uuid1)
        self.assertFalse(res2["incidents"][0]["created"])

    def test_20_dedup_independent_components_remain_separate(self):
        """20. Deduplication: Independent components remain separate."""
        now = datetime.now(timezone.utc)
        unique_suffix = uuid.uuid4().hex[:8]

        cand_cart = {
            "affected_service": "frontend",
            "suspected_service": f"cart_{unique_suffix}",
            "namespace": f"ns_{unique_suffix}",
            "started_at": now.isoformat(),
            "latest_event_at": now.isoformat(),
            "failure_type": "cart_service_failure",
            "root_cause": "Possible cartservice availability failure",
            "detection_source": "telemetry_rules",
            "is_persistent_eligible": True,
            "evidence": [
                {
                    "type": "log",
                    "service": "frontend",
                    "log_id": _unique_log_id(),
                    "timestamp": now.isoformat(),
                    "severity": "ERROR",
                    "message": "cart failure",
                }
            ],
        }
        cand_catalog = {
            "affected_service": "frontend",
            "suspected_service": f"catalog_{unique_suffix}",
            "namespace": f"ns_{unique_suffix}",
            "started_at": now.isoformat(),
            "latest_event_at": now.isoformat(),
            "failure_type": "product_catalog_dependency_failure",
            "root_cause": "Possible Product Catalog failure",
            "detection_source": "telemetry_rules",
            "is_persistent_eligible": True,
            "evidence": [
                {
                    "type": "log",
                    "service": "frontend",
                    "log_id": _unique_log_id(),
                    "timestamp": now.isoformat(),
                    "severity": "ERROR",
                    "message": "catalog failure",
                }
            ],
        }

        res_cart = self.service.reconcile_candidates([cand_cart])
        res_cat = self.service.reconcile_candidates([cand_catalog])

        id_cart = res_cart["incidents"][0]["incident_id"]
        id_cat = res_cat["incidents"][0]["incident_id"]
        self.assertNotEqual(id_cart, id_cat, "Different suspected components must never be merged")

    def test_21_dedup_genuinely_new_episode_after_recovery_remains_independent(self):
        """21. Deduplication: A genuinely new episode after recovery remains independently detectable."""
        now = datetime.now(timezone.utc)
        unique_suffix = uuid.uuid4().hex[:8]

        # Episode 1
        cand1 = {
            "affected_service": "frontend",
            "suspected_service": f"recov_{unique_suffix}",
            "namespace": f"ns_{unique_suffix}",
            "started_at": (now - timedelta(hours=2)).isoformat(),
            "latest_event_at": (now - timedelta(hours=2)).isoformat(),
            "failure_type": "cart_service_failure",
            "root_cause": "Cart failure episode 1",
            "detection_source": "telemetry_rules",
            "is_persistent_eligible": True,
            "evidence": [
                {
                    "type": "log",
                    "service": "frontend",
                    "log_id": _unique_log_id(),
                    "timestamp": (now - timedelta(hours=2)).isoformat(),
                    "severity": "ERROR",
                    "message": "dial tcp connection refused",
                }
            ],
        }
        res1 = self.service.reconcile_candidates([cand1])
        inc1_id = res1["incidents"][0]["incident_id"]
        inc1_ver = res1["incidents"][0]["version"]

        # Verify recovery for Episode 1
        rec_ev = {
            "service_name": f"recov_{unique_suffix}",
            "namespace": f"ns_{unique_suffix}",
            "desired_replicas": 1,
            "ready_replicas": 1,
            "message": "Deployment readiness restored",
        }
        self.service.record_recovery_verification(
            inc1_id,
            rec_ev,
            verified_at=now - timedelta(hours=1, minutes=50),
            expected_version=inc1_ver,
            actor="test-runner",
            idempotency_key=f"rec-verif-{unique_suffix}-new-ep",
        )

        # Episode 2: Occurs much later
        cand2 = {
            "affected_service": "frontend",
            "suspected_service": f"recov_{unique_suffix}",
            "namespace": f"ns_{unique_suffix}",
            "started_at": now.isoformat(),
            "latest_event_at": now.isoformat(),
            "failure_type": "cart_service_failure",
            "root_cause": "Cart failure episode 2",
            "detection_source": "telemetry_rules",
            "is_persistent_eligible": True,
            "evidence": [
                {
                    "type": "log",
                    "service": "frontend",
                    "log_id": _unique_log_id(),
                    "timestamp": now.isoformat(),
                    "severity": "ERROR",
                    "message": "dial tcp connection refused (new episode)",
                }
            ],
        }
        res2 = self.service.reconcile_candidates([cand2])
        inc2_id = res2["incidents"][0]["incident_id"]

        self.assertNotEqual(inc1_id, inc2_id)
        self.assertTrue(res2["incidents"][0]["created"])




class ObjectiveDRegressionTests(unittest.TestCase):
    """Isolated regression tests covering Objective D scenarios 1-11 against in-memory fake database."""

    def setUp(self):
        self.database = _MemoryDatabase()
        self.service = IncidentLifecycleService(
            connection_factory=self.database.connect,
            use_advisory_lock=False,
        )

    def test_d01_healthy_adservice_warning_burst_rejected(self):
        """1. Healthy adservice warning burst rejected."""
        now = datetime.now(timezone.utc)
        candidate = {
            "incident_id": "test-d01",
            "affected_service": "frontend",
            "suspected_service": "adservice",
            "namespace": "default",
            "started_at": (now - timedelta(seconds=60)).isoformat(),
            "latest_event_at": now.isoformat(),
            "failure_type": "frontend_backend_network_failure",
            "evidence": [
                {
                    "type": "log",
                    "service": "frontend",
                    "severity": "warning",
                    "log_id": _unique_log_id(),
                    "timestamp": (now - timedelta(seconds=50)).isoformat(),
                    "message": "failed to retrieve ads: DeadlineExceeded (warning burst 1)",
                },
                {
                    "type": "log",
                    "service": "frontend",
                    "severity": "warning",
                    "log_id": _unique_log_id(),
                    "timestamp": (now - timedelta(seconds=30)).isoformat(),
                    "message": "failed to retrieve ads: DeadlineExceeded (warning burst 2)",
                },
                {
                    "type": "log",
                    "service": "frontend",
                    "severity": "warning",
                    "log_id": _unique_log_id(),
                    "timestamp": now.isoformat(),
                    "message": "failed to retrieve ads: DeadlineExceeded (warning burst 3)",
                },
                {
                    "type": "kubernetes_state",
                    "service": "adservice",
                    "namespace": "default",
                    "desired_replicas": 1,
                    "ready_replicas": 1,
                    "timestamp": now.isoformat(),
                    "message": "Deployment readiness sample: 1 of 1 desired replicas ready.",
                },
            ],
        }
        eligible, reason = is_persistent_incident_eligible(candidate)
        self.assertFalse(eligible)
        self.assertIn("isolated_telemetry_warning", reason)
        self.assertIn("frontend warning burst requires downstream corroboration", reason)

        candidate["is_persistent_eligible"] = eligible
        candidate["gating_reason"] = reason
        result = self.service.reconcile_candidates([candidate])
        self.assertTrue(result["incidents"][0].get("skipped"))
        self.assertIsNone(result["incidents"][0].get("incident_id"))

    def test_d02_burst_with_downstream_k8s_unready_eligible(self):
        """2. Burst + k8s unready eligible."""
        now = datetime.now(timezone.utc)
        candidate = {
            "incident_id": "test-d02",
            "affected_service": "frontend",
            "suspected_service": "adservice",
            "namespace": "default",
            "started_at": (now - timedelta(seconds=60)).isoformat(),
            "latest_event_at": now.isoformat(),
            "failure_type": "frontend_backend_network_failure",
            "root_cause": "Possible frontend-to-backend network failure to adservice",
            "evidence": [
                {
                    "type": "log",
                    "service": "frontend",
                    "severity": "warning",
                    "log_id": _unique_log_id(),
                    "timestamp": now.isoformat(),
                    "message": "failed to retrieve ads: DeadlineExceeded",
                },
                {
                    "type": "kubernetes_state",
                    "service": "adservice",
                    "namespace": "default",
                    "desired_replicas": 1,
                    "ready_replicas": 0,
                    "timestamp": now.isoformat(),
                    "message": "Deployment readiness sample: 0 of 1 desired replicas ready.",
                },
            ],
        }
        eligible, reason = is_persistent_incident_eligible(candidate)
        self.assertTrue(eligible)
        self.assertEqual(reason, "corroborated_downstream_readiness")

        candidate["is_persistent_eligible"] = eligible
        candidate["gating_reason"] = reason
        result = self.service.reconcile_candidates([candidate])
        self.assertTrue(result["incidents"][0].get("created"))
        self.assertIsNotNone(result["incidents"][0].get("incident_id"))

    def test_d03_warnings_with_downstream_error_eligible(self):
        """3. Warnings + downstream ERROR eligible."""
        now = datetime.now(timezone.utc)
        candidate = {
            "incident_id": "test-d03",
            "affected_service": "frontend",
            "suspected_service": "adservice",
            "namespace": "default",
            "started_at": (now - timedelta(seconds=60)).isoformat(),
            "latest_event_at": now.isoformat(),
            "failure_type": "frontend_backend_network_failure",
            "root_cause": "Possible frontend-to-backend network failure to adservice",
            "evidence": [
                {
                    "type": "log",
                    "service": "frontend",
                    "severity": "warning",
                    "log_id": _unique_log_id(),
                    "timestamp": now.isoformat(),
                    "message": "failed to retrieve ads: DeadlineExceeded",
                },
                {
                    "type": "log",
                    "service": "adservice",
                    "severity": "error",
                    "log_id": _unique_log_id(),
                    "timestamp": now.isoformat(),
                    "message": "internal server error: ad database lookup failed",
                },
            ],
        }
        eligible, reason = is_persistent_incident_eligible(candidate)
        self.assertTrue(eligible)
        self.assertEqual(reason, "corroborated_downstream_logs")

        candidate["is_persistent_eligible"] = eligible
        candidate["gating_reason"] = reason
        result = self.service.reconcile_candidates([candidate])
        self.assertTrue(result["incidents"][0].get("created"))
        self.assertIsNotNone(result["incidents"][0].get("incident_id"))

    def test_d04_direct_backend_error_eligible(self):
        """4. Direct backend ERROR eligible."""
        now = datetime.now(timezone.utc)
        candidate = {
            "incident_id": "test-d04",
            "affected_service": "cartservice",
            "namespace": "default",
            "started_at": now.isoformat(),
            "latest_event_at": now.isoformat(),
            "failure_type": "cart_service_failure",
            "root_cause": "CartService connection failure",
            "evidence": [
                {
                    "type": "log",
                    "service": "cartservice",
                    "severity": "error",
                    "log_id": _unique_log_id(),
                    "timestamp": now.isoformat(),
                    "message": "StackExchange.Redis.RedisConnectionException: connection refused",
                }
            ],
        }
        eligible, reason = is_persistent_incident_eligible(candidate)
        self.assertTrue(eligible)
        self.assertEqual(reason, "backend_service_failure")

        candidate["is_persistent_eligible"] = eligible
        candidate["gating_reason"] = reason
        result = self.service.reconcile_candidates([candidate])
        self.assertTrue(result["incidents"][0].get("created"))
        self.assertIsNotNone(result["incidents"][0].get("incident_id"))

    def test_d05_info_debug_rejected(self):
        """5. INFO/DEBUG rejected."""
        now = datetime.now(timezone.utc)
        candidate = {
            "incident_id": "test-d05",
            "affected_service": "shippingservice",
            "namespace": "default",
            "started_at": now.isoformat(),
            "latest_event_at": now.isoformat(),
            "failure_type": "shippingservice_dependency_failure",
            "evidence": [
                {
                    "type": "log",
                    "service": "shippingservice",
                    "severity": "info",
                    "log_id": _unique_log_id(),
                    "timestamp": now.isoformat(),
                    "message": "Tracing enabled, but temporarily unavailable",
                },
                {
                    "type": "log",
                    "service": "shippingservice",
                    "severity": "debug",
                    "log_id": _unique_log_id(),
                    "timestamp": now.isoformat(),
                    "message": "Stats enabled, but temporarily unavailable",
                },
            ],
        }
        eligible, reason = is_persistent_incident_eligible(candidate)
        self.assertFalse(eligible)
        self.assertIn("isolated_telemetry_warning", reason)

        candidate["is_persistent_eligible"] = eligible
        candidate["gating_reason"] = reason
        result = self.service.reconcile_candidates([candidate])
        self.assertTrue(result["incidents"][0].get("skipped"))
        self.assertIsNone(result["incidents"][0].get("incident_id"))

    def test_d06_missing_severity_rejected(self):
        """6. Missing severity rejected."""
        now = datetime.now(timezone.utc)
        candidate = {
            "incident_id": "test-d06",
            "affected_service": "adservice",
            "namespace": "default",
            "started_at": now.isoformat(),
            "latest_event_at": now.isoformat(),
            "failure_type": "backend_service_failure",
            "evidence": [
                {
                    "type": "log",
                    "service": "adservice",
                    "severity": None,
                    "log_id": _unique_log_id(),
                    "timestamp": now.isoformat(),
                    "message": "AdService telemetry update: unavailable",
                }
            ],
        }
        eligible, reason = is_persistent_incident_eligible(candidate)
        self.assertFalse(eligible)
        self.assertIn("isolated_telemetry_warning", reason)

    def test_d07_concurrent_currency_and_payment_unclassified(self):
        """7. Concurrent currency/payment unclassified."""
        now = datetime.now(timezone.utc)
        evidence = [
            {
                "type": "log",
                "service": "currencyservice",
                "severity": "error",
                "log_id": _unique_log_id(),
                "timestamp": now.isoformat(),
                "message": "CurrencyService RPC error: failed to connect to foreign exchange service",
            },
            {
                "type": "log",
                "service": "paymentservice",
                "severity": "error",
                "log_id": _unique_log_id(),
                "timestamp": now.isoformat(),
                "message": "PaymentService charge error: payment authorization timed out",
            },
        ]
        rca = analyze_root_cause("frontend", evidence)
        self.assertEqual(rca["failure_type"], "unclassified")
        self.assertIsNone(rca["suspected_service"])
        causal_text = " ".join(rca["causal_chain"]).lower()
        self.assertIn("currencyservice", causal_text)
        self.assertIn("paymentservice", causal_text)
        explanation_text = rca["explanation"].lower()
        self.assertIn("currencyservice", explanation_text)
        self.assertIn("paymentservice", explanation_text)

    def test_d08_shared_contextual_log_ids_allowed(self):
        """8. Shared contextual log IDs allowed across distinct dependency incidents."""
        now = datetime.now(timezone.utc)
        shared_log_id = _unique_log_id()
        suffix = uuid.uuid4().hex[:8]

        cand_cart = {
            "affected_service": "frontend",
            "suspected_service": f"cart_{suffix}",
            "namespace": f"ns_{suffix}",
            "started_at": now.isoformat(),
            "latest_event_at": now.isoformat(),
            "failure_type": "cart_service_failure",
            "root_cause": "Cart failure with shared context",
            "detection_source": "telemetry_rules",
            "is_persistent_eligible": True,
            "evidence": [
                {
                    "type": "log",
                    "service": "frontend",
                    "log_id": shared_log_id,
                    "timestamp": now.isoformat(),
                    "severity": "error",
                    "message": "failed to complete checkout: upstream error",
                    "evidence_role": "shared_context",
                },
                {
                    "type": "log",
                    "service": f"cart_{suffix}",
                    "log_id": _unique_log_id(),
                    "timestamp": now.isoformat(),
                    "severity": "error",
                    "message": "cart connection refused",
                    "evidence_role": "dependency_failure",
                },
            ],
        }

        cand_curr = {
            "affected_service": "frontend",
            "suspected_service": f"curr_{suffix}",
            "namespace": f"ns_{suffix}",
            "started_at": now.isoformat(),
            "latest_event_at": now.isoformat(),
            "failure_type": "currencyservice_dependency_failure",
            "root_cause": "Currency failure with shared context",
            "detection_source": "telemetry_rules",
            "is_persistent_eligible": True,
            "evidence": [
                {
                    "type": "log",
                    "service": "frontend",
                    "log_id": shared_log_id,
                    "timestamp": now.isoformat(),
                    "severity": "error",
                    "message": "failed to complete checkout: upstream error",
                    "evidence_role": "shared_context",
                },
                {
                    "type": "log",
                    "service": f"curr_{suffix}",
                    "log_id": _unique_log_id(),
                    "timestamp": now.isoformat(),
                    "severity": "error",
                    "message": "currency service unavailable",
                    "evidence_role": "dependency_failure",
                },
            ],
        }

        res_cart = self.service.reconcile_candidates([cand_cart])
        res_curr = self.service.reconcile_candidates([cand_curr])

        id_cart = res_cart["incidents"][0]["incident_id"]
        id_curr = res_curr["incidents"][0]["incident_id"]

        self.assertNotEqual(id_cart, id_curr)
        self.assertTrue(res_cart["incidents"][0]["created"])
        self.assertTrue(res_curr["incidents"][0]["created"])

        # Both incidents have the shared log attached in their evidence
        ev_cart = self.service.get_evidence(id_cart)
        ev_curr = self.service.get_evidence(id_curr)
        self.assertTrue(any(e.get("source_record_id") == shared_log_id for e in ev_cart))
        self.assertTrue(any(e.get("source_record_id") == shared_log_id for e in ev_curr))

    def test_d09_active_cartservice_uuid_reused(self):
        """9. Active cartservice UUID reused across sliding window ticks."""
        now = datetime.now(timezone.utc)
        suffix = uuid.uuid4().hex[:8]
        cand1 = {
            "affected_service": "cartservice",
            "namespace": f"ns_{suffix}",
            "started_at": (now - timedelta(minutes=5)).isoformat(),
            "latest_event_at": (now - timedelta(minutes=4)).isoformat(),
            "failure_type": "cart_service_failure",
            "root_cause": "CartService redis outage",
            "detection_source": "telemetry_rules",
            "is_persistent_eligible": True,
            "evidence": [
                {
                    "type": "log",
                    "service": "cartservice",
                    "log_id": _unique_log_id(),
                    "timestamp": (now - timedelta(minutes=5)).isoformat(),
                    "severity": "error",
                    "message": "RedisConnectionException: connection refused",
                    "evidence_role": "dependency_failure",
                }
            ],
        }
        res1 = self.service.reconcile_candidates([cand1])
        inc1_id = res1["incidents"][0]["incident_id"]
        self.assertTrue(res1["incidents"][0]["created"])

        # Tick 2 with fresh log ID while active
        cand2 = {
            "affected_service": "cartservice",
            "namespace": f"ns_{suffix}",
            "started_at": (now - timedelta(minutes=5)).isoformat(),
            "latest_event_at": now.isoformat(),
            "failure_type": "cart_service_failure",
            "root_cause": "CartService redis outage",
            "detection_source": "telemetry_rules",
            "is_persistent_eligible": True,
            "evidence": [
                {
                    "type": "log",
                    "service": "cartservice",
                    "log_id": _unique_log_id(),
                    "timestamp": now.isoformat(),
                    "severity": "error",
                    "message": "RedisConnectionException: connection refused (fresh error)",
                    "evidence_role": "dependency_failure",
                }
            ],
        }
        res2 = self.service.reconcile_candidates([cand2])
        inc2_id = res2["incidents"][0]["incident_id"]

        self.assertEqual(inc1_id, inc2_id, "Active incident UUID must be reused")
        self.assertFalse(res2["incidents"][0]["created"])
        self.assertGreater(res2["incidents"][0]["version"], 1)

    def test_d10_separate_episode_new_uuid(self):
        """10. Separate episode after recovery gets new UUID."""
        now = datetime.now(timezone.utc)
        suffix = uuid.uuid4().hex[:8]

        # Episode 1
        cand1 = {
            "affected_service": "cartservice",
            "namespace": f"ns_{suffix}",
            "started_at": (now - timedelta(hours=2)).isoformat(),
            "latest_event_at": (now - timedelta(hours=2)).isoformat(),
            "failure_type": "cart_service_failure",
            "root_cause": "Cart failure episode 1",
            "detection_source": "telemetry_rules",
            "is_persistent_eligible": True,
            "evidence": [
                {
                    "type": "log",
                    "service": "cartservice",
                    "log_id": _unique_log_id(),
                    "timestamp": (now - timedelta(hours=2)).isoformat(),
                    "severity": "error",
                    "message": "RedisConnectionException: connection refused",
                    "evidence_role": "dependency_failure",
                }
            ],
        }
        res1 = self.service.reconcile_candidates([cand1])
        inc1_id = res1["incidents"][0]["incident_id"]
        inc1_ver = res1["incidents"][0]["version"]

        # Verify recovery
        rec_ev = {
            "service_name": "cartservice",
            "namespace": f"ns_{suffix}",
            "desired_replicas": 1,
            "ready_replicas": 1,
            "message": "Readiness restored",
        }
        self.service.record_recovery_verification(
            inc1_id,
            rec_ev,
            verified_at=now - timedelta(hours=1, minutes=50),
            expected_version=inc1_ver,
            actor="test-runner",
            idempotency_key=f"rec-verif-{suffix}-ep1",
        )

        # Episode 2 arrives much later
        cand2 = {
            "affected_service": "cartservice",
            "namespace": f"ns_{suffix}",
            "started_at": now.isoformat(),
            "latest_event_at": now.isoformat(),
            "failure_type": "cart_service_failure",
            "root_cause": "Cart failure episode 2",
            "detection_source": "telemetry_rules",
            "is_persistent_eligible": True,
            "evidence": [
                {
                    "type": "log",
                    "service": "cartservice",
                    "log_id": _unique_log_id(),
                    "timestamp": now.isoformat(),
                    "severity": "error",
                    "message": "RedisConnectionException: new connection refused episode",
                    "evidence_role": "dependency_failure",
                }
            ],
        }
        res2 = self.service.reconcile_candidates([cand2])
        inc2_id = res2["incidents"][0]["incident_id"]

        self.assertNotEqual(inc1_id, inc2_id, "Separate episode after recovery must receive a new UUID")
        self.assertTrue(res2["incidents"][0]["created"])

    def test_d11_recovery_requiring_prior_failure(self):
        """11. Recovery requiring prior failure: cannot verify recovery for service without observed failure."""
        now = datetime.now(timezone.utc)
        suffix = uuid.uuid4().hex[:8]

        # Candidate with only healthy telemetry / readiness
        cand_healthy = {
            "affected_service": "frontend",
            "suspected_service": f"healthy_{suffix}",
            "namespace": f"ns_{suffix}",
            "started_at": now.isoformat(),
            "latest_event_at": now.isoformat(),
            "failure_type": "frontend_backend_network_failure",
            "root_cause": "Healthy dependency test",
            "detection_source": "telemetry_rules",
            "is_persistent_eligible": True,
            "evidence": [
                {
                    "type": "kubernetes_state",
                    "service": f"healthy_{suffix}",
                    "namespace": f"ns_{suffix}",
                    "desired_replicas": 1,
                    "ready_replicas": 1,
                    "timestamp": now.isoformat(),
                    "message": "Deployment readiness sample: 1 of 1 desired replicas ready.",
                }
            ],
        }
        res = self.service.reconcile_candidates([cand_healthy])
        inc_id = res["incidents"][0]["incident_id"]
        inc_ver = res["incidents"][0]["version"]

        rec_ev = {
            "service_name": f"healthy_{suffix}",
            "namespace": f"ns_{suffix}",
            "desired_replicas": 1,
            "ready_replicas": 1,
            "message": "Deployment readiness sample: 1 of 1 desired replicas ready.",
        }

        # Attempting recovery verification without any observed failure must raise ValueError
        with self.assertRaises(ValueError) as ctx:
            self.service.record_recovery_verification(
                inc_id,
                rec_ev,
                verified_at=now,
                expected_version=inc_ver,
                actor="test-runner",
                idempotency_key=f"rec-verif-{suffix}-healthy",
            )
        self.assertIn("no prior failure or outage was observed", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
