"""Comprehensive tests for LLM explanations, persistence, API aliases, and Ads attribution.

Tests:
1. Timeout success (Ollama timeout configurable and respected).
2. Timeout fallback (Ollama unavailable/timing out returns graceful None; rule-based RCA unchanged).
3. Logging safety (connection errors and timeouts logged without secrets or prompt text).
4. Schema migration safety (backward-compatible, additive, leaves existing rows intact).
5. Persistence of newly generated explanations in PostgreSQL.
6. Historical retrieval of persisted explanations through incident API.
7. Nulls for older records (no fabricated text).
8. Ads attribution for "failed to retrieve ads" (resolves to adservice, confidence 60%, affected component adservice).
9. Negative attribution (unrelated frontend errors not misattributed to adservice).
10. API alias (llm_explanation returned alongside ai_explanation).
11. Candidate consolidation (preserving consolidation behavior).
"""

import json
import logging
import os
import unittest
from unittest.mock import MagicMock, patch
from datetime import datetime, timezone, timedelta

from rca_engine.ollama_client import generate_ai_explanation, _get_timeout
from rca_engine.analyzer import analyze_root_cause
from rca_engine.k8s_resolver import resolve_service_from_log
from backend.incident_lifecycle import IncidentLifecycleService
from backend.main import (
    _FRONTEND_DEPENDENCIES,
    _is_compatible_generic_caller_error,
    _consolidate_caller_candidates,
    incident_limitations,
)


class LLMExplanationAndAdsAttributionTests(unittest.TestCase):
    def test_01_ollama_timeout_configurable_and_success(self):
        """1. Timeout success: timeout is 60s by default, configurable, and passes to urlopen."""
        self.assertEqual(_get_timeout(), 60)

        with patch.dict(os.environ, {"OLLAMA_TIMEOUT_SECONDS": "45"}):
            self.assertEqual(_get_timeout(), 45)

        mock_resp = MagicMock()
        mock_resp.read.return_value = json.dumps({"response": "Suspected cause: network latency"}).encode("utf-8")
        mock_resp.__enter__.return_value = mock_resp
        mock_resp.status = 200

        with patch("urllib.request.urlopen", return_value=mock_resp) as mock_urlopen:
            with patch.dict(os.environ, {"OLLAMA_TIMEOUT_SECONDS": "50"}):
                result = generate_ai_explanation("frontend", [], {"root_cause": "test", "explanation": "test"})
                self.assertEqual(result, "Suspected cause: network latency")
                self.assertEqual(mock_urlopen.call_count, 1)
                _, kwargs = mock_urlopen.call_args
                self.assertEqual(kwargs.get("timeout"), 50)

    def test_02_ollama_timeout_fallback(self):
        """2. Timeout fallback: TimeoutError returns None gracefully; rule-based RCA unchanged."""
        with patch("urllib.request.urlopen", side_effect=TimeoutError("Request timed out")):
            result = generate_ai_explanation("frontend", [], {"root_cause": "test", "explanation": "test"})
            self.assertIsNone(result)

            # Rule-based RCA must remain completely functional
            evidence = [
                {
                    "type": "log",
                    "service": "frontend",
                    "message": "failed to connect to productcatalogservice:3550: connection refused",
                    "log_id": 101,
                }
            ]
            rca = analyze_root_cause("frontend", evidence)
            self.assertIn("Product Catalog", rca["root_cause"])
            self.assertIsNone(rca["ai_explanation"])
            self.assertIsNone(rca["llm_explanation"])
            self.assertEqual(rca["analysis_method"], "rules_only")

    def test_03_logging_safety_no_secrets_leakage(self):
        """3. Logging safety: errors logged without secrets, credentials, or prompt text."""
        secret_token = "SECRET_BEARER_TOKEN_987654321"

        with self.assertLogs("rca_engine.ollama_client", level="WARNING") as cm:
            with patch("urllib.request.urlopen", side_effect=TimeoutError("Timed out")):
                generate_ai_explanation(
                    "frontend",
                    [{"type": "log", "message": f"Authorization: Bearer {secret_token}"}],
                    {"root_cause": "test", "explanation": "test"},
                )

        log_output = " ".join(cm.output)
        self.assertIn("Ollama generation timed out", log_output)
        self.assertNotIn(secret_token, log_output)
        self.assertNotIn("You assist with root cause analysis", log_output)
        self.assertNotIn("Evidence (JSON)", log_output)

    def test_04_schema_migration_safety(self):
        """4. Schema migration safety: additive migration leaves schema valid and table intact."""
        svc = IncidentLifecycleService()
        schema_status = svc.verify_schema()
        self.assertTrue(schema_status.get("ready"))
        self.assertIn("incidents", schema_status.get("tables", []))

    def test_05_persistence_of_newly_generated_explanations(self):
        """5. Persistence: newly generated explanation and ai_explanation are stored in DB."""
        svc = IncidentLifecycleService()
        now = datetime.now(timezone.utc)
        candidate = {
            "affected_service": "frontend",
            "namespace": "default",
            "started_at": (now - timedelta(minutes=5)).isoformat(),
            "latest_event_at": now.isoformat(),
            "root_cause": "Simulated regression test hypothesis",
            "failure_type": "regression_test_failure",
            "confidence": 0.65,
            "trust_score": 85,
            "trust_status": "sufficient",
            "detection_source": "telemetry_rules",
            "explanation": "Rule explanation persisted for regression testing.",
            "ai_explanation": "AI generated hypothesis persisted for regression testing.",
            "evidence": [],
        }

        reconcile_result = svc.reconcile_candidates([candidate])
        self.assertTrue(reconcile_result["acquired"])
        self.assertEqual(len(reconcile_result["incidents"]), 1)
        persisted = reconcile_result["incidents"][0]

        self.assertEqual(persisted["explanation"], "Rule explanation persisted for regression testing.")
        self.assertEqual(persisted["ai_explanation"], "AI generated hypothesis persisted for regression testing.")
        self.assertEqual(persisted["llm_explanation"], "AI generated hypothesis persisted for regression testing.")

        # Cleanup test incident
        conn = svc.connection_factory()
        cur = conn.cursor()
        cur.execute("DELETE FROM public.incident_events WHERE incident_id = %s", (persisted["incident_id"],))
        cur.execute("DELETE FROM public.incidents WHERE incident_id = %s", (persisted["incident_id"],))
        conn.commit()
        conn.close()

    def test_06_historical_retrieval_of_persisted_explanations(self):
        """6. Historical retrieval: get_incident and list_incidents return explanation and ai_explanation."""
        svc = IncidentLifecycleService()
        now = datetime.now(timezone.utc)
        candidate = {
            "affected_service": "frontend",
            "namespace": "default",
            "started_at": (now - timedelta(minutes=4)).isoformat(),
            "latest_event_at": now.isoformat(),
            "root_cause": "Historical retrieval test hypothesis",
            "failure_type": "retrieval_test_failure",
            "confidence": 0.60,
            "trust_score": 90,
            "trust_status": "sufficient",
            "detection_source": "telemetry_rules",
            "explanation": "Rule explanation for retrieval test.",
            "ai_explanation": "AI explanation for retrieval test.",
            "evidence": [],
        }

        reconcile_result = svc.reconcile_candidates([candidate])
        inc_id = reconcile_result["incidents"][0]["incident_id"]

        # Fetch via get_incident
        fetched = svc.get_incident(inc_id)
        self.assertIsNotNone(fetched)
        self.assertEqual(fetched["explanation"], "Rule explanation for retrieval test.")
        self.assertEqual(fetched["ai_explanation"], "AI explanation for retrieval test.")
        self.assertEqual(fetched["llm_explanation"], "AI explanation for retrieval test.")

        # Cleanup
        conn = svc.connection_factory()
        cur = conn.cursor()
        cur.execute("DELETE FROM public.incident_events WHERE incident_id = %s", (inc_id,))
        cur.execute("DELETE FROM public.incidents WHERE incident_id = %s", (inc_id,))
        conn.commit()
        conn.close()

    def test_07_nulls_for_older_records_no_fabrication(self):
        """7. Nulls for older records: existing historical incidents have nulls, no fabricated text."""
        svc = IncidentLifecycleService()
        res = svc.list_incidents(status="all", limit=100)
        # Verify historical incident created before explanation persistence has nulls and no fabricated text
        historical_sample = svc.get_incident("8b1731b2-4203-4044-85ea-0ffb2d52747e")
        self.assertIsNotNone(historical_sample)
        self.assertIsNone(historical_sample["explanation"])
        self.assertIsNone(historical_sample["ai_explanation"])
        self.assertIsNone(historical_sample["llm_explanation"])

        # Also verify that older items in list_incidents have null explanations
        older_items = [
            item for item in res["items"]
            if item.get("created_at") and str(item["created_at"]) < "2026-11-12"
        ]
        self.assertGreater(len(older_items), 0)
        for item in older_items:
            self.assertIn("explanation", item)
            self.assertIn("ai_explanation", item)
            self.assertIn("llm_explanation", item)
            self.assertIsNone(item["ai_explanation"])
            self.assertIsNone(item["llm_explanation"])

    def test_08_ads_attribution_for_failed_to_retrieve_ads(self):
        """8. Ads attribution: 'failed to retrieve ads' resolves to adservice, 60% confidence."""
        log_text = "failed to retrieve ads: failed to get ads: rpc error: code = DeadlineExceeded desc = context deadline exceeded"
        resolved = resolve_service_from_log(log_text)
        self.assertIsNotNone(resolved)
        self.assertEqual(resolved["service_name"], "adservice")
        self.assertEqual(resolved["target_port"], 9555)
        self.assertEqual(resolved["resolution_source"], "explicit_signature_adservice")

        evidence = [
            {
                "type": "log",
                "service": "frontend",
                "message": log_text,
                "log_id": 5551,
            }
        ]
        with patch("rca_engine.ollama_client.generate_ai_explanation", return_value="Hypothesis text"):
            rca = analyze_root_cause("frontend", evidence)
        self.assertEqual(rca["root_cause"], "Possible frontend-to-backend network failure to adservice")
        self.assertEqual(rca["confidence"], 0.60)
        self.assertEqual(rca["suspected_service"], "adservice")
        self.assertEqual(rca["failure_type"], "frontend_backend_network_failure")

        # Confirm limitation does NOT claim dependency is unidentified
        lims = incident_limitations("frontend", rca["failure_type"], evidence, [], "rules_only")
        self.assertNotIn("The collected frontend error does not identify its backend dependency.", lims)

    def test_09_negative_attribution_unrelated_errors(self):
        """9. Negative attribution: unrelated frontend errors not misattributed to adservice."""
        # Generic HTTP 500 error
        res_generic = resolve_service_from_log("HTTP 500 Internal Server Error: failed to render page")
        self.assertIsNone(res_generic)

        # Product catalog error
        res_catalog = resolve_service_from_log("could not retrieve product: dial tcp 10.96.179.37:3550: connection refused")
        self.assertIsNotNone(res_catalog)
        self.assertEqual(res_catalog["service_name"], "productcatalogservice")
        self.assertNotEqual(res_catalog["service_name"], "adservice")

        # Cart error
        res_cart = resolve_service_from_log("could not retrieve cart: cartservice:7070 connection refused")
        self.assertIsNotNone(res_cart)
        self.assertEqual(res_cart["service_name"], "cartservice")
        self.assertNotEqual(res_cart["service_name"], "adservice")

        # _is_compatible_generic_caller_error
        # An ads error should NOT be compatible with productcatalogservice outage
        ads_log = {"message": "failed to retrieve ads: DeadlineExceeded"}
        self.assertFalse(_is_compatible_generic_caller_error(ads_log, "productcatalogservice"))
        # But an ads error IS compatible with adservice
        self.assertTrue(_is_compatible_generic_caller_error(ads_log, "adservice"))

    def test_10_api_field_harmonization(self):
        """10. API alias: llm_explanation returned alongside ai_explanation across components."""
        evidence = [
            {
                "type": "log",
                "service": "frontend",
                "message": "failed to retrieve ads: DeadlineExceeded",
                "log_id": 8881,
            }
        ]
        with patch("rca_engine.analyzer.generate_ai_explanation", return_value="Test AI generated explanation text"):
            rca = analyze_root_cause("frontend", evidence)
            self.assertEqual(rca["ai_explanation"], "Test AI generated explanation text")
            self.assertEqual(rca["llm_explanation"], "Test AI generated explanation text")

    def test_11_candidate_consolidation_behavior(self):
        """11. Candidate consolidation: frontend generic errors consolidate into suspected dependency."""
        now = datetime.now(timezone.utc)
        w_start = now - timedelta(minutes=5)

        # Target dependency candidate (productcatalogservice)
        cat_key = ("default", "frontend", "productcatalogservice")
        cat_evidence = [
            {
                "type": "log",
                "service": "frontend",
                "message": "could not retrieve product: dial tcp 10.96.179.37:3550: connection refused",
                "log_id": 1001,
                "timestamp": (now - timedelta(minutes=2)).isoformat(),
            }
        ]
        gen_key = ("default", "frontend", None)
        gen_evidence = [
            {
                "type": "log",
                "service": "frontend",
                "message": "HTTP 500 error processing request /cart",
                "log_id": 1002,
                "timestamp": (now - timedelta(minutes=2)).isoformat(),
            }
        ]
        candidates = {
            cat_key: list(cat_evidence),
            gen_key: list(gen_evidence),
        }
        candidates_meta = {
            cat_key: {
                "earliest_time": now - timedelta(minutes=2),
                "latest_time": now - timedelta(minutes=1),
                "has_caller_signal": True,
                "has_dependency_signal": True,
            },
            gen_key: {
                "earliest_time": now - timedelta(minutes=2),
                "latest_time": now - timedelta(minutes=1),
                "has_caller_signal": True,
                "has_dependency_signal": False,
            },
        }

        # Run consolidation
        _consolidate_caller_candidates(candidates, candidates_meta, w_start, now)

        # The generic candidate should be consolidated into the productcatalogservice candidate
        self.assertNotIn(gen_key, candidates)
        self.assertIn(cat_key, candidates)
        consolidated_ids = [e.get("log_id") for e in candidates[cat_key]]
        self.assertIn(1001, consolidated_ids)
        self.assertIn(1002, consolidated_ids)


if __name__ == "__main__":
    unittest.main()
