import asyncio
import copy
import json
import logging
import os
import unittest
from datetime import datetime, timezone
from unittest.mock import MagicMock, patch
import uuid

from backend.incident_lifecycle import IncidentConflict, IncidentLifecycleService
from rca_engine.analyzer import analyze_root_cause
from rca_engine.llm_worker import LLMExplanationWorker, get_llm_worker
from rca_engine.ollama_client import (
    generate_ai_explanation,
    generate_structured_ai_explanation,
    _execute_ollama_request,
)
from backend.test_incident_lifecycle import _MemoryDatabase


class AsyncLLMWorkerTests(unittest.TestCase):
    def setUp(self):
        self.db = _MemoryDatabase()
        self.service = IncidentLifecycleService(
            connection_factory=self.db.connect,
            use_advisory_lock=False,
        )
        self.worker = LLMExplanationWorker(
            incident_service=self.service,
            max_queue_size=10,
            inference_timeout=5,
        )

    def _create_incident(self, candidate, now):
        conn = self.service.connection_factory()
        try:
            rec = self.service._upsert_candidate(conn.cursor(), candidate, now)
            conn.commit()
            return rec
        finally:
            conn.close()

    def tearDown(self):
        if self.worker._worker_task and not self.worker._worker_task.done():
            self.worker._worker_task.cancel()

    # 1. /incidents returns promptly even while Ollama is generating
    def test_01_incidents_returns_promptly_without_blocking(self):
        evidence = [
            {
                "type": "log",
                "service": "frontend",
                "message": "failed to connect to cartservice:3550: connection refused",
                "log_id": 101,
            }
        ]
        # analyze_root_cause must return immediately without waiting for Ollama
        start_time = datetime.now()
        rca = analyze_root_cause("frontend", evidence)
        elapsed = (datetime.now() - start_time).total_seconds()

        self.assertLess(elapsed, 0.5)
        self.assertEqual(rca["analysis_method"], "rules_only")
        self.assertIsNone(rca["ai_explanation"])
        self.assertIn("cartservice", rca["root_cause"].lower())

    # 2. Rule-based RCA remains available immediately
    def test_02_rule_based_rca_available_immediately(self):
        evidence = [
            {
                "type": "log",
                "service": "frontend",
                "message": "rpc error: code = Unavailable desc = connection refused",
                "log_id": 201,
            }
        ]
        rca = analyze_root_cause("frontend", evidence)
        self.assertIsNotNone(rca["root_cause"])
        self.assertIsNotNone(rca["confidence"])
        self.assertIsNotNone(rca["explanation"])
        self.assertIsNotNone(rca["causal_chain"])
        self.assertEqual(rca["analysis_method"], "rules_only")

    # 3. Background generation completes and stores a genuine LLM response
    def test_03_background_generation_completes_and_stores_genuine_llm(self):
        async def _run():
            inc_id = uuid.uuid4()
            now = datetime.now(timezone.utc)
            candidate = {
                "affected_service": "frontend",
                "namespace": "default",
                "started_at": now.isoformat(),
                "latest_event_at": now.isoformat(),
                "root_cause": "CartService connection failure",
                "failure_type": "cart_service_failure",
                "suspected_service": "cartservice",
                "confidence": 0.60,
                "trust_score": 93,
                "trust_status": "sufficient",
                "detection_source": "telemetry_rules",
                "explanation": "Rule finding for cart failure",
                "evidence": [{"type": "log", "log_id": 101, "timestamp": now.isoformat(), "message": "connection refused"}],
            }
            rec = self._create_incident(candidate, now)
            inc_id = rec["incident_id"]
            self.assertEqual(rec["version"], 1)

            llm_text = "Suspected cause is cartservice unavailability based on connection refused log signatures."
            self.worker.generator_fn = lambda item, timeout_seconds=90: llm_text

            enqueued = self.worker.enqueue({
                "incident_id": inc_id,
                "version": 1,
                "affected_service": "frontend",
                "suspected_service": "cartservice",
                "namespace": "default",
                "root_cause_hypothesis": "CartService connection failure",
                "explanation": "Rule finding for cart failure",
                "confidence": 0.60,
                "trust_score": 93,
                "evidence": [{"type": "log", "log_id": 101, "timestamp": now.isoformat(), "message": "connection refused"}],
            })
            self.assertTrue(enqueued)

            item = await self.worker.queue.get()
            await self.worker._process_item(item)
            self.worker.queue.task_done()

            updated = self.service.get_incident(inc_id)
            self.assertEqual(updated["ai_explanation"], llm_text)
            self.assertEqual(updated["analysis_method"], "rules+ollama")
            self.assertEqual(updated["ai_explanation_status"], "completed")
            self.assertEqual(updated["version"], 2)

        asyncio.run(_run())

    # 4. Duplicate reconciliation cycles do not enqueue duplicate generation
    def test_04_duplicate_reconciliation_cycles_do_not_re_enqueue(self):
        inc_id = uuid.uuid4()
        task_item = {
            "incident_id": inc_id,
            "version": 1,
            "affected_service": "frontend",
            "namespace": "default",
        }
        # First enqueue succeeds
        self.assertTrue(self.worker.enqueue(task_item))
        self.assertEqual(self.worker.queue.qsize(), 1)

        # Second enqueue while in flight is rejected
        self.assertFalse(self.worker.enqueue(task_item))
        self.assertEqual(self.worker.queue.qsize(), 1)

        # Mark completed/failed for this version
        self.worker._in_flight.discard(inc_id)
        self.worker._completed_or_failed_keys.add(f"{inc_id}:1")

        # Future enqueue for same version is rejected
        self.assertFalse(self.worker.enqueue(task_item))
        self.assertEqual(self.worker.queue.qsize(), 1)

    # 5. Stale worker results cannot overwrite newer incident versions
    def test_05_stale_worker_results_cannot_overwrite_newer_versions(self):
        inc_id = uuid.uuid4()
        now = datetime.now(timezone.utc)
        candidate = {
            "incident_id": inc_id,
            "affected_service": "frontend",
            "namespace": "default",
            "started_at": now.isoformat(),
            "latest_event_at": now.isoformat(),
            "root_cause": "CartService failure",
            "confidence": 0.60,
            "trust_score": 90,
            "trust_status": "sufficient",
            "detection_source": "telemetry_rules",
            "evidence": [],
        }
        rec = self._create_incident(candidate, now)
        inc_id = rec["incident_id"]

        # Advance incident version to 2 via transition_status
        self.service.transition_status(
            incident_id=inc_id,
            target_status="investigating",
            expected_version=1,
            actor="operator@example.com",
            idempotency_key="transition-key-12345",
        )

        # Attempting to update with stale version 1 must raise IncidentConflict
        with self.assertRaises(IncidentConflict):
            self.service.update_ai_explanation(
                incident_id=inc_id,
                ai_explanation="Stale explanation from v1",
                expected_version=1,
            )

    # 6. Failed or timed-out LLM task does not break incident detection or API
    def test_06_failed_or_timed_out_llm_task_handled_cleanly(self):
        async def _run():
            now = datetime.now(timezone.utc)
            candidate = {
                "affected_service": "frontend",
                "namespace": "default",
                "started_at": now.isoformat(),
                "latest_event_at": now.isoformat(),
                "root_cause": "CartService failure",
                "confidence": 0.60,
                "trust_score": 90,
                "trust_status": "sufficient",
                "detection_source": "telemetry_rules",
                "evidence": [],
            }
            rec = self._create_incident(candidate, now)
            inc_id = rec["incident_id"]

            def _fail(item, timeout_seconds=90):
                raise TimeoutError("Ollama timed out")
            self.worker.generator_fn = _fail

            self.worker.enqueue({
                "incident_id": inc_id,
                "version": 1,
                "affected_service": "frontend",
                "namespace": "default",
            })
            item = await self.worker.queue.get()
            # Must not raise an unhandled exception
            await self.worker._process_item(item)
            self.worker.queue.task_done()

            # Status updated to failed
            updated = self.service.get_incident(inc_id)
            self.assertEqual(updated["ai_explanation_status"], "failed")
            self.assertIsNone(updated["ai_explanation"])
            self.assertEqual(updated["analysis_method"], "rules_only")

        asyncio.run(_run())

    # 7. Incident evidence, confidence and trust remain unchanged
    def test_07_evidence_confidence_and_trust_remain_unchanged(self):
        now = datetime.now(timezone.utc)
        candidate = {
            "affected_service": "frontend",
            "namespace": "default",
            "started_at": now.isoformat(),
            "latest_event_at": now.isoformat(),
            "root_cause": "CartService connection failure",
            "confidence": 0.60,
            "trust_score": 93,
            "trust_status": "sufficient",
            "detection_source": "telemetry_rules",
            "evidence": [],
        }
        rec = self._create_incident(candidate, now)
        inc_id = rec["incident_id"]

        # Update explanation
        self.service.update_ai_explanation(
            incident_id=inc_id,
            ai_explanation="Genuine LLM narrative",
            expected_version=1,
        )

        row = self.service.get_incident(inc_id)
        self.assertEqual(float(row["confidence"]), 0.60)
        self.assertEqual(row["trust_score"], 93)
        self.assertEqual(row["trust_status"], "sufficient")
        self.assertEqual(row["root_cause_hypothesis"], "CartService connection failure")

    # 8. Logging safety: no sensitive data leakage
    def test_08_logging_safety_no_sensitive_leakage(self):
        secret = "BEARER_AUTH_TOKEN_XYZ12345"
        with self.assertLogs("rca_engine.ollama_client", level="WARNING") as cm:
            with patch("urllib.request.urlopen", side_effect=TimeoutError()):
                _execute_ollama_request(f"Prompt with {secret}", "frontend", timeout_seconds=1)

        logs = " ".join(cm.output)
        self.assertNotIn(secret, logs)
        self.assertIn("timed out", logs)

    # 9. Structured prompt generation adheres to prompt quality guidelines
    def test_09_structured_prompt_quality_guidelines(self):
        captured_prompts = []
        valid_text = "Valid root cause analysis for the cart service issue."

        def mock_urlopen(req, timeout):
            payload = json.loads(req.data.decode("utf-8"))
            captured_prompts.append(payload["prompt"])
            resp = MagicMock()
            resp.read.return_value = json.dumps({"response": valid_text}).encode("utf-8")
            resp.__enter__.return_value = resp
            resp.status = 200
            return resp

        incident_info = {
            "affected_service": "frontend",
            "suspected_service": "cartservice",
            "failure_type": "cart_service_failure",
            "root_cause_hypothesis": "CartService connection timeout",
            "confidence": 0.60,
            "trust_score": 94,
            "explanation": "Downstream gRPC connection to cartservice failed",
            "evidence": [
                {"type": "log", "service": "frontend", "message": "dial tcp cartservice:3550: connection refused"},
                {"type": "kubernetes_state", "service": "cartservice", "ready_replicas": 0, "desired_replicas": 1},
            ],
            "metrics": [],
        }

        with patch("urllib.request.urlopen", side_effect=mock_urlopen):
            res = generate_structured_ai_explanation(incident_info, timeout_seconds=5)
            self.assertEqual(res, valid_text)

        prompt = captured_prompts[0]
        # Check that required guidelines and fields are present
        self.assertIn("Affected Service: frontend", prompt)
        self.assertIn("Suspected Dependency: cartservice", prompt)
        self.assertIn("cartservice:3550: connection refused", prompt)
        self.assertIn('"ready_replicas": 0', prompt)
        self.assertIn("NOT a probability", prompt)
        self.assertIn("causation is not definitively proven", prompt)

    # 10. Worker start and stop handles tasks gracefully
    def test_10_worker_start_and_stop_lifecycle(self):
        async def _run():
            worker = LLMExplanationWorker(self.service, max_queue_size=5)
            worker.start()
            self.assertIsNotNone(worker._worker_task)
            self.assertFalse(worker._worker_task.done())

            await worker.stop()
            self.assertTrue(worker._worker_task.done())

        asyncio.run(_run())

    # 11. Explanations strictly UUID-keyed; candidate lookup always returns None (isolation)
    def test_11_cache_key_isolation_between_different_components(self):
        inc_id = uuid.uuid4()
        self.worker._latest_explanations[str(inc_id)] = {
            "ai_explanation": "CartService connection failure narrative",
            "ai_explanation_status": "completed",
            "analysis_method": "rules+ollama",
        }
        cand_key = "frontend:default:cartservice"
        self.worker._in_flight_keys.add(cand_key)

        # Lookup for ProductCatalog candidate must return None
        prod_exp = self.worker.get_explanation_for_candidate("frontend", "default", "productcatalogservice")
        self.assertIsNone(prod_exp)
        self.assertFalse(self.worker.is_candidate_in_flight("frontend", "default", "productcatalogservice"))

        # Lookup for undetermined/None candidate must return None
        none_exp = self.worker.get_explanation_for_candidate("frontend", "default", None)
        self.assertIsNone(none_exp)
        self.assertFalse(self.worker.is_candidate_in_flight("frontend", "default", None))

        # Lookup for CartService candidate must ALSO return None (ephemeral candidates never inherit)
        cart_exp = self.worker.get_explanation_for_candidate("frontend", "default", "cartservice")
        self.assertIsNone(cart_exp)
        self.assertTrue(self.worker.is_candidate_in_flight("frontend", "default", "cartservice"))

        # Lookup by UUID must succeed
        by_uuid = self.worker.get_explanation_for_incident(inc_id)
        self.assertIsNotNone(by_uuid)
        self.assertEqual(by_uuid["ai_explanation"], "CartService connection failure narrative")

    # 12. Different suspected dependencies and UUIDs never share explanations
    def test_12_different_suspected_dependencies_never_share_explanations(self):
        uuid_cart = uuid.uuid4()
        uuid_prod = uuid.uuid4()
        self.worker._latest_explanations[str(uuid_cart)] = {
            "ai_explanation": "CartService explanation",
            "ai_explanation_status": "completed",
            "analysis_method": "rules+ollama",
        }
        self.worker._latest_explanations[str(uuid_prod)] = {
            "ai_explanation": "ProductCatalog explanation",
            "ai_explanation_status": "completed",
            "analysis_method": "rules+ollama",
        }

        # Candidate lookups always return None
        cart_cand = self.worker.get_explanation_for_candidate("frontend", "default", "cartservice")
        prod_cand = self.worker.get_explanation_for_candidate("frontend", "default", "productcatalogservice")
        pay_cand = self.worker.get_explanation_for_candidate("frontend", "default", "paymentservice")
        self.assertIsNone(cart_cand)
        self.assertIsNone(prod_cand)
        self.assertIsNone(pay_cand)

        # UUID lookups are strictly isolated
        cart_inc = self.worker.get_explanation_for_incident(uuid_cart)
        prod_inc = self.worker.get_explanation_for_incident(uuid_prod)
        other_inc = self.worker.get_explanation_for_incident(uuid.uuid4())

        self.assertEqual(cart_inc["ai_explanation"], "CartService explanation")
        self.assertEqual(prod_inc["ai_explanation"], "ProductCatalog explanation")
        self.assertNotEqual(cart_inc["ai_explanation"], prod_inc["ai_explanation"])
        self.assertIsNone(other_inc)

    # 13. New incident insertion never inherits a cached explanation
    def test_13_new_incident_insertion_never_inherits_cached_explanation(self):
        now = datetime.now(timezone.utc)
        # Even if a candidate has ai_explanation or llm_explanation pre-populated,
        # _upsert_candidate must initialize ai_explanation as NULL and analysis_method as rules_only
        candidate = {
            "affected_service": "frontend",
            "namespace": "default",
            "started_at": now.isoformat(),
            "latest_event_at": now.isoformat(),
            "root_cause": "ProductCatalogService failure",
            "suspected_service": "productcatalogservice",
            "confidence": 0.60,
            "trust_score": 94,
            "trust_status": "sufficient",
            "detection_source": "telemetry_rules",
            "explanation": "Rule finding for product catalog",
            "ai_explanation": "Contaminated CartService Narrative from cache",
            "llm_explanation": "Contaminated CartService Narrative from cache",
            "analysis_method": "rules+ollama",
            "ai_explanation_status": "completed",
            "evidence": [],
        }
        rec = self._create_incident(candidate, now)
        inc_id = rec["incident_id"]

        stored = self.service.get_incident(inc_id)
        self.assertIsNone(stored.get("ai_explanation"))
        self.assertIsNone(stored.get("ai_explanation_status"))
        self.assertEqual(stored.get("analysis_method"), "rules_only")
        self.assertIsNone(stored.get("ai_explanation_generated_at"))

    # 14. Reconciliation queues ProductCatalog despite existing CartService cache
    def test_14_reconciliation_enqueues_product_catalog_despite_cart_cache(self):
        from backend.main import _is_genuine_explanation_complete

        # Contaminated or legacy incident (has text but rules_only or missing status) must NOT be complete
        self.assertFalse(_is_genuine_explanation_complete({
            "ai_explanation": "Contaminated cart narrative",
            "analysis_method": "rules_only",
            "ai_explanation_status": None,
        }))
        self.assertFalse(_is_genuine_explanation_complete({
            "ai_explanation": "Contaminated cart narrative",
            "analysis_method": "rules+ollama",
            "ai_explanation_status": "failed",
        }))
        self.assertFalse(_is_genuine_explanation_complete({
            "ai_explanation": None,
            "analysis_method": "rules_only",
        }))
        # Only genuine completed explanation returns True
        self.assertTrue(_is_genuine_explanation_complete({
            "ai_explanation": "A valid Ollama-generated explanation of sufficient length.",
            "analysis_method": "rules+ollama",
            "ai_explanation_status": "completed",
        }))

        # Worker enqueues ProductCatalog task cleanly
        inc_id = uuid.uuid4()
        task_item = {
            "incident_id": inc_id,
            "version": 1,
            "affected_service": "frontend",
            "suspected_service": "productcatalogservice",
            "namespace": "default",
            "failure_type": "product_catalog_dependency_failure",
            "root_cause_hypothesis": "ProductCatalogService failure",
            "explanation": "Rules finding",
            "confidence": 0.60,
            "trust_score": 94,
            "trust_status": "sufficient",
            "evidence": [],
            "metrics": [],
        }
        enqueued = self.worker.enqueue(task_item)
        self.assertTrue(enqueued)
        self.assertTrue(self.worker.is_in_flight(inc_id))
        self.assertTrue(self.worker.is_candidate_in_flight("frontend", "default", "productcatalogservice"))
        # Verify CartService is NOT in flight as a result
        self.assertFalse(self.worker.is_candidate_in_flight("frontend", "default", "cartservice"))

    # 15. Exact incident and version isolation is maintained
    def test_15_exact_incident_version_isolation(self):
        now = datetime.now(timezone.utc)
        candidate = {
            "affected_service": "frontend",
            "namespace": "default",
            "started_at": now.isoformat(),
            "latest_event_at": now.isoformat(),
            "root_cause": "ProductCatalogService failure",
            "suspected_service": "productcatalogservice",
            "confidence": 0.60,
            "trust_score": 90,
            "trust_status": "sufficient",
            "detection_source": "telemetry_rules",
            "evidence": [],
        }
        rec = self._create_incident(candidate, now)
        inc_id = rec["incident_id"]
        self.assertEqual(rec["version"], 1)

        # Transition status to advance version from 1 to 2
        self.service.transition_status(
            incident_id=inc_id,
            target_status="investigating",
            expected_version=1,
            actor="operator@example.com",
            idempotency_key="transition-key-v1-to-v2",
        )
        current = self.service.get_incident(inc_id)
        self.assertEqual(current["version"], 2)

        # Stale attempt to update version 1 must raise IncidentConflict
        with self.assertRaises(IncidentConflict):
            self.service.update_ai_explanation(
                incident_id=inc_id,
                ai_explanation="Stale explanation for version 1",
                expected_version=1,
            )

        # Updating version 2 succeeds and bumps version to 3
        updated = self.service.update_ai_explanation(
            incident_id=inc_id,
            ai_explanation="Genuine explanation for version 2",
            expected_version=2,
        )
        stored = self.service.get_incident(inc_id)
        self.assertEqual(stored["version"], 3)
        self.assertEqual(stored["ai_explanation"], "Genuine explanation for version 2")

    # 16. Genuine worker-generated explanations persist correctly
    def test_16_genuine_worker_explanation_persists_correctly(self):
        async def _run():
            now = datetime.now(timezone.utc)
            candidate = {
                "affected_service": "frontend",
                "namespace": "default",
                "started_at": now.isoformat(),
                "latest_event_at": now.isoformat(),
                "root_cause": "ProductCatalogService failure",
                "suspected_service": "productcatalogservice",
                "confidence": 0.60,
                "trust_score": 94,
                "trust_status": "sufficient",
                "detection_source": "telemetry_rules",
                "explanation": "Rule finding for product catalog",
                "evidence": [],
            }
            rec = self._create_incident(candidate, now)
            inc_id = rec["incident_id"]

            llm_text = "Genuine Ollama explanation: productcatalogservice at 10.96.179.37:3550 had 0 ready replicas."
            self.worker.generator_fn = lambda item, timeout_seconds=90: llm_text

            self.worker.enqueue({
                "incident_id": inc_id,
                "version": 1,
                "affected_service": "frontend",
                "suspected_service": "productcatalogservice",
                "namespace": "default",
                "root_cause_hypothesis": "ProductCatalogService failure",
                "explanation": "Rule finding for product catalog",
                "confidence": 0.60,
                "trust_score": 94,
                "evidence": [],
            })

            item = await self.worker.queue.get()
            await self.worker._process_item(item)
            self.worker.queue.task_done()

            updated = self.service.get_incident(inc_id)
            self.assertEqual(updated["ai_explanation"], llm_text)
            self.assertEqual(updated["analysis_method"], "rules+ollama")
            self.assertEqual(updated["ai_explanation_status"], "completed")
            self.assertEqual(updated["version"], 2)

            history = self.service.get_history(inc_id)
            explanation_events = [e for e in history if e.get("idempotency_key") == "ollama:explanation:v1"]
            self.assertEqual(len(explanation_events), 1)
            self.assertEqual(explanation_events[0]["actor"], "ollama_worker")
            self.assertEqual(explanation_events[0]["event_type"], "evidence_added")

            # Verify strictly UUID-keyed in-memory cache has the explanation
            by_uuid = self.worker.get_explanation_for_incident(inc_id)
            self.assertIsNotNone(by_uuid)
            self.assertEqual(by_uuid["ai_explanation"], llm_text)

            # Verify candidate lookups return None (ephemeral candidates never inherit)
            prod_cache = self.worker.get_explanation_for_candidate("frontend", "default", "productcatalogservice")
            self.assertIsNone(prod_cache)
            cart_cache = self.worker.get_explanation_for_candidate("frontend", "default", "cartservice")
            self.assertIsNone(cart_cache)
            ad_cache = self.worker.get_explanation_for_candidate("frontend", "default", "adservice")
            self.assertIsNone(ad_cache)

        asyncio.run(_run())

    # 17. ProductCatalog cannot leak into AdService (candidate or persistent incident)
    def test_17_cross_incident_isolation_productcatalog_to_adservice(self):
        async def _run():
            now = datetime.now(timezone.utc)
            prod_candidate = {
                "affected_service": "frontend",
                "namespace": "default",
                "started_at": now.isoformat(),
                "latest_event_at": now.isoformat(),
                "root_cause": "ProductCatalogService failure",
                "suspected_service": "productcatalogservice",
                "confidence": 0.60,
                "trust_score": 94,
                "trust_status": "sufficient",
                "detection_source": "telemetry_rules",
                "explanation": "ProductCatalog rules finding",
                "evidence": [],
            }
            prod_rec = self._create_incident(prod_candidate, now)
            prod_id = prod_rec["incident_id"]

            prod_llm_text = "Detailed ProductCatalog failure narrative with zero references to AdService."
            worker = LLMExplanationWorker(
                incident_service=self.service,
                generator_fn=lambda item, timeout_seconds=90: prod_llm_text,
            )

            await worker._process_item({
                "incident_id": prod_id,
                "version": 1,
                "affected_service": "frontend",
                "suspected_service": "productcatalogservice",
                "namespace": "default",
                "failure_type": "product_catalog_dependency_failure",
                "root_cause_hypothesis": "ProductCatalogService failure",
                "explanation": "Rules finding",
                "confidence": 0.60,
                "trust_score": 94,
                "trust_status": "sufficient",
                "evidence": [],
                "metrics": [],
            })

            # Verify ProductCatalog received the explanation
            prod_stored = self.service.get_incident(prod_id)
            self.assertEqual(prod_stored["ai_explanation"], prod_llm_text)
            self.assertEqual(prod_stored["analysis_method"], "rules+ollama")

            # Now an AdService incident occurs
            ad_candidate = {
                "affected_service": "frontend",
                "namespace": "default",
                "started_at": now.isoformat(),
                "latest_event_at": now.isoformat(),
                "root_cause": "AdService failure",
                "suspected_service": "adservice",
                "confidence": 0.60,
                "trust_score": 84,
                "trust_status": "sufficient",
                "detection_source": "telemetry_rules",
                "explanation": "AdService rules finding",
                "ai_explanation": None,
                "llm_explanation": None,
                "evidence": [],
            }
            ad_rec = self._create_incident(ad_candidate, now)
            ad_id = ad_rec["incident_id"]

            ad_stored = self.service.get_incident(ad_id)
            # AdService MUST NOT have ProductCatalog text
            self.assertIsNone(ad_stored.get("ai_explanation"))
            self.assertIsNone(ad_stored.get("ai_explanation_status"))
            self.assertEqual(ad_stored.get("analysis_method"), "rules_only")

            # Candidate lookups for adservice must return None
            self.assertIsNone(worker.get_explanation_for_candidate("frontend", "default", "adservice"))
            # Incident lookup for AdService must return None
            self.assertIsNone(worker.get_explanation_for_incident(ad_id))
            # ProductCatalog incident lookup retains its own explanation
            self.assertEqual(worker.get_explanation_for_incident(prod_id)["ai_explanation"], prod_llm_text)

        asyncio.run(_run())

    # 18. Candidate defaults and strict UUID keying in cache
    def test_18_candidate_defaults_and_ephemeral_isolation(self):
        worker = LLMExplanationWorker(incident_service=self.service)
        # Verify get_explanation_for_candidate always returns None regardless of inputs
        self.assertIsNone(worker.get_explanation_for_candidate("frontend", "default", "adservice"))
        self.assertIsNone(worker.get_explanation_for_candidate("frontend", "default", "productcatalogservice"))
        self.assertIsNone(worker.get_explanation_for_candidate("frontend", "default", "cartservice"))
        self.assertIsNone(worker.get_explanation_for_candidate("frontend", "default", None))
        self.assertIsNone(worker.get_explanation_for_candidate("", "", ""))

        # No colon-delimited component keys exist in cache
        for k in worker._latest_explanations.keys():
            self.assertNotIn(":", k)


if __name__ == "__main__":
    unittest.main()
