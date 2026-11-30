import asyncio
import logging
import uuid
from typing import Any, Dict, Optional, Set

from rca_engine.ollama_client import generate_structured_ai_explanation
from security.redaction import redact_sensitive_data

logger = logging.getLogger(__name__)


class LLMExplanationWorker:
    """
    Controlled in-process background worker for generating genuine Ollama explanations
    without blocking incident detection, reconciliation, or the HTTP /incidents API.
    """

    def __init__(
        self,
        incident_service=None,
        max_queue_size: int = 50,
        inference_timeout: int = 90,
        generator_fn=None,
    ):
        self.incident_service = incident_service
        self.max_queue_size = max_queue_size
        self.inference_timeout = inference_timeout
        self.generator_fn = generator_fn or generate_structured_ai_explanation
        self._queue: Optional[asyncio.Queue] = None
        self._in_flight: Set[uuid.UUID] = set()
        self._in_flight_keys: Set[str] = set()
        self._completed_or_failed_keys: Set[str] = set()
        self._latest_explanations: Dict[str, Dict[str, Any]] = {}
        self._worker_task: Optional[asyncio.Task] = None
        self._stop_event: Optional[asyncio.Event] = None

    @property
    def queue(self) -> asyncio.Queue:
        if self._queue is None:
            self._queue = asyncio.Queue(maxsize=self.max_queue_size)
        return self._queue

    @property
    def stop_event(self) -> asyncio.Event:
        if self._stop_event is None:
            self._stop_event = asyncio.Event()
        return self._stop_event

    def set_incident_service(self, incident_service):
        self.incident_service = incident_service

    def is_in_flight(self, incident_id: uuid.UUID | str) -> bool:
        try:
            uid = uuid.UUID(str(incident_id))
            return uid in self._in_flight
        except Exception:
            return False

    def is_candidate_in_flight(self, service: str, namespace: str, suspected: Optional[str] = None) -> bool:
        safe_svc = str(service or "").lower().strip()
        safe_ns = str(namespace or "default").lower().strip()
        safe_susp = str(suspected or "").lower().strip() or "__undetermined__"
        key = f"{safe_svc}:{safe_ns}:{safe_susp}"
        return key in self._in_flight_keys

    def get_explanation_for_candidate(self, service: str, namespace: str, suspected: Optional[str] = None) -> Optional[Dict[str, Any]]:
        """
        Disabled for strict isolation: Candidates are ephemeral and must never inherit
        explanations across incidents or from components. Explanations are strictly keyed
        by persistent incident UUID.
        """
        return None

    def get_explanation_for_incident(self, incident_id: uuid.UUID | str) -> Optional[Dict[str, Any]]:
        return self._latest_explanations.get(str(incident_id))

    def is_completed_or_failed(self, incident_id: uuid.UUID | str, version: int) -> bool:
        key = f"{str(incident_id)}:{version}"
        return key in self._completed_or_failed_keys

    def enqueue(self, task_item: Dict[str, Any]) -> bool:
        """
        Enqueue an eligible incident snapshot for background LLM explanation generation.
        Returns True if enqueued, False if rejected (duplicate, in-flight, or queue full).
        """
        if self.stop_event.is_set():
            return False

        incident_id_raw = task_item.get("incident_id")
        if not incident_id_raw:
            return False

        try:
            incident_id = uuid.UUID(str(incident_id_raw))
        except (ValueError, TypeError):
            return False

        version = task_item.get("version", 1)
        dedup_key = f"{str(incident_id)}:{version}"

        # 1. Prevent duplicate concurrent generation for the same incident
        if incident_id in self._in_flight:
            logger.debug("Incident %s is already in-flight for LLM generation; skipping enqueue.", incident_id)
            return False

        # 2. Prevent repeated tasks for the same version across reconciliation passes
        if dedup_key in self._completed_or_failed_keys:
            logger.debug("Incident %s (v%s) was already processed by LLM worker; skipping enqueue.", incident_id, version)
            return False

        # 3. Create immutable snapshot of hypothesis and relevant evidence
        snapshot = {
            "incident_id": incident_id,
            "version": version,
            "affected_service": redact_sensitive_data(str(task_item.get("affected_service") or "")),
            "suspected_service": redact_sensitive_data(str(task_item.get("suspected_service") or task_item.get("affected_component") or "")),
            "namespace": redact_sensitive_data(str(task_item.get("namespace") or "default")),
            "failure_type": str(task_item.get("failure_type") or "unclassified"),
            "root_cause_hypothesis": redact_sensitive_data(str(task_item.get("root_cause_hypothesis") or task_item.get("root_cause") or "")),
            "explanation": redact_sensitive_data(str(task_item.get("explanation") or "")),
            "confidence": task_item.get("confidence"),
            "trust_score": task_item.get("trust_score"),
            "evidence": list(task_item.get("evidence") or []),
            "metrics": list(task_item.get("metrics") or []),
        }

        try:
            self.queue.put_nowait(snapshot)
            self._in_flight.add(incident_id)
            safe_svc = snapshot["affected_service"].lower().strip()
            safe_ns = snapshot["namespace"].lower().strip()
            safe_susp = snapshot["suspected_service"].lower().strip() or "__undetermined__"
            self._in_flight_keys.add(f"{safe_svc}:{safe_ns}:{safe_susp}")
            logger.info("Enqueued incident %s (v%s) for asynchronous Ollama explanation.", incident_id, version)
            return True
        except asyncio.QueueFull:
            logger.warning("LLM explanation worker queue is full (%s items); dropping enqueue for %s.", self.max_queue_size, incident_id)
            return False

    async def _process_item(self, item: Dict[str, Any]):
        incident_id: uuid.UUID = item["incident_id"]
        version: int = item["version"]
        dedup_key = f"{str(incident_id)}:{version}"

        try:
            logger.info("Starting background Ollama generation for incident %s (v%s)...", incident_id, version)

            # Generate via local Ollama in thread pool with bounded timeout
            explanation_text = await asyncio.to_thread(
                self.generator_fn,
                item,
                timeout_seconds=self.inference_timeout,
            )

            if explanation_text:
                logger.info(
                    "Ollama generated explanation for incident %s (%s chars). Persisting to database...",
                    incident_id,
                    len(explanation_text),
                )
                if self.incident_service:
                    try:
                        self.incident_service.update_ai_explanation(
                            incident_id=incident_id,
                            ai_explanation=explanation_text,
                            expected_version=version,
                            analysis_method="rules+ollama",
                            status="completed",
                        )
                        logger.info("Successfully persisted LLM explanation for incident %s (v%s).", incident_id, version)
                    except Exception as persist_exc:
                        # Stale version or conflict
                        logger.warning(
                            "Could not persist LLM explanation for incident %s (v%s): %s",
                            incident_id,
                            version,
                            persist_exc,
                        )
                cache_entry = {
                    "ai_explanation": explanation_text,
                    "analysis_method": "rules+ollama",
                    "ai_explanation_status": "completed",
                    "version": version,
                }
                self._latest_explanations[str(incident_id)] = cache_entry
                self._completed_or_failed_keys.add(dedup_key)
            else:
                logger.warning(
                    "Ollama explanation generation returned empty or timed out for incident %s (v%s).",
                    incident_id,
                    version,
                )
                if self.incident_service:
                    try:
                        self.incident_service.update_ai_explanation_status(
                            incident_id=incident_id,
                            expected_version=version,
                            status="failed",
                            error_reason="Ollama inference timed out or returned empty response.",
                        )
                    except Exception as status_exc:
                        logger.debug("Status update error for %s: %s", incident_id, status_exc)
                cache_entry = {
                    "ai_explanation": None,
                    "analysis_method": "rules_only",
                    "ai_explanation_status": "failed",
                    "version": version,
                }
                self._latest_explanations[str(incident_id)] = cache_entry
                self._completed_or_failed_keys.add(dedup_key)

        except Exception as exc:
            logger.error("Unexpected failure in LLM explanation background processing for incident %s: %s", incident_id, exc)
            if self.incident_service:
                try:
                    self.incident_service.update_ai_explanation_status(
                        incident_id=incident_id,
                        expected_version=version,
                        status="failed",
                        error_reason=str(exc),
                    )
                except Exception:
                    pass
            self._completed_or_failed_keys.add(dedup_key)
        finally:
            self._in_flight.discard(incident_id)
            safe_svc = str(item.get("affected_service") or "").lower().strip()
            safe_ns = str(item.get("namespace") or "default").lower().strip()
            safe_susp = str(item.get("suspected_service") or "").lower().strip() or "__undetermined__"
            self._in_flight_keys.discard(f"{safe_svc}:{safe_ns}:{safe_susp}")

    async def _run_worker(self):
        """Worker consumption loop executing one task at a time to prevent CPU thrashing."""
        logger.info("LLM explanation background worker started.")
        while not self.stop_event.is_set():
            try:
                item = await asyncio.wait_for(self.queue.get(), timeout=1.0)
            except asyncio.TimeoutError:
                continue
            except asyncio.CancelledError:
                break

            try:
                await self._process_item(item)
            finally:
                self.queue.task_done()

        logger.info("LLM explanation background worker loop terminated.")

    def start(self):
        if self._worker_task is None or self._worker_task.done():
            self.stop_event.clear()
            self._worker_task = asyncio.create_task(self._run_worker())
            logger.info("LLM explanation worker task initialized.")

    async def stop(self):
        self.stop_event.set()
        if self._worker_task and not self._worker_task.done():
            self._worker_task.cancel()
            try:
                await self._worker_task
            except asyncio.CancelledError:
                pass
        self._in_flight.clear()
        logger.info("LLM explanation worker task stopped.")


_GLOBAL_WORKER: Optional[LLMExplanationWorker] = None


def get_llm_worker(incident_service=None) -> LLMExplanationWorker:
    global _GLOBAL_WORKER
    if _GLOBAL_WORKER is None:
        _GLOBAL_WORKER = LLMExplanationWorker(incident_service=incident_service)
    elif incident_service and _GLOBAL_WORKER.incident_service is None:
        _GLOBAL_WORKER.set_incident_service(incident_service)
    return _GLOBAL_WORKER
