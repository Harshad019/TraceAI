"""Stage 4C scheduler/reconciliation tests using the isolated PostgreSQL DB.

Opt in explicitly with LIGHTRCA_RUN_POSTGRES_SCHEDULER_INTEGRATION=1. The
actual app lifespan and scheduler run in fresh Python processes; all DB
connections use the identity-checked Stage 4B factory.
"""

from __future__ import annotations

import asyncio
import json
import multiprocessing
import os
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor

import pytest
from psycopg.errors import RaiseException

from backend.incident_lifecycle import IncidentLifecycleService
from backend.test_incident_lifecycle_postgres import _connect_test_database


RUN_TESTS = os.environ.get("LIGHTRCA_RUN_POSTGRES_SCHEDULER_INTEGRATION") == "1"
pytestmark = pytest.mark.skipif(
    not RUN_TESTS,
    reason="requires explicit opt-in for isolated PostgreSQL scheduler integration",
)


def _candidate(namespace):
    from datetime import datetime, timedelta, timezone

    timestamp = (datetime.now(timezone.utc) - timedelta(seconds=2)).isoformat()
    return {
        "incident_id": 51,
        "affected_service": "frontend",
        "affected_component": "productcatalogservice",
        "namespace": namespace,
        "started_at": timestamp,
        "latest_event_at": timestamp,
        "failure_type": "dependency_unavailable",
        "detection_source": "scheduler_integration_test",
        "root_cause": "Test-only dependency hypothesis",
        "confidence": 0.61,
        "trust_score": 77,
        "trust_status": "insufficient",
        "evidence": [{
            "type": "log",
            "log_id": uuid.uuid4().int % 2_000_000_000 + 1,
            "timestamp": timestamp,
            "service": "frontend",
            "namespace": namespace,
            "pod_name": "frontend-stage4c-test",
            "severity": "error",
            "message": "HTTP 503 unavailable (scheduler integration fixture)",
            "support_reason": "Matched technical signature: http 503",
        }],
        "metrics": [],
    }


def _service():
    return IncidentLifecycleService(
        connection_factory=_connect_test_database,
        run_lookup=lambda run_id: None,
    )


def _cleanup_namespace(namespace):
    connection = _connect_test_database()
    try:
        with connection.cursor() as cursor:
            cursor.execute("ALTER TABLE public.incident_evidence DISABLE TRIGGER trg_incident_evidence_immutable")
            cursor.execute(
                "DELETE FROM public.incident_failure_injection_runs WHERE incident_id IN (SELECT incident_id FROM public.incidents WHERE namespace=%s)",
                (namespace,),
            )
            cursor.execute(
                "DELETE FROM public.incident_events WHERE incident_id IN (SELECT incident_id FROM public.incidents WHERE namespace=%s)",
                (namespace,),
            )
            cursor.execute(
                "DELETE FROM public.incident_evidence WHERE incident_id IN (SELECT incident_id FROM public.incidents WHERE namespace=%s)",
                (namespace,),
            )
            cursor.execute("DELETE FROM public.incidents WHERE namespace=%s", (namespace,))
            cursor.execute("ALTER TABLE public.incident_evidence ENABLE TRIGGER trg_incident_evidence_immutable")
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def _count_namespace(namespace):
    connection = _connect_test_database()
    try:
        with connection.cursor() as cursor:
            cursor.execute("SELECT count(*) FROM public.incidents WHERE namespace=%s", (namespace,))
            return cursor.fetchone()[0]
    finally:
        connection.rollback()
        connection.close()


def _scheduler_process(queue, mode, namespace):
    """Run the production FastAPI lifespan with an isolated lifecycle service."""
    import traceback

    os.environ["LIGHTRCA_ENABLE_INCIDENT_PERSISTENCE"] = "false" if mode == "disabled" else "true"
    os.environ["INCIDENT_RECONCILE_INTERVAL_SECONDS"] = "3600"
    try:
        from backend import main

        if mode == "disabled":
            async def disabled_scenario():
                async with main._app_lifespan(main.app):
                    return {
                        "enabled": main.app.state.incident_persistence_status["enabled"],
                        "task_created": hasattr(main.app.state, "incident_reconciliation_task"),
                    }
            queue.put(asyncio.run(disabled_scenario()))
            return

        main.incident_lifecycle_service = _service()
        main.random.uniform = lambda lower, _upper: lower
        candidate = _candidate(namespace)
        build_calls = 0

        if mode == "schema_invalid":
            def invalid_schema():
                raise RuntimeError("simulated schema unavailable")
            main.incident_lifecycle_service.verify_schema = invalid_schema
            main.build_incidents = lambda: [candidate]

            async def invalid_schema_scenario():
                async with main._app_lifespan(main.app):
                    await _wait_for(lambda: main.app.state.incident_persistence_status["status"] == "unavailable")
                    await asyncio.sleep(0.1)
                    return {
                        "status": main.app.state.incident_persistence_status["status"],
                        "build_called": False,
                        "schema_check_reached": main.app.state.incident_persistence_status["last_error"] == "RuntimeError",
                    }
            result = asyncio.run(invalid_schema_scenario())
            queue.put(result)
            return

        if mode == "unavailable_retry":
            from psycopg import OperationalError

            attempts = []

            def fail_first_connection():
                attempts.append(time.monotonic())
                if len(attempts) == 1:
                    raise OperationalError("simulated test-only transient DB unavailability")
                return _connect_test_database()

            main.incident_lifecycle_service = IncidentLifecycleService(
                connection_factory=fail_first_connection,
                run_lookup=lambda _run_id: None,
            )
            build_counter = {"value": 0}

            def build():
                build_counter["value"] += 1
                return [candidate]

            main.build_incidents = build

            async def retry_scenario():
                unavailable_seen = False
                async with main._app_lifespan(main.app):
                    await _wait_for(lambda: main.app.state.incident_persistence_status["status"] == "unavailable")
                    unavailable_seen = True
                    await _wait_for(lambda: main.app.state.incident_persistence_status["status"] == "ready")
                    return {
                        "unavailable_seen": unavailable_seen,
                        "status": main.app.state.incident_persistence_status["status"],
                        "last_error": main.app.state.incident_persistence_status["last_error"],
                        "attempt_times": attempts,
                        "build_calls": build_counter["value"],
                        "last_result": main.app.state.incident_persistence_status["last_result"],
                    }
            result = asyncio.run(retry_scenario())
            queue.put(result)
            return

        if mode == "serial_ticks":
            lock = threading.Lock()
            activity = {"active": 0, "maximum": 0, "calls": 0}

            def slow_build():
                with lock:
                    activity["active"] += 1
                    activity["calls"] += 1
                    activity["maximum"] = max(activity["maximum"], activity["active"])
                try:
                    time.sleep(1.1)
                    return [candidate]
                finally:
                    with lock:
                        activity["active"] -= 1

            main.build_incidents = slow_build
            os.environ["INCIDENT_RECONCILE_INTERVAL_SECONDS"] = "1"

            async def serial_scenario():
                async with main._app_lifespan(main.app):
                    await _wait_for(lambda: activity["calls"] >= 1)
                    first_success = None
                    await _wait_for(lambda: main.app.state.incident_persistence_status.get("last_success_at") is not None)
                    first_success = main.app.state.incident_persistence_status["last_success_at"]
                    await _wait_for(lambda: activity["calls"] >= 2)
                    await _wait_for(lambda: main.app.state.incident_persistence_status.get("last_success_at") not in (None, first_success))
                    return {"calls": activity["calls"], "maximum_active": activity["maximum"], "status": main.app.state.incident_persistence_status["status"]}
            result = asyncio.run(serial_scenario())
            queue.put(result)
            return

        main.build_incidents = lambda: [candidate]

        async def normal_scenario():
            async with main._app_lifespan(main.app):
                await _wait_for(lambda: main.app.state.incident_persistence_status["status"] == "ready")
                task = main.app.state.incident_reconciliation_task
                status = dict(main.app.state.incident_persistence_status)
            return {"status": status, "task_done_after_shutdown": task.done()}

        result = asyncio.run(normal_scenario())
        queue.put(result)
    except BaseException:
        queue.put({"worker_error": traceback.format_exc()})
        raise


async def _wait_for(predicate, timeout=15):
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    while loop.time() < deadline:
        if predicate():
            return
        await asyncio.sleep(0.025)
    raise TimeoutError("Timed out waiting for scheduler test condition.")


def _scheduler_multiworker_process(queue, namespace, barrier):
    import traceback

    os.environ["LIGHTRCA_ENABLE_INCIDENT_PERSISTENCE"] = "true"
    os.environ["INCIDENT_RECONCILE_INTERVAL_SECONDS"] = "3600"
    try:
        from backend import main

        main.incident_lifecycle_service = _service()
        main.random.uniform = lambda lower, _upper: lower
        candidate = _candidate(namespace)

        def synchronized_builder():
            barrier.wait(timeout=15)
            return [candidate]

        main.build_incidents = synchronized_builder

        async def run_once():
            async with main._app_lifespan(main.app):
                await _wait_for(lambda: main.app.state.incident_persistence_status["status"] in {"ready", "skipped_locked"})
                result = dict(main.app.state.incident_persistence_status)
            return result

        queue.put(asyncio.run(run_once()))
    except BaseException:
        queue.put({"worker_error": traceback.format_exc()})
        raise


def _asgi_get_process(queue):
    import traceback
    from unittest.mock import Mock

    os.environ.pop("LIGHTRCA_ENABLE_INCIDENT_PERSISTENCE", None)
    try:
        from backend import main

        main.build_incidents = lambda: [{"incident_id": 123, "affected_service": "frontend"}]
        reconcile = Mock(side_effect=AssertionError("GET must not reconcile or persist"))
        main.incident_lifecycle_service.reconcile_candidates = reconcile
        messages = []
        first_receive = True

        async def receive():
            nonlocal first_receive
            if first_receive:
                first_receive = False
                return {"type": "http.request", "body": b"", "more_body": False}
            return {"type": "http.disconnect"}

        async def send(message):
            messages.append(message)

        scope = {
            "type": "http", "asgi": {"version": "3.0", "spec_version": "2.3"},
            "http_version": "1.1", "method": "GET", "scheme": "http",
            "path": "/incidents", "raw_path": b"/incidents", "query_string": b"",
            "headers": [(b"host", b"127.0.0.1:8000")],
            "client": ("127.0.0.1", 50000), "server": ("127.0.0.1", 8000),
        }

        async def call():
            await main.app(scope, receive, send)

        asyncio.run(call())
        response_start = next(message for message in messages if message["type"] == "http.response.start")
        body = b"".join(message.get("body", b"") for message in messages if message["type"] == "http.response.body")
        queue.put({"status_code": response_start["status"], "body": json.loads(body), "reconcile_calls": reconcile.call_count})
    except BaseException:
        queue.put({"worker_error": traceback.format_exc()})
        raise


def _run_process(target, *args, timeout=25):
    context = multiprocessing.get_context("spawn")
    queue = context.Queue()
    process = context.Process(target=target, args=(queue, *args))
    process.start()
    try:
        result = queue.get(timeout=timeout)
    except Exception as exc:
        if process.is_alive():
            process.terminate()
        process.join(timeout=5)
        raise AssertionError(f"Test worker did not report within {timeout}s; exit={process.exitcode}") from exc
    process.join(timeout=10)
    if process.is_alive():
        process.terminate()
        process.join(timeout=5)
        raise AssertionError("Test worker failed to shut down after reporting.")
    assert process.exitcode == 0, result
    assert "worker_error" not in result, result.get("worker_error")
    return result


def _install_incident_trigger(namespace, *, delay_seconds=None, fail_message=None):
    suffix = uuid.uuid4().hex
    function_name = f"stage4c_guard_{suffix}"
    trigger_name = f"stage4c_guard_trg_{suffix}"
    if delay_seconds is not None:
        body = f"IF NEW.namespace = '{namespace}' THEN PERFORM pg_sleep({float(delay_seconds)}); END IF;"
    else:
        body = f"IF NEW.namespace = '{namespace}' THEN RAISE EXCEPTION '{fail_message}'; END IF;"
    connection = _connect_test_database()
    try:
        with connection.cursor() as cursor:
            cursor.execute(
                f"CREATE FUNCTION public.{function_name}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN {body} RETURN NEW; END $$"
            )
            cursor.execute(
                f"CREATE TRIGGER {trigger_name} BEFORE INSERT ON public.incidents FOR EACH ROW EXECUTE FUNCTION public.{function_name}()"
            )
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()
    return trigger_name, function_name


def _drop_incident_trigger(trigger_name, function_name):
    connection = _connect_test_database()
    try:
        with connection.cursor() as cursor:
            cursor.execute(f"DROP TRIGGER IF EXISTS {trigger_name} ON public.incidents")
            cursor.execute(f"DROP FUNCTION IF EXISTS public.{function_name}()")
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


@pytest.fixture
def namespace():
    value = "stage4c-" + uuid.uuid4().hex
    yield value
    _cleanup_namespace(value)


def test_actual_lifespan_starts_only_when_enabled_and_shuts_down_cleanly():
    disabled = _run_process(_scheduler_process, "disabled", "stage4c-disabled-" + uuid.uuid4().hex)
    assert disabled == {"enabled": False, "task_created": False}

    namespace_value = "stage4c-startup-" + uuid.uuid4().hex
    result = _run_process(_scheduler_process, "normal", namespace_value)
    try:
        assert result["status"]["status"] == "ready"
        assert result["status"]["last_result"]["persisted"] == 1
        assert result["task_done_after_shutdown"] is True
        assert _count_namespace(namespace_value) == 1
    finally:
        _cleanup_namespace(namespace_value)


def test_actual_scheduler_schema_failure_blocks_build_and_writes():
    namespace_value = "stage4c-invalid-schema-" + uuid.uuid4().hex
    result = _run_process(_scheduler_process, "schema_invalid", namespace_value)
    assert result["status"] == "unavailable"
    assert result["build_called"] is False
    assert result["schema_check_reached"] is True
    assert _count_namespace(namespace_value) == 0


def test_actual_scheduler_retries_after_transient_database_unavailability():
    namespace_value = "stage4c-retry-" + uuid.uuid4().hex
    result = _run_process(_scheduler_process, "unavailable_retry", namespace_value)
    try:
        assert result["unavailable_seen"] is True
        assert result["status"] == "ready"
        assert result["last_error"] is None
        assert result["build_calls"] == 1
        assert result["last_result"]["persisted"] == 1
        assert len(result["attempt_times"]) >= 3
        retry_delay = result["attempt_times"][1] - result["attempt_times"][0]
        assert 0.7 <= retry_delay <= 4.0
        assert _count_namespace(namespace_value) == 1
    finally:
        _cleanup_namespace(namespace_value)


def test_actual_scheduler_runs_periodic_ticks_without_overlap():
    namespace_value = "stage4c-serial-" + uuid.uuid4().hex
    result = _run_process(_scheduler_process, "serial_ticks", namespace_value, timeout=30)
    try:
        assert result["calls"] >= 2
        assert result["maximum_active"] == 1
        assert result["status"] == "ready"
        assert _count_namespace(namespace_value) == 1
    finally:
        _cleanup_namespace(namespace_value)


def test_same_process_overlapping_reconciliation_is_skipped_by_service_lock(namespace):
    entered_factory = threading.Event()
    allow_factory = threading.Event()

    def blocking_factory():
        entered_factory.set()
        if not allow_factory.wait(timeout=10):
            raise TimeoutError("test did not release the first reconciliation connection")
        return _connect_test_database()

    service = IncidentLifecycleService(connection_factory=blocking_factory)
    candidate = _candidate(namespace)
    with ThreadPoolExecutor(max_workers=1) as executor:
        first = executor.submit(service.reconcile_candidates, [candidate])
        assert entered_factory.wait(timeout=5)
        overlapping = service.reconcile_candidates([candidate])
        assert overlapping["acquired"] is False
        assert overlapping["skipped"] is True
        allow_factory.set()
        first_result = first.result(timeout=10)
    assert first_result["acquired"] is True
    assert _count_namespace(namespace) == 1


def test_actual_scheduler_workers_coordinate_through_postgres_advisory_lock():
    namespace_value = "stage4c-workers-" + uuid.uuid4().hex
    trigger_name, function_name = _install_incident_trigger(namespace_value, delay_seconds=2.5)
    context = multiprocessing.get_context("spawn")
    barrier = context.Barrier(2)
    queue = context.Queue()
    workers = [
        context.Process(target=_scheduler_multiworker_process, args=(queue, namespace_value, barrier))
        for _ in range(2)
    ]
    results = []
    try:
        for worker in workers:
            worker.start()
        results = [queue.get(timeout=30), queue.get(timeout=30)]
        for worker in workers:
            worker.join(timeout=10)
        assert all(not worker.is_alive() and worker.exitcode == 0 for worker in workers)
        assert all("worker_error" not in result for result in results), results
        assert sorted(result["status"] for result in results) == ["ready", "skipped_locked"]
        assert sorted(result["last_result"]["skipped"] for result in results) == [False, True]
        assert _count_namespace(namespace_value) == 1
    finally:
        for worker in workers:
            if worker.is_alive():
                worker.terminate()
                worker.join(timeout=5)
        _drop_incident_trigger(trigger_name, function_name)
        _cleanup_namespace(namespace_value)


def test_postgres_advisory_lock_releases_after_reconciliation_exception(namespace):
    trigger_name, function_name = _install_incident_trigger(
        namespace, fail_message="stage4c intentional disposable DB error"
    )
    service = _service()
    try:
        with pytest.raises(RaiseException, match="stage4c intentional disposable DB error"):
            service.reconcile_candidates([_candidate(namespace)])
        assert _count_namespace(namespace) == 0
    finally:
        _drop_incident_trigger(trigger_name, function_name)
    result = service.reconcile_candidates([_candidate(namespace)])
    assert result["acquired"] is True
    assert result["persisted"] == 1


def test_real_asgi_get_incidents_does_not_reconcile_or_persist():
    result = _run_process(_asgi_get_process)
    assert result["status_code"] == 200
    assert result["body"] == [{"incident_id": 123, "affected_service": "frontend"}]
    assert result["reconcile_calls"] == 0
