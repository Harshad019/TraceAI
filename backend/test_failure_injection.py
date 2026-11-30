import tempfile
import subprocess
import shutil
import sys
import os
import json
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from backend.failure_injection import (
    PROJECT_ROOT,
    SCENARIO_SCRIPT,
    SCENARIO_TARGETS,
    SCENARIO_ACTIONS,
    FailureInjectionManager,
    InjectionError,
    _find_guarded_runner_processes,
    parse_readiness_output,
    validate_duration,
    validate_scenario,
)
from backend.local_server import validate_loopback_bind
from backend.main import app, _failure_injection_enabled, _require_local_injection_request
from fastapi import HTTPException, Request


READY_CHECKS = [{"component": "Kubernetes API", "status": "READY", "detail": "read-only"}]
READY_SNAPSHOTS = {
    name: {"desired": 1, "ready": 1, "available": 1}
    for name in ("productcatalogservice", "cartservice", "checkoutservice")
}


def successful_fake_runner(run, duration, emit):
    events = [
        ("script_entry", {}),
        ("runner_started", {}),
        ("target_scaled_down", {"deployment": run["target_service"], "requested_replicas": 0}),
        ("target_unavailable", {
            "deployment": run["target_service"], "desired_replicas": 0,
            "ready_replicas": 0, "available_replicas": 0,
        }),
        ("fault_activated", {"deployment": run["target_service"]}),
        ("duration_completed", {"requested_duration_seconds": duration, "measured_outage_seconds": duration}),
        ("recovery_started", {"deployment": run["target_service"]}),
        ("recovery_verified", {
            "deployment": run["target_service"], "desired_replicas": 1,
            "ready_replicas": 1, "available_replicas": 1,
        }),
    ]
    for event, fields in events:
        emit(run["run_id"], {"run_id": run["run_id"], "event": event, **fields})
    return {
        "process_launched": True, "process_id": 43210,
        "process_started_at": "2026-01-01T00:00:00+00:00",
        "process_ended_at": "2026-01-01T00:01:30+00:00",
        "process_elapsed_seconds": float(duration), "exit_code": 0,
        "stdout_path": "fake/stdout.log", "stderr_path": "fake/stderr.log",
    }


def simulated_runner(events, *, exit_code=0, measured_seconds=None, on_finish=None, omit_script_entry=False):
    def run(run_record, _duration, emit):
        if not omit_script_entry:
            emit(run_record["run_id"], {
                "run_id": run_record["run_id"], "event": "script_entry",
            })
        for event in events:
            fields = {}
            if event == "target_unavailable":
                fields.update({"deployment": run_record["target_service"],
                               "desired_replicas": 0, "ready_replicas": 0,
                               "available_replicas": 0})
            if event == "duration_completed":
                fields["requested_duration_seconds"] = _duration
                fields["measured_outage_seconds"] = measured_seconds
            if event == "recovery_verified":
                replicas = run_record["original_replicas"]
                fields.update({"deployment": run_record["target_service"],
                               "desired_replicas": replicas, "ready_replicas": replicas,
                               "available_replicas": replicas})
            emit(run_record["run_id"], {"run_id": run_record["run_id"], "event": event, **fields})
        if on_finish:
            on_finish(run_record)
        return {
            "process_launched": True, "process_id": 43220,
            "process_started_at": "2026-01-01T00:00:00+00:00",
            "process_ended_at": "2026-01-01T00:00:01+00:00",
            "process_elapsed_seconds": 1.0, "exit_code": exit_code,
            "stdout_path": "fake/stdout.log", "stderr_path": "fake/stderr.log",
        }
    return run


class InlineThread:
    def __init__(self, *, target, args, **_kwargs):
        self.target, self.args = target, args

    def start(self):
        self.target(*self.args)


class HeldThread:
    def __init__(self, *, target, args, **_kwargs):
        self.target, self.args = target, args

    def start(self):
        return None


class FailureInjectionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parents[1])
        root = Path(self.temp.name)
        self.state = root / "recovery.json"
        self.history = root / "history.json"
        self.coordination = root / "coordination.json"
        self.run_status = root / "run-status.json"
        self.artifacts = root / "runs"
        self.clock = [100.0]

    def tearDown(self):
        self.temp.cleanup()

    def manager(self, **kwargs):
        kwargs.setdefault("runner", successful_fake_runner)
        kwargs.setdefault("guarded_process_scanner", lambda: {"unknown_command_lines": 0, "matches": []})
        kwargs.setdefault("context_reader", lambda: "docker-desktop")
        return FailureInjectionManager(
            enabled=lambda: True,
            readiness=lambda: READY_CHECKS,
            snapshot=kwargs.pop("snapshot", lambda name: READY_SNAPSHOTS.get(name)),
            scale_permission=lambda _service: True,
            state_path=self.state,
            history_file=self.history,
            coordination_file=self.coordination,
            run_status_file=self.run_status,
            artifacts_dir=self.artifacts,
            monotonic=lambda: self.clock[0],
            thread_factory=kwargs.pop("thread_factory", InlineThread),
            **kwargs,
        )

    def confirm(self, manager, scenario="ProductCatalog", duration=90):
        return manager.issue_confirmation(scenario, duration)["confirmation_token"]

    def prepare_stale_run_with_journal(self, events, *, scenario="ProductCatalog"):
        """Persist an active run and a separate runner journal without replaying it."""
        manager = self.manager(thread_factory=HeldThread)
        run = manager.start(scenario, 90, self.confirm(manager, scenario))
        run_id = run["run_id"]
        run_dir = self.artifacts / run_id
        run_dir.mkdir(parents=True)
        journal = run_dir / "milestones.jsonl"
        with journal.open("w", encoding="utf-8") as stream:
            for event in events:
                stream.write(json.dumps({"run_id": run_id, **event}) + "\n")
        restarted = self.manager(process_alive=lambda _pid: False)
        return restarted, run_id, journal

    @staticmethod
    def valid_journal_events(target="productcatalogservice", *, through="recovery_verified"):
        scenario = {
            "productcatalogservice": "ProductCatalog",
            "cartservice": "Cart",
            "checkoutservice": "Checkout",
        }[target]
        events = [
            {"event": "script_entry", "timestamp": "2026-01-01T00:00:00Z"},
            {"event": "runner_started", "timestamp": "2026-01-01T00:00:01Z",
             "scenario": scenario, "duration_seconds": 90},
            {"event": "target_scaled_down", "timestamp": "2026-01-01T00:00:02Z",
             "deployment": target, "requested_replicas": 0},
            {"event": "target_unavailable", "timestamp": "2026-01-01T00:00:03Z",
             "deployment": target, "desired_replicas": 0, "ready_replicas": 0,
             "available_replicas": 0},
            {"event": "fault_activated", "timestamp": "2026-01-01T00:00:04Z",
             "deployment": target},
            {"event": "duration_completed", "timestamp": "2026-01-01T00:01:34Z",
             "deployment": target, "requested_duration_seconds": 90,
             "measured_outage_seconds": 90},
            {"event": "recovery_started", "timestamp": "2026-01-01T00:01:35Z",
             "deployment": target},
            {"event": "recovery_verified", "timestamp": "2026-01-01T00:01:36Z",
             "deployment": target, "desired_replicas": 1, "ready_replicas": 1,
             "available_replicas": 1},
        ]
        final_index = next(i for i, event in enumerate(events) if event["event"] == through)
        return events[:final_index + 1]

    def reconcile_journal(self, events, *, scenario="ProductCatalog"):
        manager, run_id, journal = self.prepare_stale_run_with_journal(
            events, scenario=scenario,
        )
        result = manager.reconcile_stale_coordination(run_id, f"RECONCILE {run_id}")
        return result["run"], journal

    def test_reconciliation_replays_valid_milestone_journal_missing_from_persisted_run(self):
        run, _journal = self.reconcile_journal(self.valid_journal_events())

        self.assertEqual(
            [item["event"] for item in run["milestones"]],
            [
                "script_entry", "runner_started", "target_scaled_down",
                "target_unavailable", "fault_activated", "duration_completed",
                "recovery_started", "recovery_verified",
            ],
        )
        self.assertTrue(run["script_entry_verified"])
        self.assertTrue(run["fault_activated"])
        self.assertTrue(run["duration_verified"])
        self.assertTrue(run["script_recovery_verified"])

    def test_reconciliation_preserves_fault_activation_independently(self):
        run, _journal = self.reconcile_journal(
            self.valid_journal_events(through="fault_activated"),
        )

        self.assertTrue(run["fault_activated"])
        self.assertFalse(run["duration_verified"])
        self.assertFalse(run.get("script_recovery_verified", False))
        self.assertEqual(run["execution_outcome"], "not_verified")

    def test_reconciliation_preserves_duration_completion_independently(self):
        run, _journal = self.reconcile_journal(
            self.valid_journal_events(through="duration_completed"),
        )

        self.assertTrue(run["fault_activated"])
        self.assertTrue(run["duration_verified"])
        self.assertEqual(run["measured_outage_seconds"], 90)
        self.assertFalse(run.get("script_recovery_verified", False))
        self.assertEqual(run["execution_outcome"], "not_verified")

    def test_reconciliation_accepts_finite_measured_duration(self):
        run, _journal = self.reconcile_journal(
            self.valid_journal_events(through="duration_completed"),
        )

        self.assertTrue(run["duration_verified"])
        self.assertEqual(run["measured_outage_seconds"], 90)

    def test_reconciliation_rejects_non_finite_or_non_numeric_measured_duration(self):
        missing = object()
        invalid_values = (float("inf"), float("nan"), float("-inf"), True, "90", None, missing)

        for measured in invalid_values:
            with self.subTest(measured=repr(measured)):
                events = self.valid_journal_events(through="fault_activated")
                duration_event = {
                    "event": "duration_completed",
                    "timestamp": "2026-01-01T00:01:34Z",
                    "deployment": "productcatalogservice",
                    "requested_duration_seconds": 90,
                }
                if measured is not missing:
                    duration_event["measured_outage_seconds"] = measured
                events.append(duration_event)

                run, _journal = self.reconcile_journal(events)

                self.assertFalse(run["duration_verified"])
                self.assertNotIn(
                    "duration_completed",
                    [item["event"] for item in run["milestones"]],
                )

    def test_reconciliation_preserves_recovery_milestone_without_claiming_process_success(self):
        run, _journal = self.reconcile_journal(self.valid_journal_events())

        self.assertTrue(run["script_recovery_verified"])
        self.assertIn("recovery_verified", [item["event"] for item in run["milestones"]])
        self.assertEqual(run["recovery_status"], "reconciled")
        self.assertIsNone(run.get("process_exit_success"))
        self.assertEqual(run["execution_outcome"], "not_verified")

    def test_reconciliation_accepts_early_recovery_without_duration_completion(self):
        events = self.valid_journal_events(through="fault_activated")
        events.extend([
            {"event": "recovery_started", "timestamp": "2026-01-01T00:00:05Z",
             "deployment": "productcatalogservice"},
            {"event": "recovery_verified", "timestamp": "2026-01-01T00:00:06Z",
             "deployment": "productcatalogservice", "desired_replicas": 1,
             "ready_replicas": 1, "available_replicas": 1},
        ])

        run, _journal = self.reconcile_journal(events)

        self.assertTrue(run["fault_activated"])
        self.assertFalse(run["duration_verified"])
        self.assertTrue(run["script_recovery_verified"])
        self.assertIsNone(run.get("process_exit_success"))
        self.assertEqual(run["execution_outcome"], "not_verified")

    def test_reconciliation_does_not_infer_process_success_from_missing_pid_or_recovery(self):
        events = self.valid_journal_events()
        run, _journal = self.reconcile_journal(events)

        self.assertIsNone(run.get("process_id"))
        self.assertIsNone(run.get("process_exit_success"))
        self.assertNotEqual(run["execution_outcome"], "completed")
        self.assertEqual(run["execution_outcome"], "not_verified")

    def test_reconciliation_ignores_malformed_duplicate_and_out_of_order_journal_entries(self):
        events = self.valid_journal_events(through="fault_activated")
        duplicate_fault = dict(events[-1])
        early_recovery = {
            "event": "recovery_verified", "timestamp": "2026-01-01T00:00:05Z",
            "deployment": "productcatalogservice", "desired_replicas": 1,
            "ready_replicas": 1, "available_replicas": 1,
        }
        valid_tail = self.valid_journal_events()[5:]
        manager, run_id, journal = self.prepare_stale_run_with_journal(events)
        with journal.open("a", encoding="utf-8") as stream:
            stream.write(json.dumps({"run_id": run_id, **duplicate_fault}) + "\n")
            stream.write("{malformed journal record\n")
            stream.write(json.dumps({"run_id": run_id, **early_recovery}) + "\n")
            stream.write(json.dumps({
                "run_id": "e" * 32,
                "event": "duration_completed",
                "timestamp": "2026-01-01T00:01:33Z",
                "deployment": "productcatalogservice",
                "requested_duration_seconds": 90,
                "measured_outage_seconds": 90,
            }) + "\n")
            stream.write(json.dumps({
                "run_id": run_id,
                "event": "duration_completed",
                "timestamp": "2026-01-01T00:01:33",
                "deployment": "productcatalogservice",
                "requested_duration_seconds": 90,
                "measured_outage_seconds": 90,
            }) + "\n")
            for event in valid_tail:
                stream.write(json.dumps({"run_id": run_id, **event}) + "\n")

        result = manager.reconcile_stale_coordination(run_id, f"RECONCILE {run_id}")
        run = result["run"]
        milestones = run["milestones"]
        fault_entries = [item for item in milestones if item["event"] == "fault_activated"]
        recovery_entries = [item for item in milestones if item["event"] == "recovery_verified"]

        self.assertEqual(len(fault_entries), 1)
        self.assertEqual(len(recovery_entries), 1)
        self.assertEqual(recovery_entries[0]["timestamp"], "2026-01-01T00:01:36Z")
        self.assertTrue(run["fault_activated"])
        self.assertTrue(run["duration_verified"])
        self.assertTrue(run["script_recovery_verified"])
        self.assertIsNone(run.get("process_exit_success"))
        self.assertNotEqual(run["execution_outcome"], "completed")

    def test_allowlist_has_only_three_fixed_deployment_mappings(self):
        self.assertEqual(SCENARIO_TARGETS, {
            "ProductCatalog": "productcatalogservice",
            "Cart": "cartservice",
            "Checkout": "checkoutservice",
            "Payment": "paymentservice",
            "Recommendation": "recommendationservice",
            "Currency": "currencyservice",
        })
        for scenario in ("FrontendNetwork", "arbitrary", "Unknown"):
            with self.subTest(scenario=scenario), self.assertRaises(InjectionError):
                validate_scenario(scenario)

    def test_currencyservice_scenario_validation_and_dispatch(self):
        self.assertEqual(validate_scenario("Currency"), "Currency")
        self.assertEqual(SCENARIO_TARGETS["Currency"], "currencyservice")
        self.assertIn("Currency", SCENARIO_ACTIONS)
        # Test recovery script allowed deployment targets include currencyservice
        recover_script = PROJECT_ROOT / "scripts" / "failure-scenarios" / "Recover-OnlineBoutiqueFailure.ps1"
        recover_text = recover_script.read_text(encoding="utf-8-sig")
        self.assertIn("'currencyservice'", recover_text)
        # Test invoke script includes Currency in ValidateSet and deploymentByScenario
        invoke_script = PROJECT_ROOT / "scripts" / "failure-scenarios" / "Invoke-OnlineBoutiqueFailure.ps1"
        invoke_text = invoke_script.read_text(encoding="utf-8-sig")
        self.assertIn("'Currency'", invoke_text)
        self.assertIn("Currency = 'currencyservice'", invoke_text)

    def test_duration_validation_rejects_noninteger_and_out_of_bounds(self):
        for value in (59, 181, True, 90.0, "90"):
            with self.subTest(value=value), self.assertRaises(InjectionError):
                validate_duration(value)
        self.assertEqual(validate_duration(90), 90)

    def test_readiness_checker_output_is_parsed_by_component(self):
        checks = parse_readiness_output(
            "READY     PostgreSQL: connected\n"
            "NOT READY Kubernetes service cartservice: no Ready pod\n"
            "BLOCKED   Failure-script context: wrong context\n"
        )
        self.assertEqual([item["status"] for item in checks], ["READY", "NOT READY", "BLOCKED"])
        self.assertEqual(checks[1]["component"], "Kubernetes service cartservice")

    def test_local_access_requires_loopback_exact_https_origin_and_https_transport(self):
        def request(client, host="localhost:8000", origin="https://localhost:5173", forwarded=None, scheme="https"):
            headers = [(b"host", host.encode())]
            if origin is not None:
                headers.append((b"origin", origin.encode()))
            if forwarded is not None:
                headers.append((b"x-forwarded-for", forwarded.encode()))
            return Request({
                "type": "http", "method": "POST", "path": "/",
                "headers": headers, "client": client, "scheme": scheme,
                "server": ("127.0.0.1", 8000), "query_string": b"",
            })

        _require_local_injection_request(request(("127.0.0.1", 45000)), mutation=True)
        for bad_request in (
            request(("192.168.1.4", 45000)),
            request(("127.0.0.1", 45000), origin="http://evil.example"),
            request(("127.0.0.1", 45000), origin="http://localhost:5173", scheme="http"),
            request(("127.0.0.1", 45000), scheme="http"),
            request(("127.0.0.1", 45000), origin=None),
            request(("127.0.0.1", 45000), host="demo.example:8000"),
            request(("127.0.0.1", 45000), forwarded="203.0.113.4"),
        ):
            with self.subTest(scope=bad_request.scope), self.assertRaises(HTTPException):
                _require_local_injection_request(bad_request, mutation=True)

    def test_loopback_launcher_accepts_literal_loopback_and_rejects_unsafe_binds(self):
        self.assertEqual(validate_loopback_bind("127.0.0.1"), "127.0.0.1")
        self.assertEqual(validate_loopback_bind("::1"), "::1")
        for host in ("0.0.0.0", "192.168.1.10", "localhost", "example.test"):
            with self.subTest(host=host), self.assertRaises(ValueError):
                validate_loopback_bind(host)

    def test_injection_feature_requires_launcher_capability_as_well_as_environment_flag(self):
        previous_env = os.environ.get("LIGHTRCA_ENABLE_FAILURE_INJECTION")
        previous_flag = app.state.failure_injection_loopback_verified
        try:
            os.environ["LIGHTRCA_ENABLE_FAILURE_INJECTION"] = "true"
            app.state.failure_injection_loopback_verified = False
            self.assertFalse(_failure_injection_enabled())
            app.state.failure_injection_loopback_verified = True
            self.assertTrue(_failure_injection_enabled())
        finally:
            app.state.failure_injection_loopback_verified = previous_flag
            if previous_env is None:
                os.environ.pop("LIGHTRCA_ENABLE_FAILURE_INJECTION", None)
            else:
                os.environ["LIGHTRCA_ENABLE_FAILURE_INJECTION"] = previous_env

    def test_recovery_state_blocks_confirmation(self):
        self.state.write_text("{}", encoding="utf-8")
        manager = self.manager()
        with self.assertRaisesRegex(InjectionError, "recovery-state"):
            manager.issue_confirmation("Cart", 90)

    def test_single_active_run_is_enforced(self):
        manager = self.manager(thread_factory=HeldThread)
        token = self.confirm(manager)
        manager.start("ProductCatalog", 90, token)
        self.assertEqual(manager.active_run()["execution_status"], "starting")
        with self.assertRaisesRegex(InjectionError, "already active"):
            manager.issue_confirmation("Cart", 90)

    def test_independent_managers_and_backend_process_are_blocked_by_shared_marker(self):
        manager = self.manager(thread_factory=HeldThread)
        manager.start("ProductCatalog", 90, self.confirm(manager))
        other_manager = self.manager()
        with self.assertRaisesRegex(InjectionError, "coordination"):
            other_manager.issue_confirmation("Cart", 90)

        child_code = r'''
import sys
from pathlib import Path
from backend.failure_injection import FailureInjectionManager, InjectionError
root = Path(sys.argv[1])
manager = FailureInjectionManager(
    enabled=lambda: True, readiness=lambda: [{"status":"READY"}],
    snapshot=lambda _: {"desired":1,"ready":1,"available":1},
    scale_permission=lambda _: True, runner=lambda *_: {},
    state_path=root / "recovery.json", history_file=root / "child-history.json",
    coordination_file=root / "coordination.json",
)
try:
    manager.issue_confirmation("Cart", 90)
except InjectionError as error:
    print(str(error))
else:
    raise SystemExit("unexpectedly accepted a concurrent run")
'''
        result = subprocess.run(
            [sys.executable, "-c", child_code, str(Path(self.temp.name))],
            cwd=Path(__file__).resolve().parents[1], capture_output=True, text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("coordination", result.stdout)

    def test_abandoned_marker_blocks_after_manager_restart_until_explicit_reconciliation(self):
        first = self.manager(thread_factory=HeldThread)
        first.start("Cart", 90, self.confirm(first, "Cart"))
        restarted = self.manager(process_alive=lambda _pid: False)
        report = restarted.readiness_report()
        self.assertTrue(report["requires_operator_reconciliation"])
        self.assertFalse(report["scenarios"][0]["available"])
        tracked = restarted.run_status(first.active_run()["run_id"])
        self.assertTrue(tracked["requires_operator_reconciliation"])
        self.assertEqual(tracked["run"]["run_id"], first.active_run()["run_id"])
        milestone_dir = self.artifacts / first.active_run()["run_id"]
        milestone_dir.mkdir(parents=True)
        events = [
            {"run_id": first.active_run()["run_id"], "event": "runner_started", "timestamp": "2026-01-01T00:00:00Z"},
            {"run_id": first.active_run()["run_id"], "event": "target_unavailable", "timestamp": "2026-01-01T00:00:02Z",
             "deployment": "cartservice", "desired_replicas": 0, "ready_replicas": 0, "available_replicas": 0},
        ]
        (milestone_dir / "milestones.jsonl").write_text(
            "".join(json.dumps(event) + "\n" for event in events), encoding="utf-8",
        )
        refreshed = restarted.run_status(first.active_run()["run_id"])
        self.assertTrue(refreshed["run"]["fault_activated"])
        self.assertEqual(refreshed["run"]["execution_status"], "fault_activated")
        with self.assertRaisesRegex(InjectionError, "coordination"):
            restarted.issue_confirmation("ProductCatalog", 90)
        self.assertTrue(self.coordination.exists())
        self.assertEqual(restarted.status()["active"]["run_id"], first.active_run()["run_id"])

    def test_explicit_stale_reconciliation_verifies_state_audits_and_preserves_history_and_logs(self):
        first = self.manager(thread_factory=HeldThread)
        active = first.start("ProductCatalog", 90, self.confirm(first))
        run_id = active["run_id"]
        run_dir = self.artifacts / run_id
        run_dir.mkdir(parents=True)
        output_log = run_dir / "stdout.log"
        output_log.write_text("preserve diagnostic output\n", encoding="utf-8")

        restarted = self.manager(process_alive=lambda _pid: False)
        result = restarted.reconcile_stale_coordination(run_id, f"RECONCILE {run_id}")

        self.assertTrue(result["coordination_released"])
        self.assertFalse(self.coordination.exists())
        self.assertFalse(self.state.exists())
        self.assertEqual(output_log.read_text(encoding="utf-8"), "preserve diagnostic output\n")
        self.assertIsNone(restarted.status()["active"])
        self.assertEqual(restarted.status()["latest_run"]["run_id"], run_id)
        self.assertEqual(restarted.status()["latest_run"]["execution_status"], "not_verified")
        self.assertEqual(restarted.status()["latest_run"]["execution_outcome"], "not_verified")
        self.assertEqual(restarted.status()["latest_run"]["recovery_status"], "reconciled")
        self.assertFalse(restarted.status()["latest_run"]["fault_activated"])
        self.assertTrue(restarted.status()["latest_run"]["reconciliation"]["coordination_released"])
        self.assertEqual(restarted.history()[0]["run_id"], run_id)

    def test_stale_reconciliation_requires_exact_operator_confirmation(self):
        first = self.manager(thread_factory=HeldThread)
        active = first.start("Cart", 90, self.confirm(first, "Cart"))
        restarted = self.manager(process_alive=lambda _pid: False)
        with self.assertRaisesRegex(InjectionError, "confirmation"):
            restarted.reconcile_stale_coordination(active["run_id"], "RECONCILE wrong-run")
        self.assertTrue(self.coordination.exists())

    def test_stale_reconciliation_refuses_live_owner_or_runner_and_active_guarded_scripts(self):
        first = self.manager(thread_factory=HeldThread)
        active = first.start("ProductCatalog", 90, self.confirm(first))
        owner_pid = active["coordination_owner_pid"]
        live_owner = self.manager(process_alive=lambda pid: pid == owner_pid)
        with self.assertRaisesRegex(InjectionError, "still alive"):
            live_owner.reconcile_stale_coordination(active["run_id"], f"RECONCILE {active['run_id']}")

        coordination = json.loads(self.coordination.read_text(encoding="utf-8"))
        coordination["process_id"] = 887766
        self.coordination.write_text(json.dumps(coordination), encoding="utf-8")
        run_state = json.loads(self.run_status.read_text(encoding="utf-8"))
        run_state["active"]["process_id"] = 887766
        self.run_status.write_text(json.dumps(run_state), encoding="utf-8")
        live_runner = self.manager(process_alive=lambda pid: pid == 887766)
        with self.assertRaisesRegex(InjectionError, "still alive"):
            live_runner.reconcile_stale_coordination(active["run_id"], f"RECONCILE {active['run_id']}")

        active_script = self.manager(
            process_alive=lambda _pid: False,
            guarded_process_scanner=lambda: {"unknown_command_lines": 0, "matches": [{"ProcessId": 99}]},
        )
        with self.assertRaisesRegex(InjectionError, "guarded scenario/recovery process"):
            active_script.reconcile_stale_coordination(active["run_id"], f"RECONCILE {active['run_id']}")
        self.assertTrue(self.coordination.exists())

    def test_stale_reconciliation_fails_closed_on_unknown_process_scan_recovery_marker_or_replica_mismatch(self):
        first = self.manager(thread_factory=HeldThread)
        active = first.start("ProductCatalog", 90, self.confirm(first))
        run_id = active["run_id"]

        unknown = self.manager(process_alive=lambda _pid: False, guarded_process_scanner=lambda: None)
        with self.assertRaisesRegex(InjectionError, "Could not verify guarded PowerShell"):
            unknown.reconcile_stale_coordination(run_id, f"RECONCILE {run_id}")

        self.state.write_text('{"scenario":"ProductCatalog"}', encoding="utf-8")
        marker_present = self.manager(process_alive=lambda _pid: False)
        with self.assertRaisesRegex(InjectionError, "recovery-state marker exists"):
            marker_present.reconcile_stale_coordination(run_id, f"RECONCILE {run_id}")
        self.state.unlink()

        not_ready = self.manager(
            process_alive=lambda _pid: False,
            snapshot=lambda _service: {"desired": 1, "ready": 0, "available": 0},
        )
        with self.assertRaisesRegex(InjectionError, "do not match the saved original count"):
            not_ready.reconcile_stale_coordination(run_id, f"RECONCILE {run_id}")
        self.assertTrue(self.coordination.exists())

    def test_stale_reconciliation_rejects_record_disagreement_and_context_change(self):
        first = self.manager(thread_factory=HeldThread)
        active = first.start("ProductCatalog", 90, self.confirm(first))
        run_id = active["run_id"]

        coordination = json.loads(self.coordination.read_text(encoding="utf-8"))
        coordination["scenario"] = "Cart"
        self.coordination.write_text(json.dumps(coordination), encoding="utf-8")
        restarted = self.manager(process_alive=lambda _pid: False)
        with self.assertRaisesRegex(InjectionError, "records disagree"):
            restarted.reconcile_stale_coordination(run_id, f"RECONCILE {run_id}")
        self.assertTrue(self.coordination.exists())

        coordination["scenario"] = "ProductCatalog"
        self.coordination.write_text(json.dumps(coordination), encoding="utf-8")
        contexts = iter(("docker-desktop", "minikube"))
        context_changed = self.manager(
            process_alive=lambda _pid: False,
            context_reader=lambda: next(contexts),
        )
        with self.assertRaisesRegex(InjectionError, "changed during verification"):
            context_changed.reconcile_stale_coordination(run_id, f"RECONCILE {run_id}")
        self.assertTrue(self.coordination.exists())

    def test_guarded_process_scanner_uses_read_only_fixed_powershell_query(self):
        response = subprocess.CompletedProcess(
            args=[], returncode=0,
            stdout='{"unknown_command_lines":0,"matches":{"ProcessId":14488,"Name":"powershell.exe"}}',
            stderr="",
        )
        with patch("backend.failure_injection.shutil.which", return_value="C:/Windows/System32/WindowsPowerShell/v1.0/powershell.exe"), \
             patch("backend.failure_injection.subprocess.run", return_value=response) as run:
            found = _find_guarded_runner_processes()

        self.assertEqual(found, {"unknown_command_lines": 0, "matches": [{"ProcessId": 14488, "Name": "powershell.exe"}]})
        command = run.call_args.args[0]
        self.assertIn("-Command", command)
        query = command[-1]
        self.assertIn("Get-CimInstance Win32_Process", query)
        self.assertIn("Invoke-OnlineBoutiqueFailure\\.ps1", query)
        self.assertIn("Recover-OnlineBoutiqueFailure\\.ps1", query)

    def test_two_managers_read_the_same_persisted_run_status(self):
        first = self.manager(thread_factory=HeldThread)
        started = first.start("ProductCatalog", 90, self.confirm(first))
        second = self.manager(thread_factory=HeldThread)
        status = second.run_status(started["run_id"])
        self.assertIsNotNone(status)
        self.assertEqual(status["run"]["run_id"], started["run_id"])
        self.assertEqual(status["run"]["execution_status"], "starting")

    def test_coordination_released_only_after_runner_and_recovery_are_verified(self):
        manager = self.manager()
        manager.start("ProductCatalog", 90, self.confirm(manager))
        self.assertFalse(manager.coordination_file.exists())
        self.assertEqual(manager.history()[0]["recovery_status"], "verified")
        self.assertTrue(manager.history()[0]["coordination_released"])

    def test_uncertain_runner_or_failed_recovery_retains_coordination(self):
        manager = self.manager(runner=lambda *_: (_ for _ in ()).throw(RuntimeError("uncertain")))
        manager.start("ProductCatalog", 90, self.confirm(manager))
        self.assertTrue(manager.coordination_file.exists())
        self.assertEqual(manager.history()[0]["recovery_status"], "operator_reconciliation_required")
        with self.assertRaisesRegex(InjectionError, "coordination"):
            self.manager().issue_confirmation("Cart", 90)

        self.temp.cleanup()
        self.temp = tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parents[1])
        self.state = Path(self.temp.name) / "recovery.json"
        self.history = Path(self.temp.name) / "history.json"
        self.coordination = Path(self.temp.name) / "coordination.json"
        self.run_status = Path(self.temp.name) / "run-status.json"
        self.artifacts = Path(self.temp.name) / "runs"
        snapshots = dict(READY_SNAPSHOTS)
        def failed_recovery(run, duration, emit):
            snapshots["cartservice"] = {"desired": 1, "ready": 0, "available": 0}
            for event, fields in [
                ("runner_started", {}), ("target_scaled_down", {}),
                ("target_unavailable", {}), ("fault_activated", {}),
                ("duration_completed", {"requested_duration_seconds": duration,
                                         "measured_outage_seconds": duration}),
                ("recovery_started", {}),
            ]:
                emit(run["run_id"], {"run_id": run["run_id"], "event": event, **fields})
            return {"process_launched": True, "process_id": 43211,
                    "process_started_at": "2026-01-01T00:00:00+00:00",
                    "process_ended_at": "2026-01-01T00:01:00+00:00",
                    "process_elapsed_seconds": 60.0, "exit_code": 0}
        uncertain = self.manager(runner=failed_recovery, snapshot=lambda name: snapshots.get(name))
        uncertain.start("Cart", 90, self.confirm(uncertain, "Cart"))
        self.assertTrue(uncertain.coordination_file.exists())
        self.assertEqual(uncertain.history()[0]["recovery_status"], "operator_reconciliation_required")
        with self.assertRaisesRegex(InjectionError, "coordination"):
            self.manager().issue_confirmation("ProductCatalog", 90)

    def test_confirmation_expiry_and_token_reuse_are_rejected(self):
        manager = self.manager()
        token = self.confirm(manager)
        self.clock[0] += 91
        with self.assertRaisesRegex(InjectionError, "expired"):
            manager.start("ProductCatalog", 90, token)

        token = self.confirm(manager)
        manager.start("ProductCatalog", 90, token)
        with self.assertRaisesRegex(InjectionError, "invalid or has already been used"):
            manager.start("ProductCatalog", 90, token)

    def test_process_completion_verifies_recovery_records_history_and_incident(self):
        manager = self.manager(
            runner=successful_fake_runner,
            incident_reader=lambda: [{
                "incident_id": 987, "affected_service": "frontend",
                "evidence": [{"service": "productcatalogservice"}],
            }],
        )
        manager.start("ProductCatalog", 90, self.confirm(manager))
        self.assertIsNone(manager.active_run())
        run = manager.history()[0]
        self.assertEqual(run["execution_outcome"], "completed")
        self.assertEqual(run["recovery_status"], "verified")
        self.assertEqual(run["incident_detection_outcome"], "detected")
        self.assertEqual(run["incident_ids"], [987])
        self.assertEqual(run["measured_outage_seconds"], 90)
        self.assertTrue(run["fault_activated"])
        self.assertTrue(run["duration_verified"])
        self.assertTrue(run["process_launched"])
        self.assertTrue(run["process_exit_success"])
        self.assertEqual(run["process_elapsed_seconds"], 90.0)
        self.assertEqual(run["process_id"], 43210)
        self.assertEqual(run["stdout_path"], "fake/stdout.log")
        self.assertTrue(self.history.is_file())
        another_manager = self.manager(thread_factory=HeldThread)
        self.assertEqual(another_manager.status()["latest_run"]["run_id"], run["run_id"])
        self.assertEqual(another_manager.history()[0]["run_id"], run["run_id"])

    def test_guarded_launcher_captures_command_output_and_process_metadata_with_fake_process(self):
        if os.name != "nt":
            self.skipTest("PowerShell launch command is Windows-only")
        manager = self.manager()
        captured = {}

        class FakeProcess:
            pid = 54321
            def poll(self):
                return 0
            def wait(self):
                return 0

        def fake_popen(command, **kwargs):
            captured["command"] = command
            kwargs["stdout"].write(b"fake runner stdout\n")
            kwargs["stderr"].write(b"fake runner stderr\n")
            milestone_path = Path(command[command.index("-MilestonePath") + 1])
            milestone_path.write_text(json.dumps({
                "run_id": "a" * 32, "event": "script_entry",
                "timestamp": "2026-01-01T00:00:00+00:00",
            }) + "\n", encoding="utf-8")
            with milestone_path.open("a", encoding="utf-8") as stream:
                stream.write(json.dumps({
                    "run_id": "a" * 32, "event": "runner_started",
                    "timestamp": "2026-01-01T00:00:01+00:00",
                }) + "\n")
            return FakeProcess()

        received = []
        run = {
            "run_id": "a" * 32, "scenario": "ProductCatalog",
            "target_service": "productcatalogservice", "milestones": [],
            "coordination_owner_pid": os.getpid(),
        }
        manager._write_run_state(active=run, latest_run=None)
        with patch("backend.failure_injection.shutil.which", return_value=sys.executable), \
             patch("backend.failure_injection.subprocess.Popen", side_effect=fake_popen) as popen:
            result = manager._run_guarded_script(run, 90, lambda _run_id, event: received.append(event))

        command = captured["command"]
        self.assertEqual(command[0], str(Path(sys.executable).resolve()))
        self.assertIn("-Scenario", command)
        self.assertEqual(command[command.index("-Scenario") + 1], "ProductCatalog")
        self.assertEqual(command[command.index("-DurationSeconds") + 1], "90")
        self.assertIn("-LocalOrchestratorConfirmed", command)
        self.assertNotIn("-HandshakeOnly", command)
        self.assertEqual(result["exit_code"], 0)
        self.assertTrue(result["process_launched"])
        self.assertEqual(result["process_id"], 54321)
        self.assertEqual(result["powershell_executable_path"], command[0])
        self.assertEqual(result["process_command"], command)
        self.assertEqual(result["process_arguments"], command[1:])
        self.assertEqual(result["working_directory"], str(PROJECT_ROOT.resolve()))
        self.assertEqual(result["script_path"], str(SCENARIO_SCRIPT.resolve()))
        self.assertEqual(popen.call_args.kwargs["cwd"], Path(result["working_directory"]))
        self.assertEqual(
            popen.call_args.kwargs["creationflags"],
            getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200),
        )
        self.assertFalse(
            popen.call_args.kwargs["creationflags"] & getattr(subprocess, "DETACHED_PROCESS", 0x00000008),
        )
        self.assertIsNotNone(result["process_started_at"])
        self.assertIsNotNone(result["process_ended_at"])
        active_status = manager.run_status(run["run_id"])
        self.assertIsNotNone(active_status["active"])
        self.assertEqual(active_status["run"]["runner_exit_code"], 0)
        self.assertEqual(active_status["run"]["process_elapsed_seconds"], result["process_elapsed_seconds"])
        self.assertIn("fake runner stdout", Path(result["stdout_path"]).read_text(encoding="utf-8"))
        self.assertIn("fake runner stderr", Path(result["stderr_path"]).read_text(encoding="utf-8"))
        self.assertEqual([item["event"] for item in received], ["script_entry", "runner_started"])

    def test_launcher_rejects_missing_power_shell_before_popen(self):
        manager = self.manager()
        run = {"run_id": "a" * 32, "scenario": "ProductCatalog", "target_service": "productcatalogservice"}
        with patch("backend.failure_injection.shutil.which", return_value=None), \
             patch("backend.failure_injection.subprocess.Popen") as popen:
            with self.assertRaisesRegex(InjectionError, "not found on PATH"):
                manager._run_guarded_script(run, 90, lambda *_: None)
        popen.assert_not_called()

    def test_launcher_rejects_missing_script_before_popen(self):
        manager = self.manager()
        run = {"run_id": "a" * 32, "scenario": "ProductCatalog", "target_service": "productcatalogservice"}
        with patch("backend.failure_injection.shutil.which", return_value=sys.executable), \
             patch("backend.failure_injection.SCENARIO_SCRIPT", Path(self.temp.name) / "missing.ps1"), \
             patch("backend.failure_injection.subprocess.Popen") as popen:
            with self.assertRaisesRegex(InjectionError, "Could not resolve"):
                manager._run_guarded_script(run, 90, lambda *_: None)
        popen.assert_not_called()

    def test_process_creation_error_is_recorded_and_keeps_reconciliation_lock(self):
        manager = self.manager()
        manager.runner = manager._run_guarded_script
        with patch("backend.failure_injection.shutil.which", return_value=sys.executable), \
             patch("backend.failure_injection.subprocess.Popen", side_effect=OSError("simulated executable startup failure")):
            manager.start("ProductCatalog", 90, self.confirm(manager))
        run = manager.history()[0]
        self.assertFalse(run["process_launched"])
        self.assertIn("simulated executable startup failure", run["runner_error"])
        self.assertIn("simulated executable startup failure", run["launch_error"])
        self.assertTrue(run["requires_operator_reconciliation"])
        self.assertTrue(manager.coordination_file.exists())

    def test_zero_exit_without_script_entry_handshake_is_not_verified(self):
        events = ["runner_started", "target_scaled_down", "target_unavailable", "fault_activated",
                  "duration_completed", "recovery_started", "recovery_verified"]
        manager = self.manager(runner=simulated_runner(
            events, measured_seconds=90, omit_script_entry=True,
        ))
        manager.start("ProductCatalog", 90, self.confirm(manager))
        run = manager.history()[0]
        self.assertEqual(run["execution_outcome"], "not_verified")
        self.assertFalse(run["script_started"])
        self.assertFalse(run["script_entry_verified"])

    def test_script_entry_precedes_kubectl_check_and_startup_errors_are_forced_nonzero(self):
        script = SCENARIO_SCRIPT.read_text(encoding="utf-8-sig")
        param_end = script.index("\n)")
        entry = script.index("event = 'script_entry'")
        diagnostic_exit = script.index("if ($HandshakeOnly) { exit 0 }")
        kubectl_check = script.index("Get-Command kubectl")
        self.assertLess(param_end, entry)
        self.assertLess(entry, diagnostic_exit)
        self.assertLess(diagnostic_exit, kubectl_check)
        self.assertIn("Failure runner error:", script)
        self.assertRegex(script, r"trap\s*\{[\s\S]*?exit 1")

    @unittest.skipUnless(os.name == "nt" and shutil.which("powershell.exe"), "Windows PowerShell is unavailable")
    def test_handshake_only_runtime_emits_entry_and_never_invokes_kubectl(self):
        powershell = shutil.which("powershell.exe")
        with tempfile.TemporaryDirectory(dir=PROJECT_ROOT) as temp_dir:
            temp = Path(temp_dir)
            milestone_path = temp / "milestones.jsonl"
            kubectl_marker = temp / "kubectl-was-called.txt"
            kubectl_stub = temp / "kubectl.cmd"
            kubectl_stub.write_text(
                '@echo off\r\necho called>> "%LIGHTRCA_TEST_MARKER%"\r\nexit /b 17\r\n',
                encoding="ascii",
            )
            env = os.environ.copy()
            env["PATH"] = f"{temp}{os.pathsep}{env.get('PATH', '')}"
            env["LIGHTRCA_TEST_MARKER"] = str(kubectl_marker)
            command = [
                powershell, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                "-File", str(SCENARIO_SCRIPT.resolve()),
                "-Scenario", "ProductCatalog", "-Namespace", "default",
                "-DurationSeconds", "90", "-RunId", "b" * 32,
                "-MilestonePath", str(milestone_path), "-HandshakeOnly",
            ]
            result = subprocess.run(
                command, cwd=PROJECT_ROOT, env=env, stdin=subprocess.DEVNULL,
                capture_output=True, text=True, timeout=25, check=False,
            )
            self.assertEqual(result.returncode, 0, msg=result.stderr or result.stdout)
            milestones = [json.loads(line) for line in milestone_path.read_text(encoding="utf-8").splitlines()]
            self.assertEqual(len(milestones), 1)
            self.assertEqual(milestones[0]["event"], "script_entry")
            self.assertEqual(milestones[0]["run_id"], "b" * 32)
            self.assertFalse(kubectl_marker.exists(), "diagnostic mode invoked kubectl")

    @unittest.skipUnless(os.name == "nt" and shutil.which("powershell.exe"), "Windows PowerShell is unavailable")
    def test_backend_process_group_flags_allow_script_entry_without_detaching_process(self):
        powershell = shutil.which("powershell.exe")
        with tempfile.TemporaryDirectory(prefix=".lightrca-popen-handshake-", dir=PROJECT_ROOT) as temp_dir:
            temp = Path(temp_dir)
            milestone_path = temp / "milestones.jsonl"
            kubectl_marker = temp / "kubectl-was-called.txt"
            kubectl_stub = temp / "kubectl.cmd"
            kubectl_stub.write_text(
                '@echo off\r\necho called>> "%LIGHTRCA_TEST_MARKER%"\r\nexit /b 17\r\n',
                encoding="ascii",
            )
            env = os.environ.copy()
            env["PATH"] = str(temp)
            env["LIGHTRCA_TEST_MARKER"] = str(kubectl_marker)
            command = [
                powershell, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                "-File", str(SCENARIO_SCRIPT.resolve()),
                "-Scenario", "ProductCatalog", "-Namespace", "default",
                "-DurationSeconds", "90", "-RunId", "f" * 32,
                "-MilestonePath", str(milestone_path), "-HandshakeOnly",
            ]
            process_flags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)
            self.assertFalse(process_flags & getattr(subprocess, "DETACHED_PROCESS", 0x00000008))
            with (temp / "stdout.log").open("wb") as stdout_file, (temp / "stderr.log").open("wb") as stderr_file:
                process = subprocess.Popen(
                    command, cwd=PROJECT_ROOT, env=env, stdin=subprocess.DEVNULL,
                    stdout=stdout_file, stderr=stderr_file, shell=False,
                    creationflags=process_flags,
                )
                self.assertEqual(process.wait(timeout=25), 0)
            milestones = [json.loads(line) for line in milestone_path.read_text(encoding="utf-8").splitlines()]
            self.assertEqual([item["event"] for item in milestones], ["script_entry"])
            self.assertFalse(kubectl_marker.exists(), "handshake test invoked its kubectl stub")

    @unittest.skipUnless(os.name == "nt" and shutil.which("powershell.exe"), "Windows PowerShell is unavailable")
    def test_preflight_runtime_failure_captures_error_and_never_reaches_workload_or_recovery_commands(self):
        powershell = shutil.which("powershell.exe")
        with tempfile.TemporaryDirectory(dir=PROJECT_ROOT) as temp_dir:
            temp = Path(temp_dir)
            milestone_path = temp / "milestones.jsonl"
            kubectl_log = temp / "kubectl-arguments.log"
            kubectl_stub = temp / "kubectl.cmd"
            kubectl_stub.write_text(
                '@echo off\r\necho %*>> "%LIGHTRCA_TEST_KUBECTL_LOG%"\r\nexit /b 17\r\n',
                encoding="ascii",
            )
            env = os.environ.copy()
            # Only the stub is on PATH, so neither this test nor the runner can
            # resolve the real kubectl executable.
            env["PATH"] = str(temp)
            env["LIGHTRCA_TEST_KUBECTL_LOG"] = str(kubectl_log)
            command = [
                powershell, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                "-File", str(SCENARIO_SCRIPT.resolve()),
                "-Scenario", "ProductCatalog", "-Namespace", "default",
                "-DurationSeconds", "90", "-RunId", "c" * 32,
                "-MilestonePath", str(milestone_path),
            ]
            result = subprocess.run(
                command, cwd=PROJECT_ROOT, env=env, stdin=subprocess.DEVNULL,
                capture_output=True, text=True, timeout=25, check=False,
            )

            self.assertNotEqual(result.returncode, 0, msg="preflight failure unexpectedly returned success")
            self.assertIn("kubectl command failed", result.stderr)
            milestones = [json.loads(line) for line in milestone_path.read_text(encoding="utf-8").splitlines()]
            self.assertEqual([event["event"] for event in milestones], ["script_entry", "runner_started"])
            self.assertEqual(milestones[0]["run_id"], "c" * 32)
            self.assertTrue(kubectl_log.is_file(), "the isolated kubectl stub was not invoked")
            kubectl_commands = kubectl_log.read_text(encoding="utf-8").splitlines()
            self.assertEqual(kubectl_commands, ["config current-context"])
            forbidden = ("scale", "apply", "delete", "patch", "Recover-OnlineBoutiqueFailure")
            self.assertFalse(any(token in line for line in kubectl_commands for token in forbidden))

    def test_failed_preflight_exit_preserves_captured_error_and_retains_coordination(self):
        manager = self.manager()
        manager.runner = manager._run_guarded_script
        class FailedPreflightProcess:
            pid = 54322
            def poll(self):
                return 1
            def wait(self):
                return 1

        def fake_popen(command, **kwargs):
            kwargs["stderr"].write(b"Failure runner error: kubectl is not available on PATH.\n")
            milestone_path = Path(command[command.index("-MilestonePath") + 1])
            milestone_path.write_text(json.dumps({
                "run_id": manager.active_run()["run_id"], "event": "script_entry",
                "timestamp": "2026-01-01T00:00:00+00:00",
            }) + "\n", encoding="utf-8")
            return FailedPreflightProcess()

        with patch("backend.failure_injection.shutil.which", return_value=sys.executable), \
             patch("backend.failure_injection.subprocess.Popen", side_effect=fake_popen):
            manager.start("ProductCatalog", 90, self.confirm(manager))
        run = manager.history()[0]
        self.assertEqual(run["execution_outcome"], "failed")
        self.assertTrue(run["script_entry_verified"])
        self.assertFalse(run["fault_activated"])
        self.assertTrue(run["requires_operator_reconciliation"])
        self.assertTrue(manager.coordination_file.exists())
        self.assertIn("kubectl is not available", Path(run["stderr_path"]).read_text(encoding="utf-8"))
        self.assertEqual(run["process_exit_success"], False)

    def test_early_clean_exit_is_not_reported_as_an_executed_failure(self):
        manager = self.manager(runner=simulated_runner(
            ["runner_started", "scenario_not_activated"], exit_code=0,
        ))
        manager.start("ProductCatalog", 90, self.confirm(manager))
        run = manager.history()[0]
        self.assertEqual(run["execution_outcome"], "not_verified")
        self.assertFalse(run["fault_activated"])
        self.assertFalse(run["duration_verified"])
        self.assertEqual(run["recovery_status"], "not_required")
        self.assertFalse(manager.coordination_file.exists())

    def test_nonzero_process_exit_is_failed_even_when_recovery_is_verified(self):
        events = ["runner_started", "target_scaled_down", "target_unavailable", "fault_activated",
                  "duration_completed", "recovery_started", "recovery_verified"]
        manager = self.manager(runner=simulated_runner(events, exit_code=7, measured_seconds=90))
        manager.start("Cart", 90, self.confirm(manager, "Cart"))
        run = manager.history()[0]
        self.assertEqual(run["execution_outcome"], "failed")
        self.assertEqual(run["recovery_status"], "verified")
        self.assertFalse(manager.coordination_file.exists())

    def test_zero_ready_never_observed_means_not_verified(self):
        events = ["runner_started", "target_scaled_down", "recovery_started", "recovery_verified"]
        manager = self.manager(runner=simulated_runner(events))
        manager.start("ProductCatalog", 90, self.confirm(manager))
        run = manager.history()[0]
        self.assertEqual(run["execution_outcome"], "not_verified")
        self.assertFalse(run["fault_activated"])
        self.assertEqual(run["recovery_status"], "verified")

    def test_duration_not_completed_is_not_reported_as_success(self):
        events = ["runner_started", "target_scaled_down", "target_unavailable", "fault_activated",
                  "recovery_started", "recovery_verified"]
        manager = self.manager(runner=simulated_runner(events))
        manager.start("Checkout", 90, self.confirm(manager, "Checkout"))
        run = manager.history()[0]
        self.assertEqual(run["execution_outcome"], "not_verified")
        self.assertTrue(run["fault_activated"])
        self.assertFalse(run["duration_verified"])
        self.assertEqual(run["recovery_status"], "verified")

    def test_live_non_finite_duration_milestone_is_not_accepted(self):
        events = ["runner_started", "target_scaled_down", "target_unavailable", "fault_activated",
                  "duration_completed", "recovery_started", "recovery_verified"]
        manager = self.manager(runner=simulated_runner(events, measured_seconds=float("inf")))

        manager.start("ProductCatalog", 90, self.confirm(manager))

        run = manager.history()[0]
        self.assertTrue(run["fault_activated"])
        self.assertFalse(run["duration_verified"])
        self.assertIsNone(run["measured_outage_seconds"])
        self.assertEqual(run["recovery_status"], "verified")
        self.assertNotEqual(run["execution_outcome"], "completed")

    def test_recovery_failure_retains_coordination_and_requires_reconciliation(self):
        def fail_recovery(run):
            self.state.write_text('{"scenario":"ProductCatalog"}', encoding="utf-8")
        events = ["runner_started", "target_scaled_down", "target_unavailable", "fault_activated",
                  "duration_completed", "recovery_started"]
        manager = self.manager(runner=simulated_runner(
            events, measured_seconds=90, on_finish=fail_recovery,
        ))
        manager.start("ProductCatalog", 90, self.confirm(manager))
        run = manager.history()[0]
        self.assertEqual(run["recovery_status"], "recovery_required")
        self.assertTrue(run["requires_operator_reconciliation"])
        self.assertTrue(manager.coordination_file.exists())
        self.assertTrue(manager.status()["requires_operator_reconciliation"])
        self.assertEqual(
            manager._read_coordination()["phase"],
            "operator_reconciliation_required",
        )

    def test_failed_process_and_unrestored_target_are_reported_separately(self):
        snapshots = dict(READY_SNAPSHOTS)
        def snapshot(name):
            return snapshots.get(name)
        def failed_runner(run, _duration, emit):
            snapshots["cartservice"] = {"desired": 1, "ready": 0, "available": 0}
            self.state.write_text("{\"scenario\":\"Cart\"}", encoding="utf-8")
            for event in ("runner_started", "target_scaled_down", "target_unavailable", "fault_activated", "recovery_started"):
                emit(run["run_id"], {"run_id": run["run_id"], "event": event})
            return {"process_launched": True, "process_id": 43212,
                    "process_started_at": "2026-01-01T00:00:00+00:00",
                    "process_ended_at": "2026-01-01T00:00:01+00:00",
                    "process_elapsed_seconds": 1.0, "exit_code": 1}

        manager = FailureInjectionManager(
            enabled=lambda: True, readiness=lambda: READY_CHECKS,
            snapshot=snapshot, scale_permission=lambda _service: True,
            runner=failed_runner,
            incident_reader=lambda: [], state_path=self.state,
            history_file=self.history, coordination_file=self.coordination,
            run_status_file=self.run_status, artifacts_dir=self.artifacts,
            monotonic=lambda: self.clock[0],
            thread_factory=InlineThread,
        )
        manager.start("Cart", 90, self.confirm(manager, "Cart"))
        run = manager.history()[0]
        self.assertEqual(run["execution_outcome"], "failed")
        self.assertEqual(run["recovery_status"], "recovery_required")
        self.assertEqual(run["incident_detection_outcome"], "not_detected")
        self.assertEqual(manager.status()["recovery_required"], True)
        self.assertTrue(manager.coordination_file.exists())

    def test_invalid_confirmation_binding_is_rejected_and_consumed(self):
        manager = self.manager()
        token = self.confirm(manager, "Cart", 90)
        with self.assertRaisesRegex(InjectionError, "does not match"):
            manager.start("Cart", 120, token)
        with self.assertRaisesRegex(InjectionError, "invalid or has already been used"):
            manager.start("Cart", 90, token)


if __name__ == "__main__":
    unittest.main()
