import os
import unittest
from datetime import datetime, timezone
from io import StringIO
from types import SimpleNamespace
from contextlib import redirect_stdout
from unittest.mock import Mock, patch

from collector import main


def _pod(name, service=None, namespace="default", uid=None):
    labels = {"app": service} if service else {}
    return SimpleNamespace(
        metadata=SimpleNamespace(
            name=name,
            namespace=namespace,
            uid=uid if uid is not None else f"uid-{name}",
            labels=labels,
        )
    )


class RecordingMetricCursor:
    def __init__(self):
        self.calls = []
        self.rowcount = 0

    def execute(self, query, values):
        self.calls.append((query, values))
        self.rowcount = 1
        self.values = values


class DeduplicatingMetricCursor(RecordingMetricCursor):
    def __init__(self, historical_rows=None):
        super().__init__()
        self.identities = set()
        self.historical_rows = list(historical_rows or [])
        self.inserted_rows = []

    def execute(self, query, values):
        self.calls.append((query, values))
        identity = (values[3], values[4], values[5], values[0])
        if identity in self.identities:
            self.rowcount = 0
            return
        self.identities.add(identity)
        self.inserted_rows.append(values)
        self.values = values
        self.rowcount = 1


def _metric_item(
    pod_name="checkoutservice-abc-123",
    namespace="default",
    timestamp="2026-10-26T11:19:54Z",
    containers=None,
):
    return {
        "metadata": {"name": pod_name, "namespace": namespace},
        "timestamp": timestamp,
        "containers": containers or [
            {"name": "server", "usage": {"cpu": "100m", "memory": "10Mi"}}
        ],
    }


class LogFreshnessTests(unittest.TestCase):
    def test_kubernetes_timestamp_is_kept_for_plain_log(self):
        records = main.parse_log_line(
            '2026-10-26T11:19:54.123456Z payment failed'
        )

        self.assertEqual(len(records), 1)
        self.assertEqual(records[0][0], datetime(2026, 10, 26, 11, 19, 54, 123456, tzinfo=timezone.utc))
        self.assertEqual(records[0][2], "payment failed")


    def test_json_timestamp_takes_precedence_over_kubernetes_prefix(self):
        records = main.parse_log_line(
            '2026-10-26T11:19:54Z '
            '{"severity":"ERROR","timestamp":"2026-10-26T11:19:50Z","message":"failed"}'
        )

        self.assertEqual(records[0][0], datetime(2026, 10, 26, 11, 19, 50, tzinfo=timezone.utc))
        self.assertEqual(records[0][1:3], ("ERROR", "failed"))

    def test_same_event_hash_is_stable_but_later_repeat_is_distinct(self):
        first = datetime(2026, 10, 26, 11, 19, 54, tzinfo=timezone.utc)
        later = datetime(2026, 10, 26, 11, 20, 24, tzinfo=timezone.utc)

        self.assertEqual(main.make_log_hash("pod-1", "failed", first), main.make_log_hash("pod-1", "failed", first))
        self.assertNotEqual(main.make_log_hash("pod-1", "failed", first), main.make_log_hash("pod-1", "failed", later))

    def test_collector_requests_timestamped_kubernetes_logs(self):
        pod = _pod("checkoutservice-abc-123", "checkoutservice")

        class PodApi:
            def list_namespaced_pod(self, namespace):
                return SimpleNamespace(items=[pod])

            def read_namespaced_pod_log(self, **kwargs):
                self.log_request = kwargs
                return "2026-10-26T11:19:54Z payment failed"

        class Cursor:
            rowcount = 1

            def execute(self, query, values):
                self.values = values

        api = PodApi()
        cursor = Cursor()
        selected = [(pod, "checkoutservice")]

        self.assertEqual(main.collect_logs(api, cursor, "default", selected), 1)
        self.assertIs(api.log_request["timestamps"], True)
        self.assertEqual(cursor.values[0], datetime(2026, 10, 26, 11, 19, 54, tzinfo=timezone.utc))
        self.assertEqual(cursor.values[1], "checkoutservice")

    def test_inaccessible_pod_log_is_skipped_without_printing_error_text(self):
        pod = _pod("frontend-abc-123", "frontend")

        class PodApi:
            def read_namespaced_pod_log(self, **kwargs):
                raise RuntimeError("SYNTHETIC_SECRET_MUST_NOT_APPEAR")

        class Cursor:
            def execute(self, *args):
                self.fail("no log should be inserted")

        output = StringIO()
        with redirect_stdout(output):
            count = main.collect_logs(PodApi(), Cursor(), "default", [(pod, "frontend")])

        self.assertEqual(count, 0)
        self.assertNotIn("SYNTHETIC_SECRET_MUST_NOT_APPEAR", output.getvalue())


class CollectorSelectionTests(unittest.TestCase):
    def test_default_selection_is_verified_boutique_app_allowlist(self):
        with patch.dict(os.environ, {}, clear=True):
            namespace, label, services, selector = main.collector_settings()

        self.assertEqual(namespace, "default")
        self.assertEqual(label, "app")
        self.assertIn("frontend", services)
        self.assertIn("redis-cart", services)
        self.assertTrue(selector.startswith("app in ("))

    def test_readiness_collection_records_deployment_identity_and_replica_counts(self):
        deployment = SimpleNamespace(
            metadata=SimpleNamespace(
                name="checkoutservice", labels={"app": "checkoutservice"}
            ),
            spec=SimpleNamespace(replicas=0),
            status=SimpleNamespace(ready_replicas=0),
        )

        class Cursor:
            rowcount = 1

            def __init__(self):
                self.calls = []

            def execute(self, query, values=None):
                self.calls.append((query, values))

            def fetchone(self):
                return (True,)

        cursor = Cursor()
        with patch.object(
            main.client, "AppsV1Api",
            return_value=Mock(list_namespaced_deployment=Mock(
                return_value=SimpleNamespace(items=[deployment])
            )),
        ):
            count = main.collect_deployment_status(
                cursor, "default", "app", ("checkoutservice",)
            )

        self.assertEqual(count, 1)
        query, values = cursor.calls[-1]
        self.assertIn("INSERT INTO telemetry_service_status", query)
        self.assertEqual(values[1:], ("checkoutservice", "checkoutservice", "default", 0, 0))
        self.assertIsNotNone(values[0])

    def test_missing_readiness_migration_skips_only_readiness_samples(self):
        class Cursor:
            def execute(self, query, values=None):
                self.query = query

            def fetchone(self):
                return (False,)

        with patch.object(main.client, "AppsV1Api") as apps_api:
            count = main.collect_deployment_status(Cursor(), "default", "app", ("frontend",))
        self.assertEqual(count, 0)
        apps_api.assert_not_called()

    def test_namespace_label_and_service_allowlist_are_configurable(self):
        values = {
            "COLLECTOR_NAMESPACE": "boutique",
            "COLLECTOR_SERVICE_LABEL": "app.kubernetes.io/name",
            "COLLECTOR_SERVICES": "frontend,paymentservice",
        }
        with patch.dict(os.environ, values, clear=True):
            namespace, label, services, selector = main.collector_settings()

        self.assertEqual(namespace, "boutique")
        self.assertEqual(label, "app.kubernetes.io/name")
        self.assertEqual(services, ("frontend", "paymentservice"))
        self.assertEqual(
            selector,
            "app.kubernetes.io/name in (frontend,paymentservice)",
        )

    def test_discovery_passes_selector_and_rejects_unlisted_labels(self):
        selected = _pod("frontend-revision-pod", "frontend")
        unrelated = _pod("other-revision-pod", "other")

        class PodApi:
            def list_namespaced_pod(self, namespace, **kwargs):
                self.namespace = namespace
                self.kwargs = kwargs
                return SimpleNamespace(items=[selected, unrelated])

        api = PodApi()
        result = main.discover_target_pods(
            api, "default", "app", ("frontend",), "app in (frontend)"
        )

        self.assertEqual(result, [(selected, "frontend")])
        self.assertEqual(api.namespace, "default")
        self.assertEqual(api.kwargs["label_selector"], "app in (frontend)")

    def test_discovery_failure_is_nonfatal_and_does_not_print_exception_text(self):
        class PodApi:
            def list_namespaced_pod(self, *args, **kwargs):
                raise RuntimeError("SYNTHETIC_SECRET_MUST_NOT_APPEAR")

        output = StringIO()
        with redirect_stdout(output):
            result = main.discover_target_pods(
                PodApi(), "default", "app", ("frontend",), "app in (frontend)"
            )

        self.assertEqual(result, [])
        self.assertNotIn("SYNTHETIC_SECRET_MUST_NOT_APPEAR", output.getvalue())


class MetricTimestampTests(unittest.TestCase):
    def test_metrics_use_metrics_api_sample_timestamp(self):
        sample_time = "2026-10-26T11:19:54Z"
        pod = _pod("checkoutservice-abc-123", "checkoutservice")
        item = {
            "metadata": {"name": "checkoutservice-abc-123", "namespace": "default"},
            "timestamp": sample_time,
            "containers": [{"name": "server", "usage": {"cpu": "100m", "memory": "10Mi"}}],
        }
        cursor = RecordingMetricCursor()

        api_call = "list_namespaced_custom_object"
        with patch.object(main.client.CustomObjectsApi, api_call, return_value={"items": [item]}) as request:
            count = main.collect_metrics(cursor, "default", [(pod, "checkoutservice")])

        self.assertEqual(count, 1)
        self.assertEqual(cursor.values[0], datetime(2026, 10, 26, 11, 19, 54, tzinfo=timezone.utc))
        self.assertEqual(cursor.values[1:7], ("checkoutservice", "checkoutservice-abc-123", "default", "uid-checkoutservice-abc-123", "server", 100))
        self.assertEqual(request.call_args.args[2:4], ("default", "pods"))

    def test_metrics_without_valid_sample_timestamp_are_skipped(self):
        pod = _pod("checkoutservice-abc-123", "checkoutservice")
        item = {
            "metadata": {"name": "checkoutservice-abc-123", "namespace": "default"},
            "containers": [{"name": "server", "usage": {"cpu": "100m", "memory": "10Mi"}}],
        }
        cursor = type("Cursor", (), {"execute": lambda self, *args: self.fail("unexpected insert")})()

        with patch.object(main.client.CustomObjectsApi, "list_namespaced_custom_object", return_value={"items": [item]}):
            count = main.collect_metrics(cursor, "default", [(pod, "checkoutservice")])

        self.assertEqual(count, 0)

    def test_unavailable_metrics_api_does_not_abort_collection(self):
        pod = _pod("frontend-abc-123", "frontend")
        cursor = type("Cursor", (), {"execute": lambda self, *args: self.fail("no metric should be inserted")})()

        with patch.object(main.client.CustomObjectsApi, "list_namespaced_custom_object", side_effect=RuntimeError("SYNTHETIC_SECRET")):
            output = StringIO()
            with redirect_stdout(output):
                count = main.collect_metrics(cursor, "default", [(pod, "frontend")])

        self.assertEqual(count, 0)
        self.assertNotIn("SYNTHETIC_SECRET", output.getvalue())

    def test_unselected_pod_metrics_are_not_inserted(self):
        selected_pod = _pod("frontend-abc-123", "frontend")
        selected = {
            "metadata": {"name": "frontend-abc-123", "namespace": "default"},
            "timestamp": "2026-10-26T11:19:54Z",
            "containers": [{"name": "server", "usage": {"cpu": "100m", "memory": "10Mi"}}],
        }
        unrelated = {
            "metadata": {"name": "unrelated-abc-123", "namespace": "default"},
            "timestamp": "2026-10-26T11:19:54Z",
            "containers": [{"name": "server", "usage": {"cpu": "100m", "memory": "10Mi"}}],
        }
        cursor = RecordingMetricCursor()

        with patch.object(main.client.CustomObjectsApi, "list_namespaced_custom_object", return_value={"items": [selected, unrelated]}):
            count = main.collect_metrics(cursor, "default", [(selected_pod, "frontend")])

        self.assertEqual(count, 1)
        self.assertEqual(cursor.values[1], "frontend")

    def test_repeated_sample_with_same_identity_is_ignored(self):
        pod = _pod("checkoutservice-abc-123", "checkoutservice", uid="pod-uid-1")
        sample = _metric_item()
        cursor = DeduplicatingMetricCursor()

        with patch.object(
            main.client.CustomObjectsApi,
            "list_namespaced_custom_object",
            return_value={"items": [sample, sample]},
        ):
            count = main.collect_metrics(
                cursor, "default", [(pod, "checkoutservice")]
            )

        self.assertEqual(count, 1)
        self.assertEqual(len(cursor.calls), 2)
        self.assertEqual(len(cursor.inserted_rows), 1)
        self.assertEqual(cursor.calls[1][1], cursor.calls[0][1])

    def test_distinct_containers_in_one_pod_and_sample_time_are_preserved(self):
        pod = _pod("checkoutservice-abc-123", "checkoutservice", uid="pod-uid-1")
        sample = _metric_item(containers=[
            {"name": "server", "usage": {"cpu": "100m", "memory": "10Mi"}},
            {"name": "proxy", "usage": {"cpu": "20m", "memory": "4Mi"}},
        ])
        cursor = DeduplicatingMetricCursor()

        with patch.object(
            main.client.CustomObjectsApi,
            "list_namespaced_custom_object",
            return_value={"items": [sample]},
        ):
            count = main.collect_metrics(
                cursor, "default", [(pod, "checkoutservice")]
            )

        self.assertEqual(count, 2)
        self.assertEqual(
            {row[5] for row in cursor.inserted_rows},
            {"server", "proxy"},
        )

    def test_recreated_pod_with_new_uid_has_distinct_identity(self):
        old_pod = _pod("checkoutservice-abc-123", "checkoutservice", uid="uid-old")
        new_pod = _pod("checkoutservice-abc-123", "checkoutservice", uid="uid-new")
        sample = _metric_item()
        cursor = DeduplicatingMetricCursor()

        for pod in (old_pod, new_pod):
            with patch.object(
                main.client.CustomObjectsApi,
                "list_namespaced_custom_object",
                return_value={"items": [sample]},
            ):
                count = main.collect_metrics(
                    cursor, "default", [(pod, "checkoutservice")]
                )
            self.assertEqual(count, 1)

        self.assertEqual(len(cursor.inserted_rows), 2)
        self.assertEqual({row[4] for row in cursor.inserted_rows}, {"uid-old", "uid-new"})

    def test_changed_sample_timestamp_has_distinct_identity(self):
        pod = _pod("checkoutservice-abc-123", "checkoutservice", uid="pod-uid-1")
        samples = [
            _metric_item(timestamp="2026-10-26T11:19:54Z"),
            _metric_item(timestamp="2026-10-26T11:20:24Z"),
        ]
        cursor = DeduplicatingMetricCursor()

        with patch.object(
            main.client.CustomObjectsApi,
            "list_namespaced_custom_object",
            return_value={"items": samples},
        ):
            count = main.collect_metrics(
                cursor, "default", [(pod, "checkoutservice")]
            )

        self.assertEqual(count, 2)
        self.assertNotEqual(cursor.inserted_rows[0][0], cursor.inserted_rows[1][0])

    def test_missing_or_invalid_identity_fields_are_skipped(self):
        selected_pod = _pod("checkoutservice-abc-123", "checkoutservice", uid="pod-uid-1")
        samples = [
            _metric_item(namespace=None),
            _metric_item(pod_name=None),
            _metric_item(timestamp="not-a-timestamp"),
            _metric_item(containers=[{"usage": {"cpu": "100m", "memory": "10Mi"}}]),
        ]
        cursor = RecordingMetricCursor()

        with patch.object(
            main.client.CustomObjectsApi,
            "list_namespaced_custom_object",
            return_value={"items": samples},
        ):
            count = main.collect_metrics(
                cursor, "default", [(selected_pod, "checkoutservice")]
            )

        self.assertEqual(count, 0)
        self.assertEqual(cursor.calls, [])

        missing_uid = _pod("checkoutservice-abc-123", "checkoutservice", uid=None)
        # An empty UID models a Pod object whose metadata.uid was absent.
        missing_uid.metadata.uid = ""
        with patch.object(
            main.client.CustomObjectsApi,
            "list_namespaced_custom_object",
        ) as api_call:
            self.assertEqual(
                main.collect_metrics(
                    cursor, "default", [(missing_uid, "checkoutservice")]
                ),
                0,
            )
        api_call.assert_not_called()

    def test_partial_index_conflict_target_and_historical_nulls_are_preserved(self):
        pod = _pod("checkoutservice-abc-123", "checkoutservice", uid="pod-uid-1")
        sample = _metric_item()
        historical = [{"pod_uid": None, "container_name": None, "timestamp": None}]
        historical_before = [dict(row) for row in historical]
        cursor = DeduplicatingMetricCursor(historical_rows=historical)

        with patch.object(
            main.client.CustomObjectsApi,
            "list_namespaced_custom_object",
            return_value={"items": [sample]},
        ):
            count = main.collect_metrics(
                cursor, "default", [(pod, "checkoutservice")]
            )

        self.assertEqual(count, 1)
        query = cursor.calls[0][0]
        normalized_query = " ".join(query.split())
        self.assertIn(
            'ON CONFLICT (namespace, pod_uid, container_name, "timestamp")',
            normalized_query,
        )
        self.assertIn("pod_uid IS NOT NULL", normalized_query)
        self.assertIn("container_name IS NOT NULL", normalized_query)
        self.assertIn('"timestamp" IS NOT NULL', normalized_query)
        self.assertNotIn("UPDATE telemetry_metrics", normalized_query.upper())
        self.assertNotIn("DELETE FROM telemetry_metrics", normalized_query.upper())
        self.assertNotIn("id", normalized_query.split("VALUES", 1)[0].split("(", 1)[1].split(")", 1)[0].split(", "))
        self.assertNotIn("collected_at", normalized_query)
        self.assertEqual(historical, historical_before)


class CollectionCycleTests(unittest.TestCase):
    def test_injected_connection_runs_one_cycle_without_commit_or_close(self):
        connection = Mock()
        cursor = connection.cursor.return_value
        selected_pods = [(object(), "frontend")]

        with (
            patch.object(main.config, "load_kube_config") as load_kube,
            patch.object(main.client, "CoreV1Api") as core_api,
            patch.object(main, "get_connection") as get_connection,
            patch.object(main, "collector_settings", return_value=("default", "app", (), "app")) as settings,
            patch.object(main, "discover_target_pods", return_value=selected_pods) as discover,
            patch.object(main, "collect_logs", return_value=2) as logs,
            patch.object(main, "collect_metrics", return_value=3) as metrics,
            patch.object(main, "collect_deployment_status", return_value=4) as readiness,
            redirect_stdout(StringIO()),
        ):
            result = main.collect_telemetry(connection=connection, commit=False)

        self.assertEqual(result, (2, 3))
        load_kube.assert_called_once_with()
        core_api.assert_called_once_with()
        get_connection.assert_not_called()
        settings.assert_called_once_with()
        discover.assert_called_once()
        logs.assert_called_once()
        metrics.assert_called_once()
        readiness.assert_called_once()
        connection.commit.assert_not_called()
        connection.rollback.assert_not_called()
        connection.close.assert_not_called()
        cursor.close.assert_called_once_with()

    def test_failed_injected_cycle_rolls_back_and_keeps_connection_open(self):
        connection = Mock()

        with (
            patch.object(main.config, "load_kube_config"),
            patch.object(main.client, "CoreV1Api"),
            patch.object(main, "collector_settings", return_value=("default", "app", (), "app")),
            patch.object(main, "discover_target_pods", return_value=[]),
            patch.object(main, "collect_logs", side_effect=RuntimeError("synthetic failure")),
            redirect_stdout(StringIO()),
        ):
            with self.assertRaisesRegex(RuntimeError, "synthetic failure"):
                main.collect_telemetry(connection=connection, commit=False)

        connection.rollback.assert_called_once_with()
        connection.commit.assert_not_called()
        connection.close.assert_not_called()
        connection.cursor.return_value.close.assert_called_once_with()




class CollectorLogParsingRegressionTests(unittest.TestCase):
    def test_bytes_log_stream_is_safely_decoded_and_parsed(self):
        raw_bytes = (
            b'2026-11-10T10:25:00Z {"severity":"INFO","message":"first record"}\n'
            b'2026-11-10T10:25:01Z {"severity":"WARNING","message":"second record","error":"conn refused"}\n'
        )
        records = main.parse_log_line(raw_bytes)
        self.assertEqual(len(records), 2)
        self.assertEqual(records[0][1], "INFO")
        self.assertEqual(records[0][2], "first record")
        self.assertEqual(records[1][1], "WARNING")
        self.assertEqual(records[1][2], "second record")
        self.assertEqual(records[1][3].get("error"), "conn refused")

    def test_escaped_bytestring_representation_parses_all_records(self):
        # Kubernetes client returning str formatted as b'line1\nline2'
        escaped_str = (
            "b'2026-11-10T10:26:00Z {\"severity\":\"DEBUG\",\"message\":\"req started\"}\\n"
            "2026-11-10T10:26:01Z {\"severity\":\"WARNING\",\"message\":\"failed to get recommendations\",\"error\":\"10.96.179.37:3550 connect refused\"}\\n"
            "2026-11-10T10:26:02Z {\"severity\":\"INFO\",\"message\":\"req complete\"}\\n'"
        )
        records = main.parse_log_line(escaped_str)
        self.assertEqual(len(records), 3)
        self.assertEqual(records[0][1], "DEBUG")
        self.assertEqual(records[1][1], "WARNING")
        self.assertEqual(records[1][2], "failed to get recommendations")
        self.assertIn("10.96.179.37:3550", records[1][3].get("error"))
        self.assertEqual(records[2][1], "INFO")

    def test_malformed_record_does_not_halt_subsequent_record_parsing(self):
        noisy_line = (
            '2026-11-10T10:27:00Z {"severity":"INFO","message":"good 1"} '
            'NOT_JSON_JUNK {invalid_json: true} '
            '2026-11-10T10:27:01Z {"severity":"ERROR","message":"good 2"}'
        )
        records = main.parse_log_line(noisy_line)
        self.assertGreaterEqual(len(records), 2)
        self.assertEqual(records[0][1], "INFO")
        self.assertEqual(records[0][2], "good 1")
        self.assertEqual(records[1][1], "ERROR")
        self.assertEqual(records[1][2], "good 2")

    def test_collect_logs_persists_all_records_from_stream(self):
        pod = _pod("frontend-pod-1", "frontend")
        raw_stream = (
            "b'2026-11-10T10:25:10Z {\"severity\":\"INFO\",\"message\":\"msg1\"}\\n"
            "2026-11-10T10:25:11Z {\"severity\":\"ERROR\",\"message\":\"msg2\"}\\n"
            "2026-11-10T10:25:12Z {\"severity\":\"INFO\",\"message\":\"msg3\"}\\n'"
        )

        class MockApi:
            def read_namespaced_pod_log(self, **kwargs):
                return raw_stream

        class MockCursor:
            def __init__(self):
                self.rows = []
                self.rowcount = 1

            def execute(self, query, values):
                self.rows.append(values)

        cursor = MockCursor()
        count = main.collect_logs(MockApi(), cursor, "default", [(pod, "frontend")])
        self.assertEqual(count, 3)
        self.assertEqual(len(cursor.rows), 3)
        self.assertEqual(cursor.rows[0][1], "frontend")
        self.assertEqual(cursor.rows[0][2], "frontend-pod-1")
        self.assertEqual(cursor.rows[1][4], "ERROR")
        self.assertEqual(cursor.rows[1][5], "msg2")


if __name__ == "__main__":
    unittest.main()
