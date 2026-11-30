import io
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timezone
from unittest.mock import patch

from scripts.check_live_readiness import Report, check_database


REQUIRED_COLUMNS = {
    "telemetry_logs": {
        "id", "timestamp", "service_name", "pod_name", "namespace",
        "severity", "message", "log_hash",
    },
    "telemetry_metrics": {
        "id", "timestamp", "service_name", "pod_name", "namespace",
        "pod_uid", "container_name", "cpu_usage", "memory_usage",
    },
    "telemetry_service_status": {
        "id", "timestamp", "service_name", "deployment_name", "namespace",
        "desired_replicas", "ready_replicas",
    },
}


class FakeCursor:
    def __init__(self, columns, indexes, recent_rows, fail_count_table=None):
        self.columns = columns
        self.indexes = indexes
        self.recent_rows = recent_rows
        self.fail_count_table = fail_count_table
        self.queries = []
        self.rows = []

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def execute(self, query, params=None):
        self.queries.append(query)
        if "information_schema.columns" in query:
            table = params[0]
            self.rows = [(column,) for column in sorted(self.columns.get(table, set()))]
        elif "FROM pg_indexes" in query:
            table = params[0]
            self.rows = [(index,) for index in self.indexes.get(table, [])]
        elif "SELECT COALESCE(service_name" in query:
            table = next(name for name in REQUIRED_COLUMNS if f"public.{name}" in query)
            if table == self.fail_count_table:
                raise RuntimeError("synthetic query failure")
            self.rows = self.recent_rows.get(table, [])
        else:
            raise AssertionError(f"Unexpected SQL: {query}")

    def fetchall(self):
        return self.rows


class FakeConnection:
    def __init__(self, cursor):
        self._cursor = cursor
        self.rollbacks = 0
        self.closed = False

    def cursor(self):
        return self._cursor

    def rollback(self):
        self.rollbacks += 1

    def close(self):
        self.closed = True


def _valid_indexes():
    return {
        "telemetry_logs": [
            "CREATE UNIQUE INDEX telemetry_logs_hash ON public.telemetry_logs (log_hash)"
        ],
        "telemetry_metrics": [
            "CREATE UNIQUE INDEX uq_telemetry_metrics_sample ON public.telemetry_metrics (namespace, pod_uid, container_name, timestamp)"
        ],
        "telemetry_service_status": [
            "CREATE UNIQUE INDEX uq_telemetry_service_status_sample ON public.telemetry_service_status (namespace, deployment_name, timestamp)"
        ],
    }


def _recent_rows():
    now = datetime.now(timezone.utc)
    return {
        "telemetry_logs": [("frontend", 8, now)],
        "telemetry_metrics": [("frontend", 12, now)],
        "telemetry_service_status": [("frontend", 1, now)],
    }


class ReadinessDatabaseSchemaTests(unittest.TestCase):
    def run_check(self, *, columns=None, indexes=None, fail_count_table=None):
        cursor = FakeCursor(
            columns or {table: set(required) for table, required in REQUIRED_COLUMNS.items()},
            indexes or _valid_indexes(),
            _recent_rows(),
            fail_count_table=fail_count_table,
        )
        connection = FakeConnection(cursor)
        report = Report()
        output = io.StringIO()
        with patch("config.database.get_connection", return_value=connection), redirect_stdout(output):
            result = check_database(report, window_minutes=15)
        return result, report, cursor, connection, output.getvalue()

    def test_missing_readiness_table_does_not_suppress_logs_or_metrics(self):
        columns = {table: set(required) for table, required in REQUIRED_COLUMNS.items()}
        columns["telemetry_service_status"] = set()
        indexes = _valid_indexes()
        indexes["telemetry_service_status"] = []

        (connected, logs, metrics), report, cursor, _, _ = self.run_check(
            columns=columns, indexes=indexes
        )

        self.assertTrue(connected)
        self.assertEqual(logs["frontend"][0], 8)
        self.assertEqual(metrics["frontend"][0], 12)
        count_queries = [q for q in cursor.queries if "SELECT COALESCE(service_name" in q]
        self.assertEqual(len(count_queries), 2)
        components = {component: (status, detail) for component, status, detail in report.results}
        self.assertEqual(components["Recent stored logs"][0], "READY")
        self.assertEqual(components["Recent stored metrics"][0], "READY")
        self.assertIn("telemetry_service_status", components["Database schema"][1])
        self.assertIn(
            "missing required columns",
            components["Recent stored Deployment readiness samples"][1],
        )

    def test_missing_log_columns_still_counts_metrics(self):
        columns = {table: set(required) for table, required in REQUIRED_COLUMNS.items()}
        columns["telemetry_logs"].remove("log_hash")

        (_, logs, metrics), report, cursor, _, _ = self.run_check(columns=columns)

        self.assertEqual(logs, {})
        self.assertEqual(metrics["frontend"][0], 12)
        count_queries = [q for q in cursor.queries if "SELECT COALESCE(service_name" in q]
        self.assertEqual(len(count_queries), 2)
        components = {component: (status, detail) for component, status, detail in report.results}
        self.assertEqual(components["Recent stored logs"][0], "NOT READY")
        self.assertIn("log_hash", components["Recent stored logs"][1])
        self.assertEqual(components["Recent stored metrics"][0], "READY")

    def test_missing_metric_columns_still_counts_logs(self):
        columns = {table: set(required) for table, required in REQUIRED_COLUMNS.items()}
        columns["telemetry_metrics"].remove("pod_uid")

        (_, logs, metrics), report, cursor, _, _ = self.run_check(columns=columns)

        self.assertEqual(logs["frontend"][0], 8)
        self.assertEqual(metrics, {})
        count_queries = [q for q in cursor.queries if "SELECT COALESCE(service_name" in q]
        self.assertEqual(len(count_queries), 2)
        components = {component: (status, detail) for component, status, detail in report.results}
        self.assertEqual(components["Recent stored logs"][0], "READY")
        self.assertEqual(components["Recent stored metrics"][0], "NOT READY")
        self.assertIn("pod_uid", components["Recent stored metrics"][1])

    def test_count_query_failure_is_reported_without_reporting_zero(self):
        (connected, logs, metrics), report, _, connection, _ = self.run_check(
            fail_count_table="telemetry_logs"
        )

        self.assertFalse(connected)
        self.assertEqual(logs, {})
        self.assertEqual(metrics["frontend"][0], 12)
        self.assertGreaterEqual(connection.rollbacks, 2)
        components = {component: (status, detail) for component, status, detail in report.results}
        self.assertEqual(components["Recent stored logs"][0], "BLOCKED")
        self.assertIn("count query failed", components["Recent stored logs"][1])
        self.assertNotIn("0 timestamped rows", components["Recent stored logs"][1])
        self.assertEqual(components["Recent stored metrics"][0], "READY")

    def test_all_tables_valid_are_counted_independently(self):
        (_, logs, metrics), report, cursor, _, _ = self.run_check()

        self.assertEqual(logs["frontend"][0], 8)
        self.assertEqual(metrics["frontend"][0], 12)
        count_queries = [q for q in cursor.queries if "SELECT COALESCE(service_name" in q]
        self.assertEqual(len(count_queries), 3)
        components = {component: status for component, status, _ in report.results}
        self.assertEqual(components["Database schema"], "READY")
        self.assertEqual(components["Recent stored logs"], "READY")
        self.assertEqual(components["Recent stored metrics"], "READY")
        self.assertEqual(components["Recent stored Deployment readiness samples"], "READY")


if __name__ == "__main__":
    unittest.main()
