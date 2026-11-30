"""Opt-in PostgreSQL integration test for metric sample deduplication.

Set LIGHTRCA_TEST_DATABASE_URL explicitly to the disposable
``rca_db_restore_test`` database. This test never reads the project .env.
"""

import os
import unittest
import uuid
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import patch

import psycopg

from collector import main


TEST_DATABASE_ENV = "LIGHTRCA_TEST_DATABASE_URL"
EXPECTED_DATABASE = "rca_db_restore_test"


@unittest.skipUnless(os.environ.get(TEST_DATABASE_ENV), f"set {TEST_DATABASE_ENV} to opt in")
class MetricDedupPostgresIntegrationTests(unittest.TestCase):
    def test_metric_insert_deduplicates_identity_and_rolls_back(self):
        try:
            connection = psycopg.connect(os.environ[TEST_DATABASE_ENV])
        except Exception:
            raise RuntimeError(
                f"Could not connect using {TEST_DATABASE_ENV}; connection details suppressed."
            ) from None

        try:
            with connection.cursor() as cursor:
                cursor.execute("SELECT current_database(), current_schema()")
                database_name, schema_name = cursor.fetchone()
            if database_name != EXPECTED_DATABASE:
                raise RuntimeError(
                    f"Refusing integration inserts: expected database {EXPECTED_DATABASE}."
                )
            if schema_name != "public":
                raise RuntimeError("Refusing integration inserts: expected public as current schema.")

            # End the database-name check transaction, then begin the one
            # explicit transaction that contains every test insert.
            connection.rollback()
            connection.execute("BEGIN")
            try:
                with connection.cursor() as cursor:
                    cursor.execute(
                        """
                        SELECT pg_get_indexdef(index_row.indexrelid),
                               pg_get_expr(index_row.indpred, index_row.indrelid)
                        FROM pg_index AS index_row
                        JOIN pg_class AS index_class
                          ON index_class.oid = index_row.indexrelid
                        JOIN pg_namespace AS index_schema
                          ON index_schema.oid = index_class.relnamespace
                        WHERE index_schema.nspname = 'public'
                          AND index_class.relname = 'uq_telemetry_metrics_sample'
                          AND index_row.indrelid = 'public.telemetry_metrics'::regclass
                        """
                    )
                    index_row = cursor.fetchone()
                    if index_row is None:
                        raise AssertionError("Expected metric deduplication index is missing")
                    index_definition = " ".join(index_row[0].lower().split())
                    index_predicate = " ".join(index_row[1].lower().split())
                    if "(namespace, pod_uid, container_name, \"timestamp\")" not in index_definition:
                        raise AssertionError("Metric deduplication index columns do not match")
                    if any(
                        f"{column} is not null" not in index_predicate
                        for column in ("namespace", "pod_uid", "container_name", '"timestamp"')
                    ):
                        raise AssertionError("Metric deduplication index predicate does not match")

                    cursor.execute(
                        """
                        SELECT id, timestamp, service_name, pod_name, namespace,
                               cpu_usage, memory_usage, collected_at
                        FROM public.telemetry_metrics
                        WHERE pod_uid IS NULL AND container_name IS NULL
                        ORDER BY id
                        LIMIT 1
                        """
                    )
                    historical_before = cursor.fetchone()
                    if historical_before is None:
                        raise AssertionError("Expected an existing historical NULL-identity row")

                    namespace = "light-rca-dedup-test"
                    pod_name = f"integration-{uuid.uuid4().hex}"
                    original_uid = str(uuid.uuid4())
                    recreated_uid = str(uuid.uuid4())
                    first_time = datetime(2026, 1, 1, tzinfo=timezone.utc)
                    later_time = datetime(2026, 1, 1, 0, 1, tzinfo=timezone.utc)

                    def selected_pod(uid):
                        return SimpleNamespace(
                            metadata=SimpleNamespace(
                                name=pod_name, namespace=namespace, uid=uid
                            )
                        )

                    def metric_item(timestamp, containers):
                        return {
                            "metadata": {"name": pod_name, "namespace": namespace},
                            "timestamp": timestamp.isoformat(),
                            "containers": [
                                {
                                    "name": name,
                                    "usage": {"cpu": "100m", "memory": "10Mi"},
                                }
                                for name in containers
                            ],
                        }

                    def collect(items, uid=original_uid):
                        api = SimpleNamespace(
                            list_namespaced_custom_object=lambda *args, **kwargs: {
                                "items": items
                            }
                        )
                        with patch.object(main.client, "CustomObjectsApi", return_value=api):
                            return main.collect_metrics(
                                cursor, namespace, [(selected_pod(uid), "test-service")]
                            )

                    base_sample = metric_item(first_time, ["server"])
                    self.assertEqual(collect([base_sample, base_sample]), 1)

                    # The repeated server sample conflicts; the proxy container
                    # has a distinct identity and must still be inserted.
                    self.assertEqual(
                        collect([metric_item(first_time, ["server", "proxy"])]), 1
                    )
                    self.assertEqual(
                        collect([metric_item(first_time, ["server"])], uid=recreated_uid),
                        1,
                    )
                    self.assertEqual(collect([metric_item(later_time, ["server"])]), 1)

                    cursor.execute(
                        """
                        SELECT count(*)
                        FROM public.telemetry_metrics
                        WHERE namespace = %s AND pod_name = %s
                        """,
                        (namespace, pod_name),
                    )
                    if cursor.fetchone()[0] != 4:
                        raise AssertionError("Unexpected number of distinct metric identities")

                    cursor.execute(
                        """
                        SELECT count(*)
                        FROM public.telemetry_metrics
                        WHERE namespace = %s AND pod_name = %s
                          AND pod_uid = %s AND container_name = 'server'
                          AND timestamp = %s
                        """,
                        (namespace, pod_name, original_uid, first_time),
                    )
                    if cursor.fetchone()[0] != 1:
                        raise AssertionError("Repeated sample identity was not deduplicated")

                    cursor.execute(
                        """
                        SELECT id, timestamp, service_name, pod_name, namespace,
                               cpu_usage, memory_usage, collected_at
                        FROM public.telemetry_metrics
                        WHERE id = %s
                        """,
                        (historical_before[0],),
                    )
                    historical_after = cursor.fetchone()
                    if historical_after != historical_before:
                        raise AssertionError("Historical metric row changed during the test")
            finally:
                connection.rollback()
        finally:
            connection.close()


if __name__ == "__main__":
    unittest.main()
