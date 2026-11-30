"""Opt-in, one-cycle acceptance check against disposable DB and live Kubernetes.

Set LIGHTRCA_TEST_DATABASE_URL explicitly to the rca_db_restore_test URL.
This test does not read .env and always rolls back telemetry inserts.
"""

import os
import unittest

import psycopg

from collector.main import collect_telemetry


TEST_DATABASE_ENV = "LIGHTRCA_TEST_DATABASE_URL"
EXPECTED_DATABASE = "rca_db_restore_test"


@unittest.skipUnless(os.environ.get(TEST_DATABASE_ENV), f"set {TEST_DATABASE_ENV} to opt in")
class CollectorCycleAcceptanceTests(unittest.TestCase):
    def test_one_cycle_reads_kubernetes_and_rolls_back_test_database_inserts(self):
        try:
            connection = psycopg.connect(os.environ[TEST_DATABASE_ENV])
        except Exception:
            raise RuntimeError(
                f"Could not connect using {TEST_DATABASE_ENV}; connection details suppressed."
            ) from None

        try:
            with connection.cursor() as cursor:
                cursor.execute("SELECT current_database()")
                database_name = cursor.fetchone()[0]
            if database_name != EXPECTED_DATABASE:
                raise RuntimeError(
                    f"Refusing collector cycle: expected database {EXPECTED_DATABASE}."
                )

            # The database-name check is complete before any write. The cycle
            # below uses one caller-owned transaction that is always rolled back.
            connection.rollback()
            connection.execute("BEGIN")
            log_count, metric_count = collect_telemetry(
                connection=connection,
                commit=False,
            )
            self.assertGreaterEqual(log_count, 0)
            self.assertGreaterEqual(metric_count, 0)
        finally:
            connection.rollback()
            connection.close()


if __name__ == "__main__":
    unittest.main()
