import os
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import Mock, patch

from backend import main
from rca_engine import analyzer
from rca_engine.analyzer import _analyze_root_cause_rules


def _log(
    log_id,
    timestamp,
    message="connection refused",
    service="checkout",
    severity="error",
):
    return {
        "id": log_id,
        "timestamp": timestamp,
        "service_name": service,
        "pod_name": f"{service}-pod",
        "namespace": "default",
        "severity": severity,
        "message": message,
    }


_RCA_RESULT = {
    "root_cause": "Possible connectivity failure",
    "confidence": 0.5,
    "causal_chain": [],
    "explanation": "Synthetic test explanation",
    "ai_explanation": None,
    "analysis_method": "rules_only",
    "recommended_action": "Inspect service health",
}


class IncidentFreshnessTests(unittest.TestCase):
    def build(self, logs):
        with (
            patch.object(main, "incident_window_minutes", return_value=15),
            patch.object(main, "fetch_logs", return_value=logs),
            patch.object(main, "fetch_service_status", return_value=[]),
            patch.object(main, "fetch_incident_metrics", return_value=[]),
            patch.object(main, "analyze_root_cause", return_value=_RCA_RESULT),
        ):
            return main.build_incidents()

    def test_fresh_logs_are_included_and_stale_logs_are_excluded(self):
        now = datetime.now(timezone.utc)
        logs = [
            _log(1, now - timedelta(minutes=4)),
            _log(2, now - timedelta(minutes=45), service="catalog"),
        ]

        incidents = self.build(logs)
        self.assertEqual([item["affected_service"] for item in incidents], ["checkout"])
        self.assertEqual(incidents[0]["status"], "suspected")

    def test_latest_selection_uses_event_time_then_id(self):
        now = datetime.now(timezone.utc)
        older = _log(900, now - timedelta(minutes=3), "old connection refused")
        newer = _log(2, now - timedelta(minutes=1), "new connection refused")

        incident = self.build([older, newer])[0]
        self.assertEqual(incident["evidence"][0]["log_id"], 2)
        self.assertEqual(incident["latest_event_at"], newer["timestamp"].isoformat())

    def test_missing_timestamps_fail_freshness_but_have_deterministic_id_fallback(self):
        missing = [_log(3, None), _log(8, "not-a-timestamp")]
        self.assertEqual(main._select_latest_log(missing)["id"], 8)
        self.assertEqual(self.build(missing), [])

        now = datetime.now(timezone.utc)
        with_valid = [_log(8, None), _log(3, now - timedelta(minutes=1))]
        incident = self.build(with_valid)[0]
        self.assertEqual([item["log_id"] for item in incident["evidence"]], [3])

    def test_incident_identity_is_deterministic_and_evidence_is_traceable(self):
        now = datetime.now(timezone.utc)
        logs = [
            _log(11, now - timedelta(minutes=2), "connection refused to redis"),
            _log(12, now - timedelta(minutes=1), "connection reset by redis"),
        ]

        first = self.build(logs)[0]
        second = self.build(logs)[0]
        self.assertEqual(first["incident_id"], second["incident_id"])
        self.assertLess(first["incident_id"], 2**53)
        for evidence in first["evidence"]:
            self.assertIn("log_id", evidence)
            self.assertIn("timestamp", evidence)

    def test_window_expiry_removes_candidate_without_claiming_resolution(self):
        now = datetime.now(timezone.utc)
        fresh = self.build([_log(20, now - timedelta(minutes=2))])
        expired = self.build([_log(20, now - timedelta(minutes=30))])

        self.assertEqual(fresh[0]["status"], "suspected")
        self.assertEqual(expired, [])

    def test_window_setting_rejects_invalid_values(self):
        with patch.dict(os.environ, {"INCIDENT_WINDOW_MINUTES": "invalid"}):
            with self.assertRaisesRegex(RuntimeError, "positive integer"):
                main.incident_window_minutes()

    def test_positive_loadgenerator_summary_alone_does_not_create_candidate(self):
        now = datetime.now(timezone.utc)
        summary = _log(
            31,
            now - timedelta(minutes=1),
            "8 failed checkout requests out of 2,874",
            service="loadgenerator",
            severity="info",
        )

        self.assertEqual(self.build([summary]), [])

    def test_zero_failures_and_routine_info_summaries_do_not_create_candidates(self):
        now = datetime.now(timezone.utc)
        logs = [
            _log(
                32,
                now - timedelta(minutes=1),
                "0 failed checkout requests out of 2,874",
                service="loadgenerator",
                severity="info",
            ),
            _log(
                33,
                now - timedelta(minutes=1),
                "handled 2,874 checkout requests successfully",
                service="loadgenerator",
                severity="info",
            ),
            _log(
                34,
                now - timedelta(minutes=1),
                "8 failed checkout requests out of 2,874",
                service="checkoutservice",
                severity="info",
            ),
        ]

        self.assertEqual(self.build(logs), [])

    def test_rejected_visa_electron_card_is_not_a_service_incident(self):
        now = datetime.now(timezone.utc)
        rejected_card = _log(
            35,
            now - timedelta(minutes=1),
            "payment declined: rejected visa_electron card request",
            service="paymentservice",
            severity="error",
        )

        self.assertEqual(self.build([rejected_card]), [])

        rca = _analyze_root_cause_rules("paymentservice", [{"message": rejected_card["message"]}])
        self.assertNotIn("payment failure", rca["root_cause"].lower())

    def test_card_decline_with_explicit_connection_failure_remains_incident(self):
        now = datetime.now(timezone.utc)
        log = _log(
            36,
            now - timedelta(minutes=1),
            "payment declined after connection refused to payment dependency",
            service="paymentservice",
            severity="error",
        )
        incident = self.build([log])[0]
        self.assertEqual(incident["severity"], "warning")
        self.assertEqual(incident["status"], "suspected")

    def test_error_level_timeout_is_candidate_but_only_critical_source_is_critical(self):
        now = datetime.now(timezone.utc)
        ordinary_error = _log(37, now - timedelta(minutes=1), "request timeout", severity="error")
        critical_error = _log(38, now - timedelta(minutes=1), "request timeout", severity="critical")
        self.assertEqual(self.build([ordinary_error])[0]["severity"], "warning")
        self.assertEqual(self.build([critical_error])[0]["severity"], "critical")

    def test_explicit_injected_payment_failure_is_detected_and_classified(self):
        now = datetime.now(timezone.utc)
        log = _log(
            39,
            now - timedelta(minutes=1),
            "simulated payment failure injected",
            service="paymentservice",
            severity="error",
        )
        self.assertEqual(len(self.build([log])), 1)
        rca = _analyze_root_cause_rules("paymentservice", [{"message": log["message"]}])
        self.assertIn("injected payment-service failure", rca["root_cause"].lower())

    def test_rule_based_rca_fallback_is_used_when_ollama_is_unavailable(self):
        with patch.object(analyzer, "generate_ai_explanation", return_value=None):
            result = analyzer.analyze_root_cause(
                "checkoutservice",
                [{"message": "connection timeout", "severity": "error"}],
            )
        self.assertEqual(result["analysis_method"], "rules_only")
        self.assertIn("timeout", result["root_cause"].lower())

    def test_routine_information_does_not_create_incident(self):
        now = datetime.now(timezone.utc)
        log = _log(40, now - timedelta(minutes=1), "Transaction processed", severity="info")
        self.assertEqual(self.build([log]), [])

    def test_generic_error_word_alone_does_not_create_incident(self):
        now = datetime.now(timezone.utc)
        info_log = _log(44, now - timedelta(minutes=1), "payment processing error", service="paymentservice", severity="info")
        error_log = _log(45, now - timedelta(minutes=1), "error", service="paymentservice", severity="error")
        self.assertEqual(self.build([info_log, error_log]), [])

    def test_info_exception_fragment_alone_is_not_an_incident(self):
        now = datetime.now(timezone.utc)
        fragment = _log(
            46,
            now - timedelta(minutes=1),
            "--- End of inner exception stack trace ---",
            service="cartservice",
            severity="info",
        )
        self.assertEqual(self.build([fragment]), [])

    def test_info_explicit_connection_failure_remains_suspected(self):
        now = datetime.now(timezone.utc)
        failure = _log(
            47,
            now - timedelta(minutes=1),
            "Redis connection refused",
            service="cartservice",
            severity="info",
        )
        incident = self.build([failure])[0]
        self.assertEqual(incident["status"], "suspected")
        self.assertEqual(incident["severity"], "warning")

    def test_cart_storage_and_recommendation_failures_are_candidates(self):
        now = datetime.now(timezone.utc)
        logs = [
            _log(41, now - timedelta(minutes=2), "Cart storage inaccessible", service="cartservice"),
            _log(42, now - timedelta(minutes=1), "Recommendation Service failure", service="recommendationservice"),
        ]
        incidents = self.build(logs)
        self.assertEqual(
            {item["affected_service"] for item in incidents},
            {"cartservice", "recommendationservice"},
        )

    def test_product_catalog_requires_repeated_technical_failure_evidence(self):
        one = {"type": "log", "log_id": 60, "message": "HTTP 503 service unavailable"}
        repeated = [
            one,
            {"type": "log", "log_id": 61, "message": "HTTP 503 service unavailable"},
        ]
        single_result = _analyze_root_cause_rules("productcatalogservice", [one])
        repeated_result = _analyze_root_cause_rules("productcatalogservice", repeated)

        self.assertEqual(single_result["failure_type"], "unclassified")
        self.assertEqual(repeated_result["failure_type"], "product_catalog_unavailable")
        self.assertEqual(repeated_result["confidence"], 0.70)

        caller_result = _analyze_root_cause_rules(
            "frontend",
            [
                {"type": "log", "log_id": 601,
                 "message": "productcatalogservice HTTP 503 unavailable"},
                {"type": "log", "log_id": 602,
                 "message": "productcatalogservice HTTP 503 unavailable"},
            ],
        )
        self.assertEqual(
            caller_result["failure_type"], "product_catalog_dependency_failure"
        )
        self.assertIn("does not alone prove", caller_result["explanation"])

    def test_cart_checkout_and_frontend_failure_types_use_specific_evidence(self):
        cases = (
            ("cartservice", "Cart API timeout", "cart_service_failure"),
            ("checkoutservice", "shippingservice unavailable", "checkout_service_failure"),
            (
                "frontend",
                "connection refused calling checkoutservice",
                "frontend_backend_network_failure",
            ),
        )
        for service, message, expected_type in cases:
            with self.subTest(service=service):
                result = _analyze_root_cause_rules(
                    service, [{"type": "log", "message": message}]
                )
                self.assertEqual(result["failure_type"], expected_type)
                self.assertLess(result["confidence"], 0.8)
                self.assertIn("Possible", result["root_cause"])

    def test_all_five_scenarios_flow_from_logs_to_suspected_incidents(self):
        now = datetime.now(timezone.utc)
        logs = [
            _log(70, now - timedelta(seconds=20), "HTTP 503 service unavailable", "productcatalogservice"),
            _log(71, now - timedelta(seconds=10), "HTTP 503 service unavailable", "productcatalogservice"),
            _log(72, now, "Cart API timeout", "cartservice"),
            _log(73, now, "shippingservice unavailable", "checkoutservice"),
            _log(74, now, "connection refused calling checkoutservice", "frontend"),
            _log(75, now, "paymentservice unavailable", "paymentservice"),
        ]

        def analyze_without_ollama(service, evidence):
            result = _analyze_root_cause_rules(service, evidence)
            return {
                **result,
                "ai_explanation": None,
                "analysis_method": "rules_only",
            }

        with (
            patch.object(main, "incident_window_minutes", return_value=15),
            patch.object(main, "fetch_logs", return_value=logs),
            patch.object(main, "fetch_service_status", return_value=[]),
            patch.object(main, "fetch_incident_metrics", return_value=[]),
            patch.object(main, "analyze_root_cause", side_effect=analyze_without_ollama),
        ):
            incidents = main.build_incidents()

        by_service = {item["affected_service"]: item for item in incidents}
        expected = {
            "productcatalogservice": "product_catalog_unavailable",
            "cartservice": "cart_service_failure",
            "checkoutservice": "checkout_service_failure",
            "frontend": "checkoutservice_dependency_failure",
            "paymentservice": "payment_service_failure",
        }
        self.assertEqual(
            {service: item["failure_type"] for service, item in by_service.items()},
            expected,
        )
        for service, incident in by_service.items():
            self.assertEqual(incident["status"], "suspected")
            self.assertGreater(len([e for e in incident["evidence"] if e["type"] == "log"]), 0)
            self.assertEqual(incident["recovery_state"], "not_verified")
            self.assertGreaterEqual(incident["trust_score"], 0)
            self.assertLessEqual(incident["trust_score"], 100)
            self.assertTrue(incident["trust_factors"])
            self.assertTrue(incident["investigation_limitations"])
        self.assertEqual(
            {item["log_id"] for item in by_service["productcatalogservice"]["evidence"] if item["type"] == "log"},
            {70, 71},
        )
        self.assertEqual(by_service["frontend"]["suspected_service"], "checkoutservice")

    def test_payment_failure_requires_technical_signal_and_has_remediation(self):
        result = _analyze_root_cause_rules(
            "paymentservice",
            [{"type": "log", "message": "paymentservice unavailable"}],
        )
        self.assertEqual(result["failure_type"], "payment_service_failure")
        self.assertIn("Payment Service", result["root_cause"])
        self.assertTrue(result["recommended_action"])

    def test_evidence_trust_is_deterministic_and_lowers_for_missing_support(self):
        now = datetime.now(timezone.utc)
        timestamp = now.isoformat()
        logs = [
            {"type": "log", "log_id": 80, "timestamp": timestamp,
             "service": "cartservice", "namespace": "default",
             "pod_name": "cartservice-pod", "severity": "error",
             "message": "Cart API timeout"},
            {"type": "log", "log_id": 81, "timestamp": timestamp,
             "service": "cartservice", "namespace": "default",
             "pod_name": "cartservice-pod", "severity": "error",
             "message": "Cart API timeout"},
        ]
        metric = {
            "metric_id": 99, "timestamp": timestamp,
            "service_name": "cartservice", "namespace": "default",
            "pod_name": "cartservice-pod", "cpu_usage": 90, "memory_usage": 1000,
        }
        with_metrics, factors, status = main.calculate_evidence_trust(
            "cartservice", "cart_service_failure", logs, [metric],
            namespace="default", now=now,
        )
        without_metrics, _, _ = main.calculate_evidence_trust(
            "cartservice", "cart_service_failure", logs, [],
            namespace="default", now=now,
        )
        self.assertEqual(status, "sufficient")
        self.assertEqual(with_metrics - without_metrics, 10)
        self.assertTrue(any(factor["name"] == "Telemetry completeness" for factor in factors))

    def test_error_severity_with_unrecognized_message_is_detected_per_service(self):
        now = datetime.now(timezone.utc)
        log = _log(900, now, "unexpected inventory response", "productcatalogservice", "error")
        incident = self.build([log])[0]
        self.assertEqual(incident["affected_service"], "productcatalogservice")
        self.assertEqual(incident["failure_type"], "unclassified")
        self.assertEqual(incident["suspected_service"], None)

    def test_incident_query_includes_error_severity_and_per_service_fairness(self):
        cursor = Mock()
        cursor.fetchall.return_value = []
        connection = Mock()
        connection.cursor.return_value = cursor
        start = datetime.now(timezone.utc) - timedelta(minutes=15)
        end = datetime.now(timezone.utc)
        with patch.object(main, "get_connection", return_value=connection):
            self.assertEqual(main.fetch_logs(
                timestamp_after=start, timestamp_before=end, per_service_limit=500,
            ), [])
        query, params = cursor.execute.call_args.args
        normalized_query = " ".join(query.lower().split())
        self.assertIn("partition by namespace, service_name", normalized_query)
        self.assertIn("'error', 'fatal', 'critical'", normalized_query)
        self.assertIn("row_number() over", normalized_query)
        self.assertEqual(params[-1], 500)

    def test_routine_info_and_debug_scenario_logs_do_not_create_incidents(self):
        now = datetime.now(timezone.utc)
        logs = [
            _log(62, now, "Product catalog request completed", "productcatalogservice", "info"),
            _log(63, now, "Cart API request completed", "cartservice", "debug"),
            _log(64, now, "Checkout request completed", "checkoutservice", "info"),
            _log(65, now, "Frontend connected to checkoutservice", "frontend", "info"),
            _log(66, now, "Payment processed successfully", "paymentservice", "info"),
        ]
        self.assertEqual(self.build(logs), [])

    def test_reported_technical_failure_signatures_are_detectable(self):
        now = datetime.now(timezone.utc)
        cases = [
            _log(51, now, "simulated payment failure injected", "paymentservice"),
            _log(52, now, "simulated payment authorization declined", "paymentservice"),
            _log(53, now, "RedisConnectionException", "cartservice"),
            _log(54, now, "cart storage inaccessible", "cartservice"),
            _log(55, now, "connection timeout", "checkoutservice"),
            _log(56, now, "connection refused", "checkoutservice"),
            _log(57, now, "product out of stock", "productcatalogservice"),
            _log(58, now, "Recommendation Service failure", "recommendationservice"),
            _log(59, now, "frontend request error", "frontend"),
        ]
        incidents = self.build(cases)
        seen_log_ids = {
            item["log_id"]
            for incident in incidents
            for item in incident["evidence"]
            if item["type"] == "log"
        }
        self.assertEqual(seen_log_ids, {case["id"] for case in cases})

    def test_out_of_stock_is_a_warning_candidate_not_a_service_outage(self):
        now = datetime.now(timezone.utc)
        log = _log(43, now - timedelta(minutes=1), "product out of stock", service="productcatalogservice")
        incident = self.build([log])[0]
        self.assertEqual(incident["severity"], "warning")
        self.assertEqual(incident["status"], "suspected")
        rca = _analyze_root_cause_rules("productcatalogservice", [{"message": log["message"]}])
        self.assertIn("availability", rca["root_cause"].lower())

    def test_frontend_cart_failure_is_attributed_only_with_fresh_cart_evidence(self):
        now = datetime.now(timezone.utc)
        logs = [
            _log(801, now - timedelta(seconds=8), "frontend request error", "frontend"),
            _log(802, now - timedelta(seconds=5),
                 "RedisConnectionException: connection refused", "cartservice"),
        ]

        def analyze_without_ollama(service, evidence):
            result = _analyze_root_cause_rules(service, evidence)
            return {**result, "ai_explanation": None, "analysis_method": "rules_only"}

        def metrics_for(service, namespace, after, before):
            if service != "cartservice":
                return []
            return [{
                "id": 803, "timestamp": now - timedelta(seconds=4),
                "service_name": "cartservice", "pod_name": "cartservice-pod",
                "namespace": namespace, "cpu_usage": 90, "memory_usage": 1000,
            }]

        with (
            patch.object(main, "incident_window_minutes", return_value=15),
            patch.object(main, "fetch_logs", return_value=logs),
            patch.object(main, "fetch_service_status", return_value=[]),
            patch.object(main, "fetch_incident_metrics", side_effect=metrics_for),
            patch.object(main, "analyze_root_cause", side_effect=analyze_without_ollama),
        ):
            incidents = main.build_incidents()

        frontend = next(item for item in incidents if item["affected_service"] == "frontend")
        self.assertEqual(frontend["failure_type"], "redis_dependency_failure")
        self.assertEqual(frontend["suspected_service"], "redis-cart")
        self.assertEqual(frontend["status"], "suspected")
        self.assertEqual(frontend["recovery_state"], "not_verified")
        self.assertEqual(
            {item["log_id"] for item in frontend["evidence"] if item["type"] == "log"},
            {801, 802},
        )
        self.assertIn(
            803,
            {item["metric_id"] for item in frontend["evidence"] if item["type"] == "metric"},
        )
        self.assertTrue(any(
            factor["name"] == "Source service diversity" and factor["points"] > 0
            for factor in frontend["trust_factors"]
        ))

    def test_frontend_request_error_without_fresh_cart_evidence_stays_undetermined(self):
        now = datetime.now(timezone.utc)
        frontend = _log(811, now - timedelta(seconds=3), "frontend request error", "frontend")
        stale = _log(812, now - timedelta(minutes=20),
                     "RedisConnectionException: connection refused", "cartservice")
        wrong_namespace = _log(813, now - timedelta(seconds=2),
                               "Cart API timeout", "cartservice")
        wrong_namespace["namespace"] = "other"
        missing_namespace = _log(815, now - timedelta(seconds=2),
                                 "Cart API timeout", "cartservice")
        missing_namespace["namespace"] = None
        info_only = _log(814, now - timedelta(seconds=2),
                         "Redis client initialized", "redis-cart", "info")

        def analyze_without_ollama(service, evidence):
            result = _analyze_root_cause_rules(service, evidence)
            return {**result, "ai_explanation": None, "analysis_method": "rules_only"}

        with (
            patch.object(main, "incident_window_minutes", return_value=15),
            patch.object(main, "fetch_logs", return_value=[frontend, stale, wrong_namespace, missing_namespace, info_only]),
            patch.object(main, "fetch_service_status", return_value=[]),
            patch.object(main, "fetch_incident_metrics", return_value=[]),
            patch.object(main, "analyze_root_cause", side_effect=analyze_without_ollama),
        ):
            incidents = main.build_incidents()

        incident = next(item for item in incidents if item["affected_service"] == "frontend")
        self.assertEqual(incident["failure_type"], "unclassified")
        self.assertIsNone(incident["suspected_service"])
        self.assertIn("underlying cause undetermined", incident["root_cause"].lower())

    def test_unready_deployment_correlates_for_supported_frontend_dependencies(self):
        now = datetime.now(timezone.utc)
        frontend = _log(950, now - timedelta(seconds=10), "rpc error: HTTP 500 request failed", "frontend")
        supported = (
            "productcatalogservice", "cartservice", "checkoutservice",
            "paymentservice", "shippingservice", "currencyservice",
            "recommendationservice", "redis-cart", "emailservice",
        )
        named_errors = {
            "productcatalogservice": "product catalog request failed HTTP 503",
            "cartservice": "could not retrieve cart; request failed",
            "checkoutservice": "checkout request failed HTTP 503",
            "paymentservice": "payment service request failed HTTP 503",
            "shippingservice": "shipping service request failed HTTP 503",
            "currencyservice": "currency service request failed HTTP 503",
            "recommendationservice": "recommendation request failed HTTP 503",
            "redis-cart": "cart storage inaccessible: connection refused",
            "emailservice": "email service request failed HTTP 503",
        }
        for service in supported:
            with self.subTest(service=service):
                status = {
                    "timestamp": now - timedelta(seconds=8),
                    "service_name": service, "namespace": "default",
                    "desired_replicas": 0 if service == "cartservice" else 1,
                    "ready_replicas": 0,
                }
                named_frontend_log = {
                    **frontend, "message": named_errors[service],
                }
                self.assertEqual(
                    main.correlate_unready_dependency(named_frontend_log, [status], "default"),
                    service,
                )

    def test_readiness_correlation_rejects_stale_wrong_namespace_healthy_and_unknown(self):
        now = datetime.now(timezone.utc)
        frontend = _log(951, now - timedelta(seconds=5), "connection refused", "frontend")
        base = {
            "timestamp": now - timedelta(seconds=4),
            "service_name": "checkoutservice", "namespace": "default",
            "desired_replicas": 1, "ready_replicas": 0,
        }
        stale = {**base, "timestamp": now - timedelta(minutes=4)}
        wrong_namespace = {**base, "namespace": "other"}
        healthy = {**base, "ready_replicas": 1}
        unrelated = {**base, "service_name": "adservice"}
        self.assertIsNone(main.correlate_unready_dependency(frontend, [stale], "default"))
        self.assertIsNone(main.correlate_unready_dependency(frontend, [wrong_namespace], "default"))
        self.assertIsNone(main.correlate_unready_dependency(frontend, [healthy], "default"))
        self.assertIsNone(main.correlate_unready_dependency(frontend, [unrelated], "default"))
        generic_frontend_error = {**frontend, "message": "HTTP 503 request failed"}
        self.assertIsNone(main.correlate_unready_dependency(generic_frontend_error, [base], "default"))

    def test_multiple_unready_dependencies_remain_ambiguous(self):
        now = datetime.now(timezone.utc)
        frontend = _log(952, now, "HTTP 503 request failed", "frontend")
        statuses = [
            {"timestamp": now, "service_name": service, "namespace": "default",
             "desired_replicas": 1, "ready_replicas": 0}
            for service in ("checkoutservice", "paymentservice")
        ]
        self.assertIsNone(main.correlate_unready_dependency(frontend, statuses, "default"))

    def test_readiness_hypothesis_is_returned_with_auditable_evidence(self):
        now = datetime.now(timezone.utc)
        frontend = _log(953, now - timedelta(seconds=8), "rpc error: checkout request failed", "frontend")
        status = {
            "id": 1, "timestamp": now - timedelta(seconds=6),
            "service_name": "checkoutservice", "deployment_name": "checkoutservice",
            "namespace": "default", "desired_replicas": 1, "ready_replicas": 0,
        }
        def analyze_without_ollama(service, evidence):
            result = _analyze_root_cause_rules(service, evidence)
            return {**result, "ai_explanation": None, "analysis_method": "rules_only"}

        with (
            patch.object(main, "incident_window_minutes", return_value=15),
            patch.object(main, "fetch_logs", return_value=[frontend]),
            patch.object(main, "fetch_service_status", return_value=[status]),
            patch.object(main, "fetch_incident_metrics", return_value=[]),
            patch.object(main, "analyze_root_cause", side_effect=analyze_without_ollama),
        ):
            incidents = main.build_incidents()
        incident = next(item for item in incidents if item["affected_service"] == "frontend")
        state = next(item for item in incident["evidence"] if item["type"] == "kubernetes_state")
        self.assertEqual(incident["suspected_service"], "checkoutservice")
        self.assertEqual((state["ready_replicas"], state["desired_replicas"]), (0, 1))
        self.assertEqual(state["namespace"], "default")

    def test_nontechnical_frontend_candidate_is_not_attributed_from_readiness_alone(self):
        now = datetime.now(timezone.utc)
        frontend = _log(954, now - timedelta(seconds=8), "request completed successfully", "frontend")
        status = {
            "id": 2, "timestamp": now - timedelta(seconds=6),
            "service_name": "checkoutservice", "deployment_name": "checkoutservice",
            "namespace": "default", "desired_replicas": 1, "ready_replicas": 0,
        }
        with (
            patch.object(main, "incident_window_minutes", return_value=15),
            patch.object(main, "fetch_logs", return_value=[frontend]),
            patch.object(main, "fetch_service_status", return_value=[status]),
            patch.object(main, "fetch_incident_metrics", return_value=[]),
            patch.object(main, "analyze_root_cause", return_value=_RCA_RESULT),
        ):
            incidents = main.build_incidents()
        incident = next(item for item in incidents if item["affected_service"] == "frontend")
        self.assertIsNone(incident["suspected_service"])
        self.assertFalse(any(item["type"] == "kubernetes_state" for item in incident["evidence"]))
    def test_frontend_correlates_fresh_failures_from_supported_dependencies(self):
        dependencies = (
            "productcatalogservice", "checkoutservice", "paymentservice",
            "shippingservice", "currencyservice", "recommendationservice",
        )
        for index, dependency in enumerate(dependencies):
            with self.subTest(dependency=dependency):
                now = datetime.now(timezone.utc)
                frontend = _log(900 + index * 2, now - timedelta(seconds=8),
                                "frontend request error", "frontend")
                source = _log(901 + index * 2, now - timedelta(seconds=5),
                              "connection refused", dependency)

                def analyze_without_ollama(service, evidence):
                    result = _analyze_root_cause_rules(service, evidence)
                    return {**result, "ai_explanation": None, "analysis_method": "rules_only"}

                with (
                    patch.object(main, "incident_window_minutes", return_value=15),
                    patch.object(main, "fetch_logs", return_value=[frontend, source]),
                    patch.object(main, "fetch_service_status", return_value=[]),
                    patch.object(main, "fetch_incident_metrics", return_value=[]),
                    patch.object(main, "analyze_root_cause", side_effect=analyze_without_ollama),
                ):
                    incidents = main.build_incidents()

                incident = next(item for item in incidents if item["affected_service"] == "frontend")
                self.assertEqual(incident["suspected_service"], dependency)
                self.assertEqual(incident["failure_type"], f"{dependency}_dependency_failure")
                self.assertEqual(
                    {item["log_id"] for item in incident["evidence"] if item["type"] == "log"},
                    {frontend["id"], source["id"]},
                )
                self.assertTrue(any(
                    item.get("correlation_type") == "same_namespace_temporal_dependency"
                    and item["service"] == dependency
                    for item in incident["evidence"]
                ))

    def test_frontend_correlates_redis_cart_using_its_source_identity(self):
        now = datetime.now(timezone.utc)
        frontend = _log(925, now - timedelta(seconds=8), "frontend request error", "frontend")
        redis = _log(926, now - timedelta(seconds=5), "connection refused", "redis-cart")

        def analyze_without_ollama(service, evidence):
            result = _analyze_root_cause_rules(service, evidence)
            return {**result, "ai_explanation": None, "analysis_method": "rules_only"}

        with (
            patch.object(main, "incident_window_minutes", return_value=15),
            patch.object(main, "fetch_logs", return_value=[frontend, redis]),
            patch.object(main, "fetch_service_status", return_value=[]),
            patch.object(main, "fetch_incident_metrics", return_value=[]),
            patch.object(main, "analyze_root_cause", side_effect=analyze_without_ollama),
        ):
            incidents = main.build_incidents()

        incident = next(item for item in incidents if item["affected_service"] == "frontend")
        self.assertEqual(incident["suspected_service"], "redis-cart")
        self.assertEqual(incident["failure_type"], "redis_dependency_failure")
        correlated = [item for item in incident["evidence"] if item.get("correlation_type")]
        self.assertEqual([(item["service"], item["log_id"]) for item in correlated], [("redis-cart", 926)])

    def test_frontend_dependency_attribution_rejects_stale_wrong_namespace_unrelated_and_nontechnical(self):
        now = datetime.now(timezone.utc)
        frontend = _log(930, now - timedelta(seconds=8), "frontend request error", "frontend")
        stale = _log(931, now - timedelta(minutes=20), "connection refused", "paymentservice")
        wrong_namespace = _log(932, now - timedelta(seconds=5), "connection refused", "shippingservice")
        wrong_namespace["namespace"] = "other"
        unrelated = _log(933, now - timedelta(seconds=5), "connection refused", "adservice")
        nontechnical = _log(934, now - timedelta(seconds=5), "request completed successfully", "currencyservice")

        def analyze_without_ollama(service, evidence):
            result = _analyze_root_cause_rules(service, evidence)
            return {**result, "ai_explanation": None, "analysis_method": "rules_only"}

        with (
            patch.object(main, "incident_window_minutes", return_value=15),
            patch.object(main, "fetch_logs", return_value=[frontend, stale, wrong_namespace, unrelated, nontechnical]),
            patch.object(main, "fetch_service_status", return_value=[]),
            patch.object(main, "fetch_incident_metrics", return_value=[]),
            patch.object(main, "analyze_root_cause", side_effect=analyze_without_ollama),
        ):
            incidents = main.build_incidents()

        incident = next(item for item in incidents if item["affected_service"] == "frontend")
        self.assertIsNone(incident["suspected_service"])
        self.assertIn("underlying cause undetermined", incident["root_cause"].lower())
        self.assertEqual(
            {item["log_id"] for item in incident["evidence"] if item["type"] == "log"},
            {frontend["id"]},
        )

    def test_frontend_ambiguous_dependency_failures_remain_unattributed(self):
        now = datetime.now(timezone.utc)
        frontend = _log(940, now - timedelta(seconds=8), "frontend request error", "frontend")
        payment = _log(941, now - timedelta(seconds=5), "connection refused", "paymentservice")
        shipping = _log(942, now - timedelta(seconds=4), "connection refused", "shippingservice")

        def analyze_without_ollama(service, evidence):
            result = _analyze_root_cause_rules(service, evidence)
            return {**result, "ai_explanation": None, "analysis_method": "rules_only"}

        with (
            patch.object(main, "incident_window_minutes", return_value=15),
            patch.object(main, "fetch_logs", return_value=[frontend, payment, shipping]),
            patch.object(main, "fetch_service_status", return_value=[]),
            patch.object(main, "fetch_incident_metrics", return_value=[]),
            patch.object(main, "analyze_root_cause", side_effect=analyze_without_ollama),
        ):
            incidents = main.build_incidents()

        incident = next(item for item in incidents if item["affected_service"] == "frontend")
        self.assertIsNone(incident["suspected_service"])
        self.assertIn("underlying cause undetermined", incident["root_cause"].lower())

    def test_direct_cart_timeout_suspects_cartservice_but_not_redis(self):
        result = _analyze_root_cause_rules(
            "cartservice",
            [{"type": "log", "service": "cartservice", "message": "Cart API timeout"}],
        )
        self.assertEqual(result["failure_type"], "cart_service_failure")
        self.assertEqual(result["suspected_service"], "cartservice")

    def test_cart_scenario_maps_to_cartservice_and_not_redis(self):
        script = open(
            "scripts/failure-scenarios/Invoke-OnlineBoutiqueFailure.ps1",
            encoding="utf-8-sig",
        ).read()
        self.assertIn("Cart = 'cartservice'", script)
        self.assertNotIn("Cart = 'redis-cart'", script)

    def test_correlated_product_catalog_failure_is_not_relabelled_as_cart(self):
        result = _analyze_root_cause_rules(
            "frontend",
            [
                {"type": "log", "log_id": 821, "message": "productcatalogservice HTTP 503 unavailable"},
                {"type": "log", "log_id": 822, "message": "productcatalogservice HTTP 503 unavailable"},
            ],
        )
        self.assertEqual(result["failure_type"], "product_catalog_dependency_failure")
        self.assertNotEqual(result.get("suspected_service"), "cartservice")
        self.assertNotEqual(result.get("suspected_service"), "redis-cart")


class StructuredHTTPIncidentTests(unittest.TestCase):
    def make_log(self, now, status=500, path="/product/0PUK6V6EV0", log_data=None):
        payload = {
            "severity": "debug",
            "message": "request complete",
            "timestamp": now.isoformat(),
            "http.req.path": path,
            "http.req.method": "GET",
            "http.resp.status": status,
        }
        if log_data is not None:
            payload = log_data
        return {**_log(1200, now, "request complete", "frontend", "debug"),
                "log_data": payload}

    def make_status(self, now, service="productcatalogservice", namespace="default",
                    desired=1, ready=0):
        return {
            "id": 1,
            "timestamp": now,
            "service_name": service,
            "deployment_name": service,
            "namespace": namespace,
            "desired_replicas": desired,
            "ready_replicas": ready,
        }

    def build(self, logs, statuses):
        with (
            patch.object(main, "incident_window_minutes", return_value=15),
            patch.object(main, "fetch_logs", return_value=logs) as fetch_logs,
            patch.object(main, "fetch_service_status", return_value=statuses),
            patch.object(main, "fetch_incident_metrics", return_value=[]),
            patch.object(main, "analyze_root_cause", return_value=_RCA_RESULT),
        ):
            incidents = main.build_incidents()
            self.assertTrue(fetch_logs.call_args.kwargs["include_log_data"])
            return incidents

    def test_observed_debug_http_500_correlates_product_path_and_readiness(self):
        now = datetime.now(timezone.utc)
        event_time = now - timedelta(seconds=5)
        log = self.make_log(event_time)
        status = self.make_status(event_time + timedelta(seconds=4))

        incidents = self.build([log], [status])

        self.assertEqual(len(incidents), 1)
        incident = incidents[0]
        self.assertEqual(incident["affected_service"], "frontend")
        self.assertEqual(incident["suspected_service"], "productcatalogservice")
        log_evidence = next(item for item in incident["evidence"] if item["type"] == "log")
        self.assertEqual(log_evidence["severity"], "debug")
        self.assertEqual(log_evidence["http_status"], 500)
        self.assertEqual(log_evidence["request_path"], "/product/{id}")
        self.assertIn("HTTP response status 500", log_evidence["message"])
        state_evidence = next(
            item for item in incident["evidence"] if item["type"] == "kubernetes_state"
        )
        self.assertEqual(state_evidence["service"], "productcatalogservice")
        self.assertEqual((state_evidence["desired_replicas"], state_evidence["ready_replicas"]), (1, 0))

    def test_2xx_and_4xx_structured_responses_are_not_incidents(self):
        now = datetime.now(timezone.utc)
        for status in (200, 404):
            with self.subTest(status=status):
                log = self.make_log(now, status=status)
                self.assertEqual(self.build([log], [self.make_status(now)]), [])

    def test_missing_status_and_malformed_payloads_do_not_create_candidates(self):
        now = datetime.now(timezone.utc)
        event_time = now - timedelta(seconds=5)
        cases = [
            {"severity": "debug", "message": "request complete"},
            "{malformed json",
        ]
        status = self.make_status(event_time + timedelta(seconds=4))
        for payload in cases:
            with self.subTest(payload=payload):
                log = self.make_log(event_time, log_data=payload)
                self.assertEqual(self.build([log], [status]), [])
                self.assertIsNone(main.correlate_unready_dependency(log, [status], "default"))

    def test_5xx_with_missing_path_or_namespace_remains_unattributed(self):
        now = datetime.now(timezone.utc)
        event_time = now - timedelta(seconds=5)
        status = self.make_status(event_time + timedelta(seconds=4))
        no_path = self.make_log(
            event_time,
            log_data={"severity": "debug", "message": "request complete",
                      "http.resp.status": 500},
        )
        unsupported_path = self.make_log(event_time, path="/cart")
        no_namespace = self.make_log(event_time)
        no_namespace["namespace"] = None

        for log in (no_path, unsupported_path, no_namespace):
            with self.subTest(log=log):
                incidents = self.build([log], [status])
                self.assertEqual(len(incidents), 1)
                self.assertIsNone(incidents[0]["suspected_service"])
                self.assertFalse(any(
                    item["type"] == "kubernetes_state" for item in incidents[0]["evidence"]
                ))

    def test_5xx_without_fresh_matching_readiness_is_unattributed(self):
        now = datetime.now(timezone.utc)
        event_time = now - timedelta(seconds=5)
        log = self.make_log(event_time)
        stale = self.make_status(event_time - timedelta(minutes=4))
        wrong_namespace = self.make_status(event_time + timedelta(seconds=4), namespace="other")

        for statuses in ([], [stale], [wrong_namespace]):
            with self.subTest(statuses=statuses):
                incidents = self.build([log], statuses)
                self.assertEqual(len(incidents), 1)
                self.assertIsNone(incidents[0]["suspected_service"])
                self.assertFalse(any(
                    item["type"] == "kubernetes_state" for item in incidents[0]["evidence"]
                ))

    def test_multiple_simultaneously_unready_dependencies_remain_ambiguous(self):
        now = datetime.now(timezone.utc)
        event_time = now - timedelta(seconds=5)
        log = self.make_log(event_time)
        statuses = [
            self.make_status(event_time + timedelta(seconds=2)),
            self.make_status(event_time + timedelta(seconds=3), service="checkoutservice"),
        ]

        incident = self.build([log], statuses)[0]

        self.assertIsNone(incident["suspected_service"])
        self.assertFalse(any(
            item["type"] == "kubernetes_state" for item in incident["evidence"]
        ))

    def test_nested_payload_shape_and_error_are_extracted_safely(self):
        log = self.make_log(
            datetime.now(timezone.utc),
            log_data={
                "severity": "debug",
                "message": "request complete",
                "http": {
                    "resp": {"status": "503"},
                    "req": {"path": "/product/item?token=secret"},
                    "error": {"message": "rpc unavailable", "api_key": "secret-value"},
                },
            },
        )

        fields = main._structured_http_fields(log)

        self.assertEqual(fields["status"], 503)
        self.assertEqual(fields["path"], "/product/item")
        self.assertIn("rpc unavailable", fields["error"])
        self.assertNotIn("secret-value", fields["error"])

    def test_incident_query_reads_log_data_only_for_internal_incident_evaluation(self):
        now = datetime.now(timezone.utc)
        data = {"severity": "debug", "http.resp.status": 500}
        cursor = Mock()
        cursor.fetchall.return_value = [(
            1, now, "frontend", "frontend-pod", "default", "debug",
            "request complete", data,
        )]
        connection = Mock()
        connection.cursor.return_value = cursor
        with patch.object(main, "get_connection", return_value=connection):
            logs = main.fetch_logs(
                timestamp_after=now - timedelta(minutes=15),
                timestamp_before=now,
                per_service_limit=500,
                include_log_data=True,
            )

        query = " ".join(cursor.execute.call_args.args[0].lower().split())
        self.assertIn("log_data", query)
        self.assertIn("between 500 and 599", query)
        self.assertEqual(logs[0]["log_data"], data)

        cursor.fetchall.return_value = [(
            1, now, "frontend", "frontend-pod", "default", "debug",
            "request complete",
        )]
        with patch.object(main, "get_connection", return_value=connection):
            public_logs = main.fetch_logs(limit=1)
        self.assertNotIn("log_data", public_logs[0])


if __name__ == "__main__":
    unittest.main()
