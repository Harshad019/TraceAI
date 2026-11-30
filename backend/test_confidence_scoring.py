"""
Unit tests for the Dynamic Evidence-Based Confidence Scoring Engine (rca_engine/confidence_scorer.py).
"""

import math
import unittest
from datetime import datetime, timezone, timedelta

from rca_engine.confidence_scorer import (
    calculate_rca_confidence,
    ConfidenceResult,
    MIN_CONFIDENCE_BOUND,
    MAX_CONFIDENCE_BOUND,
    WEIGHT_BASELINE,
    WEIGHT_K8S_CORROBORATION,
    WEIGHT_LOG_EVIDENCE_MAX,
    WEIGHT_TOPOLOGY_DIRECT,
    WEIGHT_TOPOLOGY_INDIRECT_CORROBORATED,
    WEIGHT_TOPOLOGY_INDIRECT_UNOBSERVED,
    WEIGHT_METRICS_MAX,
    WEIGHT_CONFLICT_PENALTY,
)


class TestConfidenceScorer(unittest.TestCase):
    def setUp(self):
        self.now = datetime.now(timezone.utc)

    # ==========================================================================
    # 1. Normal Cases & Baseline
    # ==========================================================================

    def test_ideal_direct_scenario(self):
        """A clean, dual-signal direct dependency failure should achieve high confidence (>= 0.90)."""
        logs = [
            {
                "log_id": i,
                "service": "frontend",
                "message": (
                    f"request error: could not retrieve currencies: rpc error: code = Unavailable "
                    f"desc = connection error: desc = 'transport: Error while dialing: dial tcp 10.96.157.{i}:7000: connect: connection refused'"
                ),
            }
            for i in range(1, 16)
        ]
        k8s_samples = [
            {
                "service_name": "currencyservice",
                "ready_replicas": 0,
                "desired_replicas": 1,
                "message": "Deployment readiness sample: 0 of 1 desired replicas ready.",
            }
        ]
        metrics = [{"service_name": "frontend", "cpu_usage": 0.45}]

        res = calculate_rca_confidence(
            caller_service="frontend",
            suspected_component="currencyservice",
            evidence_logs=logs,
            k8s_readiness_samples=k8s_samples,
            metrics=metrics,
            now=self.now,
        )

        self.assertIsInstance(res, ConfidenceResult)
        self.assertGreaterEqual(res.score, 0.90)
        self.assertLessEqual(res.score, MAX_CONFIDENCE_BOUND)
        self.assertEqual(res.breakdown.baseline, WEIGHT_BASELINE)
        self.assertEqual(res.breakdown.k8s_corroboration, WEIGHT_K8S_CORROBORATION)
        self.assertEqual(res.breakdown.topology, WEIGHT_TOPOLOGY_DIRECT)
        self.assertEqual(res.breakdown.metric_corroboration, WEIGHT_METRICS_MAX)
        self.assertEqual(res.breakdown.conflict_penalty, 0.0)
        self.assertFalse(res.is_indirect_topology)

    def test_baseline_floor(self):
        """Minimal evidence scenario should still be bounded by MIN_CONFIDENCE_BOUND."""
        res = calculate_rca_confidence(
            caller_service="frontend",
            suspected_component="unknown_service",
            evidence_logs=[],
            k8s_readiness_samples=[],
            metrics=[],
            now=self.now,
        )
        self.assertGreaterEqual(res.score, MIN_CONFIDENCE_BOUND)
        self.assertEqual(res.breakdown.baseline, WEIGHT_BASELINE)

    # ==========================================================================
    # 2. Missing Evidence & Graceful Non-Penalization
    # ==========================================================================

    def test_missing_telemetry_does_not_deduct_points(self):
        """
        Missing downstream telemetry (no K8s unready samples, no metrics) must NOT
        penalize the score as negative evidence.
        """
        logs = [
            {
                "log_id": 1,
                "service": "frontend",
                "message": "failed to retrieve ads: rpc error: code = DeadlineExceeded desc = context deadline exceeded",
            }
        ]
        res = calculate_rca_confidence(
            caller_service="frontend",
            suspected_component="adservice",
            evidence_logs=logs,
            k8s_readiness_samples=[],
            metrics=[],
            now=self.now,
        )

        # Absence of K8s and metrics awards 0.0, but conflict_penalty is strictly 0.0
        self.assertEqual(res.breakdown.k8s_corroboration, 0.0)
        self.assertEqual(res.breakdown.metric_corroboration, 0.0)
        self.assertEqual(res.breakdown.conflict_penalty, 0.0)
        self.assertGreater(res.score, WEIGHT_BASELINE)

    # ==========================================================================
    # 3. Duplicate Logs & Anti-Flooding (Stronger != Blindly More Logs)
    # ==========================================================================

    def test_log_saturation_prevents_volume_gaming(self):
        """
        1,000 identical duplicate logs with a single error signature must saturate and
        cannot exceed single-signature ceiling (half credit).
        """
        repeated_message = (
            "could not retrieve product: rpc error: code = Unavailable "
            "desc = connection error: desc = 'transport: Error while dialing: dial tcp 10.96.179.37:3550: connect: connection refused'"
        )
        small_batch = [{"log_id": i, "message": repeated_message} for i in range(15)]
        giant_batch = [{"log_id": i, "message": repeated_message} for i in range(1000)]

        res_small = calculate_rca_confidence(
            caller_service="frontend",
            suspected_component="productcatalogservice",
            evidence_logs=small_batch,
            now=self.now,
        )
        res_giant = calculate_rca_confidence(
            caller_service="frontend",
            suspected_component="productcatalogservice",
            evidence_logs=giant_batch,
            now=self.now,
        )

        # The log contribution is capped by saturation curve and cannot exceed WEIGHT_LOG_EVIDENCE_MAX
        self.assertLessEqual(res_giant.breakdown.log_evidence, WEIGHT_LOG_EVIDENCE_MAX + 0.001)
        self.assertAlmostEqual(
            res_small.breakdown.log_evidence,
            res_giant.breakdown.log_evidence,
            delta=0.03,
        )

    def test_diverse_signatures_yield_higher_confidence_than_repeated_bursts(self):
        """
        5 logs with distinct technical error signatures (dialing failure + deadline timeout + unavailable)
        must yield higher confidence than 50 repeated copies of a single message.
        """
        single_burst = [
            {"log_id": i, "message": "could not retrieve cart: dial tcp 10.96.142.190:7070: connection refused"}
            for i in range(50)
        ]
        diverse_logs = [
            {"log_id": 1, "message": "could not retrieve cart: dial tcp 10.96.142.190:7070: connection refused"},
            {"log_id": 2, "message": "failed to get user cart: rpc error: code = DeadlineExceeded"},
            {"log_id": 3, "message": "failed to add to cart: rpc error: code = Unavailable desc = service unavailable"},
            {"log_id": 4, "message": "cart failure: transport: error while dialing: connect: connection refused"},
            {"log_id": 5, "message": "could not retrieve cart: connection timed out"},
        ]

        res_burst = calculate_rca_confidence(
            caller_service="frontend",
            suspected_component="cartservice",
            evidence_logs=single_burst,
            now=self.now,
        )
        res_diverse = calculate_rca_confidence(
            caller_service="frontend",
            suspected_component="cartservice",
            evidence_logs=diverse_logs,
            now=self.now,
        )

        # Diverse batch has 3 distinct technical classes, reaching diversity factor 1.0,
        # outscoring the single repeated burst despite having 45 fewer total logs (0.113 > 0.100).
        self.assertGreater(res_diverse.breakdown.log_evidence, res_burst.breakdown.log_evidence)

    # ==========================================================================
    # 4. Generic HTTP 500 Log Exclusion
    # ==========================================================================

    def test_generic_500_logs_are_excluded(self):
        """
        Generic HTTP 500 completion lines without target dependency terms must NOT
        count as relevant dependency logs.
        """
        generic_logs = [
            {"log_id": i, "message": "request complete (HTTP response status 500)"}
            for i in range(50)
        ]
        res = calculate_rca_confidence(
            caller_service="frontend",
            suspected_component="currencyservice",
            evidence_logs=generic_logs,
            now=self.now,
        )

        # All 50 lines are generic noise; log_evidence points must be 0.0
        self.assertEqual(res.breakdown.log_evidence, 0.0)

    # ==========================================================================
    # 5. Topology Directness & Multi-Hop Path (PaymentService)
    # ==========================================================================

    def test_direct_topology_scores_higher_than_indirect(self):
        """Direct 1-hop caller receives full topology credit; indirect receives reduced credit."""
        res_direct = calculate_rca_confidence(
            caller_service="frontend",
            suspected_component="currencyservice",
            evidence_logs=[],
            now=self.now,
        )
        res_indirect = calculate_rca_confidence(
            caller_service="frontend",
            suspected_component="paymentservice",
            evidence_logs=[],
            now=self.now,
        )

        self.assertEqual(res_direct.breakdown.topology, WEIGHT_TOPOLOGY_DIRECT)
        self.assertEqual(res_indirect.breakdown.topology, WEIGHT_TOPOLOGY_INDIRECT_UNOBSERVED)
        self.assertTrue(res_indirect.is_indirect_topology)
        self.assertEqual(res_indirect.intermediate_service, "checkoutservice")

    def test_indirect_topology_with_corroborated_intermediate(self):
        """If intermediate hop (checkoutservice) logs are present, intermediate topology score increases."""
        logs = [
            {"log_id": 1, "service": "frontend", "message": "failed to charge card: paymentservice error"},
            {"log_id": 2, "service": "checkoutservice", "message": "failed to complete order: payment RPC failed"},
        ]
        res = calculate_rca_confidence(
            caller_service="frontend",
            suspected_component="paymentservice",
            evidence_logs=logs,
            now=self.now,
        )
        self.assertEqual(res.breakdown.topology, WEIGHT_TOPOLOGY_INDIRECT_CORROBORATED)
        self.assertTrue(res_indirect.is_indirect_topology if 'res_indirect' in locals() else res.is_indirect_topology)

    # ==========================================================================
    # 6. Competing Signals vs. Benign Background Noise
    # ==========================================================================

    def test_unrelated_background_errors_do_not_penalize(self):
        """
        Background noise on an unrelated route (e.g., cart checkout failure) must NOT
        penalize an incident on the product browsing route (/product/).
        """
        logs = [
            {"log_id": 1, "message": "could not retrieve product: connection refused dial tcp 10.96.179.37:3550"},
            # Benign background noise on cart/checkout route:
            {"log_id": 2, "message": "failed to complete the order: failed to charge card: paymentservice internal error"},
        ]
        res = calculate_rca_confidence(
            caller_service="frontend",
            suspected_component="productcatalogservice",
            evidence_logs=logs,
            now=self.now,
        )

        # /product/ does not route to paymentservice; no conflict penalty should be applied
        self.assertEqual(res.breakdown.conflict_penalty, 0.0)

    def test_competing_signals_on_shared_route_are_penalized(self):
        """
        If two dependencies fail on the SAME request route (e.g. adservice and productcatalogservice
        both fail on /product/), a conflict penalty must be deducted.
        """
        logs = [
            {"log_id": 1, "message": "could not retrieve product: connection refused dial tcp 10.96.179.37:3550"},
            {"log_id": 2, "message": "failed to retrieve ads: rpc error: code = DeadlineExceeded"},
        ]
        res = calculate_rca_confidence(
            caller_service="frontend",
            suspected_component="productcatalogservice",
            evidence_logs=logs,
            now=self.now,
        )

        # /product/ invokes both productcatalogservice and adservice; conflict penalty applies
        self.assertEqual(res.breakdown.conflict_penalty, WEIGHT_CONFLICT_PENALTY)
        self.assertTrue(any("Competing Dependency Signals" in f.name for f in res.factors))

    # ==========================================================================
    # 7. Boundaries & Breakdown Consistency
    # ==========================================================================

    def test_score_boundaries(self):
        """Scores must stay strictly bounded between [MIN_CONFIDENCE_BOUND, MAX_CONFIDENCE_BOUND]."""
        # Overwhelming evidence
        logs = [
            {"log_id": i, "message": f"currencyservice dial connection refused signature {i}"}
            for i in range(100)
        ]
        k8s = [{"service_name": "currencyservice", "ready_replicas": 0, "desired_replicas": 1}]
        metrics = [{"service_name": "frontend"}]

        res_max = calculate_rca_confidence(
            caller_service="frontend",
            suspected_component="currencyservice",
            evidence_logs=logs,
            k8s_readiness_samples=k8s,
            metrics=metrics,
            now=self.now,
        )
        self.assertLessEqual(res_max.score, MAX_CONFIDENCE_BOUND)

        # Severe conflict with zero evidence
        res_min = calculate_rca_confidence(
            caller_service="frontend",
            suspected_component="unknown",
            evidence_logs=[],
            now=self.now,
        )
        self.assertGreaterEqual(res_min.score, MIN_CONFIDENCE_BOUND)

    def test_breakdown_transparency_and_serialization(self):
        """The sum of individual factors must match the unclipped raw score."""
        logs = [
            {"log_id": 1, "message": "failed to get product recommendations: rpc error: code = Unavailable"}
        ]
        k8s = [{"service_name": "recommendationservice", "ready_replicas": 0, "desired_replicas": 1}]
        res = calculate_rca_confidence(
            caller_service="frontend",
            suspected_component="recommendationservice",
            evidence_logs=logs,
            k8s_readiness_samples=k8s,
            now=self.now,
        )

        b = res.breakdown
        expected_raw = (
            b.baseline
            + b.k8s_corroboration
            + b.log_evidence
            + b.topology
            + b.metric_corroboration
            - b.conflict_penalty
        )
        self.assertAlmostEqual(b.unclipped_raw, expected_raw, places=3)
        self.assertEqual(b.final_score, max(MIN_CONFIDENCE_BOUND, min(MAX_CONFIDENCE_BOUND, round(expected_raw, 3))))

        # Test dictionary serialization for API/UI
        res_dict = res.to_dict()
        self.assertIn("score", res_dict)
        self.assertIn("breakdown", res_dict)
        self.assertIn("factors", res_dict)
        self.assertEqual(len(res_dict["factors"]), len(res.factors))
        for factor in res_dict["factors"]:
            self.assertIn("name", factor)
            self.assertIn("points", factor)
            self.assertIn("description", factor)


if __name__ == "__main__":
    unittest.main()
