"""
Dynamic Evidence-Based Confidence Scoring Engine for LightRCA.

Evaluates multi-modal incident telemetry (caller error logs, downstream Kubernetes
readiness samples, correlated metrics, and topology directness) to produce an
interpretable, bounded confidence score and detailed factor breakdown.

Design Principles:
- Heuristic Parameters: Initial weights are explainable heuristic contributions,
  not calibrated probabilities.
- Anti-Flooding: Generic HTTP 500 lines and duplicate copies of identical log
  events do not inflate confidence; log contribution uses exponential saturation.
- Signal Diversity: Stronger confidence requires multi-signal corroboration
  (caller logs + downstream K8s state) rather than high log volume alone.
- Honest Topology: Distinguishes direct 1-hop dependencies from indirect cascades
  (e.g., frontend -> checkoutservice -> paymentservice).
- Non-Penalizing Missing Telemetry: Unobserved telemetry contributes 0 points;
  it is not penalized as negative evidence.
- Route-Scoped Conflict: Unrelated background noise on separate routes is not
  treated as contradictory evidence; conflicts require competing explanations on
  the same call path.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple


# ==============================================================================
# Service Topology & Route Correlation Mapping
# ==============================================================================

# Online Boutique topology: direct downstream dependencies for each service
SERVICE_DEPENDENCY_GRAPH: Dict[str, Set[str]] = {
    "frontend": {
        "adservice",
        "cartservice",
        "checkoutservice",
        "currencyservice",
        "productcatalogservice",
        "recommendationservice",
        "shippingservice",
    },
    "checkoutservice": {
        "cartservice",
        "currencyservice",
        "emailservice",
        "paymentservice",
        "productcatalogservice",
        "shippingservice",
    },
    "cartservice": {"redis-cart"},
    "productcatalogservice": set(),
    "recommendationservice": {"productcatalogservice"},
    "paymentservice": set(),
    "shippingservice": set(),
    "emailservice": set(),
    "adservice": set(),
}

# Known multi-hop pathways: (caller, leaf_dependency) -> intermediate_service
INDIRECT_DEPENDENCY_PATHS: Dict[Tuple[str, str], str] = {
    ("frontend", "paymentservice"): "checkoutservice",
    ("frontend", "emailservice"): "checkoutservice",
    ("frontend", "redis-cart"): "cartservice",
}

# Dependency keyword signatures for identifying relevant caller logs
DEPENDENCY_KEYWORDS: Dict[str, Tuple[str, ...]] = {
    "adservice": (
        "adservice", "ad service", "ads service", "failed to retrieve ads",
        "failed to get ads", "could not retrieve ads", "9555"
    ),
    "productcatalogservice": (
        "productcatalogservice", "product catalog", "products", "product",
        "could not retrieve product", "failed to get product", "could not retrieve products",
        "3550"
    ),
    "cartservice": (
        "cartservice", "cart service", "cart", "cart failure", "failed to get user cart",
        "failed to add to cart", "could not retrieve cart", "empty cart", "7070"
    ),
    "recommendationservice": (
        "recommendationservice", "recommendation service", "recommendation",
        "recommendations", "failed to get product recommendations",
        "could not retrieve recommendations", "8080"
    ),
    "currencyservice": (
        "currencyservice", "currency service", "currency", "currencies",
        "failed to get currencies", "could not retrieve currencies",
        "failed to convert currency", "failed to prepare order: failed to convert",
        "7000"
    ),
    "paymentservice": (
        "paymentservice", "payment service", "payment", "charge", "charge card",
        "failed to charge card", "could not charge the card", "50051"
    ),
    "shippingservice": (
        "shippingservice", "shipping service", "shipping", "shipment",
        "get shipping quote", "ship order", "50051"
    ),
    "checkoutservice": (
        "checkoutservice", "checkout service", "checkout", "place order",
        "failed to complete the order", "5050"
    ),
    "emailservice": (
        "emailservice", "email service", "email", "confirmation email", "8080"
    ),
    "redis-cart": ("redis-cart", "redis", "6379"),
}

# Dependency routes in caller (Online Boutique)
DEPENDENCY_ROUTES: Dict[str, Set[str]] = {
    "adservice": {"/", "/product/"},
    "productcatalogservice": {"/", "/product/"},
    "recommendationservice": {"/product/"},
    "cartservice": {"/cart", "/cart/checkout"},
    "currencyservice": {"/", "/setCurrency", "/product/", "/cart/checkout"},
    "checkoutservice": {"/cart/checkout"},
    "paymentservice": {"/cart/checkout"},
    "shippingservice": {"/cart/checkout"},
    "emailservice": {"/cart/checkout"},
}

# Generic noise patterns that must not be counted as dependency-specific evidence
GENERIC_NOISE_PATTERNS = (
    r"^request complete \(http response status \d+\)$",
    r"^http response status \d+$",
    r"^status: \d+$",
    r"^request started$",
    r"^request complete$",
    r"^200 ok$",
)

# Known technical failure signature classes
TECHNICAL_SIGNATURE_PATTERNS: Dict[str, Tuple[str, ...]] = {
    "rpc_unavailable": (
        "code = unavailable", "code=unavailable", "service unavailable",
        "503 service unavailable", "status 503", "http 503"
    ),
    "connection_refused": (
        "connection refused", "connect: connection refused", "dial tcp",
        "transport: error while dialing", "connection reset by peer"
    ),
    "deadline_exceeded": (
        "code = deadlineexceeded", "code=deadlineexceeded", "context deadline exceeded",
        "deadline exceeded", "request timed out", "connection timed out", "timed out"
    ),
    "rpc_internal_error": (
        "code = internal", "code=internal", "internal error", "status 500", "http 500"
    ),
    "resource_exhausted": (
        "code = resourceexhausted", "quota exceeded", "rate limit exceeded"
    ),
}

# Scoring weight constraints
WEIGHT_BASELINE = 0.30
WEIGHT_K8S_CORROBORATION = 0.25
WEIGHT_LOG_EVIDENCE_MAX = 0.20
WEIGHT_TOPOLOGY_DIRECT = 0.15
WEIGHT_TOPOLOGY_INDIRECT_CORROBORATED = 0.10
WEIGHT_TOPOLOGY_INDIRECT_UNOBSERVED = 0.05
WEIGHT_METRICS_MAX = 0.05
WEIGHT_CONFLICT_PENALTY = 0.15

MIN_CONFIDENCE_BOUND = 0.20
MAX_CONFIDENCE_BOUND = 0.95
LOG_SATURATION_SCALE = 6.0  # k in 1 - exp(-n / k)


# ==============================================================================
# Data Structures
# ==============================================================================

@dataclass
class ConfidenceFactor:
    name: str
    points: float
    description: str
    evidence_refs: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "points": round(self.points, 3),
            "description": self.description,
            "evidence_refs": self.evidence_refs,
        }


@dataclass
class ConfidenceBreakdown:
    baseline: float
    k8s_corroboration: float
    log_evidence: float
    topology: float
    metric_corroboration: float
    conflict_penalty: float
    unclipped_raw: float
    final_score: float

    def to_dict(self) -> Dict[str, Any]:
        return {
            "baseline": round(self.baseline, 3),
            "k8s_corroboration": round(self.k8s_corroboration, 3),
            "log_evidence": round(self.log_evidence, 3),
            "topology": round(self.topology, 3),
            "metric_corroboration": round(self.metric_corroboration, 3),
            "conflict_penalty": round(self.conflict_penalty, 3),
            "unclipped_raw": round(self.unclipped_raw, 3),
            "final_score": round(self.final_score, 3),
        }


@dataclass
class ConfidenceResult:
    score: float
    breakdown: ConfidenceBreakdown
    factors: List[ConfidenceFactor]
    suspected_component: str
    caller_service: str
    is_indirect_topology: bool
    intermediate_service: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "score": round(self.score, 3),
            "breakdown": self.breakdown.to_dict(),
            "factors": [f.to_dict() for f in self.factors],
            "suspected_component": self.suspected_component,
            "caller_service": self.caller_service,
            "is_indirect_topology": self.is_indirect_topology,
            "intermediate_service": self.intermediate_service,
        }


# ==============================================================================
# Helper Functions
# ==============================================================================

def _is_generic_noise_log(message: str, target_keywords: Tuple[str, ...]) -> bool:
    """Return True if message matches generic noise and lacks target keywords."""
    clean = message.strip().lower()
    for pattern in GENERIC_NOISE_PATTERNS:
        if re.search(pattern, clean):
            # If it explicitly references target keywords despite matching status, keep it
            if not any(kw in clean for kw in target_keywords):
                return True
    return False


def _extract_technical_signatures(message: str) -> Set[str]:
    """Identify distinct technical failure classes present in a message."""
    clean = message.lower()
    matched = set()
    for sig_class, terms in TECHNICAL_SIGNATURE_PATTERNS.items():
        if any(t in clean for t in terms):
            matched.add(sig_class)
    return matched


# ==============================================================================
# Core Confidence Calculation
# ==============================================================================

def calculate_rca_confidence(
    caller_service: str,
    suspected_component: str,
    evidence_logs: Optional[List[Dict[str, Any]]] = None,
    k8s_readiness_samples: Optional[List[Dict[str, Any]]] = None,
    metrics: Optional[List[Dict[str, Any]]] = None,
    *,
    now: Optional[datetime] = None,
    max_skew_seconds: float = 120.0,
) -> ConfidenceResult:
    """
    Compute an explainable dynamic confidence score for an RCA hypothesis.

    Args:
        caller_service: Service observing errors (e.g. 'frontend').
        suspected_component: Attributed root cause dependency (e.g. 'currencyservice').
        evidence_logs: Log records collected during failure window.
        k8s_readiness_samples: Kubernetes deployment/pod status samples.
        metrics: Metric time-series records for the failure window.
        now: Evaluation timestamp.
        max_skew_seconds: Allowed temporal skew between caller errors and state change.

    Returns:
        ConfidenceResult containing score, breakdown, and explainable factors.
    """
    now = now or datetime.now(timezone.utc)
    evidence_logs = evidence_logs or []
    k8s_readiness_samples = k8s_readiness_samples or []
    metrics = metrics or []

    caller_norm = str(caller_service or "").strip().lower()
    target_norm = str(suspected_component or "").strip().lower()

    factors: List[ConfidenceFactor] = []

    # --------------------------------------------------------------------------
    # 1. Baseline Prior (B = 0.30)
    # --------------------------------------------------------------------------
    baseline_points = WEIGHT_BASELINE
    factors.append(
        ConfidenceFactor(
            name="Baseline Hypothesis Prior",
            points=baseline_points,
            description=(
                f"Initial suspicion established: {caller_norm} observed technical errors "
                f"matching known signatures for {target_norm}."
            ),
        )
    )

    # --------------------------------------------------------------------------
    # 2. Kubernetes Readiness Corroboration (Ck8s: +0.25)
    # --------------------------------------------------------------------------
    target_unready_samples = []
    for sample in k8s_readiness_samples:
        snap = sample.get("snapshot") or sample
        svc = str(snap.get("service") or snap.get("service_name") or sample.get("service_name") or "").lower()
        role = snap.get("evidence_role") or "detection"
        if role == "recovery_verification":
            continue  # Recovery samples are not failure corroboration
        if svc == target_norm:
            desired = snap.get("desired_replicas") or snap.get("spec_replicas")
            ready = snap.get("ready_replicas")
            msg = str(snap.get("message") or "").lower()
            if (ready is not None and desired is not None and ready < desired) or "0 of" in msg or "below its desired replica count" in msg:
                target_unready_samples.append(sample)

    k8s_points = 0.0
    if target_unready_samples:
        k8s_points = WEIGHT_K8S_CORROBORATION
        ref_id = str(target_unready_samples[0].get("evidence_id") or "k8s_readiness")
        factors.append(
            ConfidenceFactor(
                name="Kubernetes Readiness Corroboration",
                points=k8s_points,
                description=(
                    f"Orthogonal infrastructure confirmation: Kubernetes API server recorded "
                    f"{target_norm} with unready replicas during the incident window."
                ),
                evidence_refs=[ref_id],
            )
        )
    else:
        factors.append(
            ConfidenceFactor(
                name="Kubernetes Readiness Unobserved",
                points=0.0,
                description=(
                    f"No degraded Kubernetes readiness samples observed for {target_norm} "
                    f"(pods may be running with latency/network failure or telemetry uncollected)."
                ),
            )
        )

    # --------------------------------------------------------------------------
    # 3. Log Evidence & Signature Diversity (Clogs: up to +0.20)
    # --------------------------------------------------------------------------
    target_kws = DEPENDENCY_KEYWORDS.get(target_norm, (target_norm,))
    seen_log_identities: Set[Tuple[Any, str]] = set()
    distinct_tech_classes: Set[str] = set()
    relevant_log_count = 0
    generic_noise_count = 0
    sample_log_refs: List[str] = []

    for log_item in evidence_logs:
        snap = log_item.get("snapshot") or log_item
        msg = str(snap.get("message") or "").strip()
        if not msg:
            continue

        if _is_generic_noise_log(msg, target_kws):
            generic_noise_count += 1
            continue

        clean_msg = msg.lower()
        is_relevant = any(kw in clean_msg for kw in target_kws)
        if is_relevant:
            # Deduplicate exact duplicate records (same timestamp/id + same message)
            log_key = (
                log_item.get("log_id") or log_item.get("timestamp") or log_item.get("id"),
                clean_msg,
            )
            if log_key not in seen_log_identities:
                seen_log_identities.add(log_key)
                relevant_log_count += 1
                classes = _extract_technical_signatures(msg)
                distinct_tech_classes.update(classes)
                if len(sample_log_refs) < 3:
                    ref_id = str(log_item.get("log_id") or log_item.get("evidence_id") or f"log_{len(sample_log_refs)}")
                    sample_log_refs.append(ref_id)

    # Saturated log calculation:
    # 1. Volume saturation: 1 - exp(-n / k) with k=6.0
    # 2. Signature diversity: requires >= 2 distinct technical classes for full credit;
    #    single signature caps diversity factor at 0.50.
    n_tech_classes = len(distinct_tech_classes)

    if relevant_log_count > 0:
        saturation_factor = 1.0 - math.exp(-relevant_log_count / LOG_SATURATION_SCALE)
        sig_diversity_factor = min(1.0, max(0.5, n_tech_classes / 2.0)) if n_tech_classes > 0 else 0.5
        log_points = round(WEIGHT_LOG_EVIDENCE_MAX * saturation_factor * sig_diversity_factor, 3)
        factors.append(
            ConfidenceFactor(
                name="Relevant Technical Log Evidence",
                points=log_points,
                description=(
                    f"Observed {relevant_log_count} deduplicated relevant caller error logs "
                    f"({n_tech_classes} distinct technical error classes: "
                    f"{', '.join(sorted(distinct_tech_classes)) or 'unclassified'}). "
                    f"{generic_noise_count} generic HTTP 500 lines were excluded."
                ),
                evidence_refs=sample_log_refs,
            )
        )
    else:
        log_points = 0.0
        factors.append(
            ConfidenceFactor(
                name="Relevant Log Evidence Missing",
                points=0.0,
                description=(
                    f"No dependency-specific caller logs identified for {target_norm}. "
                    f"({generic_noise_count} generic HTTP 500 lines filtered)."
                ),
            )
        )

    # --------------------------------------------------------------------------
    # 4. Topology Directness (Ctopo: +0.05 to +0.15)
    # --------------------------------------------------------------------------
    is_indirect = False
    intermediate_service: Optional[str] = None
    direct_deps = SERVICE_DEPENDENCY_GRAPH.get(caller_norm, set())

    if target_norm in direct_deps:
        topo_points = WEIGHT_TOPOLOGY_DIRECT
        factors.append(
            ConfidenceFactor(
                name="Direct Dependency Topology",
                points=topo_points,
                description=f"{caller_norm} directly invokes {target_norm} (1-hop dependency).",
            )
        )
    elif (caller_norm, target_norm) in INDIRECT_DEPENDENCY_PATHS:
        is_indirect = True
        intermediate_service = INDIRECT_DEPENDENCY_PATHS[(caller_norm, target_norm)]

        # Check if intermediate service logs or evidence corroborate the cascade
        intermediate_corroborated = False
        for log_item in evidence_logs:
            snap = log_item.get("snapshot") or log_item
            log_svc = str(snap.get("service") or snap.get("service_name") or log_item.get("service_name") or "").lower()
            if log_svc == intermediate_service:
                intermediate_corroborated = True
                break

        if intermediate_corroborated:
            topo_points = WEIGHT_TOPOLOGY_INDIRECT_CORROBORATED
            factors.append(
                ConfidenceFactor(
                    name="Indirect Topology (Corroborated Intermediate)",
                    points=topo_points,
                    description=(
                        f"Multi-hop cascade: {caller_norm} accesses {target_norm} through "
                        f"{intermediate_service}; intermediate telemetry was corroborated."
                    ),
                )
            )
        else:
            topo_points = WEIGHT_TOPOLOGY_INDIRECT_UNOBSERVED
            factors.append(
                ConfidenceFactor(
                    name="Indirect Topology (Unobserved Intermediate)",
                    points=topo_points,
                    description=(
                        f"Indirect dependency path: {caller_norm} accesses {target_norm} through "
                        f"{intermediate_service}; intermediate hop telemetry was unobserved."
                    ),
                )
            )
    else:
        # Default fallback for unmapped topologies
        topo_points = WEIGHT_TOPOLOGY_INDIRECT_UNOBSERVED
        factors.append(
            ConfidenceFactor(
                name="Unverified Topology Path",
                points=topo_points,
                description=f"Path between {caller_norm} and {target_norm} is not directly mapped.",
            )
        )

    # --------------------------------------------------------------------------
    # 5. Metric Telemetry Corroboration (Cmetric: +0.05)
    # --------------------------------------------------------------------------
    metric_points = 0.0
    if metrics:
        metric_points = WEIGHT_METRICS_MAX
        factors.append(
            ConfidenceFactor(
                name="Correlated Metric Telemetry",
                points=metric_points,
                description=f"Correlated metric samples present during the incident window ({len(metrics)} samples).",
            )
        )
    else:
        factors.append(
            ConfidenceFactor(
                name="Metric Telemetry Unobserved",
                points=0.0,
                description="Metric samples uncollected; absence of metrics is not treated as evidence of health.",
            )
        )

    # --------------------------------------------------------------------------
    # 6. Genuinely Competing / Contradictory Evidence (Pconflict: -0.15)
    # --------------------------------------------------------------------------
    # Refinement: Background noise on unrelated routes (e.g. cart failure during product view)
    # must NOT penalize. Only penalize if competing failure signatures share the same caller route.
    target_routes = DEPENDENCY_ROUTES.get(target_norm, set())
    competing_dependencies: Set[str] = set()

    for dep_name, dep_kws in DEPENDENCY_KEYWORDS.items():
        if dep_name in (target_norm, caller_norm):
            continue
        dep_routes = DEPENDENCY_ROUTES.get(dep_name, set())
        # Routes must intersect for this to be a genuinely competing explanation on the same path
        shared_routes = target_routes.intersection(dep_routes)
        if not shared_routes:
            continue

        # Look for active error signatures on the shared route
        for log_item in evidence_logs:
            snap = log_item.get("snapshot") or log_item
            msg = str(snap.get("message") or "").lower()
            if any(kw in msg for kw in dep_kws) and any(
                sig in msg for sig in ("unavailable", "connection refused", "deadlineexceeded", "503")
            ):
                competing_dependencies.add(dep_name)
                break

    conflict_points = 0.0
    if competing_dependencies:
        conflict_points = WEIGHT_CONFLICT_PENALTY
        factors.append(
            ConfidenceFactor(
                name="Competing Dependency Signals on Same Route",
                points=-conflict_points,
                description=(
                    f"Ambiguity detected: competing technical failures observed for "
                    f"shared-route dependencies: {', '.join(sorted(competing_dependencies))}."
                ),
            )
        )

    # --------------------------------------------------------------------------
    # 7. Final Score Assembly & Clamping
    # --------------------------------------------------------------------------
    raw_score = (
        baseline_points
        + k8s_points
        + log_points
        + topo_points
        + metric_points
        - conflict_points
    )
    final_score = max(MIN_CONFIDENCE_BOUND, min(MAX_CONFIDENCE_BOUND, round(raw_score, 3)))

    breakdown = ConfidenceBreakdown(
        baseline=baseline_points,
        k8s_corroboration=k8s_points,
        log_evidence=log_points,
        topology=topo_points,
        metric_corroboration=metric_points,
        conflict_penalty=conflict_points,
        unclipped_raw=raw_score,
        final_score=final_score,
    )

    return ConfidenceResult(
        score=final_score,
        breakdown=breakdown,
        factors=factors,
        suspected_component=target_norm,
        caller_service=caller_norm,
        is_indirect_topology=is_indirect,
        intermediate_service=intermediate_service,
    )
