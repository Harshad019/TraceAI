
import re

from rca_engine.ollama_client import generate_ai_explanation
from rca_engine.k8s_resolver import resolve_service_from_log
from rca_engine.confidence_scorer import calculate_rca_confidence


def _analyze_root_cause_rules(
    service,
    evidence,
    k8s_readiness_samples=None,
    metrics=None,
    now=None,
    use_dynamic_confidence=None,
):
    """
    Analyze incident evidence using explainable rules.
    Confidence values are heuristic scores, not calibrated probabilities.
    """

    messages = [
        str(item.get("message", "")).lower()
        for item in (evidence or [])
    ]
    combined = " ".join(messages)
    service_name = str(service or "").lower()

    # Resolve any downstream Kubernetes dependency referenced in evidence logs
    resolved_dependency = None
    resolved_endpoint = None
    for item in (evidence or []):
        res = resolve_service_from_log(item)
        if res and res.get("service_name"):
            resolved_dependency = res["service_name"]
            if res.get("target_ip") and res.get("target_port"):
                resolved_endpoint = f"{res['target_ip']}:{res['target_port']}"
            break

    def result(root_cause, confidence, causal_chain, explanation,
               recommended_action, failure_type="unclassified",
               suspected_service=None, confidence_factors=None,
               confidence_breakdown=None):
        factors = list(confidence_factors or [])
        breakdown = dict(confidence_breakdown or {})
        final_conf = confidence

        if use_dynamic_confidence or (use_dynamic_confidence is None and (k8s_readiness_samples or metrics)):
            conf_res = calculate_rca_confidence(
                caller_service=service_name,
                suspected_component=suspected_service,
                evidence_logs=evidence or [],
                k8s_readiness_samples=k8s_readiness_samples,
                metrics=metrics,
                now=now,
            )
            final_conf = conf_res.score
            factors = [f.to_dict() for f in conf_res.factors]
            breakdown = conf_res.breakdown.to_dict()
        elif suspected_service and not factors:
            conf_res = calculate_rca_confidence(
                caller_service=service_name,
                suspected_component=suspected_service,
                evidence_logs=evidence or [],
                k8s_readiness_samples=k8s_readiness_samples,
                metrics=metrics,
                now=now,
            )
            factors = [f.to_dict() for f in conf_res.factors]
            breakdown = conf_res.breakdown.to_dict()

        return {
            "root_cause": root_cause,
            "confidence": final_conf,
            "failure_type": failure_type,
            "causal_chain": causal_chain,
            "explanation": explanation,
            "recommended_action": recommended_action,
            "suspected_service": suspected_service,
            "confidence_factors": factors,
            "confidence_breakdown": breakdown,
        }

    prefix = f"Error evidence was detected in {service}."
    failure_terms = (
        "connection refused", "connection reset", "connecttimeout",
        "connect timeout", "readtimeout", "read timeout", "timed out",
        "timeout", "unavailable", "http 5xx", "http 500", "http 502",
        "http 503", "http 504", "status 500", "status 502", "status 503",
        "status 504", "deadline exceeded", "upstream connect error",
        "failed to connect", "rpc error", "request failed", "http error",
        "failed to retrieve ads", "failed to get ads", "could not retrieve ads",
    )
    log_evidence = [
        item for item in (evidence or [])
        if item.get("type", "log") == "log"
    ]
    failed_log_evidence = [
        item for item in log_evidence
        if any(term in str(item.get("message", "")).lower() for term in failure_terms)
    ]
    independent_failed_logs = {
        item.get("log_id")
        for item in failed_log_evidence
        if item.get("log_id") is not None
    }

    # Multi-dependency check:
    # Concurrent failures spanning multiple downstream dependencies (e.g. currencyservice
    # and paymentservice) must remain unclassified without arbitrarily selecting one dependency.
    dependency_aliases = {
        "productcatalogservice": ("productcatalogservice", "product catalog"),
        "cartservice": ("cartservice", "cart service", "cart api"),
        "redis-cart": ("redis-cart", "redis", "cart storage"),
        "checkoutservice": ("checkoutservice", "checkout service", "checkout"),
        "paymentservice": ("paymentservice", "payment service", "payment"),
        "shippingservice": ("shippingservice", "shipping service", "shipping"),
        "currencyservice": ("currencyservice", "currency service", "currency"),
        "recommendationservice": ("recommendationservice", "recommendation service", "recommendation"),
        "emailservice": ("emailservice", "email service", "email"),
        "adservice": ("adservice", "ad service", "ads service", "failed to retrieve ads", "failed to get ads"),
    }
    detected_dependencies = set()
    for item in (evidence or []):
        if not isinstance(item, dict):
            continue
        svc = str(item.get("service") or item.get("service_name") or "").strip().lower()
        if svc in dependency_aliases:
            detected_dependencies.add(svc)

    for dep, terms in dependency_aliases.items():
        if any(re.search(r"\b" + re.escape(term) + r"\b", combined) for term in terms):
            detected_dependencies.add(dep)

    if (service_name in ("frontend", "unknown", "") or "frontend" in combined) and len(detected_dependencies) > 1:
        deps_list = sorted(detected_dependencies)
        deps_str = ", ".join(deps_list)
        return result(
            f"Frontend request failure; underlying cause undetermined (affected dependencies: {deps_str})",
            0.50,
            [
                prefix,
                f"Multiple dependency services ({deps_str}) reported fresh failures or were referenced in error evidence.",
                "The available logs do not establish which dependency caused the frontend request failure.",
            ],
            f"Multiple dependency failures ({deps_str}) are temporally corroborated, but the available evidence does not establish which one caused the frontend request failure.",
            "Compare request-level traces and dependency logs before assigning a root cause.",
            "unclassified",
            None,
        )

    # Product Catalog failure attribution:
    # Trigger if direct service, named in log, or resolved from downstream IP/port/path.
    product_catalog_named = (
        "productcatalogservice" in combined
        or resolved_dependency == "productcatalogservice"
        or "10.96.179.37" in combined
        or "3550" in combined
    )
    product_catalog_direct = service_name == "productcatalogservice"
    has_k8s_state_for_catalog = any(
        e.get("type") == "kubernetes_state" and e.get("service") == "productcatalogservice"
        for e in (evidence or [])
    )
    if (
        (product_catalog_direct or product_catalog_named)
        and (len(independent_failed_logs) >= 2 or has_k8s_state_for_catalog or (resolved_dependency == "productcatalogservice" and len(independent_failed_logs) >= 1))
    ):
        product_catalog_failure_type = (
            "product_catalog_unavailable"
            if product_catalog_direct
            else "product_catalog_dependency_failure"
        )
        endpoint_info = f" ({resolved_endpoint})" if resolved_endpoint else ""
        return result(
            (
                "Possible Product Catalog service unavailability"
                if product_catalog_direct
                else f"Possible Product Catalog dependency failure"
            ),
            0.70 if product_catalog_direct else 0.60,
            [
                prefix,
                f"Downstream request failures to Product Catalog{endpoint_info} were observed.",
                "Kubernetes deployment readiness or repeated connection failures confirm productcatalogservice unavailability.",
                "Verify productcatalogservice pod readiness, endpoints, and recovery.",
            ],
            f"Repeated technical failures name the Product Catalog path; this supports a suspected dependency failure but does not alone prove the service process is down. Downstream connection errors to {resolved_endpoint or 'productcatalogservice'} corroborate the outage.",
            "Check productcatalogservice deployment readiness, pod events, and endpoints; verify caller requests succeed after restoration.",
            product_catalog_failure_type,
            "productcatalogservice",
        )

    if service_name == "cartservice" and not any(
        term in combined for term in (
            "redis", "cart storage", "can't access cart", "cannot access cart",
        )
    ) and any(
        term in combined for term in (
            "cart api error", "cart api failed", "cart api timeout",
            "timeout", "unavailable", "connection refused", "connection reset",
            "deadline exceeded", "http 5", "status 5",
        )
    ):
        return result(
            "Possible Cart Service API or dependency failure",
            0.65,
            [prefix, "Cart Service request or dependency failure evidence was observed."],
            "The evidence suggests a Cart Service problem, but does not confirm an outage or identify a root cause without corroborating signals.",
            "Inspect CartService errors, correlated CPU/memory samples, and Redis/cart endpoints.",
            "cart_service_failure",
            "cartservice",
        )

    if (
        service_name == "checkoutservice"
        and "paymentservice" not in combined
        and "payment service" not in combined
        and any(
        term in combined for term in (
            "timeout", "unavailable", "connection refused", "connection reset",
            "deadline exceeded", "http 5", "status 5", "upstream connect error",
        )
        )
    ):
        checkout_cause = (
            "Possible Checkout Service timeout or dependency failure"
            if any(term in combined for term in (
                "connecttimeout", "connect timeout", "readtimeout",
                "read timeout", "timed out", "timeout", "deadline exceeded",
            ))
            else "Possible Checkout Service or dependency failure"
        )
        return result(
            checkout_cause,
            0.65,
            [prefix, "Checkout request failure evidence was observed."],
            "The evidence points to a possible checkout-path failure; verify the named dependency before assigning a root cause.",
            "Inspect checkoutservice logs and readiness, then check the referenced payment, shipping, or currency dependency.",
            "checkout_service_failure",
            "checkoutservice",
        )

    payment_failure_signatures = (
        "timeout", "timed out", "deadline exceeded", "unavailable",
        "connection refused", "connection reset", "http 5", "status 5",
        "upstream connect error",
    )
    payment_mentioned = "paymentservice" in combined or "payment service" in combined
    payment_targeted_failure = (
        service_name == "paymentservice" or payment_mentioned
    ) and any(term in combined for term in payment_failure_signatures)
    if payment_targeted_failure:
        return result(
            "Possible Payment Service or dependency failure",
            0.65,
            [prefix, "Payment-path technical failure evidence was observed."],
            "The evidence indicates a possible payment-path failure; it does not prove whether PaymentService or its caller/dependency caused it.",
            "Inspect paymentservice readiness and error logs, then check the checkout request and payment dependency response.",
            "payment_service_failure",
            "paymentservice",
        )

    correlated_cart_logs = [
        item for item in (evidence or [])
        if item.get("type", "log") == "log"
        and item.get("correlation_type") == "same_namespace_temporal_dependency"
        and str(item.get("service") or "").lower() in {"cartservice", "redis-cart"}
        and any(
            term in str(item.get("message") or "").lower()
            for term in (
                "redisconnectionexception", "cart storage inaccessible",
                "can't access cart storage", "cannot access cart storage",
                "connection refused", "connection reset", "connection error",
                "connecttimeout", "connect timeout", "readtimeout", "read timeout",
                "timed out", "timeout", "deadline exceeded", "unavailable",
                "rpc error", "failed to connect", "transport: error while dialing",
                "http 5xx", "http 500", "http 502", "http 503", "http 504",
                "status 500", "status 502", "status 503", "status 504",
            )
        )
    ]
    if service_name == "frontend" and correlated_cart_logs:
        redis_named = any(
            "redis" in str(item.get("message") or "").lower()
            or "cart storage" in str(item.get("message") or "").lower()
            or str(item.get("service") or "").lower() == "redis-cart"
            for item in correlated_cart_logs
        )
        suspected_service = "redis-cart" if redis_named else "cartservice"
        failure_type = "redis_dependency_failure" if redis_named else "cart_service_failure"
        dependency_label = "Redis/cart storage" if redis_named else "CartService"
        return result(
            f"Possible {dependency_label} dependency failure affecting frontend requests",
            0.65,
            [
                prefix,
                "The frontend emitted request errors.",
                f"A fresh technical failure was independently logged by {suspected_service} in the same namespace and within the correlation window.",
                "The dependency attribution is suspected and recovery remains unverified.",
            ],
            f"Caller-side frontend errors are temporally corroborated by a technical failure from {suspected_service}; this supports a suspected dependency issue but does not prove it was the sole cause.",
            f"Inspect {suspected_service} readiness, endpoints, and the source log IDs shown with this incident; then verify frontend recovery.",
            failure_type,
            suspected_service,
        )

    if service_name == "frontend" and (
        resolved_dependency in (
            "productcatalogservice", "cartservice", "checkoutservice",
            "recommendationservice", "currencyservice", "shippingservice",
            "paymentservice", "adservice",
        )
        or any(
            term in combined for term in (
                "connection refused", "connection reset", "connecttimeout",
                "connect timeout", "timed out", "timeout", "deadline exceeded",
                "upstream connect error", "failed to connect", "network error",
                "failed to retrieve ads", "failed to get ads",
            )
        )
    ):
        dependencies = (
            "productcatalogservice", "cartservice", "checkoutservice",
            "recommendationservice", "currencyservice", "shippingservice",
            "paymentservice", "adservice",
        )
        dependency = next((name for name in dependencies if name in combined), None)
        if dependency is None and resolved_dependency in dependencies:
            dependency = resolved_dependency
        target = f" to {dependency}" if dependency else " to a backend dependency"
        failure_type = "frontend_backend_network_failure"
        return result(
            f"Possible frontend-to-backend network failure{target}",
            0.60 if dependency else 0.50,
            [prefix, "Frontend connection failure evidence was observed."],
            "A frontend connection failure is suspected; the target is identified only when it appears in the collected evidence.",
            "Inspect frontend request logs, then verify the identified backend service, endpoints, and network path.",
            failure_type,
            dependency,
        )

    # 1. Redis or cart-storage connectivity failure
    redis_failure_terms = (
        "redisconnectionexception", "can't access cart storage",
        "cannot access cart storage", "cart storage inaccessible",
    )
    cart_technical_terms = (
        "connection refused", "connection reset", "connection error",
        "connecttimeout", "connect timeout", "readtimeout", "read timeout",
        "timed out", "timeout", "deadline exceeded", "unavailable",
        "rpc error", "failed to connect", "transport: error while dialing",
        "http 5", "status 5",
    )
    redis_named = any(term in combined for term in ("redis", "cart storage"))
    redis_failure = (
        any(term in combined for term in redis_failure_terms)
        or (
            (service_name == "redis-cart" or redis_named)
            and any(term in combined for term in cart_technical_terms)
        )
    )
    if redis_failure:
        return result(
            "Possible Redis or cart-storage connectivity failure",
            0.70,
            [
                prefix,
                "The logs indicate a Redis or cart-storage connectivity problem.",
                "Verify Redis availability and the connection configuration.",
            ],
            (
                "The evidence contains Redis or cart-storage connectivity "
                "signatures. The suspected cause requires verification."
            ),
            (
                "Check Redis health, connectivity, service endpoints, "
                "and the affected service's connection settings."
            ),
            "redis_dependency_failure",
            (
                "redis-cart" if service_name == "redis-cart" or redis_named else None
            ),
        )

    # 2. Explicitly injected payment failure. Ordinary authorization declines
    # are business outcomes and do not establish a service failure.
    if any(term in combined for term in (
        "simulated payment failure injected",
        "simulated payment authorization declined",
    )):
        return result(
            "Possible injected payment-service failure",
            0.80,
            [
                prefix,
                "The logs contain an explicit simulated payment-failure signature.",
                "Inspect payment responses and verify the failure source.",
            ],
            (
                "The evidence contains an explicit simulated payment-failure "
                "signature; verify the injection state and payment-service health."
            ),
            (
                "Verify the failure-injection setting, then inspect payment-service "
                "logs and dependency health."
            ),
            "payment_service_failure",
            "paymentservice",
        )

    # 3. Product out of stock / inventory exhaustion
    if any(term in combined for term in (
        "out of stock",
        "out_of_stock",
        "insufficient stock",
        "inventory exhausted",
        "no stock available",
    )):
        return result(
            "Possible product availability or inventory exhaustion",
            0.85,
            [
                prefix,
                "The evidence indicates that the requested product may be unavailable.",
                "Verify inventory quantities and the product availability response.",
            ],
            (
                "The logs contain an inventory or out-of-stock signature. "
                "Confirm the current stock level and inventory-service response."
            ),
            (
                "Check product inventory, stock-update events, and the "
                "inventory service's response for the affected product."
            ),
        )

    # 4. Recommendation service failure
    recommendation_direct = service_name == "recommendationservice"
    recommendation_named = any(term in combined for term in (
        "recommendation service",
        "recommendationservice",
        "recommendation service failure",
        "recommendation request failed",
        "failed to fetch recommendations",
    ))
    if (recommendation_direct or recommendation_named) and any(
        term in combined for term in (
            "error",
            "exception",
            "failed",
            "failure",
            "timeout",
            "unavailable",
            "connection refused",
            "deadline exceeded",
            "rpc error",
            "unready deployment",
            "unavailable replicas",
        )
    ):
        return result(
            "Possible recommendation-service failure",
            0.80 if recommendation_direct else 0.70,
            [
                prefix,
                "The evidence points to a recommendation-service problem.",
                "Check recommendation requests and the service's dependencies.",
            ],
            (
                "The logs or deployment evidence point to the recommendation service alongside a "
                "failure indicator. Additional evidence is needed to determine "
                "whether the problem is internal or dependency-related."
            ),
            (
                "Inspect recommendation-service logs, endpoint health, "
                "dependency responses, and recent configuration changes."
            ),
            "recommendation_service_failure",
            "recommendationservice",
        )

    # 5. Timeout
    if any(term in combined for term in (
        "connecttimeout",
        "connect timeout",
        "readtimeout",
        "read timeout",
        "timed out",
        "timeout",
    )):
        return result(
            "Possible request timeout or slow dependency",
            0.70,
            [
                prefix,
                "The logs contain a timeout signature.",
                "Check response times and dependent-service health.",
            ],
            (
                "Timeout evidence suggests that a request or dependency "
                "did not respond within the expected time."
            ),
            (
                "Check service latency, dependency health, network "
                "connectivity, and timeout configuration."
            ),
        )

    # 6. Connection or service availability failure
    if any(term in combined for term in (
        "connection refused",
        "connection reset",
        "service unavailable",
        "connection error",
    )):
        return result(
            "Possible service connectivity or availability failure",
            0.75,
            [
                prefix,
                "The logs indicate a connection or availability problem.",
                "Verify the target service and its network endpoint.",
            ],
            (
                "The observed connection errors suggest a possible service "
                "or network problem."
            ),
            (
                "Check service health, endpoints, network policies, "
                "and recent restarts."
            ),
        )

    # 7. Frontend request error
    if (
        (
            "frontend" in service_name
            or "frontend" in combined
            or "request error" in combined
        )
        and any(term in combined for term in (
            "request error",
            "request failed",
            "http error",
            "fetch failed",
            "network error",
        ))
    ):
        return result(
            "Frontend request failure; underlying cause undetermined",
            0.55,
            [
                prefix,
                "The evidence indicates that a frontend request failed.",
                "Inspect the request, HTTP response, and target API before assigning a cause.",
            ],
            (
                "The available evidence identifies a request failure but does "
                "not establish whether it originated in the frontend, network, "
                "backend service, or a dependency."
            ),
            (
                "Inspect browser console and network details, HTTP status, "
                "backend logs, and the target endpoint's health."
            ),
        )

    # 8. Fallback when no supported rule matches
    return result(
        "Under investigation",
        0.0,
        [
            prefix,
            "No supported root-cause pattern was identified.",
        ],
        (
            "The available evidence does not match a supported RCA rule. "
            "More logs or metrics are needed."
        ),
        (
            f"Inspect additional logs and metrics for {service}, "
            "then investigate its dependencies."
        ),
    )


def analyze_root_cause(
    service,
    evidence,
    allow_ollama=False,
    k8s_readiness_samples=None,
    metrics=None,
    now=None,
    use_dynamic_confidence=None,
):
    """
    Run explainable rule-based RCA independently of local LLM inference.
    Ollama explanations are generated asynchronously by the background worker.
    """

    rule_result = _analyze_root_cause_rules(
        service,
        evidence,
        k8s_readiness_samples=k8s_readiness_samples,
        metrics=metrics,
        now=now,
        use_dynamic_confidence=use_dynamic_confidence,
    )

    ai_explanation = None
    if allow_ollama:
        try:
            ai_explanation = generate_ai_explanation(
                service,
                evidence or [],
                rule_result,
            )
        except Exception:
            ai_explanation = None

    rule_result["ai_explanation"] = ai_explanation
    rule_result["llm_explanation"] = ai_explanation
    rule_result["analysis_method"] = (
        "rules+ollama" if ai_explanation else "rules_only"
    )

    return rule_result
