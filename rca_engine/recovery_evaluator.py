import os
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urlsplit
import urllib.request
from uuid import uuid4

# Routes on the caller service that specifically invoke the dependency
DEPENDENCY_CORRELATED_ROUTES: Dict[str, Set[str]] = {
    "adservice": {"/", "/product/"},
    "productcatalogservice": {"/", "/product/"},
    "recommendationservice": {"/product/"},
    "cartservice": {"/cart", "/cart/checkout", "/product/"},
    "checkoutservice": {"/cart/checkout"},
    "paymentservice": {"/cart/checkout"},
    "shippingservice": {"/cart/checkout"},
    "currencyservice": {"/setCurrency", "/"},
    "emailservice": {"/cart/checkout"},
}

# Expected content patterns in caller responses confirming genuine dependency rendering
DEPENDENCY_EXPECTED_CONTENT: Dict[str, Tuple[str, ...]] = {
    "adservice": (
        "<strong>Ad</strong>",
        "<strong>ad</strong>",
        'role="alert"',
        "for sale",
        "Watch for sale",
        "City Bike for sale",
        "Air Jordan for sale",
    ),
    "productcatalogservice": (
        "Sunglasses",
        "Tank Top",
        "Loafers",
        "Hairdryer",
        "Vintage Typewriter",
        "Terrarium",
        "Film Camera",
        "Add to Cart",
        "Browse Products",
    ),
    "recommendationservice": (
        "You may also like",
        "recommendation",
        "recommended",
    ),
    "cartservice": (
        "Your Shopping Cart",
        "Shopping Cart",
        "Empty Cart",
        "cart",
    ),
    "currencyservice": (
        "USD",
        "EUR",
        "GBP",
        "JPY",
        "CAD",
    ),
}

# Signatures in caller logs indicating dependency failure
DEPENDENCY_FAILURE_SIGNATURES: Dict[str, Tuple[str, ...]] = {
    "adservice": (
        "failed to retrieve ads",
        "failed to get ads",
        "could not retrieve ads",
        "failed to fetch ads",
    ),
    "cartservice": (
        "failed to get cart",
        "failed to add to cart",
        "failed to empty cart",
        "cart error",
    ),
    "productcatalogservice": (
        "failed to get product",
        "failed to list products",
        "product not found",
        "could not retrieve product",
    ),
    "paymentservice": (
        "failed to charge card",
        "payment failed",
        "payment error",
    ),
    "checkoutservice": (
        "failed to complete the order",
        "checkout failed",
        "checkout error",
    ),
    "recommendationservice": (
        "failed to get recommendations",
        "failed to get product recommendations",
        "recommendation error",
        "recommendations error",
    ),
    "currencyservice": (
        "could not retrieve currencies",
        "failed to get currencies",
        "failed to convert currency",
        "could not convert currency",
        "currency service",
        "currency error",
    ),
}

# Signatures that indicate mere request receipt or initiation, NOT successful completion
RECEIPT_ONLY_SIGNATURES: Tuple[str, ...] = (
    "received ad request",
    "received request",
    "request started",
    "handling request",
    "serving product page",
    "view user cart",
    "placing order",
    "adding to cart",
)

# Explicit completion signatures in telemetry that prove response-level success
COMPLETION_SIGNATURES: Tuple[str, ...] = (
    "ad response sent",
    "ad response completed",
    "successfully retrieved ads",
    "ads retrieved successfully",
    "order placed",
    "cart retrieved",
    "payment processed",
)


def _parse_ts(val: Any) -> Optional[datetime]:
    if val is None:
        return None
    if isinstance(val, datetime):
        return val if val.tzinfo else val.replace(tzinfo=timezone.utc)
    if isinstance(val, str):
        try:
            dt = datetime.fromisoformat(val.replace("Z", "+00:00"))
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except Exception:
            return None
    return None


def evaluate_infrastructure_recovery(
    target_dep: str,
    namespace: str,
    status_samples: List[Dict[str, Any]],
    first_failure_time: datetime,
    latest_failure_time: datetime,
    fault_time: Optional[datetime] = None,
) -> Dict[str, Any]:
    """
    Evaluates infrastructure-level recovery based on Kubernetes deployment readiness.
    Requires prior independently observed unready/outage state or active fault injection.
    """
    dep_statuses = [
        item for item in (status_samples or [])
        if item.get("service_name") == target_dep
        and item.get("namespace", "default") == namespace
        and _parse_ts(item.get("timestamp")) is not None
    ]

    if not dep_statuses:
        return {
            "verified": False,
            "recovery_type": None,
            "reason": f"Recovery has not yet been verified by post-incident deployment status samples for {target_dep}.",
        }

    # Identify if target dependency experienced an unready state within the failure window
    unready_statuses = [
        s for s in dep_statuses
        if (s.get("desired_replicas", 0) == 0 or s.get("ready_replicas", 0) < s.get("desired_replicas", 0))
        and _parse_ts(s["timestamp"]) <= latest_failure_time + timedelta(seconds=60)
    ]

    has_prior_outage = bool(unready_statuses or fault_time)
    if not has_prior_outage:
        return {
            "verified": False,
            "recovery_type": None,
            "reason": f"{target_dep} was not observed in an unready or failing state; deployment readiness does not establish recovery from caller errors.",
        }

    # Determine failure marker time
    failure_marker_time = fault_time
    if unready_statuses:
        latest_unready_time = max(_parse_ts(s["timestamp"]) for s in unready_statuses)
        if failure_marker_time is None or latest_unready_time > failure_marker_time:
            failure_marker_time = latest_unready_time

    if failure_marker_time is None or first_failure_time > failure_marker_time:
        failure_marker_time = first_failure_time

    post_failure_statuses = [
        s for s in dep_statuses
        if _parse_ts(s["timestamp"]) > failure_marker_time
        and _parse_ts(s["timestamp"]) >= latest_failure_time
    ]

    if not post_failure_statuses:
        return {
            "verified": False,
            "recovery_type": None,
            "reason": f"No post-incident deployment status samples observed for {target_dep} after failure marker time.",
        }

    latest_sample = max(post_failure_statuses, key=lambda s: _parse_ts(s["timestamp"]))
    desired = latest_sample.get("desired_replicas", 0)
    ready = latest_sample.get("ready_replicas", 0)
    sample_time = _parse_ts(latest_sample["timestamp"])

    if desired >= 1 and ready == desired:
        return {
            "verified": True,
            "recovery_type": "infrastructure",
            "verified_at": sample_time,
            "ready": ready,
            "desired": desired,
            "details": (
                f"Kubernetes readiness restored for {target_dep}: {ready}/{desired} desired replicas ready "
                f"at {sample_time.strftime('%H:%M:%S')} UTC (pod readiness restored; application-level request recovery requires verified HTTP 200 responses)."
            ),
        }

    return {
        "verified": False,
        "recovery_type": None,
        "reason": f"Latest deployment status sample for {target_dep} shows {ready}/{desired} replicas ready (desired replicas not yet fully ready).",
    }


def evaluate_application_recovery(
    caller_service: str,
    target_dep: str,
    candidate_evidence: List[Dict[str, Any]],
    telemetry_logs: List[Dict[str, Any]],
    first_failure_time: datetime,
    latest_failure_time: datetime,
    *,
    min_observation_window_seconds: Optional[int] = None,
    min_success_count: int = 2,
    evaluation_time: Optional[datetime] = None,
    application_probe_evidence: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Evaluates application-level dependency recovery.
    Checks:
    - Prior caller failure evidence for target_dep.
    - Timestamp ordering (success strictly after latest failure).
    - Freshness and absence of subsequent errors.
    - Sustained healthy observation window.
    - Correlated caller requests (routes that invoke the dependency).
    - Distinguishes request receipt from response-level completion.
    - Detailed reporting of missing evidence when not verified.
    """
    if min_observation_window_seconds is None:
        try:
            min_observation_window_seconds = max(
                30, int(os.getenv("LIGHTRCA_RECOVERY_WINDOW_SECONDS", "60"))
            )
        except ValueError:
            min_observation_window_seconds = 60

    now = evaluation_time or datetime.now(timezone.utc)

    # 1. Target dependency must be specific and valid
    if not target_dep or target_dep in ("undetermined", "unknown", caller_service):
        return {
            "verified": False,
            "recovery_type": None,
            "reason": "Recovery cannot be verified: the suspected dependency is undetermined.",
            "missing_evidence": ["identified_suspected_dependency"],
        }

    first_failure_ts = _parse_ts(first_failure_time)
    latest_failure_ts = _parse_ts(latest_failure_time)
    if not first_failure_ts or not latest_failure_ts:
        return {
            "verified": False,
            "recovery_type": None,
            "reason": "Recovery cannot be verified: invalid failure timeline timestamps.",
            "missing_evidence": ["valid_failure_timestamps"],
        }

    # 2. Check for prior failure evidence
    signatures = DEPENDENCY_FAILURE_SIGNATURES.get(target_dep, (target_dep,))
    has_prior_failure = False
    for item in (candidate_evidence or []):
        msg = str(item.get("message") or "").lower()
        svc = str(item.get("service") or item.get("service_name") or "")
        if svc in (caller_service, target_dep):
            if any(sig in msg for sig in signatures) or any(
                term in msg for term in ("deadlineexceeded", "unavailable", "connection refused", "500")
            ):
                has_prior_failure = True
                break

    if not has_prior_failure:
        return {
            "verified": False,
            "recovery_type": None,
            "reason": f"Recovery cannot be verified: no prior failure or outage was observed for {target_dep}.",
            "missing_evidence": ["prior_failure_evidence"],
        }

    # 3. Check for subsequent relevant caller or dependency errors
    subsequent_errors = []
    for log in (telemetry_logs or []):
        log_ts = _parse_ts(log.get("timestamp"))
        if not log_ts or log_ts <= latest_failure_ts:
            continue
        log_svc = str(log.get("service_name") or log.get("service") or "")
        if log_svc not in (caller_service, target_dep):
            continue

        msg = str(log.get("message") or "").lower()
        log_data = log.get("log_data") or {}
        if isinstance(log_data, dict):
            msg += " " + str(log_data.get("error") or "").lower()
            msg += " " + str(log_data.get("message") or "").lower()

        # If the caller log explicitly belongs to a different known dependency, do not attribute it to target_dep
        if log_svc == caller_service and not any(sig in msg for sig in signatures) and target_dep.lower() not in msg:
            if any(
                any(other_sig in msg for other_sig in other_sigs)
                for other_dep, other_sigs in DEPENDENCY_FAILURE_SIGNATURES.items()
                if other_dep.lower() != target_dep.lower()
            ):
                continue

        # Check for dependency-specific error signatures or timeouts
        if any(sig in msg for sig in signatures) or any(
            t in msg for t in ("deadlineexceeded", "connection refused", "status 500", "rpc error")
        ):
            subsequent_errors.append((log_ts, msg))

    if subsequent_errors:
        latest_err_ts, latest_err_msg = max(subsequent_errors, key=lambda x: x[0])
        err_preview = latest_err_msg[:60].strip()
        return {
            "verified": False,
            "recovery_type": None,
            "reason": f"Recovery cannot be verified: subsequent failure observed at {latest_err_ts.strftime('%H:%M:%S')} UTC ('{err_preview}...').",
            "missing_evidence": ["absence_of_subsequent_errors"],
        }

    # 4. Check sustained healthy observation window
    window_duration = (now - latest_failure_ts).total_seconds()
    if window_duration < min_observation_window_seconds:
        return {
            "verified": False,
            "recovery_type": None,
            "reason": (
                f"Recovery cannot be verified: sustained healthy observation window ({int(window_duration)}s) "
                f"is less than required threshold ({min_observation_window_seconds}s)."
            ),
            "missing_evidence": ["sufficient_observation_window"],
        }

    # 5. Evaluate response-level success evidence
    correlated_routes = DEPENDENCY_CORRELATED_ROUTES.get(target_dep, set())
    correlated_successes = []
    receipt_only_count = 0
    uncorrelated_routes_seen = set()

    # (a) Check explicit application probe evidence (e.g. verified storefront response containing dependency output)
    if application_probe_evidence:
        probes = (
            application_probe_evidence
            if isinstance(application_probe_evidence, list)
            else [application_probe_evidence]
        )
        for pr in probes:
            if not isinstance(pr, dict):
                continue
            pr_target = pr.get("target_dependency") or pr.get("dependency")
            if pr_target and pr_target.lower() != target_dep.lower():
                continue
            pr_caller = pr.get("caller_service") or pr.get("service") or caller_service
            if pr_caller.lower() != caller_service.lower():
                continue

            probe_ts = _parse_ts(pr.get("timestamp"))
            probe_path = pr.get("request_path") or pr.get("path")
            if not probe_path and pr.get("request_url"):
                probe_path = urlsplit(pr["request_url"]).path or "/"
            if not probe_path:
                probe_path = "/"

            probe_status = pr.get("http_status")
            probe_payload_ok = bool(
                pr.get("content_verified")
                or pr.get("payload_verified")
                or pr.get("ad_rendered")
                or pr.get("contains_dependency_data")
            )

            if probe_ts and probe_ts > latest_failure_ts and probe_status == 200 and probe_payload_ok:
                is_probe_corr = False
                for r in correlated_routes:
                    if r == "/":
                        if probe_path in ("/", ""):
                            is_probe_corr = True
                            break
                    elif probe_path == r or probe_path.startswith(r if r.endswith("/") else r + "/"):
                        is_probe_corr = True
                        break
                if is_probe_corr:
                    correlated_successes.append({
                        "timestamp": probe_ts,
                        "service": pr_caller,
                        "type": "verified_application_probe",
                        "probe_id": pr.get("probe_id"),
                        "request_path": probe_path,
                        "request_url": pr.get("request_url"),
                        "details": pr.get("details", f"Storefront probe on {probe_path} returned 200 with verified {target_dep} content."),
                    })

    # (b) Inspect telemetry logs post-dating latest failure
    for log in (telemetry_logs or []):
        log_ts = _parse_ts(log.get("timestamp"))
        if not log_ts or log_ts <= latest_failure_ts:
            continue

        log_svc = str(log.get("service_name") or log.get("service") or "")
        msg = str(log.get("message") or "")
        lower_msg = msg.lower()
        log_data = log.get("log_data") or {}

        # Check for receipt-only logs from dependency
        if log_svc == target_dep:
            if any(rec in lower_msg for rec in RECEIPT_ONLY_SIGNATURES):
                receipt_only_count += 1
                # Receipt does NOT establish response-level completion
                continue
            if any(comp in lower_msg for comp in COMPLETION_SIGNATURES):
                correlated_successes.append({
                    "timestamp": log_ts,
                    "service": log_svc,
                    "type": "dependency_completion_log",
                    "details": f"Dependency {target_dep} emitted explicit completion log: '{msg[:80]}'",
                })

        # Check for caller requests
        if log_svc == caller_service:
            path = (
                log_data.get("http.req.path")
                or (re.search(r'path["\']:\s*["\']([^"\']+)["\']', str(log_data)) and re.search(r'path["\']:\s*["\']([^"\']+)["\']', str(log_data)).group(1))
                or ""
            )
            http_status = log_data.get("http.resp.status") or (200 if "status 200" in lower_msg or "status: 200" in lower_msg else None)

            if path:
                is_correlated = False
                for r in correlated_routes:
                    if r == "/":
                        if path in ("/", ""):
                            is_correlated = True
                            break
                    elif path == r or path.startswith(r if r.endswith("/") else r + "/"):
                        is_correlated = True
                        break

                if not is_correlated:
                    uncorrelated_routes_seen.add(path)
                    continue

            # Explicit completion signature in caller log
            if any(comp in lower_msg for comp in COMPLETION_SIGNATURES):
                correlated_successes.append({
                    "timestamp": log_ts,
                    "service": log_svc,
                    "type": "caller_completion_log",
                    "details": f"Caller {caller_service} confirmed successful completion: '{msg[:80]}'",
                })

    # 6. Assess evidence sufficiency
    if not correlated_successes:
        missing = []
        if receipt_only_count > 0:
            missing.append("response_completion_proof_distinguished_from_receipt")
        else:
            missing.append("correlated_dependency_response_evidence")

        if uncorrelated_routes_seen:
            missing.append("correlated_route_coverage")

        reason_msg = (
            f"Recovery cannot be verified: response-level completion proof is missing for {target_dep}. "
        )
        if receipt_only_count > 0:
            reason_msg += f"Found {receipt_only_count} '{target_dep}' receipt logs, but receipt does not establish successful response delivery. "
        reason_msg += "Caller logs lack verified dependency response confirmation."

        return {
            "verified": False,
            "recovery_type": None,
            "reason": reason_msg,
            "missing_evidence": missing,
        }

    has_verified_probe = any(s.get("type") == "verified_application_probe" for s in correlated_successes)
    effective_min_count = 1 if has_verified_probe else min_success_count
    if len(correlated_successes) < effective_min_count:
        return {
            "verified": False,
            "recovery_type": None,
            "reason": f"Recovery cannot be verified: observed {len(correlated_successes)} verified success event(s), but minimum {effective_min_count} required.",
            "missing_evidence": ["insufficient_success_sample_count"],
        }

    # Verified application-level recovery!
    latest_success = max(correlated_successes, key=lambda x: x["timestamp"])
    verified_at = latest_success["timestamp"]
    count = len(correlated_successes)
    evidence_payload = {
        "source_kind": "application_request",
        "type": "application_request",
        "service": target_dep,
        "verification_type": "application_level",
        "message": f"Application-level recovery verified: {count} correlated successful responses.",
        "verified_at": verified_at.isoformat(),
        "caller": caller_service,
        "window_seconds": int(window_duration),
    }
    if latest_success.get("probe_id"):
        evidence_payload["probe_id"] = latest_success["probe_id"]
        evidence_payload["request_path"] = latest_success.get("request_path", "/")
        evidence_payload["request_url"] = latest_success.get("request_url") or latest_success.get("request_path", "/")
        evidence_payload["content_verified"] = True

    return {
        "verified": True,
        "recovery_type": "application_level",
        "verified_at": verified_at,
        "success_count": count,
        "details": (
            f"Application-level recovery verified for {target_dep}: {count} correlated successful responses "
            f"observed over {int(window_duration)}s sustained healthy window without recurring errors "
            f"(latest verified success at {verified_at.strftime('%H:%M:%S')} UTC)."
        ),
        "recovery_evidence": evidence_payload,
    }


def evaluate_incident_recovery(
    caller_service: str,
    target_dep: Optional[str],
    namespace: str,
    candidate_evidence: List[Dict[str, Any]],
    status_samples: List[Dict[str, Any]],
    telemetry_logs: List[Dict[str, Any]],
    first_failure_time: datetime,
    latest_failure_time: datetime,
    fault_time: Optional[datetime] = None,
    application_probe_evidence: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Combined recovery evaluator supporting both infrastructure-level and application-level recovery.
    """
    if not target_dep or target_dep in ("undetermined", "unknown", caller_service):
        return {
            "recovery_state": "not_verified",
            "recovery_type": None,
            "recovery_details": "Recovery cannot be verified: the suspected dependency is undetermined.",
        }

    # 1. First attempt Infrastructure-level recovery verification
    infra_res = evaluate_infrastructure_recovery(
        target_dep=target_dep,
        namespace=namespace,
        status_samples=status_samples,
        first_failure_time=first_failure_time,
        latest_failure_time=latest_failure_time,
        fault_time=fault_time,
    )

    if infra_res.get("verified"):
        return {
            "recovery_state": "verified",
            "recovery_type": "infrastructure",
            "recovery_details": infra_res["details"],
            "verified_at": infra_res.get("verified_at"),
            "evidence": {
                "source_kind": "service_status",
                "type": "kubernetes_state",
                "service": target_dep,
                "verification_type": "infrastructure",
                "message": infra_res["details"],
                "ready_replicas": infra_res.get("ready"),
                "desired_replicas": infra_res.get("desired"),
                "timestamp": (infra_res.get("verified_at") or datetime.now(timezone.utc)).isoformat(),
            },
        }

    # 2. Second attempt Application-level dependency recovery verification
    app_res = evaluate_application_recovery(
        caller_service=caller_service,
        target_dep=target_dep,
        candidate_evidence=candidate_evidence,
        telemetry_logs=telemetry_logs,
        first_failure_time=first_failure_time,
        latest_failure_time=latest_failure_time,
        application_probe_evidence=application_probe_evidence,
    )

    if app_res.get("verified"):
        return {
            "recovery_state": "verified",
            "recovery_type": "application_level",
            "recovery_details": app_res["details"],
            "verified_at": app_res.get("verified_at"),
            "evidence": app_res.get("recovery_evidence"),
        }

    # Neither could be verified: provide the most specific diagnostic details
    # If app_res gives a specific missing evidence reason, use that; otherwise use infra_res
    combined_reason = app_res.get("reason") or infra_res.get("reason")
    return {
        "recovery_state": "not_verified",
        "recovery_type": None,
        "recovery_details": combined_reason,
        "missing_evidence": app_res.get("missing_evidence", []),
    }


def validate_probe_evidence(
    probe: Dict[str, Any],
    incident: Dict[str, Any],
    prior_evidence: List[Dict[str, Any]],
    telemetry_logs: Optional[List[Dict[str, Any]]] = None,
    *,
    min_observation_window_seconds: int = 60,
    evaluation_time: Optional[datetime] = None,
) -> Tuple[bool, str, List[str], Optional[Dict[str, Any]]]:
    """
    Validates a read-only application probe result against an active incident.
    Ensures:
    1. All required fields are recorded (probe_id, request_path/url, caller_service,
       target_dependency, http_status, timestamp, content_verified).
    2. Target dependency matches the incident suspected component.
    3. Caller service matches the incident affected service.
    4. Path genuinely exercises the target dependency (correlated route).
    5. HTTP status is 200 and expected dependency content was verified present.
    6. Timestamps are valid and strictly after the latest failure (no stale probes).
    7. Sustained healthy observation window (>= 60s) without subsequent errors.
    8. Prior failure was observed for the dependency.
    """
    now = evaluation_time or datetime.now(timezone.utc)

    if not isinstance(probe, dict):
        return (False, "Probe data must be a dictionary.", ["invalid_probe_format"], None)

    # 1. Required fields
    required_keys = ["probe_id", "caller_service", "target_dependency", "http_status", "timestamp", "content_verified"]
    missing_fields = [k for k in required_keys if k not in probe]
    raw_path = probe.get("request_path") or probe.get("path")
    raw_url = probe.get("request_url") or probe.get("url")
    if not raw_path and not raw_url:
        missing_fields.append("request_path")

    if missing_fields:
        return (False, f"Probe record is missing required fields: {', '.join(missing_fields)}.", missing_fields, None)

    probe_id = str(probe["probe_id"]).strip()
    if not probe_id:
        return (False, "Probe record requires a non-empty probe_id.", ["missing_probe_id"], None)

    # Normalize path
    if raw_path:
        norm_path = raw_path if raw_path.startswith("/") else f"/{raw_path}"
    else:
        norm_path = urlsplit(str(raw_url)).path or "/"

    probe_caller = str(probe.get("caller_service") or "").strip()
    probe_target = str(probe.get("target_dependency") or "").strip()

    # 2. Match target dependency
    incident_dep = str(incident.get("affected_component") or incident.get("suspected_service") or "").strip()
    if not incident_dep or probe_target.lower() != incident_dep.lower():
        return (
            False,
            f"Probe target dependency '{probe_target}' does not match incident suspected component '{incident_dep}'.",
            ["dependency_mismatch"],
            None,
        )

    # 3. Match caller service
    incident_caller = str(incident.get("affected_service") or "").strip()
    if not incident_caller or probe_caller.lower() != incident_caller.lower():
        return (
            False,
            f"Probe caller service '{probe_caller}' does not match incident affected service '{incident_caller}'.",
            ["caller_mismatch"],
            None,
        )

    # 4. Correlated route check
    correlated_routes = DEPENDENCY_CORRELATED_ROUTES.get(probe_target.lower(), set())
    is_corr = False
    for r in correlated_routes:
        if r == "/":
            if norm_path in ("/", ""):
                is_corr = True
                break
        elif norm_path == r or norm_path.startswith(r if r.endswith("/") else r + "/"):
            is_corr = True
            break

    if not is_corr:
        return (
            False,
            f"Probe route '{norm_path}' does not exercise suspected dependency '{probe_target}'. Correlated routes: {sorted(correlated_routes)}.",
            ["uncorrelated_route"],
            None,
        )

    # 5. HTTP response status
    http_status = probe.get("http_status")
    if http_status != 200:
        return (
            False,
            f"Probe failed with HTTP response status {http_status} (expected 200).",
            ["http_status_not_200"],
            None,
        )

    # 6. Content verification
    if not bool(probe.get("content_verified")):
        return (
            False,
            f"Probe failed content verification: expected {probe_target} content was not found in response.",
            ["content_verification_failed"],
            None,
        )

    # 7. Timestamp validation
    probe_ts = _parse_ts(probe.get("timestamp"))
    if not probe_ts:
        return (False, "Probe timestamp is invalid or unparseable.", ["invalid_timestamp"], None)

    if probe_ts > now + timedelta(seconds=15):
        return (False, f"Probe timestamp ({probe_ts.isoformat()}) is in the future.", ["future_timestamp"], None)

    # 8. Prior failure check & latest failure timestamp
    failure_times = []
    signatures = DEPENDENCY_FAILURE_SIGNATURES.get(probe_target.lower(), (probe_target.lower(),))
    for item in (prior_evidence or []):
        snap = item.get("snapshot") or item
        msg = str(snap.get("message") or "").lower()
        svc = str(snap.get("service") or snap.get("service_name") or "")
        ts = _parse_ts(snap.get("timestamp") or snap.get("time") or item.get("observed_at"))
        if not ts:
            continue
        if svc in (probe_caller, probe_target):
            if any(sig in msg for sig in signatures) or any(
                term in msg for term in ("deadlineexceeded", "unavailable", "connection refused", "500", "status 500")
            ):
                failure_times.append(ts)

    if not failure_times and incident.get("first_detected_at"):
        f_ts = _parse_ts(incident["first_detected_at"])
        if f_ts:
            failure_times.append(f_ts)

    if not failure_times:
        return (
            False,
            f"Recovery cannot be verified: no prior failure or outage was observed for {probe_target}.",
            ["prior_failure_missing"],
            None,
        )

    latest_fail = max(failure_times)

    # Check stale probe
    if probe_ts <= latest_fail:
        return (
            False,
            f"Probe is stale: probe timestamp ({probe_ts.strftime('%H:%M:%S')} UTC) is not after latest failure ({latest_fail.strftime('%H:%M:%S')} UTC).",
            ["stale_probe"],
            None,
        )

    # 9. Observation window check
    window_sec = (probe_ts - latest_fail).total_seconds()
    if window_sec < min_observation_window_seconds:
        return (
            False,
            f"Insufficient healthy observation window: {int(window_sec)}s elapsed between failure and probe (minimum {min_observation_window_seconds}s required).",
            ["insufficient_observation_window"],
            None,
        )

    # 10. Subsequent errors check
    for log in (telemetry_logs or []):
        log_ts = _parse_ts(log.get("timestamp"))
        if not log_ts or log_ts <= latest_fail:
            continue
        log_svc = str(log.get("service_name") or log.get("service") or "")
        if log_svc not in (probe_caller, probe_target):
            continue
        msg = str(log.get("message") or "").lower()
        log_data = log.get("log_data") or {}
        if isinstance(log_data, dict):
            msg += " " + str(log_data.get("error") or "").lower()
            msg += " " + str(log_data.get("message") or "").lower()
        # If the caller log explicitly belongs to a different known dependency, do not attribute it to probe_target
        if log_svc == probe_caller and not any(sig in msg for sig in signatures) and probe_target.lower() not in msg:
            if any(
                any(other_sig in msg for other_sig in other_sigs)
                for other_dep, other_sigs in DEPENDENCY_FAILURE_SIGNATURES.items()
                if other_dep.lower() != probe_target.lower()
            ):
                continue

        if any(sig in msg for sig in signatures) or any(
            t in msg for t in ("deadlineexceeded", "connection refused", "status 500", "rpc error")
        ):
            err_preview = msg[:60].strip()
            return (
                False,
                f"Subsequent error observed at {log_ts.strftime('%H:%M:%S')} UTC ('{err_preview}...').",
                ["subsequent_errors_detected"],
                None,
            )

    # All criteria satisfied!
    recovery_evidence = {
        "type": "application_request",
        "source_kind": "service_status",
        "service": probe_target,
        "service_name": probe_target,
        "verification_type": "application_level",
        "message": (
            f"Application-level recovery verified by probe {probe_id}: "
            f"GET {norm_path} returned HTTP 200 with verified {probe_target} content."
        ),
        "http_status": 200,
        "request_path": norm_path,
        "request_url": raw_url or f"http://{probe_caller}{norm_path}",
        "probe_id": probe_id,
        "timestamp": probe_ts.isoformat(),
        "caller": probe_caller,
        "window_seconds": int(window_sec),
        "content_verified": True,
        "evidence_role": "recovery_verification",
    }
    return (True, "Probe verified application-level recovery.", [], recovery_evidence)


def execute_application_probe(
    target_dependency: str,
    base_url: str = "http://localhost:8080",
    path: Optional[str] = None,
    timeout: float = 5.0,
) -> Dict[str, Any]:
    """
    Performs a safe, read-only HTTP GET probe against the storefront to verify
    downstream dependency health and expected content rendering.
    """
    if not path:
        if target_dependency == "adservice":
            path = "/"
        elif target_dependency in ("productcatalogservice", "recommendationservice"):
            path = "/product/OLJCESPC7Z"
        elif target_dependency == "cartservice":
            path = "/cart"
        else:
            path = "/"

    full_url = f"{base_url.rstrip('/')}{path}"
    probe_id = f"probe_{uuid4().hex[:16]}"
    now_ts = datetime.now(timezone.utc).isoformat()
    expected_patterns = DEPENDENCY_EXPECTED_CONTENT.get(target_dependency, ())

    try:
        req = urllib.request.Request(
            full_url,
            headers={"User-Agent": "LightRCA-Recovery-Probe/1.0"},
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status = resp.status
            body = resp.read().decode("utf-8", errors="replace")
            matched_patterns = [p for p in expected_patterns if p.lower() in body.lower()]
            content_ok = bool(matched_patterns) if expected_patterns else (status == 200)

            return {
                "probe_id": probe_id,
                "request_url": full_url,
                "request_path": path,
                "caller_service": "frontend",
                "target_dependency": target_dependency,
                "http_status": status,
                "timestamp": now_ts,
                "content_verified": content_ok,
                "content_pattern_matched": matched_patterns[0] if matched_patterns else None,
                "details": f"Storefront probe on {path} returned HTTP {status}; content_verified={content_ok}.",
            }
    except Exception as exc:
        return {
            "probe_id": probe_id,
            "request_url": full_url,
            "request_path": path,
            "caller_service": "frontend",
            "target_dependency": target_dependency,
            "http_status": getattr(exc, "code", 0) or 503,
            "timestamp": now_ts,
            "content_verified": False,
            "content_pattern_matched": None,
            "details": f"Probe request failed: {type(exc).__name__}: {str(exc)[:120]}",
        }
