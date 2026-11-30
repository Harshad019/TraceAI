import hashlib

import asyncio

import ipaddress

import json

import os

import random

import re

from contextlib import asynccontextmanager

from datetime import datetime, timedelta, timezone

from uuid import UUID

from urllib.parse import urlsplit

from pathlib import Path

from dotenv import load_dotenv



_PROJECT_ROOT = Path(__file__).resolve().parents[1]

load_dotenv(_PROJECT_ROOT / ".env", override=False)



from fastapi import Body, Depends, FastAPI, Header, HTTPException, Query, Request, Response

from fastapi.middleware.cors import CORSMiddleware



from config.database import get_connection

from backend.failure_injection import FailureInjectionManager, InjectionError

from rca_engine.analyzer import analyze_root_cause

from rca_engine.k8s_resolver import resolve_service_from_log

from rca_engine.llm_worker import get_llm_worker

from rca_engine.recovery_evaluator import evaluate_incident_recovery

from rca_engine.confidence_scorer import calculate_rca_confidence

from security.redaction import redact_sensitive_data

from backend.incident_lifecycle import (

    IncidentConflict,

    IncidentLifecycleError,

    IncidentLifecycleService,

    IncidentNotFound,

    IncidentSchemaUnavailable,

    InvalidTransition,

    RunLookupUnavailable,

)

from backend.operator_auth import (

    InvalidCredentials,

    LoginRateLimited,

    OperatorAuthConfigurationError,

    OperatorAuthService,

    OperatorAuthStoreUnavailable,

    SESSION_COOKIE_NAME,

    validate_browser_origin,

)





def _incident_persistence_enabled():

    return os.getenv("LIGHTRCA_ENABLE_INCIDENT_PERSISTENCE", "").lower() == "true"





def _mark_incident_persistence_failure(exc):

    app.state.incident_persistence_status.update({

        "last_attempt_at": datetime.now(timezone.utc).isoformat(),

        "last_error": type(exc).__name__,

        "status": "unavailable",

    })





async def _incident_reconciliation_loop(stop_event):

    interval = max(1, int(os.getenv("INCIDENT_RECONCILE_INTERVAL_SECONDS", "30")))

    backoff = 1.0

    while not stop_event.is_set():

        try:

            result = await asyncio.to_thread(_reconcile_incident_candidates)

            tick_time = datetime.now(timezone.utc).isoformat()

            status_update = {

                "last_attempt_at": tick_time,

                "last_error": None,

                "last_result": {"persisted": result["persisted"], "skipped": result["skipped"]},

                "status": "ready" if result["acquired"] else "skipped_locked",

            }

            if result["acquired"]:

                status_update["last_success_at"] = tick_time

                backoff = 1.0

            app.state.incident_persistence_status.update(status_update)

            delay = interval

        except Exception as exc:

            _mark_incident_persistence_failure(exc)

            delay = min(60.0, backoff) * random.uniform(0.8, 1.2)

            backoff = min(60.0, backoff * 2)

        try:

            await asyncio.wait_for(stop_event.wait(), timeout=delay)

        except asyncio.TimeoutError:

            pass





@asynccontextmanager

async def _app_lifespan(_app):

    _app.state.incident_persistence_status = {

        "enabled": _incident_persistence_enabled(),

        "status": "disabled" if not _incident_persistence_enabled() else "starting",

        "last_attempt_at": None,

        "last_success_at": None,

        "last_error": None,

        "last_result": None,

    }

    if not _incident_persistence_enabled():

        yield

        return

    worker = get_llm_worker(incident_service=incident_lifecycle_service)
    worker.start()

    stop_event = asyncio.Event()

    task = asyncio.create_task(_incident_reconciliation_loop(stop_event))

    _app.state.incident_reconciliation_task = task

    try:

        yield

    finally:

        stop_event.set()

        await task

        await worker.stop()





app = FastAPI(

    title="LightRCA Backend",

    description="Backend API for LightRCA telemetry and incident candidates",

    version="0.2.0",

    lifespan=_app_lifespan,

)

app.state.failure_injection_loopback_verified = False

operator_auth_service = OperatorAuthService()



app.add_middleware(

    CORSMiddleware,

    allow_origins=[

        "https://localhost:5173",

    ],

    allow_credentials=True,

    allow_methods=["*"],

    allow_headers=["*"],

)



ERROR_TERMS = (

    "request error",

    "http error",

    "network error",

    "connection error",

    "exception",

    "timeout",

    "unavailable",

    "connection refused",

    "connecttimeout",

    "connection reset",

    "traceback",

    "out of stock",

    "payment declined",

    "payment failure",

    "authorization declined",

    "simulated payment failure",

    "service unavailable",

    "can't access cart storage",

    "cannot access",

    "cart storage inaccessible",

    "recommendation service failure",

    "recommendationservice failure",

    "recommendation request failed",

    "failed to fetch recommendations",

    "http 5xx",

    "http 500",

    "http 502",

    "http 503",

    "http 504",

    "status 500",

    "status 502",

    "status 503",

    "status 504",

    "deadline exceeded",

    "upstream connect error",

    "failed to connect",

    "rpc error",

    "request failed",

    "cart api error",

    "cart request failed",

    "checkout request failed",

    "product catalog request failed",

)



_BUSINESS_OUTCOME_TERMS = (

    "payment declined",

    "authorization declined",

    "rejected visa_electron card",

)

_TECHNICAL_FAILURE_TERMS = (

    "connection refused",

    "connection reset",

    "connecttimeout",

    "connect timeout",

    "readtimeout",

    "read timeout",

    "timed out",

    "timeout",

    "unavailable",

    "exception",

    "traceback",

    "simulated payment failure injected",

    "simulated payment authorization declined",

    "http 5xx",

    "http 500",

    "http 502",

    "http 503",

    "http 504",

    "status 500",

    "status 502",

    "status 503",

    "status 504",

    "deadline exceeded",

    "upstream connect error",

    "failed to connect",

    "request failed",

    "cart api error",

    "cart request failed",

    "checkout request failed",

    "product catalog request failed",

    "http error",

)

_TRUST_TECHNICAL_TERMS = (

    "connection refused", "connection reset", "connecttimeout", "connect timeout",

    "readtimeout", "read timeout", "timed out", "timeout", "unavailable",

    "http 5xx", "http 500", "http 502", "http 503", "http 504",

    "status 500", "status 502", "status 503", "status 504",

    "deadline exceeded", "upstream connect error", "failed to connect",

    "redisconnectionexception", "cart storage inaccessible",

    "simulated payment failure injected", "request failed", "rpc error",

)

_DEPENDENCY_FAILURE_TERMS = (

    "redisconnectionexception", "cart storage inaccessible",

    "can't access cart storage", "cannot access cart storage",

    "connection refused", "connection reset", "connection error",

    "connecttimeout", "connect timeout", "readtimeout", "read timeout",

    "timed out", "timeout", "deadline exceeded", "unavailable",

    "rpc error", "failed to connect", "transport: error while dialing",

    "http 5xx", "http 500", "http 502", "http 503", "http 504",

    "status 500", "status 502", "status 503", "status 504",

)

DEPENDENCY_CORRELATION_SKEW_SECONDS = 120

FRONTEND_INCIDENT_MIN_LOGS = int(os.environ.get("FRONTEND_INCIDENT_MIN_LOGS", "3"))
FRONTEND_INCIDENT_BURST_SECONDS = int(os.environ.get("FRONTEND_INCIDENT_BURST_SECONDS", "120"))

_HTTP_STATUS_SQL = "COALESCE(log_data ->> 'http.resp.status', log_data #>> '{http,resp,status}')"

_HTTP_5XX_SQL = (

    f"CASE WHEN {_HTTP_STATUS_SQL} ~ '^[0-9]{{3}}$' "

    f"THEN ({_HTTP_STATUS_SQL})::integer BETWEEN 500 AND 599 ELSE FALSE END"

)



# Frontend dependencies from the Online Boutique request graph. Payment and

# Shipping are downstream of Checkout, but can still fail requests initiated

# through the frontend's checkout path.

_FRONTEND_DEPENDENCIES = {

    "cartservice", "redis-cart", "productcatalogservice",

    "checkoutservice", "paymentservice", "shippingservice",

    "currencyservice", "recommendationservice", "emailservice",

}



_FAILURE_INJECTION_ORIGINS = {

    "https://localhost:5173",

}





def _structured_log_data(log):

    """Return a JSON object from stored log_data, failing closed on bad shapes."""

    value = log.get("log_data")

    if isinstance(value, dict):

        return value

    if isinstance(value, str):

        try:

            value = json.loads(value)

        except (json.JSONDecodeError, TypeError):

            return {}

        return value if isinstance(value, dict) else {}

    return {}





def _structured_value(data, flat_key, nested_keys):

    if flat_key in data:

        return data[flat_key]

    value = data

    for key in nested_keys:

        if not isinstance(value, dict) or key not in value:

            return None

        value = value[key]

    return value





def _structured_http_fields(log):

    data = _structured_log_data(log)

    raw_status = _structured_value(

        data, "http.resp.status", ("http", "resp", "status")

    )

    status = None

    if type(raw_status) is int:

        status = raw_status

    elif isinstance(raw_status, str) and re.fullmatch(r"\d{3}", raw_status.strip()):

        status = int(raw_status.strip())



    raw_path = _structured_value(data, "http.req.path", ("http", "req", "path"))

    path = None

    if (

        isinstance(raw_path, str)

        and raw_path.strip().startswith("/")

        and not raw_path.strip().startswith("//")

    ):

        # Query strings can contain user supplied data and are not needed for

        # dependency mapping or the incident evidence display.

        path = urlsplit(raw_path.strip()).path



    error = data.get("error")

    if error is None and isinstance(data.get("http"), dict):

        error = data["http"].get("error")

    if isinstance(error, (dict, list)):

        error = redact_sensitive_data(error)

    elif isinstance(error, str):

        error = redact_sensitive_data(error)

    else:

        error = None



    return {"status": status, "path": path, "error": error}





def _incident_search_text(log):

    fields = _structured_http_fields(log)

    parts = [str(log.get("message") or "")]

    if fields["error"]:

        parts.append(str(fields["error"]))

    if fields["status"] is not None:

        parts.append(f"HTTP {fields['status']}")

    return " ".join(parts).lower()





def _is_structured_http_5xx(log):

    status = _structured_http_fields(log)["status"]

    return status is not None and 500 <= status <= 599





def _matches_incident_terms(log):

    if _is_structured_http_5xx(log):

        return True

    searchable = _incident_search_text(log)

    severity = str(log.get("severity") or "info").strip().lower()

    has_business_outcome = any(term in searchable for term in _BUSINESS_OUTCOME_TERMS)

    has_technical_failure = any(term in searchable for term in _TECHNICAL_FAILURE_TERMS)

    # A rejected transaction or unavailable product is a business outcome unless

    # the same evidence also identifies a technical failure.

    if has_business_outcome and not has_technical_failure:

        return False



    # INFO/DEBUG stack-trace fragments are common during normal request

    # handling. They may remain useful telemetry, but a generic exception

    # marker alone is not evidence of a technical outage.

    has_generic_exception = any(

        term in searchable for term in ("exception", "traceback")

    )

    has_specific_failure = any(

        term in searchable

        for term in _TECHNICAL_FAILURE_TERMS

        if term not in {"exception", "traceback"}

    ) or "redisconnectionexception" in searchable

    if (

        severity in {"info", "debug"}

        and has_generic_exception

        and not has_specific_failure

    ):

        return False



    # Harmless telemetry initialization messages (e.g. tracing/stats exporter startup banners)

    # must not match incident terms when severity is INFO or DEBUG.

    if severity in {"info", "debug"}:

        if any(term in searchable for term in ("tracing enabled", "stats enabled", "profiler enabled")):

            return False



    for term in ERROR_TERMS:

        if term in searchable:

            return True

    # Source ERROR/FATAL/CRITICAL logs can be incident candidates even when

    # their wording is unfamiliar. The analyzer will leave unsupported text

    # unclassified; a bare severity token alone is still insufficient.

    return (

        severity in {"error", "fatal", "critical"}

        and searchable.strip() not in {"", "error", "fatal", "critical", "exception", "traceback"}

    )





def _is_technical_failure(log):

    if _is_structured_http_5xx(log):

        return True

    text = _incident_search_text(log)

    if any(term in text for term in _BUSINESS_OUTCOME_TERMS):

        return any(term in text for term in _TECHNICAL_FAILURE_TERMS)

    return any(term in text for term in _TECHNICAL_FAILURE_TERMS)





def evidence_support_reason(message):

    text = str(message or "").lower()

    for term in _TRUST_TECHNICAL_TERMS:

        if term in text:

            return f"Matched technical signature: {term}."

    for term in ("out of stock", "payment declined", "authorization declined"):

        if term in text:

            return f"Matched business-outcome signature: {term}."

    return "Fresh source log matched an incident-detection signature."





def _unique_evidence(items, id_key, fallback_fields):

    unique = {}

    for item in items:

        identifier = item.get(id_key)

        if identifier is not None:

            key = ("id", str(identifier))

        else:

            key = ("fields", *(str(item.get(field) or "") for field in fallback_fields))

        unique.setdefault(key, item)

    return list(unique.values())





def calculate_evidence_trust(service, failure_type, evidence, metrics,

                             namespace=None, now=None):

    """Return an auditable evidence-quality score, never a cause probability."""

    now = now or datetime.now(timezone.utc)

    now = _event_timestamp(now)

    window_seconds = incident_window_minutes() * 60

    window_start = now - timedelta(seconds=window_seconds)

    logs = _unique_evidence(

        [item for item in evidence if item.get("type") == "log"],

        "log_id", ("service", "namespace", "timestamp", "message"),

    )

    metrics = _unique_evidence(

        metrics or [], "metric_id",

        ("service_name", "namespace", "pod_name", "timestamp", "cpu_usage", "memory_usage"),

    )

    messages = [str(item.get("message") or "").lower() for item in logs]

    combined = " ".join(messages)

    timestamps = [_event_timestamp(item.get("timestamp")) for item in logs]

    valid_times = [

        timestamp for timestamp in timestamps

        if timestamp is not None and window_start <= timestamp <= now + timedelta(seconds=30)

    ]

    time_coverage = len(valid_times) / len(logs) if logs else 0.0

    recency = (

        sum(max(0.0, min(1.0, 1 - max(0.0, (now - timestamp).total_seconds()) / window_seconds))

            for timestamp in valid_times) / len(logs)

        if logs else 0.0

    )

    identity_valid = [

        item for item in logs

        if str(item.get("service") or "").strip()

        and str(item.get("namespace") or "").strip()

        and (namespace is None or item.get("namespace") == namespace)

        and str(item.get("pod_name") or "").strip()

    ]

    identity_coverage = len(identity_valid) / len(logs) if logs else 0.0

    source_count = len({str(item.get("service") or "").strip().lower() for item in logs

                        if str(item.get("service") or "").strip()})

    signature = any(term in combined for term in _TRUST_TECHNICAL_TERMS)



    valid_metrics = []

    for metric in metrics:

        timestamp = _event_timestamp(metric.get("timestamp"))

        if (

            timestamp is not None

            and window_start <= timestamp <= now + timedelta(seconds=30)

            and str(metric.get("service_name") or "").strip()

            and str(metric.get("namespace") or "").strip()

            and (namespace is None or metric.get("namespace") == namespace)

        ):

            valid_metrics.append(metric)

    correlated_services = {

        str(item.get("service") or "").lower() for item in logs

        if item.get("correlation_type") == "same_namespace_temporal_dependency"

        and item.get("service")

    }

    conflict = service == "frontend" and len(correlated_services) > 1



    weights = {

        "Specific technical signature": 15.0,

        "Evidence freshness": 20.0,

        "Timestamp consistency": 15.0,

        "Service and namespace identity": 20.0,

        "Source service diversity": 10.0,

        "Distinct source events": 10.0,

        "Telemetry completeness": 10.0,

    }

    values = {

        "Specific technical signature": 1.0 if signature else 0.0,

        "Evidence freshness": recency,

        "Timestamp consistency": time_coverage,

        "Service and namespace identity": identity_coverage,

        "Source service diversity": min(source_count / 2.0, 1.0),

        "Distinct source events": min(len(logs) / 3.0, 1.0),

        # Metrics are raw utilization samples without anomaly baselines. Their

        # presence measures data completeness only, never evidence of health.

        "Telemetry completeness": 1.0 if logs and valid_metrics else 0.0,

    }

    details = {

        "Specific technical signature": "A supported technical-failure signature is present in a distinct source log." if signature else "No supported technical-failure signature is present.",

        "Evidence freshness": f"Mean recency within the configured {window_seconds // 60}-minute incident window; older and future-dated events receive zero.",

        "Timestamp consistency": f"{len(valid_times)} of {len(logs)} distinct log events have valid timestamps inside the incident window.",

        "Service and namespace identity": f"{len(identity_valid)} of {len(logs)} distinct logs include a service, pod, and matching namespace.",

        "Source service diversity": f"{source_count} distinct source service identities; capped at two services for scoring.",

        "Distinct source events": f"{len(logs)} distinct log events after deduplication; capped at three for scoring.",

        "Telemetry completeness": f"{len(valid_metrics)} distinct recent metric samples accompany the logs; metrics are not treated as anomalous without a baseline." if valid_metrics else "No valid matching recent metrics; absence is not evidence of health.",

    }

    factors = []

    score = 0.0

    for name, weight in weights.items():

        points = round(weight * values[name], 1)

        score += points

        factors.append({"name": name, "points": points, "detail": details[name]})

    if conflict:

        score -= 15.0

        factors.append({

            "name": "Conflicting dependency signals", "points": -15.0,

            "detail": "More than one related dependency emitted correlated failures, so no single dependency is established.",

        })

    status = "sufficient" if logs and len(logs) >= 2 and time_coverage == 1.0 and identity_coverage == 1.0 and not conflict else "insufficient"

    factors.append({

        "name": "Evidence sufficiency", "points": 0.0,

        "detail": "Sufficient: at least two distinct, timestamp-valid, identity-valid source logs and no conflicting dependency signals." if status == "sufficient" else "Insufficient: requires at least two distinct, fresh, identity-valid logs and no conflicting dependency signals.",

    })

    return max(0, min(100, round(score))), factors, status





def incident_limitations(service, failure_type, evidence, metrics, analysis_method):

    logs = [item for item in evidence if item.get("type") == "log"]

    distinct_log_ids = {

        item.get("log_id") for item in logs if item.get("log_id") is not None

    }

    limitations = []

    if not metrics:

        limitations.append("No correlated metrics are available; missing metrics do not indicate health.")

    if len(distinct_log_ids) < 2:

        limitations.append("Repeated failure has not been established by multiple source log IDs.")

    if failure_type == "frontend_backend_network_failure":

        dependencies = (

            "productcatalogservice", "cartservice", "checkoutservice",

            "recommendationservice", "currencyservice", "shippingservice",

            "paymentservice", "adservice",

        )

        def _log_names_dep(msg, dep):
            m = str(msg or "").lower()
            if dep in m:
                return True
            if dep == "adservice" and any(t in m for t in ("failed to retrieve ads", "failed to get ads", "could not retrieve ads")):
                return True
            return False

        if not any(

            _log_names_dep(item.get("message"), name)

            for item in logs for name in dependencies

        ):

            limitations.append("The collected frontend error does not identify its backend dependency.")

    if failure_type == "cart_service_failure":

        limitations.append("The evidence does not necessarily distinguish CartService from Redis or another cart dependency.")

    if failure_type == "redis_dependency_failure":

        limitations.append("Redis/cart storage is suspected from log evidence; no live health check confirmed the cause or recovery.")

    if failure_type == "product_catalog_dependency_failure":

        limitations.append("Product Catalog is named in caller logs, but direct ProductCatalogService failure evidence is unavailable.")

    if failure_type == "checkout_service_failure":

        limitations.append("The evidence does not distinguish CheckoutService from its payment, shipping, or currency dependencies.")

    if failure_type == "payment_service_failure":

        limitations.append("The evidence identifies a payment-path failure, but may not distinguish PaymentService from its caller.")

    if failure_type == "recommendation_service_failure":

        limitations.append("The evidence identifies a recommendation-path failure; verify recommendation service readiness and endpoint health.")

    if failure_type == "unclassified":

        limitations.append("No scenario-specific RCA rule matched the available evidence.")

    if analysis_method == "rules+ollama":

        limitations.append("The LLM text is an evidence-based hypothesis and does not raise the trust score.")

    limitations.append("Recovery has not been verified by a live service-health check.")

    return limitations





def fetch_logs(keyword=None, limit=100, timestamp_after=None, timestamp_before=None,

               per_service_limit=None, include_log_data=False):

    conn = get_connection()

    cursor = conn.cursor()

    try:

        conditions = []

        params = []

        if keyword:

            conditions.append(

                "(message ILIKE %s OR severity ILIKE %s OR COALESCE(log_data->>'error', '') ILIKE %s)"

            )

            params.extend((f"%{keyword}%", f"%{keyword}%", f"%{keyword}%"))

        if timestamp_after is not None:

            conditions.append("timestamp >= %s")

            params.append(timestamp_after)

        if timestamp_before is not None:

            conditions.append("timestamp <= %s")

            params.append(timestamp_before)



        where_clause = f"WHERE {' AND '.join(conditions)}" if conditions else ""

        structured_column = ", log_data" if include_log_data else ""

        if per_service_limit is not None:

            if not isinstance(per_service_limit, int) or per_service_limit <= 0:

                raise ValueError("per_service_limit must be a positive integer")

            log_text_expr = "(COALESCE(message, '') || ' ' || COALESCE(log_data->>'error', '') || ' ' || COALESCE(log_data->'http'->>'error', '') || ' ' || COALESCE(log_data->>'details', ''))"

            signature_conditions = " OR ".join(f"{log_text_expr} ILIKE %s" for _ in ERROR_TERMS)

            ranked_conditions = [

                "timestamp >= %s", "timestamp <= %s",

                f"(({signature_conditions}) OR LOWER(COALESCE(severity, '')) IN ('error', 'fatal', 'critical') OR {_HTTP_5XX_SQL})",

            ]

            cursor.execute(

                f"""

                WITH ranked AS (

                    SELECT id, timestamp, service_name, pod_name,

                           namespace, severity, message{structured_column},

                           ROW_NUMBER() OVER (

                               PARTITION BY namespace, service_name

                               ORDER BY timestamp DESC NULLS LAST, id DESC

                           ) AS service_rank

                    FROM telemetry_logs

                    WHERE {' AND '.join(ranked_conditions)}

                )

                SELECT id, timestamp, service_name, pod_name,

                       namespace, severity, message{structured_column}

                FROM ranked

                WHERE service_rank <= %s

                ORDER BY timestamp DESC NULLS LAST, id DESC

                """,

                (timestamp_after, timestamp_before,

                 *(f"%{term}%" for term in ERROR_TERMS), per_service_limit),

            )

        else:

            cursor.execute(

                f"""

                SELECT id, timestamp, service_name, pod_name,

                       namespace, severity, message{structured_column}

                FROM telemetry_logs

                {where_clause}

                ORDER BY timestamp DESC NULLS LAST, id DESC

                LIMIT %s

                """,

                (*params, limit),

            )



        result = []

        for row in cursor.fetchall():

            log = {

                "id": row[0],

                "timestamp": row[1],

                "service_name": row[2] or "unknown",

                "pod_name": row[3],

                "namespace": row[4],

                "severity": str(row[5] or "info").lower(),

                "message": redact_sensitive_data(row[6]),

            }

            if include_log_data:

                log["log_data"] = row[7]

            result.append(log)

        return result

    finally:

        cursor.close()

        conn.close()





def incident_window_minutes():

    raw = os.getenv("INCIDENT_WINDOW_MINUTES", "15")

    try:

        minutes = int(raw)

    except ValueError as exc:

        raise RuntimeError("INCIDENT_WINDOW_MINUTES must be a positive integer") from exc

    if minutes <= 0:

        raise RuntimeError("INCIDENT_WINDOW_MINUTES must be a positive integer")

    return minutes





def _event_timestamp(value):

    if isinstance(value, str):

        try:

            value = datetime.fromisoformat(value.replace("Z", "+00:00"))

        except ValueError:

            return None

    if not isinstance(value, datetime):

        return None

    if value.tzinfo is None:

        value = value.replace(tzinfo=timezone.utc)

    try:

        return value.astimezone(timezone.utc)

    except (OverflowError, ValueError):

        return None





def _id_sort_key(log):

    value = log.get("id")

    try:

        return (1, int(value))

    except (TypeError, ValueError):

        return (0, str(value or ""))





def _select_latest_log(logs):

    """Order by event time; use source ID as fallback when time is unavailable."""

    minimum = datetime.min.replace(tzinfo=timezone.utc)

    return max(

        logs,

        key=lambda log: (

            _event_timestamp(log.get("timestamp")) is not None,

            _event_timestamp(log.get("timestamp")) or minimum,

            _id_sort_key(log),

        ),

    )





def _incident_identity(service, namespace, first_log, timestamp):

    message = " ".join(str(first_log.get("message") or "").lower().split())

    identity = "|".join((

        str(namespace or ""), str(service or "unknown"),

        timestamp.isoformat(), message,

    ))

    # Preserve the numeric API field while staying within JavaScript's safe integer range.

    return int(hashlib.sha256(identity.encode("utf-8")).hexdigest()[:13], 16)





def fetch_incident_metrics(service, namespace, timestamp_after, timestamp_before):

    if not service or service.lower() == "unknown" or not namespace:

        return []



    conn = get_connection()

    cursor = conn.cursor()

    try:

        cursor.execute(

            """

            SELECT id, timestamp, service_name, pod_name, namespace,

                   cpu_usage, memory_usage

            FROM telemetry_metrics

            WHERE service_name = %s

              AND namespace = %s

              AND timestamp >= %s

              AND timestamp <= %s

            ORDER BY timestamp DESC NULLS LAST, id DESC

            LIMIT 100

            """,

            (service, namespace, timestamp_after, timestamp_before),

        )

        return [

            {

                "id": row[0],

                "timestamp": row[1],

                "service_name": row[2],

                "pod_name": row[3],

                "namespace": row[4],

                "cpu_usage": row[5],

                "memory_usage": row[6],

            }

            for row in cursor.fetchall()

        ]

    finally:

        cursor.close()

        conn.close()





def fetch_service_status(namespace, timestamp_after, timestamp_before):

    """Read recent deployment state; absent migration/table means no such evidence."""

    if not namespace:

        return []

    conn = get_connection()

    cursor = conn.cursor()

    try:

        cursor.execute(

            """

            SELECT id, timestamp, service_name, deployment_name, namespace,

                   desired_replicas, ready_replicas

            FROM telemetry_service_status

            WHERE namespace = %s AND timestamp >= %s AND timestamp <= %s

            ORDER BY timestamp DESC, id DESC

            LIMIT 500

            """,

            (namespace, timestamp_after, timestamp_before),

        )

        return [

            {

                "id": row[0], "timestamp": row[1], "service_name": row[2],

                "deployment_name": row[3], "namespace": row[4],

                "desired_replicas": row[5], "ready_replicas": row[6],

            }

            for row in cursor.fetchall()

        ]

    finally:

        cursor.close()

        conn.close()





def correlate_unready_dependency(frontend_log, statuses, namespace, *,

                                 skew_seconds=DEPENDENCY_CORRELATION_SKEW_SECONDS):

    """Return one named-path, uniquely unready dependency; otherwise fail closed."""

    event_time = _event_timestamp(frontend_log.get("timestamp"))

    if not event_time or frontend_log.get("namespace") != namespace:

        return None

    message = _incident_search_text(frontend_log)

    request_paths = {

        "cartservice": ("cartservice", "cart service", "cart api", "cart request", "retrieve cart", "update cart"),

        "redis-cart": ("redis-cart", "redis", "cart storage"),

        "productcatalogservice": ("productcatalogservice", "product catalog", "retrieve products", "product request"),

        "checkoutservice": ("checkoutservice", "checkout service", "checkout request", "checkout"),

        "paymentservice": ("paymentservice", "payment service", "payment request", "payment"),

        "shippingservice": ("shippingservice", "shipping service", "shipping request", "shipping"),

        "currencyservice": ("currencyservice", "currency service", "currency request", "currency", "convert currency"),

        "recommendationservice": ("recommendationservice", "recommendation service", "recommendation request", "recommendation"),

        "emailservice": ("emailservice", "email service", "email request", "send confirmation email"),

        "adservice": ("adservice", "ad service", "ads service", "failed to retrieve ads", "failed to get ads", "ads request", "retrieve ads"),

    }

    named_dependencies = {

        name for name, aliases in request_paths.items()

        if any(alias in message for alias in aliases)

    }



    request_path = _structured_http_fields(frontend_log)["path"]

    if request_path and re.fullmatch(r"/product/[^/]+", request_path):

        named_dependencies.add("productcatalogservice")



    # Resolve destination from network endpoints, IPs, ports, or error details

    resolved_info = resolve_service_from_log(frontend_log, namespace)

    if resolved_info and resolved_info.get("service_name"):

        named_dependencies.add(resolved_info["service_name"])



    if not named_dependencies:

        return None



    latest_statuses = {}

    ambiguous_statuses = set()

    unready_any_time = set()

    for status in statuses:

        timestamp = _event_timestamp(status.get("timestamp"))

        dependency = str(status.get("service_name") or "").lower()

        if (

            dependency in _FRONTEND_DEPENDENCIES

            and status.get("namespace") == namespace

            and timestamp is not None

            and abs((event_time - timestamp).total_seconds()) <= skew_seconds

            and type(status.get("desired_replicas")) is int

            and type(status.get("ready_replicas")) is int

        ):

            desired = status["desired_replicas"]

            ready = status["ready_replicas"]

            replicas = (desired, ready)

            if desired == 0 or ready < desired:

                unready_any_time.add(dependency)

            previous = latest_statuses.get(dependency)

            if previous is None or timestamp > previous[0]:

                latest_statuses[dependency] = (timestamp, replicas)

                ambiguous_statuses.discard(dependency)

            elif timestamp == previous[0] and replicas != previous[1]:

                ambiguous_statuses.add(dependency)



    if ambiguous_statuses:

        return None

    unready = {

        dependency

        for dependency, (_, (desired, ready)) in latest_statuses.items()

        if desired == 0 or ready < desired

    }

    if len(unready) == 1:

        dependency = next(iter(unready))

        return dependency if dependency in named_dependencies else None



    # Post-outage recovery: if latest sample already restored to ready, check if exactly one

    # named dependency was unready during the incident window.

    if not unready and unready_any_time:

        matching = unready_any_time & named_dependencies

        if len(matching) == 1:

            return next(iter(matching))



    return None





def _is_compatible_generic_caller_error(log: dict, target_dependency: str) -> bool:

    """Return True if log is a generic caller failure compatible with a target_dependency outage.

    

    If the log explicitly references an unrelated, conflicting downstream dependency,

    it is not compatible and must not be merged.

    """

    msg = _incident_search_text(log)

    request_paths = {

        "cartservice": ("cartservice", "cart service", "cart api", "cart request", "retrieve cart", "update cart"),

        "redis-cart": ("redis-cart", "redis", "cart storage"),

        "productcatalogservice": ("productcatalogservice", "product catalog", "retrieve products", "product request"),

        "checkoutservice": ("checkoutservice", "checkout service", "checkout request", "checkout"),

        "paymentservice": ("paymentservice", "payment service", "payment request", "payment"),

        "shippingservice": ("shippingservice", "shipping service", "shipping request", "shipping"),

        "currencyservice": ("currencyservice", "currency service", "currency request", "currency", "convert currency"),

        "recommendationservice": ("recommendationservice", "recommendation service", "recommendation request", "recommendation"),

        "emailservice": ("emailservice", "email service", "email request", "send confirmation email"),

        "adservice": ("adservice", "ad service", "ads service", "failed to retrieve ads", "failed to get ads", "could not retrieve ads", "failed to fetch ads", "ads request", "retrieve ads"),

    }

    for other_dep, terms in request_paths.items():

        if other_dep != target_dependency and any(term in msg for term in terms):

            # If the message also mentions target_dependency (e.g. cascading failure), allow it

            if any(term in msg for term in request_paths.get(target_dependency, ())):

                return True

            return False

    return True





def _consolidate_caller_candidates(candidates: dict, candidates_meta: dict, window_start: datetime, now: datetime, *, skew_seconds: int = 120):

    """Consolidate compatible generic caller errors into active co-temporal specific dependency candidates.

    

    Prevents duplicate candidate creation while preserving genuine independent failures.

    """

    by_ns_caller = {}

    for (ns, svc, dep) in list(candidates.keys()):

        if dep is not None:

            by_ns_caller.setdefault((ns, svc), []).append(dep)



    # If synthetic target candidates exist from verified experiment runs and caller has generic logs,

    # establish/promote the caller-specific dependency candidate

    for (meta_ns, target_svc, meta_dep), meta in list(candidates_meta.items()):

        if meta_dep is None and target_svc in _FRONTEND_DEPENDENCIES:

            frontend_key = (meta_ns, "frontend", target_svc)

            if frontend_key not in candidates:

                existing_target_logs = candidates.pop((meta_ns, target_svc, None), [])

                candidates[frontend_key] = existing_target_logs

                candidates_meta[frontend_key] = candidates_meta.pop((meta_ns, target_svc, None))

                by_ns_caller.setdefault((meta_ns, "frontend"), []).append(target_svc)



    for (ns, svc, dep) in list(candidates.keys()):

        if dep is not None:

            continue

        generic_logs = candidates.get((ns, svc, None))

        if not generic_logs:

            continue



        available_deps = by_ns_caller.get((ns, svc), [])

        if not available_deps:

            continue



        # Build episode windows for each available specific dependency

        dep_windows = {}

        for specific_dep in available_deps:

            cand_logs = candidates.get((ns, svc, specific_dep), [])

            times = [_event_timestamp(l.get("timestamp")) for l in cand_logs if _event_timestamp(l.get("timestamp")) is not None]

            meta = candidates_meta.get((ns, svc, specific_dep), {})

            if meta.get("fault_time"):

                times.append(meta["fault_time"])

            if meta.get("ended_time"):

                times.append(meta["ended_time"])

            for st in meta.get("statuses", []):

                st_time = _event_timestamp(st.get("timestamp"))

                if st_time is not None:

                    times.append(st_time)

            if times:

                dep_windows[specific_dep] = (

                    min(times) - timedelta(seconds=skew_seconds),

                    max(times) + timedelta(seconds=skew_seconds),

                )



        if not dep_windows:

            continue



        unassociated_logs = []

        for log in generic_logs:

            t = _event_timestamp(log.get("timestamp"))

            if t is None:

                unassociated_logs.append(log)

                continue



            matching_deps = [

                d for d, (w_start, w_end) in dep_windows.items()

                if w_start <= t <= w_end and _is_compatible_generic_caller_error(log, d)

            ]

            if matching_deps:

                chosen_dep = matching_deps[0]

                if len(matching_deps) > 1:

                    req_path = _structured_http_fields(log).get("path") or ""

                    if "/product" in req_path and "productcatalogservice" in matching_deps:

                        chosen_dep = "productcatalogservice"

                    elif "/cart" in req_path and "cartservice" in matching_deps:

                        chosen_dep = "cartservice"

                candidates[(ns, svc, chosen_dep)].append(log)

            else:

                unassociated_logs.append(log)



        if unassociated_logs:

            candidates[(ns, svc, None)] = unassociated_logs

        else:

            candidates.pop((ns, svc, None), None)





def is_persistent_incident_eligible(
    incident: dict,
    *,
    min_logs: int | None = None,
    burst_seconds: int | None = None,
) -> tuple[bool, str]:
    """Determine whether an incident candidate meets evidence thresholds for persistent DB storage.

    Returns (eligible, reason).
    """
    if min_logs is None:
        min_logs = FRONTEND_INCIDENT_MIN_LOGS
    if burst_seconds is None:
        burst_seconds = FRONTEND_INCIDENT_BURST_SECONDS

    service = str(incident.get("affected_service") or "").strip().lower()
    evidence = incident.get("evidence") or []

    # Criterion 1: Direct technical failure from a backend service.
    # Must be supported by genuine error-level log evidence (ERROR, FATAL, CRITICAL, or HTTP 5xx).
    # INFO and DEBUG telemetry initialization messages must never qualify as backend failures
    # merely because their text contains "unavailable", "error", or another matching term.
    # Missing severity must fail closed and never be silently treated as ERROR.
    if service and service != "frontend":
        has_genuine_backend_error = any(
            isinstance(item, dict)
            and item.get("type") in ("log", "telemetry_log")
            and (
                str(item.get("severity") or item.get("level") or "").strip().lower() in ("error", "fatal", "critical")
                or (
                    isinstance(item.get("http_status"), int)
                    and 500 <= item["http_status"] <= 599
                )
                or (
                    isinstance(item.get("status"), int)
                    and 500 <= item["status"] <= 599
                )
            )
            for item in evidence
        )
        if has_genuine_backend_error:
            return True, "backend_service_failure"

    # Criterion 2: Corroborated downstream Kubernetes readiness failure or restart spike
    has_k8s_unready = any(
        isinstance(item, dict)
        and item.get("type") in ("kubernetes_state", "service_status")
        and (
            item.get("desired_replicas", 0) == 0
            or item.get("ready_replicas", 0) < item.get("desired_replicas", 0)
            or int(item.get("restart_count") or item.get("restarts") or 0) > 0
        )
        for item in evidence
    )
    if has_k8s_unready:
        return True, "corroborated_downstream_readiness"

    # Criterion 3: Corroborated error logs or HTTP 5xx from a downstream dependency service in same namespace
    has_downstream_error = any(
        isinstance(item, dict)
        and item.get("type") in ("log", "telemetry_log")
        and str(item.get("service") or item.get("service_name") or "").strip().lower() not in ("", "frontend")
        and (
            str(item.get("severity") or item.get("level") or "").strip().lower() in ("error", "fatal", "critical")
            or (isinstance(item.get("http_status"), int) and 500 <= item["http_status"] <= 599)
            or (isinstance(item.get("status"), int) and 500 <= item["status"] <= 599)
        )
        for item in evidence
    )
    if has_downstream_error:
        return True, "corroborated_downstream_logs"

    # Non-frontend services without genuine error-level log and without K8s readiness failure fail closed
    if service and service != "frontend":
        return False, "isolated_telemetry_warning (no genuine backend error-level evidence)"

    # Criterion 4: Caller/Frontend candidates.
    # Count distinct source error records within the burst window.
    # Normal CPU/memory metric samples are NOT counted as outage evidence.
    # Duplicate copies of the same source record count as 1 evidence item.
    log_items = [
        item for item in evidence
        if isinstance(item, dict) and item.get("type") in ("log", "telemetry_log")
    ]
    if not log_items:
        return False, "isolated_telemetry_warning (0 logs)"

    # Check for genuine error-level evidence in frontend logs
    error_logs = [
        item for item in log_items
        if str(item.get("severity") or item.get("level") or "").strip().lower() in ("error", "fatal", "critical")
        or (isinstance(item.get("http_status"), int) and 500 <= item["http_status"] <= 599)
        or (isinstance(item.get("status"), int) and 500 <= item["status"] <= 599)
    ]

    # Frontend WARNING bursts alone (e.g. repeated DeadlineExceeded logs for adservice)
    # must NOT qualify as persistent outages without downstream corroboration.
    if not error_logs:
        return False, "isolated_telemetry_warning (frontend warning burst requires downstream corroboration)"

    latest_time = _event_timestamp(incident.get("latest_event_at"))
    if latest_time is None:
        times = [_event_timestamp(item.get("timestamp")) for item in error_logs if _event_timestamp(item.get("timestamp")) is not None]
        latest_time = max(times) if times else None

    if latest_time is None:
        burst_start = None
    else:
        burst_start = latest_time - timedelta(seconds=burst_seconds)

    # Distinct error logs by record ID or unique content
    distinct_burst_ids = set()
    distinct_burst_messages = set()
    for item in error_logs:
        t = _event_timestamp(item.get("timestamp"))
        if burst_start is not None and t is not None and t < burst_start:
            continue
        lid = item.get("log_id") or item.get("source_record_id") or item.get("id")
        if lid is not None:
            distinct_burst_ids.add(lid)
        else:
            msg = str(item.get("message") or "").strip()
            if msg:
                distinct_burst_messages.add(msg)

    distinct_count = len(distinct_burst_ids) if distinct_burst_ids else len(distinct_burst_messages)
    if distinct_count >= min_logs:
        return True, f"burst_threshold_met ({distinct_count}/{min_logs} logs in {burst_seconds}s)"

    return False, f"isolated_telemetry_warning ({distinct_count}/{min_logs} logs in {burst_seconds}s)"





def correlate_metrics(metrics, service, namespace, pod_names, timestamp_after, timestamp_before):

    if not service or service.lower() == "unknown" or not namespace:

        return []



    matched = []

    for metric in metrics:

        timestamp = _event_timestamp(metric.get("timestamp"))

        if timestamp is None or not (timestamp_after <= timestamp <= timestamp_before):

            continue

        if metric.get("service_name") != service or metric.get("namespace") != namespace:

            continue

        metric_pod = metric.get("pod_name")

        if pod_names and metric_pod not in pod_names:

            continue

        if metric.get("cpu_usage") is None and metric.get("memory_usage") is None:

            continue



        values = []

        if metric.get("cpu_usage") is not None:

            values.append(f"CPU {metric['cpu_usage']} millicores")

        if metric.get("memory_usage") is not None:

            values.append(f"memory {metric['memory_usage']} bytes")

        matched.append({

            "id": metric.get("id"),

            "metric_id": metric.get("id"),

            "timestamp": timestamp.isoformat(),

            "service_name": service,

            "pod_name": metric_pod,

            "namespace": namespace,

            "cpu_usage": metric.get("cpu_usage"),

            "memory_usage": metric.get("memory_usage"),

            "label": "CPU / memory sample",

            "value": " · ".join(values),

            "trend": "sampled",

            "level": "info",

            "message": "Observed " + " and ".join(values),

            "time": timestamp.strftime("%H:%M:%S"),

            "evidence_role": "shared_context",

        })



    return sorted(

        matched,

        key=lambda item: (item["timestamp"], item["id"] or 0),

        reverse=True,

    )





def correlate_cart_dependency_logs(service, namespace, candidate_logs, available_logs,

                                   window_start, window_end,

                                   *, skew_seconds=DEPENDENCY_CORRELATION_SKEW_SECONDS):

    """Return fresh, same-namespace technical failures from known dependencies."""

    related_services = set({

        "frontend": _FRONTEND_DEPENDENCIES,

        "cartservice": {"redis-cart"},

        "redis-cart": {"cartservice"},

        "checkoutservice": {"paymentservice", "cartservice", "shippingservice", "emailservice", "currencyservice", "productcatalogservice"},

    }.get(service, set()))

    if not related_services or not namespace:

        return []

    if any(

        not isinstance(log.get("namespace"), str) or not log["namespace"].strip()

        for log in candidate_logs

    ):

        return []



    if service in {"frontend", "checkoutservice"}:

        candidate_text = " ".join(

            str(log.get("message") or "").lower() for log in candidate_logs

        )

        aliases = {

            "cartservice": ("cartservice", "cart service", "cart api", "cart request"),

            "redis-cart": ("redis-cart", "redis", "cart storage"),

            "productcatalogservice": ("productcatalogservice", "product catalog"),

            "checkoutservice": ("checkoutservice", "checkout service", "checkout"),

            "paymentservice": ("paymentservice", "payment service", "payment"),

            "shippingservice": ("shippingservice", "shipping service", "shipping"),

            "currencyservice": ("currencyservice", "currency service", "currency"),

            "recommendationservice": ("recommendationservice", "recommendation service", "recommendation"),

            "emailservice": ("emailservice", "email service", "email"),

        }

        named_dependencies = {

            name for name, terms in aliases.items()

            if any(term in candidate_text for term in terms)

        }

        if named_dependencies:

            related_services &= named_dependencies



    candidate_times = [

        _event_timestamp(log.get("timestamp")) for log in candidate_logs

    ]

    candidate_times = [timestamp for timestamp in candidate_times if timestamp]

    if not candidate_times:

        return []

    lower = max(

        window_start,

        min(candidate_times) - timedelta(seconds=skew_seconds),

    )

    upper = min(

        window_end,

        max(candidate_times) + timedelta(seconds=skew_seconds),

    )



    correlated = []

    seen_ids = {log.get("id") for log in candidate_logs}

    for log in available_logs:

        source = str(log.get("service_name") or "").lower()

        timestamp = _event_timestamp(log.get("timestamp"))

        message = str(log.get("message") or "").lower()

        if (

            source not in related_services

            or log.get("namespace") != namespace

            or timestamp is None

            or not (lower <= timestamp <= upper)

            or not any(

                abs((timestamp - candidate_time).total_seconds()) <= skew_seconds

                for candidate_time in candidate_times

            )

            or (window_start > timestamp or timestamp > window_end)

            or log.get("id") in seen_ids

            or str(log.get("severity") or "").lower() in ("info", "debug", "trace")

            or not any(term in message for term in _DEPENDENCY_FAILURE_TERMS)

        ):

            continue

        correlated.append(log)

        if log.get("id") is not None:

            seen_ids.add(log["id"])



    return sorted(

        correlated,

        key=lambda log: (

            _event_timestamp(log.get("timestamp")), _id_sort_key(log)

        ),

        reverse=True,

    )





def build_incidents():

    now = datetime.now(timezone.utc)

    minutes = incident_window_minutes()

    window_start = now - timedelta(minutes=minutes)

    logs = []

    seen_ids = set()

    for log in fetch_logs(

        timestamp_after=window_start,

        timestamp_before=now,

        per_service_limit=500,

        include_log_data=True,

    ):

        if log["id"] not in seen_ids:

            seen_ids.add(log["id"])

            logs.append(log)



    candidates = {}

    status_cache = {}



    for log in logs:

        if not _matches_incident_terms(log):

            continue



        timestamp = _event_timestamp(log.get("timestamp"))

        # Missing/invalid timestamps cannot establish freshness, so fail closed.

        if timestamp is None or not (window_start <= timestamp <= now):

            continue



        service = log["service_name"]

        namespace = log.get("namespace") or "default"

        dependency = None

        if service == "frontend" and _is_technical_failure(log):

            if namespace not in status_cache:

                try:

                    status_cache[namespace] = fetch_service_status(

                        namespace, window_start, now

                    )

                except Exception:

                    # The additive migration may not yet be applied. Existing

                    # log-based detection remains available without this signal.

                    status_cache[namespace] = []

            dependency = correlate_unready_dependency(

                log, status_cache[namespace], namespace

            )

        candidates.setdefault((namespace, service, dependency), []).append(log)



    # Correlate verified intentional failure-injection experiment outages if target service has 0 ready replicas

    candidates_meta = {}

    try:

        from backend.failure_injection import FailureInjectionManager

        fim = FailureInjectionManager(enabled=True)

        recent_runs = []

        active_status = fim.status()

        active_run = active_status.get("active")

        if isinstance(active_run, dict) and active_run.get("fault_activated"):

            recent_runs.append(active_run)

        latest_run = active_status.get("latest_run")

        if isinstance(latest_run, dict) and latest_run.get("fault_activated"):

            recent_runs.append(latest_run)

        for hist_run in fim.history()[:5]:

            if isinstance(hist_run, dict) and hist_run.get("fault_activated"):

                recent_runs.append(hist_run)

    except Exception:

        recent_runs = []



    for run in recent_runs:

        target_service = run.get("target_service")

        if not target_service:

            continue

        fault_time = _event_timestamp(run.get("fault_activated_at"))

        ended_time = _event_timestamp(run.get("ended_at") or run.get("duration_completed")) or now

        if fault_time is None or not (window_start <= ended_time and fault_time <= now):

            continue



        already_covered = any(

            (cand_service == target_service or cand_dep == target_service)

            for (cand_ns, cand_service, cand_dep) in candidates.keys()

        )

        if already_covered:

            continue



        ns = run.get("namespace") or "default"

        if ns not in status_cache:

            try:

                status_cache[ns] = fetch_service_status(ns, window_start, now)

            except Exception:

                status_cache[ns] = []



        unready_target_statuses = [

            st for st in status_cache.get(ns, [])

            if st.get("service_name") == target_service

            and _event_timestamp(st.get("timestamp")) is not None

            and (fault_time - timedelta(seconds=60) <= _event_timestamp(st["timestamp"]) <= ended_time + timedelta(seconds=60))

            and (st.get("desired_replicas", 0) == 0 or st.get("ready_replicas", 0) < st.get("desired_replicas", 0))

        ]

        if unready_target_statuses:

            cand_key = (ns, target_service, None)

            candidates.setdefault(cand_key, [])

            candidates_meta[cand_key] = {

                "fault_time": fault_time,

                "ended_time": ended_time,

                "run_id": run.get("run_id"),

                "scenario": run.get("scenario"),

                "statuses": unready_target_statuses,

            }



    # Consolidate compatible generic caller errors into active co-temporal specific dependency candidates

    _consolidate_caller_candidates(candidates, candidates_meta, window_start, now)



    incidents = []



    for (namespace, service, state_dependency), evidence_logs in sorted(

        candidates.items(), key=lambda item: (item[0][0], item[0][1], item[0][2] or "")

    ):

        if evidence_logs:

            evidence_logs.sort(

                key=lambda item: (

                    _event_timestamp(item.get("timestamp")), _id_sort_key(item)

                ),

                reverse=True,

            )

            latest = _select_latest_log(evidence_logs)

            first_log = min(

                evidence_logs,

                key=lambda item: (

                    _event_timestamp(item.get("timestamp")), _id_sort_key(item)

                ),

            )

            first_timestamp = _event_timestamp(first_log["timestamp"])

            latest_timestamp = _event_timestamp(latest["timestamp"])

            started_at = first_timestamp.isoformat()

        else:

            exp_meta = candidates_meta.get((namespace, service, state_dependency), {})

            fault_time = exp_meta.get("fault_time", window_start)

            ended_time = exp_meta.get("ended_time", now)

            first_timestamp = fault_time

            latest_timestamp = ended_time

            started_at = fault_time.isoformat()

            first_log = {"message": f"{service} unavailable"}

            latest = {"timestamp": ended_time.isoformat(), "service_name": service}



        related_logs = correlate_cart_dependency_logs(

            service,

            namespace,

            evidence_logs,

            logs,

            window_start,

            now,

        )

        related_ids = {log.get("id") for log in related_logs}



        evidence = []

        if not evidence_logs:

            exp_meta = candidates_meta.get((namespace, service, state_dependency), {})

            for state in exp_meta.get("statuses", [])[:5]:

                state_time = _event_timestamp(state["timestamp"]) or first_timestamp

                evidence.append({

                    "type": "kubernetes_state",

                    "timestamp": state_time.isoformat(),

                    "time": state_time.strftime("%H:%M:%S"),

                    "service": service,

                    "namespace": namespace,

                    "deployment_name": state.get("deployment_name") or service,

                    "desired_replicas": state.get("desired_replicas", 0),

                    "ready_replicas": state.get("ready_replicas", 0),

                    "severity": "error",

                    "message": (

                        f"Deployment readiness sample: {state.get('ready_replicas', 0)} of "

                        f"{state.get('desired_replicas', 0)} desired replicas ready."

                    ),

                    "support_reason": "Read-only Kubernetes Deployment status during independently verified fault injection.",

                    "evidence_role": "dependency_failure",

                })

        evidence_logs_for_analysis = evidence_logs[:10] + related_logs[:10]

        for log in evidence_logs_for_analysis:

            event_time = _event_timestamp(log["timestamp"])

            message = redact_sensitive_data(log["message"]).strip()

            structured_http = _structured_http_fields(log)

            if structured_http["status"] is not None:

                message = f"{message} (HTTP response status {structured_http['status']})"

            if structured_http["error"]:

                message = f"{message}: {structured_http['error']}"

            is_related = log.get("id") in related_ids

            log_evidence = {

                "type": "log",

                "log_id": log["id"],

                "timestamp": event_time.isoformat(),

                "service": log["service_name"],

                "namespace": log.get("namespace") or "default",

                "pod_name": log.get("pod_name"),

                "severity": str(log["severity"] or "info").lower(),

                "time": event_time.strftime("%H:%M:%S"),

                "message": message,

                "support_reason": (

                    f"Fresh technical failure from {log['service_name']} in the same namespace and within {DEPENDENCY_CORRELATION_SKEW_SECONDS} seconds of the caller event."

                    if is_related else (

                        f"Structured HTTP {structured_http['status']} response recorded by the source service."

                        if structured_http["status"] is not None

                        and 500 <= structured_http["status"] <= 599

                        else evidence_support_reason(message)

                    )

                ),

            }

            if structured_http["status"] is not None:

                log_evidence["http_status"] = structured_http["status"]

            if structured_http["path"] and re.fullmatch(

                r"/product/[^/]+", structured_http["path"]

            ):

                log_evidence["request_path"] = "/product/{id}"

            if structured_http["error"] is not None:

                log_evidence["error_details"] = structured_http["error"]

            if is_related:

                log_evidence["correlation_type"] = "same_namespace_temporal_dependency"

            if service == "frontend" and (state_dependency or related_ids):

                log_evidence["evidence_role"] = "dependency_failure" if is_related else "shared_context"

            elif service != "frontend":

                log_evidence["evidence_role"] = "shared_context" if is_related else "dependency_failure"

            else:

                log_evidence["evidence_role"] = "dependency_failure"

            evidence.append(log_evidence)



        if service == "frontend" and state_dependency:

            relevant_statuses = [

                item for item in status_cache.get(namespace, [])

                if item.get("service_name") == state_dependency

                and item.get("namespace") == namespace

                and _event_timestamp(item.get("timestamp")) is not None

                and any(

                    abs((_event_timestamp(item["timestamp"]) - _event_timestamp(log["timestamp"])).total_seconds())

                    <= DEPENDENCY_CORRELATION_SKEW_SECONDS

                    for log in evidence_logs

                )

                and (

                    item.get("desired_replicas", 0) == 0

                    or item.get("ready_replicas", 0) < item.get("desired_replicas", 0)

                )

            ]

            if relevant_statuses:

                state = max(relevant_statuses, key=lambda item: _event_timestamp(item["timestamp"]))

                state_time = _event_timestamp(state["timestamp"])

                evidence.append({

                    "type": "kubernetes_state", "timestamp": state_time.isoformat(),

                    "time": state_time.strftime("%H:%M:%S"),

                    "service": state_dependency, "namespace": namespace,

                    "deployment_name": state.get("deployment_name") or state.get("service_name") or state_dependency,

                    "desired_replicas": state.get("desired_replicas", 0),

                    "ready_replicas": state.get("ready_replicas", 0),

                    "severity": "error", "message": (

                        f"Deployment readiness sample: {state.get('ready_replicas', 0)} of "

                        f"{state.get('desired_replicas', 0)} desired replicas ready."

                    ),

                    "support_reason": "Read-only Kubernetes Deployment status in the same namespace, sampled within the configured dependency correlation tolerance of a fresh technical Frontend error.",

                    "evidence_role": "dependency_failure",

                })



        # ERROR logs are not automatically critical. Reserve critical for an

        # explicit CRITICAL/FATAL severity emitted by the source.

        severity = (

            "critical"

            if any(

                str(log.get("severity") or "").strip().lower()

                in {"critical", "fatal"}

                for log in evidence_logs

            )

            else "warning"

        )



        rca_result = analyze_root_cause(service, evidence)

        # The rule engine's cross-service frontend rule currently understands

        # Cart/Redis only. Preserve that path; for other dependencies, attribute

        # only when exactly one allowed service has fresh technical evidence.

        if service == "frontend":

            dependency_services = {

                str(log.get("service_name") or "").lower() for log in related_logs

            }

            if state_dependency:

                dependency_services.add(state_dependency)

            dep_aliases = {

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

            for dep, terms in dep_aliases.items():

                if any(any(re.search(r"\b" + re.escape(t) + r"\b", str(l.get("message") or "").lower()) for t in terms) for l in evidence_logs):

                    dependency_services.add(dep)

            if len(dependency_services) > 1:

                deps_str = ", ".join(sorted(dependency_services))

                rca_result.update({

                    "root_cause": f"Frontend request failure; underlying cause undetermined (affected dependencies: {deps_str})",

                    "failure_type": "unclassified",

                    "suspected_service": None,

                    "causal_chain": [

                        f"Error evidence was detected in {service}.",

                        f"Multiple dependency services ({deps_str}) reported fresh technical failures in the correlation window.",

                        "The available logs do not establish which dependency caused the frontend request failure.",

                    ],

                    "explanation": f"Multiple dependency failures ({deps_str}) are temporally corroborated, but the available evidence does not establish which one caused the frontend request failure.",

                    "recommended_action": "Compare request-level traces and dependency logs before assigning a root cause.",

                })

            elif state_dependency and len(dependency_services) == 1:

                rca_result.update({

                    "root_cause": (

                        "Possible Product Catalog service unavailability affecting frontend requests"

                        if state_dependency == "productcatalogservice"

                        else f"Possible {state_dependency} availability failure affecting frontend requests"

                    ),

                    "failure_type": (

                        "product_catalog_dependency_failure"

                        if state_dependency == "productcatalogservice"

                        else f"{state_dependency}_dependency_failure"

                    ),

                    "suspected_service": state_dependency,

                    "causal_chain": [

                        "A fresh technical request failure was detected in frontend.",

                        f"A same-namespace Kubernetes readiness sample showed {state_dependency} below its desired replica count within {DEPENDENCY_CORRELATION_SKEW_SECONDS} seconds.",

                        "This supports a suspected dependency availability issue; it does not prove sole causation or recovery.",

                    ],

                    "explanation": f"Frontend technical failure evidence coincides with a Kubernetes readiness sample showing {state_dependency} below its desired replica count. This is a supported hypothesis, not proof of sole cause.",

                    "recommended_action": f"Inspect {state_dependency} deployment events and verify the user request succeeds after readiness recovers.",

                })

            elif len(dependency_services) == 1 and (rca_result.get("suspected_service") is None or rca_result.get("suspected_service") == next(iter(dependency_services))):

                dependency = next(iter(dependency_services))

                if dependency not in {"cartservice", "redis-cart"}:

                    rca_result.update({

                        "root_cause": f"Possible {dependency} dependency failure affecting frontend requests",

                        "failure_type": f"{dependency}_dependency_failure",

                        "suspected_service": dependency,

                        "causal_chain": [

                            f"Error evidence was detected in {service}.",

                            "The frontend emitted request errors.",

                            f"A fresh technical failure was independently logged by {dependency} in the same namespace and within {DEPENDENCY_CORRELATION_SKEW_SECONDS} seconds.",

                            "The dependency attribution is suspected and recovery remains unverified.",

                        ],

                        "explanation": f"Frontend request errors are temporally corroborated by a technical failure from {dependency}; this supports a suspected dependency issue but does not prove it was the sole cause.",

                        "recommended_action": f"Inspect {dependency} readiness, endpoints, and the source log IDs shown with this incident; then verify frontend recovery.",

                    })

        pod_names = {

            log.get("pod_name") for log in evidence_logs if log.get("pod_name")

        }

        metric_start = first_timestamp - timedelta(seconds=60)

        metric_end = min(now, latest_timestamp + timedelta(seconds=60))

        matched_metrics = correlate_metrics(

            fetch_incident_metrics(service, namespace, metric_start, metric_end),

            service,

            namespace,

            pod_names,

            metric_start,

            metric_end,

        )

        related_metric_services = {

            str(log["service_name"]).lower() for log in related_logs

        }

        related_messages = " ".join(

            str(log.get("message") or "").lower() for log in related_logs

        )

        if related_metric_services and any(

            token in related_messages for token in ("redis", "cart storage")

        ):

            related_metric_services.update({"cartservice", "redis-cart"})

        for dependency in sorted(related_metric_services):

            dependency_logs = [

                log for log in related_logs if log["service_name"] == dependency

            ]

            dependency_pods = {

                log.get("pod_name") for log in dependency_logs if log.get("pod_name")

            }

            dependency_times = [

                _event_timestamp(log.get("timestamp")) for log in dependency_logs

            ]

            dependency_times = [timestamp for timestamp in dependency_times if timestamp]

            if not dependency_times:

                dependency_times = [

                    _event_timestamp(log.get("timestamp")) for log in related_logs

                ]

                dependency_times = [timestamp for timestamp in dependency_times if timestamp]

            if not dependency_times:

                continue

            dependency_start = max(

                window_start,

                min(dependency_times) - timedelta(seconds=120),

            )

            dependency_end = min(

                now,

                max(dependency_times) + timedelta(seconds=120),

            )

            matched_metrics.extend(correlate_metrics(

                fetch_incident_metrics(

                    dependency, namespace, dependency_start, dependency_end

                ),

                dependency,

                namespace,

                dependency_pods,

                dependency_start,

                dependency_end,

            ))

        matched_metrics.sort(

            key=lambda item: (item["timestamp"], item["id"] or 0),

            reverse=True,

        )

        metric_evidence = [

            {

                "type": "metric",

                "metric_id": metric["metric_id"],

                "timestamp": metric["timestamp"],

                "time": metric["time"],

                "service": metric["service_name"],

                "namespace": metric["namespace"],

                "pod_name": metric["pod_name"],

                "cpu_usage": metric["cpu_usage"],

                "memory_usage": metric["memory_usage"],

                "message": metric["message"],

                "support_reason": "Correlated by service, namespace, pod identity, and event-time window.",

            }

            for metric in matched_metrics

        ]

        evidence.extend(metric_evidence)

        trust_score, trust_factors, trust_status = calculate_evidence_trust(

            service,

            rca_result.get("failure_type", "unclassified"),

            evidence,

            matched_metrics,

            namespace=namespace,

            now=now,

        )

        limitations = incident_limitations(

            service,

            rca_result.get("failure_type", "unclassified"),

            evidence,

            matched_metrics,

            rca_result.get("analysis_method", "rules_only"),

        )

        timeline = [

            {

                "time": item["time"],

                "timestamp": item["timestamp"],

                "log_id": item.get("log_id"),

                "metric_id": item.get("metric_id"),

                "service": item["service"],

                "event": item["message"],

                "kind": (

                    "metric"

                    if item["type"] == "metric"

                    else (

                        "critical"

                        if item["severity"] in ("critical", "error", "fatal")

                        else "warning"

                    )

                ),

            }

            for item in evidence

        ]

        timeline.sort(key=lambda item: item["timestamp"])



        # Determine recovery state supporting both infrastructure-level and application-level recovery
        target_dep = rca_result.get("suspected_service") or state_dependency
        exp_meta = candidates_meta.get((namespace, service, state_dependency), {})
        fault_time = exp_meta.get("fault_time")

        rec_result = evaluate_incident_recovery(
            caller_service=service,
            target_dep=target_dep,
            namespace=namespace,
            candidate_evidence=evidence,
            status_samples=status_cache.get(namespace, []),
            telemetry_logs=logs,
            first_failure_time=first_timestamp,
            latest_failure_time=latest_timestamp,
            fault_time=fault_time,
        )

        recovery_state = rec_result.get("recovery_state", "not_verified")
        recovery_details = rec_result.get("recovery_details", "")



        worker = get_llm_worker()
        cand_in_flight = worker.is_candidate_in_flight(service, namespace, rca_result.get("suspected_service"))

        final_ai_explanation = None
        final_analysis_method = "rules_only"
        final_ai_status = "pending" if cand_in_flight else None

        # Stage 4: Dynamic Evidence-Based Confidence Scoring across complete multi-modal evidence
        conf_res = calculate_rca_confidence(
            caller_service=service,
            suspected_component=target_dep,
            evidence_logs=evidence_logs,
            k8s_readiness_samples=status_cache.get(namespace, []),
            metrics=matched_metrics,
            now=now,
        )
        final_confidence = conf_res.score
        conf_factors = [f.to_dict() for f in conf_res.factors]
        conf_breakdown = conf_res.breakdown.to_dict()
        rca_result["confidence"] = final_confidence
        rca_result["confidence_factors"] = conf_factors
        rca_result["confidence_breakdown"] = conf_breakdown

        incidents.append(

            {

                "incident_id": _incident_identity(

                    service, namespace, first_log, first_timestamp

                ),

                "severity": severity,

                "status": "suspected",

                "affected_service": service,

                "namespace": namespace,

                "latest_event_at": latest_timestamp.isoformat(),

                "root_cause": rca_result["root_cause"],

                "failure_type": rca_result.get("failure_type", "unclassified"),

                "suspected_service": rca_result.get("suspected_service"),

                "affected_component": rca_result.get("suspected_service"),

                "confidence": final_confidence,

                "confidence_factors": conf_factors,

                "confidence_breakdown": conf_breakdown,

                "started_at": started_at,

                "causal_chain": rca_result["causal_chain"],

                "explanation": redact_sensitive_data(rca_result["explanation"]),

                "ai_explanation": final_ai_explanation,

                "llm_explanation": final_ai_explanation,

                "analysis_method": final_analysis_method,

                "ai_explanation_status": final_ai_status,

                "trust_score": trust_score,

                "trust_factors": trust_factors,

                "trust_status": trust_status,

                "trust_explanation": (

                    "Evidence quality is sufficient under the documented threshold; this score is not a probability that the suspected cause is correct."

                    if trust_status == "sufficient" else

                    "Evidence quality is insufficient under the documented threshold; missing telemetry does not imply service health."

                ),

                "investigation_limitations": limitations,

                "recovery_state": recovery_state,

                "recovery_details": recovery_details,

                "recommended_action": redact_sensitive_data(rca_result["recommended_action"]),

                "evidence": evidence,

                "metrics": matched_metrics,

                "timeline": timeline,

            }

        )

        cand_item = incidents[-1]
        eligible, gating_reason = is_persistent_incident_eligible(cand_item)
        cand_item["is_persistent_eligible"] = eligible
        cand_item["gating_reason"] = gating_reason



    return sorted(

        incidents,

        key=lambda item: (item["latest_event_at"], item["incident_id"]),

        reverse=True,

    )





def _failure_injection_enabled():

    return (

        os.getenv("LIGHTRCA_ENABLE_FAILURE_INJECTION", "").lower() == "true"

        and app.state.failure_injection_loopback_verified is True

    )





failure_injection_manager = FailureInjectionManager(

    incident_reader=build_incidents, enabled=_failure_injection_enabled

)





incident_lifecycle_service = IncidentLifecycleService(

    run_lookup=lambda run_id: failure_injection_manager.run_status(run_id)

)

failure_injection_manager._incident_lifecycle_service = incident_lifecycle_service

app.state.incident_persistence_status = {

    "enabled": False, "status": "disabled", "last_attempt_at": None,

    "last_success_at": None, "last_error": None, "last_result": None,

}





def _is_genuine_explanation_complete(item: dict) -> bool:
    """Return True only if the incident has a genuinely completed LLM explanation with valid metadata."""
    if not isinstance(item, dict):
        return False
    exp = item.get("ai_explanation")
    status = item.get("ai_explanation_status")
    method = item.get("analysis_method")
    has_valid_text = bool(exp and str(exp).strip() not in ("null", "None", "") and len(str(exp).strip()) >= 15)
    return has_valid_text and status == "completed" and method == "rules+ollama"


def _reconcile_incident_candidates():

    """Explicit scheduler entry point; candidate GET requests remain read-only."""

    incident_lifecycle_service.verify_schema()

    candidates = build_incidents()

    persistent_candidates = [
        c for c in candidates if c.get("is_persistent_eligible", True)
    ]

    reconcile_result = incident_lifecycle_service.reconcile_candidates(persistent_candidates)

    # Asynchronously enqueue newly reconciled or eligible active incidents for genuine LLM explanation
    try:
        worker = get_llm_worker(incident_service=incident_lifecycle_service)
        persisted_rows = reconcile_result.get("incidents", [])

        for row in persisted_rows:
            if not isinstance(row, dict):
                continue
            inc_id = row.get("incident_id")
            if not inc_id or row.get("status") not in ("detected", "investigating"):
                continue
            if _is_genuine_explanation_complete(row):
                continue
            if worker.is_in_flight(inc_id) or worker.is_completed_or_failed(inc_id, row.get("version", 1)):
                continue

            cand = next(
                (
                    c for c in persistent_candidates
                    if c.get("affected_service") == row.get("affected_service")
                    and c.get("namespace") == row.get("namespace")
                    and (c.get("suspected_service") or c.get("affected_component")) == row.get("affected_component")
                ),
                None,
            )

            cand_ftype = cand.get("failure_type") if cand else None
            if not cand_ftype or cand_ftype == "unclassified":
                comp = str(row.get("affected_component") or "").lower()
                if comp == "cartservice":
                    cand_ftype = "cart_service_failure"
                elif comp == "productcatalogservice":
                    cand_ftype = "product_catalog_dependency_failure"
                elif comp == "paymentservice":
                    cand_ftype = "payment_failure"
                elif comp == "checkoutservice":
                    cand_ftype = "checkout_failure"
                elif comp == "recommendationservice":
                    cand_ftype = "recommendation_failure"
                else:
                    cand_ftype = "unclassified"

            worker.enqueue({
                "incident_id": inc_id,
                "version": row.get("version", 1),
                "affected_service": row.get("affected_service"),
                "suspected_service": row.get("affected_component"),
                "namespace": row.get("namespace"),
                "root_cause_hypothesis": row.get("root_cause_hypothesis"),
                "explanation": row.get("explanation"),
                "confidence": row.get("confidence"),
                "trust_score": row.get("trust_score"),
                "trust_status": row.get("trust_status"),
                "failure_type": cand_ftype,
                "evidence": cand.get("evidence", []) if cand else [],
                "metrics": cand.get("metrics", []) if cand else [],
            })

        # Backlog check for active persistent incidents awaiting LLM explanation
        active_listing = incident_lifecycle_service.list_incidents(status="active", limit=5)
        for act_inc in (active_listing.get("items") or active_listing.get("incidents", [])):
            act_id = act_inc.get("incident_id")
            if not act_id or act_inc.get("status") not in ("detected", "investigating"):
                continue
            if _is_genuine_explanation_complete(act_inc):
                continue
            if worker.is_in_flight(act_id) or worker.is_completed_or_failed(act_id, act_inc.get("version", 1)):
                continue

            try:
                ev_items = incident_lifecycle_service.get_evidence(act_id)
                evidence_snapshot = [
                    {
                        "type": "kubernetes_state" if e.get("source_kind") == "service_status" or (e.get("snapshot") or {}).get("type") == "kubernetes_state" else str(e.get("source_kind", "log")).replace("telemetry_", ""),
                        "service": (e.get("snapshot") or {}).get("service") or e.get("service_name"),
                        "message": (e.get("snapshot") or {}).get("message"),
                        "severity": (e.get("snapshot") or {}).get("severity"),
                        "support_reason": (e.get("snapshot") or {}).get("support_reason"),
                        "ready_replicas": (e.get("snapshot") or {}).get("ready_replicas"),
                        "desired_replicas": (e.get("snapshot") or {}).get("desired_replicas"),
                    }
                    for e in (ev_items or [])
                ]
            except Exception:
                evidence_snapshot = []

            comp = str(act_inc.get("affected_component") or "").lower()
            if comp == "cartservice":
                ftype = "cart_service_failure"
            elif comp == "productcatalogservice":
                ftype = "product_catalog_dependency_failure"
            elif comp == "paymentservice":
                ftype = "payment_failure"
            elif comp == "checkoutservice":
                ftype = "checkout_failure"
            elif comp == "recommendationservice":
                ftype = "recommendation_failure"
            else:
                ftype = "unclassified"

            worker.enqueue({
                "incident_id": act_id,
                "version": act_inc.get("version", 1),
                "affected_service": act_inc.get("affected_service"),
                "suspected_service": act_inc.get("affected_component"),
                "namespace": act_inc.get("namespace"),
                "root_cause_hypothesis": act_inc.get("root_cause_hypothesis"),
                "explanation": act_inc.get("explanation"),
                "confidence": act_inc.get("confidence"),
                "trust_score": act_inc.get("trust_score"),
                "trust_status": act_inc.get("trust_status"),
                "failure_type": ftype,
                "evidence": evidence_snapshot,
                "metrics": [],
            })
    except Exception as exc:
        logger.warning("Background LLM explanation enqueuing skipped: %s", exc)

    return reconcile_result





def _operator_auth_config():

    try:

        config = operator_auth_service.config()

        operator_auth_service.require_enabled(config)

        return config

    except OperatorAuthConfigurationError as exc:

        raise HTTPException(status_code=503, detail="Operator authentication is disabled or misconfigured.") from exc





def _require_operator_browser_origin(request: Request, config):

    forwarded_headers = {"forwarded", "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto"}

    forwarded = any(header in request.headers for header in forwarded_headers)

    valid = validate_browser_origin(

        origin=request.headers.get("origin"), scheme=request.url.scheme,

        host=request.headers.get("host", ""), forwarded=forwarded,

        allowed_origins=config.allowed_origins,

    )

    peer = request.client.host if request.client else ""

    try:

        local_peer = ipaddress.ip_address(peer).is_loopback

    except ValueError:

        local_peer = peer.lower() == "localhost"

    if not valid or not local_peer:

        raise HTTPException(status_code=403, detail="A direct HTTPS request from an allowed operator origin is required.")





def _require_operator_session(request: Request, *, permission: str, csrf: bool = False):

    config = _operator_auth_config()

    raw_session_id = request.cookies.get(SESSION_COOKIE_NAME)

    if not raw_session_id:

        raise HTTPException(status_code=401, detail="An authenticated operator session is required.")

    try:

        session = operator_auth_service.validate_session(raw_session_id)

    except OperatorAuthStoreUnavailable as exc:

        raise HTTPException(status_code=503, detail="Operator authentication storage is unavailable.") from exc

    except OperatorAuthConfigurationError as exc:

        raise HTTPException(status_code=503, detail="Operator authentication is disabled or misconfigured.") from exc

    if session is None:

        raise HTTPException(status_code=401, detail="An authenticated operator session is required.")

    if permission not in session.permissions:

        raise HTTPException(status_code=403, detail="The operator session lacks the required permission.")

    if csrf:

        _require_operator_browser_origin(request, config)

        if not operator_auth_service.verify_csrf(session, request.headers.get("x-csrf-token")):

            raise HTTPException(status_code=403, detail="A valid session-bound CSRF token is required.")

    return session





def _require_incident_read_access(request: Request):

    """Preserve current read-only APIs while auth is off; gate investigations when enabled."""

    try:

        config = operator_auth_service.config()

    except OperatorAuthConfigurationError as exc:

        raise HTTPException(status_code=503, detail="Operator authentication is disabled or misconfigured.") from exc

    if config.enabled:

        client_host = request.client.host if request.client else ""

        try:

            is_loopback = ipaddress.ip_address(client_host).is_loopback

        except ValueError:

            is_loopback = client_host.lower() == "localhost"

        if is_loopback and request.headers.get("origin") is None and request.url.path == "/incidents":

            return None

        return _require_operator_session(request, permission="incident:read")

    return None





@app.post("/auth/login")

def operator_login(request: Request, response: Response, payload: dict = Body(...)):

    config = _operator_auth_config()

    _require_operator_browser_origin(request, config)

    if set(payload) != {"password"} or not isinstance(payload.get("password"), str):

        raise HTTPException(status_code=422, detail="Only a password string is accepted.")

    try:

        session_id, csrf_token, session = operator_auth_service.login(

            payload["password"], bucket_key="single-operator",

            old_session_id=request.cookies.get(SESSION_COOKIE_NAME),

        )

    except InvalidCredentials as exc:

        raise HTTPException(status_code=401, detail="Invalid operator credentials.") from exc

    except LoginRateLimited as exc:

        raise HTTPException(status_code=429, detail="Login attempts are temporarily rate limited.") from exc

    except (OperatorAuthConfigurationError, OperatorAuthStoreUnavailable) as exc:

        raise HTTPException(status_code=503, detail="Operator authentication is unavailable.") from exc

    response.set_cookie(

        key=SESSION_COOKIE_NAME, value=session_id, max_age=config.absolute_seconds,

        path="/", secure=True, httponly=True, samesite="strict",

    )

    response.headers["Cache-Control"] = "no-store"

    return {

        "authenticated": True, "operator_id": session.operator_id,

        "permissions": sorted(session.permissions), "csrf_token": csrf_token,

        "idle_expires_at": session.idle_expires_at.isoformat(),

        "absolute_expires_at": session.absolute_expires_at.isoformat(),

    }





@app.get("/auth/session")

def operator_session_status(request: Request, response: Response):

    config = _operator_auth_config()

    raw_session_id = request.cookies.get(SESSION_COOKIE_NAME)

    response.headers["Cache-Control"] = "no-store"

    if not raw_session_id:

        return {"authenticated": False}

    _require_operator_browser_origin(request, config)

    try:

        session = operator_auth_service.validate_session(raw_session_id)

        if session is None:

            response.delete_cookie(

                key=SESSION_COOKIE_NAME, path="/", secure=True,

                httponly=True, samesite="strict",

            )

            return {"authenticated": False}

        csrf_token = operator_auth_service.issue_csrf_token(session)

    except OperatorAuthStoreUnavailable as exc:

        raise HTTPException(status_code=503, detail="Operator authentication storage is unavailable.") from exc

    return {

        "authenticated": True, "operator_id": session.operator_id,

        "permissions": sorted(session.permissions), "csrf_token": csrf_token,

        "idle_expires_at": session.idle_expires_at.isoformat(),

        "absolute_expires_at": session.absolute_expires_at.isoformat(),

    }





@app.post("/auth/logout")

def operator_logout(request: Request, response: Response):

    session = _require_operator_session(request, permission="incident:read", csrf=True)

    try:

        operator_auth_service.logout(session)

    except OperatorAuthStoreUnavailable as exc:

        raise HTTPException(status_code=503, detail="Operator authentication storage is unavailable.") from exc

    response.delete_cookie(

        key=SESSION_COOKIE_NAME, path="/", secure=True,

        httponly=True, samesite="strict",

    )

    response.headers["Cache-Control"] = "no-store"

    return {"authenticated": False}





def _incident_service_call(operation):

    try:

        return operation()

    except IncidentNotFound as exc:

        raise HTTPException(status_code=404, detail=str(exc)) from exc

    except (IncidentConflict, InvalidTransition) as exc:

        raise HTTPException(status_code=409, detail=str(exc)) from exc

    except ValueError as exc:

        raise HTTPException(status_code=422, detail=str(exc)) from exc

    except IncidentSchemaUnavailable as exc:

        raise HTTPException(status_code=503, detail="Incident persistence schema is unavailable.") from exc

    except (IncidentLifecycleError, RunLookupUnavailable) as exc:

        raise HTTPException(status_code=503, detail="Incident lifecycle operation is unavailable.") from exc

    except Exception as exc:

        # Do not disclose connection strings, SQL parameters, or provider diagnostics.

        raise HTTPException(status_code=503, detail="Incident persistence is unavailable.") from exc





def _require_local_injection_request(request: Request, *, mutation: bool = False):

    """Reject remote clients and untrusted browser origins; CORS is not auth."""

    forwarded_headers = {"forwarded", "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto"}

    if any(header in request.headers for header in forwarded_headers):

        raise HTTPException(status_code=403, detail="Failure Injection Center cannot be used through a forwarding proxy or tunnel.")

    client_host = request.client.host if request.client else ""

    try:

        loopback_client = ipaddress.ip_address(client_host).is_loopback

    except ValueError:

        loopback_client = client_host.lower() == "localhost"

    request_host = urlsplit(f"//{request.headers.get('host', '')}").hostname

    local_host = request_host in {"localhost", "127.0.0.1", "::1"}

    origin = request.headers.get("origin")

    origin_allowed = origin in _FAILURE_INJECTION_ORIGINS

    if not loopback_client or not local_host:

        raise HTTPException(status_code=403, detail="Failure Injection Center is restricted to loopback access.")

    if (mutation or origin is not None) and request.url.scheme.lower() != "https":

        raise HTTPException(status_code=403, detail="Failure Injection Center requires direct HTTPS.")

    if (mutation and not origin_allowed) or (origin is not None and not origin_allowed):

        raise HTTPException(status_code=403, detail="Untrusted or missing browser Origin.")





def _injection_call(operation):

    try:

        return operation()

    except InjectionError as error:

        raise HTTPException(status_code=error.status_code, detail=str(error)) from error





@app.get("/")

def root():

    return {"status": "running", "service": "LightRCA Backend"}





@app.get("/health")

def health():

    return {"status": "healthy"}





@app.get("/failure-injection/readiness")

def get_failure_injection_readiness(request: Request):

    _require_local_injection_request(request)

    return failure_injection_manager.readiness_report()





@app.get("/failure-injection/status")

def get_failure_injection_status(request: Request):

    _require_local_injection_request(request)

    return failure_injection_manager.status()





@app.get("/failure-injection/status/{run_id}")

def get_failure_injection_run_status(run_id: str, request: Request):

    _require_local_injection_request(request)

    result = failure_injection_manager.run_status(run_id)

    if result is None:

        raise HTTPException(status_code=404, detail="Failure experiment run not found")

    return result





@app.get("/failure-injection/history")

def get_failure_injection_history(request: Request):

    _require_local_injection_request(request)

    return {"runs": failure_injection_manager.history()}





@app.post("/failure-injection/reconcile")

def reconcile_failure_injection(request: Request, payload: dict = Body(...)):

    _require_local_injection_request(request, mutation=True)

    _require_operator_session(request, permission="failure-injection:run", csrf=True)

    if set(payload) != {"run_id", "confirmation"}:

        raise HTTPException(

            status_code=422,

            detail="Only run_id and the exact RECONCILE <run_id> confirmation are accepted.",

        )

    return _injection_call(lambda: failure_injection_manager.reconcile_stale_coordination(

        payload["run_id"], payload["confirmation"],

    ))





@app.post("/failure-injection/confirm")

def confirm_failure_injection(request: Request, payload: dict = Body(...)):

    _require_local_injection_request(request, mutation=True)

    _require_operator_session(request, permission="failure-injection:run", csrf=True)

    if set(payload) != {"scenario", "duration_seconds"}:

        raise HTTPException(status_code=422, detail="Only scenario and duration_seconds are accepted.")

    confirmation = _injection_call(lambda: failure_injection_manager.issue_confirmation(

        payload["scenario"], payload["duration_seconds"]

    ))

    return confirmation





@app.post("/failure-injection/start", status_code=202)

def start_failure_injection(request: Request, payload: dict = Body(...)):

    _require_local_injection_request(request, mutation=True)

    _require_operator_session(request, permission="failure-injection:run", csrf=True)

    if set(payload) != {"scenario", "duration_seconds", "confirmation_token"}:

        raise HTTPException(status_code=422, detail="Only the allowlisted scenario, duration_seconds, and confirmation_token are accepted.")

    return _injection_call(lambda: failure_injection_manager.start(

        payload["scenario"], payload["duration_seconds"], payload["confirmation_token"]

    ))





@app.get("/telemetry/logs")

def get_logs(keyword: str = None, limit: int = 50):

    return fetch_logs(keyword=keyword, limit=limit)





@app.get("/telemetry/metrics")

def get_metrics():

    conn = get_connection()

    cursor = conn.cursor()

    try:

        cursor.execute(

            """

            SELECT id, timestamp, service_name, pod_name, namespace,

                   cpu_usage, memory_usage

            FROM telemetry_metrics

            ORDER BY id DESC

            LIMIT 50

            """

        )

        return [

            {

                "id": row[0],

                "timestamp": row[1],

                "service_name": row[2],

                "pod_name": row[3],

                "namespace": row[4],

                "cpu_usage": row[5],

                "memory_usage": row[6],

            }

            for row in cursor.fetchall()

        ]

    finally:

        cursor.close()

        conn.close()





@app.get("/incidents/search", dependencies=[Depends(_require_incident_read_access)])

def search_incident(keyword: str = Query(...)):

    return fetch_logs(keyword=keyword, limit=100)





@app.get("/incidents", dependencies=[Depends(_require_incident_read_access)])

def get_incidents(

    status: str | None = None,

    service: str | None = None,

    namespace: str | None = None,

    since: str | None = None,

    limit: int = Query(50, ge=1, le=100),

    cursor: str | None = None,

    view: str | None = None,

):

    # Keep this as the stable, ephemeral integer-candidate API. Persisted UUID

    # history is served separately so enabling storage cannot alter this shape.

    if any(value is not None for value in (status, service, namespace, since, cursor)) or limit != 50:

        raise HTTPException(

            status_code=400,

            detail="Candidate lists do not support history filters; use GET /incident-history.",

        )

    if view not in (None, "current_candidates"):

        raise HTTPException(status_code=400, detail="Unsupported incident view.")

    return build_incidents()





@app.get("/incident-history", dependencies=[Depends(_require_incident_read_access)])

def get_incident_history(

    status: str | None = None,

    service: str | None = None,

    namespace: str | None = None,

    since: str | None = None,

    limit: int = Query(50, ge=1, le=100),

    cursor: str | None = None,

):

    """Return durable UUID incidents; never fall back to live candidates."""

    _require_persistent_incidents_enabled()

    selected_status = "active" if status is None else ("all" if status in ("all", "") else status)

    return _incident_service_call(lambda: incident_lifecycle_service.list_incidents(

        status=selected_status, service=service, namespace=namespace,

        since=since, limit=limit, cursor_token=cursor,

    ))





@app.get("/incidents/candidates", dependencies=[Depends(_require_incident_read_access)])

def get_current_incident_candidates():

    return build_incidents()





@app.get("/incidents/persistence-status")

def get_incident_persistence_status():

    state = dict(getattr(app.state, "incident_persistence_status", {}))

    state["enabled"] = _incident_persistence_enabled()

    if not state["enabled"]:

        state["status"] = "disabled"

    return state





@app.get("/incidents/{incident_id:int}", dependencies=[Depends(_require_incident_read_access)])

def get_incident(incident_id: int):

    for incident in build_incidents():

        if incident["incident_id"] == incident_id:

            return incident

    raise HTTPException(status_code=404, detail="Incident candidate not found")





@app.get("/incidents/{incident_id:int}/rca", dependencies=[Depends(_require_incident_read_access)])

def get_incident_rca(incident_id: int):

    incident = get_incident(incident_id)

    return {

        "root_cause": incident["root_cause"],

        "confidence": incident["confidence"],

        "confidence_factors": incident.get("confidence_factors", []),

        "confidence_breakdown": incident.get("confidence_breakdown", {}),

        "causal_chain": incident["causal_chain"],

        "explanation": incident["explanation"],

        "ai_explanation": incident.get("ai_explanation"),

        "llm_explanation": incident.get("ai_explanation"),

        "analysis_method": incident.get("analysis_method", "rules_only"),

        "ai_explanation_status": incident.get("ai_explanation_status"),

        "ai_explanation_generated_at": incident.get("ai_explanation_generated_at"),

        "failure_type": incident.get("failure_type", "unclassified"),

        "suspected_service": incident.get("suspected_service"),

        "trust_score": incident.get("trust_score"),

        "trust_factors": incident.get("trust_factors", []),

        "trust_status": incident.get("trust_status", "unavailable"),

        "trust_explanation": incident.get("trust_explanation", "Evidence quality was not calculated for this response."),

        "investigation_limitations": incident.get("investigation_limitations", []),

        "recovery_state": incident.get("recovery_state", "not_verified"),

        "recommended_action": incident["recommended_action"],

        "metrics": incident["metrics"],

        "timeline": incident["timeline"],

    }





@app.get("/incidents/{incident_id:int}/evidence", dependencies=[Depends(_require_incident_read_access)])

def get_incident_evidence(incident_id: int):

    incident = get_incident(incident_id)

    return {"evidence": incident["evidence"]}





def _require_persistent_incidents_enabled():

    if not _incident_persistence_enabled():

        raise HTTPException(status_code=503, detail="Persistent incident lifecycle is disabled.")





@app.get("/incidents/{incident_uuid:uuid}", dependencies=[Depends(_require_incident_read_access)])

def get_persisted_incident(incident_uuid: UUID):

    _require_persistent_incidents_enabled()

    result = _incident_service_call(lambda: incident_lifecycle_service.get_incident(incident_uuid))

    if result is None:

        raise HTTPException(status_code=404, detail="Incident not found")

    worker = get_llm_worker()
    if worker.is_in_flight(incident_uuid) and not result.get("ai_explanation"):
        result["ai_explanation_status"] = "pending"

    return result





@app.get("/incidents/{incident_uuid:uuid}/history", dependencies=[Depends(_require_incident_read_access)])

def get_persisted_incident_history(incident_uuid: UUID):

    _require_persistent_incidents_enabled()

    return {"events": _incident_service_call(lambda: incident_lifecycle_service.get_history(incident_uuid))}





@app.get("/incidents/{incident_uuid:uuid}/evidence", dependencies=[Depends(_require_incident_read_access)])

def get_persisted_incident_evidence(incident_uuid: UUID):

    _require_persistent_incidents_enabled()

    return {"evidence": _incident_service_call(lambda: incident_lifecycle_service.get_evidence(incident_uuid))}





@app.patch("/incidents/{incident_uuid:uuid}")

def patch_persisted_incident(

    incident_uuid: UUID,

    request: Request,

    payload: dict = Body(...),

    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),

):

    _require_persistent_incidents_enabled()

    operator = _require_operator_session(request, permission="incident:write", csrf=True)

    if not idempotency_key or len(idempotency_key) < 16:

        raise HTTPException(status_code=422, detail="A 16-character Idempotency-Key is required.")

    allowed = {"status", "expected_version", "resolution_kind", "resolution_reason"}

    if set(payload) - allowed or not {"status", "expected_version"}.issubset(payload):

        raise HTTPException(status_code=422, detail="Only status, expected_version, and resolution fields are accepted.")

    return _incident_service_call(lambda: incident_lifecycle_service.transition_status(

        incident_uuid, payload["status"], expected_version=payload["expected_version"],

        actor=operator.operator_id, idempotency_key=idempotency_key,

        resolution_kind=payload.get("resolution_kind"),

        resolution_reason=payload.get("resolution_reason"),

    ))





@app.get("/incidents/{incident_uuid:uuid}/failure-injection-runs", dependencies=[Depends(_require_incident_read_access)])

def get_incident_failure_runs(incident_uuid: UUID):

    _require_persistent_incidents_enabled()

    return {"runs": _incident_service_call(lambda: incident_lifecycle_service.list_failure_injection_runs(incident_uuid))}





@app.post("/incidents/{incident_uuid:uuid}/failure-injection-runs", status_code=201)

def post_incident_failure_run(

    incident_uuid: UUID,

    request: Request,

    payload: dict = Body(...),

    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),

):

    _require_persistent_incidents_enabled()

    operator = _require_operator_session(request, permission="incident:write", csrf=True)

    if not idempotency_key or len(idempotency_key) < 16:

        raise HTTPException(status_code=422, detail="A 16-character Idempotency-Key is required.")

    if set(payload) - {"run_id", "link_kind", "rationale"} or not {"run_id", "link_kind"}.issubset(payload):

        raise HTTPException(status_code=422, detail="Only run_id, link_kind, and rationale are accepted.")

    return _incident_service_call(lambda: incident_lifecycle_service.link_failure_injection_run(

        incident_uuid, payload["run_id"], link_kind=payload["link_kind"],

        linked_by=operator.operator_id, rationale=payload.get("rationale"),

    ))


@app.post("/incidents/{incident_uuid:uuid}/recovery-probe", status_code=200)

def post_incident_recovery_probe(

    incident_uuid: UUID,

    request: Request,

    payload: dict = Body(...),

    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),

):

    _require_persistent_incidents_enabled()

    operator = _require_operator_session(request, permission="incident:write", csrf=True)

    if not idempotency_key or len(idempotency_key) < 16:

        raise HTTPException(status_code=422, detail="A 16-character Idempotency-Key is required.")

    if not isinstance(payload, dict):

        raise HTTPException(status_code=422, detail="Payload must be a JSON object.")

    expected_version = payload.get("expected_version")

    if expected_version is None or type(expected_version) is not int:

        raise HTTPException(status_code=422, detail="expected_version is required and must be an integer.")

    probe_data = payload.get("probe") or {k: v for k, v in payload.items() if k != "expected_version"}

    now = datetime.now(timezone.utc)

    recent_logs = fetch_logs(

        timestamp_after=now - timedelta(minutes=15),

        timestamp_before=now,

        per_service_limit=200,

        include_log_data=True,

    )

    return _incident_service_call(lambda: incident_lifecycle_service.ingest_application_probe(

        incident_id=incident_uuid,

        probe_data=probe_data,

        expected_version=expected_version,

        actor=operator.operator_id,

        idempotency_key=idempotency_key,

        telemetry_logs=recent_logs,

    ))

