import json
import logging
import os
import re
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional

from security.redaction import redact_sensitive_data

logger = logging.getLogger(__name__)

OLLAMA_URL = os.getenv("OLLAMA_URL", "http://127.0.0.1:11434/api/generate")
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "llama3.2:3b")
DEFAULT_TIMEOUT_SECONDS = 60
DEFAULT_ASYNC_TIMEOUT_SECONDS = 90


def _get_timeout() -> int:
    try:
        val = int(os.getenv("OLLAMA_TIMEOUT_SECONDS", str(DEFAULT_TIMEOUT_SECONDS)))
        return val if val > 0 else DEFAULT_TIMEOUT_SECONDS
    except (ValueError, TypeError):
        return DEFAULT_TIMEOUT_SECONDS


def _execute_ollama_request(prompt: str, service_name: str, timeout_seconds: Optional[int] = None) -> Optional[str]:
    """Execute the HTTP request to the Ollama endpoint with error boundaries and redaction."""
    if timeout_seconds is None or timeout_seconds <= 0:
        timeout_seconds = _get_timeout()

    payload = {
        "model": OLLAMA_MODEL,
        "prompt": prompt,
        "stream": False,
        "options": {"temperature": 0.1, "num_predict": 280},
    }

    request = urllib.request.Request(
        OLLAMA_URL,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )

    safe_svc = re.sub(r"[^a-zA-Z0-9_\-]", "", redact_sensitive_data(str(service_name or "")))[:50]

    try:
        with urllib.request.urlopen(request, timeout=timeout_seconds) as response:
            status_code = getattr(response, "status", None) or getattr(response, "code", None)
            if status_code and status_code >= 400:
                logger.warning(
                    "Ollama provider HTTP error %s for service '%s' (model: %s)",
                    status_code,
                    safe_svc,
                    OLLAMA_MODEL,
                )
                return None
            result = json.loads(response.read().decode("utf-8"))
        text = result.get("response", "").strip()
        if not text:
            return None
        sanitized = redact_sensitive_data(text)[:3000]
        # Basic sanity validation:
        if len(sanitized) < 15:
            return None
        return sanitized
    except TimeoutError:
        logger.warning(
            "Ollama generation timed out after %s seconds for service '%s' (model: %s)",
            timeout_seconds,
            safe_svc,
            OLLAMA_MODEL,
        )
        return None
    except urllib.error.HTTPError as exc:
        logger.warning(
            "Ollama provider HTTP error %s for service '%s' (model: %s)",
            exc.code,
            safe_svc,
            OLLAMA_MODEL,
        )
        return None
    except urllib.error.URLError as exc:
        reason_type = type(exc.reason).__name__ if hasattr(exc, "reason") else type(exc).__name__
        logger.warning(
            "Ollama connection failure for service '%s' (%s)",
            safe_svc,
            reason_type,
        )
        return None
    except (json.JSONDecodeError, ValueError) as exc:
        logger.warning(
            "Ollama returned invalid response payload for service '%s' (%s)",
            safe_svc,
            type(exc).__name__,
        )
        return None
    except OSError as exc:
        logger.warning(
            "Ollama OS or network error for service '%s' (%s)",
            safe_svc,
            type(exc).__name__,
        )
        return None
    except Exception as exc:
        logger.warning(
            "Unexpected error during Ollama generation for service '%s' (%s)",
            safe_svc,
            type(exc).__name__,
        )
        return None


def generate_ai_explanation(service, evidence, rule_result, timeout_seconds: Optional[int] = None):
    """Generate an optional evidence-grounded explanation using local Ollama (legacy signature)."""
    safe_evidence = []

    for item in (evidence or [])[:10]:
        safe_evidence.append({
            "service": redact_sensitive_data(item.get("service", ""))[:100],
            "severity": redact_sensitive_data(item.get("severity", ""))[:30],
            "message": redact_sensitive_data(item.get("message", ""))[:500],
        })

    prompt = f"""
You assist with root cause analysis for microservices.

Affected service: {redact_sensitive_data(service)[:100]}
Rule-based suspected cause: {redact_sensitive_data(rule_result.get("root_cause", ""))[:500]}
Rule-based explanation: {redact_sensitive_data(rule_result.get("explanation", ""))[:1000]}
Evidence (JSON):
{json.dumps(safe_evidence, ensure_ascii=True)}

Use only the supplied evidence. Do not invent facts or claim causation
without proof. Treat the rule-based cause as a hypothesis.
Return a concise explanation containing:
1. Suspected cause
2. Supporting evidence
3. One recommended investigation step
4. A statement that the cause is not confirmed.

Do not repeat secrets, payment details, credentials, or personal data.
Return plain text, not JSON.
"""
    return _execute_ollama_request(prompt, service, timeout_seconds=timeout_seconds)


def generate_structured_ai_explanation(
    incident_data: Dict[str, Any],
    timeout_seconds: int = DEFAULT_ASYNC_TIMEOUT_SECONDS,
) -> Optional[str]:
    """
    Generate an auditable, evidence-grounded explanation from structured incident telemetry.
    Strictly adheres to LightRCA quality standards:
    - Explains why dependency is suspected
    - Connects actual evidence to hypothesis
    - Distinguishes observed facts from inferred conclusions
    - Mentions missing/conflicting evidence
    - Avoids claiming proven causation
    - Never modifies scores or presents trust as probability
    """
    service = incident_data.get("affected_service") or "unknown"
    suspected = incident_data.get("suspected_service") or incident_data.get("affected_component") or "unknown"
    failure_type = incident_data.get("failure_type") or "unclassified"
    hypothesis = incident_data.get("root_cause_hypothesis") or incident_data.get("root_cause") or "Under investigation"
    rule_explanation = incident_data.get("explanation") or ""
    confidence = incident_data.get("confidence")
    trust_score = incident_data.get("trust_score")
    evidence = incident_data.get("evidence") or []
    metrics = incident_data.get("metrics") or []

    conf_str = f"{int(confidence * 100)}%" if isinstance(confidence, (int, float)) else "Not assessed"
    trust_str = f"{trust_score}%" if isinstance(trust_score, int) else "Not assessed"

    # 1. Structure Logs (up to 8 failed/relevant logs)
    safe_logs = []
    for item in evidence:
        if isinstance(item, dict) and item.get("type", "log") == "log":
            safe_logs.append({
                "service": redact_sensitive_data(str(item.get("service") or ""))[:80],
                "severity": redact_sensitive_data(str(item.get("severity") or ""))[:20],
                "message": redact_sensitive_data(str(item.get("message") or ""))[:350],
            })
            if len(safe_logs) >= 8:
                break

    # 2. Structure Kubernetes State
    safe_k8s = []
    for item in evidence:
        if isinstance(item, dict) and item.get("type") in ("kubernetes_state", "service_status"):
            safe_k8s.append({
                "service": redact_sensitive_data(str(item.get("service") or ""))[:80],
                "ready_replicas": item.get("ready_replicas"),
                "desired_replicas": item.get("desired_replicas"),
                "support_reason": redact_sensitive_data(str(item.get("support_reason") or ""))[:200],
            })
            if len(safe_k8s) >= 4:
                break

    # 3. Structure Metrics
    safe_metrics = []
    all_metrics = list(metrics) + [e for e in evidence if isinstance(e, dict) and e.get("type") == "metric"]
    for item in all_metrics[:4]:
        safe_metrics.append({
            "service": redact_sensitive_data(str(item.get("service") or item.get("service_name") or ""))[:80],
            "cpu_usage": item.get("cpu_usage"),
            "memory_usage": item.get("memory_usage"),
            "support_reason": redact_sensitive_data(str(item.get("support_reason") or ""))[:150],
        })

    prompt = f"""You assist with root cause analysis for microservices in a Kubernetes cluster.

Structured Incident Telemetry:
- Affected Service: {redact_sensitive_data(service)[:80]}
- Suspected Dependency: {redact_sensitive_data(suspected)[:80]}
- Failure Type: {redact_sensitive_data(failure_type)[:80]}
- RCA Hypothesis: {redact_sensitive_data(hypothesis)[:300]}
- RCA Rule Heuristic Confidence: {conf_str} (Heuristic score based on rule corroboration, NOT a probability)
- Evidence Trust Score: {trust_str} (Data quality metric: recency, pod identity and signal diversity; NOT a probability)
- Rule Diagnostic Finding: {redact_sensitive_data(rule_explanation)[:600]}

Observed Kubernetes State Evidence:
{json.dumps(safe_k8s, ensure_ascii=True) if safe_k8s else "No direct pod/deployment readiness state changes recorded."}

Observed Error / Warning Log Signatures:
{json.dumps(safe_logs, ensure_ascii=True) if safe_logs else "No explicit error logs attached."}

Observed Correlated Metric Samples:
{json.dumps(safe_metrics, ensure_ascii=True) if safe_metrics else "No anomalous resource metric deviations observed."}

Instructions for Root Cause Narrative:
1. Explain why '{suspected}' is suspected based strictly on the observed telemetry above.
2. Connect the actual log signatures and Kubernetes readiness observations to the hypothesis.
3. Clearly distinguish observed facts (such as error codes, unready replicas) from inferred conclusions.
4. Mention any conflicting, partial, or missing evidence (e.g. if downstream internal logs are unavailable).
5. Explicitly state that the suspected cause is a hypothesis and causation is not definitively proven.
6. Under no circumstances invent logs, metrics, timestamps, or services not listed above.
7. Do not repeat secrets, tokens, passwords, or personal data.
8. Output a concise plain text explanation (3 to 5 paragraphs or bullet points). Do not wrap in JSON.
"""
    return _execute_ollama_request(prompt, service, timeout_seconds=timeout_seconds)
