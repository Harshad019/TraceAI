# LightRCA final project audit

Audit date: 2026-11-08  
Scope: repository state and Codex execution environment. Host-only services and filesystem results are not asserted as verified.

## Status

**BLOCKED — USER ACTION REQUIRED.** The frontend build and automated suites recorded in `FINAL_TEST_REPORT.md` pass in the Codex execution environment. The actual Windows host cannot see the required TLS files, so backend/Vite HTTPS startup, database/Kubernetes integration, authentication workflow, and live incident demonstration are not currently verifiable. No service was started or stopped for this audit.

## Critical blockers

| Component / evidence | Finding and impact | Correction / verification | Dependency |
|---|---|---|---|
| Uvicorn HTTPS startup on actual host | User directly confirmed PEM creation and public-key fingerprints match. Node confirms the files exist. Python SSL and Uvicorn config load passed in Codex-associated runtimes, but the project venv resolved paths into packaged LocalCache; the actual host Uvicorn `PEM lib` failure remains unreproduced here. | Confirm the running command sets the two absolute paths from that same shell's `%LOCALAPPDATA%`, uses `backend.local_server`, and uses the intended `.venv` Python. Capture only sanitized interpreter/OpenSSL/path metadata and exception type/message from the actual host. Do not re-export or regenerate the pair. | None. |
| Database, Kubernetes and backend/frontend integration | Current host service state cannot be observed through the isolated command filesystem. Previous reports do not establish current host status. | Use the read-only readiness checker from the actual host after resolving the Uvicorn startup issue; verify actual telemetry, API evidence, UI rendering and recovery independently. | Existing PostgreSQL and Kubernetes environment required by architecture. |

## High-priority findings

| Component / file | Finding and impact | Correction / verification | Dependency |
|---|---|---|---|
| Readiness probe, `scripts/check_live_readiness.py` | It read root and frontend `.env` files and defaulted to plaintext HTTP, contrary to the HTTPS-only app and this project's secret-handling boundary. | Updated to use process variables only, disable python-dotenv, and use HTTPS localhost defaults. Targeted unit tests cover HTTPS probe URLs, mock/API mode status, and response validation. | None. |
| Startup docs, `README.md`, `LIVE_DEMO_RUNBOOK.md`, frontend README | Existing instructions included ordinary Uvicorn without TLS, HTTP API URLs, HTTP Origin examples, and frontend `.env` setup, which cannot start the current launcher safely. | Updated to document external process-scoped cert/key paths, dedicated HTTPS backend launcher, HTTPS Vite/API URLs, and `npm ci`. Host startup still needs the externally located key pair. | None. |
| Frontend Vite TLS config | `vite.config.js` refuses to serve without two absolute external PEM files, which is correct but exposes the current missing host files as a hard blocker. | Keep HTTPS-only; verify through host startup after recovery. No code or TLS weakening. | Existing trusted localhost certificate only. |
| Python optional transport test dependency | `httpx` is missing in the project venv; three backend tests are skipped in prior reported suite results. | Add only if approved/needed for HTTPX-based TestClient coverage; other backend tests pass. | Small Python dependency, not installed. |

## Medium-priority findings

| Component | Finding and impact | Correction / verification | Dependency |
|---|---|---|---|
| Incident lifecycle | Current candidates are reconstructed from a moving telemetry window; durable UUID history uses migrations 003/004 and DB persistence/auth settings. Historical candidate mode and persistent history are separate. | Apply the reviewed migrations only in the intended database, then verify persistence and restart behavior against a disposable DB before demo claims. Not performed here. | Existing PostgreSQL. |
| RCA | Active implementation is deterministic, signature/rule-based correlation; confidence is heuristic. Ollama is optional explanation-only. No LangGraph, distributed tracing, causal graph, Prometheus/Grafana/Loki/Tempo integration was found in active dependency/source paths. | Demonstrate only rule-based hypotheses and supplied evidence; label causality unconfirmed. | Observability/agent stack not needed for current code. |
| Telemetry | Kubernetes pod log polling reads a bounded tail and Metrics API samples every cycle; this is not lossless streaming. Missing metrics are unknown, not healthy. | For demo, confirm recent source-timestamped database rows and name collection gaps. | Existing Kubernetes + metrics API + PostgreSQL. |
| Failure injection | Guarded, disruptive scenarios exist; successful recovery/incident association is not proven unless executed and independently checked. | Keep explicit operator approval, preflight and recovery guard; do not run against shared workloads. | Existing cluster only. |

## Low-priority improvements and risks

- `frontend/LightRCA-frontend/package.json` uses `latest` ranges while the lockfile captures tested versions. `npm ci` follows the lockfile; package manifest drift can still change versions when refreshed. Pin versions in a separate dependency-maintenance change after compatibility review.
- Docker Compose and service Dockerfiles were reported empty in prior repository inspection; container deployment is unsupported by current documentation.
- Candidate selection/evidence is useful for an explainable demo but is not calibrated autonomous root-cause analysis. Avoid describing it as a multi-agent AI system.
- Failure injection can affect Online Boutique workloads. Do not demonstrate it without an isolated, healthy cluster and an explicit scenario approval.

## Missing or incomplete integrations

- No durable distributed trace source/query path or causal graph.
- No active Prometheus, Grafana, Loki, or Tempo integration.
- No LangGraph multi-agent workflow.
- Ollama is optional and does not determine the rule-based cause.
- Durable incident history/auth is implemented behind PostgreSQL migrations and settings, but host DB state and end-to-end operation are unverified.

See `FINAL_DEPENDENCY_REPORT.md`, `FINAL_TEST_REPORT.md`, `FINAL_DEMO_GUIDE.md`, and the detailed architecture history in `PROJECT_STABILIZATION_REPORT.md`.
