# LightRCA dependency and tooling report

Checked 2026-11-08 in the Codex execution environment. These version checks do not prove which tools the interactive Windows host can access; see `PROJECT_STABILIZATION_REPORT.md` for the filesystem namespace discrepancy.

## Runtime dependencies

| Tool/package | Observed version/state | Classification | Notes |
|---|---:|---|---|
| Python (project `.venv`) | 3.13.1 | Installed and usable for recorded tests | Host shell equivalence not established. |
| FastAPI / Starlette | 0.141.1 / 1.6.0 | Installed | Used by backend. |
| Uvicorn | 0.52.4 | Installed | HTTPS must be configured by `backend.local_server`. |
| psycopg | 3.3.6 | Installed | PostgreSQL connection library. No live DB verification here. |
| Kubernetes Python client | 36.0.3 | Installed | Collector uses Kubernetes API; live context not verified. |
| python-dotenv | 1.2.4 | Installed | Shared app config uses it; readiness probe now disables it and does not read `.env`. |
| pytest | 8.3.4 | Installed | Present in venv. |
| httpx | Missing | Useful for currently skipped FastAPI TestClient paths | Not installed; no install performed. |
| Node.js / npm | v24.18.0 / 11.16.0 | Installed | Codex execution environment. |
| React / React DOM | 19.3.0 / 19.3.0 | Installed from lock | `npm ci` is repeatable with current lock. |
| Vite / React plugin | 8.3.4 / 6.1.2 | Installed from lock | Production build previously passed. `latest` manifest ranges are a future drift risk. |
| Git | Available | Installed | Worktree preserved; no branch, commit, reset or cleanup actions performed. |
| OpenSSL | Host user reports 3.3.1; executable was present in Codex view | Host version not independently verified | Use host OpenSSL only after same-session file recovery; private key must never print. |
| Docker / kubectl | Commands were available in prior Codex checks; host/daemon/context not verified | Installed or exposed in Codex environment; operational status unknown | No cluster action performed. |
| PostgreSQL server, `psql`, `pg_ctl`, `initdb` | Not established/available on Codex PATH in prior checks | Host database status unknown | No database start, migration or write performed. |
| Helm, k3d/k3s | Not found in prior Codex PATH checks | Not required by current checked-in workflow | Docker Desktop Kubernetes is the documented target. |

## Architecture fit

| Technology | Assessment |
|---|---|
| PostgreSQL | Required by current telemetry persistence and optional incident history/session features. Existing host service and schema must be verified. |
| Kubernetes + Metrics API | Required for real telemetry collection from the documented Online Boutique deployment. |
| OpenTelemetry SDK/Collector | Not used by active collection path; collector reads Kubernetes pod logs and Metrics API directly. Not needed for current demo. |
| Prometheus/Grafana/Loki/Tempo | No active integration found; large stack install is not justified for this implementation. |
| LangGraph | Not used. RCA is deterministic rules, not an agent graph. |
| Ollama | Optional local explanation only; rules choose the root-cause hypothesis. No install/start performed. |
| metrics-server | Required only insofar as the cluster exposes the Kubernetes Metrics API used by the collector; host availability must be checked. |
| Chaos tooling | Not used. Existing guarded PowerShell scenarios mutate the documented deployment directly; keep them isolated and explicitly approved. |
| Docker Compose | Current Compose and service Dockerfiles were reported empty; container startup is not an available demonstrated path. |

No dependencies or tools were installed or upgraded. Avoid large infrastructure installs until the intended demonstration environment is confirmed.
