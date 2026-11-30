# LightRCA local setup

For the repeatable, read-only readiness check and guarded live demo workflow, see [LIVE_DEMO_RUNBOOK.md](LIVE_DEMO_RUNBOOK.md).

LightRCA has a FastAPI backend, a Kubernetes telemetry collector, and a React/Vite frontend. Local setup requires a reachable PostgreSQL database with the `telemetry_logs` and `telemetry_metrics` tables. The additive SQL migrations in `migrations/` are not applied automatically; dependency attribution from Kubernetes readiness also requires `002_service_readiness_evidence.sql` to be applied by the database owner.

## Python services

Use Python and create an isolated environment from the repository root:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

Set required database settings in each service terminal's process environment; this avoids file-based secret handling and ensures the intended settings are explicit. Required settings are `DB_HOST`, `DB_NAME`, `DB_USER`, and `DB_PASSWORD`; `DB_PORT` is optional and defaults to `5432`. Do not print or share credential values. In PowerShell:

The supported backend launcher is HTTPS-only. It requires the existing trusted localhost certificate pair outside the repository. In a Windows PowerShell terminal, set the process-scoped paths and run:

```powershell
$env:LIGHTRCA_HTTPS_CERT_FILE = "$env:LOCALAPPDATA\LightRCA-HTTPS\localhost-cert.pem"
$env:LIGHTRCA_HTTPS_KEY_FILE = "$env:LOCALAPPDATA\LightRCA-HTTPS\localhost-key.pem"
$env:LIGHTRCA_ENABLE_FAILURE_INJECTION = "true"
$env:DB_HOST = "127.0.0.1"
$env:DB_PORT = "5432"
$env:DB_NAME = "rca_db"
$env:DB_USER = "your_database_user"
$env:DB_PASSWORD = "your_rotated_secret"
$env:INCIDENT_WINDOW_MINUTES = "15"
python -m backend.local_server
```

The user has now confirmed the certificate pair exists in the actual Windows session. Codex-launched Python can resolve LocalAppData into a package `LocalCache` namespace, so before launch run `scripts/diagnose_https_startup.py` in the same actual Windows terminal; it verifies that the paths resolve as configured and that Uvicorn initializes TLS. The diagnostic never prints key data or starts a server.

The collector also requires a usable Kubernetes kubeconfig and access to pod logs and the Kubernetes Metrics API. Install its dependencies with `python -m pip install -r collector/requirements.txt`, then run `python -m collector.main` from the repository root. Both services use the same database environment variables.

Collector scope defaults to namespace `default`, label key `app`, and the Online Boutique service values verified in the current cluster: `adservice`, `cartservice`, `checkoutservice`, `currencyservice`, `emailservice`, `frontend`, `loadgenerator`, `paymentservice`, `productcatalogservice`, `recommendationservice`, `redis-cart`, and `shippingservice`. Override `COLLECTOR_NAMESPACE`, `COLLECTOR_SERVICE_LABEL`, or `COLLECTOR_SERVICES` (a comma-separated allowlist) in the process environment when the deployment differs. Service names are taken from the selected pod label; pods without an allowed service label are skipped rather than guessed from pod names. Kubernetes permissions needed are `list` pods and `get` pods/log in the selected namespace, `list` deployments.apps for readiness snapshots, plus `list` pods in the `metrics.k8s.io` API group in that namespace. The collector reads metrics only for pods it selected for log collection.

On Windows CMD, launch the collector in its own terminal. Set its database variables in that process before running:

```cmd
set "DB_HOST=127.0.0.1"
set "DB_PORT=5432"
set "DB_NAME=rca_db"
set "DB_USER=your_database_user"
set "DB_PASSWORD=your_rotated_secret"
cd /d C:\path\to\rca-platform
.venv\Scripts\python.exe -m collector.main
```

Keep that terminal open while collecting. The collector reports each cycle's inserted record counts, reports sanitized failures, and retries after 30 seconds. Its log timestamps come from Kubernetes; metrics retain the Metrics API sample timestamp. Metrics without a valid sample timestamp are skipped rather than assigned the collector's current time.

Incident candidates use the `INCIDENT_WINDOW_MINUTES` environment setting (default `15`, positive integer). Only error logs with valid event timestamps inside that UTC window are considered; records with missing or invalid timestamps cannot establish freshness. Incident IDs are deterministic numeric fingerprints of namespace, service, the earliest qualifying event timestamp, and its normalized message; evidence `log_id` fields carry the source database IDs. `started_at` is the earliest qualifying event in the current window, not a guaranteed original onset. `active` means recent matching telemetry exists. Candidates disappear when evidence ages out; without persisted lifecycle state, that does not mean they were resolved. An ID can change if its original identifying evidence ages out while newer evidence continues.

Incident metric samples use the collector's existing CPU millicore and memory byte fields. Their timestamps are the sample timestamps supplied by the Kubernetes Metrics API; samples without valid timestamps are skipped. Correlation requires matching service and namespace, matching pod when incident logs provide pod identities, and a timestamp from the incident's first qualifying log through the present within the configured freshness window. Unknown mappings, missing timestamps, and empty results yield no metric sample; missing metrics do not imply healthy behavior.

## Frontend

The Vite server is HTTPS-only and reads TLS paths and Vite mode from its process environment (it does not load `.env` files). In a separate PowerShell terminal:

```powershell
$env:LIGHTRCA_HTTPS_CERT_FILE = "$env:LOCALAPPDATA\LightRCA-HTTPS\localhost-cert.pem"
$env:LIGHTRCA_HTTPS_KEY_FILE = "$env:LOCALAPPDATA\LightRCA-HTTPS\localhost-key.pem"
$env:VITE_USE_MOCK_DATA = "false"
$env:VITE_API_BASE_URL = "https://localhost:8000"
Set-Location .\frontend\LightRCA-frontend
npm ci
npm run dev
```

Open `https://localhost:5173`; the backend API is `https://localhost:8000`. The frontend defaults to labelled mock/demo data unless API mode is set explicitly. Do not use HTTP fallback. The certificate files must be present and trusted in the Windows host session before startup.

Docker deployment is not documented as supported: the current Compose file and service Dockerfiles are empty. PostgreSQL, Kubernetes, and Ollama must be configured separately; this setup guide does not start or provision them.

## Controlled Online Boutique failure scenarios

The optional PowerShell probe requires the existing `docker-desktop` context and the collector already running. From the repository root, invoke one scenario at a time:

```powershell
.\scripts\failure-scenarios\Invoke-OnlineBoutiqueFailure.ps1 -Scenario ProductCatalog
.\scripts\failure-scenarios\Invoke-OnlineBoutiqueFailure.ps1 -Scenario Cart
.\scripts\failure-scenarios\Invoke-OnlineBoutiqueFailure.ps1 -Scenario Checkout
.\scripts\failure-scenarios\Invoke-OnlineBoutiqueFailure.ps1 -Scenario Payment
.\scripts\failure-scenarios\Invoke-OnlineBoutiqueFailure.ps1 -Scenario FrontendNetwork
```

Each invocation requires the ProductCatalog deployment to be Ready, checks the selected target's current health and replica count, verifies a local `python -m collector.main` process, and requires typing `INJECT <Scenario>` before changing cluster state. ProductCatalog, Cart, Checkout, and Payment temporarily scale only the selected deployment to zero; FrontendNetwork temporarily applies a NetworkPolicy that excludes the current Product Catalog pod IPv4 addresses from frontend egress. The bounded fault window is 60–180 seconds (90 by default) so a running 30-second collector has time to sample; collection is not guaranteed until the resulting records are checked. Cart scales `cartservice` only; `redis-cart` remains running. A cart-dependent frontend request may fail while rendering a product page before the Add to Cart action, so this demonstrates CartService caller impact and does not by itself establish Redis failure. For a targeted Cart exercise, use Add to Cart/Open Cart during the window. FrontendNetwork refuses to run when an egress NetworkPolicy already exists; enforcement and service-NAT behavior still depend on the cluster CNI. Automatic recovery runs in `finally`; if the terminal is interrupted or recovery fails, run:

```powershell
.\scripts\failure-scenarios\Recover-OnlineBoutiqueFailure.ps1
```

These are disruptive tests of a single service/path and require explicit operator approval before execution. The repository does not contain the live Boutique manifests, and the CNI/network-policy behavior has not been verified here. The scripts are guarded and were not executed as part of this change. A missing dependency pod may yield caller-side logs and metrics rather than logs from the unavailable service; absent metrics are not evidence of health.

For a scenario, keep the collector, backend, and frontend running, trigger only that scenario, and exercise the related UI path during the bounded window: refresh/search products for ProductCatalog; use Add to Cart/Open Cart for Cart; submit the checkout form for Checkout or Payment; reload a product listing for FrontendNetwork. Wait for a collector cycle, inspect the incident and source evidence, then confirm the script reports recovery before starting another scenario. Scaling a workload to zero can affect its callers and may prevent that service from producing its own logs/metrics. The NetworkPolicy test may be unsupported by the active CNI and is limited to frontend egress to Product Catalog.

The incident `trust_score` is a transparent evidence-quality index, separate from RCA `confidence` and never generated by the LLM. It is not a calibrated probability or an estimate of root-cause correctness. The raw score is the sum of: technical-signature support (15 points when a supported technical signature appears); mean freshness (up to 20, averaging `max(0, 1 - age/window)` over distinct logs in the configured incident window); timestamp consistency (up to 15, the fraction of distinct logs with parseable timestamps inside that window); service/namespace identity (up to 20, the fraction of distinct logs with service, pod, and the incident namespace); source-service diversity (up to 10, scaled linearly up to two distinct service identities); distinct source events (up to 10, scaled linearly up to three distinct events); and telemetry completeness (10 when logs and at least one distinct, recent, namespace-matching metric sample are present). The final score is `round(clamp(raw score - conflict penalty, 0, 100))`; conflicting correlated dependency services incur a 15-point penalty. Logs deduplicate by source `log_id`, falling back to service, namespace, timestamp, and message; metrics deduplicate by `metric_id`, falling back to service, namespace, pod, timestamp, CPU, and memory. Duplicate rows therefore do not increase event or modality counts. Raw CPU/memory samples measure data completeness only because the system has no utilization baseline; they are not treated as proof of failure or health. Missing evidence contributes zero for its feature, and does not imply health. The API marks evidence `sufficient` only when at least two distinct logs have valid in-window timestamps, complete service/namespace/pod identity, and no conflicting correlated dependency services; otherwise it returns `insufficient`. RCA `confidence` remains a separate rule-engine heuristic. `recovery_state` remains `not_verified` until a live health check is actually connected to incident evaluation.
