# LightRCA live demo runbook

This runbook uses the existing services and guarded Online Boutique scenario script. The readiness command is read-only: HTTP GETs, Kubernetes list calls, and PostgreSQL `SELECT`s only. It does not start services or change cluster/database state.

## Before starting

Have Docker Desktop/Kubernetes and the Online Boutique workloads running in the existing `docker-desktop` context and `default` namespace. Start the PostgreSQL instance already used by this project and verify its schema is provisioned; the repository does not create the database or run migrations automatically. Readiness-based dependency attribution requires `migrations/002_service_readiness_evidence.sql`. This workflow does not read `.env` files; set the required database and Kubernetes values in each relevant process environment without displaying credentials. Before launching, verify the trusted certificate pair exists in the same Windows session at `%LOCALAPPDATA%\LightRCA-HTTPS\localhost-cert.pem` and `%LOCALAPPDATA%\LightRCA-HTTPS\localhost-key.pem`.

Use the existing Python environment and installed frontend dependencies. If either is missing, follow the setup instructions in [README.md](README.md); this workflow does not install packages automatically.

## Start the application

Open separate PowerShell terminals from the `rca-platform` root and run:

Use the dedicated HTTPS launcher. It binds to loopback and refuses to start if either TLS file is missing. Failure Injection is enabled only when explicitly set for the local demo:

```powershell
$env:LIGHTRCA_HTTPS_CERT_FILE = "$env:LOCALAPPDATA\LightRCA-HTTPS\localhost-cert.pem"
$env:LIGHTRCA_HTTPS_KEY_FILE = "$env:LOCALAPPDATA\LightRCA-HTTPS\localhost-key.pem"
$env:LIGHTRCA_ENABLE_FAILURE_INJECTION = 'true'
.\.venv\Scripts\python.exe -m backend.local_server
```

```powershell
.\.venv\Scripts\python.exe -m collector.main
```

```powershell
$env:LIGHTRCA_HTTPS_CERT_FILE = "$env:LOCALAPPDATA\LightRCA-HTTPS\localhost-cert.pem"
$env:LIGHTRCA_HTTPS_KEY_FILE = "$env:LOCALAPPDATA\LightRCA-HTTPS\localhost-key.pem"
$env:VITE_USE_MOCK_DATA = 'false'
$env:VITE_API_BASE_URL = 'https://localhost:8000'
Set-Location .\frontend\LightRCA-frontend
npm run dev
```

Keep all three terminals open. The collector retries every 30 seconds. Incident candidates use the configured `INCIDENT_WINDOW_MINUTES` (default 15); telemetry must have valid source timestamps inside that window. A collection cycle alone does not guarantee that the database received records.

In another terminal, check readiness from the project root:

```powershell
Set-Location C:\Users\Sneha\OneDrive\Desktop\microservices-demo\rca-platform
.\.venv\Scripts\python.exe .\scripts\check_live_readiness.py --namespace default
```

The checker does not load `.env`; set database/Kubernetes settings in this terminal. It disables python-dotenv for its own process and gets Vite mode/API URL from process-scoped `VITE_USE_MOCK_DATA` / `VITE_API_BASE_URL`. It prints per-component `READY`, `NOT READY`, or `BLOCKED` status, recent per-service row counts/latest timestamps, API status, and incident/RCA evidence metadata. It never prints log messages, database credentials, or full API payloads. Exit code `0` means all reported checks are ready; `1` means at least one component is not ready or blocked.

## Open both websites

Open `https://localhost:5173`. The frontend must be in API mode with `VITE_USE_MOCK_DATA=false` and `VITE_API_BASE_URL=https://localhost:8000`; the readiness check reports these settings without showing secrets. Vite reads process variables at startup and does not load `.env`; restart Vite after changing them.

Forward the existing Boutique frontend Service from another terminal:

```powershell
kubectl --context docker-desktop -n default port-forward svc/frontend 8080:80
```

Open `http://127.0.0.1:8080`. Stop the port-forward with Ctrl+C when done; it does not modify Kubernetes resources.

## Controlled scenario: Product Catalog

**Do not execute this step until the operator explicitly approves the ProductCatalog scenario.** The existing script then requires typing `INJECT ProductCatalog`, verifies the context, target deployment, collector process, and recovery state, and bounds the outage to 60–180 seconds (90 by default). It temporarily scales only `productcatalogservice` to zero and attempts automatic restoration in `finally`.

After approval, from the project root:

```powershell
.\scripts\failure-scenarios\Invoke-OnlineBoutiqueFailure.ps1 -Scenario ProductCatalog -DurationSeconds 90
```

Expected symptom: product listing/search or product-detail requests can fail or render incompletely while the dependency is unavailable. During the bounded window, reload a listing or search for a product. The collector runs on a 30-second cycle, so allow at least one cycle after the request and then inspect the dashboard and API evidence. Confirm source namespace/service identity and event timestamps, and check that logs/metrics are actually stored. A missing Product Catalog pod cannot provide its own live logs/metrics; caller-side technical failures can support a hypothesis but do not prove the dependency was the root cause. The API's evidence-quality score is not RCA confidence or a probability.

The script restores the original replica count automatically. Confirm the deployment becomes Ready before ending the demo or attempting another scenario. If interrupted or if its final recovery fails, inspect the saved recovery state and run the existing recovery script only after confirming the `docker-desktop` context:

```powershell
.\scripts\failure-scenarios\Recover-OnlineBoutiqueFailure.ps1
```

Do not run another scenario while recovery state exists or the workload is not Ready. Other guarded options are `Cart`, `Checkout`, `Payment`, and `FrontendNetwork`; each has a different caller path, and `FrontendNetwork` depends on CNI NetworkPolicy enforcement. Cart affects `cartservice` only, not `redis-cart`.

## Failure Injection Center (local demo only)

The dashboard includes a Failure Injection Center for ProductCatalog, Cart, and Checkout. It is disabled unless started through `python -m backend.local_server` with `LIGHTRCA_ENABLE_FAILURE_INJECTION=true`. The launcher fixes Uvicorn's bind to `127.0.0.1`; direct Uvicorn invocation cannot enable the feature. Open the dashboard from `https://localhost:5173`; existing client, Host, and Origin checks also remain. Do not expose this API through a LAN, reverse proxy, or tunnel.

The UI runs the existing read-only readiness checker, requires an explicit acknowledgement, obtains a 90-second single-use confirmation token, and rechecks readiness before invoking the fixed guarded PowerShell script. The only enabled scenarios target `productcatalogservice`, `cartservice`, or `checkoutservice`; the fault window is 60–180 seconds (90 by default). The runner records separate milestones for process launch, zero-ready fault activation, elapsed outage duration, and independently checked recovery. It records process exit code/timestamps and captures stdout, stderr, and milestone JSONL under `%LOCALAPPDATA%\LightRCA\runs\<run_id>`. A zero process exit alone is not evidence that a failure occurred. The original interactive prompt remains available to direct script operators; backend invocation uses a dedicated switch only after the API confirmation and all script preflight guards still run.

There is intentionally no cancel/terminate action after a scenario starts. Keep the backend and cluster available long enough for the runner's `finally` recovery. The UI separately reports runner outcome, actual replica recovery verification, and incident-candidate discovery. If recovery is not verified or a recovery-state file remains, do not start another test; inspect the saved state and use the guarded recovery script from the project root after confirming the recorded context and namespace. A browser disconnect does not request cancellation; the PowerShell runner is launched in its own Windows process group with redirected standard streams so it can continue the bounded timer and recovery path independently of the request handler.

Experiment status and history are stored atomically under `%LOCALAPPDATA%\LightRCA` and are shared across backend workers for the current Windows user. Captured per-run stdout, stderr, and milestone JSONL are in the `runs\<run_id>` subdirectory. History is limited to the latest 50 entries and is separate from PostgreSQL.

The cross-process coordination marker is stored at `%LOCALAPPDATA%\LightRCA\failure-injection-coordination.json` (or the per-user local state directory on non-Windows systems). It is created atomically before the runner launches, blocks other backend workers/processes, and survives backend restarts. A backend restart never clears it. Reconciliation also uses an OS-visible lock at `%LOCALAPPDATA%\LightRCA\failure-injection-reconciliation.lock`; that lock file is retained while Windows releases its byte lock automatically when the request process exits. Do not delete it. If the UI reports operator reconciliation, inspect only the marker's `run_id`, `scenario`, `target_service`, and `original_replicas` fields with:

```powershell
$coordination = Get-Content -Raw (Join-Path $env:LOCALAPPDATA 'LightRCA\failure-injection-coordination.json') | ConvertFrom-Json
$coordination | Select-Object run_id, scenario, target_service, original_replicas, phase
Test-Path (Join-Path $env:TEMP 'lightrca-online-boutique-failure-state.json')
```

Then check for a live scenario process using this read-only PowerShell query:

```powershell
Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -match 'Invoke-OnlineBoutiqueFailure\.ps1|Recover-OnlineBoutiqueFailure\.ps1' } | Select-Object ProcessId, Name, CommandLine
```

If CIM process inspection fails, the scenario process is present, or the recovery marker exists, do not clear coordination. If a recovery marker exists, review it and follow the guarded recovery procedure. Otherwise, use the matching fixed read-only command for the `target_service` recorded in the marker, and confirm all three values equal its `original_replicas` in context `docker-desktop`, namespace `default`:

```powershell
kubectl --context docker-desktop -n default get deployment productcatalogservice -o jsonpath='{.spec.replicas}{" "}{.status.readyReplicas}{" "}{.status.availableReplicas}{"`n"}'
kubectl --context docker-desktop -n default get deployment cartservice -o jsonpath='{.spec.replicas}{" "}{.status.readyReplicas}{" "}{.status.availableReplicas}{"`n"}'
kubectl --context docker-desktop -n default get deployment checkoutservice -o jsonpath='{.spec.replicas}{" "}{.status.readyReplicas}{" "}{.status.availableReplicas}{"`n"}'
```

Do not delete either state file manually. After the listed read-only checks succeed, use the explicit local reconciliation API from **Windows CMD**. It repeats the checks itself, including owner/runner PID checks, a read-only scan for any guarded scenario/recovery PowerShell process, absence of the `%TEMP%` recovery marker, and desired/Ready/available replica equality. It writes a reconciliation audit into the run status/history, keeps `fault_activated`/execution unverified, and only then releases the coordination marker. If any check is inconclusive, the marker remains.

```cmd
set RUN_ID=e0cabd50ed044ae8b82d10f71a0ad4e6
curl.exe -i -X POST "https://localhost:8000/failure-injection/reconcile" -H "Origin: https://localhost:5173" -H "Content-Type: application/json" --data-raw "{\"run_id\":\"%RUN_ID%\",\"confirmation\":\"RECONCILE %RUN_ID%\"}"
```

Use the exact run ID from the coordination record. A success response reports `coordination_released: true`, `execution_status: not_verified`, and `recovery_status: reconciled`; these mean the stale lock was released after current-state checks, not that the failure ran successfully. Re-readiness-check afterward and inspect `/failure-injection/status/<run_id>` and history. If the API returns an error, leave all state files intact and follow the stated blocker; do not retry while any process or recovery marker is present.

The readiness checker probes `https://localhost:5173/` by default (`--dashboard-url` overrides it) and `https://localhost:8000` for the API. It verifies TLS normally; it does not disable certificate validation. A successful API check does not establish that the Vite port is reachable.

## Common blockers and interpretation

- **PostgreSQL blocked/schema not ready:** check local database availability/configuration and provisioned schema using the project's approved setup. The probe performs no schema changes. It checks expected columns and deduplication indexes, including the service-readiness migration, when it can connect.
- **Kubernetes blocked:** ensure Docker Desktop Kubernetes is running and the intended kubeconfig/context is usable. The readiness probe only lists resources and reads the Metrics API.
- **Collector ready but no recent rows:** inspect the collector's sanitized cycle output, its namespace/service allowlist and RBAC, then allow a collection cycle. No rows means telemetry collection is unverified.
- **API/dashboard unavailable:** start the relevant process and inspect its own terminal output. `/health` alone is not sufficient; the readiness check also queries incidents, logs, and metrics.
- **No incident candidate:** verify recent timestamped error events exist inside the configured incident window. Do not inject a fault to troubleshoot without explicit approval.

Unit tests and a successful frontend build validate code paths only. A live end-to-end demonstration is verified only after real Kubernetes telemetry is stored, an incident and its evidence/RCA are returned by the running API, the dashboard displays them, and recovery is observed.
