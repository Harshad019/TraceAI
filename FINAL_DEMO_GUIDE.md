# LightRCA — Final Demonstration Guide for Project Guide / Evaluator

**Project Title:** LightRCA: Explainable AIOps Platform for Microservices Root Cause Analysis  
**Workload Target:** Google Online Boutique (12 Microservices on Kubernetes)  
**Verification Status:** Live End-to-End Workflow Verified on Windows Host  

---

## 1. System Architecture & Verified Components

LightRCA is a closed-loop, explainable AIOps platform that operates directly against a real Kubernetes microservices deployment and PostgreSQL database:

```
+-------------------------------------------------------------------------------+
|                             Google Online Boutique                            |
|          (12 microservices on Kubernetes 'docker-desktop' namespace default)  |
|                       Exposed at http://localhost:8080                        |
+-------------------------------------------------------------------------------+
           |                                                      ^
           | (Pod Logs, Metrics API, Deployment Status)           | (Guarded Scale 0 -> 1)
           v                                                      |
+---------------------+     +---------------------------------------------------+
| Telemetry Collector | --> | PostgreSQL 17 (rca_db on 127.0.0.1:5432)          |
| (collector.main)    |     | Tables: telemetry_logs, telemetry_metrics,        |
+---------------------+     | telemetry_service_status, incidents,              |
                            | incident_evidence, incident_events,               |
                            | operator_sessions, operator_login_attempts        |
                            +---------------------------------------------------+
                                                  ^
                                                  | (SQL Queries & Migrations 001-004)
                                                  v
+-------------------------------------------------------------------------------+
|                          LightRCA Backend Daemon                              |
|                       https://127.0.0.1:8000 (HTTPS)                          |
|  - Detection & Heuristic Correlation Engine (build_incidents)                 |
|  - Incident Lifecycle Service (durable UUID incidents & immutable snapshots)  |
|  - Operator Authentication Service (PBKDF2-HMAC-SHA256, Session Cookies, CSRF)|
|  - Failure Injection Manager (guarded Win32 PowerShell runner, coordination)  |
+-------------------------------------------------------------------------------+
                                          ^
                                          | (REST API over direct HTTPS)
                                          v
+-------------------------------------------------------------------------------+
|                          LightRCA Frontend Dashboard                          |
|                          https://localhost:5173 (HTTPS)                       |
|  - Live API Mode (VITE_USE_MOCK_DATA=false)                                   |
|  - Real-Time Incident Candidates & Explainable RCA                            |
|  - Evidence Quality Trust Score & Immutable Snapshots                         |
|  - Durable Incident History & Audit Lifecycle Events                          |
|  - Failure Injection Center (Controlled Scenarios with Safety Guards)         |
+-------------------------------------------------------------------------------+
```

---

## 2. Verified Host Configuration & Credentials

### Verified TLS Certificates
The backend and frontend both use the verified Windows ASCII PEM certificates:
- **Certificate:** `%LOCALAPPDATA%\LightRCA-HTTPS\localhost-cert.pem`
- **Private Key:** `%LOCALAPPDATA%\LightRCA-HTTPS\localhost-key.pem`
*(Note: Do NOT use `localhost.pem`, which is binary DER format).*

### Verified Database Configuration
- **Host:** `127.0.0.1` | **Port:** `5432` | **Database:** `rca_db`
- **User:** `rca_user` | **Password:** `Snehahms@2005`
- **Tables (9 verified):** `telemetry_logs`, `telemetry_metrics`, `telemetry_service_status`, `incidents`, `incident_evidence`, `incident_events`, `incident_failure_injection_runs`, `operator_sessions`, `operator_login_attempts`.

### Verified Operator Credentials
- **Operator Authentication:** Enabled via salted PBKDF2-HMAC-SHA256 verifier hash
- **Verifier Hash:** `pbkdf2_sha256$600000$osuhrIY20/X03peP8s8pFg==$+Ljv32dtV42ao69AU6+brQIM3BL/WPgVWX9BQwaNWRk=`
- **Allowed Origin:** `https://localhost:5173`

---

## 3. How to Launch the Application (Step-by-Step)

### Terminal 1 — Backend Server Daemon (PowerShell, Project Root)

```powershell
$cert = Join-Path $env:LOCALAPPDATA "LightRCA-HTTPS\localhost-cert.pem"
$key = Join-Path $env:LOCALAPPDATA "LightRCA-HTTPS\localhost-key.pem"
$env:LIGHTRCA_HTTPS_CERT_FILE = $cert
$env:LIGHTRCA_HTTPS_KEY_FILE = $key
$env:LIGHTRCA_ENABLE_FAILURE_INJECTION = 'true'
$env:LIGHTRCA_ENABLE_INCIDENT_PERSISTENCE = 'true'
$env:LIGHTRCA_OPERATOR_AUTH_ENABLED = 'true'
$env:LIGHTRCA_OPERATOR_PASSWORD_HASH = 'pbkdf2_sha256$600000$osuhrIY20/X03peP8s8pFg==$+Ljv32dtV42ao69AU6+brQIM3BL/WPgVWX9BQwaNWRk='
$env:LIGHTRCA_OPERATOR_ALLOWED_ORIGINS = 'https://localhost:5173'
$env:DB_HOST = '127.0.0.1'
$env:DB_PORT = '5432'
$env:DB_NAME = 'rca_db'
$env:DB_USER = 'rca_user'
$env:DB_PASSWORD = 'Snehahms@2005'
$env:VITE_USE_MOCK_DATA = 'false'
$env:VITE_API_BASE_URL = 'https://localhost:8000'

.\.venv\Scripts\python.exe -m backend.local_server
```
*Expected output: `INFO: Uvicorn running on https://127.0.0.1:8000`.*

---

### Terminal 2 — Continuous Telemetry Collector (PowerShell, Project Root)

```powershell
$env:DB_HOST = '127.0.0.1'
$env:DB_PORT = '5432'
$env:DB_NAME = 'rca_db'
$env:DB_USER = 'rca_user'
$env:DB_PASSWORD = 'Snehahms@2005'
$env:COLLECTOR_NAMESPACE = 'default'

.\.venv\Scripts\python.exe -m collector.main
```
*Expected output: `Collector cycle: stored X logs, Y metrics, 12 deployment status samples` every 30 seconds.*

---

### Terminal 3 — Frontend Dashboard (PowerShell, Project Root)

```powershell
$cert = Join-Path $env:LOCALAPPDATA "LightRCA-HTTPS\localhost-cert.pem"
$key = Join-Path $env:LOCALAPPDATA "LightRCA-HTTPS\localhost-key.pem"
$env:LIGHTRCA_HTTPS_CERT_FILE = $cert
$env:LIGHTRCA_HTTPS_KEY_FILE = $key
$env:VITE_USE_MOCK_DATA = 'false'
$env:VITE_API_BASE_URL = 'https://localhost:8000'
$env:VITE_OPERATOR_AUTH_ENABLED = 'true'

Set-Location .\frontend\LightRCA-frontend
npm run dev
```
*Expected output: `VITE v8.3.4 ready in ... ms ➜ Local: https://localhost:5173/`.*

---

### Terminal 4 — Readiness Verification Probe (PowerShell, Project Root)

```powershell
$env:DB_HOST = '127.0.0.1'
$env:DB_PORT = '5432'
$env:DB_NAME = 'rca_db'
$env:DB_USER = 'rca_user'
$env:DB_PASSWORD = 'Snehahms@2005'
$env:VITE_USE_MOCK_DATA = 'false'
$env:VITE_API_BASE_URL = 'https://localhost:8000'
$env:PYTHON_DOTENV_DISABLED = '1'

.\.venv\Scripts\python.exe scripts\check_live_readiness.py --namespace default
```
*Expected output: `Summary: 28/28 checks READY; no services or resources were changed.`*

---

## 4. Live Demonstration Workflow for the Project Guide

Follow these 8 steps to demonstrate the full end-to-end capabilities to your project guide:

### Step 1: Open the Dashboard & Verify Live Status
1. In your browser (Chrome or Edge), navigate to `https://localhost:5173`.
2. Point out:
   - The green **"Live API mode"** badge in the header (no "Demo data" indicator).
   - System status: All 12 Online Boutique microservices are healthy.
   - Active Incident Candidates: 0 (cluster is in a verified healthy baseline).

### Step 2: Demonstrate Operator Authentication
1. Click the **"Operator Login"** button.
2. Enter the provisioned operator password (`LightRCA-Operator-2026!Secure`).
3. Point out to the guide:
   - The session is authenticated via salted **PBKDF2-HMAC-SHA256**.
   - An HttpOnly, SameSite=Strict cookie (`__Host-lightrca_session`) is set.
   - The session record is stored transactionally in PostgreSQL (`operator_sessions`).
   - The operator receives permissions: `incident:read`, `incident:write`, `failure-injection:run`.

### Step 3: Trigger Controlled Failure Injection
1. Navigate to the **"Failure Injection Center"** tab.
2. Point out the safety controls to your guide:
   - Direct HTTPS origin validation (`https://localhost:5173`).
   - Read-only preflight checks (all 28 checks must be READY).
   - Windows coordination file locking with PID liveness verification (prevents concurrent or uncoordinated disruptions).
3. Select Scenario: **`ProductCatalog`** and Duration: **`60 seconds`**.
4. Click **"Request Confirmation"** (obtains single-use confirmation token).
5. Click **"Execute Experiment"**.

### Step 4: Verify Outage in Real Time
1. Open a terminal and show your guide the live Kubernetes deployment:
   ```powershell
   kubectl get deployment productcatalogservice
   ```
   *Show that READY is `0/0` (the pod was cleanly scaled down).*
2. Open `http://localhost:8080` in your browser and refresh.
   *Show that the frontend fails to load catalog items because `productcatalogservice` is unreachable.*

### Step 5: Show Live Telemetry Collection & Incident Detection
1. Within 15–30 seconds, the Telemetry Collector ingests the error logs into PostgreSQL:
   ```sql
   SELECT service_name, message, severity FROM telemetry_logs ORDER BY timestamp DESC LIMIT 5;
   ```
   *Show the technical log: `rpc error: code = Unavailable desc = connection error: dial tcp ...: connection refused`.*
2. Switch back to the LightRCA dashboard:
   - A new incident card appears automatically!
   - **Affected Service:** `frontend`
   - **Root Cause Hypothesis:** `Possible productcatalogservice availability failure affecting frontend requests`
   - **Suspected Service:** `productcatalogservice`
   - **Confidence Score:** `0.500`
   - **Evidence Quality / Trust Score:** `88 (insufficient)` — *explain to the guide that LightRCA distinguishes missing telemetry from healthy telemetry (evidence trust).*

### Step 6: Observe Automatic Guarded Recovery
1. When the 60-second duration expires, the guarded runner automatically triggers recovery.
2. Verify via kubectl:
   ```powershell
   kubectl get deployment productcatalogservice
   ```
   *Show that replicas restored to `1/1 Ready`.*
3. Refresh `http://localhost:8080`:
   *Show that the Online Boutique catalog is fully restored and browsing works normally.*
4. In the Failure Injection Center, show that the experiment milestone reached:
   `recovery_verified` and coordination was released cleanly.

### Step 7: Demonstrate Persistent Incident History & Immutable Snapshots
1. Navigate to the **"Incident History"** tab in the dashboard.
2. Show your guide the durable PostgreSQL incident (UUID: `a03bd99c-22a9-495d-8f5d-b292fd907a0f`).
3. Expand the incident to view **Immutable Evidence Snapshots**:
   - Snapshot 1: Pod error log with SHA-256 content hash `7a940ce8...`
   - Snapshot 2: Kubernetes deployment status (`0 of 0 desired replicas ready`) with SHA-256 hash `fb854aa4...`
   - Snapshot 3: Pod telemetry metric sample with SHA-256 hash `e5210ef7...`
   - *Explain to the guide: Storing immutable snapshots guarantees that historical incidents preserve their forensic evidence even if raw telemetry expires or is rotated.*

### Step 8: Complete Incident Investigation & Resolution
1. Demonstrate the operator incident workflow:
   - Click **"Investigate"** → incident status transitions to `investigating` (version 2).
   - Click **"Resolve Incident"** → enter resolution reason: `ProductCatalog restored to 1 replica and independently verified healthy`.
   - Incident status transitions to `resolved` (version 3).
2. Show the **Lifecycle Audit Trail** tab:
   - Event 1: `detected` (Actor: `detector`)
   - Event 2: `evidence_added` (technical error log)
   - Event 3: `evidence_added` (deployment state)
   - Event 4: `evidence_added` (CPU/memory metric)
   - Event 5: `status_changed` (Actor: `local-operator`, `detected` → `investigating`)
   - Event 6: `resolved` (Actor: `local-operator`, `investigating` → `resolved`, reason recorded).
3. Show the **Failure Run Association**:
   - The failure injection run (`4a4cd2146bf24fd0a9c8cd2e3dc2890c`) is linked to the incident.
   - Point out: `causation_claim: false` — *explain that failure injection is treated as diagnostic or reproducer evidence, not automatic causation proof.*

---

## 5. Answers to Common Guide Questions

- **Q: Does this dashboard use mock data?**  
  **A:** No. `VITE_USE_MOCK_DATA=false` is set in `frontend/LightRCA-frontend/.env` and verified by the backend. All displayed data comes from actual PostgreSQL tables populated by the live collector and detection engine.
- **Q: How does LightRCA know `productcatalogservice` is the root cause?**  
  **A:** LightRCA correlates the downstream gRPC error on `frontend` (`dial tcp ...: connection refused`) with the Kubernetes deployment state (`productcatalogservice` 0 ready replicas) within the same namespace and event-time window.
- **Q: What happens if a failure injection script crashes?**  
  **A:** The coordination mechanism records the runner PID, executable image name, and creation time. If the runner exits prematurely or crashes, the operator reconciliation procedure inspects cluster health and recovers the service cleanly without leaving orphaned coordination markers.
- **Q: Is the root cause analysis using an LLM or rules?**  
  **A:** The primary root cause identification is rule-based and deterministic heuristic correlation, which provides reliable, audit-compliant results. Ollama / LLM is optional and used solely for human-readable natural language narrative summaries.
