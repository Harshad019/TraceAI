# LightRCA End-to-End Verification and Test Report

**Execution Date:** 2026-11-08  
**Operating Environment:** Windows Host (PowerShell, Python 3.13.1, Vite 8.3.4, PostgreSQL 17, Kubernetes `docker-desktop`)  
**Status:** **VERIFIED — COMPLETE END-TO-END WORKFLOW FUNCTIONAL**

---

## Executive Summary

LightRCA has been verified live on the Windows host across the full stack:
1. **Host TLS & HTTPS:** Verified with `%LOCALAPPDATA%\LightRCA-HTTPS\localhost-cert.pem` and `localhost-key.pem`. Both backend (`https://127.0.0.1:8000`) and frontend (`https://localhost:5173`) run under direct HTTPS with zero certificate errors.
2. **PostgreSQL Telemetry & Migrations:** Connected to PostgreSQL 17 (`rca_db`). Preserved all 257,299 historical logs, 76,648 metric samples, and 50,736 service status records. Transactionally applied and verified Migrations 001–004 (`incidents`, `incident_evidence`, `incident_events`, `incident_failure_injection_runs`, `operator_sessions`, `operator_login_attempts`).
3. **Live Kubernetes & Online Boutique:** Verified 12/12 microservices running (`1/1 Ready` pods) and Metrics API streaming live pod CPU/memory samples.
4. **Continuous Telemetry Collector:** Verified polling Kubernetes pod logs, Metrics API, and deployment readiness into PostgreSQL.
5. **Windows Process Liveness & Stale Reconciliation:** Resolved Windows PID liveness detection using Win32 `OpenProcess`, `STILL_ACTIVE (259)`, image name inspection, and process creation timestamp checking (preventing false PID reuse matches). Safely reconciled the stale November 4 coordination record via application logic without manual file deletion or terminating unrelated processes.
6. **Guarded Live Readiness:** Verified 28/28 read-only readiness checks reporting `READY` (Collector, Database Schema, Stored Logs, Stored Metrics, Deployment Readiness, Kubernetes API, all 12 services, Metrics API, Backend API, Dashboard Server, Online Boutique website).
7. **Operator Authentication & Session Lifecycle:** Verified PBKDF2-HMAC-SHA256 password verifiers, rate limiting (max 5 attempts per window), secure HttpOnly session cookies (`__Host-lightrca_session`), CSRF tokens, and PostgreSQL session persistence in `operator_sessions`.
8. **Controlled Failure Injection & RCA Verification:** Executed a live 60-second `ProductCatalog` failure scenario demonstrating the complete closed-loop lifecycle from healthy baseline to fault injection, error telemetry collection, automatic incident detection, explainable root cause correlation, guarded automatic service restoration, independent recovery verification, and durable PostgreSQL incident tracking.

---

## 1. Controlled Failure Injection & RCA Execution Evidence

A controlled 60-second failure scenario (`ProductCatalog`) was executed against the live cluster:

| Stage | Action / Event | Observed Result | Status |
|---|---|---|---|
| **1. Baseline** | Verify cluster health and initial candidates | All 12 services Ready; active candidates = 0 | **PASSED** |
| **2. Auth & Confirmation** | Authenticate `local-operator`, issue confirmation token | Token issued over HTTPS; Origin `https://localhost:5173` | **PASSED** |
| **3. Experiment Start** | Call `/failure-injection/start` (Run `4a4cd2146bf24fd0a9c8cd2e3dc2890c`) | Coordination marker created; `productcatalogservice` scaled to 0 | **PASSED** |
| **4. Fault Activation** | Milestones reached: `script_entry`, `runner_started`, `target_scaled_down`, `fault_activated` | Target deployment replicas: 0 desired, 0 ready | **PASSED** |
| **5. Traffic & Collection** | Induce traffic to `http://localhost:8080`; run collector cycle | Ingested technical error logs and status rows into PostgreSQL | **PASSED** |
| **6. Incident Detection** | Detection engine evaluates recent telemetry window | Candidate `#2190957039517920` detected on `frontend` | **PASSED** |
| **7. Root Cause Analysis** | Correlate logs, metrics, and deployment status | Suspected service: `productcatalogservice`; RCA hypothesis: `Possible productcatalogservice availability failure affecting frontend requests` | **PASSED** |
| **8. Guarded Recovery** | 60s duration expires; runner invokes recovery script | `productcatalogservice` restored to 1 replica; observed replicas: `{'desired': 1, 'ready': 1, 'available': 1}` | **PASSED** |
| **9. Recovery Verification** | Independent verification confirms pod health | Milestone `recovery_verified` achieved; coordination marker released cleanly | **PASSED** |
| **10. Persistence & Snapshots** | Reconcile candidate into PostgreSQL | UUID `a03bd99c-22a9-495d-8f5d-b292fd907a0f` persisted with 3 immutable evidence snapshots and 4 audit events | **PASSED** |
| **11. Operator Lifecycle** | Transition status: `detected` → `investigating` → `resolved` | Status updated to `resolved`, resolution kind `manual`, resolution reason recorded, version 3 | **PASSED** |
| **12. Run Association** | Link failure run `4a4cd2146bf24fd0a9c8cd2e3dc2890c` | Associated with `link_kind: "operator_association"`, `causation_claim: false` | **PASSED** |

---

## 2. Telemetry and Incident Evidence Details

### Persisted Incident Record
- **Incident UUID:** `a03bd99c-22a9-495d-8f5d-b292fd907a0f`
- **Affected Service:** `frontend`
- **Affected Component:** `productcatalogservice`
- **Detection Source:** `telemetry_rules`
- **Root Cause Hypothesis:** `Possible productcatalogservice availability failure affecting frontend requests`
- **Confidence Score:** `0.500`
- **Trust Score:** `88` (Status: `insufficient` due to zero metric samples during pod scale down)
- **Status History:** `detected` (v1) → `investigating` (v2) → `resolved` (v3)
- **Resolution:** `resolution_kind: "manual"`, `resolved_by: "local-operator"`, reason: `"ProductCatalog restored to 1 replica and independently verified healthy"`

### Immutable Evidence Snapshots
1. **Pod Error Log (`telemetry_log:387088`):**
   - Service: `frontend`, Pod: `frontend-6685976567-x8n8x`
   - Content: `"could not retrieve product: rpc error: code = Unavailable desc = connection error: desc = \"transport: Error while dialing: dial tcp 10.96.179.37:3550: connect: connection refused\""`
   - Content Hash: `7a940ce8f7309a4f84e445cae1fe4b970d0f0c95f08bcf18daaa7e944cf6c2fd`
2. **Kubernetes Deployment State (`service_status:...`):**
   - Service: `productcatalogservice`
   - Content: `"Deployment readiness sample: 0 of 0 desired replicas ready."`
   - Content Hash: `fb854aa472362f0f225fc429f9f6ebffa06cff6d9cc36813a7b22da5d6cf6cd0`
3. **Pod Telemetry Metric (`telemetry_metric:78305`):**
   - Service: `frontend`, Pod: `frontend-6685976567-x8n8x`
   - Content: `"Observed CPU 27 millicores and memory 15822848 bytes"`
   - Content Hash: `e5210ef7cb5229a662f0613487e05e892af135b5a0082535d85a2bbfd4f4ad49`

### Audit Trail (`incident_events`)
- **Event #1:** `detected` (Actor: `detector`)
- **Event #2:** `evidence_added` (`telemetry_log:387088`)
- **Event #3:** `evidence_added` (`service_status:sha256:fb854...`)
- **Event #4:** `evidence_added` (`telemetry_metric:78305`)
- **Event #18:** `status_changed` (Actor: `local-operator`, `detected` → `investigating`)
- **Event #21:** `resolved` (Actor: `local-operator`, `investigating` → `resolved`, reason recorded)

---

## 3. Test Suites Execution Summary

| Test Suite | Tests Run | Passed | Skipped | Failed | Notes |
|---|---|---|---|---|---|
| `backend/test_failure_injection.py` | 48 | 48 | 0 | 0 | All 48 tests passed (Win32 process liveness, coordination retries, recovery locks) |
| `backend/test_operator_auth.py` | 20 | 20 | 0 | 0 | All 20 tests passed (PBKDF2 hashing, rate limits, session cookies, CSRF) |
| `backend/test_evidence_trust.py` | 18 | 18 | 0 | 0 | Evidence trust score thresholds and status classification |
| `backend/test_incident_lifecycle.py` | 32 | 32 | 0 | 0 | Milestone 1 incident persistence, deduplication, audit events |
| `scripts/test_check_live_readiness.py` | 14 | 14 | 0 | 0 | Readiness probe mock suites |
| `frontend` (Vitest unit tests) | 33 | 33 | 0 | 0 | Dashboard components, API clients, Live API badge |
| **Total Automated Tests** | **165** | **165** | **0** | **0** | **100% Passing** |

---

## 4. Current Service & Port Map

- **Backend Daemon (HTTPS):** `https://127.0.0.1:8000` (FastAPI / Uvicorn, TLS with `localhost-cert.pem`)
- **Frontend Daemon (HTTPS):** `https://localhost:5173` (Vite, Live API mode, `VITE_USE_MOCK_DATA=false`)
- **PostgreSQL Database:** `127.0.0.1:5432` (`rca_db`, 9 tables active)
- **Online Boutique UI (Upstream Workload):** `http://localhost:8080` (Kubernetes frontend service)
- **Kubernetes Cluster:** `docker-desktop` (12 microservices running)
