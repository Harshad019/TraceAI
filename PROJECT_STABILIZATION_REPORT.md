# LightRCA Project Stabilization Report

Updated: 2026-11-06

## Immediate issue: pytest KeyboardInterrupt

**Status: INVESTIGATING; sender of the interrupt is not established.**

- Repository and branch verified: `rca-platform`, `stabilization/final-reliability`. The backup directory exists at `../rca-platform-backup`.
- Existing working-tree modifications and untracked files were preserved.
- The handshake-only runtime test passed alone. The coordination test and other individual child-process tests also passed alone.
- **Confirmed traceback/test:** `test_handshake_only_runtime_emits_entry_and_never_invokes_kubectl`, `backend/test_failure_injection.py:848-878`. It was interrupted in `subprocess.run()` at line 869 while waiting on its PowerShell child (`-HandshakeOnly`; script exits immediately after `script_entry`, before kubectl). The recorded Python stack entered `subprocess.Popen.communicate()`, then the Windows reader-thread `Thread.start()` wait (`threading.Condition.wait`, line 359). The subsequent file-backed-output diagnostic removed reader threads but still interrupted in `Popen.wait()` (`subprocess.py`, Windows `WaitForSingleObject`, line 1600). Thus the reader thread is not a necessary condition.
- In a run excluding the handshake test, interruption moved to `test_independent_managers_and_backend_process_are_blocked_by_shared_marker`, `backend/test_failure_injection.py:439-471`, at line 465's Python `subprocess.run(..., capture_output=True)`. That test passes alone. The PowerShell child was observed exiting with decimal `3221225786` / hex `0xC000013A` (`STATUS_CONTROL_C_EXIT`). This supports a console-control interruption reaching child processes and pytest but does not prove which process initiated it.
- **Process tree inferred from source (not captured live):** visible PowerShell/terminal host → pytest's `.venv\Scripts\python.exe` → PowerShell child for the handshake test, or Python `-c` child for the coordination test. `subprocess.run()` uses default creation flags in both tests, so the child is not intentionally detached or put in a new process group. Exact PIDs, creation/exit timestamps and event ordering were not recorded in the existing runs. The parent stack proves pytest was waiting when it handled `KeyboardInterrupt`; available logs do not establish whether the child stopped just before or just after the parent received it.
- The active venv and `python.exe`/`python313.dll` report Python 3.13.1. `Python3.11` is the base installation directory name in `pyvenv.cfg` and traceback paths; a runtime-version mismatch is not established.
- **Subprocess review:** `subprocess.run` in the two affected tests uses the default creation flags (no new process group), `capture_output`, and a 10-second timeout only for the PowerShell tests; the Python-child test has no timeout. A timeout would normally raise `TimeoutExpired` and run subprocess timeout cleanup, not produce the observed `KeyboardInterrupt`. `test_backend_process_group_flags_allow_script_entry_without_detaching_process` (`:881-913`) uses `Popen.wait(timeout=10)` with `CREATE_NEW_PROCESS_GROUP`, explicitly without `DETACHED_PROCESS`; it passed before the reported interruption. That test has no `finally` cleanup if interrupted/timed out, so an early interruption could leave its child running, but no such orphan was observed in the reported run. The backend launcher at `backend/failure_injection.py:1237-1287` uses `Popen`, `CREATE_NEW_PROCESS_GROUP`, redirected file handles, polling and wait; it has no timeout, signal handler, or process termination call. The tested handshake path is not this backend launch path.
- **Capture/configuration:** the full-trace run used pytest default capture (no `-s` in that command) and `--noconftest`; earlier user-provided runs with `-s` and plugin autoload disabled also interrupted. No repository pytest config/conftest was found. The current venv exposes AnyIO as a pytest plugin; the affected tests are synchronous `unittest.TestCase` methods, and no plugin evidence shows it sends control events. Pytest capture and plugins are not ruled out as environmental participants, but no evidence implicates them as the sender.
- **Signal/source review:** no project `signal` handler, `GenerateConsoleCtrlEvent`, Ctrl+C injection, `taskkill`, `Popen.kill/terminate`, or code raising `KeyboardInterrupt` appears in the inspected files. `os.kill(pid, 0)` in `backend/failure_injection.py:70` is a read-only process-existence check. Possible senders remain the terminal/console host, IDE or agent harness, pytest parent/runner integration, or another external process. The current evidence cannot distinguish them.
- File-backed capture did not fix the issue and was reverted. Do not suppress `KeyboardInterrupt` or change subprocess semantics absent evidence.
- Latest local run results: `18 passed, 30 deselected` for reconciliation plus live non-finite-duration validation; the handshake test alone passed; a 44-test selection printed `44 passed, 4 deselected` but the process returned 1, so this is not recorded as a successful command. Prior backend, collector, and frontend suite results remain as listed below.

### Next diagnostic (run manually in an independent visible Windows PowerShell)

Do not run this through the IDE task terminal. First record the PowerShell host PID (`$PID`) in the first window. In a second window, subscribe read-only to `Win32_ProcessStartTrace` and `Win32_ProcessStopTrace` with `Register-CimIndicationEvent`; log event UTC time, PID, parent PID, process name and stop `ExitStatus`. Filter to the recorded PowerShell host and descendants (pytest Python, then child Python/PowerShell). Convert stop status to both decimal and hex. This records process creation/exit and parent-child ordering without changing or terminating processes. If CIM trace access is blocked, record that; do not infer exact ordering from a PID disappearing.

In the first window, use a unique directory under `$env:TEMP` for output, create a temporary `diag_plugin.py` there, set `PYTHONPATH` to that directory, and run `.venv\Scripts\python.exe -m pytest -p diag_plugin backend\test_failure_injection.py::FailureInjectionTests::test_handshake_only_runtime_emits_entry_and_never_invokes_kubectl -vv --noconftest --full-trace`. The plugin should append UTC timestamp/current node ID from `pytest_runtest_logstart`, and on `pytest_keyboard_interrupt` append `traceback.format_exception(...)`. It should wrap the existing SIGINT (and, on Windows, SIGBREAK) handler only to log the UTC time, current thread and `traceback.format_stack(frame)`, then delegate unchanged to that previous handler; it must not set a console event's cancel flag, swallow the exception, or signal a process. Save pytest stdout, stderr and exit code separately. If the isolated run completes, repeat once with the full test file using the same instrumentation. Do not launch duplicate runs concurrently.

The signal wrapper records when Python receives SIGINT/SIGBREAK but does not identify the sender. If an independent visible PowerShell run receives the signal and child stop traces show `0xC000013A`, the issue is reproduced outside the IDE agent and likely belongs to that console/session path; the sender may still be unknown. If it completes repeatedly while IDE runs are interrupted, the IDE/agent terminal path becomes the leading hypothesis. If a child exits without a logged signal, compare process-stop status/timestamps and investigate host termination or another external termination mechanism. Preserve raw logs and timestamps. No production fix is proposed until a project-owned cause is demonstrated.

## Phases

| Phase | Status | Current note |
|---|---|---|
| 1. Lifecycle and reconciliation reliability | IN PROGRESS | Replay ordering/fail-closed checks reviewed; finite duration validation now covers replay and live milestone/finalization paths. Focused reconciliation/lifecycle tests pass. Full file invocation remains interrupted. |
| 2. Backend lifecycle and recovery | INVESTIGATING | `_execute` uses a daemon thread; PowerShell is a separate bounded process with `finally` recovery. A backend restart preserves the run/coordination record, but does not resume finalization automatically; status/reconciliation remains operator-driven. No shutdown lifecycle hook was found. |
| 3. Persistent incident history | INVESTIGATING | Failure-injection history is local JSON (capped); incident candidates are rebuilt from the telemetry time window and are not stored in an incident table. IDs can change/expire as the identifying event ages out. |
| 4. RCA correctness and evidence | INVESTIGATING | Detection/RCA uses rules over PostgreSQL rows from Kubernetes pod-log and Metrics API polling. No LangGraph, OpenTelemetry/OTLP, Prometheus, Loki, Tempo, or trace-query integration was found in active source/dependency paths. Ollama is an optional direct HTTP explanation call, not the rule-cause ranker. Live evidence is inaccessible here. |
| 5. Failure scenario coverage | INVESTIGATING | Backend/UI allowlist supports ProductCatalog, Cart, and Checkout. The script also has Payment and FrontendNetwork paths; RecommendationService and AdService injection are not implemented. No live scenario executed. |
| 6. Dashboard and end-to-end integration | IN PROGRESS | Frontend `.env` is API mode at `http://127.0.0.1:8000`; 13 frontend tests and production build pass. Live API/dashboard access is blocked from this sandbox. |
| 7. Final end-to-end validation | BLOCKED | Readiness probing receives sandbox `PermissionError` for localhost and cannot reach PostgreSQL/Kubernetes; no live claim is possible. |

## Current validation boundary

No failure injection, Kubernetes mutation, database write, service restart, dependency installation, commit, or push was performed during this investigation. The live readiness probe reported 2/9 READY: frontend API configuration and absence of a recovery marker. Local HTTP probes returned `PermissionError`; PostgreSQL returned a sanitized `OperationalError`; Kubernetes returned `MaxRetryError`; these results do not prove the user's services are stopped. Full live verification remains unavailable from this sandbox.

Automated results from this pass: backend incident/evidence/metric/redaction tests `67 passed`; collector unit tests `23 passed`; frontend Node tests `13 passed`; frontend production build succeeded; Python compilation and `git diff --check` succeeded. `config/test_database.py` and collector DB integration tests were not run because they perform database operations and require an explicitly disposable test database.

## RCA Architecture and Implementation Audit

Audit scope: source and tests were reviewed on 2026-11-06. This is a code-level audit only; no database queries, live API checks, failure scenarios, or cluster operations were performed. The Windows pytest interruption investigation above remains pending and was not exercised or changed.

### Current architecture

```mermaid
flowchart LR
  K8S[Kubernetes pods and Metrics API] -->|poll every 30s; last 20 log lines per pod| C[collector/main.py]
  C -->|logs, CPU/memory samples, optional deployment readiness| PG[(PostgreSQL telemetry tables)]
  PG -->|fresh logs and bounded metric queries| B[FastAPI backend/main.py]
  B -->|technical-signature filtering, correlation, evidence assembly| R[rca_engine/analyzer.py rules]
  R -->|optional explanation-only HTTP call| O[Ollama on loopback]
  B -->|current candidate list and detail fields| UI[React/Vite dashboard]
  UI -->|poll candidates; show RCA/evidence/metrics/timeline| B
  UI -->|optional guarded local scenario APIs| FI[Failure Injection Center]
  FI -->|fixed allowlist and guarded PowerShell runner| K8S
```

The main implemented path is Kubernetes polling to PostgreSQL telemetry, then a request-time incident candidate build, rules-based analysis and a React presentation. PostgreSQL stores telemetry, not durable incident records.

### Actual data flow and behavior

1. `collector/main.py:29-54,64-82` selects pods by namespace and configured label/service allowlist. `parse_event_timestamp()` at `:85-106` accepts numeric epochs and ISO timestamps, normalizing naive values to UTC. `parse_log_line()` at `:123-216` retains Kubernetes timestamp prefixes and structured JSON timestamps when parseable; unstructured log lines get INFO severity and the Kubernetes prefix timestamp (which may be absent).
2. `collect_logs()` at `collector/main.py:219-274` reads `tail_lines=20` with Kubernetes timestamps for each selected pod, redacts message and structured payload, and inserts to `telemetry_logs` with source timestamp, service label, pod, namespace, severity, message and `log_data`. `log_hash` conflict suppression avoids repeat inserts. This is periodic tail polling rather than a complete streaming/log-forwarding pipeline; logs beyond the last 20 lines between polls can be missed.
3. `collect_metrics()` at `collector/main.py:298-394` reads `metrics.k8s.io/v1beta1` pod samples. It accepts only selected namespace/pod identities, persists the Metrics API sample timestamp, service, pod UID, container, CPU millicores and memory bytes to `telemetry_metrics`, and ignores duplicate sample identities. If the API is unavailable, malformed, lacks timestamp, or a pod is not selected, that cycle yields no metric sample and logs a sanitized skip message. Metrics are raw utilization samples; no collector-side anomaly detector or baseline is implemented.
4. `collect_deployment_status()` at `collector/main.py:397-445` optionally writes desired/ready deployment replica snapshots to `telemetry_service_status`; when migration 002 is absent it reports the missing table and continues log/metric collection. This readiness evidence has collection time, namespace, service/deployment names, desired and ready replicas. `collector/main.py:448-515,525-543` commits one collection cycle and retries every 30 seconds after exceptions. DB config is shared through `config/database.py:18-42`; secrets are not included in this report.
5. `backend/main.py:455-544` queries logs with an inclusive configured freshness window (default 15 minutes), bounded to timestamp <= current UTC time, and caps detection input at 500 qualifying rows per namespace/service. `_matches_incident_terms()` / `_is_technical_failure()` at `:230-283` accept recognized message/severity signatures and explicit structured HTTP 500–599 responses; HTTP 2xx/4xx alone do not qualify. Invalid/out-of-window timestamps are dropped in `build_incidents()` at `:858-902`.
6. Candidate groups are built per `(namespace, source service, uniquely matched readiness dependency)` at `backend/main.py:874-924`; evidence and metrics are assembled at `:926-1161`. Correlation requires service identity, namespace and bounded event time. Frontend-to-dependency attribution can use named dependency evidence and/or a structured `/product/{id}` path plus a fresh, same-namespace uniquely unready deployment (`:663-723,889-902`). Multiple/conflicting dependencies abstain (`:1024-1075`). Metrics are attached by service, namespace, pod and timestamp; they are not interpreted as anomalous without a baseline (`:726-769,1079-1153`).
7. The API returns complete candidates from `GET /incidents` at `backend/main.py:1385-1387`. `GET /incidents/{id}`, `/rca`, and `/evidence` each call the candidate builder again (`:1390-1425`). There is no incident/report persistence table in migrations 001/002; candidates therefore expire when their evidence leaves the time window, and each ID is derived from source service/namespace/earliest candidate timestamp/message (`:584-591`). A changing earliest evidence set can change the ID. This is a windowed candidate API, not an incident lifecycle/history service.
8. `rca_engine/analyzer.py:5-450,453-476` applies deterministic rules and heuristic confidence, then optionally calls Ollama. `rca_engine/ollama_client.py:9-66` makes direct standard-library HTTP POST to `127.0.0.1:11434/api/generate` with model `llama3.2:3b`, bounded evidence and timeout; on error it returns no explanation. It does not choose/re-rank the root cause: `analyze_root_cause()` computes rules first and only adds `ai_explanation`, reporting `rules+ollama` or `rules_only`. No LangGraph workflow, agent graph, or separate log/metric/trace agents were found in active implementation or dependency files.
9. `backend/main.py:309-413` calculates an auditable 0–100 evidence-quality score, explicitly not cause probability. Factors are technical signature (15), freshness (20), timestamp consistency (15), service/namespace/pod identity (20), source diversity (10), distinct log count (10), telemetry completeness (10), with a −15 conflict penalty and clamp. Missing metrics do not imply health; score sufficiency separately requires at least two distinct fresh identity-valid logs and no conflict. RCA heuristic confidence is a different field.
10. `frontend/LightRCA-frontend/src/services/api.js:3-53` defaults to mock incidents unless `VITE_USE_MOCK_DATA=false`; API base defaults to `http://localhost:8000`. In real mode, the app calls `/incidents`; failure injection calls readiness/status/history/confirm/start routes (`:55-77`). `App.jsx:24-73,75-103` refreshes current candidates and selects the full incident object from the same list snapshot. `Investigation.jsx:156-250` renders affected/suspected service, rule confidence and overview; later panels render evidence, metrics and timeline from that incident object. `FailureInjectionCenter.jsx:138-152,154-164,261-264` looks up a new live `/incidents` snapshot after a run and links current candidates matching the target; it does not turn a run into a durable incident record. Failure-injection local history is separate from backend incident history.

### Implemented / partial / missing

| Capability | Audit finding | Evidence |
|---|---|---|
| Timestamped Kubernetes pod logs and deduplicated PostgreSQL storage | Implemented with a 20-line-per-pod periodic tail; not lossless streaming | `collector/main.py:123-274,448-543` |
| Timestamped CPU/memory samples from Kubernetes Metrics API | Implemented; availability is optional per cycle and measurements have no anomaly baselines | `collector/main.py:298-394`; `backend/main.py:726-769` |
| Deployment readiness evidence | Implemented when migration 002 exists; optional rather than required for log collection | `collector/main.py:397-445`; `migrations/002_service_readiness_evidence.sql` |
| Technical incident candidate detection | Implemented as query-time rules/signatures, not statistical anomaly detection | `backend/main.py:230-283,858-902` |
| Stable incident lifecycle and historical reports | Missing; candidates are rebuilt from a moving time window and no incident table is present | `backend/main.py:584-591,1385-1425`; migrations 001/002 |
| Log + metric evidence correlation | Partial; identity/time joins and display are implemented, but metrics are not analyzed against learned/declared baselines | `backend/main.py:726-769,1079-1161` |
| Distributed traces / causal graph | Missing in active source and dependencies; no trace collection/query path or causal graph is present | Collector source and `requirements.txt`, `collector/requirements.txt`; candidate/analyzer path above |
| Explainable RCA | Partial: deterministic signature/rule selection, causal-chain text and abstention are implemented; relationships are corroborated correlations/hypotheses, not inferred causality | `rca_engine/analyzer.py:31-450`; `backend/main.py:663-723,1024-1075` |
| Ollama | Optional explanation layer only; no cause-ranking changes; fallback is rules-only | `rca_engine/analyzer.py:453-476`; `rca_engine/ollama_client.py:9-66` |
| LangGraph / multi-agent analysis | Missing from active code; not established by project descriptions or technology aspirations | Analyzer and dependency files |
| Evidence provenance and report structure | Partial: log/metric database row IDs, timestamps, source identity, support reasons, trust factors and limitations are returned; no immutable report snapshot or claim-to-evidence verifier | `backend/main.py:936-977,1137-1224` |
| Recovery verification in incident report | Not integrated into incident candidate state: `recovery_state` is returned as `not_verified`; failure-injection runner state is separate | `backend/main.py:1219`; Failure Injection Center flow above |
| Frontend live integration | Implemented when mock mode is disabled; mock mode is the API helper's default; incident details are now sourced from list snapshot | `api.js:3-53`; `App.jsx:24-103`; `Investigation.jsx:178-250` |
| Injection-to-incident linkage | Partial: after a run, UI fetches current candidates and heuristically matches target service; no durable foreign key or guaranteed causal association | `FailureInjectionCenter.jsx:138-152,261-264` |

### Architectural weaknesses and consequences

- **Ephemeral incident identity:** the moving time window deliberately drops old candidates; query-time rebuilding means detail/RCA endpoints can return 404 after evidence ages out or changes. Deterministic IDs are stable only while the identity inputs remain the same, not as durable incident IDs.
- **Collection coverage:** 30-second polling of only the last 20 log lines is simple and adequate for a local demonstration, but can miss bursts and offers no explicit collector-lag/completeness watermark. Metrics API outages produce absent samples, correctly not healthy signals, but the incident report has limited ability to distinguish no anomaly from no metrics beyond evidence limitations.
- **Detection sensitivity is signature-based:** HTTP 5xx structured status is supported; otherwise recognized message terms/severities are required. Unknown error formats and failures without captured logs can be missed. Readiness alone does not create a candidate, intentionally avoiding unjustified attribution.
- **Correlation is not causality:** same-namespace time proximity, a recognized request path/name, and readiness/log corroboration support a hypothesis, not proof. There is no trace/span graph, request ID propagation model, or causal intervention analysis.
- **No durable incident/report object:** reproducibility, post-window retrieval, audit history and immutable evidence snapshots are absent. Failure-injection history does not supply this because it is a separate local run record.
- **AI is not an RCA engine:** Ollama text is optional and can be unavailable; rule-derived cause and heuristic confidence remain primary. No caching or claim-level citation validation is implemented in the inspected call path.
- **Frontend mode must be configured deliberately:** `VITE_USE_MOCK_DATA` defaults to mock mode. Failure-injection linkage only searches a later current-candidate API snapshot, so a run may complete without a linked incident even if relevant telemetry arrives late or the candidate window changes.

### Recommended implementation sequence

1. **Make incident snapshots durable and stable.** Persist incident identity, lifecycle timestamps/status, analysis fields and evidence references/snapshot with an idempotency key; preserve separate live candidate discovery and historical incident retrieval. This fixes expiration and list/detail consistency at the architecture level.
2. **Add telemetry completeness and incident provenance.** Record collector last-success/sample watermarks and query errors; have reports state per-source coverage and retrieval windows. Keep missing telemetry explicitly unknown.
3. **Improve analysis only where the evidence model supports it.** Add baselined metric anomaly detection with tests and calibrated terminology only if labelled evaluation data exists. Continue abstention when dependencies conflict. Add trace ingestion/correlation only as a separate planned capability if the deployment actually supplies traces.
4. **Bind experiment runs to immutable evidence snapshots.** Record run window, target, readiness milestones, collected log/metric IDs and discovered incident ID(s) as associations, while labelling association as temporal unless a trace/request link establishes causality.
5. **Harden the UI against current-vs-history ambiguity.** Distinguish live candidates from historical incidents and experimental runs; make API/mock mode visible and link only persisted/snapshot incident objects.
6. **Validate in stages.** Unit tests for detector/correlation/provenance; database integration tests against a disposable schema; local component acceptance; then an explicitly approved controlled scenario verifying HTTP symptom, collector rows, candidate/report snapshot, UI, and independent recovery. Do not mix the pending Windows pytest interruption diagnosis into this sequence.

### Minimum viable demonstration workflow

1. Start PostgreSQL with the existing project schema and apply only already-required migrations per the project runbook; start the local Kubernetes/Online Boutique environment, backend, collector, and Vite UI using documented commands.
2. Ensure the frontend is explicitly in API mode (`VITE_USE_MOCK_DATA=false`) and backend/collector use the same configured PostgreSQL database and Kubernetes context. Run the read-only readiness checker; require recent log and metric rows and readiness samples if readiness attribution is part of the chosen scenario.
3. Open the Boutique and dashboard. Record a healthy baseline and the current candidate count. Choose an existing guarded scenario supported by the Failure Injection Center; state the affected deployment, user operation, bounded duration and restoration path before confirming.
4. During the scenario, perform the corresponding Boutique operation and observe the HTTP symptom. Allow collector cycles (30-second interval) and incident refresh (configured frontend interval) to run; do not expect a candidate from readiness-only evidence.
5. Present the incident only if it appears in the API list. Walk through source log IDs/messages/timestamps, any same-namespace dependency readiness or technical logs, attached raw CPU/memory samples, heuristic RCA confidence and the separately computed trust score. Call the cause a supported hypothesis unless causal trace evidence exists.
6. Confirm recovery independently through deployment readiness and a successful Boutique request. State clearly whether the current system reports recovery in the incident object; today it returns `not_verified`, while the experiment runner's recovery status is separate.

This is an architecture/code review, not proof that the current local services, database, cluster, or Ollama endpoint are running. No application files or tests were changed as part of this audit.

## Milestone 1 — Persistent Incident Lifecycle Design (proposal only)

Updated: 2026-11-06. This section is a design proposal based on the source audit above. No schema, API, backend, test, dependency, or frontend implementation was changed.

### Existing structures reviewed

- The only checked-in migrations are `migrations/001_metric_identity_deduplication.sql` and `migrations/002_service_readiness_evidence.sql`. They modify/add telemetry structures; neither defines an incident, evidence snapshot, lifecycle event, or migration ledger. The base `telemetry_logs` / `telemetry_metrics` schema is consumed by SQL in `collector/main.py:250-269,365-389` and `backend/main.py:455-533,594-629`, but no base-table migration was found in `migrations/`.
- Candidate construction is `backend/main.py:858-1231`; it returns a complete response object (ID, affected service, namespace, times, root cause, confidence, analysis method, trust fields, evidence, metrics and timeline), but does not persist it. `/incidents`, detail, RCA and evidence routes are at `backend/main.py:1385-1425`; detail routes rebuild the candidate list.
- Failure-injection records are separate JSON files: `backend/failure_injection.py:50-63,339-386,942-1002,1122-1184,1325-1388`. The run stores `incident_ids` after querying the then-current candidate snapshot (`:1115-1118`), but there is no database foreign key or durable incident association.
- The frontend consumes the complete incident object. `IncidentList.jsx:11-20` shows candidate fields, `Investigation.jsx:156-250,345-475` reads RCA/evidence/metrics/timeline, and `api.js:38-53` exposes the current incident list/detail functions. This supports adding history and lifecycle affordances without replacing the investigation view.

### Proposed schema

Add an additive migration `migrations/003_persistent_incident_lifecycle.sql`. Generate UUIDs in the backend (`uuid.uuid4()`), avoiding a new PostgreSQL extension requirement. Do not alter or copy the telemetry tables. Suggested logical tables:

```sql
incidents (
  incident_id UUID PRIMARY KEY,
  dedup_key TEXT NOT NULL,
  affected_service TEXT NOT NULL,
  affected_component TEXT,
  namespace TEXT NOT NULL,
  first_detected_at TIMESTAMPTZ NOT NULL,
  last_evidence_at TIMESTAMPTZ NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('detected','investigating','resolved')),
  root_cause_hypothesis TEXT,
  confidence NUMERIC(4,3) CHECK (confidence BETWEEN 0 AND 1),
  trust_score SMALLINT CHECK (trust_score BETWEEN 0 AND 100),
  trust_status TEXT,
  detection_source TEXT NOT NULL,
  recovery_status TEXT NOT NULL DEFAULT 'unknown'
    CHECK (recovery_status IN ('unknown','not_verified','verified')),
  recovery_verified_at TIMESTAMPTZ,
  resolved_at TIMESTAMPTZ,
  resolved_by TEXT,
  resolution_kind TEXT CHECK (resolution_kind IN ('recovery_verified','manual')),
  resolution_reason TEXT,
  version BIGINT NOT NULL DEFAULT 1,
  created_at TIMESTAMPTZ NOT NULL,
  last_updated_at TIMESTAMPTZ NOT NULL,
  CHECK (first_detected_at <= last_evidence_at),
  CHECK (created_at <= last_updated_at),
  CHECK (last_evidence_at <= last_updated_at),
  CHECK ((recovery_status = 'verified') = (recovery_verified_at IS NOT NULL)),
  CHECK (recovery_verified_at IS NULL OR
         (recovery_verified_at >= first_detected_at AND recovery_verified_at <= last_updated_at)),
  CHECK ((status = 'resolved') = (resolved_at IS NOT NULL)),
  CHECK ((status = 'resolved') = (resolution_kind IS NOT NULL)),
  CHECK (resolved_at IS NULL OR
         (resolved_at >= first_detected_at AND resolved_at <= last_updated_at)),
  CHECK (status <> 'resolved' OR length(trim(COALESCE(resolved_by,''))) > 0),
  CHECK (resolution_kind <> 'recovery_verified' OR recovery_status = 'verified'),
  CHECK (resolution_kind <> 'manual' OR
         (length(trim(COALESCE(resolved_by,''))) > 0 AND
          length(trim(COALESCE(resolution_reason,''))) > 0)),
  CHECK (status = 'resolved' OR
         (resolved_by IS NULL AND resolution_reason IS NULL))
)

incident_evidence (
  evidence_id UUID PRIMARY KEY,
  incident_id UUID NOT NULL REFERENCES incidents(incident_id),
  evidence_key TEXT NOT NULL,
  source_kind TEXT NOT NULL CHECK (source_kind IN ('telemetry_log','telemetry_metric','service_status','operator_note')),
  source_record_id BIGINT,
  observed_at TIMESTAMPTZ NOT NULL,
  service_name TEXT,
  namespace TEXT,
  pod_name TEXT,
  snapshot JSONB NOT NULL,
  content_hash TEXT NOT NULL,
  captured_at TIMESTAMPTZ NOT NULL,
  UNIQUE (incident_id, evidence_key)
)

incident_events (
  event_id BIGSERIAL PRIMARY KEY,
  incident_id UUID NOT NULL REFERENCES incidents(incident_id),
  idempotency_key TEXT NOT NULL,
  event_type TEXT NOT NULL CHECK (event_type IN ('detected','evidence_added','status_changed','resolved','reopened')),
  from_status TEXT,
  to_status TEXT,
  actor TEXT NOT NULL,
  occurred_at TIMESTAMPTZ NOT NULL,
  details JSONB NOT NULL DEFAULT '{}',
  UNIQUE (incident_id, idempotency_key)
)

incident_failure_injection_runs (
  incident_id UUID NOT NULL REFERENCES incidents(incident_id),
  run_id TEXT NOT NULL,
  link_kind TEXT NOT NULL,
  linked_at TIMESTAMPTZ NOT NULL,
  linked_by TEXT NOT NULL,
  rationale TEXT,
  PRIMARY KEY (incident_id, run_id)
)
```

Constrain `link_kind` to `candidate_snapshot`, `temporal_match`, or `operator_association`; require nonblank `linked_by` and a nonblank rationale for `operator_association`. None of these labels means “caused by”.

Indexes: incidents `(status, last_updated_at DESC)`, `(namespace, affected_service, last_evidence_at DESC)`, `dedup_key`; a partial unique index for one non-resolved incident per `dedup_key`; evidence `(incident_id, observed_at)` and `(source_kind, source_record_id)`; events `(incident_id, occurred_at, event_id)`. The application must handle a partial-unique conflict by loading the existing open incident and merging idempotently. `last_updated_at` is the single authoritative modification timestamp; there is no redundant `updated_at` column.

**Evidence preservation decision:** source IDs alone are insufficient if telemetry is later deleted or moved out of the active retention store. Keep both `source_record_id` for provenance and a compact immutable, redacted JSON snapshot of the evidence actually used (timestamp, source identity, severity/message or metric values, structured fields/support reason). Hash the canonical snapshot. Preserve the original evidence timestamp separately from capture time. Do not store secrets or duplicate the entire telemetry database row. Snapshot creation and incident upsert must share one PostgreSQL transaction. If policy instead guarantees telemetry rows are never deleted, snapshots could be smaller, but the current code has no such retention contract; the durable snapshot is the safer default.

`incident_failure_injection_runs` is the single authoritative incident-to-run association. Do not also persist `related_failure_run_id` on `incidents`. Current run records are file-backed, so the association has no database FK. Validate a new link against the existing local run history/status store when available; if history is unavailable, return an explicit unavailable/error result rather than silently accepting an unverifiable link. Treat links as temporal/operator associations unless evidence proves causality. For backward compatibility, current API/run-history `incident_ids` fields may remain as derived read-only projections during rollout; new writes go only to the association table. Existing historical JSON `incident_ids` can be imported using `link_kind='candidate_snapshot'`, with a rationale identifying the provenance as `legacy_candidate_snapshot` and without claiming causation.

### Lifecycle and deduplication

```mermaid
stateDiagram-v2
  [*] --> Detected: qualifying candidate persisted
  Detected --> Investigating: analyst opens / status update
  Investigating --> Resolved: verified recovery or explicit manual resolution
  Detected --> Resolved: recovery verified before analyst review
  Resolved --> Investigating: fresh qualifying recurrence / reopen
  Investigating --> Investigating: new evidence appended idempotently
  Resolved --> Resolved: duplicate/late evidence recorded by policy
```

`reopened` should be an auditable `incident_events.event_type`, with the current status moving from `resolved` to `investigating`; it need not be a long-lived fourth status. Every state change writes an event and increments `version` transactionally.

- `Detected` is created when existing detector rules produce a candidate. It means “candidate detected”, not a confirmed outage.
- `Investigating` is an operator-controlled workflow state; recording new evidence does not silently confirm a cause.
- `Resolved` means the workflow is closed. A verified recovery can resolve with `root_cause_hypothesis` still null/uncertain. Manual resolution is allowed only with actor and reason and must leave recovery as `unknown`/`not_verified` unless independently verified.
- Repeated evidence attaches only once by `(incident_id, evidence_key)`. Compute `dedup_key = SHA-256("incident-dedup:v1" || NUL || normalized_namespace || NUL || normalized_affected_service || NUL || normalized_component || NUL || normalized_failure_type || NUL || normalized_detector_signature)`. Normalize strings with Unicode NFC, lowercase, trim, and collapse internal whitespace; use an explicit stable detector rule/signature identifier rather than raw full log text. Never include timestamps, generated candidate IDs, confidence, or mutable RCA prose. Repeated qualifying evidence updates `last_evidence_at`, `last_updated_at`, current analysis fields and evidence links.
- Recurrence uses `INCIDENT_RECURRENCE_HORIZON_MINUTES` (proposed default: 30 minutes; positive integer). Compare qualifying evidence's UTC event timestamp—not detector wall-clock time—to the latest matching incident's `resolved_at`. For the exact same canonical `dedup_key`: (a) if an active (`detected` or `investigating`) incident exists, attach unseen evidence to it and preserve its status; do not create a UUID; (b) if the latest matching incident is resolved and evidence time is strictly greater than `resolved_at` and less than or equal to `resolved_at + horizon`, reopen that same UUID to `investigating` and emit one `reopened` event; (c) if evidence time is later than `resolved_at + horizon`, create a new UUID; (d) if delayed evidence time is less than or equal to `resolved_at`, attach it as late evidence to the resolved record and do not reopen; (e) create a new UUID if no matching record exists or the canonical key differs. Invalid timestamps cannot trigger recurrence. Preserve original `first_detected_at` on reopen; advance `last_evidence_at` only by `max(old, observed_at)`.
- Concurrent detector executions must obtain the cross-worker PostgreSQL advisory lock before selecting/upserting by dedup key and must keep the partial unique active-key constraint as a final invariant. One winner creates/updates; a contender that cannot acquire the lock skips that cycle. If a unique conflict still occurs (e.g. lock/session failure), rollback, reload the active row, and retry evidence attachment idempotently—never create a second open incident.
- Historical retention is indefinite initially for incident/event/snapshot records. Add retention only as a later explicit policy; deletion must not cascade from telemetry cleanup. Keep resolved rows searchable.

### Backend service and API contract

Introduce a small `backend/incident_lifecycle.py` service around the existing `build_incidents()` output and shared `config.database.get_connection()`. Responsibilities: canonical dedup key, transactional incident upsert, snapshot/evidence dedup, lifecycle event idempotency, status transition validation, optimistic version checks, and run association validation. Keep existing detection/correlation rules unchanged in this milestone.

Do not make `GET /incidents` persist records as a hidden side effect. Add one explicit periodic detector reconciliation task per backend worker process. FastAPI lifespan starts the task and requests an immediate cycle; the API remains available if PostgreSQL is unavailable. Use a local `asyncio.Lock` to prevent overlap within a worker and a PostgreSQL transaction-scoped advisory lock to elect at most one worker across processes. Configure `INCIDENT_RECONCILE_INTERVAL_SECONDS` (proposed default 30 seconds; positive integer). A lock loser skips that cycle. Keep the advisory-lock connection/transaction open across candidate collection and persistence so only the elected worker reconciles; persist incident, evidence and events atomically. Because current database access is synchronous psycopg, execute a tick in a worker thread so it cannot block the ASGI event loop. Bound lock/query time with database lock/statement timeouts. On shutdown, set a stop flag, do not schedule another tick, and await the one in-flight bounded tick to finish; do not kill its worker thread. If the process crashes, PostgreSQL rolls back the open transaction and releases its advisory lock when the session is closed/detected dead. DB/connectivity/write failures rollback the tick, preserve persisted records, emit sanitized diagnostics, and retry with exponential backoff starting at 1 second, capped at 60 seconds with jitter; after success reset backoff and return to the normal interval. No failure-injection process or recovery state is affected. `GET` routes read persisted rows; live candidates remain separate during compatibility rollout.

`incident_events` uses `UNIQUE (incident_id, idempotency_key)`. Detector keys are deterministic: `detected:v1` once per incident; `evidence_added:<evidence_key>` once per unique evidence item; `status_changed:<expected_version>:<target_status>`; `resolved:<expected_version>:<resolution_kind>`; `reopened:<expected_version>`. For operator mutations require a high-entropy caller `Idempotency-Key`, scoped by incident UUID and event type; persist it in the same transaction. On retry, first look up the idempotency key: if present, return the previously committed result before checking the now-stale version. Otherwise check expected version/allowed transition, write state and event atomically, and increment version once. A distinct key with stale version returns a conflict without a write. Detector evidence keys derive from immutable `evidence_key`; `detected:v1` is per incident; transition keys include the incident's pre-transition version. Thus retries cannot duplicate `detected`, `evidence_added`, `status_changed`, `resolved`, or `reopened` events.

Proposed endpoints:

- `GET /incidents?status=&service=&namespace=&since=&limit=&cursor=` — paginated persisted incidents, default active (`detected`,`investigating`); optional `view=current_candidates` during migration compatibility.
- `GET /incidents/{incident_uuid}` — stable incident record plus summary and latest RCA fields.
- `GET /incidents/{incident_uuid}/history` — ordered lifecycle events (who/when/old/new status/reason).
- `GET /incidents/{incident_uuid}/evidence` — immutable evidence snapshots with original timestamps and source IDs.
- `PATCH /incidents/{incident_uuid}` — allow only lifecycle status and explicit resolution fields; require expected `version` (or `If-Match`) and write event in same transaction. Reject illegal transitions and stale versions.
- `GET /incidents/{incident_uuid}/failure-injection-runs` and `POST /incidents/{incident_uuid}/failure-injection-runs` — list/create an explicit run association with rationale/link kind. Do not claim the run caused the incident solely because timestamps overlap.

Keep the current `/incidents/{id}/rca` and `/evidence` routes during rollout; either retain them for the old integer candidate ID namespace or version the stable UUID routes to avoid integer/UUID ambiguity. The current routes rebuild recent candidates and cannot safely be reinterpreted in place without a compatibility period.

Before enabling `PATCH` or run-association mutations, require an authenticated operator identity. Minimum local-demo mechanism: a high-entropy bearer capability configured only in the backend environment, required in the `Authorization` header, compared in constant time, never placed in URLs/logs/frontend build variables, and held only in memory by an explicitly operator-only client. Missing/invalid credentials fail closed with 401/403; mutation routes remain disabled if the credential is not configured. Require `Idempotency-Key` plus expected `version` for each mutation. Apply an explicit CORS allowlist and CSRF protections if cookie auth is later introduced. Loopback, Host, Origin, and CORS checks remain defense-in-depth only; none authenticates the operator. The key must be rotated if exposed, and all accepted/denied mutation attempts should be auditable without logging the credential.

### Migration and rollout strategy

1. Add only the four incident-lifecycle tables and supporting indexes in migration 003; no `ALTER`/delete of telemetry data and no changes to collector schema or insert paths.
2. Apply migration using the documented migration procedure only after backup/approval. Migration should be transactional and be validated against a disposable PostgreSQL database first. Do not rely on `CREATE EXTENSION`; UUID creation stays in Python.
3. Deploy backend writes behind a feature flag and keep old candidate endpoints available. Backfill is optional: current candidates are ephemeral and a historical reconstruction would not be authoritative. If a one-time seed is desired, mark source as `backfill_candidate`, preserve original timestamps, and do not claim an incident existed at the time unless records support it.
4. Enable idempotent periodic reconciliation and verify duplicate handling under concurrent detector workers. Then switch list/detail UI/API consumers to stable UUID records in a later milestone; frontend changes are explicitly out of scope now.
5. Monitor DB write failures separately from candidate computation. A candidate that fails persistence must be reported as persistence unavailable, not returned as if durable. Roll back by disabling the writer and reverting backend reads; retain additive tables/data until a reviewed cleanup plan exists.

### Existing files likely to change in implementation

| File | Planned responsibility |
|---|---|
| `migrations/003_persistent_incident_lifecycle.sql` | Add incident, evidence snapshot, lifecycle event, and failure-run link tables/indexes. |
| `backend/incident_lifecycle.py` (new) | Idempotent persistence, deduplication, state transition/event logic and evidence snapshotting. |
| `backend/main.py` | Add controlled detection reconciliation scheduling; preserve old candidate routes during rollout; add UUID read/update/history/evidence/run-link API routes. |
| `backend/test_incident_lifecycle.py` (new) | Service, transaction, deduplication, lifecycle, snapshots, concurrent upsert, and API contract regressions. |
| `backend/test_incidents.py` | Preserve current detector tests and add persistence compatibility tests only where appropriate. |
| `PROJECT_STABILIZATION_REPORT.md` | Design/implementation status record. |

No frontend file should change in Milestone 1 design or backend-first implementation. A later UI milestone would update `api.js`, `App.jsx`, `IncidentList.jsx`, `Investigation.jsx` and add history/status controls while preserving the existing presentation.

### Regression test plan

- New candidate creates exactly one stable UUID incident and one `detected` event; duplicate event insert/retry with the same idempotency key does not create a second event. Transaction failure leaves neither partial incident nor partial evidence.
- Retried evidence attachment produces one evidence row and one `evidence_added` event per `evidence_key`; replaying the same event key returns the committed result.
- Retried status change/resolution/reopen with the same request idempotency key produces one event and one version increment; a stale version with a different key conflicts and changes nothing.
- Reprocessing the same candidate/evidence is idempotent; a repeated log/metric/status row does not duplicate the evidence snapshot or lifecycle event.
- New distinct evidence updates `last_evidence_at` / `last_updated_at` without resetting `investigating` or replacing `first_detected_at`.
- Candidate IDs/numeric identity changes do not create duplicates when the canonical dedup key matches; different namespace/service/failure fingerprints remain separate.
- Two concurrent detector calls produce one active incident per dedup key and attach each evidence item/event once; a lock loser skips, while a unique-conflict fallback reloads and retries idempotently.
- Valid transitions, illegal transitions, optimistic-version conflicts, manual resolution with reason, and resolution after independently verified recovery are tested. Recovery without confirmed cause remains resolvable while the cause stays null/uncertain.
- Boundary tests cover evidence exactly at `resolved_at`, exactly at `resolved_at + horizon`, just beyond the horizon, delayed pre-resolution evidence, invalid timestamps, and fresh recurrence. Only post-resolution evidence at or within the horizon reopens; beyond the horizon creates a new UUID.
- Evidence snapshots remain retrievable after mocked deletion/retention of source telemetry; provenance retains the original telemetry row ID and event timestamp. Sensitive fields are redacted before persistence.
- Failure-injection run linking validates run existence where possible, supports missing/rotated local run history as an explicit unavailable state, is idempotent, and never implies causality.
- API pagination/filtering, UUID detail, history/evidence responses, authorization, status validation and compatibility behavior for existing integer routes.

### Risks and compatibility

- The incident numeric hash ID is currently exposed to the UI and failure-injection history. Stable UUIDs require additive API compatibility or a versioned endpoint; silently changing integer IDs to UUIDs would break callers.
- Existing failure-injection history is local-file data and may be unavailable to another host/process. Run association should remain optional and preserve the run ID even if detailed run metadata cannot be loaded.
- Upserting on every request would make GET stateful; the proposed controlled reconciliation task avoids that but adds backend lifecycle/concurrency considerations. Database advisory locking and idempotent constraints are required when using multiple workers.
- Evidence snapshots increase storage and may contain sensitive logs unless they reuse existing redaction and minimize fields. Store only the analysis-relevant redacted subset; document retention and access controls.
- Automatic resolution based only on a quiet telemetry window is unsafe. Resolve automatically only on explicit independent recovery evidence, or require an operator; absence of new logs is not proof of recovery.
- Current reports use heuristic confidence and evidence-quality trust as separate values. Persist both with their method/version and never reinterpret either as calibrated probability.
- No frontend change is included here, so the existing dashboard remains a current-candidate interface until the API lifecycle migration and a separate UI milestone are approved.

Approval boundary: Stage 1 DDL and Stage 2 service implementation are prepared but the DDL is not applied and the service is not wired into `backend/main.py`. Stop here and wait for approval before adding scheduler/API integration or changing the frontend.

### Milestone 1 — Stage 1 migration implementation status

Status: **migration file created; not applied to any database**. Only `migrations/003_persistent_incident_lifecycle.sql` and this report were changed. Migrations 001 and 002, application code, tests, and frontend remain untouched.

The new transactional, additive migration creates four tables: `public.incidents` (UUID identity, 64-character lowercase SHA-256 dedup key, current lifecycle/RCA/recovery fields), `public.incident_evidence` (unique per-incident evidence key, source provenance and JSONB snapshot), `public.incident_events` (unique per-incident idempotency key and constrained event/status pairs), and `public.incident_failure_injection_runs` (one authoritative incident/run association). It adds the active-dedup partial unique index and lookup indexes for incident status/service, evidence, events, and run ID. All child foreign keys use `ON DELETE RESTRICT` and `ON UPDATE RESTRICT`; telemetry rows are not foreign-keyed or modified. A database trigger rejects UPDATE/DELETE of evidence snapshots. No PostgreSQL extension is used; UUID values are supplied by the future backend service.

Constraint behavior reviewed: lifecycle statuses are `detected`, `investigating`, `resolved`; recovery values are `unknown`, `not_verified`, `verified`. `recovery_verified` resolution requires verified recovery and its timestamp. Manual resolution requires a nonblank actor and reason but permits `unknown` or `not_verified` recovery with no recovery timestamp. Resolved status and resolution timestamp/kind must agree; unresolved rows cannot carry resolution actor/reason. Detection/evidence/event timestamps are timezone-aware and ordered by checks. Evidence uniqueness is `(incident_id,evidence_key)`; event retry uniqueness is `(incident_id,idempotency_key)`.

Validation performed:

- Read `migrations/001_metric_identity_deduplication.sql`, `migrations/002_service_readiness_evidence.sql`, and `config/database.py` before editing. Branch observed: `stabilization/final-reliability`.
- Reviewed the new SQL for transactional boundaries, syntax structure, table/constraint consistency, foreign-key deletion actions, indexes, and the manual-resolution/unverified-recovery case.
- `Get-Command psql,docker,python -ErrorAction SilentlyContinue`: Docker and Python were present; `psql` was not present.
- Project virtualenv parser check (`.venv\Scripts\python.exe` with `importlib.util.find_spec`): `pglast=False`, `sqlglot=False`.
- No clearly disposable PostgreSQL database was available or identified. No DB connection was attempted, no Docker container was started, and no database migration/rollback test was run. Therefore PostgreSQL parser/application/rollback behavior and runtime constraint enforcement remain **unverified**.

Remaining concerns before database application/integration: the repository has no migration ledger, so application tracking must remain an explicit deployment/operator step until a later approved migration-management decision. The migration uses `CREATE TABLE/INDEX IF NOT EXISTS` for safe reruns, but it does not repair a pre-existing partially defined table of the same name; inspect target-schema compatibility before applying. The evidence immutability trigger and all DDL still require validation on a disposable PostgreSQL instance. No application route or scheduler consumes these tables yet.

### Milestone 1 — Stage 2 backend lifecycle service

Status: **service and mock-backed tests implemented; no scheduler/API integration and no database migration application**. Changed for this stage: `backend/incident_lifecycle.py` (new), `backend/test_incident_lifecycle.py` (new), `migrations/003_persistent_incident_lifecycle.sql` (narrow constraint correction), and this report. No `backend/main.py`, frontend, collector, failure-injection, or existing migration 001/002 files were changed.

The disposable-database availability check found no usable PostgreSQL test target: `psql` was not installed; Docker CLI was present but `docker ps` failed with permission denied connecting to Docker Desktop's named pipe; querying Windows PostgreSQL services was denied by Service Control Manager. The project virtualenv also had neither `pglast` nor `sqlglot`. No PostgreSQL connection was attempted, no container was started, and migration 003 remains unapplied. Thus PostgreSQL parser, DDL apply/rollback, and runtime constraint validation are **not verified**. The migration was reviewed statically only.

The narrow migration correction allows `service_status` evidence to omit `source_record_id` while still requiring positive source IDs for `telemetry_log` and `telemetry_metric`. This is necessary because the existing candidate builder in `backend/main.py:998-1010` currently omits the database readiness row ID from its `kubernetes_state` evidence object. The immutable snapshot and timestamp remain available as provenance; the service does not fabricate a source row ID. The check remains `source_record_id IS NULL OR source_record_id > 0` for any provided ID.

`IncidentLifecycleService` persists existing candidate objects (it does not generate candidates or change detection/RCA rules). It computes the versioned SHA-256 key from normalized namespace/service/component/failure type/stable detector signature, assigns UUIDs in Python, uses PostgreSQL transaction-scoped advisory locking plus the partial unique active-key index, and writes incident/evidence/event changes in one transaction. Repeated evidence is deduplicated by source-based key or canonical snapshot hash; a same-key/different-content snapshot is rejected. Snapshots are limited to report-relevant fields, redacted with `security.redaction.redact_sensitive_data`, hashed, and compatible with the immutable evidence trigger. Existing investigating state is preserved as evidence is added; no quiet-window or missing-telemetry path resolves an incident.

Recurrence follows the approved 30-minute UTC event-time horizon. A matching active record is reused; a post-resolution recurrence at or within the horizon reopens the same UUID as `investigating`; a recurrence beyond the horizon creates a new UUID; delayed evidence at/before resolution attaches without reopening. Recovery verification is recorded only through an explicit caller-provided verification operation and snapshot. Resolution supports independently verified recovery or manual closure with actor and reason; manual closure does not require recovery verification. Failure-injection run associations are stored only in `incident_failure_injection_runs`, require a configured successful local run lookup, are idempotent by `(incident_id, run_id)`, and return `causation_claim=false`.

Event retry keys are unique per incident. Detector events use `detected:v1` and `evidence_added:<evidence_key>`; status, resolution, and reopen transitions use deterministic pre-transition version keys. Operator transitions require expected version and an idempotency key; retries return the prior result before version checking, while reused keys with different request fields or stale distinct versions conflict.

Validation commands and results:

- `\.venv\Scripts\python.exe -m py_compile backend\incident_lifecycle.py backend\test_incident_lifecycle.py` — passed after the final code changes.
- `\.venv\Scripts\python.exe -m pytest backend\test_incident_lifecycle.py backend\test_incidents.py backend\test_sensitive_redaction.py -q` — **74 passed**. This includes the 19 new lifecycle tests, existing incident detector regressions, and sensitive-redaction regressions. All lifecycle database calls used a transactional in-memory SQL fake; this is not PostgreSQL integration validation.
- `git diff --check` — passed; Git emitted only pre-existing LF-to-CRLF working-copy warnings for `README.md` and `backend/main.py`. A direct trailing-whitespace scan of the four Stage 2 files also passed.

Remaining limitations: module callers must supply the already-generated candidate list and a run-history lookup; no app route, recurring detector scheduler, mutation authorization, or frontend history/status surface is wired yet. `backend/main.py` still returns ephemeral integer candidates; the new UUID records are not visible to the dashboard until a later approved integration stage. DDL/runtime behavior and actual transaction locking across PostgreSQL processes remain unverified without a disposable database.

### Milestone 1 — Stage 3 backend integration

Status: **backend integration implemented and mock-tested; migration 003 remains unapplied and PostgreSQL behavior remains unverified**. Changed for this stage: `backend/main.py`, `backend/incident_lifecycle.py` (read-only API helpers and corrected schema-index compatibility names), `backend/test_incident_api.py` (new), and this report. No frontend, collector, migration, existing telemetry schema, failure-injection process code, or database contents were changed.

Persistent incident writes are opt-in with `LIGHTRCA_ENABLE_INCIDENT_PERSISTENCE=true` (default false). On application startup, FastAPI starts one reconciliation task; each tick verifies the required migration objects, calls the existing `build_incidents()` candidate builder, then passes that unchanged candidate batch to `IncidentLifecycleService.reconcile_candidates()`. Local lifecycle service locking and PostgreSQL transaction-scoped advisory locking plus the migration's partial unique index protect concurrent workers. GET requests do not reconcile or write. On shutdown, the app signals the task and awaits its current tick. Database/schema/write errors roll back through the service transaction, update an in-memory status to `unavailable` with only the exception class exposed, and retry with exponential backoff (1–60 seconds plus jitter). The normal cadence is `INCIDENT_RECONCILE_INTERVAL_SECONDS` (30 seconds by default). `GET /incidents/persistence-status` exposes feature and latest scheduler state without credentials.

Compatibility: with persistence disabled, `GET /incidents` still returns the existing dynamic integer candidate array. `GET /incidents/candidates` explicitly returns that same live view. With the feature enabled, `GET /incidents` returns persisted UUID records (active by default, with filters and cursor pagination); database failures return HTTP 503 rather than presenting live candidates as durable records. Existing integer detail, RCA, evidence and search behavior remains. UUID routes provide persisted detail, history, evidence, and failure-injection association listing/creation. Run association responses explicitly carry `causation_claim: false`.

PATCH lifecycle updates and run association creation require `Authorization: Bearer <configured-token>`, with `LIGHTRCA_INCIDENT_OPERATOR_TOKEN` set only in the backend process environment to a high-entropy value of at least 32 characters. No built-in token exists. Token comparison is constant-time; missing configuration disables mutations (503), and missing/invalid credentials are rejected (401) before service/database mutation. PATCH also requires the expected version and `Idempotency-Key`; association creation requires the same key header and is idempotent by incident/run primary key. Read-only routes do not require the operator token. Loopback, Host and Origin protections on Failure Injection Center routes remain defense in depth and are not used as authentication for incident mutations.

During inspection, the Stage 2 schema verifier expected two custom unique-index names that migration 003 does not create. PostgreSQL assigns these table-level UNIQUE constraints the names `incident_evidence_incident_id_evidence_key_key` and `incident_events_incident_id_idempotency_key_key`; the verifier now checks those actual names, avoiding a false “schema unavailable” result after a valid migration. The verifier also checks all required tables/columns, supporting indexes, and the evidence immutability trigger. No migration was applied and this corrected expectation has not been confirmed against a live PostgreSQL server.

Validation:

- `\.venv\Scripts\python.exe -m pytest backend\test_incident_api.py backend\test_incident_lifecycle.py backend\test_incidents.py backend\test_sensitive_redaction.py -q` — **84 passed**. This includes API-function contract/security/compatibility tests, lifecycle service tests using an in-memory SQL fake, existing detector tests, and redaction tests. No PostgreSQL connection or HTTP network client was used.
- `\.venv\Scripts\python.exe -m py_compile backend\main.py backend\incident_lifecycle.py backend\test_incident_api.py` — passed.
- `git diff --check` — passed; Git printed existing LF-to-CRLF working-copy warnings for `README.md` and `backend/main.py` only.
- FastAPI route functions were tested directly because `httpx` is not installed in the project virtualenv; dependencies were not installed. The app's lifespan registration and default-disabled configuration were checked, but a database-backed startup/shutdown was not performed.
- No disposable PostgreSQL instance was available, no PostgreSQL connection was attempted, and migration 003 remains unapplied. Cross-worker advisory locking and schema compatibility therefore have mock/static support only, not runtime database validation.

Limitations and next approval boundary: the frontend has not been integrated, so the dashboard still consumes its existing live candidate API. Durable incident objects expose the fields actually stored by migration 003 and evidence snapshots; they do not reconstruct the full transient causal-chain/report narrative. The scheduler's synchronous PostgreSQL work runs in a thread as required, but shutdown waits for the in-flight tick; current shared `config/database.py` has no explicit connect timeout, so a network black-hole can delay shutdown. Mutation auth is a local-demo bearer capability, not a general identity provider. The feature must remain disabled until migration 003 is backed up, applied, and validated through the separately approved database procedure. Stage 3 stops here; frontend integration and any real-database migration require separate approval.

### Milestone 1 — Stage 4 PostgreSQL validation (blocked before migrations)

Status: **blocked; no migration or database integration test was run**. No existing project database was contacted, and no `.env` values or credentials were read or printed.

Environment discovery on 2026-11-06:

- `Get-Command psql, postgres, initdb, pg_ctl -ErrorAction SilentlyContinue` found no PostgreSQL commands on `PATH`.
- PostgreSQL 17 executables were present under `C:\Program Files\PostgreSQL\17\bin` (`initdb.exe`, `pg_ctl.exe`, `psql.exe`, and `createdb.exe`). Thus PostgreSQL is installed, but installation alone did not provide a running/disposable instance.
- `Get-Service` could not access the Windows Service Control Manager due to permissions; PostgreSQL service state could not be verified through that mechanism. `Get-Process` showed no `postgres`, `initdb`, or `pg_ctl` process, and TCP checks found no listener on ports 5432 or 55432.
- `docker.exe` was installed, but `docker info --format 'ServerVersion={{.ServerVersion}}'` failed with permission denied on `npipe:////./pipe/dockerDesktopLinuxEngine`; no Docker database container could be inspected or started.
- The project virtualenv has `psycopg` and `pytest`. `.env` exists and declares `DB_HOST`, `DB_NAME`, `DB_PASSWORD`, `DB_PORT`, and `DB_USER`; values were deliberately not accessed. `config/database.py:get_connection()` reads those settings and loads the project `.env`, so it was not called during this stage.

I attempted only to initialize a separate temporary cluster using `initdb.exe -D <unique system-temp directory> -U postgres --auth-local=trust --auth-host=trust --encoding=UTF8 --no-locale`. Its output stopped during initialization at the `shared_buffers` selection and did not reach the completion message; the shell session was interrupted rather than treated as a successful initialization. Follow-up `Get-Process` and TCP checks found no PostgreSQL process and no listener on 127.0.0.1:55432. The temporary setup therefore yielded no usable disposable database. The cluster identity query, dedicated test-database creation, migrations 001/002/003, schema/index/trigger checks, rollback checks, PostgreSQL integration tests, cross-connection advisory-lock tests, and database-backed scheduler tests were **not performed**. No migration result or database identity is claimed.

The correct-order migration prerequisites were inspected: migration 001 requires an existing `public.telemetry_metrics` table; migration 002 adds readiness evidence; migration 003 adds lifecycle tables. A fresh disposable cluster would need only a documented test-fixture base telemetry schema before applying 001, then 002 and 003 in order. The production collector schema and existing project database were not changed. Stage 3 mock-backed regression results remain as recorded above (84 tests passed); they do not satisfy Stage 4's PostgreSQL validation requirements.

**Stage 4 prerequisite:** a usable, isolated PostgreSQL 17 test instance or permission to run the installed PostgreSQL binaries to completion in a writable temporary directory is needed. Until then, migration 003 must remain unapplied to the project database and persistence must remain disabled. No code, test, configuration, database, or Kubernetes changes were made during this Stage 4 attempt.

### Stage 4 follow-up — isolated PostgreSQL instance established

Status: **isolated PostgreSQL 17 test server is running and identity-verified; no migrations or integration tests were run**. The existing LightRCA database, its credentials, project `.env`, Kubernetes, and application settings were not accessed or changed.

Installed executable paths and version checks:

- `C:\Program Files\PostgreSQL\17\bin\initdb.exe --version` — PostgreSQL 17.10.
- `C:\Program Files\PostgreSQL\17\bin\pg_ctl.exe --version` — PostgreSQL 17.10.
- `C:\Program Files\PostgreSQL\17\bin\postgres.exe --version` — PostgreSQL 17.10.
- `C:\Program Files\PostgreSQL\17\bin\psql.exe --version` — PostgreSQL 17.10.

The previous Stage 4 report recorded that the first initialization command used `$env:TEMP`, whose path was a sandbox-specific `AppData\Local\Packages\sandbox...\AC\Temp` directory. Captured output ended at “selecting default shared_buffers”; it contained **no PostgreSQL error message** and did not show initdb's completion line. The shell session was interrupted, and later process/listener checks found no server. The supported conclusion is that the attempt was interrupted before completion, not that PostgreSQL rejected the command. Path isolation between tool sessions may also have made the prior sandbox temp location unsuitable for a persistent test cluster; this is an inference from its sandbox-specific path.

The requested directory `C:\Users\Sneha\AppData\Local\LightRCA-PG-Test` was absent before setup. ACL inspection showed the current Windows user (`DESKTOP-AD67QBP\Sneha`) has FullControl on its LocalAppData parent. Running initdb as that user successfully created and synchronized the new cluster, directly confirming write access. The temporary cluster is independent of the project database and uses no project configuration or credentials.

Exact setup commands used:

```powershell
& 'C:\Program Files\PostgreSQL\17\bin\initdb.exe' `
  -D 'C:\Users\Sneha\AppData\Local\LightRCA-PG-Test' `
  -U postgres --auth-local=trust --auth-host=trust --encoding=UTF8 --no-locale

& 'C:\Program Files\PostgreSQL\17\bin\pg_ctl.exe' `
  -D 'C:\Users\Sneha\AppData\Local\LightRCA-PG-Test' `
  -l 'C:\Users\Sneha\AppData\Local\LightRCA-PG-Test\postgres.log' `
  -o '-h 127.0.0.1 -p 55432 -c listen_addresses=127.0.0.1' start
```

Both commands returned success. Verification used `pg_ctl.exe -D <data-dir> status`, `Get-NetTCPConnection -State Listen -LocalPort 55432`, `Get-CimInstance Win32_Process` for the listener PID, and a read-only query through the installed `psql.exe`:

```sql
SELECT current_database(), current_user, inet_server_addr(), inet_server_port(),
       current_setting('data_directory'), version();
```

Observed identity: database `postgres` in the newly initialized cluster; user `postgres`; address `127.0.0.1`; port `55432`; data directory `C:/Users/Sneha/AppData/Local/LightRCA-PG-Test`; server version PostgreSQL 17.10. `pg_ctl` and the process command line both identified PID 20212 with that exact data directory. The only listener on port 55432 was `127.0.0.1:55432`, owned by PID 20212; the verification asserted that no non-loopback listener was present. Thus the isolated server **did start and pass identity verification**.

The server is intentionally left running for the next approved Stage 4 step. No dedicated test database was created yet, no base telemetry fixture was created, and migrations 001/002/003 were not applied. Persistence remains disabled. The next step, after review/approval, is to create a uniquely named test database inside this isolated cluster, bootstrap only the minimal disposable telemetry base schema needed by migration 001, apply migrations 001 then 002 then 003, and validate the resulting objects and lifecycle integration tests. The project database must remain untouched.

### Stage 4A — disposable database and migration validation

Status: **PASSED against the isolated PostgreSQL 17.10 cluster only.** The project database was never contacted and `.env` was not read. Before database creation and each migration operation, the connection was verified to report database `lightrca_stage4_disposable` (or `postgres` before creation), server `127.0.0.1:55432`, data directory `C:/Users/Sneha/AppData/Local/LightRCA-PG-Test`, and PostgreSQL 17.10.

The named disposable database did not exist on the new cluster. `createdb.exe -h 127.0.0.1 -p 55432 -U postgres lightrca_stage4_disposable` created it. Since migration 001 alters the pre-existing `public.telemetry_metrics` table, I created only a minimal disposable prerequisite table with `id`, `timestamp`, `service_name`, `pod_name`, `namespace`, `cpu_usage`, and `memory_usage`; no production telemetry table or collector was accessed. The table's identity columns were then extended by migration 001 as written.

Exact migration commands (each preceded by the identity query and an assertion of database/host/port/data directory/version):

```powershell
& 'C:\Program Files\PostgreSQL\17\bin\psql.exe' -X -v ON_ERROR_STOP=1 `
  -h 127.0.0.1 -p 55432 -U postgres -d lightrca_stage4_disposable `
  -f migrations\001_metric_identity_deduplication.sql
& 'C:\Program Files\PostgreSQL\17\bin\psql.exe' -X -v ON_ERROR_STOP=1 `
  -h 127.0.0.1 -p 55432 -U postgres -d lightrca_stage4_disposable `
  -f migrations\002_service_readiness_evidence.sql
& 'C:\Program Files\PostgreSQL\17\bin\psql.exe' -X -v ON_ERROR_STOP=1 `
  -h 127.0.0.1 -p 55432 -U postgres -d lightrca_stage4_disposable `
  -f migrations\003_persistent_incident_lifecycle.sql
```

Results: migration 001 `BEGIN / ALTER TABLE / CREATE INDEX / COMMIT`; migration 002 created the readiness table and two indexes; migration 003 created the four incident tables, constraints/indexes, immutable-evidence function/trigger, and committed. The lifecycle service's real `IncidentLifecycleService.verify_schema()` returned `ready: true`. Read-only catalog inspection confirmed six tables (`telemetry_metrics`, `telemetry_service_status`, and the four lifecycle tables), expected primary/foreign/unique/check constraints, `ON DELETE/UPDATE RESTRICT` foreign keys, partial active dedup index, JSONB `incident_evidence.snapshot`, event/evidence unique indexes, recovery and resolution checks, telemetry indexes, and the `BEFORE UPDATE OR DELETE` evidence immutability trigger. The observed PostgreSQL-generated unique names matched the corrected Stage 2 verifier expectations.

One initial read-only metadata query failed because PostgreSQL could not infer a concatenation operator for its internal `contype` char value; the query was corrected with `contype::text` and rerun successfully. This was a diagnostic-query syntax issue, not a migration failure. No rollback was attempted because the cluster and database are intentionally retained, and no migration failed.

Stage 4A performed no lifecycle data writes and no integration tests. The minimal telemetry metrics table is a disposable migration prerequisite fixture; it does not fully model or validate collector behavior. Stage 4B may now proceed only against this disposable database. The server remains loopback-only on port 55432, and normal application persistence remains disabled.

### Stage 4B — PostgreSQL lifecycle integration tests (stopped at identity guard)

Status: **BLOCKED before lifecycle operations; Stage 4C was not started.** The isolated database and migration schema remain intact. No lifecycle rows or schema objects were written by the integration test attempt.

New test file: `backend/test_incident_lifecycle_postgres.py`. It uses fixed host/port/database/data-directory settings and asserts server identity in every connection factory call. `python -m py_compile backend\test_incident_lifecycle_postgres.py` passed. The attempted command was:

```powershell
$env:LIGHTRCA_RUN_POSTGRES_INTEGRATION='1'
.\.venv\Scripts\python.exe -m pytest backend\test_incident_lifecycle_postgres.py -q -x
```

Outcome: **0 lifecycle tests passed, 1 setup error, remaining tests not run due to `-x`**. The first selected test was `TestPostgresLifecycle.test_real_create_uuid_dedup_jsonb_evidence_and_content_hash`. Setup stopped in `_connect_test_database()` before `IncidentLifecycleService.verify_schema()` could issue its own query or any test mutation. The test compared `inet_server_addr()::text` with the bare string `127.0.0.1`; PostgreSQL's text rendering for that cast is `127.0.0.1/32`. A separate read-only `psql` identity query against the same approved target confirmed `lightrca_stage4_disposable|postgres|127.0.0.1/32|55432|C:/Users/Sneha/AppData/Local/LightRCA-PG-Test|PostgreSQL 17.10...`. This matches the loopback server identity; the failure is in the test guard's address normalization, not a database or migration failure. The guard was not weakened or changed, and the integration suite was not retried.

Stage 4B currently has **no real PostgreSQL lifecycle-operation results**. Stage 4C scheduler/multi-worker tests were not started because 4B did not pass. Stage 3's 84 mock-backed regression passes remain a separate prior result and do not count as PostgreSQL integration tests. The next action is review and approval to correct the guard so it safely accepts the canonical IPv4 address representation (while still requiring the exact database, port, data directory, and PostgreSQL 17.10), then rerun 4B from the first test. Until that approval/retest, 4B and 4C remain incomplete.

### Stage 4B follow-up — identity guard corrected; lifecycle integration passed

The approved narrow correction changed only the address expression in `backend/test_incident_lifecycle_postgres.py` from `inet_server_addr()::text` to `host(inet_server_addr())`. The guard still uses exact equality for host `127.0.0.1`, port `55432`, database `lightrca_stage4_disposable`, data directory `C:/Users/Sneha/AppData/Local/LightRCA-PG-Test`, and PostgreSQL 17.10. The exact test database name is distinct from the normal project database `rca_db`; the test does not read project configuration or credentials.

The isolated server was rechecked immediately before each test invocation with:

```powershell
psql.exe -X -v ON_ERROR_STOP=1 -h 127.0.0.1 -p 55432 -U postgres `
  -d lightrca_stage4_disposable -Atc `
  "SELECT current_database(), host(inet_server_addr()), inet_server_port(), current_setting('data_directory'), current_setting('server_version');"
```

Expected and observed identity: `lightrca_stage4_disposable|127.0.0.1|55432|C:/Users/Sneha/AppData/Local/LightRCA-PG-Test|17.10`. Each integration test connection independently checks the same identity before test/service SQL.

First, the formerly failing test was run alone:

```powershell
$env:LIGHTRCA_RUN_POSTGRES_INTEGRATION='1'
.\.venv\Scripts\python.exe -m pytest 'backend/test_incident_lifecycle_postgres.py::TestPostgresLifecycle::test_real_create_uuid_dedup_jsonb_evidence_and_content_hash' -vv -s
```

Result: **1 passed in 0.63s**. The full Stage 4B file was then run from its first test, with no deselection or skip:

```powershell
$env:LIGHTRCA_RUN_POSTGRES_INTEGRATION='1'
.\.venv\Scripts\python.exe -m pytest backend\test_incident_lifecycle_postgres.py -vv -s
```

Result: **11 passed in 3.67s; 0 failed, 0 skipped, 0 errors**. Coverage exercised real PostgreSQL UUID creation and deduplication; JSONB snapshots and hashes; evidence immutability; event idempotency; valid/invalid and stale-version transitions; concurrent optimistic updates over independent connections; manual resolution with unverified recovery; recurrence/reopening and new identity beyond the horizon; concurrent upserts; advisory-lock exclusion and release; failure-run association idempotency/non-causation; transaction rollback caused by a real temporary PostgreSQL trigger; and restrictive foreign-key deletion. The test-created `stage4-*` records are deleted by each test's targeted cleanup; cleanup disables the evidence immutability trigger only within a transaction and re-enables it before commit.

After the integration suite, a read-only identity-guarded cleanup audit found zero rows in incidents, evidence, events, and run associations; zero temporary `stage4_fail_evidence_*` functions; and the evidence immutability trigger enabled (`tgenabled='O'`). The first form of this read-only audit query hit a PostgreSQL type-inference error concatenating its internal `char` trigger state; it was corrected with `tgenabled::text` and passed. No lifecycle implementation defect was observed in these tests.

Existing mock-backed regressions were rerun separately, without setting the PostgreSQL opt-in:

```powershell
.\.venv\Scripts\python.exe -m pytest backend\test_incident_api.py backend\test_incident_lifecycle.py backend\test_incidents.py backend\test_sensitive_redaction.py backend\test_incident_lifecycle_postgres.py -q
```

Result: **84 passed, 11 skipped in 4.70s**. The 11 skips are only the opt-in PostgreSQL integration tests in this non-integration invocation; they passed in the real PostgreSQL run above. `python -m py_compile backend\test_incident_lifecycle_postgres.py` passed. `git diff --check` passed with existing CRLF warnings for `README.md` and `backend/main.py`. No application persistence flag was enabled; only the test-specific `LIGHTRCA_RUN_POSTGRES_INTEGRATION=1` was set for the two PostgreSQL test commands and then removed.

**Stage 4B: PASSED. Stage 4C remains NOT STARTED** pending review. No frontend, application implementation, migration, normal project database, or Kubernetes resource was changed during this Stage 4B follow-up.

### Stage 4C — scheduler and multi-worker reliability validation

Status: **PASSED against the verified isolated PostgreSQL 17.10 database; no production implementation changes were needed.** New test file: `backend/test_incident_scheduler_postgres.py`. All test PostgreSQL connections reuse the Stage 4B identity-checking connection factory, fixed to database `lightrca_stage4_disposable`, host `127.0.0.1`, port `55432`, and data directory `C:/Users/Sneha/AppData/Local/LightRCA-PG-Test`.

Before the run, the test command checked that the parent/normal process did not have `LIGHTRCA_ENABLE_INCIDENT_PERSISTENCE=true` and queried the server identity. The persistence feature flag was set only inside short-lived isolated test workers that exercised the actual FastAPI app lifespan; it was not enabled in the normal application environment.

Stage 4C test command:

```powershell
$env:LIGHTRCA_RUN_POSTGRES_SCHEDULER_INTEGRATION='1'
.\.venv\Scripts\python.exe -m pytest backend\test_incident_scheduler_postgres.py -vv -s
```

Result: **8 passed in 17.92s; 0 failed, 0 skipped, 0 errors**. Tests and evidence:

1. `test_actual_lifespan_starts_only_when_enabled_and_shuts_down_cleanly` — a spawned Python worker entered the real FastAPI lifespan with persistence disabled and confirmed no scheduler task; a separate isolated worker enabled persistence, ran the real scheduler against PostgreSQL, persisted one test incident, then exited with its reconciliation task complete.
2. `test_actual_scheduler_schema_failure_blocks_build_and_writes` — injected a test-only schema-verification exception into the actual scheduler lifecycle; the scheduler recorded `unavailable`, and the candidate builder was not called. The normal valid-schema startup test separately exercised the real database schema verifier.
3. `test_actual_scheduler_retries_after_transient_database_unavailability` — the first isolated connection-factory attempt raised a simulated `psycopg.OperationalError`; the scheduler reported unavailable, waited through its retry backoff, then used real identity-checked PostgreSQL connections and persisted the candidate. The observed retry interval was asserted in the test.
4. `test_actual_scheduler_runs_periodic_ticks_without_overlap` — the actual scheduler ran multiple ticks with a deliberately slow test candidate builder; measured maximum concurrent build activity was one.
5. `test_same_process_overlapping_reconciliation_is_skipped_by_service_lock` — two calls overlapped on one real lifecycle-service instance; the first proceeded to PostgreSQL, while the concurrent call returned skipped without acquiring another connection.
6. `test_actual_scheduler_workers_coordinate_through_postgres_advisory_lock` — two independent spawned backend processes ran the actual app scheduler. A temporary test-only PostgreSQL trigger held the first transaction while the second worker attempted reconciliation. One worker completed; the other reported `skipped_locked`; exactly one active incident was stored.
7. `test_postgres_advisory_lock_releases_after_reconciliation_exception` — a temporary trigger raised inside an actual PostgreSQL transaction after advisory-lock acquisition; the service rolled back, the trigger was removed, and a subsequent reconciliation acquired the lock and succeeded.
8. `test_real_asgi_get_incidents_does_not_reconcile_or_persist` — sent an actual ASGI GET request to `/incidents` with persistence disabled and confirmed HTTP 200 with current candidates while the lifecycle persistence method was not called.

Temporary triggers were dropped by `finally` cleanup, and each test removed only rows from its unique `stage4c-*` namespace. After the run, an identity-checked, read-only audit found zero incident/evidence/event/run-link rows, zero temporary `stage4c_*` functions, zero remaining triggers on `public.incidents`, and the migration's evidence immutability trigger still enabled (`O`).

Existing mock-backed regression command, run with the normal persistence flag unset and both PostgreSQL integration opt-ins unset:

```powershell
.\.venv\Scripts\python.exe -m pytest backend\test_incident_api.py backend\test_incident_lifecycle.py backend\test_incidents.py backend\test_sensitive_redaction.py backend\test_incident_lifecycle_postgres.py backend\test_incident_scheduler_postgres.py -q
```

Result: **84 passed, 19 skipped in 3.90s**. The 19 skips are only opt-in Stage 4B/4C PostgreSQL tests in this separate mock-regression invocation; those suites ran separately against PostgreSQL and passed (11 and 8 tests respectively). `python -m py_compile backend\test_incident_scheduler_postgres.py` passed. `git diff --check` passed with existing LF-to-CRLF working-copy warnings for `README.md` and `backend/main.py`.

No scheduler or lifecycle implementation defect was found in Stage 4C. Database unavailability was simulated at the connection boundary and recovered to a real PostgreSQL connection; this does not simulate a physical PostgreSQL server outage. The schema-invalid case is likewise a controlled verifier failure, while successful schema verification used the real migrated database. Multi-worker claims are supported by independent spawned backend processes, independent PostgreSQL connections, the real advisory lock, and an artificial transaction hold; this is a controlled local concurrency test rather than a production-load test.

**Stage 4C: PASSED. Stage 4 is complete.** The disposable PostgreSQL cluster/database remain intact and running. The existing LightRCA project database, `.env`, Kubernetes resources, frontend, migrations, collector, and normal application persistence setting were untouched. Stop here pending approval for any later stage.

## Stage 5A — Frontend and persistent incident integration audit

**Status: audit complete; no application implementation changed.** This section is based on the checked-in React source, FastAPI routes, lifecycle service, and migration 003 as they currently exist. It does not claim live API/database behavior. Persistence remains feature-flagged and disabled by default.

### 1. Frontend architecture and current behavior

- Framework/build: React with Vite and JavaScript/JSX; the package is ESM and uses `createRoot` in `frontend/LightRCA-frontend/src/main.jsx`. `App.jsx` owns the shell, two page states (`dashboard` and `failure-injection`), incident refresh, selection, and errors. Navigation is local React state, not a routing library.
- Dependencies in `frontend/LightRCA-frontend/package.json` are declared as `latest`; the lockfile pins actual versions. The dashboard source does not use a state-management library or router.
- Main components: `IncidentList.jsx` renders the queue; `Investigation.jsx` renders the selected object's RCA summary, confidence, trust explanation/factors, limitations, evidence, metrics, and timeline; `FailureInjectionCenter.jsx` owns preflight, confirmation, run polling, history, and candidate linking. `styles.css` supplies the existing theme and responsive styles.
- State is local React state. In API mode, `App.jsx` polls the list on `VITE_INCIDENT_REFRESH_MS` (effective minimum 5 seconds, default 30 seconds), keeps one selected object from the list response, and rejects stale refresh generations. It does not request a second details object for dashboard selection. The injection page polls status/history every 2 seconds and separately fetches a candidate list after a run terminates.
- Mock/live switch: `api.js` sets mock mode unless `VITE_USE_MOCK_DATA` is exactly `false`. The example `.env.example` therefore starts in labelled demo mode. `VITE_API_BASE_URL` defaults to `http://localhost:8000`; `VITE_INCIDENT_REFRESH_MS` defaults to 30000. Vite build-time variables are client-visible configuration, not secrets. Failure-injection API methods always call the backend; only incident-list/detail functions use mock data. `mockIncidents.js` contains illustrative incidents and must not be mistaken for live telemetry.
- Loading, empty, and error states exist in `App.jsx`; API errors preserve the last selected data on a failed periodic refresh. Incident content is rendered as React text, which escapes HTML by default; `Investigation.jsx` also sanitizes displayed log text. No `dangerouslySetInnerHTML` use was found in the inspected frontend source.
- Current injection-to-incident relation is a transient candidate lookup: after the run ends, `FailureInjectionCenter.jsx` calls `getLiveIncidents()`, filters the response for the target, and passes the candidate object to the dashboard. It does not call the persistent incident-run association endpoint. A candidate association must not be described as causal proof.

### 2. Existing backend API contracts

The endpoints below are defined in `backend/main.py`; persistence operations are implemented by `backend/incident_lifecycle.py`.

| Endpoint | Current behavior and response | Frontend use today |
|---|---|---|
| `GET /incidents` | With persistence disabled (default), returns the dynamic candidate array from `build_incidents()`. With persistence enabled, returns `{items: [...], next_cursor: string|null}`; default status is active (`detected` or `investigating`), page limit default 50/max 100, optional `status`, `service`, `namespace`, `since`, and opaque `cursor`. Ordering is `last_updated_at DESC, incident_id DESC`. `view=current_candidates` selects the dynamic array. | `getIncidents()` calls this without parameters and `App.jsx` requires an array. |
| `GET /incidents/candidates` | Returns the current dynamic candidate array regardless of persistence mode. | Not currently called by `api.js`; `getLiveIncidents()` currently calls `GET /incidents` instead. |
| `GET /incidents/persistence-status` | In-memory scheduler/feature status such as enabled/status/last attempt/success/error/result. | Not currently used by dashboard. |
| `GET /incidents/{integer}` | Rebuilds candidates and returns one matching full transient candidate; 404 if the integer candidate is no longer in the current window. Integer `/rca` and `/evidence` subroutes expose selected candidate fields. | `getIncident(id)` supports this path in API mode, but current `App.jsx` selects from list objects and does not need the detail call. |
| `GET /incidents/{UUID}` | Persistent flat incident row: `incident_id`, `dedup_key`, `affected_service`, `affected_component`, `namespace`, first/last evidence timestamps, lifecycle `status`, `root_cause_hypothesis`, `confidence`, `trust_score`, `trust_status`, detection/recovery/resolution fields, `version`, and created/updated timestamps. It does not include the full transient RCA report or evidence array. Returns 503 if persistence is disabled; 404 if missing. | Not called. |
| `GET /incidents/{UUID}/history` | `{events: [...]}` with event ID/idempotency key/type, from/to status, actor, occurred time, and details. | Not called. |
| `GET /incidents/{UUID}/evidence` | `{evidence: [...]}`; each stored snapshot includes evidence ID/key, source kind/source record ID, observed time, service/namespace/pod, redacted snapshot, content hash, and capture time. | Not called. |
| `GET /incidents/{UUID}/failure-injection-runs` | `{runs: [...]}`; associations include run ID, link kind, linked time/by, rationale, and `causation_claim: false`. | Not called. |
| `PATCH /incidents/{UUID}` | Persistent lifecycle status transition; body accepts only `status`, `expected_version`, and optional resolution fields (`resolution_kind`, `resolution_reason`). Requires bearer operator capability plus `Idempotency-Key` of at least 16 chars; optimistic version mismatch returns conflict. | No client method or UI. |
| `POST /incidents/{UUID}/failure-injection-runs` | Body accepts `run_id`, `link_kind`, optional `rationale`; validates run against local run history and returns association. Requires same operator bearer capability/idempotency header. Association is explicitly non-causal. | No client method or UI. |

The UUID routes and integer routes use explicit FastAPI path converters, so URL shapes differ by identifier type. Existing integer candidate APIs remain separate. The primary compatibility issue is response-shape selection on `GET /incidents`, not an assumed UUID/int collision.

The backend mutation capability is read from `LIGHTRCA_INCIDENT_OPERATOR_TOKEN`, must be at least 32 characters, is compared using constant time, and is never supplied by current frontend code. If missing/too short, mutations return 503; invalid credentials return 401. CORS allows the two local Vite origins, but CORS/localhost are not authentication. Do not put the operator token in `VITE_*`, browser storage, a checked-in file, or a static bundle.

### 3. Current integration gap and compatibility risks

1. **List contract changes under the feature flag.** `App.jsx` calls `getIncidents()` and rejects non-array results. When `LIGHTRCA_ENABLE_INCIDENT_PERSISTENCE=true`, unfiltered `GET /incidents` returns a page object, so the current UI reports “Incident response was not a list” and cannot render history. The safe frontend contract should explicitly call a candidate endpoint for live candidates and a separate persisted-history endpoint/path/query for UUID records, instead of guessing from shape.
2. **Injection page shares that contract assumption.** `getLiveIncidents()` calls unqualified `GET /incidents`; in persistent mode it receives the page object, while `FailureInjectionCenter.jsx` expects `.filter()` on an array and treats the outcome as no linked candidates after its catch path. Use the existing `/incidents/candidates` endpoint for that live snapshot or an explicit `view=current_candidates` query. Durable run association is a separate authorized operation and must never be inferred from target/time matching.
3. **Persistent rows are not dashboard detail objects.** `Investigation.jsx` expects candidate properties such as `root_cause`, `suspected_service`, `causal_chain`, `recommended_action`, `metrics`, `timeline`, `evidence`, `trust_factors`, and `trust_explanation`. The persistent incident row provides `root_cause_hypothesis`, numeric confidence/trust score and status, but not those narrative/report fields. Persistent evidence and history are separate API requests. Map these contracts explicitly and show unavailable fields as unavailable; do not fabricate narrative, factors, metrics, or timeline from absent data.
4. **Trust-score auditability is incomplete in persisted rows.** Candidate reports contain `trust_factors` and `trust_explanation`, displayed by the current view. Migration 003 stores the score and status but not the factor breakdown/explanation. A persistent history detail cannot currently reproduce the candidate's score explanation from the incident row alone. Stage 5B should either present the persisted score as its stored value with a clear missing-factor state, or propose an additive persistence extension for factors/explanation before claiming full auditability; it must not silently recompute a different score.
5. **Mutations need an operator-only path.** Current `api.js` has only anonymous GET and generic POST helpers; it has no PATCH or authorization/idempotency support. A future lifecycle UI can read persisted history without a token, but status changes and run links must be gated by an operator-only mechanism. A bearer secret entered into frontend configuration is exposed to every browser user and is inappropriate for a shared/static frontend. For a local single-operator demo, require explicit operator setup and keep the capability out of the build and logs; for broader access, add an authenticated server-side identity/proxy boundary before enabling mutations. Origin/Host/loopback checks are defense-in-depth only.
6. **Disabled/unavailable state must be visible.** Persistence is opt-in via `LIGHTRCA_ENABLE_INCIDENT_PERSISTENCE` (default false). UUID endpoints return 503 while disabled, and storage/schema/network errors are surfaced as 503 rather than durable success. Dashboard should show “history unavailable/disabled” distinctly from an empty history list; `GET /incidents/persistence-status` can explain the scheduler state.
7. **Filters/page controls are backend-capable but absent in UI.** Status/service/namespace/since/cursor and 50-item page defaults exist; sort direction is fixed server-side and there is no arbitrary sort parameter. The initial history UI should expose simple status/service/namespace filters and cursor pagination while keeping current live candidates clearly separate.
8. **XSS and data handling.** React's standard text rendering escapes candidate/evidence content and the current investigation sanitizes log excerpts. Preserve text rendering; do not use raw HTML for stored snapshots. Backend redaction is the trust boundary; client sanitation is defense-in-depth. Avoid placing credentials in URLs or telemetry/error messages.

### 4. Recommended Stage 5B UI integration (not implemented)

Keep the existing dashboard and pastel theme. Add a clear `Current candidates` / `Incident history` view switch rather than replacing live candidates with persisted records. Keep existing candidate APIs and integer detail behavior unchanged.

- **API adapter (`frontend/LightRCA-frontend/src/services/api.js`):** add explicit methods for current candidates, persistence status, paged persisted incidents, UUID detail, history, evidence, run associations, and authorized mutations. Normalize HTTP/network/disabled errors without treating them as empty data. Send the operator capability only through a deliberate operator action and never from `VITE_*` build variables; do not ship a long-lived secret in a static client.
- **State/navigation (`App.jsx`):** represent current-candidate list and persisted-history page as distinct typed-by-convention states, with separate loading/empty/error states and stable UUID selection. Keep response snapshots coherent and stale-request protection. On disabled persistence show disabled status, not zero incidents. Do not run reconciliation from a GET.
- **List/detail components (`IncidentList.jsx`, `Investigation.jsx`, new history/detail components):** adapt UUID record fields explicitly. Detail should load `GET /incidents/{UUID}`, `/evidence`, and `/history`; show the immutable evidence snapshots and event timeline with source IDs/timestamps. Mark `root_cause_hypothesis` as a hypothesis. Clearly separate RCA confidence from evidence trust. Show stored trust score/status and explain that factor details are unavailable unless persisted. Show recovery state and verification timestamp without equating resolution with confirmed recovery.
- **Lifecycle controls:** add status transitions only for configured operator mode, include `expected_version` and a fresh `Idempotency-Key`, handle 401/409/503 with reload/disabled messaging, and require manual-resolution reason when applicable. Never automatically resolve because telemetry is quiet.
- **Failure-injection link surface:** display associated run history with `causation_claim=false`; provide association only behind operator auth, explain association is not causation, and keep experiment execution outcome separate from RCA conclusions. Do not infer an association automatically from a coincident timestamp.
- **UI security:** no hardcoded token, no token in query strings/local storage/build output, no HTML injection, keep exact API origin config, and preserve CORS behavior. Current CORS allowlist is `localhost:5173` and `127.0.0.1:5173`; it is not an identity mechanism.

### 5. Stage 5B test plan and likely files

Frontend tests should cover mock/API mode separation, candidate array vs persisted page contract, disabled/503 vs empty history, filters/cursors, UUID selection/detail/evidence/history loading, stale response handling, missing narrative/trust factors, untrusted evidence rendered as text, and incident/run association copy that does not claim causation. Mutation tests should cover token absence, authorization headers kept out of URLs, idempotency key and expected-version submission, 401, 409 conflict refresh, 503 persistence disabled, and manual resolution reason validation. Preserve the existing pure `incidentSelection` and `failureInjectionViewModel` tests.

Likely Stage 5B files (subject to inspection before implementation):

- `frontend/LightRCA-frontend/src/services/api.js`
- `frontend/LightRCA-frontend/src/App.jsx`
- `frontend/LightRCA-frontend/src/components/IncidentList.jsx`
- `frontend/LightRCA-frontend/src/components/Investigation.jsx`
- `frontend/LightRCA-frontend/src/components/FailureInjectionCenter.jsx` only if displaying persisted associations there
- New focused history/detail components and service tests under `frontend/LightRCA-frontend/src/`
- `frontend/LightRCA-frontend/src/styles.css` only for small theme-consistent responsive additions

No backend, migration, collector, configuration, or database change is proposed by this Stage 5A audit. If auditability of trust factors is required for persisted records, that is a separate additive data-contract decision before Stage 5B; do not silently expand scope.

### 6. Minimum viable demonstration

With persistence disabled, use API mode and demonstrate the existing live candidate flow: start backend and collector, confirm `VITE_USE_MOCK_DATA=false` and `VITE_API_BASE_URL=http://localhost:8000`, load a current candidate, select its in-response object, and inspect available RCA/evidence/metrics/timeline. Label this as live candidates, not durable incident history. For durable history, first explicitly apply and validate migration 003 in the approved environment, enable persistence only for that configured demo, verify scheduler status is ready, and then use a separate history view to show persisted UUID records and snapshots. Run-association and status mutation controls remain unavailable until the operator authentication UX is designed and verified. No failure scenario was run as part of this audit.

### Audit boundary and checks

Read-only source inspection covered `frontend/LightRCA-frontend/package.json`, `.env.example`, `README.md`, `src/main.jsx`, `src/App.jsx`, `src/services/api.js`, `src/data/mockIncidents.js`, `src/components/IncidentList.jsx`, `src/components/Investigation.jsx`, `src/components/FailureInjectionCenter.jsx`, `src/services/incidentSelection.js`, `src/services/failureInjectionViewModel.js`, `backend/main.py`, `backend/incident_lifecycle.py`, and `migrations/003_persistent_incident_lifecycle.sql`. No tests, builds, app requests, database connections, or Kubernetes commands were run for this audit. The working tree was inspected and preserved; only this report section is intended to change.

## Stage 5B-1 — Separate live candidate and persisted history APIs

**Status: implemented and regression-tested with mocked lifecycle storage. No frontend, database, or live application changes were made.**

### API responsibilities

- `GET /incidents` is now permanently the dynamic live-candidate API. It always returns `build_incidents()` with its existing integer `incident_id` values and full candidate fields, whether `LIGHTRCA_ENABLE_INCIDENT_PERSISTENCE` is false or true. The legacy `view=current_candidates` value remains accepted. History-only filters/pagination on this route return HTTP 400 with direction to `/incident-history`; they are not silently ignored.
- `GET /incident-history` is the dedicated persisted UUID list. It calls the existing `IncidentLifecycleService.list_incidents()` and retains the existing `{items, next_cursor}` response, default active status, optional `status`, `service`, `namespace`, `since`, `limit` (1–100, default 50), and `cursor`. The service retains its existing `last_updated_at DESC, incident_id DESC` ordering. There is no client-supplied sort parameter in the prior API contract.
- If lifecycle persistence is disabled, `/incident-history` returns HTTP 503 with `Persistent incident lifecycle is disabled.` It does not call the candidate builder or return an empty candidate list. Persistence errors continue through `_incident_service_call()` and return HTTP 503.
- Existing integer detail, RCA, metrics/timeline, and evidence routes are unchanged. Existing UUID detail, history, evidence, run-association, and mutation paths remain unchanged. UUID lifecycle mutation authorization remains the existing bearer capability and `Idempotency-Key` checks; no token was added to frontend code.

### Tests and validation

Changed files for Stage 5B-1: `backend/main.py`, `backend/test_incident_api.py`, and this report. No schema, collector, RCA, or frontend code changed.

Added/updated mocked backend regressions verify: candidate shape and integer IDs with persistence disabled and enabled; the history response shape and UUID identity with persistence enabled; preservation of history filters/pagination forwarding; disabled-history HTTPException status/detail with no fallback; existing integer and UUID detail/history/evidence handler behavior; route registration for `/incident-history`; and unchanged mutation authorization rejection.

Commands:

```powershell
.\.venv\Scripts\python.exe -m pytest backend\test_incident_api.py backend\test_incidents.py -q
.\.venv\Scripts\python.exe -m py_compile backend\main.py backend\test_incident_api.py
git diff --check
```

Results: **66 passed** for the focused backend API and incident detector suites. Python compilation passed. `git diff --check` passed with the repository's existing LF-to-CRLF working-copy warnings for `README.md` and `backend/main.py`.

These are mocked/unit regressions; no PostgreSQL connection or live HTTP server was used. A live HTTP client test was not feasible without installing a missing `httpx2` dependency required by the installed Starlette `TestClient`; dependencies were not installed. The route handler contracts and FastAPI route registration were tested, but transport-level status/serialization still require validation in an environment with an HTTP test client. The disposable database was not needed for a route split, and neither it nor the normal project database was accessed. Persistence remained disabled in the normal environment; test flags were patched only in-process. No Kubernetes scenario was run.

Remaining compatibility note: existing clients that used persistence-specific query parameters on `GET /incidents` must move those requests to `GET /incident-history`. This is the intentional separation; current-candidate consumers remain on the original route.

## Stage 5B-1.1 — HTTP contract verification (blocked)

**Status: HTTP transport verification could not run; stopped without substituting direct handler calls as HTTP evidence.** This follow-up made no application or test-file changes. It did not read `.env`, connect to PostgreSQL, enable normal persistence, or access Kubernetes.

### Dependency check and stop reason

Environment inspection found FastAPI 0.141.1 and Starlette 1.6.0. Neither `httpx2` nor `httpx` is installed in the project virtual environment. The attempted existing-client import:

```powershell
.\.venv\Scripts\python.exe -c "from fastapi.testclient import TestClient; print(TestClient)"
```

failed with Starlette's exact error: `The starlette.testclient module requires the httpx2 package to be installed.` No package was installed or upgraded. Therefore none of the requested HTTP cases (candidate list in either flag state, history 503/enabled schema, integer and UUID detail routes, mutations, transport status codes or route matching over HTTP) is claimed as HTTP-verified.

The existing `backend/test_incident_api.py` tests call route functions directly and use mocked lifecycle storage; they are not HTTP transport tests. The existing `backend/test_incidents.py` tests exercise detector behavior. These suites were run only as regression checks after the missing HTTP dependency was confirmed, not as substitutes for the requested HTTP verification.

### Regression and static checks

```powershell
.\.venv\Scripts\python.exe -m pytest backend\test_incident_api.py backend\test_incidents.py -q
.\.venv\Scripts\python.exe -m py_compile backend\main.py backend\test_incident_api.py
git diff --check
git status --short
```

Results: **66 passed** in the existing mocked/API-handler and detector regression suites; compilation passed; `git diff --check` passed with line-ending warnings for the pre-existing working-copy changes in `README.md` and `backend/main.py`. Git status was inspected; existing modifications and untracked files were preserved. No PostgreSQL-backed test was needed or run.

**Blocker / next step:** provide an approved environment that already contains a compatible HTTP test client (`httpx2`, compatible with the installed Starlette) or approve adding that test dependency. Then rerun the full HTTP matrix against FastAPI's ASGI app with persistence flags patched in-process and lifecycle storage mocked; keep normal persistence disabled. Until then Stage 5B-1.1 remains unverified at the HTTP transport layer.

## Stage 5B-1.2 — Existing HTTP test environment discovery

**Status: suitable existing environment found; no HTTP requests/tests were run. No packages or project configuration were changed.**

### Environments checked

- Project-local environments: searched the repository for `pyvenv.cfg`; only `rca-platform/.venv` was found.
- Windows Python Launcher: `py -0p` lists `C:\Program Files\Python3.11\python.exe` as the sole registered interpreter. Its actual runtime is Python 3.13.1 despite the installation directory name.
- Shell command resolution also lists `C:\msys64\ucrt64\bin\python.exe` (checked) and a `WindowsApps\python.exe` execution alias. The alias was not invoked because it is not an independently verified installed interpreter.

| Environment | Python | FastAPI | Starlette | httpx | httpx2 | pytest | Finding |
|---|---:|---:|---:|---:|---:|---:|---|
| Project `.venv` | 3.13.1 | 0.141.1 | 1.6.0 | absent | absent | 8.3.4 | TestClient import fails |
| Registered/global `C:\Program Files\Python3.11\python.exe` | 3.13.1 | 0.115.6 | 0.41.3 | 0.28.1 | absent | 8.3.4 | Existing compatible TestClient environment found |
| MSYS UCRT64 Python | 3.11.9 | absent | absent | absent | absent | absent | Not suitable |

### Compatibility and project import check

Inspected the project venv's `starlette/testclient.py` (Starlette 1.6.0). It first imports `httpx2`; if unavailable, it falls back to `httpx` and emits a deprecation warning. It raises the observed RuntimeError only when **both** packages are unavailable. Therefore the Stage 5B-1.1 wording that implied `httpx2` alone was strictly required was incomplete: this project venv lacks both packages. The installed global combination (Starlette 0.41.3 and httpx 0.28.1) uses the supported `httpx` TestClient path.

Using the existing global interpreter from the repository root, both `import backend.main` and `import starlette.testclient` completed successfully. This was import-only; no TestClient instance/request, app startup, database connection, or Kubernetes call was performed. Importing the backend did not modify project files. `config/database.py` loads `.env` only inside `get_connection()`; that function was not called and no `.env` was opened.

### Validation boundary and recommendation

No HTTP tests were run, as required for this discovery stage. No database or cluster was accessed, and the normal persistence flag was not changed. The suitable existing interpreter is:

```powershell
& 'C:\Program Files\Python3.11\python.exe'
```

For Stage 5B-1.3, use that interpreter from the project root to run the HTTP contract tests with lifecycle storage mocked and feature flags patched only in-process. Keep the project `.venv` unchanged. The FastAPI/Starlette versions differ from the project venv, so record those versions with the test result; this environment proves the backend imports and TestClient imports, but has not yet executed the HTTP test matrix.

`git diff --check` passed (only existing line-ending warnings were emitted for `README.md` and `backend/main.py`). Git status was inspected; pre-existing changes and untracked files remain preserved. This report is the only file changed in Stage 5B-1.2.

## Stage 5B-1.3 — HTTP contract verification with existing global interpreter

**Status: HTTP route and response contract verified through FastAPI `TestClient` using the existing global interpreter. Lifecycle storage is mocked; this is not PostgreSQL or live-service verification.** The prior Stage 5B-1.1 transport blocker is cleared for this alternate interpreter only. The project's `.venv` dependency set remains without an HTTP client and was not validated over HTTP.

### Environment and isolation

Interpreter used explicitly from the repository root: `C:\Program Files\Python3.11\python.exe`; runtime Python 3.13.1; FastAPI 0.115.6; Starlette 0.41.3; httpx 0.28.1; pytest 8.3.4. The `.venv` was not used. TestClient requests execute in-process through the ASGI app. `IncidentLifecycleService` was replaced with a fake. Persistence was toggled only inside scoped test patches. The TestClient lifespan context was not entered, so the scheduler did not start. No `get_connection()` call, `.env` read, database connection, Kubernetes operation, or external network request was made.

The initial sandboxed TestClient request stalled during Windows asyncio loopback socket-pair startup, before the app route ran. The same focused HTTP suite was then run with permission for this local test-only socket operation; this did not grant external network access.

### HTTP cases and observed results

`backend/test_incident_api.py` now includes actual TestClient requests and asserts status codes plus JSON response fields:

| Case | Observed result |
|---|---|
| Persistence disabled: `GET /incidents` | HTTP 200; array with the existing integer candidate ID and candidate fields |
| Persistence disabled: `GET /incident-history` | HTTP 503; JSON detail `Persistent incident lifecycle is disabled.`; candidate builder not called |
| Persistence disabled: integer detail, `/rca`, `/evidence` | HTTP 200 for all; RCA contains root cause, metrics and timeline; evidence shape is `{evidence: [...]}` |
| Persistence enabled: `GET /incidents` | HTTP 200; still the live candidate array with an integer ID |
| Persistence enabled: `GET /incident-history` | HTTP 200; `{items: [...], next_cursor: ...}`; UUIDs serialize as strings; query filters, `limit`, and `cursor` reach the lifecycle service |
| History page order | HTTP response preserves the supplied newest-to-oldest page fixture and `next_cursor`; service source still specifies `ORDER BY last_updated_at DESC, incident_id DESC`. The mocked HTTP test does not claim PostgreSQL executed that ordering. |
| UUID detail/history/evidence | HTTP 200; UUID detail identity is serialized as a UUID string; event/evidence wrapper schemas match the current API |
| Route separation | Integer `/incidents/17` and UUID `/incidents/<uuid>` resolve to their respective handlers; UUID on the integer `/rca` path and a non-UUID detail path return HTTP 404 |
| Mutation authorization | Missing bearer returns HTTP 401; valid configured bearer plus `Idempotency-Key` returns HTTP 200 and the transitioned `investigating` state |

### Commands and results

Focused HTTP/API test file:

```powershell
& 'C:\Program Files\Python3.11\python.exe' -m pytest backend\test_incident_api.py -x -vv
```

Result: **19 passed in 0.60s**.

HTTP/API plus existing incident detector regressions:

```powershell
& 'C:\Program Files\Python3.11\python.exe' -m pytest backend\test_incident_api.py backend\test_incidents.py -q
```

Result: **69 passed in 0.80s**.

Compilation and repository checks:

```powershell
& 'C:\Program Files\Python3.11\python.exe' -m py_compile backend\main.py backend\test_incident_api.py
git diff --check
git status --short
```

Compilation passed. `git diff --check` passed; Git emitted existing LF-to-CRLF warnings for `README.md` and `backend/main.py`. Git status was inspected and pre-existing modifications/untracked files were preserved.

### Limitations

This verifies actual HTTP routing/status/serialization in FastAPI under **FastAPI 0.115.6 / Starlette 0.41.3 / httpx 0.28.1**, not under the project `.venv` versions **FastAPI 0.141.1 / Starlette 1.6.0** (where both `httpx` and `httpx2` remain absent). Lifecycle list/detail/evidence and mutations use mocked storage; no real database behavior is claimed. Pagination/filter forwarding and response page shape are verified, and the existing SQL sort expression is unchanged, but PostgreSQL sorting was not exercised in this HTTP run. No frontend work was started.

## Stage 5B-2 / 5C — Persistent Incident History Frontend

**Status: implemented as a separate read-only Incident History page.** The live candidate dashboard remains on the existing `/incidents` API contract (integer IDs). The new page calls the UUID history APIs and does not replace, persist, or synthesize live candidates. Persistent history remains controlled by the existing backend feature flag; the frontend does not enable it.

### Frontend behavior and API contract

- Added **Incident History** to the existing top navigation, alongside the dashboard and Failure Injection Center. The page retains the existing mint/peach/lavender visual system and responsive layout.
- `GET /incident-history` is called with backend-supported `status`, `service`, `namespace`, `since`, `limit` and `cursor` query parameters. The UI uses a page size of 50, defaults to `active`, converts the date filter to UTC, and provides cursor-based Previous/Next navigation. Results retain the API's newest-first order.
- Persistent rows use UUID identity. Detail loads from `GET /incidents/{uuid}` and separately reads `/history`, `/evidence` and `/failure-injection-runs`. Integer IDs are rejected by these UUID client methods; existing integer candidate service calls were preserved.
- The UI displays the stored hypothesis, confidence, evidence-quality score/status, lifecycle fields, event records, evidence snapshots and run associations. Missing scores show “Unavailable”; confidence and evidence quality are labeled separately and neither is described as a probability. The UI explicitly says that metrics, traces, a generated RCA narrative and trust-factor breakdown are not part of the stored record.
- Mock mode displays a notice that persistent history is not in the mock dataset and explains that API mode requires `VITE_USE_MOCK_DATA=false`. A 503 remains an explicit persistence-disabled/unavailable error; the page never falls back to live candidates. 401/403 and request/network errors have separate messages, with retry controls.
- Lifecycle controls are intentionally read-only. No operator token is included in the frontend bundle, local storage or requests. The existing server-side bearer capability is not authentication that a static browser client can safely obtain; enabling actions requires an authenticated server-side operator session/credential broker. Read-only linked failure-run associations are labeled explicitly as noncausal.
- Detail subresources fail independently and can be retried. Stale detail requests are ignored. Evidence and event payloads render as escaped text, not raw HTML.

### Files changed in this stage

- `frontend/LightRCA-frontend/src/App.jsx` — navigation/page integration; existing dashboard and Failure Injection Center remain intact.
- `frontend/LightRCA-frontend/src/components/IncidentHistory.jsx` — filters, cursor paging, UUID detail, event/evidence/run display, error states and read-only lifecycle notice.
- `frontend/LightRCA-frontend/src/services/api.js` — history API methods, UUID validation, status-aware request errors and Node-compatible explicit `.js` import; existing candidate methods unchanged.
- `frontend/LightRCA-frontend/src/styles.css` — responsive history styles using the existing theme.
- `frontend/LightRCA-frontend/src/services/incidentHistoryApi.test.js` — API query/path/status/error tests.
- `frontend/LightRCA-frontend/src/components/IncidentHistory.test.js` — rendered mock-mode, history detail, safe text, unavailable-score and read-only/noncausality checks using Vite SSR and React server rendering.
- `PROJECT_STABILIZATION_REPORT.md` — this implementation and validation record.

### Validation

Frontend tests, run with existing Node/Vite/React dependencies (no package installation):

```powershell
node --test src/services/*.test.js src/components/*.test.js
```

Result: **20 passed, 0 failed, 0 skipped**. This includes existing Failure Injection view-model and live candidate selection tests, plus history API contract and rendered view tests. The component render tests use Vite's SSR transform and React server rendering; they do not simulate browser clicks or make real backend requests.

Production build:

```powershell
npm.cmd run build
```

Result: **passed** (`vite v8.3.4`; 25 modules transformed; build completed successfully). Build output is local frontend `dist` output only.

Frontend tests mock `fetch`; no real API, PostgreSQL, Kubernetes or failure-injection execution was used. The history API has already received FastAPI HTTP contract testing under the global Python interpreter as recorded in Stage 5B-1.3, with mocked lifecycle storage; that prior result is not a live database check. Backend implementation and route behavior were not changed in this stage. No `.env` file or credential was read. A browser-based live integration check and authenticated lifecycle mutation workflow remain unverified/not available from this read-only browser integration.

Backend compatibility regression run (existing API and detector suites; lifecycle storage remains mocked in the API tests):

```powershell
& 'C:\Program Files\Python3.11\python.exe' -m pytest backend\test_incident_api.py backend\test_incidents.py -q
```

Result: **69 passed in 0.76s**. The first sandboxed attempt stalled in the local TestClient socket setup and was interrupted; the successful rerun was authorized for that local socket operation only. No database, Kubernetes or external service was contacted. `py_compile` passed for `backend/main.py` and `backend/test_incident_api.py`; `git diff --check` passed with only the pre-existing LF-to-CRLF warnings for `README.md` and `backend/main.py`. Git status was inspected; all prior modified and untracked work remains present.

## Stage 6 — End-to-End Integration and Security Readiness Assessment

**Status: code-level assessment and offline/API-mock regression checks completed. Current real PostgreSQL, running-app and browser integration checks are BLOCKED.** No application code, frontend code, migration, schema, database record, or Kubernetes resource was changed in this stage. Only this report was updated.

### Environment and safe database verification

The previously validated disposable target is exactly database `lighrca_stage4_disposable` (spelled with `lighrca`), host `127.0.0.1`, port `55432`, data directory `C:/Users/Sneha/AppData/Local/LightRCA-PG-Test`, PostgreSQL 17.10. Stage 4A/4B/4C history records that this identity was verified at that time and that migrations 001–003 and real lifecycle tests were validated there. That historical result is not a current Stage 6 connection check.

Current read-only checks found no listener on port 55432, 8000, or 5173. The PostgreSQL 17 data directory and PG_VERSION value 17 exist. pg_ctl status says no server is running. The existing postmaster.pid names PID 20212 and the expected data directory, but Windows process lookup finds no process with that PID; the recorded port is 55432. PostgreSQL binaries are at C:/Program Files/PostgreSQL/17/bin (as recorded by Stage 4). A start attempt with the recorded loopback bind options did not start PostgreSQL: the sandbox first returned Permission denied opening postgres.log; the subsequent attempt reported another server might be running. Follow-up checks still found no server and no listener. The marker appears stale, but it was not removed or edited. Per the Stage 6 safety rule, no connection was attempted and database tests stopped because current server identity cannot be confirmed.

No .env file or existing database credentials were read. No application process was launched: config/database.py:get_connection() calls load_dotenv() on the project-root .env before connecting, so starting the current backend persistence scheduler without first resolving a compliant process-scoped no-dotenv launch would violate this stage's no-.env-read restriction. In addition, the isolated DB is unavailable and the startup scheduler immediately reconciles live candidates when persistence is enabled. The project docs' ordinary commands (python -m uvicorn backend.main:app --reload, python -m collector.main, and npm run dev -- --host 127.0.0.1) were inspected but not executed. The runbook's Failure Injection Center launcher was not used.

The previously recorded exact database identity is retained as historical evidence only:

    lighrca_stage4_disposable | 127.0.0.1 | 55432 | C:/Users/Sneha/AppData/Local/LightRCA-PG-Test | PostgreSQL 17.10

There is no Stage 6 database identity query/result because the server was not available. No Stage 6 real PostgreSQL writes, cleanup, ordering, pagination, or route-to-database results are claimed.

### Frontend/backend integration findings

- The frontend uses VITE_API_BASE_URL (default http://localhost:8000) and VITE_USE_MOCK_DATA (mock data unless explicitly false). The committed example configuration selects mock mode. The Incident History page directs users to API mode and reports a 503 when persistent history is disabled; it does not fall back to live candidates.
- The current application ports were closed, so the real API and UI were not started or reached. No actual /health, /incidents, /incident-history, detail, event, evidence, filter, or pagination request was made in Stage 6.
- Existing FastAPI HTTP contract tests use TestClient with mocked IncidentLifecycleService and mocked candidate builders. They verify integer candidate versus UUID history route separation, response schemas, status codes and mutation authorization, but do not verify stored database results or real telemetry.
- Frontend service tests mock fetch; component tests render with Vite SSR and React server rendering. They verify history view output, error/disabled messaging, safe evidence text, read-only mutation notice, and existing selection/view-model logic, but do not exercise browser interactions.
- No Playwright, Puppeteer, Chrome or Edge executable/dependency was found in the project-local checks. No browser E2E was run. node_modules contains Vite/React but no Playwright/Puppeteer package.
- Mock mode remains the frontend default in frontend/LightRCA-frontend/.env.example; Stage 6 did not read a local .env or launch the app. Mock rendering and existing candidate selection are unit/component tested, not browser-verified.
- Live candidate compatibility is supported by the API contract tests: /incidents remains the integer candidate response when persistence is disabled or enabled, while /incident-history is a distinct UUID response. The test candidate builder/storage are mocks; compatibility against current stored telemetry remains unverified in Stage 6.

### Security readiness and Stage 7 recommendation

Current mutation authorization is a server-side LIGHTRCA_INCIDENT_OPERATOR_TOKEN bearer capability checked with constant-time comparison by _require_incident_operator() in backend/main.py (around line 1340). Persistence must also be enabled. The UUID mutation routes are PATCH /incidents/{incident_uuid} (around line 1625) and POST /incidents/{incident_uuid}/failure-injection-runs (around line 1652); each requires the bearer plus an idempotency key. The token is not included in the React bundle. CORS permits only the two local Vite origins and does not allow credentials; Origin/Host checks are not authentication. The frontend therefore remains read-only.

Recommended Stage 7 design:

1. Establish operator identity through an existing institutional OIDC/SSO provider if one is available. No identity provider is currently configured or verified. Do not turn the static operator bearer into a frontend build variable or local-storage value.
2. Add a backend-for-frontend/session layer, likely in a small backend/operator_auth.py or security/operator_sessions.py module and backend/main.py routes. The backend validates the identity-provider login and retains provider/operator credentials server-side; the browser receives only a random opaque session identifier in an HttpOnly, Secure, SameSite=Strict cookie. Store session-to-operator identity, expiry and revocation server-side; never log tokens or cookies. If local HTTP-only loopback cannot support the required secure cookie guarantees, require HTTPS on the local origin before enabling mutations.
3. Protect both mutation routes with a shared authenticated-operator dependency and explicit role/permission checks. Derive actor from the authenticated identity, not a request payload or constant operator. Keep read-only GET routes separate. Return 401 for missing/expired sessions and 403 for authenticated operators lacking permission.
4. Add a CSRF token bound to the server-side session and require it in a custom request header for PATCH/POST. Also validate exact Origin and, where applicable, Referer; continue to treat CORS as browser policy rather than authentication. Use SameSite=Strict as defense in depth, not as the only CSRF control.
5. Set idle and absolute session lifetimes, rotate the session ID after login/privilege change, invalidate the server-side session at logout, and test expiration/revocation. Keep lifecycle audit actor, idempotency key, and reason checks intact.
6. Likely Stage 7 files: backend/main.py (login/callback/logout and mutation dependencies/routes), a new server-side session/auth module, frontend/LightRCA-frontend/src/services/api.js (same-origin session and CSRF requests), frontend/LightRCA-frontend/src/components/IncidentHistory.jsx (operator controls and auth states), and focused backend/frontend auth tests. Do not implement until the identity provider, HTTPS/local origin, and session-store approach are approved.

### Stage 6 checks and results

Commands run:

    node --test src/services/*.test.js src/components/*.test.js
    npm.cmd run build
    & 'C:\Program Files\Python3.11\python.exe' -m pytest backend\test_incident_api.py backend\test_incidents.py -q
    & '.\.venv\Scripts\python.exe' -c "import sys,fastapi,starlette; print(sys.version.split()[0], fastapi.__version__, starlette.__version__)"
    & 'C:\Program Files\Python3.11\python.exe' -m py_compile backend\main.py backend\test_incident_api.py
    git diff --check
    git status --short

Results: frontend tests **20 passed**; Vite production build **passed** (Vite 8.3.4, 25 modules); backend HTTP/API and incident regression tests **69 passed** under the existing global interpreter. The sandboxed TestClient run stalled at Windows local socket setup, then the same tests passed when authorized for local socket access. Project venv is Python 3.13.1 / FastAPI 0.141.1 / Starlette 1.6.0. Python compilation passed. git diff --check passed with existing LF-to-CRLF warnings for README.md and backend/main.py. Git status was inspected; pre-existing modifications and untracked files remain present. No packages were installed.

Verification categories: **component/service mocks:** passed; **FastAPI HTTP transport:** passed in the existing global interpreter with mocked lifecycle storage; **real PostgreSQL in Stage 6:** blocked before connection; **actual backend/frontend processes:** not started; **browser E2E:** not run; **live telemetry/candidate compatibility:** not verified against current stored telemetry; **Stage 4 PostgreSQL results:** previously verified and recorded, but not revalidated in this stage.

**Blocker / next action:** the disposable PostgreSQL cluster has a stale postmaster.pid and is stopped. Do not remove it based only on the PID check. Have the operator inspect/reconcile that isolated cluster state or provide a fresh disposable PostgreSQL instance with verified identity. Then repeat the exact identity query before Stage 6 DB work. A process-scoped backend launch that demonstrably prevents load_dotenv() from reading the project .env must also be established before starting persistence-enabled FastAPI. Until these prerequisites are resolved, Stage 6 end-to-end integration remains incomplete. No Stage 7 authentication changes were made.

### Stage 6 continuation — isolated cluster, PostgreSQL and real HTTP integration

This continuation supersedes the earlier Stage 6 PostgreSQL blocker for the new, separate Stage 6 cluster only. The old Stage 4 cluster at C:/Users/Sneha/AppData/Local/LightRCA-PG-Test was left untouched. Its stale PID 20212, stopped state and port 55432 were not changed; no connection to it or the normal project database was made by the Stage 6 controlled integration process.

#### New cluster and schema

The process environment's LOCALAPPDATA pointed to a sandbox-specific Packages directory, so that path was not used. The intended user directory C:/Users/Sneha/AppData/Local/LightRCA-PG-Test-Stage6 was inspected and absent before initialization. The first initialization attempt without elevation failed creating that directory with Permission denied and did not create the cluster; the approved elevated retry completed successfully. Commands:

    & 'C:\Program Files\PostgreSQL\17\bin\initdb.exe' -D 'C:\Users\Sneha\AppData\Local\LightRCA-PG-Test-Stage6' -U postgres --auth-local=trust --auth-host=trust --encoding=UTF8 --no-locale
    & 'C:\Program Files\PostgreSQL\17\bin\pg_ctl.exe' -D 'C:\Users\Sneha\AppData\Local\LightRCA-PG-Test-Stage6' -l 'C:\Users\Sneha\AppData\Local\LightRCA-PG-Test-Stage6\postgres.log' -o '-h 127.0.0.1 -p 55433 -c listen_addresses=127.0.0.1' start

The running server was checked before database creation and again before migrations/catalog operations. Observed values: PostgreSQL 17.10; database bootstrap identity postgres, then database lighrca_stage6_disposable; address exactly 127.0.0.1; port exactly 55433; data directory exactly C:/Users/Sneha/AppData/Local/LightRCA-PG-Test-Stage6; pg_ctl PID 20688; listener only at 127.0.0.1:55433. The database identity query used current_database(), host(inet_server_addr()), inet_server_port(), current_setting('data_directory'), and version(). No password was used with the cluster's initdb-configured local trust authentication.

The new disposable DB initially contained no telemetry_metrics prerequisite or telemetry_logs table. After verifying database identity, only this Stage 6 database received a minimal telemetry_metrics base fixture required by migration 001 and a minimal telemetry_logs fixture table needed by the existing candidate builder. The table definition matched the current candidate query/collector insert fields; it was not a migration change. Migrations ran in order, each with psql -X -v ON_ERROR_STOP=1 and a fresh exact identity assertion:

    psql -X -v ON_ERROR_STOP=1 -h 127.0.0.1 -p 55433 -U postgres -d lighrca_stage6_disposable -f migrations/001_metric_identity_deduplication.sql
    psql -X -v ON_ERROR_STOP=1 -h 127.0.0.1 -p 55433 -U postgres -d lighrca_stage6_disposable -f migrations/002_service_readiness_evidence.sql
    psql -X -v ON_ERROR_STOP=1 -h 127.0.0.1 -p 55433 -U postgres -d lighrca_stage6_disposable -f migrations/003_persistent_incident_lifecycle.sql

All three completed successfully. IncidentLifecycleService.verify_schema() returned ready=true for incident_events, incident_evidence, incident_failure_injection_runs and incidents. Read-only catalog checks showed the expected telemetry and incident tables, 19 public indexes in the resulting disposable fixture/schema, and the enabled trg_incident_evidence_immutable trigger. No migration file was changed and the old cluster/database were not used.

#### Isolated application configuration and actual HTTP results

The project .venv versions used were Python 3.13.1, FastAPI 0.141.1 and Starlette 1.6.0; uvicorn 0.52.4 and psycopg 3.3.6 were present. The Stage 6 FastAPI process was launched on loopback port 8001 with process-scoped DB settings naming only lighrca_stage6_disposable, LIGHTRCA_ENABLE_INCIDENT_PERSISTENCE set to true or false as required, and no-op patched config.database.load_dotenv before importing backend.main. This prevented project-root .env loading without modifying source/configuration. The DB password setting was only a temporary non-secret placeholder required by get_connection's nonempty-setting check; host authentication was trust. No environment values were printed or logged. Scheduler interval was temporary and process-scoped.

To exercise the real candidate builder, test-only error log fixtures were inserted into the Stage 6 telemetry_logs table in namespace stage6-integration-20261106. Twelve fixture rows total were created during the test (four per fresh-window pass), with only frontend and checkoutservice identities and marked stage6_test in JSON payloads. This is synthetic telemetry fixture data, not collector-produced/live telemetry. The persistence scheduler created two real PostgreSQL incident records from the current-window fixture set.

Observed real requests to the controlled Stage 6 backend at 127.0.0.1:8001:

- Persistence enabled: GET /health returned 200. GET /incidents/persistence-status returned 200 with enabled=true, status=ready, no error and last_result persisted=2.
- GET /incidents returned two live candidate objects with integer JSON IDs (PowerShell parsed them as Int64): 1584488340194186 for checkoutservice and 1960630496786137 for frontend. Their root-cause hypotheses and evidence counts were present.
- GET /incident-history?status=active&namespace=stage6-integration-20261106&limit=1 returned one UUID record and a next_cursor. Using that cursor returned the distinct second record and no next cursor. Filtering by service=frontend, the Stage 6 namespace, and a since timestamp returned exactly the frontend incident.
- Persisted UUIDs: f9881add-ef46-49ac-96a5-ab5e244cd946 (frontend) and 358bf8ea-1079-470e-ad8d-4a586b89fd91 (checkoutservice). For both, detail, history, evidence and failure-injection-run association endpoints returned HTTP 200; the records had event and evidence rows, and zero run associations. One displayed trust_status was sufficient; no causal run association was created.
- Direct SQL ordering, after rechecking exact database identity, matched the endpoint's ORDER BY last_updated_at DESC, incident_id DESC order. Both rows shared the last_updated_at value, so the UUID descending tie-break placed f9881add… before 358bf8ea…, matching the two API pages.
- A request for a nonexistent UUID returned HTTP 404.
- With the same isolated DB process restarted and persistence disabled, GET /incidents/persistence-status returned 200 with enabled=false/status=disabled; GET /incident-history returned the documented HTTP 503 and did not fall back; GET /incidents still returned two integer candidate IDs (2991098603596499 checkoutservice, 1592987607031288 frontend). Candidate detail/RCA/evidence had also returned real HTTP 200 responses during enabled mode: candidate 1584488340194186 returned RCA hypothesis “Possible Checkout Service or dependency failure”, two timeline entries, two evidence records and zero metrics.

No telemetry metrics were seeded, so zero correlated metric samples is expected and is not evidence of health. The optional local Ollama service was not running; rule-based RCA returned its hypothesis and did not block lifecycle persistence. The candidate list/detail RCA requests were slow because the optional local explanation call waited for its connection timeout; no external LLM endpoint was called.

#### Vite and browser verification

Vite was started using only process-scoped settings VITE_USE_MOCK_DATA=false and VITE_API_BASE_URL=http://127.0.0.1:8001, bound to 127.0.0.1:5173. Vite returned HTTP 200 for its app HTML, and its transformed API module contained the Stage 6 backend URL. This proves the configured Vite server/module served the target, not that a browser rendered it or that a browser request succeeded.

Browser E2E remains **NOT VERIFIED**. The existing Edge LightRCA window initially showed the app at localhost:5173 with zero candidates. Computer-use automation attempted to navigate to the exact Stage 6 URL but then stopped with the tool message that it could not determine the current browser URL. The automation instructions required stopping, so no further UI actions were taken. No Playwright/Puppeteer package was installed; none was present. Mock mode remains covered by the 20 frontend Node/Vite SSR tests, but no browser mock-mode test was performed.

An unexpected pre-existing process was also found on port 8000: PID 27660, command line python -m backend.local_server, started 2026-11-04. Its OpenAPI lacked the current /incident-history and persisted UUID routes. It was not stopped or modified. Before this mismatch was identified, read-only GETs were sent to port 8000 for /health, /incidents/persistence-status, /incidents, and /incident-history; observed responses included a healthy result, 422 for the status path, an empty candidate list and 404 for history. The process's database configuration was not inspected, so it cannot be confirmed whether its /incidents request reached the normal project DB. No mutation request was sent. After identifying it, all controlled Stage 6 requests used only port 8001. This is a safety caveat and a reason to avoid relying on the pre-existing port-8000 process until its owner verifies its target.

Port 5173 also had a wildcard listener, PID 15440, in addition to the Stage 6 Vite loopback listener. Only the Stage 6-owned Vite session was stopped; the pre-existing wildcard listener was left untouched. The Stage 6 backend and Vite sessions exited on Ctrl+C. PostgreSQL remains running at PID 20688 on 127.0.0.1:55433 as requested.

#### Test data cleanup and final state

Before cleanup, identity-guarded read-only counts showed exactly two incidents total (both in the Stage 6 namespace), twelve telemetry log rows total (all in the Stage 6 namespace), and zero metrics/readiness rows. No foreign-namespace evidence, event or run-link records existed. After stopping the Stage 6 backend, a single transaction asserted these ownership counts, disabled the immutable evidence trigger only for cleanup, deleted the Stage 6 run-link/event/evidence/incident records and twelve logs, re-enabled the trigger, and committed. The delete counts were 0 run links, 14 events, 12 evidence snapshots, 2 incidents and 12 telemetry log rows. Post-cleanup counts were zero for incidents, telemetry logs, evidence, events and run links. IncidentLifecycleService.verify_schema() still returned ready=true. The test-created telemetry_logs and telemetry_metrics prerequisite table definitions remain in the disposable DB to allow reuse; the database was not dropped.

### Stage 6 final validation and boundaries

The same focused regression commands were rerun after Stage 6:

    node --test src/services/*.test.js src/components/*.test.js
    npm.cmd run build
    & 'C:\Program Files\Python3.11\python.exe' -m pytest backend\test_incident_api.py backend\test_incidents.py -q
    & '.\.venv\Scripts\python.exe' -c "import sys,fastapi,starlette; print(sys.version.split()[0],fastapi.__version__,starlette.__version__)"
    & 'C:\Program Files\Python3.11\python.exe' -m py_compile backend\main.py backend\test_incident_api.py
    git diff --check

Results: frontend tests **20 passed**; production build **passed** (Vite 8.3.4, 25 modules); backend API/incident regressions **69 passed** using TestClient and mocked lifecycle storage; compilation passed; diff check passed with the pre-existing README.md/backend/main.py line-ending warnings. An initial backend TestClient attempt stalled in sandbox socket setup; the authorized local-socket rerun passed.

Stage 6 separation: frontend/component/service tests are mocks; backend regression HTTP tests use mocked lifecycle service; the real PostgreSQL work above used the isolated PostgreSQL 17.10 Stage 6 DB and real lifecycle service; real HTTP integration used the isolated Uvicorn process at 8001 and database at 55433; Vite static/module HTTP was verified; **browser E2E and actual collector/Kubernetes telemetry remain unverified**. The old Stage 4 cluster remains untouched and stopped. No authentication, lifecycle mutation controls, deployment changes, or source-code changes were made in Stage 6. Exact Stage 6 changed file: PROJECT_STABILIZATION_REPORT.md only.

### Stage 7B — Backend authentication foundation

**Status: implemented and mocked-tested; migration 004 is not applied and real PostgreSQL/HTTPS/browser validation has not been performed.** Changed files for this stage: `backend/operator_auth.py`, `backend/main.py`, `backend/test_operator_auth.py`, `backend/test_incident_api.py`, `migrations/004_operator_sessions.sql`, and this report. No frontend, collector, existing migration, database record, or Kubernetes resource was changed.

#### Implementation

Migration `004_operator_sessions.sql` is additive and independent of migration 003 and the incident-persistence feature flag. It creates `public.operator_sessions` for a SHA-256 session-ID verifier, operator identity, constrained permission list, server-side CSRF token, creation/last-seen times, idle and absolute expiry, and revocation. It adds an active-expiry index. `public.operator_login_attempts` holds one shared single-operator throttle bucket so attempts are coordinated across backend workers without storing client addresses or usernames. The migration is transactional and has not been applied to any database.

`backend/operator_auth.py` provides PBKDF2-HMAC-SHA256 password verifier validation and verification, opaque 256-bit random session IDs, hash-only session-ID storage, server-side sessions, login throttling (five attempts per 15-minute window), idle/absolute expiration, revocation, login rotation, and session-bound CSRF validation. The password hashing work factor is 600,000 iterations; this follows the current [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html) PBKDF2-HMAC-SHA256 guidance. Session database connections read explicit process `DB_*` settings directly and do not call the project dotenv loader. Storage/configuration failures map to generic fail-closed errors.

`backend/main.py` adds `POST /auth/login`, `GET /auth/session`, and `POST /auth/logout`. Cookies use `__Host-lightrca_session`, `Secure`, `HttpOnly`, `Path=/`, `SameSite=Strict`, and no `Domain`. Login and state-changing browser requests require direct HTTPS, an exact configured HTTPS loopback Origin, matching local Host, no forwarding headers, and a loopback peer. CSRF is checked from `X-CSRF-Token` for logout and mutations. When operator auth is enabled, incident list/search/detail/history/evidence reads require `incident:read`; auth-disabled read behavior and response schemas remain unchanged. The lifecycle status and failure-run association mutations require `incident:write`; failure-injection reconcile/confirm/start require `failure-injection:run`, in addition to their existing local access checks. The previous bearer-token path is not accepted as a session fallback; the audit actor comes from the session principal (`local-operator`). CORS credentials are enabled only for the existing exact local UI origins plus their HTTPS forms.

Authentication is **disabled by default** (`LIGHTRCA_OPERATOR_AUTH_ENABLED=false`). To enable it later, configure a valid backend-only `LIGHTRCA_OPERATOR_PASSWORD_HASH`, exact `LIGHTRCA_OPERATOR_ALLOWED_ORIGINS` (currently limited to `https://localhost:5173` and `https://127.0.0.1:5173`), and bounded `LIGHTRCA_OPERATOR_SESSION_IDLE_SECONDS` / `LIGHTRCA_OPERATOR_SESSION_ABSOLUTE_SECONDS`. Session storage requires explicit process `DB_HOST`, `DB_PORT`, `DB_NAME`, `DB_USER`, and `DB_PASSWORD` values and migration 004. No values or credentials were read or set during this stage. Auth-disabled or invalid configuration returns 503; missing/invalid session returns 401; insufficient permission or CSRF/Origin failure returns 403; rate limiting returns 429; unavailable session storage returns a generic 503. Existing live candidate and UUID history route schemas remain unchanged; no frontend login or lifecycle controls were added.

#### Validation and boundaries

Commands run with `C:\Program Files\Python3.11\python.exe` (runtime Python 3.13.1):

    & 'C:\Program Files\Python3.11\python.exe' -m pytest backend\test_operator_auth.py -q
    & 'C:\Program Files\Python3.11\python.exe' -m pytest backend\test_incident_api.py backend\test_incidents.py -q
    & 'C:\Program Files\Python3.11\python.exe' -m py_compile backend\main.py backend\operator_auth.py backend\test_operator_auth.py backend\test_incident_api.py
    git diff --check
    git status --short

Results: focused auth tests **20 passed**; existing incident API and detection regressions **69 passed**; compilation passed; `git diff --check` passed with the existing LF-to-CRLF warnings for README.md and backend/main.py. A TestClient-based regression run needed the previously documented local socket permission and passed. Auth-store tests use an in-memory fake; no PostgreSQL integration test ran. An exploratory ASGI transport test stalled, so it was removed; the final new endpoint tests invoke handlers and inspect route registration/cookie attributes, not a real HTTPS transport. Thus Secure cookie behavior on an actual browser/TLS connection is **not verified**.

No database operation was performed, so no disposable database identity was used or claimed. Stage 4 and Stage 6 clusters/databases were not contacted; migration 004 remains unapplied. Incident persistence was not enabled outside mocked test configuration. No live lifecycle mutation, failure injection, service start/stop, or `.env` read occurred. Git status was inspected and existing modifications/untracked files were preserved.

Remaining work: apply and validate migration 004 only after a fresh exact identity check against an approved disposable PostgreSQL database; test the SQL store across independent backend workers; configure and verify trusted local HTTPS before enabling authentication; add frontend login/session/CSRF handling and browser tests; decide whether persisted read-only incident endpoints also require `incident:read` before production rollout. Do not enable the feature until these are completed.

### Stage 7B.1 — isolated PostgreSQL authentication validation

**Status: disposable PostgreSQL validation passed for the auth storage and cross-process behaviors covered below. Normal application auth and incident persistence remain disabled; no normal, Stage 4, or Stage 6 database was used.**

#### Isolated database and migration

A fresh PostgreSQL 17.10 cluster was created at `C:/Users/Sneha/AppData/Local/LightRCA-PG-Test-Stage7B1`, listening only on `127.0.0.1:55434`. The dedicated database is `lighrca_stage7b1_auth_disposable`. Before migration and before the integration tests, the server/database identity was independently checked with `current_database()`, `host(inet_server_addr())`, `inet_server_port()`, `current_setting('data_directory')`, and `version()`. The observed identity was exactly `lighrca_stage7b1_auth_disposable | 127.0.0.1 | 55434 | C:/Users/Sneha/AppData/Local/LightRCA-PG-Test-Stage7B1 | PostgreSQL 17.10`. No `.env` or existing database credentials were read. The cluster used its local trust-auth test setup; the integration test supplies only explicit test-process connection settings.

Migration 004 was applied to this new database only, after identity verification, using:

    & 'C:\Program Files\PostgreSQL\17\bin\psql.exe' -X -v ON_ERROR_STOP=1 -h 127.0.0.1 -p 55434 -U postgres -d lighrca_stage7b1_auth_disposable -f migrations\004_operator_sessions.sql

It completed with `BEGIN`, creation of `operator_sessions`, its active-expiry index, creation of `operator_login_attempts`, and `COMMIT`. Migrations 001–003 were not applied because migration 004 is independent and requires no incident/telemetry schema. Both expected tables were subsequently present in `public`.

#### Real PostgreSQL integration tests

Added `backend/test_operator_auth_postgres.py`, opt-in only through the process-scoped `LIGHTRCA_STAGE7B1_PG_TEST=true` setting. Each test connection, including connections in independently launched Python child processes, checks the exact database, address, port, data directory, and version before test SQL. The test refuses to proceed unless both auth tables exist and are empty. It verifies actual hash-only session-ID persistence (including absence of a raw `session_id` column), lookup and revocation visible from another process, idle and absolute expiry, session rotation, login throttling shared with another process, CSRF validation against a real stored session, and rejection of expired/unknown sessions before a protected lifecycle operation. Database unavailability is tested with an injected failing connection factory, not by stopping or altering PostgreSQL. Authentication-disabled live-candidate read compatibility is checked with the existing handler and mocked candidate builder; it does not enable application persistence.

The first run exposed a test-fixture issue: its simulated expired row violated migration 004's `created_at <= last_seen_at <= idle_expires_at` check. The test fixture was corrected to set a coherent sequence of past timestamps; no production code or migration was changed. The final exact command was:

    & '.\.venv\Scripts\python.exe' -c "import os, pytest; os.environ['LIGHTRCA_STAGE7B1_PG_TEST']='true'; raise SystemExit(pytest.main(['backend/test_operator_auth_postgres.py', 'backend/test_operator_auth.py', '-q']))"

Result: **26 passed** (6 opt-in PostgreSQL integration tests and 20 existing auth tests), using the project virtual environment. The first sandboxed attempt could not open loopback sockets (`Permission denied`); the authorized rerun against the identity-checked disposable database completed. The authentication-disabled compatibility test uses a mocked candidate builder; it is not a live API/database integration check. The store-outage assertion also uses a mocked failed connection factory. Session CRUD, expiry, rotation, throttling, and stored CSRF evidence were exercised against real PostgreSQL.

After the passing run, an identity-checked read-only query confirmed the same PostgreSQL 17.10 server and database; `operator_sessions` and `operator_login_attempts` both had **0 rows**, confirming test cleanup. No other database records were created. The isolated cluster/database remain available; they were not dropped or stopped.

Compilation command:

    & '.\.venv\Scripts\python.exe' -m py_compile backend\operator_auth.py backend\test_operator_auth_postgres.py backend\test_operator_auth.py

Result: passed. `git diff --check` passed; Git emitted only existing LF-to-CRLF warnings for `README.md` and `backend/main.py`. Working-tree status was inspected; pre-existing changes and untracked files were preserved.

#### Boundaries and remaining validation

No HTTPS server or browser was started, so Secure cookie behavior over actual HTTPS and browser login/logout/CSRF flows remain unverified. The protected-operation check invokes the backend auth guard directly with a real PostgreSQL session; it is not an HTTP transport test. The disposable DB verifies shared storage across separate Python processes, but no multi-worker production backend was started. The unavailable-storage behavior is mocked. No application authentication feature flag was enabled, no incident persistence was enabled, and no frontend, Kubernetes resource, normal project database, or database schema other than additive migration 004 on this disposable cluster was touched.

### Stage 7C — frontend operator authentication and HTTPS readiness

**Status: frontend session experience implemented behind an explicit non-secret opt-in. Browser authentication remains NOT READY because this machine/project has no established trusted HTTPS configuration. Authentication was not enabled in the normal backend or frontend environment.**

#### HTTPS readiness finding

The existing `frontend/LightRCA-frontend/package.json` provides the default Vite dev/build scripts and there is no Vite configuration file setting `server.https`. The frontend API default in `src/services/api.js` is `http://localhost:8000`. The supported backend launcher `backend/local_server.py` binds loopback but creates Uvicorn without TLS certificate/key options. The Stage 7B backend correctly requires direct HTTPS and exact configured HTTPS loopback origins, and uses a Secure, HttpOnly, SameSite=Strict `__Host-` session cookie; weakening these settings would make browser login unsafe or nonfunctional.

Read-only tooling discovery found OpenSSL but no `mkcert` or `dotnet` development-certificate tool. No localhost/127.0.0.1 certificate was found in the inspected current-user personal/root or local-machine root certificate stores, and no certificate/key files were found under the inspected backend/frontend source directories. No certificate was generated, read, copied, trusted, or committed. Existing HTTPS cannot therefore be established and verified safely in this task. The intended minimal later setup is an OS-trusted localhost development certificate kept outside Git, used by both Vite and the loopback FastAPI listener, with matching `https://localhost` page/API origins. That setup requires certificate provisioning and backend/Vite TLS configuration; it remains a prerequisite rather than being improvised here.

#### Frontend behavior and security

Added the single-operator login screen, startup session check, authenticated/unauthenticated gate, logout control, retryable auth-storage-unavailable state, and an explicit HTTPS-not-ready screen. The non-secret build flag `VITE_OPERATOR_AUTH_ENABLED` is false unless explicitly set to `true`. With the default, the existing dashboard remains in its prior unauthenticated mode and its header explicitly says “Sign-in disabled · HTTPS setup pending.” If the flag is enabled but the browser page or API is HTTP, cross-host, or outside the allowed loopback hostnames, the app shows the not-ready screen; it does not send a password or downgrade transport. The auth service independently enforces the same transport check before login, session, or logout requests.

All shared API requests now use `credentials: 'include'`. The opaque session ID remains solely in the backend-managed HttpOnly cookie. The CSRF token is held in module memory only and attached to every state-changing shared API request; it is cleared on logout, unauthenticated/expired session, and 401. A protected request that receives 401 is not retried; it dispatches session expiry and removes the authenticated UI. Login errors do not incorrectly trigger the session-expired event. The UI transport guard accepts only the exact backend HTTPS origins `https://localhost:5173` or `https://127.0.0.1:5173`, requires the API to use HTTPS on the same loopback hostname, and rejects URL credentials, queries, and fragments. The UI distinguishes 401 session/credential failures, 403 origin/permission denials, and 503 auth/storage unavailability. Incident History explains missing `incident:read` permission and stays read-only; lifecycle controls remain disabled. No password, cookie value, CSRF token, bearer token, or operator secret is placed in localStorage/sessionStorage or a Vite variable.

The backend already exposes `POST /auth/login` with `{password}`, `GET /auth/session`, and `POST /auth/logout`; success responses include `authenticated`, `operator_id`, `permissions`, `csrf_token`, and expiry timestamps. Logout expects `X-CSRF-Token`. Existing CORS configuration permits credentials only for the exact configured HTTP/HTTPS localhost origins; auth itself still requires the HTTPS origin. No backend endpoint, auth rule, cookie attribute, migration, or credential configuration was changed. Auth remains disabled by default; migration 004 remains applied only on the disposable Stage 7B.1 database described above.

#### Changed files and validation

Stage 7C source files changed:

- `frontend/LightRCA-frontend/src/services/api.js`
- `frontend/LightRCA-frontend/src/services/authSessionToken.js` (new)
- `frontend/LightRCA-frontend/src/services/operatorAuth.js` (new)
- `frontend/LightRCA-frontend/src/hooks/useOperatorAuth.js` (new)
- `frontend/LightRCA-frontend/src/components/OperatorAuthScreens.jsx` (new)
- `frontend/LightRCA-frontend/src/App.jsx`
- `frontend/LightRCA-frontend/src/components/IncidentHistory.jsx`
- `frontend/LightRCA-frontend/src/components/IncidentHistory.test.js`
- `frontend/LightRCA-frontend/src/services/operatorAuth.test.js` (new)
- `frontend/LightRCA-frontend/src/styles.css`
- this report

Commands and results, from `frontend/LightRCA-frontend`:

    node --test src/services/*.test.js src/components/*.test.js
    npm.cmd run build

Frontend tests: **33 passed, 0 failed, 0 skipped**. Tests use mocked Fetch responses, controller-state tests, and server-rendered component states; they verify login/session/logout contracts, credential inclusion, in-memory CSRF propagation/clearing, HTTP/mixed-content rejection, auth-state gating, 401/403/503 display, and existing Incident History behavior. They do not exercise a live backend or browser. Vite emitted `WebSocket server error: Port 24678 is already in use` during the test run; this did not fail tests and the existing listener was not inspected or changed. Production build: **passed**, Vite 8.3.4, 29 modules transformed.

No backend files changed, so no backend regression suite or Python compilation was run for Stage 7C. No package was installed. No real HTTP auth request, HTTPS browser cookie exchange, or browser E2E login was performed; those behaviors remain **unverified** until trusted HTTPS is provisioned for both frontend and backend. Stage 7D lifecycle UI controls remain out of scope.

### Stage 7C.1 — Trusted local HTTPS configuration

**Status: certificate provisioned and its Windows trust chain verified; HTTPS endpoint and browser authentication verification are blocked because the configured ports are already occupied by pre-existing processes. Those processes were left untouched.**

#### Certificate and trust

The existing Windows PowerShell certificate cmdlets were used; no package or certificate tool was installed. A self-signed development certificate for `DNS:localhost` was created and placed in the current user's trusted root store. Certificate files are outside the repository under `%LOCALAPPDATA%\LightRCA-HTTPS`:

- Public certificate: `localhost.pem` and `localhost.cer`.
- Private key: `localhost-key.pem` (private material was not read into or printed in this report).
- Windows certificate thumbprint: `7D7B5E29922F222238F0DD56765144D3A322952B`.
- Subject: `CN=localhost`; SAN: `DNS Name=localhost`.
- Validity: 2026-11-06 09:51:09 UTC through 2027-11-06 10:01:07 UTC.
- A read-only `X509Chain.Build` check against `Cert:\CurrentUser\Root` returned `true` with no chain status errors. The SAN was inspected. Earlier key-pair verification confirmed that the certificate and private key correspond; their contents are not recorded here.

The certificate is for `localhost` only. Both services are configured to use that hostname. The backend still binds to `127.0.0.1`, while browser/API URLs use `localhost`; no LAN bind is introduced. TLS paths must be supplied process-scoped through `LIGHTRCA_HTTPS_CERT_FILE` and `LIGHTRCA_HTTPS_KEY_FILE`. Neither application loads project `.env` files for this configuration. The private key remains outside Git; the observed ACL was limited to the current user and SYSTEM.

#### Configuration implemented

- `frontend/LightRCA-frontend/vite.config.js` enables HTTPS for Vite dev/preview on `https://localhost:5173`, with `strictPort` and no HTTP fallback. It disables Vite `.env` loading and requires absolute certificate/key paths outside the repository.
- `backend/local_server.py` requires the same external TLS files and starts Uvicorn with TLS on the fixed loopback bind `127.0.0.1:8000`. Missing or invalid TLS configuration fails closed instead of launching HTTP.
- Frontend API defaults use `https://localhost:8000`; the operator-auth frontend guard allows only the matching `https://localhost:5173` page and `https://localhost:8000` API origins.
- Backend CORS, auth Origin validation, and the Failure Injection Center transport guard are narrowed to the exact `https://localhost:5173` origin. State-changing injection requests require direct HTTPS. Existing CSRF checks and the `__Host-` cookie contract (Secure, HttpOnly, SameSite=Strict, Path=/, no Domain) were not weakened.
- Authentication and incident persistence remain disabled by default. No database, `.env`, Kubernetes resource, or existing service configuration was accessed or changed.

#### Validation and blocker

Certificate inspection and trust validation succeeded as described above. Endpoint validation could not safely be performed: a read-only host-level listener check found `127.0.0.1:8000` owned by pre-existing Python PID `27660`, and `0.0.0.0:5173` owned by pre-existing Node PID `15440`. The initial sandbox view did not see these listeners; the host-level query did. Neither process was contacted, stopped, or modified. Because Vite uses `strictPort`, launching on the configured ports would conflict with an existing listener; no controlled server was started and no request was sent to either process.

- Certificate subject/SAN/validity and key-pair correspondence: **verified**.
- Windows trust chain: **verified** (`X509Chain.Build=true`).
- Frontend HTTPS endpoint: **not verified**, blocked by the existing listener on port 5173.
- Backend HTTPS endpoint and TLS-client certificate validation: **not verified**, blocked by the existing listener on port 8000.
- Exact-origin CORS over live HTTPS: **not verified**; source configuration and offline tests cover the allowlist, but no live endpoint was contacted.
- Cookie attributes and CSRF/Origin safeguards: **covered by existing tests/source inspection**, not verified through an actual HTTPS browser exchange.
- Browser login/session/logout: **not verified**.

Offline validation already completed for this stage:

    & '.\.venv\Scripts\python.exe' -m pytest backend\test_local_server.py backend\test_operator_auth.py -q
    & '.\.venv\Scripts\python.exe' -m pytest backend\test_failure_injection.py -q -k local_access_requires_loopback_exact_https_origin_and_https_transport
    & '.\.venv\Scripts\python.exe' -m py_compile backend\local_server.py backend\main.py backend\operator_auth.py backend\test_local_server.py backend\test_failure_injection.py
    node --test src/services/*.test.js src/components/*.test.js
    npm.cmd run build
    git diff --check

Results: local-server and auth tests **24 passed**; HTTPS/loopback injection-origin regression **1 passed, 47 deselected**; Python compilation passed; frontend tests **33 passed**; Vite production build passed (29 modules transformed); `git diff --check` passed. The frontend test run emitted a non-failing warning that WebSocket port 24678 was already occupied; that listener was not inspected or touched. Tests/build do not establish live endpoint or browser authentication behavior. No dependencies were installed.

The current blocker is the pre-existing owners of ports 5173 and 8000. The safe next step is for the operator to identify and, if appropriate, stop those services through their normal workflow, then rerun the HTTPS endpoint checks. This implementation does not automatically select alternate ports because the exact Origin and cookie deployment contract is intentionally fixed to `https://localhost:5173`.

### Stage 7C.2 — Controlled listener resolution and live HTTPS verification

**Status: listener ownership is verified for both ports, but shutdown was not performed and live HTTPS verification remains blocked.**

#### Listener ownership (read-only)

The host-level process query matched the previously recorded PIDs:

- Port 5173, PID 15440: `node.exe` at `C:\Program Files\nodejs\node.exe`; command line runs this repository's `frontend\LightRCA-frontend\node_modules\.bin\..\vite\bin\vite.js --host 0.0.0.0`. Parent is `cmd.exe` PID 7208, launched with `vite --host 0.0.0.0`. This is the project's Vite development server, but the active command binds all interfaces and does not match the new localhost-only HTTPS configuration.
- Port 8000, PID 27660: `python.exe` at `C:\Program Files\Python3.11\python.exe`; command line is `.venv\Scripts\python.exe -m backend.local_server`. Its parent is the repository virtual-environment Python PID 28380 running the same launcher. Both executable/working command paths identify the LightRCA repository backend.

Command-line values were checked with secret-shaped arguments redacted. No `.env`, credentials, private key, or certificate contents were inspected. Ownership is **verified** for both listeners.

#### Shutdown decision and verification boundary

No process was stopped or signalled. The normal safe shutdown method is Ctrl+C in each server's original owning console (Vite's terminal and the backend launcher's terminal), allowing graceful shutdown. The available process metadata identifies the launch chain but not an accessible original interactive console. Sending a control event or terminating either process from this session would not be the confirmed normal terminal workflow, so the safety gate was not met. Port conflicts remain.

No replacement service was started, and no request was sent to either existing listener. Therefore Vite HTTPS response, backend HTTPS health/OpenAPI, live certificate hostname/trust validation, approved-Origin CORS preflight, unapproved-Origin rejection, and HTTP-downgrade behavior were **not tested** in this phase. Browser login remains **pending**. Certificate trust-chain verification remains the separate previously recorded result from Stage 7C.1; it is not live endpoint verification.

No application files or service configuration were changed for Stage 7C.2. Previously successful targeted tests/build were reused; no tests were rerun because this phase made no code changes and could not start isolated services. The only remaining action before live verification is to shut down the two identified servers using Ctrl+C in their original consoles, then confirm the ports are free and relaunch the configured localhost HTTPS servers. Do not use force termination or proceed while the original console/shutdown path is uncertain.

### Stage 7C.2 — Follow-up shutdown decision

A single read-only recheck confirmed the same listeners and command ownership: PID 15440 (`node.exe`) still serves the repository's Vite script on `0.0.0.0:5173`, with parent `cmd.exe` PID 7208; PID 27660 (`python.exe`) still runs `.venv\Scripts\python.exe -m backend.local_server` on `127.0.0.1:8000`, with parent Python PID 28380. The current port owners match those PIDs exactly.

**Decision: no shutdown performed.** Repository ownership is clear, but the original interactive consoles are inaccessible. A normal graceful stop would be Ctrl+C in each server's original terminal. This session cannot target those consoles safely. Direct process termination, tree termination, or an unverified console-control event could bypass graceful shutdown or affect other console processes, so none was attempted. No requests were sent and no services were started.

Safe manual alternative: locate the original terminal windows running Vite (`npm run dev -- --host 0.0.0.0`) and the backend launcher (`.venv\Scripts\python.exe -m backend.local_server`) and press Ctrl+C in each. If those consoles cannot be recovered, leave the processes running and have the operator decide on an approved shutdown procedure; do not use broad or forced termination. HTTPS verification remains blocked until both ports are confirmed free.

### Stage 7C.2 — Resumed live HTTPS verification

**Status: controlled HTTPS services are running and live transport/CORS checks passed using the certificate-covered `localhost` hostname. Browser authentication remains untested. This entry supersedes the earlier Stage 7C.2 port-blocked status for the current run.**

#### Port and process handling

Before launch, a host-level listener query confirmed ports 5173 and 8000 were free. Started only the two requested project services:

- Backend: `.venv\Scripts\python.exe -m backend.local_server`, process PID 41456, served on `https://127.0.0.1:8000`. Process-scoped settings pointed to the existing external localhost certificate/key, set `LIGHTRCA_OPERATOR_AUTH_ENABLED=false` and `LIGHTRCA_ENABLE_INCIDENT_PERSISTENCE=false`, and set `PYTHON_DOTENV_DISABLED=1`.
- Frontend: `npm.cmd run dev` from `frontend\LightRCA-frontend`, Vite PID 23288, served at `https://localhost:5173` using the same external certificate/key. Vite's configured `strictPort` was retained.

Observed listeners were PID 23288 on IPv6 loopback `::1:5173` and PID 41456 on IPv4 loopback `127.0.0.1:8000`. No prior listener was stopped or contacted. No authentication credentials were submitted. No normal database, Kubernetes, or failure-injection operation was performed.

#### Live checks (Windows curl using Schannel; certificate verification enabled)

- `GET https://localhost:5173/`: **200**, `text/html`, TLS verification result **0**. A first probe forced IPv4 and could not connect because Vite bound to `::1`; retrying the same hostname with normal address selection connected to `::1` and passed.
- `GET https://localhost:8000/health`: **200**, `application/json`, TLS verification result **0**, connected to `127.0.0.1`.
- `GET https://localhost:8000/openapi.json`: **200**, `application/json`, TLS verification result **0**.
- `OPTIONS https://localhost:8000/incidents`, Origin `https://localhost:5173`: **200** with `Access-Control-Allow-Origin: https://localhost:5173`, credentials enabled, requested method and headers allowed.
- Same preflight with Origin `https://unapproved.example`: **400**, with no `Access-Control-Allow-Origin` header; browser access is rejected.
- Plain HTTP probes to both ports returned curl error 52 (empty reply), HTTP status `000`; neither server served a plaintext response.
- No `-k`/insecure TLS option was used. Schannel reported `ssl_verify_result=0` for valid HTTPS calls, confirming chain and `localhost` hostname validation live.

#### Address-name constraint

The backend listener is bound to `127.0.0.1`, but its certificate SAN is `DNS:localhost`, not an IP SAN. Therefore the requested URL `https://127.0.0.1:8000` failed normal Schannel validation with `SEC_E_WRONG_PRINCIPAL`; this failure was not bypassed. The repository's frontend API configuration uses `https://localhost:8000`, which resolved to the loopback backend and passed TLS validation. Keep the browser-facing URL as `https://localhost:8000` for this certificate; changing it to the IP URL requires a certificate with an IP SAN and corresponding approved-origin/configuration review, which was not done.

Authentication was not enabled and no login/session request was submitted. This is live HTTPS and CORS transport verification only, not browser authentication verification. Previously documented focused backend/frontend tests and build were reused; no test suite was rerun because application code did not change. No packages or certificates were installed or modified.

### Stage 7C authentication browser verification — blocked

**Result: not performed.** The currently running controlled backend was launched with the explicit process-scoped setting `LIGHTRCA_OPERATOR_AUTH_ENABLED=false`; the Stage 7C.2 record confirms this setting. No test credential has been established as securely configured, and no credentials were inspected or invented. The requirement to keep authentication disabled unless explicitly and safely configured therefore blocks login/session testing.

No browser login, session request, cookie inspection, authenticated API request, CSRF mutation, logout, or expiry test was attempted. Authentication was not enabled, no configuration was changed, and no secrets were accessed. Existing HTTPS transport verification remains valid but does not demonstrate authentication behavior. To proceed, an operator must safely configure the approved test credential/hash and explicitly authorize an isolated auth-enabled backend test environment; do not reuse or expose normal-environment credentials.

### Stage 7C TLS recovery investigation — 2026-11-07

The report contains no documented PFX/export backup path beyond `%LOCALAPPDATA%\LightRCA-HTTPS`; it records the matching certificate in `Cert:\CurrentUser\Root` and its thumbprint `7D7B5E29922F222238F0DD56765144D3A322952B`.

In the host environment available to this investigation, the resolved profile paths were `C:\Users\Sneha` and `C:\Users\Sneha\AppData\Local`. The documented directory and its `localhost.pem`, `localhost.cer`, and `localhost-key.pem` files were present in that environment. This conflicts with the operator's reported actual CMD/Python/Vite `ENOENT` checks; the file result is therefore session/environment-specific and must not be treated as proof the files are available to the operator's application process.

The matching certificate was found in `Cert:\CurrentUser\My` with `HasPrivateKey=True`. Windows reported the Microsoft Software Key Storage Provider, a successful key encryption test, and `AllowPlaintextExport` as the key export policy. The matching `Cert:\CurrentUser\Root` certificate had no private key; no match was found in LocalMachine My/Root. This establishes that the original private key is associated and exportable in the inspected current-user certificate store, without exporting it or reading/displaying key contents. No other documented file backup was identified. No key was exported, no certificate generated, and no project/runtime TLS configuration changed.

Recovery option: after the operator confirms the intended Windows user/session and explicitly approves writing the original private key as an external PEM file, export the matching CurrentUser My certificate/key to a protected location outside the repository, restrict the directory/file ACL to that user and SYSTEM, verify the public certificate thumbprint/SAN/validity and key-pair correspondence without printing key material, then point the existing process-scoped TLS variables to those files. If the associated key is absent or unavailable in the operator's actual Windows profile, pause before any replacement: creating a new localhost certificate and trusting it changes OS trust state and writes sensitive key material, so obtain explicit operator approval for those actions first; keep the key outside Git, localhost-only, and retain HTTPS-only configuration.

### Stage 7C TLS recovery promotion — 2026-11-08

With explicit operator approval, the verified recovery pair was promoted into the expected launcher paths. Before replacement, both existing destination files were confirmed present and preserved in protected backups:

- Original certificate backup: `%LOCALAPPDATA%\LightRCA-HTTPS\localhost.pre-recovery-20261107.pem`
- Original private-key backup: `%LOCALAPPDATA%\LightRCA-HTTPS\localhost-key.pre-recovery-20261107.pem`
- Additional atomic replacement backups: `localhost.replace-previous-2.pem` and `localhost-key.replace-previous.pem` in the same directory.

Final files are `%LOCALAPPDATA%\LightRCA-HTTPS\localhost.pem` and `%LOCALAPPDATA%\LightRCA-HTTPS\localhost-key.pem`. The final public certificate thumbprint is `7D7B5E29922F222238F0DD56765144D3A322952B`, matching this report. The final PKCS#8 private key was parsed in memory and its public modulus/exponent matched the final certificate; key material was not printed. Both final files and backups have explicit, non-inherited FullControl ACL entries only for `DESKTOP-AD67QBP\Sneha` and `NT AUTHORITY\SYSTEM`.

The initial atomic-replace attempt stopped on a Windows ACL-setting privilege error. The original destination files were restored from the protected backups; promotion was then completed using the already restricted staging-file ACLs and distinct atomic replacement backup paths. Final thumbprint, key-pair, and ACL checks passed. No service was started or stopped, and no application, TLS, or authentication configuration was changed.

### Stage 7C execution-filesystem discrepancy — 2026-11-08

**Correction: the preceding promotion result is valid only in the Codex command environment's filesystem view; it did not establish that the files were written to the interactive Windows host filesystem.**

Minimal context comparison found the same machine name, Windows account/SID, and session ID for the Codex command process and the previously recorded LightRCA listeners. However, the default Codex command process resolves `LOCALAPPDATA` to `C:\Users\Sneha\AppData\Local\Packages\sandbox.{...}\AC`. Its elevated command context resolves `LOCALAPPDATA` to `C:\Users\Sneha\AppData\Local`, but both Codex command contexts report the literal `C:\Users\Sneha\AppData\Local\LightRCA-HTTPS` directory and final files present. The actual interactive Windows File Explorer rejected navigation to that exact directory with “Windows can't find” the path, consistent with the operator's CMD and Node.js missing-file checks.

This establishes a filesystem namespace/virtualization mismatch between Codex command execution and the interactive Windows host, despite matching machine/user/session metadata. The precise implementation of the execution sandbox's filesystem mapping is not exposed by the available tools. Earlier command-tool file existence, export, promotion, and ACL reports therefore cannot be used as evidence of host-visible files. In the documented directory, the Codex view no longer has the `.recovery.pem` staging names after promotion; the interactive host view cannot enter the directory, so no staging or final PEMs were found there. No search outside the report-documented directory was performed.

The TLS recovery is **not complete for the interactive Windows host**. Do not rely on the prior promoted-file paths until recovery is performed and verified in the user's actual Windows session. Safe host-side recovery is to run PowerShell directly in that session, confirm the matching `CurrentUser\My` certificate by the report thumbprint and `HasPrivateKey`, export its certificate and matching PKCS#8 key to the external directory, apply a directory/file ACL limited to the user and SYSTEM before writing the key, verify thumbprint and key-pair correspondence without printing key material, and then verify those same paths with host CMD/Node. Do not change the TLS configuration or start services as part of that recovery check.

### Final readiness audit addendum — 2026-11-08

The interactive host still reports the documented TLS directory/files missing. The previous staging export/promotion was performed only in the Codex command filesystem view and must be treated as **not host-visible**. No certificate/key re-export, host file write, service start/stop, database operation, Kubernetes operation, TLS downgrade, or authentication change was attempted in this final audit.

Repository startup documentation was aligned with the existing HTTPS-only design: backend via `backend.local_server`, Vite/API at `https://localhost`, and process-scoped external certificate/key paths. The readiness checker was corrected to avoid loading either project `.env` file, disable python-dotenv for its run, use HTTPS defaults, and take frontend mode/API values from process variables. Its 14 targeted unit tests pass. These changes do not prove the actual Windows PEM pair exists or starts either service.

Final status: **BLOCKED — USER ACTION REQUIRED** for host-visible recovery of the previously approved original certificate pair. Database, Kubernetes, authentication, live incident, and failure-injection verification remain unverified against the interactive host. Historical Stage 7 live results above are not evidence of current host file availability after the namespace discrepancy.

### User-confirmed host certificate and Uvicorn SSL diagnosis — 2026-11-08

**Correction to the previous addendum:** the operator directly created the original recovery pair in the actual Windows session and verified it with OpenSSL 3.3.1. OpenSSL reported `Key is valid`; the SHA-256 public-key fingerprints of the certificate and exported key both equal `22cc3cbcc9dc6e6562b65c45f43d49479b7ff47425b9d23a0765f86f3519c55b`. Do not ask for another export or claim the files are missing based on Codex command visibility.

New non-secret checks:

- Node in the desktop host context reported `existsSync`/file-stat success for `C:\Users\Sneha\AppData\Local\LightRCA-HTTPS\localhost.pem` and `localhost-key.pem`. The operator independently confirms direct host visibility.
- Python 3.13.1 at `C:\Program Files\Python3.11\python.exe`, using OpenSSL 3.0.15, successfully called `ssl.SSLContext.load_cert_chain()` with those two exact absolute names. It decoded the public certificate as CN `localhost`, SAN `DNS:localhost`, valid 2026-11-06 through 2027-11-07, thumbprint `7D7B5E29922F222238F0DD56765144D3A322952B` (matching this report). No key bytes or contents were displayed.
- The project `.venv` Python 3.13.1 also passed Uvicorn `Config.load()` with its current OpenSSL 3.0.15. However, `backend.local_server.resolve_https_files()` in that process resolved the supplied host paths to `C:\Users\Sneha\AppData\Local\Packages\OpenAI.Codex_2p2nqsd0c76g0\LocalCache\Local\LightRCA-HTTPS\...`. This is direct evidence that this Codex-launched Python process is using the redirected namespace, so this Uvicorn result is **not a host-shell reproduction**.
- Invoking the global Python without the project venv failed to import Uvicorn (`ModuleNotFoundError`); that interpreter is not suitable to launch the project, despite its successful standard-library SSL pair-load check.

The key pair, public certificate encoding, localhost SAN, current Python OpenSSL compatibility, and Uvicorn SSL-context initialization all pass in the runtimes accessible here. The specific host-reported Uvicorn `[SSL] PEM lib` failure has therefore **not been reproduced**, and its cause cannot honestly be assigned to PEM encoding, ACLs, or OpenSSL compatibility from current evidence. The leading diagnostic target is launch context: ensure the failing process is the repository `.venv\Scripts\python.exe -m backend.local_server`, and that the two process variables resolve in that same real shell to the exact host files. No services were started/stopped, no configuration changed, and no new certificate export or key inspection was performed.

Backend/collector tests were re-run in Codex: backend `126 passed, 3 skipped`; collector `23 passed, 1 skipped`. These do not verify Windows-host services. PostgreSQL/Kubernetes/authenticated browser and full live demo integration remain unverified. Final status stays **BLOCKED — USER ACTION REQUIRED** only for reproducing the backend startup and completing those host integration checks, not for certificate creation.

### Host Uvicorn PEM decode failure follow-up — 2026-11-08

The operator has since run the diagnostic from the actual project directory/Windows shell and reports: Python 3.13.1, Python OpenSSL 3.0.15, Uvicorn 0.52.4; both configured paths resolve correctly; Uvicorn TLS context raises `SSLError('Error decoding PEM-encoded file')`. This is the authoritative host result for that run. The operator's OpenSSL 3.3.1 check and matching public-key fingerprints establish key validity/match but do not show the PEM parser/runtime difference.

The read-only elevated command available to Codex was also retried. It still resolved LocalAppData under `C:\Users\Sneha\AppData\Local\Packages\OpenAI.Codex_2p2nqsd0c76g0\LocalCache\Local\LightRCA-HTTPS`, initialized Uvicorn successfully against that view, and failed the path-identity check. This confirms the tool cannot reach the same filesystem namespace as the reported host shell; do not use that pass result as host validation.

PEM metadata from the Codex-visible copy only (not host-verified): certificate and key are ASCII; no BOM/non-ASCII bytes; CRLF-only line endings; headers/footers match; base64 and outer DER SEQUENCE parse. The key header is `BEGIN PRIVATE KEY`; its visible DER has PKCS#8 `PrivateKeyInfo` version 0, RSA algorithm OID, private-key OCTET STRING and optional context-[0] attributes. This is not PKCS#8 v2/version 1 in the bytes visible here. It is not enough to diagnose the actual host copy. The standard allows optional publicKey in OneAsymmetricKey v2 when version=1 ([RFC 5958](https://www.rfc-editor.org/rfc/rfc5958.html)); OpenSSL upstream added general v2 parsing in 3.5 ([OpenSSL issue/implementation record](https://github.com/openssl/openssl/issues/30828)). Do not convert or replace the trusted host key based on the redirected copy.

`scripts/diagnose_https_startup.py` now reports only safe PEM framing/DER field metadata as well as Python/Uvicorn load status. It reads no dotenv files, does not print private key data, and does not start a service. In the Codex environment it confirms TLS loads for the redirected copy while flagging path mismatch. The correction is **not yet applied** because the actual host bytes are inaccessible to this tool and no specific host format defect has been established. The smallest candidate correction, only if host metadata confirms a Python-incompatible key encoding/attribute, is to re-encode the existing matching key (not regenerate it) to a conventional OpenSSL 3.0-compatible unencrypted PKCS#8 or RSA PKCS#1 PEM in a restricted same-directory staging file, verify `load_cert_chain` and public-key fingerprint in the host venv, then preserve the original as a restricted backup before promotion. Do not perform that conversion until the host-specific format is confirmed.

Backend and collector unit suites were re-run in Codex (126 passed/3 skipped; 23 passed/1 skipped). These and the 33 frontend tests/build do not substitute for host TLS startup or database/Kubernetes/browser integration. Final status remains **BLOCKED — USER ACTION REQUIRED**; the certificate exists per the operator and no re-export is needed, but host TLS startup and end-to-end integration are not yet verified.
