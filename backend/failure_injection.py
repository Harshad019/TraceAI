"""Local-only orchestration for the repository's guarded demo scenarios."""

from __future__ import annotations

import json
import math
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path


SCENARIO_TARGETS = {
    "ProductCatalog": "productcatalogservice",
    "Cart": "cartservice",
    "Checkout": "checkoutservice",
    "Payment": "paymentservice",
    "Recommendation": "recommendationservice",
    "Currency": "currencyservice",
}
SCENARIO_ACTIONS = {
    "ProductCatalog": "Reload the product listing or open a product detail page.",
    "Cart": "Add an item to the cart or open the cart page.",
    "Checkout": "Submit the checkout form in Online Boutique.",
    "Payment": "Complete a checkout order in Online Boutique to trigger payment processing.",
    "Recommendation": "Browse the home page or product details in Online Boutique to request recommendations.",
    "Currency": "Select a different currency or browse product prices in Online Boutique.",
}
MIN_DURATION_SECONDS = 60
MAX_DURATION_SECONDS = 180
DEFAULT_DURATION_SECONDS = 90
CONFIRMATION_TTL_SECONDS = 90
MAX_HISTORY = 50
PROJECT_ROOT = Path(__file__).resolve().parents[1]
SCENARIO_SCRIPT = PROJECT_ROOT / "scripts" / "failure-scenarios" / "Invoke-OnlineBoutiqueFailure.ps1"
RECOVERY_SCRIPT_COMMAND = r".\scripts\failure-scenarios\Recover-OnlineBoutiqueFailure.ps1"

def _safe_replace(source: Path, target: Path, max_retries: int = 5, retry_delay: float = 0.02) -> None:
    for attempt in range(max_retries):
        try:
            os.replace(source, target)
            return
        except OSError:
            if attempt == max_retries - 1:
                raise
            time.sleep(retry_delay)



class InjectionError(Exception):
    """A safe, user-displayable injection workflow error."""

    def __init__(self, message: str, status_code: int = 409):
        super().__init__(message)
        self.status_code = status_code


def recovery_state_path() -> Path:
    return Path(tempfile.gettempdir()) / "lightrca-online-boutique-failure-state.json"


def history_path() -> Path:
    return coordination_path().parent / "failure-injection-history.json"


def run_status_path() -> Path:
    return coordination_path().parent / "failure-injection-status.json"


def run_artifacts_path() -> Path:
    return coordination_path().parent / "runs"


def _process_is_alive(
    pid: object,
    *,
    expected_name: str | None = None,
    started_after: datetime | str | None = None,
    started_before: datetime | str | None = None,
) -> bool:
    """Windows-compatible process liveness and PID-reuse verification.

    Checks:
    1. Process existence and STILL_ACTIVE exit code.
    2. Executable image identity (accounting for Windows PID reuse).
    3. Process creation time within the allowable window.
    """
    if type(pid) is not int or pid <= 0:
        return False

    if os.name == "nt":
        import ctypes
        from ctypes import wintypes
        k32 = ctypes.windll.kernel32
        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        STILL_ACTIVE = 259

        handle = k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not handle:
            err = k32.GetLastError()
            if err in (87, 2):  # ERROR_INVALID_PARAMETER or ERROR_FILE_NOT_FOUND
                return False
            # ERROR_ACCESS_DENIED (5): Process exists (e.g. system service).
            # If expected_name is specified (e.g. 'python' or 'powershell') and we cannot query,
            # do not assume a restricted/system process is the user target.
            return expected_name is None

        try:
            exit_code = wintypes.DWORD()
            if not k32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
                return False
            if exit_code.value != STILL_ACTIVE:
                return False

            # Check process creation time to catch PID reuse
            if started_after is not None or started_before is not None:
                ct, et, kt, ut = wintypes.FILETIME(), wintypes.FILETIME(), wintypes.FILETIME(), wintypes.FILETIME()
                if k32.GetProcessTimes(handle, ctypes.byref(ct), ctypes.byref(et), ctypes.byref(kt), ctypes.byref(ut)):
                    ft = (ct.dwHighDateTime << 32) + ct.dwLowDateTime
                    if ft > 0:
                        proc_time = datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=ft // 10)
                        if started_after is not None:
                            aft = datetime.fromisoformat(started_after) if isinstance(started_after, str) else started_after
                            if proc_time < aft - timedelta(seconds=60):
                                return False
                        if started_before is not None:
                            bef = datetime.fromisoformat(started_before) if isinstance(started_before, str) else started_before
                            if proc_time > bef + timedelta(seconds=60):
                                return False

            # Check executable image identity to catch PID reuse
            if expected_name:
                buf = ctypes.create_unicode_buffer(1024)
                size = wintypes.DWORD(1024)
                if k32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(size)):
                    act = Path(buf.value).name.lower()
                    exp = expected_name.lower()
                    if not act.endswith(exp) and exp not in act:
                        return False

            return True
        finally:
            k32.CloseHandle(handle)

    # POSIX fallback
    try:
        os.kill(pid, 0)
        return True
    except PermissionError:
        return True
    except (OSError, SystemError):
        return False


def _find_guarded_runner_processes() -> dict | None:
    """Read-only scan for scenario/recovery PowerShell processes; None is unknown."""
    if os.name != "nt":
        return None
    powershell = shutil.which("powershell.exe")
    if not powershell:
        return None
    query = r'''
$ErrorActionPreference = 'Stop'
$self = $PID
try {
    $items = @(Get-CimInstance Win32_Process -Filter "Name='powershell.exe' OR Name='pwsh.exe'" | Where-Object { $_.ProcessId -ne $self })
    $unknown = @($items | Where-Object { -not $_.CommandLine }).Count
    $matches = @($items | Where-Object { $_.CommandLine -match 'Invoke-OnlineBoutiqueFailure\.ps1|Recover-OnlineBoutiqueFailure\.ps1' } | Select-Object ProcessId, Name)
    [pscustomobject]@{ unknown_command_lines = $unknown; matches = $matches } | ConvertTo-Json -Compress -Depth 4
} catch {
    [Console]::Error.WriteLine('Could not inspect local PowerShell process command lines.')
    exit 2
}
'''
    try:
        result = subprocess.run(
            [powershell, "-NoProfile", "-NonInteractive", "-Command", query],
            capture_output=True, text=True, timeout=10, check=False,
        )
        if result.returncode != 0:
            return None
        value = json.loads(result.stdout.strip() or "{}")
        if not isinstance(value, dict) or type(value.get("unknown_command_lines")) is not int:
            return None
        matches = value.get("matches", [])
        if matches is None:
            matches = []
        if isinstance(matches, dict):
            matches = [matches]
        if not isinstance(matches, list) or any(not isinstance(item, dict) for item in matches):
            return None
        return {"unknown_command_lines": value["unknown_command_lines"], "matches": matches}
    except (OSError, subprocess.TimeoutExpired, ValueError, TypeError):
        return None


@contextmanager
def _exclusive_reconciliation_lock(path: Path):
    """Short OS-visible lock; OS releases it if a backend worker exits."""
    path.parent.mkdir(parents=True, exist_ok=True)
    stream = path.open("a+b")
    locked = False
    try:
        stream.seek(0, os.SEEK_END)
        if stream.tell() == 0:
            stream.write(b"\0")
            stream.flush()
        stream.seek(0)
        if os.name == "nt":
            import msvcrt
            msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(stream.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        locked = True
    except (OSError, BlockingIOError) as error:
        stream.close()
        raise InjectionError("Another operator reconciliation is already in progress.") from error
    try:
        yield
    finally:
        if locked:
            try:
                stream.seek(0)
                if os.name == "nt":
                    import msvcrt
                    msvcrt.locking(stream.fileno(), msvcrt.LK_UNLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(stream.fileno(), fcntl.LOCK_UN)
            except OSError:
                pass
        stream.close()


def coordination_path() -> Path:
    """Persistent per-user lock shared by all local backend processes/workers."""
    state_root = os.getenv("LOCALAPPDATA")
    if state_root:
        root = Path(state_root) / "LightRCA"
    elif os.name == "nt":
        root = Path.home() / "AppData" / "Local" / "LightRCA"
    else:
        root = Path(os.getenv("XDG_STATE_HOME", Path.home() / ".local" / "state")) / "LightRCA"
    return root / "failure-injection-coordination.json"


def validate_scenario(scenario: object) -> str:
    if not isinstance(scenario, str) or scenario not in SCENARIO_TARGETS:
        raise InjectionError("Scenario is not in the enabled ProductCatalog, Cart, Checkout, Payment, Recommendation, Currency allowlist.", 422)
    return scenario


def validate_duration(duration: object) -> int:
    if type(duration) is not int or not MIN_DURATION_SECONDS <= duration <= MAX_DURATION_SECONDS:
        raise InjectionError(f"Duration must be a whole number from {MIN_DURATION_SECONDS} to {MAX_DURATION_SECONDS} seconds.", 422)
    return duration


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _parse_iso(value) -> datetime | None:
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        dt = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except Exception:
        return None


def parse_readiness_output(stdout: str) -> list[dict[str, str]]:
    checks = []
    for line in stdout.splitlines():
        parts = line.strip().split(None, 1)
        if not parts or parts[0] not in {"READY", "NOT", "BLOCKED"}:
            continue
        # The checker formats status in a fixed-width field; split at its first colon.
        status_text, separator, detail = line.strip().partition(": ")
        if not separator:
            continue
        if status_text.startswith("NOT READY"):
            status, component = "NOT READY", status_text[len("NOT READY"):].strip()
        elif status_text.startswith("READY"):
            status, component = "READY", status_text[len("READY"):].strip()
        else:
            status, component = "BLOCKED", status_text[len("BLOCKED"):].strip()
        checks.append({"component": component, "status": status, "detail": detail})
    return checks


_READINESS_CACHE_LOCK = threading.Lock()
_READINESS_CACHE_TIME = 0.0
_READINESS_CACHE_DATA: list[dict[str, str]] | None = None
READINESS_CACHE_TTL_SECONDS = 30.0


def invalidate_readiness_cache():
    global _READINESS_CACHE_TIME, _READINESS_CACHE_DATA
    with _READINESS_CACHE_LOCK:
        _READINESS_CACHE_TIME = 0.0
        _READINESS_CACHE_DATA = None


def run_readiness_checker(force_refresh: bool = False) -> list[dict[str, str]]:
    global _READINESS_CACHE_TIME, _READINESS_CACHE_DATA
    now = time.monotonic()
    with _READINESS_CACHE_LOCK:
        if not force_refresh and _READINESS_CACHE_DATA is not None and (now - _READINESS_CACHE_TIME) < READINESS_CACHE_TTL_SECONDS:
            return [dict(item) for item in _READINESS_CACHE_DATA]

    if os.name != "nt":
        return [{"component": "Failure runner platform", "status": "BLOCKED", "detail": "The guarded PowerShell runner requires Windows."}]
    command = [
        sys.executable,
        os.fspath(PROJECT_ROOT / "scripts" / "check_live_readiness.py"),
        "--namespace", "default",
    ]
    checker_env = os.environ.copy()
    for env_file in (PROJECT_ROOT / ".env", PROJECT_ROOT / "frontend" / "LightRCA-frontend" / ".env"):
        if env_file.exists():
            try:
                for line in env_file.read_text(encoding="utf-8").splitlines():
                    line = line.strip()
                    if line and not line.startswith("#") and "=" in line:
                        k, v = line.split("=", 1)
                        checker_env.setdefault(k.strip(), v.strip())
            except OSError:
                pass
    try:
        result = subprocess.run(
            command, cwd=PROJECT_ROOT, env=checker_env, capture_output=True, text=True,
            timeout=90, check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        return [{"component": "Readiness checker", "status": "BLOCKED", "detail": f"Could not complete the read-only readiness check ({type(error).__name__})."}]
    checks = parse_readiness_output(result.stdout)
    if result.returncode != 0:
        checks.append({"component": "Readiness checker", "status": "BLOCKED", "detail": "The read-only readiness checker exited with a nonzero status."})
    with _READINESS_CACHE_LOCK:
        _READINESS_CACHE_TIME = time.monotonic()
        _READINESS_CACHE_DATA = [dict(item) for item in checks]
    return checks


_DEPLOYMENT_SNAPSHOT_LOCK = threading.Lock()
_DEPLOYMENT_SNAPSHOT_CACHE = {}  # service -> (timestamp, val)
DEPLOYMENT_SNAPSHOT_CACHE_TTL = 5.0

_SCALE_PERM_LOCK = threading.Lock()
_SCALE_PERM_CACHE = {}  # service -> (timestamp, val)
SCALE_PERM_CACHE_TTL = 30.0


def read_deployment_snapshot(service: str, *, force_refresh: bool = False) -> dict[str, int] | None:
    """Read only replica counts using fixed kubectl arguments and fields."""
    if os.name != "nt" or service not in set(SCENARIO_TARGETS.values()) | {"productcatalogservice"}:
        return None
    now = time.monotonic()
    with _DEPLOYMENT_SNAPSHOT_LOCK:
        if not force_refresh and service in _DEPLOYMENT_SNAPSHOT_CACHE:
            ts, val = _DEPLOYMENT_SNAPSHOT_CACHE[service]
            if (now - ts) < DEPLOYMENT_SNAPSHOT_CACHE_TTL:
                return dict(val) if val is not None else None
    kubectl = shutil.which("kubectl.exe") or shutil.which("kubectl")
    if not kubectl:
        return None
    command = [
        kubectl, "--context=docker-desktop", "-n", "default", "get", "deployment", service,
        "-o", "custom-columns=DESIRED:.spec.replicas,READY:.status.readyReplicas,AVAILABLE:.status.availableReplicas",
        "--no-headers", "--request-timeout=5s",
    ]
    try:
        result = subprocess.run(command, cwd=PROJECT_ROOT, capture_output=True, text=True, timeout=8, check=False)
        if result.returncode != 0:
            val = None
        else:
            values = result.stdout.strip().split()
            if len(values) != 3:
                val = None
            else:
                val = {key: int(value) for key, value in zip(("desired", "ready", "available"), values)}
    except (OSError, subprocess.TimeoutExpired, ValueError):
        val = None
    with _DEPLOYMENT_SNAPSHOT_LOCK:
        _DEPLOYMENT_SNAPSHOT_CACHE[service] = (now, val)
    return dict(val) if val is not None else None


def read_current_kubernetes_context() -> str | None:
    """Read the selected context without changing kubeconfig or cluster state."""
    if os.name != "nt":
        return None
    kubectl = shutil.which("kubectl.exe") or shutil.which("kubectl")
    if not kubectl:
        return None
    try:
        result = subprocess.run(
            [kubectl, "config", "current-context"], cwd=PROJECT_ROOT,
            capture_output=True, text=True, timeout=5, check=False,
        )
        return result.stdout.strip() if result.returncode == 0 and result.stdout.strip() else None
    except (OSError, subprocess.TimeoutExpired):
        return None


def check_scale_permission(service: str, *, force_refresh: bool = False) -> bool:
    """Read-only equivalent of the runner's fixed deployments/scale preflight."""
    if os.name != "nt" or service not in SCENARIO_TARGETS.values():
        return False
    now = time.monotonic()
    with _SCALE_PERM_LOCK:
        if not force_refresh and service in _SCALE_PERM_CACHE:
            ts, val = _SCALE_PERM_CACHE[service]
            if (now - ts) < SCALE_PERM_CACHE_TTL:
                return val
    kubectl = shutil.which("kubectl.exe") or shutil.which("kubectl")
    if not kubectl:
        return False
    try:
        result = subprocess.run(
            [kubectl, "--context=docker-desktop", "-n", "default", "auth", "can-i",
             "patch", "deployments/scale", "--request-timeout=5s"],
            cwd=PROJECT_ROOT, capture_output=True, text=True, timeout=8, check=False,
        )
        val = result.returncode == 0 and result.stdout.strip().lower() == "yes"
    except (OSError, subprocess.TimeoutExpired):
        val = False
    with _SCALE_PERM_LOCK:
        _SCALE_PERM_CACHE[service] = (now, val)
    return val


def _write_json_atomically(path: Path, value: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f"{path.name}.{uuid.uuid4().hex}.tmp")
    try:
        temporary.write_text(json.dumps(value, indent=2), encoding="utf-8")
        _safe_replace(temporary, path)
    finally:
        try:
            temporary.unlink(missing_ok=True)
        except OSError:
            pass


class FailureInjectionManager:
    def __init__(self, *, enabled=None, readiness=run_readiness_checker,
                 snapshot=read_deployment_snapshot, scale_permission=check_scale_permission,
                 runner=None,
                 incident_reader=None, state_path=None, history_file=None,
                 coordination_file=None, run_status_file=None, artifacts_dir=None,
                 process_alive=_process_is_alive,
                 guarded_process_scanner=_find_guarded_runner_processes,
                 context_reader=read_current_kubernetes_context,
                 incident_lifecycle_service=None,
                 monotonic=time.monotonic, thread_factory=threading.Thread):
        self.enabled = (lambda: enabled) if isinstance(enabled, bool) else (enabled or (lambda: os.getenv("LIGHTRCA_ENABLE_FAILURE_INJECTION", "").lower() == "true"))
        self.readiness = readiness
        self.snapshot = snapshot
        self.scale_permission = scale_permission
        self.runner = runner or self._run_guarded_script
        self.incident_reader = incident_reader or (lambda: [])
        self.state_path = Path(state_path or recovery_state_path())
        self.history_file = Path(history_file or history_path())
        self._legacy_history_file = (
            Path(tempfile.gettempdir()) / "lightrca-failure-injection-history.json"
            if history_file is None else None
        )
        self.coordination_file = Path(coordination_file or coordination_path())
        self.run_status_file = Path(run_status_file or run_status_path())
        self.artifacts_dir = Path(artifacts_dir or run_artifacts_path())
        self.process_alive = process_alive
        self.guarded_process_scanner = guarded_process_scanner
        self.context_reader = context_reader
        self._incident_lifecycle_service = incident_lifecycle_service
        self.reconciliation_lock_file = self.coordination_file.with_name(
            "failure-injection-reconciliation.lock"
        )
        self.monotonic = monotonic
        self.thread_factory = thread_factory
        self._lock = threading.RLock()
        self._tokens: dict[str, dict] = {}
        self._active: dict | None = None
        self._history = self._load_history()
        self._persisted_state = self._load_run_state()

    def _is_pid_alive(self, pid: int, **kwargs) -> bool:
        if type(pid) is not int or pid <= 0:
            return False
        try:
            return bool(self.process_alive(pid, **kwargs))
        except TypeError:
            return bool(self.process_alive(pid))

    def _load_history(self):
        try:
            data = json.loads(self.history_file.read_text(encoding="utf-8"))
            return data[-MAX_HISTORY:] if isinstance(data, list) else []
        except (OSError, ValueError, TypeError):
            # Read-only compatibility with history created before shared state
            # moved from the temporary directory to the per-user state folder.
            legacy = self._legacy_history_file
            if legacy is None or legacy == self.history_file:
                return []
            try:
                data = json.loads(legacy.read_text(encoding="utf-8"))
                return data[-MAX_HISTORY:] if isinstance(data, list) else []
            except (OSError, ValueError, TypeError):
                return []

    def _load_run_state(self):
        try:
            value = json.loads(self.run_status_file.read_text(encoding="utf-8"))
            return value if isinstance(value, dict) else {}
        except (OSError, ValueError, TypeError):
            return {}

    def _save_history(self):
        _write_json_atomically(self.history_file, self._history[-MAX_HISTORY:])

    def _write_run_state(self, *, active=..., latest_run=...):
        current = self._load_run_state()
        if active is ...:
            active = current.get("active")
        if latest_run is ...:
            latest_run = current.get("latest_run")
        state = {"active": active, "latest_run": latest_run, "updated_at": utc_now()}
        _write_json_atomically(self.run_status_file, state)
        self._persisted_state = state
        return state

    def _update_active_run(self, run_id: str, **changes):
        state = self._load_run_state()
        active = state.get("active")
        if not isinstance(active, dict) or active.get("run_id") != run_id:
            return None
        active = {**active, **changes}
        state = self._write_run_state(active=active, latest_run=state.get("latest_run"))
        with self._lock:
            if self._active and self._active.get("run_id") == run_id:
                self._active = dict(active)
        return active

    def _record_milestone(self, run_id: str, milestone: dict):
        allowed = {
            "script_entry", "runner_started", "target_scaled_down", "target_unavailable",
            "fault_activated", "duration_completed", "recovery_started",
            "recovery_verified", "scenario_not_activated",
        }
        name = milestone.get("event")
        if name not in allowed:
            return
        state = self._load_run_state()
        active = state.get("active")
        if not isinstance(active, dict) or active.get("run_id") != run_id:
            return
        if name == "target_unavailable" and not (
            milestone.get("deployment") == active.get("target_service")
            and milestone.get("desired_replicas") == 0
            and milestone.get("ready_replicas") == 0
            and milestone.get("available_replicas") == 0
        ):
            return
        if name == "fault_activated" and not active.get("fault_activated"):
            return
        if name == "duration_completed" and not (
            milestone.get("requested_duration_seconds") == active.get("duration_seconds")
            and isinstance(milestone.get("measured_outage_seconds"), (int, float))
            and math.isfinite(milestone["measured_outage_seconds"])
            and milestone["measured_outage_seconds"] >= active.get("duration_seconds", 0)
            and active.get("fault_activated")
        ):
            return
        if name == "recovery_verified" and not (
            milestone.get("deployment") == active.get("target_service")
            and milestone.get("desired_replicas") == active.get("original_replicas")
            and milestone.get("ready_replicas") == active.get("original_replicas")
            and milestone.get("available_replicas") == active.get("original_replicas")
        ):
            return
        milestones = list(active.get("milestones") or [])
        timestamp = milestone.get("timestamp")
        if any(
            item.get("event") == name and item.get("timestamp") == timestamp
            for item in milestones if isinstance(item, dict)
        ):
            return
        milestones.append(milestone)
        changes = {"milestones": milestones}
        if name == "script_entry":
            changes["script_started"] = True
            changes["script_entry_verified"] = True
            changes["execution_status"] = "script_started"
        elif name == "runner_started":
            changes["execution_status"] = "running"
        elif name == "target_scaled_down":
            changes["target_scaled_down"] = True
        elif name == "target_unavailable":
            changes["fault_activated"] = True
            changes["fault_activated_at"] = milestone.get("timestamp")
            changes["execution_status"] = "fault_activated"
        elif name == "fault_activated":
            changes["fault_activated_at"] = milestone.get("timestamp")
            changes["execution_status"] = "fault_activated"
        elif name == "duration_completed":
            changes["duration_verified"] = True
            changes["measured_outage_seconds"] = milestone.get("measured_outage_seconds")
            changes["execution_status"] = "duration_verified"
        elif name == "recovery_started":
            changes["execution_status"] = "recovering"
            changes["recovery_status"] = "recovering"
        elif name == "recovery_verified":
            changes["script_recovery_verified"] = True
            changes["recovery_status"] = "verified"
            changes["execution_status"] = "recovery_verified"
        elif name == "scenario_not_activated":
            changes["execution_status"] = "not_verified"
        self._update_active_run(run_id, **changes)
        self._update_coordination(run_id, name)

    def _refresh_persisted_milestones(self, run_id: str):
        if not re.fullmatch(r"[a-f0-9]{32}", str(run_id)):
            return
        milestone_path = self.artifacts_dir / run_id / "milestones.jsonl"
        try:
            lines = milestone_path.read_bytes().splitlines()
        except OSError:
            return
        for raw_line in lines:
            try:
                milestone = json.loads(raw_line.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                continue
            if isinstance(milestone, dict) and milestone.get("run_id") == run_id:
                self._record_milestone(run_id, milestone)

    def _replay_milestone_journal(self, run: dict, run_id: str) -> dict:
        """Replay only structurally valid, ordered facts from one run's journal."""
        if not re.fullmatch(r"[a-f0-9]{32}", str(run_id)):
            return dict(run)
        path = self.artifacts_dir / run_id / "milestones.jsonl"
        try:
            lines = path.read_bytes().splitlines()
        except OSError:
            return dict(run)

        target = run.get("target_service")
        scenario = run.get("scenario")
        duration = run.get("duration_seconds")
        original = run.get("original_replicas")
        allowed = {
            "script_entry", "runner_started", "target_scaled_down",
            "target_unavailable", "fault_activated", "duration_completed",
            "recovery_started", "recovery_verified", "scenario_not_activated",
        }
        seen = set()
        accepted = []
        previous_time = None
        phase = "before_entry"

        for raw_line in lines:
            try:
                event = json.loads(raw_line.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                continue
            if not isinstance(event, dict) or event.get("run_id") != run_id:
                continue
            name = event.get("event")
            timestamp_text = event.get("timestamp")
            if name not in allowed or not isinstance(timestamp_text, str):
                continue
            try:
                timestamp = datetime.fromisoformat(timestamp_text.replace("Z", "+00:00"))
            except ValueError:
                continue
            if timestamp.tzinfo is None or timestamp.utcoffset() != timedelta(0):
                continue

            duplicate_key = (name, timestamp_text)
            if duplicate_key in seen:
                continue
            if previous_time is not None and timestamp < previous_time:
                continue

            next_phase = phase
            valid = False
            if name == "script_entry":
                valid = phase == "before_entry"
                next_phase = "entry"
            elif name == "runner_started":
                valid = (
                    phase == "entry"
                    and event.get("scenario") == scenario
                    and type(event.get("duration_seconds")) is int
                    and event.get("duration_seconds") == duration
                )
                next_phase = "started"
            elif name == "target_scaled_down":
                valid = (
                    phase == "started"
                    and event.get("deployment") == target
                    and type(event.get("requested_replicas")) is int
                    and event.get("requested_replicas") == 0
                )
                next_phase = "scaled_down"
            elif name == "target_unavailable":
                valid = (
                    phase == "scaled_down"
                    and event.get("deployment") == target
                    and all(type(event.get(field)) is int and event[field] == 0
                            for field in ("desired_replicas", "ready_replicas", "available_replicas"))
                )
                next_phase = "unavailable"
            elif name == "fault_activated":
                valid = phase == "unavailable" and event.get("deployment") == target
                next_phase = "fault_activated"
            elif name == "duration_completed":
                measured = event.get("measured_outage_seconds")
                valid = (
                    phase == "fault_activated"
                    and event.get("deployment") == target
                    and type(event.get("requested_duration_seconds")) is int
                    and event.get("requested_duration_seconds") == duration
                    and type(measured) in (int, float)
                    and math.isfinite(measured)
                    and measured >= duration
                )
                next_phase = "duration_completed"
            elif name == "recovery_started":
                valid = phase in {
                    "started", "scaled_down", "unavailable", "fault_activated",
                    "duration_completed",
                } and event.get("deployment") == target
                next_phase = "recovery_started"
            elif name == "recovery_verified":
                valid = (
                    phase == "recovery_started"
                    and event.get("deployment") == target
                    and all(type(event.get(field)) is int and event[field] == original
                            for field in ("desired_replicas", "ready_replicas", "available_replicas"))
                )
                next_phase = "recovery_verified"
            elif name == "scenario_not_activated":
                valid = phase == "started" and isinstance(event.get("reason"), str) and bool(event["reason"])
                next_phase = "scenario_not_activated"

            if not valid:
                continue
            seen.add(duplicate_key)
            accepted.append(event)
            previous_time = timestamp
            phase = next_phase

        replayed = dict(run)
        milestones = list(replayed.get("milestones") or [])
        existing_keys = {
            (item.get("event"), item.get("timestamp"))
            for item in milestones if isinstance(item, dict)
        }
        for event in accepted:
            key = (event["event"], event["timestamp"])
            if key not in existing_keys:
                milestones.append(event)
                existing_keys.add(key)
            name = event["event"]
            if name == "script_entry":
                replayed["script_started"] = True
                replayed["script_entry_verified"] = True
            elif name == "target_scaled_down":
                replayed["target_scaled_down"] = True
            elif name == "target_unavailable":
                replayed["fault_activated"] = True
                replayed["fault_activated_at"] = event["timestamp"]
            elif name == "fault_activated":
                replayed["fault_activated"] = True
                replayed.setdefault("fault_activated_at", event["timestamp"])
            elif name == "duration_completed":
                replayed["duration_verified"] = True
                replayed["measured_outage_seconds"] = event["measured_outage_seconds"]
            elif name == "recovery_started":
                replayed["script_recovery_started"] = True
            elif name == "recovery_verified":
                replayed["script_recovery_verified"] = True
        replayed["milestones"] = milestones
        return replayed

    def _read_coordination(self):
        if not self.coordination_file.exists():
            return None
        try:
            record = json.loads(self.coordination_file.read_text(encoding="utf-8"))
            return record if isinstance(record, dict) else {"state": "unreadable"}
        except (OSError, ValueError, TypeError):
            return {"state": "unreadable"}

    def _acquire_coordination(self, record: dict):
        self.coordination_file.parent.mkdir(parents=True, exist_ok=True)
        descriptor = os.open(
            self.coordination_file,
            os.O_CREAT | os.O_EXCL | os.O_WRONLY,
            0o600,
        )
        try:
            with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
                json.dump(record, stream)
                stream.flush()
                os.fsync(stream.fileno())
        except Exception:
            # The existence of even a partial marker is a fail-closed lock.
            raise

    def _update_coordination(self, run_id: str, phase: str, **changes) -> bool:
        current = self._read_coordination()
        if not current or current.get("run_id") != run_id:
            return False
        updated = {**current, **changes, "phase": phase, "updated_at": utc_now()}
        temporary = self.coordination_file.with_name(
            f"{self.coordination_file.name}.{uuid.uuid4().hex}.tmp"
        )
        try:
            temporary.write_text(json.dumps(updated, indent=2), encoding="utf-8")
            _safe_replace(temporary, self.coordination_file)
            return True
        except OSError:
            return False
        finally:
            try:
                temporary.unlink(missing_ok=True)
            except OSError:
                pass

    def _release_coordination(self, run_id: str) -> bool:
        current = self._read_coordination()
        if not current or current.get("run_id") != run_id:
            return False
        try:
            self.coordination_file.unlink()
            return True
        except OSError:
            return False

    def reconcile_stale_coordination(self, run_id: object, confirmation: object) -> dict:
        """Explicitly release a stale lock only after process, marker, and deployment checks."""
        if not isinstance(run_id, str) or not re.fullmatch(r"[a-f0-9]{32}", run_id):
            raise InjectionError("A valid 32-character run ID is required.", 422)
        if confirmation != f"RECONCILE {run_id}":
            raise InjectionError("Explicit confirmation must exactly match RECONCILE <run_id>.", 422)

        with _exclusive_reconciliation_lock(self.reconciliation_lock_file):
            coordination = self._read_coordination()
            if not coordination or coordination.get("state") == "unreadable":
                raise InjectionError("The coordination record is missing or unreadable; nothing was cleared.")
            if coordination.get("run_id") != run_id:
                raise InjectionError("The supplied run ID does not match the coordination record; nothing was cleared.")
            if self._active is not None:
                raise InjectionError("This backend process still has an active experiment; reconciliation was refused.")

            state = self._load_run_state()
            active = state.get("active")
            latest = state.get("latest_run")
            run = active if isinstance(active, dict) and active.get("run_id") == run_id else None
            if run is None and isinstance(latest, dict) and latest.get("run_id") == run_id:
                run = latest
            history = self._load_history()
            if run is None:
                run = next((item for item in history if item.get("run_id") == run_id), None)
            if not isinstance(run, dict):
                raise InjectionError("No saved run record matches the coordination marker; nothing was cleared.")

            scenario = run.get("scenario")
            target = run.get("target_service")
            if scenario not in SCENARIO_TARGETS or SCENARIO_TARGETS[scenario] != target:
                raise InjectionError("Saved scenario/target mapping is invalid; nothing was cleared.")
            if any(
                coordination.get(field) is not None and coordination.get(field) != run.get(field)
                for field in ("scenario", "target_service", "original_replicas")
            ):
                raise InjectionError("Coordination and run records disagree; nothing was cleared.")
            original = run.get("original_replicas")
            if type(original) is not int or original < 1:
                raise InjectionError("Saved original replica count is missing or invalid; nothing was cleared.")
            if self.context_reader() != "docker-desktop":
                raise InjectionError("Kubernetes current context is not verified as docker-desktop; nothing was cleared.")

            owner_pids = {
                pid for pid in (coordination.get("coordination_owner_pid"), run.get("coordination_owner_pid"))
                if isinstance(pid, int) and pid > 0
            }
            runner_pids = {
                pid for pid in (coordination.get("process_id"), coordination.get("runner_pid"),
                                run.get("process_id"), run.get("runner_pid"))
                if isinstance(pid, int) and pid > 0
            }
            all_pids = owner_pids | runner_pids
            if not all_pids:
                raise InjectionError("Owner/runner process IDs are incomplete or invalid; nothing was cleared.")

            run_started = run.get("started_at")
            run_ended = run.get("ended_at")

            alive_pids = []
            for pid in owner_pids:
                if self._is_pid_alive(pid, expected_name="python", started_before=run_started):
                    alive_pids.append(pid)
            for pid in runner_pids:
                if self._is_pid_alive(pid, expected_name="powershell", started_after=run_started, started_before=run_ended):
                    alive_pids.append(pid)
            if alive_pids:
                raise InjectionError(f"Recorded owner or runner process is still alive (PID {sorted(alive_pids)[0]}); nothing was cleared.")

            process_scan = self.guarded_process_scanner()
            if not isinstance(process_scan, dict):
                raise InjectionError("Could not verify guarded PowerShell processes; nothing was cleared.")
            if process_scan.get("unknown_command_lines") != 0 or process_scan.get("matches"):
                raise InjectionError("A guarded scenario/recovery process may still be active; nothing was cleared.")

            try:
                recovery_marker_exists = self.state_path.exists()
            except OSError as error:
                raise InjectionError("Could not inspect the recovery-state marker; nothing was cleared.") from error
            if recovery_marker_exists:
                raise InjectionError("A recovery-state marker exists. Use the guarded recovery procedure first; coordination was retained.")

            observed = self.snapshot(target)
            if not observed or any(
                type(observed.get(field)) is not int or observed.get(field) != original
                for field in ("desired", "ready", "available")
            ):
                raise InjectionError("Deployment desired/ready/available replicas do not match the saved original count; nothing was cleared.")

            # Recheck process and recovery state immediately before persisting the
            # operator's audit and releasing the coordination marker.
            process_scan = self.guarded_process_scanner()
            try:
                marker_still_exists = self.state_path.exists()
            except OSError as error:
                raise InjectionError("Could not reinspect the recovery-state marker; coordination was retained.") from error
            if (not isinstance(process_scan, dict)
                    or process_scan.get("unknown_command_lines") != 0
                    or process_scan.get("matches")
                    or marker_still_exists
                    or any(self._is_pid_alive(pid, expected_name="python", started_before=run_started) for pid in owner_pids)
                    or any(self._is_pid_alive(pid, expected_name="powershell", started_after=run_started, started_before=run_ended) for pid in runner_pids)
                    or self.context_reader() != "docker-desktop"):
                raise InjectionError("A process or recovery state changed during verification; coordination was retained.")
            observed = self.snapshot(target)
            if not observed or any(observed.get(field) != original for field in ("desired", "ready", "available")):
                raise InjectionError("Deployment readiness changed during verification; coordination was retained.")

            # The persisted run may have missed a callback during backend shutdown.
            # Recover only validated journal facts; this never supplies a process
            # exit code or changes the conservative not_verified outcome below.
            run = self._replay_milestone_journal(run, run_id)
            reconciled_at = utc_now()
            audit = {
                "run_id": run_id,
                "initiated_via": "explicit local POST /failure-injection/reconcile",
                "verified_at": reconciled_at,
                "owner_and_runner_processes_absent": True,
                "guarded_process_scan_clear": True,
                "recovery_state_absent": True,
                "deployment": target,
                "deployment_replicas": dict(observed),
                "original_replicas": original,
                "coordination_released": False,
            }
            reconciled_run = {
                **run,
                "execution_status": "not_verified",
                "execution_outcome": "not_verified",
                "execution_detail": "The stale run was explicitly reconciled after process, recovery-state, and deployment checks. Runner execution and fault activation remain unverified.",
                "recovery_status": "reconciled",
                "requires_operator_reconciliation": True,
                "reconciliation": audit,
                "observed_replicas": dict(observed),
                "ended_at": run.get("ended_at") or reconciled_at,
            }
            updated_history = []
            found_history = False
            for item in history:
                if item.get("run_id") == run_id:
                    updated_history.append(reconciled_run)
                    found_history = True
                else:
                    updated_history.append(item)
            if not found_history:
                updated_history.insert(0, reconciled_run)
            self._history = updated_history[:MAX_HISTORY]
            self._save_history()
            self._write_run_state(active=None, latest_run=reconciled_run)

            if not self._release_coordination(run_id):
                raise InjectionError("Prechecks passed but the coordination marker could not be released; inspect the audit record and retry only after rechecking state.")
            audit["coordination_released"] = True
            reconciled_run["requires_operator_reconciliation"] = False
            self._write_run_state(active=None, latest_run=reconciled_run)
            for index, item in enumerate(self._history):
                if item.get("run_id") == run_id:
                    self._history[index] = reconciled_run
            self._save_history()
            return {"run": reconciled_run, "coordination_released": True}

    def _runner_preflight(self, scenario: str, checks: list[dict], *,
                          owned_run_id: str | None = None) -> tuple[dict, dict]:
        if self.state_path.exists():
            raise InjectionError("A recovery-state file exists. Review the saved state and use the guarded recovery script before another experiment.")
        coordination = self._read_coordination()
        if coordination and coordination.get("run_id") != owned_run_id:
            raise InjectionError("A failure coordination marker exists. Operator reconciliation is required; it was not cleared automatically.")
        if not checks or any(check.get("status") != "READY" for check in checks):
            raise InjectionError("Readiness is not fully READY; no experiment was started.")
        target = SCENARIO_TARGETS[scenario]
        # Revalidate critical permissions and target deployment readiness immediately before any resource change
        try:
            target_state = self.snapshot(target, force_refresh=True)
        except TypeError:
            target_state = self.snapshot(target)
        try:
            catalog_state = self.snapshot("productcatalogservice", force_refresh=True)
        except TypeError:
            catalog_state = self.snapshot("productcatalogservice")
        for service, state in ((target, target_state), ("productcatalogservice", catalog_state)):
            if not state or state.get("desired", 0) < 1 or state.get("ready") != state.get("desired") or state.get("available") != state.get("desired"):
                raise InjectionError(f"{service} is not fully Ready; no experiment was started.")
        try:
            perm = self.scale_permission(target, force_refresh=True)
        except TypeError:
            perm = self.scale_permission(target)
        if not perm:
            raise InjectionError(f"Read-only Kubernetes authorization check did not confirm scale permission for {target}; no experiment was started.")
        return target_state, catalog_state

    def readiness_report(self) -> dict:
        checks = self.readiness()
        blocked_state = self.state_path.exists()
        coordination = self._read_coordination()
        active_run = self.active_run()
        active_matches_marker = bool(
            coordination and active_run
            and coordination.get("run_id") == active_run.get("run_id")
        )
        reconciliation_required = bool(coordination and (
            not active_matches_marker
            or not self.process_alive(active_run.get("coordination_owner_pid"))
        ))
        if blocked_state:
            checks = list(checks) + [{
                "component": "Failure scenario recovery state", "status": "BLOCKED",
                "detail": "A saved scenario recovery state exists; use the guarded recovery procedure.",
            }]
        if coordination:
            checks = list(checks) + [{
                "component": "Experiment coordination",
                "status": "BLOCKED",
                "detail": (
                    "An experiment is active in this backend process."
                    if active_matches_marker else
                    "Persistent coordination state exists; inspect the runner, recovery marker, and deployment before explicit reconciliation."
                ),
            }]
        scenarios = []
        for name, target in SCENARIO_TARGETS.items():
            snapshot = self.snapshot(target)
            catalog = self.snapshot("productcatalogservice") if target != "productcatalogservice" else snapshot
            target_ready = bool(snapshot and snapshot.get("desired", 0) > 0 and snapshot.get("ready") == snapshot.get("desired") and snapshot.get("available") == snapshot.get("desired"))
            catalog_ready = bool(catalog and catalog.get("desired", 0) > 0 and catalog.get("ready") == catalog.get("desired") and catalog.get("available") == catalog.get("desired"))
            permitted = self.scale_permission(target)
            all_ready = bool(checks) and all(item.get("status") == "READY" for item in checks)
            available = bool(self.enabled() and all_ready and target_ready and catalog_ready and permitted and not blocked_state and not coordination and self._active is None)
            scenarios.append({
                "scenario": name, "target_service": target, "deployment": target,
                "user_action": SCENARIO_ACTIONS[name],
                "duration_min_seconds": MIN_DURATION_SECONDS,
                "duration_max_seconds": MAX_DURATION_SECONDS,
                "default_duration_seconds": DEFAULT_DURATION_SECONDS,
                "preflight_status": "READY" if all_ready and target_ready and catalog_ready and permitted and not blocked_state and not coordination else "BLOCKED",
                "available": available,
                "warning": f"{target} will temporarily become unavailable for the selected bounded duration.",
                "original_replicas": snapshot.get("desired") if snapshot else None,
            })
        return {
            "enabled": bool(self.enabled()), "local_demo_only": True,
            "checks": checks, "scenarios": scenarios,
            "active": active_run,
            "recovery_required": blocked_state,
            "coordination": coordination,
            "requires_operator_reconciliation": reconciliation_required,
            "recovery_command": RECOVERY_SCRIPT_COMMAND if blocked_state else None,
        }

    def issue_confirmation(self, scenario: object, duration: object) -> dict:
        scenario = validate_scenario(scenario)
        duration = validate_duration(duration)
        if not self.enabled():
            raise InjectionError("Failure Injection Center is disabled. Enable it explicitly for this local demo environment.", 403)
        with self._lock:
            if self._active is not None:
                raise InjectionError("Another failure experiment is already active.")
        if self._read_coordination():
            raise InjectionError("Persistent experiment coordination exists; operator reconciliation is required.")
        checks = self.readiness()
        target_state, _ = self._runner_preflight(scenario, checks)
        token = secrets.token_urlsafe(32)
        now = self.monotonic()
        with self._lock:
            if self._active is not None:
                raise InjectionError("Another failure experiment is already active.")
            if self._read_coordination():
                raise InjectionError("Persistent experiment coordination exists; operator reconciliation is required.")
            self._tokens[token] = {
                "scenario": scenario, "duration": duration,
                "expires": now + CONFIRMATION_TTL_SECONDS,
                "original_replicas": target_state["desired"],
            }
        return {
            "confirmation_token": token,
            "expires_in_seconds": CONFIRMATION_TTL_SECONDS,
            "scenario": scenario, "duration_seconds": duration,
            "target_service": SCENARIO_TARGETS[scenario],
        }

    def start(self, scenario: object, duration: object, token: object) -> dict:
        scenario = validate_scenario(scenario)
        duration = validate_duration(duration)
        if not self.enabled():
            raise InjectionError("Failure Injection Center is disabled.")
        if not isinstance(token, str) or not token:
            raise InjectionError("A valid confirmation token is required.", 403)

        with self._lock:
            if self._active is not None:
                raise InjectionError("Another failure experiment is already active.")
            confirmation = self._tokens.pop(token, None)
            if not confirmation:
                raise InjectionError("Confirmation token is invalid or has already been used.", 403)
            if self.monotonic() > confirmation["expires"]:
                raise InjectionError("Confirmation token expired; run preflight and confirm again.", 403)
            if confirmation["scenario"] != scenario or confirmation["duration"] != duration:
                raise InjectionError("Confirmation token does not match this scenario and duration.", 403)
            run = {
                "run_id": uuid.uuid4().hex,
                "scenario": scenario,
                "target_service": SCENARIO_TARGETS[scenario],
                "started_at": utc_now(),
                "duration_seconds": duration,
                "execution_status": "starting",
                "execution_outcome": "running",
                "process_launched": False,
                "process_exit_success": None,
                "fault_activated": False,
                "duration_verified": False,
                "measured_outage_seconds": None,
                "recovery_status": "pending",
                "milestones": [],
                "incident_detection_outcome": "pending",
                "incident_ids": [],
                "original_replicas": confirmation["original_replicas"],
                "recovery_command": RECOVERY_SCRIPT_COMMAND,
            }

        try:
            run["coordination_owner_pid"] = os.getpid()
            run["coordination_phase"] = "preflight"
            self._acquire_coordination(run)
            with self._lock:
                if self._active is not None:
                    raise InjectionError("Another failure experiment is already active.")
                self._active = run
            previous = self._load_run_state()
            self._write_run_state(active=run, latest_run=previous.get("latest_run"))
            checks = self.readiness()
            fresh_state, _ = self._runner_preflight(scenario, checks, owned_run_id=run["run_id"])
            if fresh_state["desired"] != confirmation["original_replicas"]:
                raise InjectionError("Target replica count changed after confirmation; no experiment was started.")
            if not self._update_coordination(run["run_id"], "preparing"):
                raise InjectionError("Could not update persistent experiment coordination; runner was not launched.")
            thread = self.thread_factory(
                target=self._execute, args=(dict(run), duration),
                name=f"lightrca-failure-{scenario}", daemon=True,
            )
            thread.start()
            return self.active_run() or self.status().get("latest_run") or dict(run)
        except Exception:
            # Once thread.start() is attempted, process launch is uncertain: retain the marker.
            if "thread" not in locals():
                self._release_coordination(run["run_id"])
            with self._lock:
                if self._active and self._active["run_id"] == run["run_id"]:
                    self._active = None
            if "thread" not in locals():
                self._write_run_state(active=None, latest_run=self._load_run_state().get("latest_run"))
            raise

    def _execute(self, run: dict, duration: int):
        runner_result = {}
        execution_detail = "Runner result unavailable."
        try:
            runner_result = self.runner(run, duration, self._record_milestone)
            if not isinstance(runner_result, dict):
                runner_result = {}
        except Exception as error:
            runner_result = {"runner_error": f"{type(error).__name__}: {error}"}
            execution_detail = "Guarded runner could not be launched or completed; see the recorded runner error and inspect recovery state and deployment readiness."
        process_end_at = runner_result.get("process_ended_at")
        return_code = runner_result.get("exit_code")
        process_completed = process_end_at is not None and type(return_code) is int
        process_exit_success = process_completed and return_code == 0
        current_state = self._load_run_state()
        current_active = current_state.get("active") or run
        milestones = list(current_active.get("milestones") or [])
        event_names = {item.get("event") for item in milestones if isinstance(item, dict)}
        fault_activated = any(
            item.get("event") == "target_unavailable"
            and item.get("deployment") == run["target_service"]
            and item.get("desired_replicas") == 0
            and item.get("ready_replicas") == 0
            and item.get("available_replicas") == 0
            for item in milestones if isinstance(item, dict)
        )
        duration_event = next((item for item in reversed(milestones) if item.get("event") == "duration_completed"), None)
        measured = duration_event.get("measured_outage_seconds") if duration_event else None
        try:
            measured = float(measured) if measured is not None else None
        except (TypeError, ValueError):
            measured = None
        if measured is not None and not math.isfinite(measured):
            measured = None
        duration_verified = bool(
            fault_activated and duration_event
            and duration_event.get("requested_duration_seconds") == duration
            and measured is not None and measured >= duration
        )
        explicitly_not_activated = "scenario_not_activated" in event_names and "target_scaled_down" not in event_names
        try:
            target_state = self.snapshot(run["target_service"])
        except Exception:
            target_state = None
        try:
            recovery_state_exists = self.state_path.exists()
        except OSError:
            recovery_state_exists = True
        target_matches_original = bool(
            target_state
            and target_state.get("desired") == run["original_replicas"]
            and target_state.get("ready") == run["original_replicas"]
            and target_state.get("available") == run["original_replicas"]
        )
        recovery_event = any(
            item.get("event") == "recovery_verified"
            and item.get("deployment") == run["target_service"]
            and item.get("desired_replicas") == run["original_replicas"]
            and item.get("ready_replicas") == run["original_replicas"]
            and item.get("available_replicas") == run["original_replicas"]
            for item in milestones if isinstance(item, dict)
        )
        restored = bool(process_completed and recovery_event and not recovery_state_exists and target_matches_original)
        if restored:
            recovery = "verified"
        elif explicitly_not_activated and process_completed and not recovery_state_exists and target_matches_original:
            recovery = "not_required"
        elif recovery_state_exists:
            recovery = "recovery_required"
        else:
            recovery = "operator_reconciliation_required"

        if not process_completed:
            execution = "operator_reconciliation_required"
            execution_detail = "No completed PowerShell process result was recorded; execution remains uncertain."
        elif not process_exit_success:
            execution = "failed"
            execution_detail = f"PowerShell exited with code {return_code}; inspect the captured runner output."
        elif not current_active.get("script_entry_verified"):
            execution = "not_verified"
            execution_detail = "The PowerShell process exited without the script-entry handshake; script execution was not verified."
        elif not fault_activated:
            execution = "not_verified"
            execution_detail = "The target's unavailable state was not independently observed; a zero exit code does not prove that a fault ran."
        elif not duration_verified:
            execution = "not_verified"
            execution_detail = "The requested outage duration was not independently verified from fault activation."
        elif not restored:
            execution = "operator_reconciliation_required"
            execution_detail = "The runner exited, but original deployment recovery was not independently verified."
        else:
            execution = "completed"
            execution_detail = "Fault activation, requested outage duration, and recovery were independently verified."

        safe_to_release = bool(
            process_completed and (
                restored
                or (explicitly_not_activated and not recovery_state_exists and target_matches_original)
            )
        )
        try:
            candidates = self.incident_reader()
            related = [item for item in candidates if self._incident_matches(item, run["target_service"])]
            incident_ids = [item.get("incident_id") for item in related if item.get("incident_id") is not None]
            detection = "detected" if incident_ids else "not_detected"
        except Exception:
            incident_ids, detection = [], "unavailable"

        persisted_incident_uuids = []
        if getattr(self, "_incident_lifecycle_service", None) and run.get("target_service"):
            try:
                target = run["target_service"]
                fault_time = _parse_iso(current_active.get("fault_activated_at") or run.get("fault_activated_at") or run.get("started_at"))
                ended_time = _parse_iso(process_end_at) or _parse_iso(run.get("ended_at")) or datetime.now(timezone.utc)
                listed = self._incident_lifecycle_service.list_incidents(limit=50, status="all")
                for inc in listed.get("items", []):
                    aff_svc = (inc.get("affected_service") or "").lower()
                    hyp = (inc.get("root_cause_hypothesis") or "").lower()
                    det_src = (inc.get("detection_source") or "").lower()
                    target_lower = target.lower()
                    target_stem = target_lower.removesuffix("service").replace("_", "").replace("-", "").strip()
                    hyp_stem = hyp.replace(" ", "").replace("_", "").replace("-", "")
                    is_target_related = (
                        aff_svc == target_lower
                        or target_lower in hyp
                        or target_lower in det_src
                        or (bool(target_stem) and target_stem in hyp_stem)
                    )
                    if is_target_related:
                        inc_first = inc.get("first_detected_at")
                        inc_last = inc.get("last_evidence_at")
                        if isinstance(inc_first, str):
                            inc_first = _parse_iso(inc_first)
                        if isinstance(inc_last, str):
                            inc_last = _parse_iso(inc_last)
                        if inc_first and inc_last and fault_time and ended_time:
                            if (inc_first - timedelta(seconds=60) <= ended_time and
                                inc_last + timedelta(seconds=60) >= fault_time):
                                inc_uuid = inc["incident_id"]
                                try:
                                    self._incident_lifecycle_service.link_failure_injection_run(
                                        incident_id=inc_uuid,
                                        run_id=run["run_id"],
                                        link_kind="temporal_match",
                                        linked_by="detector",
                                        rationale=f"Automated temporal match during experiment run for {target}."
                                    )
                                except Exception:
                                    pass
                                persisted_incident_uuids.append(str(inc_uuid))
            except Exception:
                pass

        if persisted_incident_uuids and detection != "detected":
            detection = "detected"

        completed = {
            **run,
            "ended_at": utc_now(),
            "execution_status": execution,
            "execution_outcome": execution,
            "execution_detail": execution_detail,
            "runner_exit_code": return_code,
            "process_exit_success": process_exit_success,
            "process_launched": bool(runner_result.get("process_launched", current_active.get("process_launched"))),
            "process_id": runner_result.get("process_id", current_active.get("process_id")),
            "process_started_at": runner_result.get("process_started_at", current_active.get("process_started_at")),
            "process_ended_at": process_end_at,
            "process_elapsed_seconds": runner_result.get("process_elapsed_seconds", current_active.get("process_elapsed_seconds")),
            "powershell_executable_path": current_active.get("powershell_executable_path"),
            "process_arguments": current_active.get("process_arguments"),
            "process_command": current_active.get("process_command"),
            "working_directory": current_active.get("working_directory"),
            "script_path": current_active.get("script_path"),
            "runner_error": runner_result.get("runner_error", current_active.get("runner_error")),
            "launch_error": current_active.get("launch_error"),
            "stdout_path": runner_result.get("stdout_path", current_active.get("stdout_path")),
            "stderr_path": runner_result.get("stderr_path", current_active.get("stderr_path")),
            "fault_activated": fault_activated,
            "duration_verified": duration_verified,
            "measured_outage_seconds": measured,
            "fault_activated_at": current_active.get("fault_activated_at"),
            "script_started": current_active.get("script_started", False),
            "script_entry_verified": current_active.get("script_entry_verified", False),
            "milestones": milestones,
            "recovery_status": recovery,
            "coordination_released": bool(safe_to_release),
            "requires_operator_reconciliation": not safe_to_release,
            "incident_detection_outcome": detection,
            "incident_ids": incident_ids,
            "incident_uuids": persisted_incident_uuids,
            "recovery_state_exists": recovery_state_exists,
            "observed_replicas": target_state,
        }
        current_state = self._load_run_state()
        current_history = self._load_history()
        current_history.insert(0, completed)
        self._history = current_history[:MAX_HISTORY]
        self._save_history()
        self._write_run_state(active=None, latest_run=completed)
        coordination_released = self._release_coordination(run["run_id"]) if safe_to_release else False
        if safe_to_release and not coordination_released:
            completed["coordination_released"] = False
            completed["requires_operator_reconciliation"] = True
            completed["execution_status"] = "operator_reconciliation_required"
            completed["execution_outcome"] = "operator_reconciliation_required"
            completed["execution_detail"] = "Recovery was observed, but the coordination lock could not be released; operator reconciliation is required."
            self._write_run_state(active=None, latest_run=completed)
            self._history[0] = completed
            self._save_history()
        if not coordination_released:
            # Keep the persistent lock, but make its phase reflect the terminal
            # outcome instead of leaving a misleading starting/running value.
            self._update_coordination(
                run["run_id"], "operator_reconciliation_required",
                execution_status=completed["execution_status"],
                recovery_status=completed["recovery_status"],
            )
        with self._lock:
            self._active = None

    @staticmethod
    def _incident_matches(incident: dict, target: str) -> bool:
        if incident.get("suspected_service") == target or incident.get("affected_service") == target:
            return True
        if any(item.get("service") == target for item in incident.get("evidence", [])):
            return True
        target_lower = (target or "").lower()
        if target_lower and target_lower in str(incident.get("suspected_service", "")).lower():
            return True
        if target_lower and target_lower in str(incident.get("root_cause", "")).lower():
            return True
        return False

    def _run_guarded_script(self, run: dict, duration: int, milestone_callback) -> dict:
        scenario = run["scenario"]
        run_id = run["run_id"]
        if os.name != "nt" or scenario not in SCENARIO_TARGETS:
            raise InjectionError("The guarded scenario runner is available only on Windows for allowlisted scenarios.")
        powershell_candidate = shutil.which("powershell.exe")
        if not powershell_candidate:
            raise InjectionError("Windows PowerShell was not found on PATH; the scenario process was not launched.")
        try:
            powershell_path = Path(powershell_candidate).resolve(strict=True)
            script_path = SCENARIO_SCRIPT.resolve(strict=True)
            working_directory = PROJECT_ROOT.resolve(strict=True)
        except (OSError, RuntimeError) as error:
            raise InjectionError(
                f"Could not resolve the PowerShell executable, scenario script, or working directory ({type(error).__name__}); the scenario process was not launched."
            ) from error
        if not powershell_path.is_file() or not script_path.is_file() or not working_directory.is_dir():
            raise InjectionError("The resolved PowerShell executable, scenario script, or working directory is invalid; the scenario process was not launched.")
        self.artifacts_dir.mkdir(parents=True, exist_ok=True)
        run_dir = self.artifacts_dir / run_id
        run_dir.mkdir(parents=False, exist_ok=False)
        milestone_path = run_dir / "milestones.jsonl"
        stdout_path = run_dir / "stdout.log"
        stderr_path = run_dir / "stderr.log"
        command = [
            os.fspath(powershell_path), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
            "-File", os.fspath(script_path),
            "-Scenario", scenario, "-Namespace", "default",
            "-DurationSeconds", str(duration), "-LocalOrchestratorConfirmed",
            "-RunId", run_id, "-MilestonePath", os.fspath(milestone_path),
        ]
        new_group = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)
        launch_metadata = {
            "powershell_executable_path": os.fspath(powershell_path),
            "process_arguments": command[1:],
            "process_command": command,
            "working_directory": os.fspath(working_directory),
            "script_path": os.fspath(script_path),
            "stdout_path": os.fspath(stdout_path),
            "stderr_path": os.fspath(stderr_path),
            "milestone_path": os.fspath(milestone_path),
        }
        self._update_active_run(run_id, **launch_metadata)
        with stdout_path.open("wb") as stdout_stream, stderr_path.open("wb") as stderr_stream:
            try:
                process = subprocess.Popen(
                    command, cwd=working_directory, stdin=subprocess.DEVNULL,
                    stdout=stdout_stream, stderr=stderr_stream,
                    shell=False, creationflags=new_group,
                )
            except OSError as error:
                self._update_active_run(
                    run_id, process_launched=False, process_exit_success=False,
                    launch_error=f"{type(error).__name__}: {error}",
                )
                raise InjectionError(
                    f"Could not launch the resolved PowerShell executable ({type(error).__name__}): {error}"
                ) from error
            started_at = utc_now()
            process_elapsed_start = self.monotonic()
            self._update_active_run(
                run_id, process_launched=True, process_id=process.pid,
                process_started_at=started_at, stdout_path=os.fspath(stdout_path),
                stderr_path=os.fspath(stderr_path), milestone_path=os.fspath(milestone_path),
                execution_status="running",
            )
            self._update_coordination(run_id, "running", process_id=process.pid)
            offset = 0
            pending = bytearray()

            def read_milestones():
                nonlocal offset, pending
                if not milestone_path.exists():
                    return
                with milestone_path.open("rb") as stream:
                    stream.seek(offset)
                    chunk = stream.read()
                    offset = stream.tell()
                pending.extend(chunk)
                lines = pending.split(b"\n")
                pending = bytearray(lines.pop())
                for raw_line in lines:
                    try:
                        milestone = json.loads(raw_line.decode("utf-8"))
                    except (UnicodeDecodeError, json.JSONDecodeError):
                        continue
                    if isinstance(milestone, dict) and milestone.get("run_id") == run_id:
                        milestone_callback(run_id, milestone)

            # Do not terminate on request timeout or backend disconnect; the
            # PowerShell finally block owns restoration. Polling also persists
            # milestones for other backend workers and later status requests.
            while process.poll() is None:
                read_milestones()
                time.sleep(0.2)
            return_code = process.wait()
            read_milestones()
            if pending:
                try:
                    milestone = json.loads(bytes(pending).decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    milestone = None
                if isinstance(milestone, dict) and milestone.get("run_id") == run_id:
                    milestone_callback(run_id, milestone)

        ended_at = utc_now()
        result = {
            "process_launched": True,
            "process_id": process.pid,
            "process_started_at": started_at,
            "process_ended_at": ended_at,
            "process_elapsed_seconds": max(0.0, self.monotonic() - process_elapsed_start),
            "exit_code": return_code,
            "stdout_path": os.fspath(stdout_path),
            "stderr_path": os.fspath(stderr_path),
            **launch_metadata,
        }
        # Keep the active-run API shape consistent with completed history. The
        # dashboard reads runner_exit_code while the launcher is still in the
        # recovery/verification phase after the child exits.
        self._update_active_run(
            run_id, **result, runner_exit_code=return_code,
            process_exit_success=(return_code == 0),
        )
        return result

    def active_run(self):
        with self._lock:
            local = dict(self._active) if self._active else None
        if local:
            return local
        return self._load_run_state().get("active")

    def status(self) -> dict:
        with self._lock:
            local_active = dict(self._active) if self._active else None
        persisted = self._load_run_state()
        active = local_active or persisted.get("active")
        if isinstance(active, dict):
            self._refresh_persisted_milestones(active.get("run_id"))
            persisted = self._load_run_state()
            with self._lock:
                local_active = dict(self._active) if self._active else None
            active = local_active or persisted.get("active")
        latest = persisted.get("latest_run")
        if latest is None:
            latest = self._load_history()[0] if self._load_history() else None
        state_exists = self.state_path.exists()
        coordination = self._read_coordination()
        coordination_run_id = coordination.get("run_id") if isinstance(coordination, dict) else None
        if not coordination:
            reconciliation = False
        elif active and active.get("run_id") == coordination_run_id:
            reconciliation = not self.process_alive(active.get("coordination_owner_pid"))
        elif latest and latest.get("run_id") == coordination_run_id:
            reconciliation = bool(latest.get("requires_operator_reconciliation"))
        else:
            reconciliation = True
        return {
            "enabled": bool(self.enabled()), "active": active,
            "latest_run": latest, "recovery_required": state_exists,
            "coordination": coordination,
            "requires_operator_reconciliation": reconciliation,
            "recovery_command": RECOVERY_SCRIPT_COMMAND if state_exists else None,
        }

    def run_status(self, run_id: str) -> dict | None:
        state = self._load_run_state()
        active = state.get("active")
        if isinstance(active, dict) and active.get("run_id") == run_id:
            self._refresh_persisted_milestones(run_id)
            state = self._load_run_state()
            active = state.get("active")
        latest = state.get("latest_run")
        run = active if isinstance(active, dict) and active.get("run_id") == run_id else None
        if run is None and isinstance(latest, dict) and latest.get("run_id") == run_id:
            run = latest
        if run is None:
            run = next((item for item in self._load_history() if item.get("run_id") == run_id), None)
        if run is None:
            return None
        coordination = self._read_coordination()
        owner_alive = self.process_alive(run.get("coordination_owner_pid"))
        requires_reconciliation = bool(coordination and (
            run.get("requires_operator_reconciliation") or not owner_alive
        ))
        return {
            "run": run,
            "active": run if isinstance(active, dict) and active.get("run_id") == run_id else None,
            "latest_run": run,
            "requires_operator_reconciliation": requires_reconciliation,
            "coordination": coordination if coordination and coordination.get("run_id") == run_id else None,
        }

    def history(self) -> list[dict]:
        self._history = self._load_history()
        return [dict(item) for item in self._history]
