"""Read-only LightRCA and Online Boutique readiness probe.







This command performs HTTP GETs, Kubernetes list/get calls, and PostgreSQL



SELECTs only. It never starts services, changes Kubernetes objects, or writes



database rows. Database credentials are loaded by the existing application



configuration and are never printed.



"""







from __future__ import annotations



from concurrent.futures import ThreadPoolExecutor

import time

import threading









import argparse



import errno



import json



import os



import socket



import subprocess



import sys



from collections import Counter



from datetime import datetime, timedelta, timezone



from pathlib import Path



from urllib.error import HTTPError, URLError



from urllib.parse import urlparse



from urllib.request import Request, urlopen







PROJECT_ROOT = Path(__file__).resolve().parents[1]



# Running a file under scripts/ puts that directory, rather than the project



# root, on sys.path. Add the root so the probe uses the project's own config.



if str(PROJECT_ROOT) not in sys.path:



    sys.path.insert(0, str(PROJECT_ROOT))



SERVICES = (



    "adservice", "cartservice", "checkoutservice", "currencyservice",



    "emailservice", "frontend", "loadgenerator", "paymentservice",



    "productcatalogservice", "recommendationservice", "redis-cart",



    "shippingservice",



)











class Report:



    def __init__(self) -> None:



        self.results: list[tuple[str, str, str]] = []







    def add(self, component: str, status: str, detail: str) -> None:



        self.results.append((component, status, detail))



        print(f"{status:9} {component}: {detail}")







    def exit_code(self) -> int:



        return 0 if all(status == "READY" for _, status, _ in self.results) else 1











def get_json(url: str, timeout: float = 10.0):



    """GET a JSON API response, validating status, media type, and JSON syntax."""



    url_problem = _invalid_http_url(url)



    if url_problem:



        return None, None, url_problem



    request = Request(url, headers={"Accept": "application/json"})



    try:



        with urlopen(request, timeout=timeout) as response:



            status = response.status



            content_type = _response_content_type(response)



            if not _is_json_content_type(content_type):



                return status, None, f"unexpected Content-Type {content_type or '(missing)'}; expected JSON"



            try:



                return status, json.loads(response.read().decode("utf-8")), None



            except (UnicodeDecodeError, json.JSONDecodeError):



                return status, None, "invalid JSON response"



    except HTTPError as error:



        return error.code, None, f"HTTP {error.code}"



    except (URLError, TimeoutError, OSError) as error:



        return None, None, _url_error_detail(error)











def _response_content_type(response) -> str:



    headers = getattr(response, "headers", {}) or {}



    value = headers.get("Content-Type", "")



    return str(value).split(";", 1)[0].strip().lower()











def _is_json_content_type(content_type: str) -> bool:



    return content_type == "application/json" or content_type.endswith("+json")











def get_html(url: str, timeout: float = 10.0):



    """GET a website document, requiring a successful HTML response."""



    url_problem = _invalid_http_url(url)



    if url_problem:



        return None, "", url_problem



    request = Request(url, headers={"Accept": "text/html,application/xhtml+xml"})



    try:



        with urlopen(request, timeout=timeout) as response:



            status = response.status



            content_type = _response_content_type(response)



            if content_type not in {"text/html", "application/xhtml+xml"}:



                return status, content_type, f"unexpected Content-Type {content_type or '(missing)'}; expected HTML"



            try:



                body = response.read().decode("utf-8").lstrip("\ufeff").lower()



            except UnicodeDecodeError:



                return status, content_type, "invalid HTML response encoding"



            if "<html" not in body:



                return status, content_type, "response did not contain an HTML document"



            return status, content_type, None



    except HTTPError as error:



        content_type = _response_content_type(error)



        return error.code, content_type, f"HTTP {error.code}"



    except (URLError, TimeoutError, OSError) as error:



        return None, "", _url_error_detail(error)











def _invalid_http_url(url: str) -> str | None:



    try:



        parsed = urlparse(url)



        # Reading .port also validates malformed port syntax.



        _ = parsed.port



    except (TypeError, ValueError):



        return "invalid URL; expected an http(s) URL with a hostname"



    if parsed.scheme not in {"http", "https"} or not parsed.hostname:



        return "invalid URL; expected an http(s) URL with a hostname"



    return None











def _url_error_detail(error: BaseException) -> str:



    reason = error.reason if isinstance(error, URLError) else error



    if isinstance(reason, (TimeoutError, socket.timeout)):



        return "connection timed out"



    if (isinstance(reason, ConnectionRefusedError)



            or getattr(reason, "errno", None) in {errno.ECONNREFUSED, 10061}



            or getattr(reason, "winerror", None) == 10061):



        return "connection refused"



    if isinstance(reason, socket.gaierror):



        return "hostname could not be resolved"



    if isinstance(reason, OSError):



        return f"network error ({type(reason).__name__})"



    if isinstance(reason, str):



        normalized = reason.lower()



        if "timed out" in normalized or "timeout" in normalized:



            return "connection timed out"



        if "refused" in normalized:



            return "connection refused"



        if "name or service not known" in normalized or "no such host" in normalized:



            return "hostname could not be resolved"



        return f"URL error: {reason}"



    return f"URL error ({type(reason).__name__})"











def _safe_url_for_report(url: str) -> str:



    """Show address/path while excluding userinfo, query strings, and fragments."""



    try:



        parsed = urlparse(url)



        if parsed.scheme not in {"http", "https"} or not parsed.hostname:



            return "<invalid URL>"



        host = f"[{parsed.hostname}]" if ":" in parsed.hostname else parsed.hostname



        port = f":{parsed.port}" if parsed.port is not None else ""



        return f"{parsed.scheme}://{host}{port}{parsed.path or '/'}"



    except (TypeError, ValueError):



        return "<invalid URL>"











def _endpoint_is_json(status, payload, error, expected_type) -> bool:



    return status == 200 and error is None and isinstance(payload, expected_type)











def _http_detail(status, content_type: str, error: str | None) -> str:



    if status is None:



        return error or "unreachable"



    if error:



        if error == f"HTTP {status}":



            return error



        return f"HTTP {status}; {error}"



    return f"HTTP {status}; Content-Type {content_type}"











def check_database(report: Report, window_minutes: int) -> tuple[bool, dict, dict]:



    from config.database import get_connection







    expected = {



        "telemetry_logs": {



            "id", "timestamp", "service_name", "pod_name", "namespace",



            "severity", "message", "log_hash",



        },



        "telemetry_metrics": {



            "id", "timestamp", "service_name", "pod_name", "namespace",



            "pod_uid", "container_name", "cpu_usage", "memory_usage",



        },



        "telemetry_service_status": {



            "id", "timestamp", "service_name", "deployment_name", "namespace",



            "desired_replicas", "ready_replicas",



        },



    }



    try:



        connection = get_connection()



    except Exception as error:



        report.add("PostgreSQL", "BLOCKED", f"Connection/configuration unavailable ({type(error).__name__}; details suppressed)")



        return False, {}, {}







    logs: dict[str, tuple[int, datetime | None]] = {}



    metrics: dict[str, tuple[int, datetime | None]] = {}



    statuses: dict[str, tuple[int, datetime | None]] = {}



    missing: dict[str, list[str]] = {}



    count_query_failed = False



    index_ok = {"telemetry_logs": False, "telemetry_metrics": False,



                "telemetry_service_status": False}



    try:



        with connection.cursor() as cursor:



            for table, columns in expected.items():



                cursor.execute(



                    """SELECT column_name FROM information_schema.columns



                       WHERE table_schema = 'public' AND table_name = %s""",



                    (table,),



                )



                actual = {row[0] for row in cursor.fetchall()}



                missing[table] = sorted(columns - actual)



                cursor.execute(



                    """SELECT indexdef FROM pg_indexes



                       WHERE schemaname = 'public' AND tablename = %s""",



                    (table,),



                )



                definitions = [str(row[0]).lower() for row in cursor.fetchall()]



                if table == "telemetry_logs":



                    index_ok[table] = any("unique" in value and "log_hash" in value for value in definitions)



                elif table == "telemetry_metrics":



                    index_ok[table] = any(



                        "uq_telemetry_metrics_sample" in value



                        and "pod_uid" in value and "container_name" in value



                        for value in definitions



                    )



                else:



                    index_ok[table] = any(



                        "uq_telemetry_service_status_sample" in value



                        and "deployment_name" in value and "timestamp" in value



                        for value in definitions



                    )







            schema_missing = {



                table: columns for table, columns in missing.items() if columns



            }



            missing_indexes = [table for table, present in index_ok.items() if not present]



            if schema_missing or missing_indexes:



                detail = []



                for table, columns in schema_missing.items():



                    detail.append(f"{table} missing columns: {', '.join(columns)}")



                if missing_indexes:



                    detail.append(f"required deduplication index missing: {', '.join(missing_indexes)}")



                report.add("Database schema", "NOT READY", "; ".join(detail))



            else:



                report.add("Database schema", "READY", "Required log/metric columns and deduplication indexes are present")







            window_end = datetime.now(timezone.utc)



            cutoff = window_end - timedelta(minutes=window_minutes)



            table_queries = (



                ("telemetry_logs", logs, "Recent stored logs", "logs"),



                ("telemetry_metrics", metrics, "Recent stored metrics", "metrics"),



                (



                    "telemetry_service_status", statuses,



                    "Recent stored Deployment readiness samples", "readiness",



                ),



            )



            for table, result, component, label in table_queries:



                if missing.get(table):



                    report.add(



                        component, "NOT READY",



                        "Count not queried; missing required columns: "



                        + ", ".join(missing[table]),



                    )



                    continue



                try:



                    cursor.execute(



                        f"""SELECT COALESCE(service_name, 'unknown'), COUNT(*), MAX(timestamp)



                            FROM public.{table}



                            WHERE timestamp >= %s AND timestamp <= %s



                            GROUP BY service_name ORDER BY service_name""",



                        (cutoff, window_end),



                    )



                    rows = cursor.fetchall()



                except Exception as error:



                    # Reset a failed read transaction so other tables can still



                    # be checked independently. No database rows are modified.



                    try:



                        connection.rollback()



                    except Exception:



                        pass



                    report.add(



                        component, "BLOCKED",



                        f"Read-only count query failed ({type(error).__name__}; details suppressed)",



                    )



                    count_query_failed = True



                    continue







                for service, count, latest in rows:



                    result[str(service)] = (int(count), latest)



                row_count = sum(count for count, _ in result.values())



                report.add(



                    component,



                    "READY" if row_count else "NOT READY",



                    f"{row_count} timestamped rows in the last {window_minutes} minutes across {len(result)} services",



                )



                for service, (count, latest) in sorted(result.items()):



                    print(f"          {label}[{service}]: count={count}, latest={format_time(latest)}")



    except Exception as error:



        report.add("PostgreSQL", "BLOCKED", f"Read-only schema/query check failed ({type(error).__name__}; details suppressed)")



        return False, {}, {}



    finally:



        try:



            connection.rollback()



        finally:



            connection.close()







    return not count_query_failed, logs, metrics











def format_time(value) -> str:



    if value is None:



        return "unavailable"



    if isinstance(value, datetime):



        return value.astimezone(timezone.utc).isoformat()



    return str(value)











_COLLECTOR_CHECK_LOCK = threading.Lock()



_COLLECTOR_CHECK_CACHE = None  # (timestamp, count)



COLLECTOR_CHECK_CACHE_TTL = 15.0











def check_collector_process(report: Report, *, force_refresh: bool = False) -> None:



    global _COLLECTOR_CHECK_CACHE



    now = time.monotonic()



    with _COLLECTOR_CHECK_LOCK:



        if not force_refresh and _COLLECTOR_CHECK_CACHE is not None:



            ts, count = _COLLECTOR_CHECK_CACHE



            if (now - ts) < COLLECTOR_CHECK_CACHE_TTL:



                report.add("Collector process", "READY" if count else "NOT READY", "collector.main process found" if count else "no collector.main process found")



                return



    command = (



        "$p=@(Get-CimInstance Win32_Process -Filter \"Name='python.exe' OR Name='pythonw.exe'\" "



        "| Where-Object { $_.CommandLine -match '(^|\\s)(-m\\s+)?collector\\.main(\\s|$)' }); $p.Count"



    )



    try:



        result = subprocess.run(



            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command],



            capture_output=True, text=True, timeout=6, check=False,



        )



        if result.returncode != 0:



            raise RuntimeError("process query failed")



        count = int(result.stdout.strip().splitlines()[-1])



        with _COLLECTOR_CHECK_LOCK:



            _COLLECTOR_CHECK_CACHE = (now, count)



        report.add("Collector process", "READY" if count else "NOT READY", "collector.main process found" if count else "no collector.main process found")



    except Exception as error:



        report.add("Collector process", "BLOCKED", f"Could not inspect process ({type(error).__name__})")











def check_kubernetes(report: Report, namespace: str) -> tuple[dict[str, int], dict[str, int]]:



    try:



        from kubernetes import client, config







        contexts, active = config.list_kube_config_contexts()



        context = active.get("name") if active else "unknown"



        config.load_kube_config()



        v1 = client.CoreV1Api()



        selector = "app in (" + ",".join(SERVICES) + ")"



        pods = v1.list_namespaced_pod(namespace, label_selector=selector, _request_timeout=5).items



    except Exception as error:



        report.add("Kubernetes API", "BLOCKED", f"Kubeconfig/API unavailable ({type(error).__name__}; details suppressed)")



        return {}, {}







    report.add(



        "Kubernetes API",



        "READY",



        f"read-only pod listing succeeded in namespace {namespace}; current context={context}",



    )



    try:



        deployments = client.AppsV1Api().list_namespaced_deployment(



            namespace, label_selector=selector, _request_timeout=5,



        ).items



        report.add(



            "Kubernetes Deployment readiness access",



            "READY" if deployments else "NOT READY",



            f"read-only Deployment listing returned {len(deployments)} selected deployments",



        )



    except Exception as error:



        report.add(



            "Kubernetes Deployment readiness access", "BLOCKED",



            f"Deployment listing unavailable ({type(error).__name__}; details suppressed)",



        )



    if context != "docker-desktop":



        report.add("Failure-script context", "BLOCKED", "existing scenario script only permits docker-desktop")



    else:



        report.add("Failure-script context", "READY", "existing scenario script context guard is satisfied")







    ready_by_service: Counter[str] = Counter()



    pod_service: dict[str, str] = {}



    for pod in pods:



        labels = pod.metadata.labels or {}



        service = labels.get("app")



        if service not in SERVICES:



            continue



        pod_service[pod.metadata.name] = service



        statuses = getattr(pod.status, "container_statuses", None) or []



        if pod.status.phase == "Running" and statuses and all(item.ready for item in statuses):



            ready_by_service[service] += 1



    for service in SERVICES:



        ready = ready_by_service[service]



        report.add(f"Kubernetes service {service}", "READY" if ready else "NOT READY", f"{ready} Ready pod(s)")







    if not ready_by_service["frontend"]:



        report.add("Online Boutique frontend workload", "NOT READY", "no Ready frontend pod in the selected namespace")



    else:



        report.add("Online Boutique frontend workload", "READY", f"{ready_by_service['frontend']} Ready pod(s)")







    try:



        metrics_api = client.CustomObjectsApi()



        payload = metrics_api.list_namespaced_custom_object(



            "metrics.k8s.io", "v1beta1", namespace, "pods", _request_timeout=5,



        )



        items = payload.get("items") if isinstance(payload, dict) else None



        if not isinstance(items, list):



            raise ValueError("invalid metrics API response")



        samples: Counter[str] = Counter()



        latest: dict[str, datetime] = {}



        for item in items:



            metadata = item.get("metadata") or {}



            service = pod_service.get(metadata.get("name"))



            raw_time = item.get("timestamp")



            if not service or not raw_time:



                continue



            try:



                timestamp = datetime.fromisoformat(str(raw_time).replace("Z", "+00:00"))



            except ValueError:



                continue



            if timestamp.tzinfo is None:



                timestamp = timestamp.replace(tzinfo=timezone.utc)



            samples[service] += 1



            latest[service] = max(latest.get(service, timestamp), timestamp)



        total = sum(samples.values())



        report.add("Kubernetes Metrics API", "READY" if total else "NOT READY", f"{total} timestamped pod samples for selected services")



        for service, count in sorted(samples.items()):



            print(f"          metrics.k8s.io[{service}]: samples={count}, latest={format_time(latest.get(service))}")



        return dict(ready_by_service), dict(samples)



    except Exception as error:



        report.add("Kubernetes Metrics API", "NOT READY", f"No usable timestamped pod samples ({type(error).__name__}; details suppressed)")



        return dict(ready_by_service), {}











def check_http(report: Report, api_url: str, dashboard_url: str, boutique_url: str,



               frontend_mode: str = "true", frontend_api_url: str | None = None) -> None:



    base = api_url.rstrip("/")



    with ThreadPoolExecutor(max_workers=6) as executor:



        f_health = executor.submit(get_json, base + "/health", 10.0)



        f_incidents = executor.submit(get_json, base + "/incidents", 30.0)



        f_logs = executor.submit(get_json, base + "/telemetry/logs?limit=1", 10.0)



        f_metrics = executor.submit(get_json, base + "/telemetry/metrics", 10.0)



        f_dash = executor.submit(get_html, dashboard_url.rstrip("/") + "/", 10.0)



        f_boutique = executor.submit(get_html, boutique_url.rstrip("/") + "/", 10.0)







        health_status, health, health_error = f_health.result()



        incidents_status, incidents, incidents_error = f_incidents.result()



        logs_status, logs, logs_error = f_logs.result()



        metrics_status, metrics, metrics_error = f_metrics.result()



        frontend_status, frontend_type, frontend_error = f_dash.result()



        boutique_status, boutique_type, boutique_error = f_boutique.result()



    if health_error is None and (not isinstance(health, dict) or health.get("status") != "healthy"):



        health_error = "unexpected health response shape or status"



    if incidents_error is None and (



        not isinstance(incidents, list) or any(not isinstance(item, dict) for item in incidents)



    ):



        incidents_error = "unexpected JSON response shape; expected a list of objects"



    if logs_error is None and (



        not isinstance(logs, list) or any(not isinstance(item, dict) for item in logs)



    ):



        logs_error = "unexpected JSON response shape; expected a list of objects"



    if metrics_error is None and (



        not isinstance(metrics, list) or any(not isinstance(item, dict) for item in metrics)



    ):



        metrics_error = "unexpected JSON response shape; expected a list of objects"



    api_ok = (



        _endpoint_is_json(health_status, health, health_error, dict)



        and health.get("status") == "healthy"



        and _endpoint_is_json(incidents_status, incidents, incidents_error, list)



        and _endpoint_is_json(logs_status, logs, logs_error, list)



        and _endpoint_is_json(metrics_status, metrics, metrics_error, list)



    )



    statuses = ", ".join(



        f"{path}={status if status is not None else 'unreachable'}"



        + (f" ({error})" if error else "")



        for path, status, error in (



            ("health", health_status, health_error), ("incidents", incidents_status, incidents_error),



            ("logs", logs_status, logs_error), ("metrics", metrics_status, metrics_error),



        )



    )



    report.add("LightRCA API", "READY" if api_ok else "NOT READY", statuses)



    if _endpoint_is_json(incidents_status, incidents, incidents_error, list):



        report.add("Incident endpoint", "READY", f"{len(incidents)} current incident candidate(s)")



        if incidents:



            incident = incidents[0]



            incident_id = incident.get("incident_id")



            print(



                "          latest incident: "



                f"id={incident_id}, affected={incident.get('affected_service')}, "



                f"suspected={incident.get('suspected_service') or 'undetermined'}, "



                f"trust={incident.get('trust_score')}, trust_status={incident.get('trust_status')}, "



                f"confidence={incident.get('confidence')}, latest={incident.get('latest_event_at')}"



            )



            if incident_id is not None:



                with ThreadPoolExecutor(max_workers=2) as sub_exec:



                    f_rca = sub_exec.submit(get_json, f"{base}/incidents/{incident_id}/rca", 10.0)



                    f_ev = sub_exec.submit(get_json, f"{base}/incidents/{incident_id}/evidence", 10.0)



                    rca_status, rca, rca_error = f_rca.result()



                    evidence_status, evidence, evidence_error = f_ev.result()



                if (



                    _endpoint_is_json(rca_status, rca, rca_error, dict)



                    and _endpoint_is_json(evidence_status, evidence, evidence_error, dict)



                ):



                    rows = evidence.get("evidence") or []



                    by_type = Counter(str(item.get("type") or "unknown") for item in rows)



                    print(



                        "          RCA evidence: "



                        f"status=READY, root_cause={rca.get('root_cause')}, "



                        f"suspected={rca.get('suspected_service') or 'undetermined'}, "



                        f"evidence_count={len(rows)}, types={dict(by_type)}"



                    )



                    for item in rows[:6]:



                        print(



                            "          evidence: "



                            f"type={item.get('type')}, service={item.get('service')}, "



                            f"timestamp={item.get('timestamp')}, "



                            f"log_id={item.get('log_id')}, metric_id={item.get('metric_id')}"



                        )



                else:



                    print(f"          RCA detail unavailable: rca={rca_status or rca_error}, evidence={evidence_status or evidence_error}")



    else:



        detail = incidents_error or (f"HTTP {incidents_status}" if incidents_status is not None else incidents_error) or "invalid incident-list response"



        report.add("Incident endpoint", "BLOCKED", detail)







    mock_setting = frontend_mode.lower()



    frontend_api = frontend_api_url or api_url



    real_api_mode = mock_setting == "false" and frontend_api.rstrip("/") == api_url.rstrip("/")



    report.add(



        "Frontend API configuration",



        "READY" if real_api_mode else "NOT READY",



        f"mode={'API' if mock_setting == 'false' else 'mock'}; configured_api={frontend_api}",



    )







    report.add(



        "LightRCA dashboard server",



        "READY" if frontend_status == 200 and frontend_error is None else "NOT READY",



        f"url={_safe_url_for_report(dashboard_url.rstrip('/') + '/')}; "



        f"{_http_detail(frontend_status, frontend_type, frontend_error)}",



    )



    report.add(



        "Online Boutique website",



        "READY" if boutique_status == 200 and boutique_error is None else "NOT READY",



        _http_detail(boutique_status, boutique_type, boutique_error),



    )











def main() -> int:



    parser = argparse.ArgumentParser(description="Run read-only LightRCA and Online Boutique readiness checks.")



    parser.add_argument("--namespace", default=os.getenv("COLLECTOR_NAMESPACE", "default"))



    parser.add_argument("--window-minutes", type=int, default=int(os.getenv("INCIDENT_WINDOW_MINUTES", "15")))



    parser.add_argument("--api-url", default=None)



    parser.add_argument("--dashboard-url", default="https://localhost:5173")



    parser.add_argument("--boutique-url", default="http://127.0.0.1:8080")



    args = parser.parse_args()



    if args.window_minutes <= 0:



        parser.error("--window-minutes must be positive")







    # The readiness probe never loads .env files. Supply DB/Kubernetes settings



    # in this process explicitly; disabling python-dotenv also protects the



    # shared database helper when it is imported below.



    os.environ["PYTHON_DOTENV_DISABLED"] = "1"



    frontend_mode = os.getenv("VITE_USE_MOCK_DATA", "true")



    frontend_api_url = os.getenv("VITE_API_BASE_URL", "https://localhost:8000")



    api_url = args.api_url or frontend_api_url







    print(f"LightRCA read-only readiness · namespace={args.namespace} · incident_window={args.window_minutes}m")



    report = Report()



    check_collector_process(report)



    check_database(report, args.window_minutes)



    check_kubernetes(report, args.namespace)



    check_http(report, api_url, args.dashboard_url, args.boutique_url,



               frontend_mode, frontend_api_url)







    state_path = Path(os.getenv("TEMP", str(Path.home() / "AppData" / "Local" / "Temp"))) / "lightrca-online-boutique-failure-state.json"



    if state_path.exists():



        report.add("Failure-script recovery state", "BLOCKED", "saved scenario state exists; review and run the documented recovery script before another scenario")



    else:



        report.add("Failure-script recovery state", "READY", "no pending scenario recovery state")







    ready = sum(status == "READY" for _, status, _ in report.results)



    print(f"Summary: {ready}/{len(report.results)} checks READY; no services or resources were changed.")



    return report.exit_code()











if __name__ == "__main__":



    sys.exit(main())



