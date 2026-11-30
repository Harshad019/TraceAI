import hashlib
import json
import os
import time
from datetime import datetime, timezone

from kubernetes import client, config

from config.database import get_connection
from security.redaction import redact_sensitive_data


DEFAULT_ONLINE_BOUTIQUE_SERVICES = (
    "adservice",
    "cartservice",
    "checkoutservice",
    "currencyservice",
    "emailservice",
    "frontend",
    "loadgenerator",
    "paymentservice",
    "productcatalogservice",
    "recommendationservice",
    "redis-cart",
    "shippingservice",
)


def collector_settings():
    namespace = os.getenv("COLLECTOR_NAMESPACE", "default").strip()
    service_label = os.getenv("COLLECTOR_SERVICE_LABEL", "app").strip()
    raw_services = os.getenv("COLLECTOR_SERVICES")
    services = tuple(
        item.strip()
        for item in (
            raw_services.split(",")
            if raw_services is not None
            else DEFAULT_ONLINE_BOUTIQUE_SERVICES
        )
        if item.strip()
    )

    if not namespace:
        raise RuntimeError("COLLECTOR_NAMESPACE must not be empty")
    if not service_label or any(char.isspace() or char in ",()!=" for char in service_label):
        raise RuntimeError("COLLECTOR_SERVICE_LABEL is not a valid label key")
    if not services or any(
        any(char.isspace() or char in ",()!=" for char in service)
        for service in services
    ):
        raise RuntimeError("COLLECTOR_SERVICES must contain valid comma-separated label values")

    selector = f"{service_label} in ({','.join(services)})"
    return namespace, service_label, services, selector


def _safe_error_summary(error):
    status = getattr(error, "status", None)
    if isinstance(status, int):
        return f"{type(error).__name__} (HTTP {status})"
    return type(error).__name__


def discover_target_pods(v1, namespace, service_label, services, label_selector):
    try:
        pods = v1.list_namespaced_pod(
            namespace,
            label_selector=label_selector,
            _request_timeout=5,
        ).items
    except Exception as error:
        print(f"Pod discovery failed ({_safe_error_summary(error)}).")
        return []

    allowed_services = set(services)
    selected = []
    for pod in pods:
        labels = pod.metadata.labels or {}
        service_name = labels.get(service_label)
        if service_name in allowed_services:
            selected.append((pod, service_name))
    return selected


def parse_event_timestamp(value):
    """Parse supported Kubernetes/application timestamps without inventing one."""
    if isinstance(value, (int, float)):
        if value > 1_000_000_000_000:
            value = value / 1000
        try:
            return datetime.fromtimestamp(value, tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None

    if isinstance(value, str):
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
            return (
                parsed.replace(tzinfo=timezone.utc)
                if parsed.tzinfo is None
                else parsed
            )
        except ValueError:
            return None

    return None


def make_log_hash(pod_name, message, timestamp):
    """Deduplicate the same source event while retaining repeated later events."""
    timestamp_key = ""
    if timestamp is not None:
        normalized = (
            timestamp.replace(tzinfo=timezone.utc)
            if timestamp.tzinfo is None
            else timestamp.astimezone(timezone.utc)
        )
        timestamp_key = normalized.isoformat(timespec="microseconds")
    hash_input = f"{pod_name}|{timestamp_key}|{message}".encode("utf-8")
    return hashlib.sha256(hash_input).hexdigest()


def decode_raw_log_stream(raw_logs):
    """Safely decode Kubernetes log output (bytes, str, or b'...' representation) into a normalized string."""
    if raw_logs is None:
        return ""
    if isinstance(raw_logs, bytes):
        return raw_logs.decode("utf-8", errors="replace")

    if isinstance(raw_logs, str):
        s = raw_logs.strip()
        if (s.startswith("b'") and s.endswith("'")) or (s.startswith('b"') and s.endswith('"')):
            try:
                # Safely decode escaped representations like b'line1\nline2'
                return s[2:-1].encode("utf-8").decode("unicode_escape")
            except Exception:
                return raw_logs
        return raw_logs

    return str(raw_logs)


def parse_log_line(line):
    records = []

    if line is None:
        return records

    # Safely decode any bytes or escaped b'...' representations
    decoded = decode_raw_log_stream(line)
    lines = decoded.splitlines()
    if len(lines) > 1:
        for subline in lines:
            records.extend(parse_log_line(subline))
        return records

    single_line = decoded.strip()
    if not single_line:
        return records

    # Kubernetes can prefix each returned line with an RFC3339 event timestamp
    # when timestamps=True. Preserve it for JSON records and plain-text logs.
    line_timestamp = None
    payload = single_line
    first_token, separator, remainder = single_line.partition(" ")
    if separator:
        line_timestamp = parse_event_timestamp(first_token)
        if line_timestamp is not None:
            payload = remainder.strip()

    decoder = json.JSONDecoder()
    position = 0
    parsed_any = False

    while position < len(payload):
        # Skip whitespace between JSON objects
        while position < len(payload) and payload[position].isspace():
            position += 1

        if position >= len(payload):
            break

        # Check if current character starts a JSON structure or if we need to advance to the next JSON
        if payload[position] != "{":
            next_brace = payload.find("{", position)
            if next_brace != -1:
                skipped = payload[position:next_brace].strip()
                if skipped:
                    ts = parse_event_timestamp(skipped)
                    if ts is not None:
                        line_timestamp = ts
                position = next_brace
            else:
                break

        try:
            parsed, end_position = decoder.raw_decode(
                payload,
                position
            )

            if isinstance(parsed, dict):
                severity = str(
                    parsed.get("severity", "INFO")
                ).upper()

                message = str(parsed.get("message", payload))

                # Different services use different timestamp fields
                raw_timestamp = (
                    parsed.get("timestamp")
                    or parsed.get("time")
                )

                timestamp = parse_event_timestamp(raw_timestamp) or line_timestamp

                records.append(
                    (
                        timestamp,
                        severity,
                        message,
                        parsed
                    )
                )

                parsed_any = True

            position = end_position

        except json.JSONDecodeError:
            # Advance past current character to find the next possible JSON object
            next_brace = payload.find("{", position + 1)
            if next_brace != -1:
                position = next_brace
            else:
                break

    # If the line was not valid JSON,
    # store it as normal text.
    if not parsed_any and payload:
        records.append(
            (
                line_timestamp,
                "INFO",
                payload,
                None
            )
        )

    return records


def collect_logs(v1, cursor, namespace, selected_pods):
    total_records = 0
    tail_lines = int(os.getenv("COLLECTOR_TAIL_LINES", "100"))

    for pod, service_name in selected_pods:
        pod_name = pod.metadata.name

        try:
            logs = v1.read_namespaced_pod_log(
                name=pod_name,
                namespace=namespace,
                tail_lines=tail_lines,
                timestamps=True,
                _request_timeout=5,
            )
        except Exception as error:
            print(
                f"Could not read logs from selected pod "
                f"({_safe_error_summary(error)})."
            )
            continue

        decoded_stream = decode_raw_log_stream(logs)
        for line in decoded_stream.splitlines():
            for timestamp, severity, message, log_data in parse_log_line(line):
                safe_message = redact_sensitive_data(message)
                safe_log_data = (
                    redact_sensitive_data(log_data)
                    if log_data is not None
                    else None
                )
                log_hash = make_log_hash(pod_name, safe_message, timestamp)

                cursor.execute(
                    """
                    INSERT INTO telemetry_logs
                    (
                        timestamp, service_name, pod_name, namespace,
                        severity, message, log_data, log_hash
                    )
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                    ON CONFLICT (log_hash) DO NOTHING
                    """,
                    (
                        timestamp,
                        service_name,
                        pod_name,
                        namespace,
                        severity,
                        safe_message,
                        safe_log_data,
                        log_hash,
                    ),
                )
                if cursor.rowcount > 0:
                    total_records += 1

    return total_records


def _cpu_millicores(value):
    if value.endswith("n"):
        return int(value[:-1]) // 1_000_000
    if value.endswith("u"):
        return int(value[:-1]) // 1_000
    if value.endswith("m"):
        return int(value[:-1])
    return int(float(value) * 1000)


def _memory_bytes(value):
    for suffix, multiplier in (
        ("Ki", 1024),
        ("Mi", 1024 ** 2),
        ("Gi", 1024 ** 3),
    ):
        if value.endswith(suffix):
            return int(value[:-len(suffix)]) * multiplier
    return int(value)


def collect_metrics(cursor, namespace, selected_pods):
    selected_identity = {}
    for pod, service_name in selected_pods:
        metadata = getattr(pod, "metadata", None)
        pod_name = getattr(metadata, "name", None)
        pod_namespace = getattr(metadata, "namespace", None)
        pod_uid = getattr(metadata, "uid", None)
        if all(isinstance(value, str) and value.strip() for value in (
            pod_name, pod_namespace, pod_uid, service_name
        )):
            selected_identity[(pod_namespace, pod_name)] = (service_name, pod_uid)

    if not selected_identity:
        return 0

    metrics_api = client.CustomObjectsApi()
    try:
        data = metrics_api.list_namespaced_custom_object(
            "metrics.k8s.io",
            "v1beta1",
            namespace,
            "pods",
            _request_timeout=5,
        )
    except Exception as error:
        print(f"Metrics API unavailable or inaccessible ({_safe_error_summary(error)}); skipping metrics this cycle.")
        return 0

    items = data.get("items") if isinstance(data, dict) else None
    if not isinstance(items, list):
        print("Metrics API returned an invalid response; skipping metrics this cycle.")
        return 0

    total_records = 0
    for item in items:
        if not isinstance(item, dict):
            continue
        metadata = item.get("metadata") or {}
        pod_name = metadata.get("name")
        item_namespace = metadata.get("namespace")
        if (
            not isinstance(pod_name, str)
            or not pod_name.strip()
            or item_namespace != namespace
        ):
            continue
        service_and_uid = selected_identity.get((item_namespace, pod_name))
        if service_and_uid is None:
            continue
        service_name, pod_uid = service_and_uid

        # Use the Metrics API sample time; never substitute collection time.
        timestamp = parse_event_timestamp(item.get("timestamp"))
        if timestamp is None:
            continue

        for container in item.get("containers") or []:
            try:
                container_name = container["name"]
                if not isinstance(container_name, str) or not container_name.strip():
                    continue
                usage = container["usage"]
                cpu_usage = _cpu_millicores(usage["cpu"])
                memory_usage = _memory_bytes(usage["memory"])
            except (KeyError, TypeError, ValueError, OverflowError):
                continue

            cursor.execute(
                """
                INSERT INTO telemetry_metrics
                (
                    timestamp, service_name, pod_name, namespace,
                    pod_uid, container_name, cpu_usage, memory_usage
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                ON CONFLICT (namespace, pod_uid, container_name, "timestamp")
                WHERE namespace IS NOT NULL
                  AND pod_uid IS NOT NULL
                  AND container_name IS NOT NULL
                  AND "timestamp" IS NOT NULL
                DO NOTHING
                """,
                (
                    timestamp,
                    service_name,
                    pod_name,
                    item_namespace,
                    pod_uid,
                    container_name,
                    cpu_usage,
                    memory_usage,
                ),
            )
            if cursor.rowcount > 0:
                total_records += 1

    return total_records


def collect_deployment_status(cursor, namespace, service_label, services):
    """Persist a timestamped readiness snapshot, including deployments at zero replicas."""
    cursor.execute(
        """SELECT EXISTS (
               SELECT 1 FROM information_schema.tables
               WHERE table_schema = 'public' AND table_name = 'telemetry_service_status'
           )"""
    )
    if not cursor.fetchone()[0]:
        print("Readiness evidence table is not installed; preserving log/metric collection.")
        return 0
    apps = client.AppsV1Api()
    selector = f"{service_label} in ({','.join(services)})"
    try:
        deployments = apps.list_namespaced_deployment(
            namespace, label_selector=selector, _request_timeout=5
        ).items
    except Exception as error:
        print(f"Deployment status unavailable ({_safe_error_summary(error)}); skipping this cycle.")
        return 0

    sampled_at = datetime.now(timezone.utc)
    count = 0
    allowed = set(services)
    for deployment in deployments:
        metadata = getattr(deployment, "metadata", None)
        labels = getattr(metadata, "labels", None) or {}
        service_name = labels.get(service_label)
        deployment_name = getattr(metadata, "name", None)
        if service_name not in allowed or not deployment_name:
            continue
        spec = getattr(deployment, "spec", None)
        status = getattr(deployment, "status", None)
        desired = getattr(spec, "replicas", None)
        ready = getattr(status, "ready_replicas", None) or 0
        if not isinstance(desired, int) or desired < 0 or not isinstance(ready, int):
            continue
        cursor.execute(
            """
            INSERT INTO telemetry_service_status
                (timestamp, service_name, deployment_name, namespace,
                 desired_replicas, ready_replicas)
            VALUES (%s, %s, %s, %s, %s, %s)
            ON CONFLICT (namespace, deployment_name, timestamp) DO NOTHING
            """,
            (sampled_at, service_name, deployment_name, namespace, desired, ready),
        )
        count += max(cursor.rowcount, 0)
    return count


def collect_telemetry(connection=None, *, commit=True):
    """Run exactly one collection cycle.

    The default path owns and commits its database connection, preserving the
    continuous entry point's behavior. Callers supplying a connection may set
    ``commit=False`` to keep the cycle inside their rollback-controlled
    transaction.
    """

    config.load_kube_config()

    v1 = client.CoreV1Api()

    owns_connection = connection is None
    conn = connection if connection is not None else get_connection()

    cursor = conn.cursor()

    try:
        namespace, service_label, services, selector = collector_settings()
        selected_pods = discover_target_pods(
            v1,
            namespace,
            service_label,
            services,
            selector,
        )

        log_count = collect_logs(
            v1,
            cursor,
            namespace,
            selected_pods,
        )

        metric_count = collect_metrics(
            cursor,
            namespace,
            selected_pods,
        )

        status_count = collect_deployment_status(
            cursor, namespace, service_label, services
        )

        pending_suffix = "" if commit else " (not committed)"
        if commit:
            conn.commit()

        print(
            f"Collected and stored "
            f"{log_count} new log records{pending_suffix}."
        )

        print(
            f"Collected and stored "
            f"{metric_count} metric records{pending_suffix}."
        )

        print(f"Collected and stored {status_count} deployment status samples{pending_suffix}.")

        return log_count, metric_count

    except Exception:

        conn.rollback()

        raise

    finally:

        cursor.close()

        if owns_connection:
            conn.close()


if __name__ == "__main__":

    while True:

        try:

            collect_telemetry()

        except Exception as error:

            print(
                f"Collection failed ({_safe_error_summary(error)})."
            )

        print(
            "Waiting 30 seconds before next collection..."
        )

        time.sleep(30)
