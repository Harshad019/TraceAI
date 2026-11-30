"""Kubernetes Service, Endpoint, and IP Resolution for LightRCA.

Extracts destination IP, port, hostnames, and HTTP paths from error messages
and correlates them with live Kubernetes Services/Endpoints or cluster mappings.
"""

from __future__ import annotations

import logging
import os
import re
import time
from typing import Any

logger = logging.getLogger(__name__)

# Verified ClusterIP mappings for the Online Boutique deployment.
KNOWN_CLUSTER_IPS: dict[str, str] = {
    "10.96.179.37": "productcatalogservice",
    "10.96.142.190": "cartservice",
    "10.96.6.253": "checkoutservice",
    "10.96.14.208": "paymentservice",
    "10.96.114.9": "recommendationservice",
    "10.96.157.85": "currencyservice",
    "10.96.79.190": "shippingservice",
    "10.96.136.29": "emailservice",
    "10.96.170.141": "adservice",
    "10.96.175.135": "redis-cart",
    "10.96.138.193": "frontend",
    "10.96.160.216": "frontend-external",
}

# Standard gRPC and internal service ports for Online Boutique.
PORT_TO_SERVICE: dict[int, str] = {
    3550: "productcatalogservice",
    7070: "cartservice",
    5050: "checkoutservice",
    6379: "redis-cart",
    7000: "currencyservice",
    8080: "recommendationservice",
    9555: "adservice",
    5000: "emailservice",
}

SERVICE_TO_PORT: dict[str, int] = {
    "productcatalogservice": 3550,
    "cartservice": 7070,
    "checkoutservice": 5050,
    "paymentservice": 50051,
    "shippingservice": 50051,
    "redis-cart": 6379,
    "currencyservice": 7000,
    "recommendationservice": 8080,
    "adservice": 9555,
    "emailservice": 5000,
    "frontend": 80,
}

_CACHE_TTL_SECONDS = 60.0
_cache_timestamp: float = 0.0
_cached_services: dict[str, dict[str, Any]] = {}


def _refresh_k8s_service_cache(namespace: str = "default") -> dict[str, dict[str, Any]]:
    """Attempt live Kubernetes CoreV1Api and DiscoveryV1Api service/endpoint discovery with fallback."""
    global _cache_timestamp, _cached_services
    now = time.time()
    if _cached_services and (now - _cache_timestamp) < _CACHE_TTL_SECONDS:
        return _cached_services

    discovered: dict[str, dict[str, Any]] = {}
    try:
        from kubernetes import client, config

        try:
            config.load_incluster_config()
        except Exception:
            kubeconfig = os.getenv("KUBECONFIG")
            if not kubeconfig:
                default_path = os.path.expanduser("~/.kube/config")
                if os.path.exists(default_path):
                    kubeconfig = default_path
            if kubeconfig and os.path.exists(kubeconfig):
                config.load_kube_config(config_file=kubeconfig)
            else:
                config.load_kube_config()

        v1 = client.CoreV1Api()
        svcs = v1.list_namespaced_service(namespace=namespace, timeout_seconds=5, _request_timeout=3)
        for svc in svcs.items:
            name = svc.metadata.name
            cluster_ip = svc.spec.cluster_ip
            ports = [p.port for p in (svc.spec.ports or [])]
            discovered[name] = {
                "service_name": name,
                "cluster_ip": cluster_ip,
                "ports": ports,
            }
            if cluster_ip and cluster_ip != "None":
                KNOWN_CLUSTER_IPS[cluster_ip] = name
            for p in ports:
                if p not in PORT_TO_SERVICE and p != 80:
                    PORT_TO_SERVICE[p] = name

        # Discover live pod endpoints from Endpoints / EndpointSlices
        try:
            endpoints = v1.list_namespaced_endpoints(namespace=namespace, timeout_seconds=5, _request_timeout=3)
            for ep in (endpoints.items or []):
                ep_name = ep.metadata.name
                for sub in (ep.subsets or []):
                    for addr in (sub.addresses or []):
                        if addr.ip:
                            KNOWN_CLUSTER_IPS[addr.ip] = ep_name
        except Exception:
            pass

        try:
            disc_v1 = client.DiscoveryV1Api()
            slices = disc_v1.list_namespaced_endpoint_slice(namespace=namespace, timeout_seconds=5, _request_timeout=3)
            for sl in (slices.items or []):
                svc_name = sl.metadata.labels.get("kubernetes.io/service-name") if sl.metadata.labels else None
                if svc_name:
                    for ep in (sl.endpoints or []):
                        for addr in (ep.addresses or []):
                            if addr:
                                KNOWN_CLUSTER_IPS[addr] = svc_name
        except Exception:
            pass

        _cached_services = discovered
        _cache_timestamp = now
        return discovered
    except Exception as exc:
        _cache_timestamp = now
        logger.debug("Live K8s Service discovery unavailable (%s); using cluster mappings", exc)
        return _cached_services


# Regex patterns for extracting destination IP, port, or host from error messages
# Matches standard formats like "dial tcp 10.96.179.37:3550", "ipv4:10.96.179.37:3550", "10.96.179.37:3550"
_DIAL_TCP_RE = re.compile(
    r"(?:(?:ipv4|tcp|http|https)://|(?:ipv4|dial tcp|connect(?: to)?|endpoint|target|host):?\s*)?(\b(?:\d{1,3}\.){3}\d{1,3}\b):(\d{1,5})",
    re.IGNORECASE,
)
_SERVICE_HOST_PORT_RE = re.compile(
    r"\b([a-zA-Z0-9_-]+(?:service|cart))(?::(\d{1,5}))?\b",
    re.IGNORECASE,
)
_PRODUCT_PATH_RE = re.compile(r"/product/([a-zA-Z0-9_-]+)", re.IGNORECASE)
_CART_PATH_RE = re.compile(r"/cart(?:/[a-zA-Z0-9_-]*)?", re.IGNORECASE)


def resolve_ip_port(
    ip: str, port: int | None = None, namespace: str = "default"
) -> str | None:
    """Resolve an IP and optional port to a known microservice name."""
    # 1. Direct ClusterIP / Endpoint IP match first (zero latency)
    if ip in KNOWN_CLUSTER_IPS:
        return KNOWN_CLUSTER_IPS[ip]

    # 2. Port-based match if standard boutique port (zero latency)
    if port and port in PORT_TO_SERVICE:
        return PORT_TO_SERVICE[port]

    # 3. Query/refresh live K8s service discovery if not already known
    _refresh_k8s_service_cache(namespace)

    # 4. Check cached dynamic services
    for svc_name, svc_info in _cached_services.items():
        if svc_info.get("cluster_ip") == ip:
            return svc_name
        if port and port in svc_info.get("ports", []):
            return svc_name

    # Check updated KNOWN_CLUSTER_IPS after cache refresh
    if ip in KNOWN_CLUSTER_IPS:
        return KNOWN_CLUSTER_IPS[ip]

    return None


def resolve_service_from_log(
    log_or_text: dict[str, Any] | str, namespace: str = "default"
) -> dict[str, Any] | None:
    """Extract and resolve downstream service dependency from log text, error, or path.

    Returns a dict with:
      - service_name: str
      - target_ip: str | None
      - target_port: int | None
      - resolution_source: str
      - details: str
    or None if no downstream dependency can be resolved.
    """
    if isinstance(log_or_text, dict):
        log_data = log_or_text.get("log_data")
        if not isinstance(log_data, dict):
            if isinstance(log_data, str):
                try:
                    import json
                    log_data = json.loads(log_data)
                except Exception:
                    log_data = {}
            else:
                log_data = {}

        error_val = (
            log_or_text.get("error_details")
            or log_data.get("error")
            or log_data.get("details")
            or (log_data.get("http", {}).get("error") if isinstance(log_data.get("http"), dict) else None)
        )
        path_val = (
            log_or_text.get("request_path")
            or log_or_text.get("http.req.path")
            or log_data.get("http.req.path")
            or (log_data.get("http", {}).get("path") if isinstance(log_data.get("http"), dict) else None)
        )
        parts = [
            str(log_or_text.get("message") or ""),
            str(error_val or ""),
            str(path_val or ""),
        ]
        for k, v in log_data.items():
            if isinstance(v, str) and v not in parts:
                parts.append(v)
            elif isinstance(v, dict):
                for sub_k, sub_v in v.items():
                    if isinstance(sub_v, str) and sub_v not in parts:
                        parts.append(sub_v)
        text = " ".join(parts)
        log_ns = log_or_text.get("namespace") or namespace
    else:
        text = str(log_or_text or "")
        log_ns = namespace

    # 1. Search for explicit dial tcp / IP:port pattern
    # e.g., "dial tcp 10.96.179.37:3550: connect: connection refused" or "ipv4:10.96.179.37:3550"
    match = _DIAL_TCP_RE.search(text)
    if match:
        ip = match.group(1)
        try:
            port = int(match.group(2))
        except (ValueError, TypeError):
            port = None

        service_name = resolve_ip_port(ip, port, log_ns)
        if service_name:
            return {
                "service_name": service_name,
                "target_ip": ip,
                "target_port": port,
                "resolution_source": "k8s_cluster_ip" if ip in KNOWN_CLUSTER_IPS else "port_match",
                "details": f"Resolved destination {ip}:{port} to Kubernetes Service '{service_name}'",
            }

    # 2. Search for explicit service hostname and optional port
    # e.g., "productcatalogservice:3550" or "cartservice:7070"
    host_match = _SERVICE_HOST_PORT_RE.search(text)
    if host_match:
        host = host_match.group(1).lower()
        port_str = host_match.group(2)
        port = int(port_str) if port_str else SERVICE_TO_PORT.get(host)
        known_services = set(SERVICE_TO_PORT.keys()) | set(KNOWN_CLUSTER_IPS.values())
        if host in known_services:
            return {
                "service_name": host,
                "target_ip": next((ip for ip, name in KNOWN_CLUSTER_IPS.items() if name == host), None),
                "target_port": port,
                "resolution_source": "hostname_match",
                "details": f"Matched dependency hostname '{host}' (port {port})",
            }

    # 3. Path-based resolution dynamically referencing discovered services
    # e.g., HTTP GET /product/LS4PSXUNUM -> productcatalogservice
    if _PRODUCT_PATH_RE.search(text) or "could not retrieve product" in text.lower():
        cat_ip = next((ip for ip, name in KNOWN_CLUSTER_IPS.items() if name == "productcatalogservice"), "10.96.179.37")
        cat_port = SERVICE_TO_PORT.get("productcatalogservice", 3550)
        return {
            "service_name": "productcatalogservice",
            "target_ip": cat_ip,
            "target_port": cat_port,
            "resolution_source": "request_path_catalog",
            "details": "Caller log references product catalog path (/product/{id}) or retrieval",
        }

    if _CART_PATH_RE.search(text) or "could not retrieve cart" in text.lower():
        cart_ip = next((ip for ip, name in KNOWN_CLUSTER_IPS.items() if name == "cartservice"), "10.96.142.190")
        cart_port = SERVICE_TO_PORT.get("cartservice", 7070)
        return {
            "service_name": "cartservice",
            "target_ip": cart_ip,
            "target_port": cart_port,
            "resolution_source": "request_path_cart",
            "details": "Caller log references cart path or cart retrieval",
        }

    lower_text = text.lower()
    if (
        "failed to retrieve ads" in lower_text
        or "failed to get ads" in lower_text
        or "could not retrieve ads" in lower_text
        or "failed to fetch ads" in lower_text
    ):
        ad_ip = next((ip for ip, name in KNOWN_CLUSTER_IPS.items() if name == "adservice"), "10.96.170.141")
        ad_port = SERVICE_TO_PORT.get("adservice", 9555)
        return {
            "service_name": "adservice",
            "target_ip": ad_ip,
            "target_port": ad_port,
            "resolution_source": "explicit_signature_adservice",
            "details": "Caller log references ad service failure ('failed to retrieve ads' / 'failed to get ads')",
        }

    return None
