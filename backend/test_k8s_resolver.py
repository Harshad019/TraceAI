"""Unit tests for Kubernetes Service, Endpoint, and IP Resolution."""

import unittest
from rca_engine.k8s_resolver import (
    resolve_ip_port,
    resolve_service_from_log,
    KNOWN_CLUSTER_IPS,
    PORT_TO_SERVICE,
)


class K8sResolverTests(unittest.TestCase):
    def test_direct_ip_resolution(self):
        self.assertEqual(resolve_ip_port("10.96.179.37"), "productcatalogservice")
        self.assertEqual(resolve_ip_port("10.96.142.190"), "cartservice")
        self.assertEqual(resolve_ip_port("10.96.6.253"), "checkoutservice")
        self.assertEqual(resolve_ip_port("10.96.14.208"), "paymentservice")
        self.assertEqual(resolve_ip_port("10.96.175.135"), "redis-cart")

    def test_port_based_resolution(self):
        self.assertEqual(resolve_ip_port("192.168.1.99", port=3550), "productcatalogservice")
        self.assertEqual(resolve_ip_port("192.168.1.99", port=7070), "cartservice")
        self.assertEqual(resolve_ip_port("192.168.1.99", port=6379), "redis-cart")

    def test_resolve_from_dial_tcp_log(self):
        raw_msg = (
            'request error: could not retrieve product: rpc error: code = Unavailable '
            'desc = connection error: desc = "transport: Error while dialing: '
            'dial tcp 10.96.179.37:3550: connect: connection refused"'
        )
        resolved = resolve_service_from_log(raw_msg)
        self.assertIsNotNone(resolved)
        self.assertEqual(resolved["service_name"], "productcatalogservice")
        self.assertEqual(resolved["target_ip"], "10.96.179.37")
        self.assertEqual(resolved["target_port"], 3550)

    def test_resolve_from_log_dict(self):
        log_dict = {
            "service_name": "frontend",
            "message": 'rpc error: code = Unavailable desc = dial tcp 10.96.179.37:3550: connect: connection refused',
            "request_path": "/product/OLJCESPC7Z",
            "namespace": "default",
        }
        resolved = resolve_service_from_log(log_dict)
        self.assertIsNotNone(resolved)
        self.assertEqual(resolved["service_name"], "productcatalogservice")

    def test_resolve_from_path_fallback(self):
        msg = "HTTP 500 error processing request"
        log_dict = {
            "message": msg,
            "request_path": "/product/LS4PSXUNUM",
        }
        resolved = resolve_service_from_log(log_dict)
        self.assertIsNotNone(resolved)
        self.assertEqual(resolved["service_name"], "productcatalogservice")

    def test_resolve_from_nested_log_data_error_grpc_connection_refused(self):
        log_dict = {
            "service_name": "frontend",
            "severity": "WARNING",
            "message": "failed to get product recommendations",
            "log_data": {
                "message": "failed to get product recommendations",
                "severity": "warning",
                "error": (
                    "rpc error: code = Unknown desc = Exception calling application: <_InactiveRpcError of RPC that terminated with:\n"
                    "\tstatus = StatusCode.UNAVAILABLE\n"
                    "\tdetails = \"failed to connect to all addresses; last error: UNKNOWN: ipv4:10.96.179.37:3550: Failed to connect to remote host: connect: Connection refused (111)\""
                ),
                "http.req.path": "/cart",
            },
            "namespace": "default",
        }
        resolved = resolve_service_from_log(log_dict)
        self.assertIsNotNone(resolved)
        self.assertEqual(resolved["service_name"], "productcatalogservice")
        self.assertEqual(resolved["target_ip"], "10.96.179.37")
        self.assertEqual(resolved["target_port"], 3550)

    def test_dynamic_endpoint_ip_resolution(self):
        # Suppose a live endpoint has pod IP 10.244.0.49 mapped to productcatalogservice
        from rca_engine.k8s_resolver import KNOWN_CLUSTER_IPS
        KNOWN_CLUSTER_IPS["10.244.0.49"] = "productcatalogservice"
        self.assertEqual(resolve_ip_port("10.244.0.49"), "productcatalogservice")

        log_msg = "connection error: dial tcp 10.244.0.49:3550: connect: connection refused"
        resolved = resolve_service_from_log(log_msg)
        self.assertIsNotNone(resolved)
        self.assertEqual(resolved["service_name"], "productcatalogservice")
        self.assertEqual(resolved["target_ip"], "10.244.0.49")
        self.assertEqual(resolved["target_port"], 3550)

    def test_unrelated_message_returns_none(self):
        self.assertIsNone(resolve_service_from_log("User logged in successfully"))
        self.assertIsNone(resolve_ip_port("8.8.8.8", port=53))


if __name__ == "__main__":
    unittest.main()
