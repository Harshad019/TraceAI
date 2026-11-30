import io
import socket
import unittest
from contextlib import redirect_stdout
from urllib.error import HTTPError, URLError
from unittest.mock import patch

from scripts.check_live_readiness import Report, check_http, get_html, get_json


class FakeResponse:
    def __init__(self, body, content_type, status=200):
        self.status = status
        self.headers = {"Content-Type": content_type}
        self._body = body.encode("utf-8") if isinstance(body, str) else body

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def read(self):
        return self._body


class ReadinessHttpProbeTests(unittest.TestCase):
    API = "https://localhost:8000"
    DASHBOARD = "https://localhost:5173"
    BOUTIQUE = "http://127.0.0.1:8080"

    def success_responses(self):
        return {
            f"{self.API}/health": FakeResponse('{"status":"healthy"}', "application/json"),
            f"{self.API}/incidents": FakeResponse("[]", "application/json; charset=utf-8"),
            f"{self.API}/telemetry/logs?limit=1": FakeResponse("[]", "application/json"),
            f"{self.API}/telemetry/metrics": FakeResponse("[]", "application/json"),
            f"{self.DASHBOARD}/": FakeResponse("<!doctype html><html><body>LightRCA</body></html>", "text/html; charset=utf-8"),
            f"{self.BOUTIQUE}/": FakeResponse("<!doctype html><html><body>Online Boutique</body></html>", "text/html"),
        }

    def test_html_websites_and_json_apis_make_aggregate_readiness_ready(self):
        responses = self.success_responses()

        def fake_open(request, timeout):
            url = request.full_url
            self.assertEqual(timeout, 5.0)
            expected_accept = "application/json" if url.startswith(self.API) else "text/html,application/xhtml+xml"
            self.assertEqual(request.get_header("Accept"), expected_accept)
            return responses[url]

        report = Report()
        with patch("scripts.check_live_readiness.urlopen", side_effect=fake_open), redirect_stdout(io.StringIO()):
            check_http(report, self.API, self.DASHBOARD, self.BOUTIQUE, "false", self.API)

        statuses = {component: status for component, status, _ in report.results}
        self.assertEqual(statuses["LightRCA API"], "READY")
        self.assertEqual(statuses["LightRCA dashboard server"], "READY")
        self.assertEqual(statuses["Online Boutique website"], "READY")
        self.assertEqual(report.exit_code(), 0)

    def test_json_api_requires_json_content_type_valid_json_and_expected_shape(self):
        with patch("scripts.check_live_readiness.urlopen", return_value=FakeResponse("[]", "text/html")):
            status, payload, error = get_json(f"{self.API}/incidents")
        self.assertEqual(status, 200)
        self.assertIsNone(payload)
        self.assertIn("Content-Type", error)

        with patch("scripts.check_live_readiness.urlopen", return_value=FakeResponse("not-json", "application/json")):
            status, payload, error = get_json(f"{self.API}/incidents")
        self.assertEqual(status, 200)
        self.assertIsNone(payload)
        self.assertEqual(error, "invalid JSON response")

        with patch("scripts.check_live_readiness.urlopen", return_value=FakeResponse("{}", "application/json")):
            status, payload, error = get_json(f"{self.API}/incidents")
        self.assertEqual(status, 200)
        self.assertEqual(payload, {})
        self.assertIsNone(error)

    def test_http_errors_remain_failures_for_html_and_json_probes(self):
        error = HTTPError("http://local/", 503, "Unavailable", {"Content-Type": "text/html"}, io.BytesIO(b""))
        with patch("scripts.check_live_readiness.urlopen", side_effect=error):
            html_status, html_type, html_error = get_html(f"{self.DASHBOARD}/")
        self.assertEqual((html_status, html_type, html_error), (503, "text/html", "HTTP 503"))

        error = HTTPError("http://local/", 404, "Not Found", {"Content-Type": "application/json"}, io.BytesIO(b"{}"))
        with patch("scripts.check_live_readiness.urlopen", side_effect=error):
            json_status, payload, json_error = get_json(f"{self.API}/incidents")
        self.assertEqual((json_status, payload, json_error), (404, None, "HTTP 404"))

    def test_http_probe_failures_make_aggregate_readiness_nonzero(self):
        responses = self.success_responses()

        def fake_open(request, timeout):
            if request.full_url == f"{self.DASHBOARD}/":
                raise HTTPError(request.full_url, 404, "Not Found", {"Content-Type": "text/html"}, io.BytesIO(b""))
            if request.full_url == f"{self.BOUTIQUE}/":
                raise URLError("connection refused")
            return responses[request.full_url]

        report = Report()
        with patch("scripts.check_live_readiness.urlopen", side_effect=fake_open), redirect_stdout(io.StringIO()):
            check_http(report, self.API, self.DASHBOARD, self.BOUTIQUE, "false", self.API)

        statuses = {component: status for component, status, _ in report.results}
        self.assertEqual(statuses["LightRCA dashboard server"], "NOT READY")
        self.assertEqual(statuses["Online Boutique website"], "NOT READY")
        self.assertEqual(report.exit_code(), 1)

    def test_api_json_with_wrong_endpoint_shape_blocks_aggregate(self):
        responses = self.success_responses()
        responses[f"{self.API}/incidents"] = FakeResponse("{}", "application/json")
        report = Report()
        with patch("scripts.check_live_readiness.urlopen", side_effect=lambda request, timeout: responses[request.full_url]), redirect_stdout(io.StringIO()):
            check_http(report, self.API, self.DASHBOARD, self.BOUTIQUE, "false", self.API)

        statuses = {component: status for component, status, _ in report.results}
        details = {component: detail for component, _, detail in report.results}
        self.assertEqual(statuses["LightRCA API"], "NOT READY")
        self.assertIn("expected a list of objects", details["LightRCA API"])
        self.assertEqual(statuses["Incident endpoint"], "BLOCKED")
        self.assertEqual(report.exit_code(), 1)

    def test_connection_failures_and_invalid_html_remain_not_ready(self):
        with patch("scripts.check_live_readiness.urlopen", side_effect=URLError("connection refused")):
            status, content_type, error = get_html(f"{self.BOUTIQUE}/")
        self.assertIsNone(status)
        self.assertEqual(content_type, "")
        self.assertEqual(error, "connection refused")

        with patch("scripts.check_live_readiness.urlopen", return_value=FakeResponse("not a document", "text/html")):
            status, _content_type, error = get_html(f"{self.DASHBOARD}/")
        self.assertEqual(status, 200)
        self.assertEqual(error, "response did not contain an HTML document")

        with patch("scripts.check_live_readiness.urlopen", side_effect=URLError("connection refused")):
            status, payload, error = get_json(f"{self.API}/health")
        self.assertIsNone(status)
        self.assertIsNone(payload)
        self.assertEqual(error, "connection refused")

    def test_dashboard_url_errors_distinguish_refused_timeout_dns_and_other_errors(self):
        cases = (
            (URLError(ConnectionRefusedError(10061, "connection refused")), "connection refused"),
            (URLError(TimeoutError("timed out")), "connection timed out"),
            (URLError(socket.gaierror(-2, "name or service not known")), "hostname could not be resolved"),
            (URLError("proxy handshake failed"), "URL error: proxy handshake failed"),
        )
        for raised, expected in cases:
            with self.subTest(expected=expected), patch(
                "scripts.check_live_readiness.urlopen", side_effect=raised,
            ):
                status, content_type, error = get_html(f"{self.DASHBOARD}/")
            self.assertIsNone(status)
            self.assertEqual(content_type, "")
            self.assertEqual(error, expected)

    def test_malformed_dashboard_url_is_reported_without_network_request(self):
        with patch("scripts.check_live_readiness.urlopen") as open_url:
            status, content_type, error = get_html("127.0.0.1:5173")
        self.assertIsNone(status)
        self.assertEqual(content_type, "")
        self.assertIn("invalid URL", error)
        open_url.assert_not_called()

    def test_dashboard_probe_reports_the_exact_safe_url_and_connection_failure(self):
        responses = self.success_responses()

        def fake_open(request, timeout):
            if request.full_url == f"{self.DASHBOARD}/":
                raise URLError(ConnectionRefusedError(10061, "connection refused"))
            return responses[request.full_url]

        report = Report()
        with patch("scripts.check_live_readiness.urlopen", side_effect=fake_open), redirect_stdout(io.StringIO()):
            check_http(report, self.API, self.DASHBOARD, self.BOUTIQUE, "false", self.API)

        dashboard = next(item for item in report.results if item[0] == "LightRCA dashboard server")
        self.assertEqual(dashboard[1], "NOT READY")
        self.assertIn("url=https://localhost:5173/", dashboard[2])
        self.assertIn("connection refused", dashboard[2])
        self.assertEqual(report.exit_code(), 1)


if __name__ == "__main__":
    unittest.main()
