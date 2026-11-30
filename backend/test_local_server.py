import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from backend.local_server import PROJECT_ROOT, TLS_CERT_ENV, TLS_KEY_ENV, resolve_https_files


class LocalServerTlsTests(unittest.TestCase):
    def test_https_paths_are_required_and_http_fallback_is_rejected(self):
        with self.assertRaisesRegex(RuntimeError, "refusing HTTP fallback"):
            resolve_https_files({})
        with self.assertRaisesRegex(RuntimeError, "refusing HTTP fallback"):
            resolve_https_files({TLS_CERT_ENV: "C:/tls/cert.pem"})

    def test_tls_material_must_be_absolute_and_outside_the_repository(self):
        with self.assertRaisesRegex(RuntimeError, "absolute"):
            resolve_https_files({TLS_CERT_ENV: "cert.pem", TLS_KEY_ENV: "key.pem"})
        cert = PROJECT_ROOT / "test-cert.pem"
        key = PROJECT_ROOT / "test-key.pem"
        with self.assertRaisesRegex(RuntimeError, "outside the project"):
            resolve_https_files({TLS_CERT_ENV: str(cert), TLS_KEY_ENV: str(key)})

    def test_external_certificate_and_key_are_resolved_for_https(self):
        with tempfile.TemporaryDirectory(prefix="lightrca-tls-test-", dir=PROJECT_ROOT) as directory:
            cert = Path(directory) / "localhost.pem"
            key = Path(directory) / "localhost-key.pem"
            cert.write_text("test certificate", encoding="ascii")
            key.write_text("test private key", encoding="ascii")
            with patch("backend.local_server.PROJECT_ROOT", Path(directory) / "project"):
                resolved = resolve_https_files({TLS_CERT_ENV: str(cert), TLS_KEY_ENV: str(key)})
            self.assertEqual(resolved, (cert.resolve(), key.resolve()))

    def test_certificate_and_key_must_be_separate_files(self):
        with tempfile.TemporaryDirectory(prefix="lightrca-tls-test-", dir=PROJECT_ROOT) as directory:
            path = Path(directory) / "material.pem"
            path.write_text("test material", encoding="ascii")
            with patch("backend.local_server.PROJECT_ROOT", Path(directory) / "project"):
                with self.assertRaisesRegex(RuntimeError, "separate files"):
                    resolve_https_files({TLS_CERT_ENV: str(path), TLS_KEY_ENV: str(path)})


if __name__ == "__main__":
    unittest.main()
