"""Read-only Uvicorn TLS diagnostic for the supported local HTTPS launcher.

Uses only process-scoped certificate paths. It does not load dotenv files,
start a listener, contact a service, or print/read out private-key material.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import ssl
import sys
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.local_server import resolve_https_files
from uvicorn import Config

EXPECTED_CERT_THUMBPRINT = "7D7B5E29922F222238F0DD56765144D3A322952B"
EXPECTED_CERT_SAN = "DNS:localhost"


async def _diagnostic_app(scope, receive, send):
    """No-op ASGI application; Config.load initializes Uvicorn's TLS context."""


def _normalized(path: str) -> str:
    return os.path.normcase(os.path.normpath(path))


def _der_element(data: bytes, offset: int) -> tuple[int, int, int, int]:
    """Return tag, content start/end, and next offset for one DER element."""
    tag = data[offset]
    offset += 1
    first_length = data[offset]
    offset += 1
    if first_length & 0x80:
        length_octets = first_length & 0x7f
        if length_octets == 0 or length_octets > 4:
            raise ValueError("unsupported DER length")
        length = int.from_bytes(data[offset:offset + length_octets], "big")
        offset += length_octets
    else:
        length = first_length
    end = offset + length
    if end > len(data):
        raise ValueError("truncated DER element")
    return tag, offset, end, end


def _pem_metadata(path: Path) -> dict[str, object]:
    """Report PEM/DER framing only; never return encoded private-key bytes."""
    raw = path.read_bytes()
    bom = (
        "UTF-8 BOM" if raw.startswith(b"\xef\xbb\xbf") else
        "UTF-16LE BOM" if raw.startswith(b"\xff\xfe") else
        "UTF-16BE BOM" if raw.startswith(b"\xfe\xff") else "none"
    )
    result: dict[str, object] = {
        "size_bytes": len(raw),
        "bom": bom,
        "crlf_lines": raw.count(b"\r\n"),
        "bare_lf_lines": raw.count(b"\n") - raw.count(b"\r\n"),
        "bare_cr_bytes": raw.count(b"\r") - raw.count(b"\r\n"),
        "non_ascii_bytes": sum(byte > 0x7f for byte in raw),
        "ends_with_newline": raw.endswith((b"\n", b"\r")),
    }
    try:
        text = raw.decode("ascii")
        lines = text.splitlines()
        headers = [line for line in lines if line.startswith("-----BEGIN ")]
        footers = [line for line in lines if line.startswith("-----END ")]
        result["ascii_pem_text"] = True
        result["pem_headers"] = headers
        result["pem_footers"] = footers
        if len(headers) != 1 or len(footers) != 1:
            result["header_footer_match"] = False
            return result
        begin, end = headers[0], footers[0]
        result["header_footer_match"] = (
            begin.removeprefix("-----BEGIN ").removesuffix("-----")
            == end.removeprefix("-----END ").removesuffix("-----")
        )
        body = "".join(lines[lines.index(begin) + 1:lines.index(end)])
        result["base64_characters"] = len(body)
        der = base64.b64decode(body, validate=True)
        outer_tag, outer_start, outer_end, _ = _der_element(der, 0)
        children = []
        offset = outer_start
        while offset < outer_end:
            tag, start, finish, next_offset = _der_element(der, offset)
            child: dict[str, object] = {"tag": tag, "length": finish - start}
            if not children and tag == 0x02 and finish > start:
                child["version"] = int.from_bytes(der[start:finish], "big")
            children.append(child)
            offset = next_offset
        result["base64_valid"] = True
        result["der_length_bytes"] = len(der)
        result["der_outer_tag"] = outer_tag
        result["der_child_fields"] = children
    except (UnicodeDecodeError, binascii.Error, ValueError, IndexError) as error:
        result["ascii_pem_text"] = False if isinstance(error, UnicodeDecodeError) else True
        result["pem_structure_error_type"] = type(error).__name__
    return result


def main() -> int:
    result: dict[str, object] = {
        "python_executable": sys.executable,
        "python_version": sys.version.split()[0],
        "python_openssl": ssl.OPENSSL_VERSION,
    }
    try:
        result["uvicorn_version"] = version("uvicorn")
    except PackageNotFoundError:
        result["uvicorn_version"] = "unavailable"

    cert_env = os.environ.get("LIGHTRCA_HTTPS_CERT_FILE", "")
    key_env = os.environ.get("LIGHTRCA_HTTPS_KEY_FILE", "")
    result["configured_certificate_path"] = cert_env or "<unset>"
    result["configured_private_key_path"] = key_env or "<unset>"

    try:
        cert_path, key_path = resolve_https_files()
        result["resolved_certificate_path"] = str(cert_path)
        result["resolved_private_key_path"] = str(key_path)
        path_mapping_ok = (
            _normalized(cert_env) == _normalized(str(cert_path))
            and _normalized(key_env) == _normalized(str(key_path))
        )
        result["configured_paths_resolve_to_same_absolute_names"] = path_mapping_ok
        result["certificate_pem"] = _pem_metadata(cert_path)
        result["private_key_pem"] = _pem_metadata(key_path)

        decoded = ssl._ssl._test_decode_cert(str(cert_path))
        der_cert = ssl.PEM_cert_to_DER_cert(cert_path.read_text(encoding="ascii"))
        thumbprint = hashlib.sha1(der_cert).hexdigest().upper()
        sans = [f"{kind}:{value}" for kind, value in decoded.get("subjectAltName", ())]
        result["certificate_thumbprint"] = thumbprint
        result["certificate_thumbprint_matches_report"] = thumbprint == EXPECTED_CERT_THUMBPRINT
        result["certificate_san"] = sans
        result["certificate_has_localhost_san"] = EXPECTED_CERT_SAN in sans
        result["certificate_not_before"] = decoded.get("notBefore")
        result["certificate_not_after"] = decoded.get("notAfter")

        try:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
            result["python_ssl_load_cert_chain"] = "OK"
        except Exception as error:
            result["python_ssl_load_cert_chain"] = "ERROR"
            result["python_ssl_error_type"] = type(error).__name__
            result["python_ssl_error"] = str(error)

        try:
            config = Config(
                _diagnostic_app,
                host="127.0.0.1",
                port=8000,
                ssl_certfile=str(cert_path),
                ssl_keyfile=str(key_path),
            )
            config.load()
            result["uvicorn_tls_context"] = "OK"
        except Exception as error:
            result["uvicorn_tls_context"] = "ERROR"
            result["uvicorn_error_type"] = type(error).__name__
            result["uvicorn_error"] = str(error)
        return_code = 0 if (
            path_mapping_ok
            and result["certificate_thumbprint_matches_report"]
            and result["certificate_has_localhost_san"]
            and result.get("python_ssl_load_cert_chain") == "OK"
            and result.get("uvicorn_tls_context") == "OK"
        ) else 2
    except Exception as error:
        result["uvicorn_tls_context"] = "ERROR"
        result["error_type"] = type(error).__name__
        result["error"] = str(error)
        return_code = 2

    print(json.dumps(result, indent=2, sort_keys=True))
    return return_code


if __name__ == "__main__":
    raise SystemExit(main())
