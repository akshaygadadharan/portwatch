"""Protocol inspectors: banner grabbing, HTTP security header auditing, two-stage TLS inspection, and PTR lookup."""

from __future__ import annotations

import asyncio
import hashlib
import socket
import ssl
from datetime import datetime, timezone
from typing import Any

HTTP_PROBE_PORTS = {80, 3000, 5000, 8000, 8008, 8080, 8081, 8888, 9000, 9200}
TLS_PORTS = {443, 465, 993, 995, 8443}
RECOMMENDED_HTTP_HEADERS = (
    "strict-transport-security",
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
)


async def reverse_dns_async(ip: str, timeout: float = 0.5) -> str:
    """Perform a non-blocking reverse DNS (PTR) lookup for an IPv4 address."""
    loop = asyncio.get_running_loop()
    try:
        hostname, _, _ = await asyncio.wait_for(
            loop.run_in_executor(None, socket.gethostbyaddr, ip), timeout=timeout
        )
        return hostname
    except (asyncio.TimeoutError, OSError):
        return ""


def parse_http_security_headers(raw_response: str) -> dict[str, Any]:
    """Inspect an HTTP response header block for server fingerprinting and missing security headers."""
    lines = [line.strip() for line in raw_response.splitlines() if line.strip()]
    if not lines or not lines[0].startswith("HTTP/"):
        return {}

    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()

    missing = [h for h in RECOMMENDED_HTTP_HEADERS if h not in headers]
    present = [h for h in RECOMMENDED_HTTP_HEADERS if h in headers]
    return {
        "status_line": lines[0][:80],
        "server": headers.get("server", ""),
        "powered_by": headers.get("x-powered-by", ""),
        "present_security_headers": present,
        "missing_security_headers": missing,
    }


async def grab_banner_and_http_async(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    ip: str,
    port: int,
    timeout: float,
    audit_http: bool = True,
) -> tuple[str, dict[str, Any] | None]:
    """Read a service banner and optionally parse HTTP security headers."""
    try:
        if port in HTTP_PROBE_PORTS:
            probe = (
                f"HEAD / HTTP/1.1\r\nHost: {ip}\r\n"
                f"User-Agent: PortWatch/4.0\r\nConnection: close\r\n\r\n"
            )
            writer.write(probe.encode("ascii"))
            await writer.drain()
        elif port == 6379:
            writer.write(b"PING\r\n")
            await writer.drain()

        data = await asyncio.wait_for(reader.read(2048), timeout=timeout)
        if not data:
            return "", None

        text = data.decode("utf-8", errors="replace").strip()
        lines = [line.strip() for line in text.splitlines() if line.strip()]
        if not lines:
            return "", None

        http_audit: dict[str, Any] | None = None
        if lines[0].startswith("HTTP/"):
            if audit_http:
                http_audit = parse_http_security_headers(text)
            server_hdr = next((l for l in lines[1:] if l.lower().startswith("server:")), "")
            combined = f"{lines[0]} | {server_hdr}" if server_hdr else lines[0]
            return combined[:100], http_audit

        return lines[0][:100], None
    except (asyncio.TimeoutError, OSError):
        return "", None


def _extract_cert_fields(ssl_obj: ssl.SSLObject, verified: bool) -> dict[str, Any]:
    """Extract protocol, cipher, SHA-256 fingerprint, and verified certificate fields."""
    protocol = ssl_obj.version() or "unknown"
    cipher_tuple = ssl_obj.cipher()
    cipher = cipher_tuple[0] if cipher_tuple else "unknown"

    der_bytes = ssl_obj.getpeercert(binary_form=True)
    sha256_fp = hashlib.sha256(der_bytes).hexdigest() if der_bytes else ""

    cert = ssl_obj.getpeercert() or {}
    subject_cn = ""
    issuer_cn = ""
    sans: list[str] = []
    not_after_str = cert.get("notAfter", "")
    days_left: int | None = None

    for rdn in cert.get("subject", ()):
        for key, val in rdn:
            if key == "commonName":
                subject_cn = val
    for rdn in cert.get("issuer", ()):
        for key, val in rdn:
            if key == "commonName":
                issuer_cn = val
    for kind, val in cert.get("subjectAltName", ()):
        if kind in ("DNS", "IP Address"):
            sans.append(val)

    if not_after_str:
        try:
            exp_dt = datetime.strptime(not_after_str, "%b %d %H:%M:%S %Y %Z").replace(
                tzinfo=timezone.utc
            )
            days_left = (exp_dt - datetime.now(timezone.utc)).days
        except ValueError:
            days_left = None

    return {
        "verified": verified,
        "protocol": protocol,
        "cipher": cipher,
        "subject_cn": subject_cn or ("unverified / self-signed" if not verified else "unknown"),
        "issuer_cn": issuer_cn or ("unverified / self-signed" if not verified else "unknown"),
        "sans": sans[:6],
        "not_after": not_after_str,
        "days_until_expiry": days_left,
        "sha256_fingerprint": sha256_fp[:32] + "..." if len(sha256_fp) > 32 else sha256_fp,
    }


async def inspect_tls_async(
    ip: str, port: int, timeout: float, server_name: str | None = None
) -> dict[str, Any]:
    """
    Two-stage TLS inspection:
    1) Attempt a verified handshake (CERT_REQUIRED) so Python populates full cert subject/issuer/expiry.
    2) If verification fails (e.g., self-signed lab cert), fall back to CERT_NONE to capture protocol,
       cipher, and binary DER SHA-256 fingerprint with verified=False.
    """
    sni = server_name or ip

    # Stage 1: Verified TLS handshake
    verified_ctx = ssl.create_default_context()
    verified_ctx.check_hostname = bool(server_name)
    writer: asyncio.StreamWriter | None = None
    try:
        _, writer = await asyncio.wait_for(
            asyncio.open_connection(ip, port, ssl=verified_ctx, server_hostname=sni),
            timeout=timeout,
        )
        ssl_obj = writer.get_extra_info("ssl_object")
        if ssl_obj is not None:
            return _extract_cert_fields(ssl_obj, verified=True)
    except ssl.SSLCertVerificationError as verify_err:
        verify_reason = str(verify_err.verify_message or verify_err)[:100]
    except (asyncio.TimeoutError, ssl.SSLError, OSError) as exc:
        return {"error": str(exc)[:120]}
    finally:
        if writer is not None:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass

    # Stage 2: Fallback unverified handshake for self-signed / internal CA certs
    fallback_ctx = ssl.create_default_context()
    fallback_ctx.check_hostname = False
    fallback_ctx.verify_mode = ssl.CERT_NONE
    writer = None
    try:
        _, writer = await asyncio.wait_for(
            asyncio.open_connection(ip, port, ssl=fallback_ctx, server_hostname=sni),
            timeout=timeout,
        )
        ssl_obj = writer.get_extra_info("ssl_object")
        if ssl_obj is None:
            return {"error": "No SSL object returned"}
        meta = _extract_cert_fields(ssl_obj, verified=False)
        meta["verify_error"] = verify_reason
        return meta
    except (asyncio.TimeoutError, ssl.SSLError, OSError) as exc:
        return {"error": str(exc)[:120]}
    finally:
        if writer is not None:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass
