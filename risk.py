"""Defensive SOC risk mapping, MITRE ATT&CK context, and host exposure scoring."""

from __future__ import annotations

from typing import Any

SEVERITY_WEIGHTS: dict[str, int] = {
    "Critical": 25,
    "High": 15,
    "Medium": 8,
    "Low": 3,
    "Info": 1,
}

PORT_KNOWLEDGE_BASE: dict[int, dict[str, str]] = {
    21: {
        "service": "ftp",
        "risk": "High",
        "mitre": "T1040 / T1078",
        "note": "FTP transmits credentials in cleartext; migrate to SFTP or FTPS.",
    },
    22: {
        "service": "ssh",
        "risk": "Medium",
        "mitre": "T1021.004",
        "note": "SSH exposed; enforce key-based auth, disable root login, and apply rate limits.",
    },
    23: {
        "service": "telnet",
        "risk": "Critical",
        "mitre": "T1040",
        "note": "Telnet sends sessions and passwords in plaintext; disable immediately and use SSH.",
    },
    25: {
        "service": "smtp",
        "risk": "Medium",
        "mitre": "T1566",
        "note": "SMTP exposed; enforce STARTTLS, SPF/DKIM/DMARC, and block open relaying.",
    },
    53: {
        "service": "dns",
        "risk": "Low",
        "mitre": "T1071.004",
        "note": "DNS service; restrict zone transfers (AXFR) and disable open recursion.",
    },
    80: {
        "service": "http",
        "risk": "Medium",
        "mitre": "T1190",
        "note": "Unencrypted HTTP; redirect to HTTPS and verify security headers (HSTS, CSP).",
    },
    110: {
        "service": "pop3",
        "risk": "High",
        "mitre": "T1040",
        "note": "Cleartext POP3 mail retrieval; enforce POP3S (995) with TLS.",
    },
    135: {
        "service": "msrpc",
        "risk": "High",
        "mitre": "T1021",
        "note": "Windows RPC Endpoint Mapper exposed; restrict to internal management VLANs.",
    },
    139: {
        "service": "netbios-ssn",
        "risk": "High",
        "mitre": "T1021.002",
        "note": "NetBIOS Session Service exposed; disable legacy NetBIOS over TCP/IP where unused.",
    },
    143: {
        "service": "imap",
        "risk": "High",
        "mitre": "T1040",
        "note": "Cleartext IMAP exposed; require IMAPS (993) or mandatory STARTTLS.",
    },
    443: {
        "service": "https",
        "risk": "Info",
        "mitre": "T1190",
        "note": "HTTPS service; enforce TLS 1.2+/1.3, modern ciphers, and monitor cert expiry.",
    },
    445: {
        "service": "microsoft-ds",
        "risk": "Critical",
        "mitre": "T1021.002",
        "note": "SMB exposed; primary vector for lateral movement and ransomware—block at perimeter.",
    },
    1433: {
        "service": "ms-sql-s",
        "risk": "High",
        "mitre": "T1190",
        "note": "MSSQL exposed; isolate behind firewall and enforce encrypted connections.",
    },
    3306: {
        "service": "mysql",
        "risk": "High",
        "mitre": "T1190",
        "note": "MySQL exposed; bind to 127.0.0.1 or private subnet and disable remote root login.",
    },
    3389: {
        "service": "ms-wbt-server",
        "risk": "Critical",
        "mitre": "T1021.001",
        "note": "RDP exposed; require VPN/ZTNA gateway, Network Level Auth (NLA), and MFA.",
    },
    5432: {
        "service": "postgresql",
        "risk": "High",
        "mitre": "T1190",
        "note": "PostgreSQL exposed; tighten pg_hba.conf, require scram-sha-256 and TLS.",
    },
    5900: {
        "service": "vnc",
        "risk": "High",
        "mitre": "T1021.005",
        "note": "VNC remote desktop exposed; tunnel over SSH and enforce strong authentication.",
    },
    6379: {
        "service": "redis",
        "risk": "Critical",
        "mitre": "T1190",
        "note": "Redis exposed; often lacks auth by default—bind to localhost and enable ACLs.",
    },
    8000: {
        "service": "http-alt",
        "risk": "Medium",
        "mitre": "T1190",
        "note": "Development/alt HTTP port; verify debug mode is disabled and access is restricted.",
    },
    8080: {
        "service": "http-proxy",
        "risk": "Medium",
        "mitre": "T1190",
        "note": "Alternate HTTP/proxy port; confirm no admin consoles or open proxies are exposed.",
    },
    8443: {
        "service": "https-alt",
        "risk": "Low",
        "mitre": "T1190",
        "note": "Alternate HTTPS port; often hosts management panels—restrict by IP allowlist.",
    },
    9200: {
        "service": "elasticsearch",
        "risk": "High",
        "mitre": "T1530",
        "note": "Elasticsearch HTTP API exposed; enforce authentication and bind to internal network.",
    },
    27017: {
        "service": "mongodb",
        "risk": "Critical",
        "mitre": "T1530",
        "note": "MongoDB exposed; ensure authorization is enabled and never expose to untrusted subnets.",
    },
}


def evaluate_port_finding(
    port: int,
    service: str,
    banner: str = "",
    tls_info: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Return risk severity, MITRE context, and remediation guidance for an open port."""
    kb = PORT_KNOWLEDGE_BASE.get(port)
    if kb:
        risk = kb["risk"]
        mitre = kb["mitre"]
        note = kb["note"]
        resolved_service = service if service != "unknown" else kb["service"]
    else:
        risk = "Info"
        mitre = "T1046"
        note = "Review whether this listening service is required and verify patch level."
        resolved_service = service

    alerts: list[str] = []

    # TLS posture checks
    if tls_info and not tls_info.get("error"):
        proto = tls_info.get("protocol", "")
        if proto in ("TLSv1", "TLSv1.1", "SSLv3", "SSLv2"):
            alerts.append(f"Deprecated protocol negotiated ({proto}); enforce TLS 1.2+.")
            if SEVERITY_WEIGHTS[risk] < SEVERITY_WEIGHTS["High"]:
                risk = "High"
        days_left = tls_info.get("days_until_expiry")
        if isinstance(days_left, int):
            if days_left < 0:
                alerts.append(f"TLS certificate expired {abs(days_left)} day(s) ago.")
                if SEVERITY_WEIGHTS[risk] < SEVERITY_WEIGHTS["High"]:
                    risk = "High"
            elif days_left <= 30:
                alerts.append(f"TLS certificate expires in {days_left} day(s).")
                if SEVERITY_WEIGHTS[risk] < SEVERITY_WEIGHTS["Medium"]:
                    risk = "Medium"

    # Simple banner hygiene checks
    lower_banner = banner.lower()
    if "openssh" in lower_banner and any(v in lower_banner for v in ("openssh_5.", "openssh_6.", "openssh_7.2")):
        alerts.append("Legacy OpenSSH version string detected; verify patch status.")
        if SEVERITY_WEIGHTS[risk] < SEVERITY_WEIGHTS["High"]:
            risk = "High"
    if "noauth" in lower_banner or "redis" in lower_banner:
        alerts.append("Redis banner/response detected; confirm protected-mode and ACLs.")

    full_note = note if not alerts else f"{note} " + " ".join(alerts)
    return {
        "service": resolved_service,
        "risk": risk,
        "mitre": mitre,
        "security_note": full_note,
    }


def compute_host_score(open_ports: list[dict[str, Any]]) -> dict[str, Any]:
    """Compute a 0-100 exposure score and rating for a single host."""
    raw = sum(SEVERITY_WEIGHTS.get(p.get("risk", "Info"), 1) for p in open_ports)
    score = min(100, raw)
    if score >= 50:
        rating = "Critical"
    elif score >= 25:
        rating = "High"
    elif score >= 10:
        rating = "Medium"
    elif score > 0:
        rating = "Low"
    else:
        rating = "Minimal"
    return {"exposure_score": score, "exposure_rating": rating}
