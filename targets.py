"""Target parsing (IPs, ranges, CIDRs, hostnames, files), port profiles, and lab safety checks."""

from __future__ import annotations

import ipaddress
import re
import socket
from pathlib import Path

PORT_PROFILES: dict[str, list[int]] = {
    "common": [
        21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445,
        465, 587, 993, 995, 1433, 1521, 3306, 3389, 5432, 5900, 6379,
        8000, 8080, 8443, 8888, 9200, 27017,
    ],
    "web": [80, 443, 3000, 5000, 8000, 8008, 8080, 8081, 8443, 8888, 9000],
    "db": [1433, 1521, 3306, 5432, 6379, 9200, 27017],
    "admin": [21, 22, 23, 135, 139, 445, 3389, 5900, 5985, 5986],
}


def parse_ports(port_spec: str) -> list[int]:
    """Parse a profile name, comma-separated list, or ranges (e.g., '22,80,8000-8010')."""
    spec = port_spec.strip().lower()
    if spec in PORT_PROFILES:
        return sorted(PORT_PROFILES[spec])

    ports: set[int] = set()
    for part in re.split(r"[,\s]+", spec):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            start_str, end_str = part.split("-", 1)
            start, end = int(start_str), int(end_str)
            if not (1 <= start <= end <= 65535):
                raise ValueError(f"Invalid port range: '{part}' (must be 1-65535)")
            ports.update(range(start, end + 1))
        else:
            port = int(part)
            if not (1 <= port <= 65535):
                raise ValueError(f"Invalid port: {port} (must be 1-65535)")
            ports.add(port)

    if not ports:
        raise ValueError("No valid ports specified.")
    return sorted(ports)


def _expand_single_spec(spec: str) -> list[str]:
    """Expand one IPv4 address, CIDR block, last-octet IP range (192.168.1.10-20), or hostname."""
    spec = spec.strip()
    if not spec:
        return []

    if "/" in spec:
        network = ipaddress.ip_network(spec, strict=False)
        if not isinstance(network, ipaddress.IPv4Network):
            raise ValueError("Only IPv4 targets and CIDR ranges are supported.")
        if network.num_addresses > 65536:
            raise ValueError(
                f"CIDR range {spec} has {network.num_addresses} addresses (max /16 allowed)."
            )
        hosts = [str(ip) for ip in network.hosts()]
        return hosts or [str(network.network_address)]

    if "-" in spec and spec.split("-", 1)[0].count(".") == 3:
        left, right = spec.split("-", 1)
        try:
            start_ip = ipaddress.IPv4Address(left.strip())
            if "." in right:
                end_ip = ipaddress.IPv4Address(right.strip())
            else:
                octets = left.strip().split(".")
                end_octet = int(right.strip())
                if not (0 <= end_octet <= 255):
                    raise ValueError(f"Invalid end octet in IP range: '{spec}'")
                end_ip = ipaddress.IPv4Address(".".join(octets[:3] + [str(end_octet)]))
            if int(end_ip) < int(start_ip):
                raise ValueError(f"IP range end is lower than start: '{spec}'")
            count = int(end_ip) - int(start_ip) + 1
            if count > 65536:
                raise ValueError(f"IP range '{spec}' exceeds maximum of 65,536 hosts.")
            return [str(ipaddress.IPv4Address(i)) for i in range(int(start_ip), int(end_ip) + 1)]
        except ValueError as exc:
            if "Invalid" in str(exc) or "lower" in str(exc) or "exceeds" in str(exc):
                raise

    try:
        addr = ipaddress.ip_address(spec)
        if not isinstance(addr, ipaddress.IPv4Address):
            raise ValueError("Only IPv4 addresses are currently supported.")
        return [str(addr)]
    except ValueError:
        try:
            return [socket.gethostbyname(spec)]
        except socket.gaierror as exc:
            raise RuntimeError(f"Could not resolve target '{spec}': {exc}") from exc


def expand_targets(target_specs: list[str] | str) -> list[str]:
    """Expand one or more comma/whitespace-separated targets into deduplicated, sorted IPv4 strings."""
    specs = [target_specs] if isinstance(target_specs, str) else list(target_specs)
    seen: set[str] = set()
    for raw in specs:
        for token in re.split(r"[,\s]+", raw.strip()):
            token = token.strip()
            if not token:
                continue
            for ip in _expand_single_spec(token):
                seen.add(ip)

    if not seen:
        raise ValueError("No valid targets specified.")
    return sorted(seen, key=ipaddress.IPv4Address)


def load_targets_file(path: str) -> list[str]:
    """Read target specifications from a text file (ignoring blank lines and # comments)."""
    file_path = Path(path)
    if not file_path.is_file():
        raise FileNotFoundError(f"Target file not found: {path}")
    specs: list[str] = []
    for line in file_path.read_text(encoding="utf-8").splitlines():
        cleaned = line.split("#", 1)[0].strip()
        if cleaned:
            specs.append(cleaned)
    return specs


def is_lab_address(ip_str: str) -> bool:
    """Return True if the IPv4 address is loopback, RFC1918 private, or link-local."""
    addr = ipaddress.IPv4Address(ip_str)
    return addr.is_loopback or addr.is_private or addr.is_link_local


def find_external_targets(ips: list[str]) -> list[str]:
    """Return any IPs that fall outside private/loopback/link-local lab ranges."""
    return [ip for ip in ips if not is_lab_address(ip)]
