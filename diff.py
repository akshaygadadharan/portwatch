"""Attack surface drift detection: compare a current scan against a saved JSON baseline."""

from __future__ import annotations

import json
from typing import Any


def compute_scan_diff(baseline: dict[str, Any], current: dict[str, Any]) -> dict[str, Any]:
    """Compare two scan reports and return newly opened ports, closed ports, and score deltas."""
    base_hosts = {h["ip"]: h for h in baseline.get("hosts", [])}
    curr_hosts = {h["ip"]: h for h in current.get("hosts", [])}
    all_ips = sorted(set(base_hosts) | set(curr_hosts))

    new_exposures: list[dict[str, Any]] = []
    closed_exposures: list[dict[str, Any]] = []
    host_deltas: list[dict[str, Any]] = []

    for ip in all_ips:
        b_host = base_hosts.get(ip)
        c_host = curr_hosts.get(ip)
        b_ports = {p["port"]: p for p in (b_host.get("open_ports", []) if b_host else [])}
        c_ports = {p["port"]: p for p in (c_host.get("open_ports", []) if c_host else [])}

        for port in sorted(set(c_ports) - set(b_ports)):
            p = c_ports[port]
            new_exposures.append(
                {"ip": ip, "port": port, "service": p["service"], "risk": p["risk"]}
            )

        for port in sorted(set(b_ports) - set(c_ports)):
            p = b_ports[port]
            closed_exposures.append(
                {"ip": ip, "port": port, "service": p["service"], "risk": p["risk"]}
            )

        b_score = b_host.get("exposure_score", 0) if b_host else 0
        c_score = c_host.get("exposure_score", 0) if c_host else 0
        delta = c_score - b_score
        if delta != 0 or set(b_ports) != set(c_ports):
            host_deltas.append(
                {
                    "ip": ip,
                    "baseline_score": b_score,
                    "current_score": c_score,
                    "score_delta": delta,
                }
            )

    return {
        "baseline_timestamp": baseline.get("timestamp_utc", "unknown"),
        "new_open_ports": new_exposures,
        "closed_ports": closed_exposures,
        "host_deltas": host_deltas,
        "has_changes": bool(new_exposures or closed_exposures or host_deltas),
    }


def load_baseline_and_diff(baseline_path: str, current_report: dict[str, Any]) -> dict[str, Any]:
    """Load a baseline JSON report from disk and compute drift against current_report."""
    with open(baseline_path, encoding="utf-8") as fh:
        baseline = json.load(fh)
    return compute_scan_diff(baseline, current_report)
