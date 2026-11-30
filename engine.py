"""Asyncio TCP host discovery and concurrent port scanning engine with streaming + cancellation."""

from __future__ import annotations

import asyncio
import errno
import ipaddress
import socket
import time
from collections.abc import Awaitable, Callable
from datetime import datetime, timezone
from typing import Any

from . import __version__
from .inspectors import (
    TLS_PORTS,
    grab_banner_and_http_async,
    inspect_tls_async,
    reverse_dns_async,
)
from .risk import compute_host_score, evaluate_port_finding

DISCOVERY_PORTS = (22, 80, 443, 445, 3389, 8080)
EventCallback = Callable[[str, dict[str, Any]], Awaitable[None] | None]


async def _emit(cb: EventCallback | None, event_name: str, data: dict[str, Any]) -> None:
    if cb is None:
        return
    res = cb(event_name, data)
    if asyncio.iscoroutine(res):
        await res


async def _probe_host_port(ip: str, port: int, timeout: float) -> bool:
    """Return True if a TCP connect succeeds OR actively returns RST (ECONNREFUSED)."""
    writer: asyncio.StreamWriter | None = None
    try:
        _, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout=timeout)
        return True
    except ConnectionRefusedError:
        return True
    except OSError as exc:
        return exc.errno == errno.ECONNREFUSED
    except asyncio.TimeoutError:
        return False
    finally:
        if writer is not None:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass


async def is_host_alive_async(ip: str, timeout: float = 0.35) -> bool:
    """Check whether a host responds to any common TCP discovery port."""
    tasks = [asyncio.create_task(_probe_host_port(ip, p, timeout)) for p in DISCOVERY_PORTS]
    try:
        for coro in asyncio.as_completed(tasks):
            if await coro:
                for t in tasks:
                    if not t.done():
                        t.cancel()
                return True
        return False
    finally:
        await asyncio.gather(*tasks, return_exceptions=True)


async def discover_hosts_async(
    ips: list[str],
    timeout: float = 0.35,
    concurrency: int = 150,
    cancel_event: asyncio.Event | None = None,
) -> list[str]:
    """Filter candidate IPs down to active hosts concurrently."""
    sem = asyncio.Semaphore(concurrency)
    alive: list[str] = []

    async def _check(ip: str) -> None:
        if cancel_event and cancel_event.is_set():
            return
        async with sem:
            if cancel_event and cancel_event.is_set():
                return
            if await is_host_alive_async(ip, timeout=timeout):
                alive.append(ip)

    await asyncio.gather(*(_check(ip) for ip in ips))
    return sorted(alive, key=ipaddress.IPv4Address)


async def scan_port_async(
    ip: str,
    port: int,
    timeout: float,
    fetch_banner: bool,
    inspect_tls: bool,
    audit_http: bool,
    delay: float,
    sem: asyncio.Semaphore,
    cancel_event: asyncio.Event | None = None,
    hostname: str = "",
) -> dict[str, Any] | None:
    """Scan a single TCP port using asyncio with bounded concurrency and RTT measurement."""
    if cancel_event and cancel_event.is_set():
        return None
    async with sem:
        if cancel_event and cancel_event.is_set():
            return None
        if delay > 0:
            await asyncio.sleep(delay)

        writer: asyncio.StreamWriter | None = None
        t0 = time.perf_counter()
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(ip, port), timeout=timeout
            )
            latency_ms = round((time.perf_counter() - t0) * 1000, 1)
            try:
                service = socket.getservbyport(port, "tcp")
            except OSError:
                service = "unknown"

            banner = ""
            http_audit: dict[str, Any] | None = None
            if (fetch_banner or audit_http) and port not in TLS_PORTS:
                banner, http_audit = await grab_banner_and_http_async(
                    reader, writer, ip, port, timeout=min(timeout, 1.0), audit_http=audit_http
                )
        except (asyncio.TimeoutError, OSError):
            return None
        finally:
            if writer is not None:
                writer.close()
                try:
                    await writer.wait_closed()
                except OSError:
                    pass

        tls_info: dict[str, Any] | None = None
        if inspect_tls and port in TLS_PORTS:
            tls_info = await inspect_tls_async(
                ip, port, timeout=max(timeout, 1.0), server_name=hostname or None
            )

        triage = evaluate_port_finding(port, service, banner=banner, tls_info=tls_info)
        finding: dict[str, Any] = {
            "port": port,
            "protocol": "tcp",
            "state": "open",
            "latency_ms": latency_ms,
            "service": triage["service"],
            "risk": triage["risk"],
            "mitre": triage["mitre"],
            "banner": banner,
            "security_note": triage["security_note"],
        }
        if tls_info is not None:
            finding["tls"] = tls_info
        if http_audit:
            finding["http_audit"] = http_audit
        return finding


async def scan_targets_async(
    target_input: str,
    targets: list[str],
    ports: list[int],
    timeout: float = 0.6,
    concurrency: int = 200,
    fetch_banner: bool = False,
    inspect_tls: bool = False,
    audit_http: bool = False,
    resolve_ptr: bool = True,
    delay: float = 0.0,
    skip_discovery: bool = False,
    on_event: EventCallback | None = None,
    cancel_event: asyncio.Event | None = None,
) -> dict[str, Any]:
    """Execute discovery + streaming TCP port scan workflow and return a structured report."""
    started_at = datetime.now(timezone.utc)
    active_targets = targets

    if len(targets) > 1 and not skip_discovery:
        await _emit(on_event, "status", {"message": f"discovering active hosts across {len(targets)} IPs..."})
        active_targets = await discover_hosts_async(
            targets,
            timeout=min(timeout, 0.35),
            concurrency=concurrency,
            cancel_event=cancel_event,
        )
        await _emit(on_event, "discovery", {"active_hosts": len(active_targets), "hosts": active_targets})

    sem = asyncio.Semaphore(concurrency)
    hosts_output: list[dict[str, Any]] = []
    severity_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
    total_open = 0
    total_probes = max(1, len(active_targets) * len(ports))
    completed_probes = 0
    cancelled = False

    for ip in active_targets:
        if cancel_event and cancel_event.is_set():
            cancelled = True
            break

        hostname = await reverse_dns_async(ip) if resolve_ptr else ""
        open_ports: list[dict[str, Any]] = []

        async def _run_one(p: int) -> None:
            nonlocal completed_probes, total_open
            res = await scan_port_async(
                ip,
                p,
                timeout,
                fetch_banner,
                inspect_tls,
                audit_http,
                delay,
                sem,
                cancel_event=cancel_event,
                hostname=hostname,
            )
            completed_probes += 1
            if res is not None:
                open_ports.append(res)
                total_open += 1
                sev = res.get("risk", "Info")
                if sev in severity_counts:
                    severity_counts[sev] += 1
                await _emit(
                    on_event,
                    "port_open",
                    {"ip": ip, "hostname": hostname, "finding": res},
                )
            if completed_probes % max(1, min(10, total_probes // 15 or 1)) == 0 or completed_probes == total_probes:
                await _emit(
                    on_event,
                    "progress",
                    {"completed": completed_probes, "total": total_probes, "open": total_open},
                )

        await asyncio.gather(*(_run_one(p) for p in ports))
        open_ports.sort(key=lambda x: x["port"])
        score_meta = compute_host_score(open_ports)
        hosts_output.append(
            {
                "ip": ip,
                "hostname": hostname,
                "open_port_count": len(open_ports),
                **score_meta,
                "open_ports": open_ports,
            }
        )
        if cancel_event and cancel_event.is_set():
            cancelled = True
            break

    elapsed = round((datetime.now(timezone.utc) - started_at).total_seconds(), 2)
    report = {
        "scanner_version": __version__,
        "target_input": target_input,
        "timestamp_utc": started_at.isoformat(),
        "duration_seconds": elapsed,
        "cancelled": cancelled,
        "summary": {
            "targets_expanded": len(targets),
            "hosts_scanned": len(hosts_output),
            "ports_per_host": len(ports),
            "total_open_ports": total_open,
            "severity_counts": severity_counts,
        },
        "hosts": hosts_output,
    }
    await _emit(on_event, "cancelled" if cancelled else "done", {"report": report})
    return report
