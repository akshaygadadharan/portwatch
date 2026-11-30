"""Unit and live loopback integration tests for Network Security Scanner (portwatch v4.0)."""

from __future__ import annotations

import asyncio
import json
import os
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

from netscan.cli import main as cli_main
from netscan.diff import compute_scan_diff
from netscan.engine import scan_targets_async
from netscan.inspectors import parse_http_security_headers
from netscan.reporters import write_csv_report, write_html_report, write_json_report
from netscan.risk import compute_host_score, evaluate_port_finding
from netscan.storage import ScanHistoryStore
from netscan.targets import (
    expand_targets,
    find_external_targets,
    is_lab_address,
    load_targets_file,
    parse_ports,
)
from netscan.webui import MAX_REQUEST_BODY_BYTES, create_web_server


class TestTargetsAndProfiles(unittest.TestCase):
    def test_parse_single_and_ranges(self) -> None:
        self.assertEqual(parse_ports("80,22,8000-8002"), [22, 80, 8000, 8001, 8002])

    def test_parse_named_profile(self) -> None:
        web_ports = parse_ports("web")
        self.assertIn(80, web_ports)
        self.assertIn(443, web_ports)

    def test_invalid_port_raises(self) -> None:
        with self.assertRaises(ValueError):
            parse_ports("70000")
        with self.assertRaises(ValueError):
            parse_ports("100-50")

    def test_cidr_and_ip_range_and_multi_target_expansion(self) -> None:
        self.assertEqual(expand_targets("192.168.56.0/30"), ["192.168.56.1", "192.168.56.2"])
        self.assertEqual(
            expand_targets("192.168.56.10-12"),
            ["192.168.56.10", "192.168.56.11", "192.168.56.12"],
        )
        self.assertEqual(
            expand_targets(["127.0.0.1,192.168.56.20", "192.168.56.10"]),
            ["127.0.0.1", "192.168.56.10", "192.168.56.20"],
        )

    def test_load_targets_file(self) -> None:
        with tempfile.NamedTemporaryFile("w", delete=False, encoding="utf-8") as fh:
            fh.write("# Lab hosts\n127.0.0.1\n192.168.56.10-11 # web tier\n\n")
            tmp_path = fh.name
        try:
            specs = load_targets_file(tmp_path)
            self.assertEqual(expand_targets(specs), ["127.0.0.1", "192.168.56.10", "192.168.56.11"])
        finally:
            os.unlink(tmp_path)

    def test_lab_safety_guardrail(self) -> None:
        self.assertTrue(is_lab_address("127.0.0.1"))
        self.assertTrue(is_lab_address("10.0.0.5"))
        self.assertFalse(is_lab_address("8.8.8.8"))
        self.assertEqual(find_external_targets(["127.0.0.1", "8.8.8.8"]), ["8.8.8.8"])

    def test_cli_blocks_external_without_flag(self) -> None:
        exit_code = cli_main(["8.8.8.8", "-p", "80"])
        self.assertEqual(exit_code, 2)


class TestRiskInspectorsAndStorage(unittest.TestCase):
    def test_critical_service_triage(self) -> None:
        res = evaluate_port_finding(445, "microsoft-ds")
        self.assertEqual(res["risk"], "Critical")
        self.assertEqual(res["mitre"], "T1021.002")

    def test_deprecated_tls_elevates_risk(self) -> None:
        res = evaluate_port_finding(
            443,
            "https",
            tls_info={"protocol": "TLSv1.1", "cipher": "AES128-SHA", "days_until_expiry": 120},
        )
        self.assertEqual(res["risk"], "High")
        self.assertIn("Deprecated protocol", res["security_note"])

    def test_http_security_header_audit(self) -> None:
        raw = "HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\nX-Frame-Options: DENY\r\n\r\n"
        audit = parse_http_security_headers(raw)
        self.assertEqual(audit["server"], "nginx/1.24.0")
        self.assertIn("x-frame-options", audit["present_security_headers"])
        self.assertIn("strict-transport-security", audit["missing_security_headers"])

    def test_baseline_diff_drift_detection(self) -> None:
        baseline = {
            "timestamp_utc": "2026-11-29T08:00:00+00:00",
            "hosts": [
                {
                    "ip": "192.168.56.20",
                    "exposure_score": 25,
                    "open_ports": [{"port": 23, "service": "telnet", "risk": "Critical"}],
                }
            ],
        }
        current = {
            "timestamp_utc": "2026-11-30T08:00:00+00:00",
            "hosts": [
                {
                    "ip": "192.168.56.20",
                    "exposure_score": 40,
                    "open_ports": [
                        {"port": 445, "service": "microsoft-ds", "risk": "Critical"},
                        {"port": 3306, "service": "mysql", "risk": "High"},
                    ],
                }
            ],
        }
        diff = compute_scan_diff(baseline, current)
        self.assertTrue(diff["has_changes"])
        self.assertEqual([p["port"] for p in diff["new_open_ports"]], [445, 3306])
        self.assertEqual([p["port"] for p in diff["closed_ports"]], [23])
        self.assertEqual(diff["host_deltas"][0]["score_delta"], 15)

    def test_sqlite_history_store(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            store = ScanHistoryStore(os.path.join(tmpdir, "test.db"))
            sample = {
                "timestamp_utc": "2026-11-30T08:00:00+00:00",
                "target_input": "127.0.0.1",
                "duration_seconds": 0.25,
                "summary": {
                    "hosts_scanned": 1,
                    "total_open_ports": 1,
                    "severity_counts": {"Critical": 0, "High": 1, "Medium": 0, "Low": 0, "Info": 0},
                },
                "hosts": [],
            }
            scan_id = store.save_scan(sample)
            self.assertEqual(scan_id, 1)
            listed = store.list_scans()
            self.assertEqual(len(listed), 1)
            loaded = store.get_scan(scan_id)
            self.assertIsNotNone(loaded)
            self.assertEqual(loaded["target_input"], "127.0.0.1")


class TestAsyncLoopbackAndCancellation(unittest.TestCase):
    def test_live_loopback_scan_and_reports(self) -> None:
        async def _run() -> dict:
            async def _handle_ssh(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
                writer.write(b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-Lab\r\n")
                await writer.drain()
                writer.close()
                await writer.wait_closed()

            server = await asyncio.start_server(_handle_ssh, "127.0.0.1", 0)
            bound_port = server.sockets[0].getsockname()[1]
            try:
                return await scan_targets_async(
                    target_input="127.0.0.1",
                    targets=["127.0.0.1"],
                    ports=[bound_port],
                    timeout=1.0,
                    concurrency=10,
                    fetch_banner=True,
                )
            finally:
                server.close()
                await server.wait_closed()

        report = asyncio.run(_run())
        self.assertEqual(report["summary"]["total_open_ports"], 1)
        finding = report["hosts"][0]["open_ports"][0]
        self.assertIn("OpenSSH_8.9p1", finding["banner"])

        with tempfile.TemporaryDirectory() as tmpdir:
            json_path = os.path.join(tmpdir, "out.json")
            csv_path = os.path.join(tmpdir, "out.csv")
            html_path = os.path.join(tmpdir, "out.html")
            write_json_report(report, json_path)
            write_csv_report(report, csv_path)
            write_html_report(report, html_path)
            self.assertTrue(os.path.getsize(json_path) > 0)
            self.assertTrue(os.path.getsize(csv_path) > 0)
            self.assertTrue(os.path.getsize(html_path) > 0)

    def test_cancellation_stops_scan_cleanly(self) -> None:
        async def _run() -> dict:
            evt = asyncio.Event()
            evt.set()
            return await scan_targets_async(
                target_input="127.0.0.1",
                targets=["127.0.0.1"],
                ports=[80, 443],
                cancel_event=evt,
            )

        report = asyncio.run(_run())
        self.assertTrue(report["cancelled"])


class TestHardenedWebConsoleAPI(unittest.TestCase):
    def test_security_hardening_sse_history_and_diff(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = os.path.join(tmpdir, "web_history.db")
            server = create_web_server("127.0.0.1", 0, allow_external=False, db_path=db_path)
            port = server.server_address[1]
            token = server.session_token
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()

            try:
                base_url = f"http://127.0.0.1:{port}"

                # 1. Served HTML contains injected per-session token
                with urllib.request.urlopen(f"{base_url}/", timeout=3) as resp:
                    html_doc = resp.read().decode("utf-8")
                    self.assertIn(token, html_doc)

                # 2. Reject missing X-NetScan-Token (403)
                no_tok_req = urllib.request.Request(
                    f"{base_url}/api/scan",
                    data=b'{"targets":"127.0.0.1","ports":"80"}',
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(no_tok_req, timeout=3)
                self.assertEqual(ctx.exception.code, 403)

                # 3. Reject cross-origin CSRF request (403)
                csrf_req = urllib.request.Request(
                    f"{base_url}/api/scan",
                    data=b'{"targets":"127.0.0.1","ports":"80"}',
                    headers={
                        "Content-Type": "application/json",
                        "X-NetScan-Token": token,
                        "Origin": "https://evil.example",
                    },
                    method="POST",
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(csrf_req, timeout=3)
                self.assertEqual(ctx.exception.code, 403)

                # 4. Reject oversized payload > 64 KB (413)
                big_req = urllib.request.Request(
                    f"{base_url}/api/scan",
                    data=b"A" * (MAX_REQUEST_BODY_BYTES + 10),
                    headers={"Content-Type": "application/json", "X-NetScan-Token": token},
                    method="POST",
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(big_req, timeout=3)
                self.assertEqual(ctx.exception.code, 413)

                # 5. Server-side allow_external lock: client JSON cannot override lab-only mode (403)
                ext_req = urllib.request.Request(
                    f"{base_url}/api/scan",
                    data=json.dumps({"targets": "8.8.8.8", "ports": "80", "allow_external": True}).encode("utf-8"),
                    headers={"Content-Type": "application/json", "X-NetScan-Token": token},
                    method="POST",
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(ext_req, timeout=3)
                self.assertEqual(ctx.exception.code, 403)

                # 6. Live SSE streaming scan against the server's own loopback port
                sse_req = urllib.request.Request(
                    f"{base_url}/api/scan/stream",
                    data=json.dumps({"targets": "127.0.0.1", "ports": str(port), "banner": False}).encode("utf-8"),
                    headers={"Content-Type": "application/json", "X-NetScan-Token": token},
                    method="POST",
                )
                with urllib.request.urlopen(sse_req, timeout=5) as resp:
                    self.assertIn("text/event-stream", resp.headers.get("Content-Type", ""))
                    sse_text = resp.read().decode("utf-8")
                    self.assertIn("event: started", sse_text)
                    self.assertIn("event: port_open", sse_text)
                    self.assertIn("event: done", sse_text)

                # 7. Second scan + verify SQLite /api/history and /api/diff endpoints
                scan2_req = urllib.request.Request(
                    f"{base_url}/api/scan",
                    data=json.dumps({"targets": "127.0.0.1", "ports": str(port), "banner": False}).encode("utf-8"),
                    headers={"Content-Type": "application/json", "X-NetScan-Token": token},
                    method="POST",
                )
                with urllib.request.urlopen(scan2_req, timeout=5) as resp:
                    scan2 = json.loads(resp.read().decode("utf-8"))
                    self.assertEqual(scan2["scan_id"], 2)

                hist_req = urllib.request.Request(f"{base_url}/api/history", headers={"X-NetScan-Token": token})
                with urllib.request.urlopen(hist_req, timeout=3) as resp:
                    hist = json.loads(resp.read().decode("utf-8"))
                    self.assertEqual(len(hist["scans"]), 2)

                diff_req = urllib.request.Request(
                    f"{base_url}/api/diff?baseline=1&current=2", headers={"X-NetScan-Token": token}
                )
                with urllib.request.urlopen(diff_req, timeout=3) as resp:
                    diff = json.loads(resp.read().decode("utf-8"))
                    self.assertFalse(diff["has_changes"])
            finally:
                server.shutdown()
                server.server_close()


if __name__ == "__main__":
    unittest.main()
