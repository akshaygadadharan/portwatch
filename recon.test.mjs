import test from "node:test";
import assert from "node:assert/strict";
import net from "node:net";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import fs from "node:fs";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import {
  parsePorts,
  parseTargets,
  isLabIPv4,
  scanTargets,
  computeDiff,
  createWorkbenchServer,
} from "../server.mjs";

const execFileAsync = promisify(execFile);

test("parsePorts handles profiles, lists, ranges, and rejects invalid specs", () => {
  const common = parsePorts("common");
  assert.ok(common.includes(22) && common.includes(443) && common.includes(6379));

  assert.deepEqual(parsePorts("443, 22, 80-82, 22"), [22, 80, 81, 82, 443]);
  assert.deepEqual(parsePorts("db"), [1433, 1521, 3306, 5432, 6379, 9200, 27017]);
  assert.equal(parsePorts("top100").length, 100);

  assert.throws(() => parsePorts(""), /No ports/);
  assert.throws(() => parsePorts("0"), /Invalid port/);
  assert.throws(() => parsePorts("65536"), /Invalid port/);
  assert.throws(() => parsePorts("100-50"), /Invalid port range/);
  assert.throws(() => parsePorts("abc"), /Invalid port/);
});

test("parseTargets handles localhost, CIDR math, ranges, and RFC1918 guardrails", () => {
  assert.deepEqual(parseTargets("localhost"), ["127.0.0.1"]);
  assert.deepEqual(parseTargets("192.168.56.8/29"), [
    "192.168.56.9",
    "192.168.56.10",
    "192.168.56.11",
    "192.168.56.12",
    "192.168.56.13",
    "192.168.56.14",
  ]);
  assert.deepEqual(parseTargets("192.168.56.10-12"), [
    "192.168.56.10",
    "192.168.56.11",
    "192.168.56.12",
  ]);
  assert.deepEqual(parseTargets("10.0.0.254-10.0.1.1"), [
    "10.0.0.254",
    "10.0.0.255",
    "10.0.1.0",
    "10.0.1.1",
  ]);

  assert.equal(isLabIPv4("127.0.0.1"), true);
  assert.equal(isLabIPv4("172.16.5.1"), true);
  assert.equal(isLabIPv4("172.32.0.1"), false);
  assert.equal(isLabIPv4("8.8.8.8"), false);

  assert.throws(() => parseTargets("8.8.8.8"), /Blocked non-lab IP/);
  assert.deepEqual(parseTargets("8.8.8.8", { allowExternal: true }), ["8.8.8.8"]);
  assert.throws(() => parseTargets("10.0.0.0/16"), /max 256 per scan/i);
  assert.throws(() => parseTargets("invalid.host"), /Invalid target/);
});

test("scanTargets performs real TCP connect, banner grab, HTTP header audit, flag toggling, and closed-port filtering", async () => {
  const bannerSockets = new Set();
  const bannerServer = net.createServer((sock) => {
    bannerSockets.add(sock);
    sock.on("close", () => bannerSockets.delete(sock));
    sock.resume();
    sock.end("SSH-2.0-OpenSSH_9.6p1 TestLab\r\n");
    sock.on("error", () => {});
  });
  await new Promise((r) => bannerServer.listen(0, "127.0.0.1", r));
  const bannerPort = bannerServer.address().port;

  const httpServer = http.createServer((req, res) => {
    res.writeHead(200, {
      Server: "TestLabHTTP/1.0",
      "X-Content-Type-Options": "nosniff",
      "X-Frame-Options": "DENY",
      "Access-Control-Allow-Origin": "*",
      "Set-Cookie": ["sid=abc123; Path=/"],
      Connection: "close",
    });
    res.end("ok");
  });
  await new Promise((r) => httpServer.listen(0, "127.0.0.1", r));
  const httpPort = httpServer.address().port;

  const probeClosed = net.createServer();
  await new Promise((r) => probeClosed.listen(0, "127.0.0.1", r));
  const closedPort = probeClosed.address().port;
  await new Promise((r) => probeClosed.close(r));

  try {
    const report = await scanTargets({
      targets: "127.0.0.1",
      ports: `${bannerPort},${httpPort},${closedPort}`,
      banner: true,
      http_audit: true,
      tls: false,
      timeoutMs: 650,
    });

    assert.equal(report.hosts.length, 1);
    const host = report.hosts[0];
    assert.equal(host.ip, "127.0.0.1");
    assert.equal(host.open_port_count, 2);

    const fBanner = host.open_ports.find((p) => p.port === bannerPort);
    assert.ok(fBanner);
    assert.match(fBanner.banner, /OpenSSH_9\.6p1/);
    assert.equal(fBanner.service, "ssh");

    const fHttp = host.open_ports.find((p) => p.port === httpPort);
    assert.ok(fHttp);
    assert.equal(typeof fHttp.latency_ms, "number");
    assert.ok(fHttp.http_audit, "HTTP audit should detect HTTP on dynamic port via HEAD probe");
    assert.equal(fHttp.http_audit.server, "TestLabHTTP/1.0");
    assert.equal(fHttp.http_audit.cors_wildcard, true);
    assert.equal(fHttp.http_audit.cookie_issues.length, 1);
    assert.ok(fHttp.http_audit.cookie_issues[0].issues.includes("missing HttpOnly"));
    assert.ok(fHttp.http_audit.present_security_headers.includes("x-frame-options"));
    assert.ok(fHttp.http_audit.missing_security_headers.includes("content-security-policy"));

    // Verify disabling banner and http_audit flags skips those probes
    const quiet = await scanTargets({
      targets: "127.0.0.1",
      ports: `${bannerPort},${httpPort}`,
      banner: false,
      http_audit: false,
      tls: false,
    });
    const qBanner = quiet.hosts[0].open_ports.find((p) => p.port === bannerPort);
    const qHttp = quiet.hosts[0].open_ports.find((p) => p.port === httpPort);
    assert.equal(qBanner.banner, "");
    assert.equal(qHttp.http_audit, undefined);

    // Verify AbortController cancellation stops scan cleanly
    const ac = new AbortController();
    ac.abort();
    const aborted = await scanTargets({
      targets: "127.0.0.1",
      ports: `${bannerPort},${httpPort}`,
      signal: ac.signal,
    });
    assert.equal(aborted.cancelled, true);
    assert.equal(aborted.summary.total_open_ports, 0);
  } finally {
    for (const s of bannerSockets) s.destroy();
    httpServer.closeAllConnections?.();
    await new Promise((r) => bannerServer.close(r));
    await new Promise((r) => httpServer.close(r));
  }
});

test("workbench HTTP API enforces session token, validates errors, streams SSE scan, saves/deletes history, and diffs", async () => {
  const tmpHist = path.join(os.tmpdir(), `portwatch-test-${Date.now()}.json`);
  const { server, sessionToken } = createWorkbenchServer({
    historyPath: tmpHist,
    allowExternal: false,
  });

  const tcpSockets = new Set();
  const tcpTarget = net.createServer((s) => {
    tcpSockets.add(s);
    s.on("close", () => tcpSockets.delete(s));
    s.on("data", (d) => {
      if (d.toString().includes("PING")) s.write("+PONG\r\n");
    });
    s.on("error", () => {});
  });
  await new Promise((r) => tcpTarget.listen(0, "127.0.0.1", r));
  const targetPort = tcpTarget.address().port;

  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const baseUrl = `http://127.0.0.1:${server.address().port}`;

  try {
    const hResp = await fetch(`${baseUrl}/api/health`);
    assert.equal(hResp.status, 200);
    const hJson = await hResp.json();
    assert.equal(hJson.ok, true);
    assert.equal(hJson.engine, "node");

    const unauth = await fetch(`${baseUrl}/api/history`);
    assert.equal(unauth.status, 401);

    const htmlResp = await fetch(`${baseUrl}/`);
    assert.equal(htmlResp.status, 200);
    assert.equal(htmlResp.headers.get("x-frame-options"), "DENY");
    assert.ok(htmlResp.headers.get("content-security-policy")?.includes("default-src 'self'"));
    const htmlText = await htmlResp.text();
    assert.ok(htmlText.includes(sessionToken));
    assert.ok(!htmlText.includes("__SESSION_TOKEN__"));

    const headResp = await fetch(`${baseUrl}/`, { method: "HEAD" });
    assert.equal(headResp.status, 200);
    assert.ok(headResp.headers.get("content-security-policy")?.includes("default-src 'self'"));

    // Invalid JSON returns 400
    const badJson = await fetch(`${baseUrl}/api/scan/stream`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-NetScan-Token": sessionToken },
      body: "{bad json",
    });
    assert.equal(badJson.status, 400);

    // Non-lab target returns 400
    const badScan = await fetch(`${baseUrl}/api/scan/stream`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-NetScan-Token": sessionToken },
      body: JSON.stringify({ targets: "8.8.8.8", ports: "80" }),
    });
    assert.equal(badScan.status, 400);

    // Valid SSE stream scan
    const sseResp = await fetch(`${baseUrl}/api/scan/stream`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-NetScan-Token": sessionToken },
      body: JSON.stringify({ targets: "127.0.0.1", ports: `${targetPort}`, banner: true, http_audit: false, tls: false }),
    });
    assert.equal(sseResp.status, 200);
    const sseBody = await sseResp.text();
    assert.match(sseBody, /event: started/);
    assert.match(sseBody, /event: port_open/);
    assert.match(sseBody, /event: done/);

    // History fetch & individual GET
    const histResp = await fetch(`${baseUrl}/api/history`, {
      headers: { "X-NetScan-Token": sessionToken },
    });
    assert.equal(histResp.status, 200);
    const histJson = await histResp.json();
    assert.equal(histJson.scans.length, 1);
    assert.equal(histJson.scans[0].total_open_ports, 1);

    const singleResp = await fetch(`${baseUrl}/api/history/1`, {
      headers: { "X-NetScan-Token": sessionToken },
    });
    assert.equal(singleResp.status, 200);

    // Second scan on closed port -> diff
    const closedPort = targetPort === 65534 ? 65533 : targetPort + 1;
    const sseResp2 = await fetch(`${baseUrl}/api/scan/stream`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-NetScan-Token": sessionToken },
      body: JSON.stringify({ targets: "127.0.0.1", ports: `${closedPort}`, banner: false, http_audit: false, tls: false }),
    });
    assert.equal(sseResp2.status, 200);
    await sseResp2.text();

    const diffResp = await fetch(`${baseUrl}/api/diff?baseline=1&current=2`, {
      headers: { "X-NetScan-Token": sessionToken },
    });
    assert.equal(diffResp.status, 200);
    const diff = await diffResp.json();
    assert.equal(diff.has_changes, true);
    assert.equal(diff.closed_ports.length, 1);
    assert.equal(diff.closed_ports[0].port, targetPort);

    // Delete scan from history
    const delResp = await fetch(`${baseUrl}/api/history/2`, {
      method: "DELETE",
      headers: { "X-NetScan-Token": sessionToken },
    });
    assert.equal(delResp.status, 200);

    const missingResp = await fetch(`${baseUrl}/api/history/999`, {
      headers: { "X-NetScan-Token": sessionToken },
    });
    assert.equal(missingResp.status, 404);
  } finally {
    for (const s of tcpSockets) s.destroy();
    server.closeAllConnections?.();
    await new Promise((r) => server.close(r));
    await new Promise((r) => tcpTarget.close(r));
    try { fs.unlinkSync(tmpHist); } catch {}
  }
});

test("CLI --scan --json produces valid structured JSON report", async () => {
  const cliSockets = new Set();
  const srv = net.createServer((s) => {
    cliSockets.add(s);
    s.on("close", () => cliSockets.delete(s));
    s.resume();
    s.end("220 test-cli-ftp\r\n");
    s.on("error", () => {});
  });
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  const port = srv.address().port;
  try {
    const { stdout } = await execFileAsync("node", [
      path.resolve("server.mjs"),
      "--scan",
      "127.0.0.1",
      "-p",
      String(port),
      "--json",
    ]);
    const parsed = JSON.parse(stdout);
    assert.equal(parsed.engine, "node");
    assert.equal(parsed.summary.total_open_ports, 1);
    assert.match(parsed.hosts[0].open_ports[0].banner, /220 test-cli-ftp/);
  } finally {
    for (const s of cliSockets) s.destroy();
    await new Promise((r) => srv.close(r));
  }
});

test("computeDiff accurately detects new, closed, and changed ports", () => {
  const b = {
    scan_id: 1,
    timestamp_utc: "2026-01-01T00:00:00Z",
    hosts: [{ ip: "192.168.56.10", exposure_score: 8, open_ports: [{ port: 80, service: "http", risk: "Medium", banner: "nginx/1.24" }] }],
  };
  const c = {
    scan_id: 2,
    timestamp_utc: "2026-01-02T00:00:00Z",
    hosts: [{ ip: "192.168.56.10", exposure_score: 25, open_ports: [{ port: 6379, service: "redis", risk: "Critical", banner: "+PONG" }] }],
  };
  const diff = computeDiff(b, c);
  assert.equal(diff.has_changes, true);
  assert.equal(diff.new_open_ports.length, 1);
  assert.equal(diff.closed_ports.length, 1);
  assert.equal(diff.host_deltas[0].score_delta, 17);
});
