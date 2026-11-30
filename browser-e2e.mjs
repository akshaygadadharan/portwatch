import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import net from "node:net";
import http from "node:http";
import { pathToFileURL } from "node:url";
import { createWorkbenchServer } from "../server.mjs";

const CHROME_CANDIDATES = [
  "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
  "C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe",
  "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
];

function findBrowser() {
  for (const p of CHROME_CANDIDATES) {
    if (fs.existsSync(p)) return p;
  }
  throw new Error("Chrome/Edge binary not found for browser E2E test");
}

class CDPClient {
  constructor(wsUrl) {
    this.ws = new WebSocket(wsUrl);
    this.nextId = 1;
    this.pending = new Map();
    this.events = [];
    this.consoleErrors = [];
    this.exceptions = [];
  }

  async connect() {
    await new Promise((resolve, reject) => {
      this.ws.addEventListener("open", resolve, { once: true });
      this.ws.addEventListener("error", reject, { once: true });
    });
    this.ws.addEventListener("message", (ev) => {
      const msg = JSON.parse(String(ev.data));
      if (msg.id) {
        const entry = this.pending.get(msg.id);
        if (entry) {
          this.pending.delete(msg.id);
          if (msg.error) entry.reject(new Error(msg.error.message || JSON.stringify(msg.error)));
          else entry.resolve(msg.result);
        }
      } else if (msg.method) {
        this.events.push(msg);
        if (msg.method === "Runtime.consoleAPICalled" && msg.params?.type === "error") {
          this.consoleErrors.push(msg.params.args?.map((a) => a.value ?? a.description).join(" "));
        }
        if (msg.method === "Runtime.exceptionThrown") {
          this.exceptions.push(msg.params?.exceptionDetails?.text || "Runtime exception");
        }
      }
    });
  }

  send(method, params = {}) {
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }

  async eval(expression) {
    const res = await this.send("Runtime.evaluate", {
      expression,
      awaitPromise: true,
      returnByValue: true,
    });
    if (res.exceptionDetails) {
      throw new Error(`Page eval error: ${res.exceptionDetails.exception?.description || res.exceptionDetails.text}`);
    }
    return res.result?.value;
  }

  async waitFor(predicateJs, timeoutMs = 6000) {
    const t0 = Date.now();
    while (Date.now() - t0 < timeoutMs) {
      const ok = await this.eval(`Boolean(${predicateJs})`);
      if (ok) return true;
      await new Promise((r) => setTimeout(r, 80));
    }
    const diag = await this.eval(`({ href: location.href, env: document.getElementById("envLabel")?.textContent, ready: document.readyState })`).catch(() => ({}));
    throw new Error(`Timed out waiting for: ${predicateJs} | diag=${JSON.stringify(diag)} | consoleErrors=${JSON.stringify(this.consoleErrors)} | exceptions=${JSON.stringify(this.exceptions)}`);
  }

  async screenshot(outFile) {
    const { data } = await this.send("Page.captureScreenshot", { format: "png" });
    fs.writeFileSync(outFile, Buffer.from(data, "base64"));
  }

  close() {
    try { this.ws.close(); } catch {}
  }
}

async function launchChrome(port, userDataDir) {
  const exe = findBrowser();
  const proc = spawn(
    exe,
    [
      "--headless=new",
      "--no-sandbox",
      "--disable-gpu",
      "--disable-dev-shm-usage",
      `--remote-debugging-port=${port}`,
      `--user-data-dir=${userDataDir}`,
      "about:blank",
    ],
    { stdio: ["ignore", "pipe", "pipe"] }
  );

  let wsUrl = null;
  const t0 = Date.now();
  while (Date.now() - t0 < 10000) {
    try {
      const r = await fetch(`http://127.0.0.1:${port}/json/list`);
      if (r.ok) {
        const list = await r.json();
        const page = list.find((t) => t.type === "page");
        if (page?.webSocketDebuggerUrl) {
          wsUrl = page.webSocketDebuggerUrl;
          break;
        }
      }
    } catch {}
    await new Promise((r) => setTimeout(r, 120));
  }
  if (!wsUrl) {
    proc.kill();
    throw new Error("Failed to attach to headless Chrome CDP");
  }
  return { proc, wsUrl };
}

async function main() {
  const args = process.argv.slice(2);
  const ssIdx = args.indexOf("--screenshots");
  const ssDir = ssIdx >= 0 && args[ssIdx + 1] ? args[ssIdx + 1] : null;
  if (ssDir) fs.mkdirSync(ssDir, { recursive: true });

  // Get free port for CDP
  const probeSock = net.createServer();
  await new Promise((r) => probeSock.listen(0, "127.0.0.1", r));
  const cdpPort = probeSock.address().port;
  await new Promise((r) => probeSock.close(r));

  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), "portwatch-chrome-"));
  const { proc, wsUrl } = await launchChrome(cdpPort, userDataDir);
  const cdp = new CDPClient(wsUrl);
  await cdp.connect();
  await cdp.send("Page.enable");
  await cdp.send("Runtime.enable");

  const htmlFileUrl = pathToFileURL(path.resolve("networkportscan.html")).href;

  try {
    // 1. Desktop Viewport: Standalone Lab Preview Mode
    await cdp.send("Emulation.setDeviceMetricsOverride", {
      width: 1440,
      height: 900,
      deviceScaleFactor: 1,
      mobile: false,
    });
    await cdp.send("Page.navigate", { url: htmlFileUrl });
    await cdp.waitFor('document.getElementById("envLabel")?.textContent === "lab preview"');
    await cdp.waitFor('Number(document.getElementById("stOpen")?.textContent || 0) >= 6');

    const overflowDesktop = await cdp.eval("document.documentElement.scrollWidth <= window.innerWidth");
    assert.equal(overflowDesktop, true, "Desktop layout should have zero horizontal overflow");

    const initStats = await cdp.eval(`({
      open: Number(document.getElementById("stOpen").textContent),
      crit: Number(document.getElementById("stCrit").textContent),
      chains: Number(document.getElementById("stChains").textContent),
      rows: document.querySelectorAll("#findingsBody tr[data-key]").length,
      inspTitle: document.querySelector(".insp-title")?.textContent || ""
    })`);
    assert.ok(initStats.open >= 6);
    assert.ok(initStats.crit >= 2);
    assert.ok(initStats.chains >= 2);
    assert.equal(initStats.rows, initStats.open);
    assert.ok(initStats.inspTitle.includes("/tcp"));

    // Analyst scratchpad saves without blurring or wiping
    await cdp.eval(`(() => {
      const ta = document.getElementById("noteInput");
      ta.focus();
      ta.value = "Verified via E2E audit";
      ta.dispatchEvent(new Event("input", { bubbles: true }));
      ta.dispatchEvent(new Event("blur"));
    })()`);
    const noteSaved = await cdp.eval('document.querySelectorAll("#findingsBody .note-dot").length >= 1');
    assert.equal(noteSaved, true, "Analyst note indicator dot should appear on row");

    if (ssDir) await cdp.screenshot(path.join(ssDir, "01-desktop-dark-table.png"));

    // Switch to pivot-lab (4 hosts) & inspect Topology view + bounding-box overlap check
    await cdp.eval('document.querySelector(\'.preset-btn[data-t="192.168.56.10-13"]\').click()');
    await cdp.waitFor('document.querySelectorAll("#hostTabs .tab-btn").length === 5'); // All + 4 hosts
    await cdp.eval('document.querySelector(\'.view-btn[data-view="topology"]\').click()');
    await cdp.waitFor('document.querySelectorAll("#topoSvg .topo-host").length === 4');

    const topoCheck = await cdp.eval(`(() => {
      const hosts = [...document.querySelectorAll("#topoSvg .topo-host rect")].map(r => r.getBoundingClientRect());
      const ports = [...document.querySelectorAll("#topoSvg .topo-port rect")].map(r => r.getBoundingClientRect());
      const arcs = document.querySelectorAll("#topoSvg .attack-arc").length;
      let overlap = false;
      const overlaps = (a, b) => !(a.right <= b.left || a.left >= b.right || a.bottom <= b.top || a.top >= b.bottom);
      for (let i = 0; i < hosts.length; i++) {
        for (let j = i + 1; j < hosts.length; j++) if (overlaps(hosts[i], hosts[j])) overlap = true;
      }
      for (let i = 0; i < ports.length; i++) {
        for (let j = i + 1; j < ports.length; j++) if (overlaps(ports[i], ports[j])) overlap = true;
      }
      return { hostCount: hosts.length, portCount: ports.length, arcs, overlap };
    })()`);
    assert.equal(topoCheck.hostCount, 4);
    assert.ok(topoCheck.portCount >= 12);
    assert.ok(topoCheck.arcs >= 1, "Topology should draw animated attack-chain arcs");
    assert.equal(topoCheck.overlap, false, "Topology nodes & satellites must not overlap");

    if (ssDir) await cdp.screenshot(path.join(ssDir, "02-desktop-topology.png"));

    // Click a topology satellite and verify Inspector switches to it
    const clickedKey = await cdp.eval(`(() => {
      const p = document.querySelector("#topoSvg .topo-port");
      const k = p.getAttribute("data-key");
      p.dispatchEvent(new MouseEvent("click", { bubbles: true }));
      return k;
    })()`);
    const inspKey = await cdp.eval('document.querySelector(".insp-title")?.textContent || ""');
    assert.equal(inspKey, `${clickedKey}/tcp`);

    // Matrix & Posture Analytics + Trace in Topology
    await cdp.eval('document.querySelector(\'.view-btn[data-view="matrix"]\').click()');
    await cdp.waitFor('document.querySelectorAll(".chain-card").length >= 3');
    const postureCheck = await cdp.eval(`({
      donuts: document.querySelectorAll(".donut-wrap svg").length,
      hostRanks: document.querySelectorAll(".host-rank-btn").length,
      mitrePills: document.querySelectorAll(".mitre-pill").length,
      traceBtns: document.querySelectorAll(".chain-trace").length
    })`);
    assert.equal(postureCheck.donuts, 1, "Posture view should render Risk Distribution SVG donut");
    assert.ok(postureCheck.hostRanks >= 2, "Posture view should rank hosts");
    assert.ok(postureCheck.mitrePills >= 1, "Posture view should render MITRE hotspot pills");
    assert.ok(postureCheck.traceBtns >= 1, "Attack chain cards should have Trace in Topology button");
    if (ssDir) await cdp.screenshot(path.join(ssDir, "03-desktop-matrix-chains.png"));

    // Click Trace in Topology and verify blast-radius focus bar
    await cdp.eval('document.querySelector(".chain-trace").click()');
    await cdp.waitFor('document.getElementById("view-topology").classList.contains("active")');
    await cdp.waitFor('document.getElementById("topoFocusBar").style.display === "flex"');
    await cdp.eval('document.getElementById("clearTopoTraceBtn").click()');
    await cdp.waitFor('document.getElementById("topoFocusBar").style.display === "none"');

    // Hardening What-If Simulator (including Attack Chains Broken metric)
    await cdp.eval('document.querySelector(\'.rtab[data-rtab="hardening"]\').click()');
    await cdp.waitFor('document.querySelectorAll(".sim-chk").length >= 1');
    const beforeSim = await cdp.eval('document.getElementById("simProjScore")?.textContent');
    await cdp.eval('document.getElementById("simAllBtn").click()');
    const afterSim = await cdp.eval('document.getElementById("simProjScore")?.textContent');
    assert.notEqual(beforeSim, afterSim);
    assert.match(afterSim, /^0\/100 \(Minimal\)/);
    await cdp.eval('document.querySelector(\'.pb-btn[data-pb="winps"]\').click()');
    const pbText = await cdp.eval('document.getElementById("playbookCode").textContent');
    assert.match(pbText, /New-NetFirewallRule/);
    if (ssDir) await cdp.screenshot(path.join(ssDir, "04-desktop-hardening.png"));

    // Drift Tab
    await cdp.eval('document.querySelector(\'.rtab[data-rtab="drift"]\').click()');
    await cdp.eval('document.getElementById("runDiffBtn").click()');
    await cdp.waitFor('document.getElementById("driftContent").textContent.includes("Newly Exposed") || document.getElementById("driftContent").textContent.includes("No attack surface drift")');

    // Back to Table + Filter Reset bug regression check
    await cdp.eval('document.querySelector(\'.view-btn[data-view="table"]\').click()');
    await cdp.eval(`(() => {
      document.querySelector('#hostTabs .tab-btn[data-host="192.168.56.10"]').click();
      document.getElementById("sevSelect").value = "Critical";
      document.getElementById("sevSelect").dispatchEvent(new Event("change"));
    })()`);
    await cdp.waitFor('Boolean(document.getElementById("resetFilterBtn"))');
    await cdp.eval('document.getElementById("resetFilterBtn").click()');
    const resetCheck = await cdp.eval(`({
      allTabActive: document.querySelector('#hostTabs .tab-btn[data-host="ALL"]').classList.contains("active"),
      sevVal: document.getElementById("sevSelect").value,
      rows: document.querySelectorAll("#findingsBody tr[data-key]").length
    })`);
    assert.equal(resetCheck.allTabActive, true, "Reset button must restore ALL host tab active state");
    assert.equal(resetCheck.sevVal, "ALL");
    assert.ok(resetCheck.rows > 0);

    // Flags respected in preview mode (disable banners/http/tls)
    await cdp.eval(`(() => {
      document.getElementById("optBanner").checked = false;
      document.getElementById("optHttp").checked = false;
      document.getElementById("optTls").checked = false;
      document.getElementById("scanBtn").click();
    })()`);
    await cdp.waitFor('document.querySelectorAll("#findingsBody .mini-tag").length === 0 && !document.getElementById("scanBtn").disabled');

    // Re-enable flags & scan for brief/light screenshots (also stress rapid preset switching)
    await cdp.eval(`(() => {
      document.getElementById("optBanner").checked = true;
      document.getElementById("optHttp").checked = true;
      document.getElementById("optTls").checked = true;
      document.querySelector('.preset-btn[data-t="192.168.56.10-13"]').click();
      document.querySelector('.preset-btn[data-t="192.168.56.10, 192.168.56.20"]').click();
    })()`);
    await cdp.waitFor('Number(document.getElementById("stOpen").textContent) >= 9 && !document.getElementById("scanBtn").disabled');
    assert.equal(await cdp.eval('document.getElementById("errorBar").style.display'), "none", "Rapid scan switching must not trigger errors");

    // Brief Modal + Focus Trap + Light Theme + A11y Checks
    const a11yCheck = await cdp.eval(`({
      hasH1: Boolean(document.querySelector("h1")),
      lang: document.documentElement.lang,
      orphanedInputs: Array.from(document.querySelectorAll("input, select, textarea")).filter(i => {
        const hasId = i.id && document.querySelector('label[for="' + i.id + '"]');
        const hasAria = i.getAttribute("aria-label") || i.getAttribute("aria-labelledby");
        return !hasId && !hasAria && !i.closest("label");
      }).length
    })`);
    assert.equal(a11yCheck.hasH1, true, "Page must have a semantic <h1>");
    assert.equal(a11yCheck.lang, "en");
    assert.equal(a11yCheck.orphanedInputs, 0, "Zero orphaned form inputs expected");

    await cdp.eval('document.getElementById("briefBtn").focus(); document.getElementById("briefBtn").click()');
    await cdp.waitFor('document.getElementById("briefModal").classList.contains("open")');
    assert.equal(await cdp.eval('document.activeElement?.id'), "closeBriefBtn", "Opening modal must focus close button");
    if (ssDir) await cdp.screenshot(path.join(ssDir, "05-desktop-brief-modal.png"));
    await cdp.eval('document.getElementById("closeBriefBtn").click()');
    assert.equal(await cdp.eval('document.activeElement?.id'), "briefBtn", "Closing modal must restore focus to trigger button");

    await cdp.eval('document.getElementById("themeBtn").click()');
    assert.equal(await cdp.eval('document.documentElement.dataset.theme'), "light");
    await new Promise((r) => setTimeout(r, 80));
    if (ssDir) await cdp.screenshot(path.join(ssDir, "06-desktop-light.png"));

    // Invalid target blocked cleanly
    await cdp.eval(`(() => {
      document.getElementById("targetInput").value = "8.8.8.8";
      document.getElementById("scanBtn").click();
    })()`);
    await cdp.waitFor('document.getElementById("errorBar").style.display === "block"');
    const errTxt = await cdp.eval('document.getElementById("errorBar").textContent');
    assert.match(errTxt, /Blocked non-lab IP/);

    // Mobile Responsive Check (390x844)
    await cdp.eval('document.getElementById("themeBtn").click()'); // back to dark
    await cdp.eval('document.querySelector(\'.preset-btn[data-t="192.168.56.10, 192.168.56.20"]\').click()');
    await cdp.waitFor('Number(document.getElementById("stOpen").textContent) >= 6');
    await cdp.send("Emulation.setDeviceMetricsOverride", {
      width: 390,
      height: 844,
      deviceScaleFactor: 2,
      mobile: true,
    });
    const mobileOverflow = await cdp.eval(`(() => {
      const sw = document.documentElement.scrollWidth <= window.innerWidth;
      const cmdRect = document.querySelector(".cmd-bar").getBoundingClientRect();
      const targetRect = document.getElementById("targetInput").getBoundingClientRect();
      return { sw, cmdRightOk: cmdRect.right <= window.innerWidth + 1, targetRightOk: targetRect.right <= window.innerWidth + 1 };
    })()`);
    assert.equal(mobileOverflow.sw, true, "Mobile 390px layout must have zero horizontal overflow");
    assert.equal(mobileOverflow.cmdRightOk, true, "Mobile .cmd-bar must wrap inside viewport");
    assert.equal(mobileOverflow.targetRightOk, true, "Mobile targetInput must not clip past right edge");
    if (ssDir) await cdp.screenshot(path.join(ssDir, "07-mobile-dark.png"));

    // 2. Live Engine Mode with Real Local Sockets via server.mjs
    await cdp.send("Emulation.setDeviceMetricsOverride", {
      width: 1440,
      height: 900,
      deviceScaleFactor: 1,
      mobile: false,
    });
    const tmpHist = path.join(os.tmpdir(), `pw-cdp-hist-${Date.now()}.json`);
    const { server } = createWorkbenchServer({ historyPath: tmpHist, allowExternal: false });

    const liveBannerSocks = new Set();
    const liveTcp = net.createServer((s) => {
      liveBannerSocks.add(s);
      s.on("close", () => liveBannerSocks.delete(s));
      s.resume();
      s.end("SSH-2.0-OpenSSH_9.9p1 LiveChromeTest\r\n");
      s.on("error", () => {});
    });
    const liveHttp = http.createServer((req, res) => {
      res.writeHead(200, { Server: "LiveNodeHTTP/2.0", "X-Content-Type-Options": "nosniff", Connection: "close" });
      res.end("hello");
    });

    await new Promise((r) => liveTcp.listen(0, "127.0.0.1", r));
    await new Promise((r) => liveHttp.listen(0, "127.0.0.1", r));
    await new Promise((r) => server.listen(0, "127.0.0.1", r));

    const tcpPort = liveTcp.address().port;
    const httpPort = liveHttp.address().port;
    const wbUrl = `http://127.0.0.1:${server.address().port}/`;

    try {
      await cdp.send("Page.navigate", { url: wbUrl });
      await cdp.waitFor('document.getElementById("envLabel")?.textContent === "live node engine"');
      await cdp.eval(`(() => {
        document.getElementById("targetInput").value = "127.0.0.1";
        document.getElementById("portInput").value = "${tcpPort},${httpPort}";
        document.getElementById("scanBtn").click();
      })()`);
      await cdp.waitFor('Number(document.getElementById("stOpen").textContent) === 2', 8000);
      await cdp.waitFor('document.body.textContent.includes("OpenSSH_9.9p1 LiveChromeTest")', 8000);

      if (ssDir) await cdp.screenshot(path.join(ssDir, "08-live-node-engine.png"));
    } finally {
      for (const s of liveBannerSocks) s.destroy();
      server.closeAllConnections?.();
      liveHttp.closeAllConnections?.();
      await new Promise((r) => server.close(r));
      await new Promise((r) => liveTcp.close(r));
      await new Promise((r) => liveHttp.close(r));
      try { fs.unlinkSync(tmpHist); } catch {}
    }

    assert.deepEqual(cdp.consoleErrors, [], `Expected zero console errors, got: ${cdp.consoleErrors.join("; ")}`);
    assert.deepEqual(cdp.exceptions, [], `Expected zero page exceptions, got: ${cdp.exceptions.join("; ")}`);
    console.log("BROWSER_E2E_OK: All standalone + live engine Chrome CDP assertions passed with 0 console errors.");
  } finally {
    cdp.close();
    proc.kill();
    try { fs.rmSync(userDataDir, { recursive: true, force: true }); } catch {}
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
