# portwatch v5.1 — Local TCP Recon & Attack-Surface Workbench

`portwatch` is a zero-dependency local TCP recon, exposure-scoring, and attack-surface analysis workbench. It runs **100% standalone** directly in any modern browser (`networkportscan.html`) with interactive lab profiles, **or** connects to the included zero-dependency Node.js local recon engine (`server.mjs`) for real asynchronous TCP connect probing, banner grabbing, TLS certificate grading, and HTTP security header / cookie auditing.

---

## Project Analysis & Key Upgrades (v4.0 → v5.1)

### 1. Bugs & Architectural Gaps Identified in Baseline
- **Simulated-only CIDR math**: `parseTargetsClient` previously hardcoded `.10` and `.20` for any CIDR mask instead of computing actual network/broadcast boundaries.
- **Ignored probe flags**: Unchecking `banners`, `headers`, or `tls` previously had no effect in preview mode, and canceling mid-scan still ingested the full uncancelled report.
- **Filter state desync**: Resetting filters via the empty-state button set `activeHost = "ALL"` in memory without syncing `.tab-btn.active` in the UI.
- **Opaque risk scoring & flat table only**: Host scores (`65/100`) gave no attribution breakdown, no correlation across co-located services, and no visual attack topology.
- **Clipboard, persistence & a11y gaps**: Theme choice, scan history, and live SSE streaming rows were not persisted; `navigator.clipboard` lacked a `file://` fallback; the page lacked a semantic `<h1>` and modal focus trapping.

### 2. What Makes `portwatch` v5.1 Unique
1. **Interactive SVG Attack-Surface Topology with Blast-Radius Tracing**: Live graph connecting the scanner pivot to discovered hosts, exposure ring gauges, inferred tier roles (`WEB TIER`, `DATA TIER`, `ADMIN/BASTION`), corridor-routed port satellites, single-port exploit halos, directional attack-chain arcs, and one-click **"Trace in Topology"** blast-radius highlighting.
2. **Posture Analytics, Correlated Attack Chains & Host × Port Matrix**: Inline SVG Severity Donut, Host Exposure Leaderboard, clickable MITRE ATT&CK hotspot pills, multi-port & cross-host attack chain synthesis, and an interactive Host × Port matrix.
3. **Strategic What-If Hardening Simulator ("Attack Chains Broken" + ROI Ranking)**: Ranks candidate fixes by attack-chain impact and point reduction, shows live projected exposure AND **Attack Chains Broken (`X / Y`)**, and pairs with copy-ready **UFW**, **iptables**, **Windows PowerShell**, and **Service Config** playbooks plus one-click Markdown **Copy Ticket** export.
4. **Deep TLS, HTTP, Cookie & CORS Intelligence**: Extracts software stacks/OS hints from banners, inspects TLS SANs, key bits, expiry, and self-signed chains, audits 6 HTTP security headers + `Set-Cookie` (`HttpOnly`/`Secure`/`SameSite`) + `CORS *` wildcards + redirects.
5. **Real Zero-Dependency Local Recon Engine (`server.mjs`)**: Real async TCP connect timing, protocol-aware banner grabs (including Redis `PING`, Memcached `version`, RTSP `OPTIONS`, Docker API `2375`), SSE live row streaming, scan cancellation, persistent history, strict security headers, and CLI `--scan` mode.
6. **JSON Import (Drag-and-Drop), Executive Brief & Accessibility**: Import external JSON reports for offline diffing, generate printable / Markdown executive security briefs with focus-trapped dialogs, and pass automated Chrome DevTools accessibility checks.

---

## Usage

### Option A — Standalone Browser Workbench (Zero Setup)
Open `networkportscan.html` directly in Chrome/Edge/Firefox.
- Runs in **Lab Preview** mode with realistic multi-host recon profiles (`localhost`, `vbox-lab`, `web-tier`, `db-host`, `pivot-lab`).
- Supports JSON report import via **Import** or drag-and-drop.

### Option B — Live Local Recon Engine (`node server.mjs`)
Requires Node.js (tested on Node v24+; zero `npm install` needed):

```bash
# Start live local workbench UI (binds 127.0.0.1:8787)
node server.mjs

# Or run headless CLI TCP/TLS/HTTP scan
node server.mjs --scan 127.0.0.1 -p common
node server.mjs --scan "192.168.56.10-12" -p web --json
```

> **Safety Policy**: Both UI and CLI restrict targets to loopback (`127.0.0.0/8`) and RFC1918/link-local private subnets by default. Pass `--allow-external` explicitly if scanning authorized external lab hosts.

### Run Automated Verification Tests
```bash
node --test tests/recon.test.mjs
node tests/browser-e2e.mjs
```

---

## Keyboard Shortcuts
- `⌘ / Ctrl + Enter` — Run scan
- `/` — Focus findings search filter
- `Esc` — Close modal or reset active filters
- `↑ / ↓` — Navigate findings rows and sync Inspector / Hardening views
