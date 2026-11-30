portwatchA zero-dependency Python 3 (asyncio) TCP reconnaissance and exposure triage workbench for authorized lab environments. Ships with both a fast CLI and a hardened local HTML web console (python3 scanner.py --ui) featuring live Server-Sent Events (SSE) streaming, SQLite scan history, baseline drift detection, and an interactive SVG topology map.Authorized Lab Use Only: portwatch is built for learning TCP sockets, service fingerprinting, and defensive triage on systems you own or have explicit written permission to test (127.0.0.1, RFC1918 lab subnets, local VMs/containers). Public IP addresses are blocked by default unless --allow-external is explicitly passed at launch.Why I Built ThisRelying solely on automated scanners abstracts away what happens at the transport layer. I built portwatch from scratch using only the Python standard library to master:Non-blocking asyncio TCP connection handling, semaphore-bounded concurrency, and timeout tuning.Host reachability detection using both SYN-ACK (open) and RST (ECONNREFUSED) responses.Two-stage TLS certificate inspection, lightweight banner grabbing, and HTTP security header auditing.Blue-team attack surface management (MITRE ATT&CK context, SQLite scan persistence, and baseline drift diffing).Threat-modeling and hardening a local web API against localhost CSRF and DNS rebinding.Core FeaturesFlexible Target Parsing: Accepts single IPv4 addresses (127.0.0.1), comma- or space-separated lists, IP ranges (192.168.56.10-20), CIDR subnets (192.168.56.0/24), hostnames, and newline-delimited target files (-f targets.txt).Asyncio TCP Engine + Live SSE Streaming: Non-blocking port scanning with per-port RTT latency (ms), optional polite --delay throttling, real-time SSE progress streaming (/api/scan/stream), and instant cancellation (/api/scan/cancel).Two-Stage TLS & HTTP Header Auditing:Attempts a verified TLS handshake first to extract full certificate subject, issuer, SANs, and days until expiry; falls back cleanly to capture protocol, cipher suite, and SHA-256 DER fingerprint on self-signed lab certs.Probes plaintext HTTP services for missing Strict-Transport-Security, Content-Security-Policy, X-Frame-Options, and X-Content-Type-Options headers.SQLite Scan History & Drift Tracking: Persists every scan in ~/.portwatch/history.db (sqlite3) and highlights newly exposed ports, closed ports, and host exposure score deltas via CLI (--diff) or the Drift tab in the Web UI.Tactile Local Web Workbench (--ui):Split-pane master/detail layout with light/dark theme toggle, clickable column sorting, O(1) DOM row selection, and keyboard shortcuts (⌘/Ctrl+Enter run, / search, ↑/↓ navigate rows, Esc blur).Interactive SVG Topology tab mapping portwatch → hosts → risk-colored port nodes.Live copyable CLI command builder, manual nc/nmap verification commands, and a local Analyst Scratchpad exported into JSON and CSV reports.Local API Security ModelLocal web interfaces bound to 127.0.0.1 are frequently overlooked targets for cross-site request forgery (CSRF) and DNS rebinding from malicious browser tabs. portwatch --ui enforces:Loopback-only binding: Strictly binds to 127.0.0.1 (never 0.0.0.0).Per-session random token: Generates a fresh 256-bit secrets.token_urlsafe(32) token on startup, injected into the served HTML and verified via X-NetScan-Token with constant-time comparison (secrets.compare_digest).Host & Origin validation: Rejects requests with untrusted Host or cross-origin Origin headers (HTTP 403).Payload cap & response hardening: Caps JSON request bodies at 64 KB (HTTP 413) and sets strict Content-Security-Policy, X-Frame-Options: DENY, X-Content-Type-Options: nosniff, Referrer-Policy: no-referrer, and Cache-Control: no-store on API responses.Server-side scope lock: The browser cannot override the lab-only IP guardrail unless --allow-external was explicitly passed when starting the server.Quick StartRequires Python 3.10+ (standard library only — zero external packages).# Clone the repository
git clone https://github.com/<your-username>/portwatch.git
cd portwatch

# 1. Launch the hardened local Web Console (opens http://127.0.0.1:8787)
python3 scanner.py --ui

# 2. Or run scans directly from the CLI
python3 scanner.py 127.0.0.1 -p common --banner --http-audit
python3 scanner.py 192.168.56.10 192.168.56.20-25 -p common --banner --tls --html report.html
python3 scanner.py -f samples/targets.txt -p web --json lab.json --csv lab.csv

# 3. Compare against a previous baseline JSON report for attack surface drift
python3 scanner.py 192.168.56.0/24 -p common --diff samples/baseline_report.json --html drift.html
Optional local editable install to expose the netscan command:pip install -e .
netscan --ui
CLI ReferenceFlagDefaultDescriptiontargets—One or more IPv4 addresses, IP ranges (192.168.56.10-20), hostnames, or CIDR blocks--uiFalseLaunch the hardened local HTML Web Console--ui-port8787Local port for the Web Console--db~/.portwatch/history.dbSQLite database path for saved scan history-f, --target-file—Newline-delimited file of target IPs, ranges, or CIDRs (# comments supported)-p, --portscommonNamed profile (common, web, db, admin), comma list, or range (1-1024)-t, --timeout0.6Per-socket connection timeout in seconds-c, --concurrency200Maximum concurrent async connections--delay0.0Optional per-probe delay in seconds for polite lab scanning-b, --bannerFalseCapture service banners on open ports--http-auditFalseAudit HTTP security headers (HSTS, CSP, X-Frame-Options, X-Content-Type-Options)--tlsFalseRun two-stage TLS certificate and cipher inspection on TLS ports--diff FILE—Compare current scan against a saved baseline JSON report--allow-externalFalseAcknowledge written authorization to scan non-RFC1918/non-loopback IPs--json / --csv / --html—Export reports in structured JSON, flattened CSV, or standalone HTMLProject Structurenetwork-security-scanner/
├── scanner.py              # CLI & Web Console launcher
├── pyproject.toml          # Standard Python package metadata (zero dependencies)
├── README.md               # Project documentation
├── LICENSE                 # MIT License
├── netscan/
│   ├── cli.py              # Argument parsing, lab guardrail, report dispatch
│   ├── targets.py          # Multi-IP, range, CIDR, target-file & port profile parser
│   ├── engine.py           # Asyncio host discovery, TCP scanner, SSE hooks & cancellation
│   ├── inspectors.py       # Banner grabbing, HTTP header audit, two-stage TLS, PTR lookup
│   ├── risk.py             # Defensive knowledge base, MITRE ATT&CK tags & exposure scoring
│   ├── diff.py             # Baseline attack surface drift engine
│   ├── storage.py          # Zero-dependency SQLite scan history store
│   ├── reporters.py        # ANSI CLI, JSON, CSV, and standalone HTML report generators
│   └── webui.py            # Hardened local HTTP/SSE server + interactive workbench UI
├── tests/
│   └── test_scanner.py     # 15 unit, loopback integration, SSE, SQLite & CSRF security tests
└── samples/
    ├── targets.txt
    ├── baseline_report.json
    ├── sample_report.json
    ├── sample_report.html
    └── netscan_web_console.html
Running Testspython3 -m unittest discover -s tests -v
Covers target/port parsing, RFC1918 guardrails, MITRE risk triage, HTTP header auditing, baseline drift detection, SQLite persistence, live loopback scanning, scan cancellation, and localhost Web API security checks (missing token 403, cross-origin CSRF 403, >64 KB payload 413, server-side allow_external lock 403, SSE streaming, and /api/history + /api/diff).LicenseMIT License — see LICENSE for details.
