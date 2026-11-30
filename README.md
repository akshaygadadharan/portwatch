# portwatch / Network Security Scanner v4.0

A zero-dependency Python 3 (`asyncio`) TCP network reconnaissance workbench featuring a **hardened local HTML Web Console** (`python3 scanner.py --ui`), **Server-Sent Events (SSE) live streaming + scan cancellation**, **two-stage TLS certificate inspection**, and **SQLite scan history with visual Attack Surface Drift detection**.

> **Security & Ethical Architecture:** Built strictly for authorized lab environments (`127.0.0.1`, RFC1918 subnets, local VMs). The local Web Console binds strictly to `127.0.0.1`, injects a random per-session `X-NetScan-Token`, validates `Host`/`Origin` headers to block CSRF/DNS rebinding, caps request bodies at 64 KB, and enforces lab-only IP scope server-side unless `--allow-external` is explicitly passed at launch.

## Quick Start

Requires **Python 3.10+** (standard library only — zero pip dependencies).

```bash
# Launch the hardened local Web Console (SSE streaming + SQLite History + Drift tab)
python3 scanner.py --ui

# Or run from the CLI
python3 scanner.py 127.0.0.1 -p common --banner --http-audit --tls
python3 scanner.py 192.168.56.10 192.168.56.20-25 -p common --banner --html report.html
```

## Running Tests

```bash
python3 -m unittest discover -s tests -v
```
