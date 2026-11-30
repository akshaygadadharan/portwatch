"""Terminal, JSON, CSV, and interactive dark-mode HTML report generators."""

from __future__ import annotations

import csv
import html
import json
from typing import Any

ANSI_COLORS = {
    "Critical": "\033[1;31m",
    "High": "\033[0;31m",
    "Medium": "\033[0;33m",
    "Low": "\033[0;36m",
    "Info": "\033[0;32m",
    "BOLD": "\033[1m",
    "DIM": "\033[2m",
    "RESET": "\033[0m",
}


def format_terminal_report(report: dict[str, Any], use_color: bool = True) -> str:
    """Render a crisp CLI summary table with optional ANSI severity colors and diff summary."""
    c = ANSI_COLORS if use_color else {k: "" for k in ANSI_COLORS}
    s = report["summary"]
    lines = [
        f"{c['BOLD']}Network Security Scanner v{report['scanner_version']}{c['RESET']}",
        f"Targets: {report['target_input']} | Hosts Scanned: {s['hosts_scanned']} | "
        f"Ports/Host: {s['ports_per_host']} | Open: {s['total_open_ports']} | "
        f"Duration: {report['duration_seconds']}s",
        "",
    ]

    diff = report.get("diff")
    if diff:
        lines.append(f"{c['BOLD']}Baseline Drift Summary{c['RESET']} (vs {diff['baseline_timestamp']})")
        if not diff["has_changes"]:
            lines.append("  No attack surface changes detected.")
        else:
            for item in diff["new_open_ports"]:
                lines.append(
                    f"  {c['Critical']}[+ NEW]{c['RESET']} {item['ip']}:{item['port']}/tcp "
                    f"({item['service']}, {item['risk']})"
                )
            for item in diff["closed_ports"]:
                lines.append(
                    f"  {c['Info']}[- CLOSED]{c['RESET']} {item['ip']}:{item['port']}/tcp "
                    f"({item['service']})"
                )
        lines.append("")

    if not report["hosts"]:
        lines.append("No active hosts discovered.")
        return "\n".join(lines)

    for host in report["hosts"]:
        rating = host["exposure_rating"]
        badge_color = c.get(rating, "")
        host_label = f"{host['ip']} ({host['hostname']})" if host.get("hostname") else host["ip"]
        lines.append(
            f"{c['BOLD']}Host: {host_label}{c['RESET']} "
            f"[Exposure: {badge_color}{rating} ({host['exposure_score']}/100){c['RESET']}]"
        )
        if not host["open_ports"]:
            lines.append("  No open TCP ports detected.\n")
            continue

        lines.append(
            f"  {'PORT':<10}{'RTT':<9}{'SERVICE':<14}{'RISK':<10}{'MITRE':<12}{'BANNER':<26}NOTE"
        )
        for p in host["open_ports"]:
            r_color = c.get(p["risk"], "")
            rtt = f"{p.get('latency_ms', '-')}ms"
            banner_txt = p.get("banner", "")
            banner_short = (banner_txt[:23] + "...") if len(banner_txt) > 26 else banner_txt
            lines.append(
                f"  {str(p['port']) + '/tcp':<10}{rtt:<9}{p['service']:<14}"
                f"{r_color}{p['risk']:<10}{c['RESET']}{p['mitre']:<12}"
                f"{banner_short:<26}{p['security_note']}"
            )
            if "tls" in p and not p["tls"].get("error"):
                tls = p["tls"]
                lines.append(
                    f"  {c['DIM']}  └─ TLS: {tls.get('protocol')} | Cipher: {tls.get('cipher')} | "
                    f"CN: {tls.get('subject_cn')}{c['RESET']}"
                )
            if "http_audit" in p and p["http_audit"].get("missing_security_headers"):
                missing = ", ".join(p["http_audit"]["missing_security_headers"])
                lines.append(f"  {c['DIM']}  └─ Missing HTTP Headers: {missing}{c['RESET']}")
        lines.append("")

    return "\n".join(lines)


def write_json_report(report: dict[str, Any], path: str) -> None:
    """Save the full structured scan report as JSON."""
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2)


def write_csv_report(report: dict[str, Any], path: str) -> None:
    """Save flattened per-port findings as CSV."""
    fieldnames = [
        "host",
        "hostname",
        "exposure_score",
        "exposure_rating",
        "port",
        "protocol",
        "state",
        "latency_ms",
        "service",
        "risk",
        "mitre",
        "banner",
        "missing_http_headers",
        "security_note",
    ]
    with open(path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        for host in report["hosts"]:
            for p in host["open_ports"]:
                missing_hdrs = ""
                if "http_audit" in p:
                    missing_hdrs = "; ".join(p["http_audit"].get("missing_security_headers", []))
                writer.writerow(
                    {
                        "host": host["ip"],
                        "hostname": host.get("hostname", ""),
                        "exposure_score": host["exposure_score"],
                        "exposure_rating": host["exposure_rating"],
                        "port": p["port"],
                        "protocol": p["protocol"],
                        "state": p["state"],
                        "latency_ms": p.get("latency_ms", ""),
                        "service": p["service"],
                        "risk": p["risk"],
                        "mitre": p["mitre"],
                        "banner": p.get("banner", ""),
                        "missing_http_headers": missing_hdrs,
                        "security_note": p["security_note"],
                    }
                )


def write_html_report(report: dict[str, Any], path: str) -> None:
    """Generate a self-contained interactive dark-mode cybersecurity dashboard HTML report."""
    s = report["summary"]
    sev = s["severity_counts"]
    esc = html.escape

    # Optional Baseline Drift Diff section
    diff = report.get("diff")
    diff_html = ""
    if diff:
        new_items = "".join(
            f"<li class='diff-item diff-new'><span class='badge badge-critical'>+ NEW</span> "
            f"<code>{esc(d['ip'])}:{d['port']}/tcp</code> ({esc(d['service'])}) &mdash; "
            f"<span class='badge badge-{d['risk'].lower()}'>{esc(d['risk'])}</span></li>"
            for d in diff.get("new_open_ports", [])
        )
        closed_items = "".join(
            f"<li class='diff-item diff-closed'><span class='badge badge-info'>- CLOSED</span> "
            f"<code>{esc(d['ip'])}:{d['port']}/tcp</code> ({esc(d['service'])})</li>"
            for d in diff.get("closed_ports", [])
        )
        delta_badges = "".join(
            f"<span class='delta-chip'><code>{esc(d['ip'])}</code>: "
            f"{d['baseline_score']} &rarr; {d['current_score']} "
            f"({'+' if d['score_delta'] > 0 else ''}{d['score_delta']})</span>"
            for d in diff.get("host_deltas", [])
        )
        body_diff = (
            f"<ul class='diff-list'>{new_items}{closed_items}</ul>"
            f"<div class='delta-row'>{delta_badges}</div>"
            if diff.get("has_changes")
            else "<p class='muted'>No attack surface drift detected against baseline.</p>"
        )
        diff_html = f"""
        <section class="diff-card">
          <div class="diff-header">
            <h2>Attack Surface Drift (vs Baseline)</h2>
            <span class="muted">Baseline: {esc(str(diff.get('baseline_timestamp', '')))}</span>
          </div>
          <div class="diff-body">{body_diff}</div>
        </section>
        """

    host_blocks: list[str] = []
    for host in report["hosts"]:
        rating_cls = host["exposure_rating"].lower()
        hostname_span = (
            f"<span class='hostname-pill'>{esc(host['hostname'])}</span>"
            if host.get("hostname")
            else ""
        )
        rows: list[str] = []
        for p in host["open_ports"]:
            r_cls = p["risk"].lower()
            extra_meta: list[str] = []
            if "tls" in p and not p["tls"].get("error"):
                t = p["tls"]
                extra_meta.append(
                    f"<div class='sub-meta'>TLS: <strong>{esc(str(t.get('protocol', '')))}</strong> "
                    f"&middot; Cipher: <code>{esc(str(t.get('cipher', '')))}</code></div>"
                )
            if "http_audit" in p and p["http_audit"].get("missing_security_headers"):
                missing = ", ".join(p["http_audit"]["missing_security_headers"])
                extra_meta.append(
                    f"<div class='sub-meta warn-meta'>Missing HTTP Headers: <code>{esc(missing)}</code></div>"
                )

            banner_cell = (
                f"<code>{esc(p.get('banner', ''))}</code>"
                if p.get("banner")
                else "<span class='muted'>—</span>"
            )
            rtt_val = f"{p.get('latency_ms', '—')} ms"
            search_blob = esc(
                f"{host['ip']} {host.get('hostname', '')} {p['port']} {p['service']} "
                f"{p['risk']} {p['mitre']} {p.get('banner', '')} {p['security_note']}".lower()
            )
            rows.append(
                f"<tr class='finding-row' data-risk='{esc(p['risk'])}' data-search='{search_blob}'>"
                f"<td class='mono'>{p['port']}/tcp<div class='sub-meta'>{rtt_val}</div></td>"
                f"<td>{esc(p['service'])}</td>"
                f"<td><span class='badge badge-{r_cls}'>{esc(p['risk'])}</span></td>"
                f"<td class='mono muted'>{esc(p['mitre'])}</td>"
                f"<td>{banner_cell}{''.join(extra_meta)}</td>"
                f"<td>{esc(p['security_note'])}</td>"
                f"</tr>"
            )

        table_body = (
            "".join(rows)
            if rows
            else "<tr><td colspan='6' class='muted'>No open TCP ports detected on this host.</td></tr>"
        )
        host_blocks.append(
            f"""
            <section class="host-card">
              <div class="host-header">
                <div class="host-title-group">
                  <h2>{esc(host['ip'])}</h2>
                  {hostname_span}
                  <span class="muted">{host['open_port_count']} open TCP port(s)</span>
                </div>
                <div class="score-pill badge-{rating_cls}">
                  Exposure: {esc(host['exposure_rating'])} ({host['exposure_score']}/100)
                </div>
              </div>
              <div class="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Port / RTT</th>
                      <th>Service</th>
                      <th>Risk</th>
                      <th>MITRE</th>
                      <th>Banner / TLS / Headers</th>
                      <th>Defensive Guidance</th>
                    </tr>
                  </thead>
                  <tbody>{table_body}</tbody>
                </table>
              </div>
            </section>
            """
        )

    hosts_html = "".join(host_blocks) or "<p class='muted'>No active hosts discovered.</p>"

    doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Network Security Scan Report — {esc(report['target_input'])}</title>
  <style>
    :root {{
      --bg: #070b12;
      --panel: #0f1623;
      --panel-alt: #131c2e;
      --border: #1e293b;
      --text: #e2e8f0;
      --muted: #94a3b8;
      --accent: #38bdf8;
      --critical: #ef4444;
      --high: #f97316;
      --medium: #eab308;
      --low: #22d3ee;
      --info: #10b981;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      padding: 28px 20px 64px;
      background: radial-gradient(circle at top right, #0f1c30 0%, var(--bg) 50%);
      color: var(--text);
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      line-height: 1.5;
    }}
    .container {{ max-width: 1180px; margin: 0 auto; }}
    header {{
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: flex-end;
      gap: 16px;
      border-bottom: 1px solid var(--border);
      padding-bottom: 18px;
      margin-bottom: 22px;
    }}
    .eyebrow {{
      font-size: 12px;
      letter-spacing: 0.14em;
      text-transform: uppercase;
      color: var(--accent);
      font-weight: 700;
    }}
    h1 {{ margin: 4px 0 0; font-size: 26px; font-weight: 700; }}
    .meta {{ font-size: 13px; color: var(--muted); text-align: right; }}
    .kpi-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(155px, 1fr));
      gap: 12px;
      margin-bottom: 22px;
    }}
    .kpi {{
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 15px;
    }}
    .kpi-label {{ font-size: 11px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.08em; }}
    .kpi-value {{ font-size: 26px; font-weight: 700; margin-top: 6px; }}
    .toolbar {{
      display: flex;
      flex-wrap: wrap;
      gap: 12px;
      align-items: center;
      justify-content: space-between;
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 12px 16px;
      margin-bottom: 22px;
    }}
    .filter-group {{ display: flex; flex-wrap: wrap; gap: 8px; }}
    .filter-btn {{
      background: var(--panel-alt);
      color: var(--muted);
      border: 1px solid var(--border);
      border-radius: 999px;
      padding: 5px 12px;
      font-size: 12px;
      font-weight: 600;
      cursor: pointer;
      transition: all 0.15s ease;
    }}
    .filter-btn:hover, .filter-btn.active {{
      color: #fff;
      border-color: var(--accent);
      background: rgba(56, 189, 248, 0.16);
    }}
    .search-input {{
      background: var(--bg);
      color: var(--text);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 7px 12px;
      font-size: 13px;
      min-width: 240px;
      outline: none;
    }}
    .search-input:focus {{ border-color: var(--accent); }}
    .diff-card, .host-card {{
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 12px;
      margin-bottom: 20px;
      overflow: hidden;
    }}
    .diff-header, .host-header {{
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: center;
      gap: 12px;
      padding: 14px 20px;
      border-bottom: 1px solid var(--border);
      background: rgba(56, 189, 248, 0.04);
    }}
    .diff-header h2, .host-header h2 {{
      margin: 0;
      font-size: 17px;
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    }}
    .host-title-group {{ display: flex; flex-wrap: wrap; align-items: center; gap: 10px; }}
    .hostname-pill {{
      font-size: 12px;
      color: var(--accent);
      background: rgba(56, 189, 248, 0.1);
      border: 1px solid rgba(56, 189, 248, 0.3);
      padding: 2px 8px;
      border-radius: 6px;
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    }}
    .diff-body {{ padding: 14px 20px; }}
    .diff-list {{ list-style: none; margin: 0; padding: 0; display: grid; gap: 8px; }}
    .diff-item {{ font-size: 14px; display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }}
    .delta-row {{ margin-top: 12px; display: flex; flex-wrap: wrap; gap: 8px; }}
    .delta-chip {{
      font-size: 12px;
      color: var(--muted);
      background: var(--panel-alt);
      border: 1px solid var(--border);
      padding: 4px 10px;
      border-radius: 6px;
    }}
    .table-wrap {{ overflow-x: auto; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 14px; }}
    th, td {{ padding: 12px 16px; text-align: left; border-bottom: 1px solid var(--border); vertical-align: top; }}
    th {{ font-size: 11px; text-transform: uppercase; letter-spacing: 0.07em; color: var(--muted); }}
    tr:last-child td {{ border-bottom: none; }}
    .mono, code {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 13px; }}
    code {{ background: rgba(255,255,255,0.06); padding: 2px 6px; border-radius: 4px; color: #bae6fd; }}
    .muted {{ color: var(--muted); }}
    .sub-meta {{ margin-top: 4px; font-size: 12px; color: var(--muted); }}
    .warn-meta {{ color: #fde047; }}
    .badge, .score-pill {{
      display: inline-block;
      padding: 3px 10px;
      border-radius: 999px;
      font-size: 12px;
      font-weight: 700;
      letter-spacing: 0.03em;
    }}
    .badge-critical {{ background: rgba(239,68,68,0.16); color: #fca5a5; border: 1px solid rgba(239,68,68,0.4); }}
    .badge-high {{ background: rgba(249,115,22,0.16); color: #fdba74; border: 1px solid rgba(249,115,22,0.4); }}
    .badge-medium {{ background: rgba(234,179,8,0.16); color: #fde047; border: 1px solid rgba(234,179,8,0.4); }}
    .badge-low {{ background: rgba(34,211,238,0.16); color: #67e8f9; border: 1px solid rgba(34,211,238,0.4); }}
    .badge-info, .badge-minimal {{ background: rgba(16,185,129,0.16); color: #6ee7b7; border: 1px solid rgba(16,185,129,0.4); }}
    footer {{ margin-top: 28px; font-size: 12px; color: var(--muted); text-align: center; }}
  </style>
</head>
<body>
  <div class="container">
    <header>
      <div>
        <div class="eyebrow">Authorized Lab Reconnaissance &amp; Exposure Triage</div>
        <h1>Targets: {esc(report['target_input'])}</h1>
      </div>
      <div class="meta">
        <div>Generated: {esc(report['timestamp_utc'])}</div>
        <div>Engine: NetScan v{esc(report['scanner_version'])} &middot; Duration: {report['duration_seconds']}s</div>
      </div>
    </header>

    <div class="kpi-grid">
      <div class="kpi"><div class="kpi-label">Hosts Scanned</div><div class="kpi-value">{s['hosts_scanned']}</div></div>
      <div class="kpi"><div class="kpi-label">Open TCP Ports</div><div class="kpi-value">{s['total_open_ports']}</div></div>
      <div class="kpi"><div class="kpi-label">Critical</div><div class="kpi-value" style="color:var(--critical)">{sev['Critical']}</div></div>
      <div class="kpi"><div class="kpi-label">High</div><div class="kpi-value" style="color:var(--high)">{sev['High']}</div></div>
      <div class="kpi"><div class="kpi-label">Medium</div><div class="kpi-value" style="color:var(--medium)">{sev['Medium']}</div></div>
      <div class="kpi"><div class="kpi-label">Low / Info</div><div class="kpi-value" style="color:var(--info)">{sev['Low'] + sev['Info']}</div></div>
    </div>

    {diff_html}

    <div class="toolbar">
      <div class="filter-group" id="riskFilters">
        <button class="filter-btn active" data-filter="ALL">All</button>
        <button class="filter-btn" data-filter="Critical">Critical</button>
        <button class="filter-btn" data-filter="High">High</button>
        <button class="filter-btn" data-filter="Medium">Medium</button>
        <button class="filter-btn" data-filter="Low">Low</button>
        <button class="filter-btn" data-filter="Info">Info</button>
      </div>
      <input type="search" id="searchInput" class="search-input" placeholder="Search IP, port, service, MITRE, banner..." />
    </div>

    {hosts_html}

    <footer>
      Generated by Network Security Scanner v{esc(report['scanner_version'])} (Python 3 asyncio) &middot; Strictly for authorized lab environments.
    </footer>
  </div>

  <script>
    (function () {{
      let activeRisk = "ALL";
      const buttons = document.querySelectorAll("#riskFilters .filter-btn");
      const searchBox = document.getElementById("searchInput");
      const rows = document.querySelectorAll(".finding-row");

      function applyFilters() {{
        const q = (searchBox.value || "").trim().toLowerCase();
        rows.forEach((row) => {{
          const matchesRisk = activeRisk === "ALL" || row.dataset.risk === activeRisk;
          const matchesQuery = !q || (row.dataset.search || "").includes(q);
          row.style.display = (matchesRisk && matchesQuery) ? "" : "none";
        }});
      }}

      buttons.forEach((btn) => {{
        btn.addEventListener("click", () => {{
          buttons.forEach((b) => b.classList.remove("active"));
          btn.classList.add("active");
          activeRisk = btn.dataset.filter;
          applyFilters();
        }});
      }});
      searchBox.addEventListener("input", applyFilters);
    }})();
  </script>
</body>
</html>
"""
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(doc)
