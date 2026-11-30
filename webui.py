"""Hardened local Python Web Console (portwatch v4.2) — Chrome DevTools optimized workbench with O(1) DOM selection, ARIA accessibility, interactive SVG topology map, CSP headers, SSE streaming, and SQLite history."""

from __future__ import annotations

import asyncio
import json
import secrets
import threading
import urllib.parse
import webbrowser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from . import __version__
from .diff import compute_scan_diff
from .engine import scan_targets_async
from .storage import DEFAULT_DB_PATH, ScanHistoryStore
from .targets import expand_targets, find_external_targets, parse_ports

MAX_REQUEST_BODY_BYTES = 64 * 1024  # 64 KB strict cap

CSP_HEADER = (
    "default-src 'self'; "
    "script-src 'self' 'unsafe-inline'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; "
    "connect-src 'self'; "
    "frame-ancestors 'none'; "
    "base-uri 'self'"
)

WEB_UI_HTML = r"""<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>portwatch — local tcp recon workbench</title>
  <style>
    :root {
      --bg: #121210;
      --surface: #181815;
      --surface-2: #21211d;
      --surface-hover: #282823;
      --border: #2e2e28;
      --border-strong: #404038;
      --text: #f3f1eb;
      --text-2: #bfbcb2;
      --muted: #8b887d;
      --accent: #e5a024;
      --accent-soft: rgba(229, 160, 36, 0.14);
      --accent-ink: #14120c;
      --green: #4ade80;
      --crit: #ef4444;
      --high: #f97316;
      --med: #eab308;
      --low: #38bdf8;
      --info: #4ade80;
      --code-bg: #10100e;
      --font-sans: -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", Roboto, sans-serif;
      --font-mono: ui-monospace, "JetBrains Mono", "SFMono-Regular", Menlo, Consolas, monospace;
    }
    [data-theme="light"] {
      --bg: #f6f4ee;
      --surface: #ffffff;
      --surface-2: #efece4;
      --surface-hover: #e9e5db;
      --border: #dfdace;
      --border-strong: #c6c0b2;
      --text: #1a1917;
      --text-2: #4b4942;
      --muted: #6e6a61;
      --accent: #b87308;
      --accent-soft: rgba(184, 115, 8, 0.1);
      --accent-ink: #ffffff;
      --green: #15803d;
      --crit: #dc2626;
      --high: #ea580c;
      --med: #b45309;
      --low: #0284c7;
      --info: #15803d;
      --code-bg: #f3f0e7;
    }

    * { box-sizing: border-box; }
    html, body { height: 100%; margin: 0; }
    body {
      background: var(--bg);
      color: var(--text);
      font-family: var(--font-sans);
      font-size: 13.5px;
      line-height: 1.5;
      display: flex;
      flex-direction: column;
      -webkit-font-smoothing: antialiased;
    }
    :focus-visible {
      outline: 2px solid var(--accent);
      outline-offset: 2px;
    }

    .topbar {
      display: flex; align-items: center; justify-content: space-between;
      gap: 14px; padding: 10px 18px;
      background: var(--surface); border-bottom: 1px solid var(--border);
      flex-wrap: wrap;
    }
    .brand { display: flex; align-items: center; gap: 10px; }
    .brand-mark {
      width: 26px; height: 26px; border-radius: 6px;
      background: var(--text); color: var(--bg);
      display: grid; place-items: center;
      font-family: var(--font-mono); font-weight: 800; font-size: 12.5px;
      letter-spacing: -0.04em;
    }
    .brand-meta { display: flex; flex-direction: column; line-height: 1.15; }
    .brand-name { font-family: var(--font-mono); font-weight: 700; font-size: 14px; }
    .brand-sub { font-size: 11px; color: var(--muted); }
    .env-tag {
      font-family: var(--font-mono); font-size: 11px;
      padding: 2px 7px; border-radius: 4px;
      border: 1px solid var(--border-strong); color: var(--muted);
    }
    .env-tag.live { color: var(--green); border-color: var(--green); }

    .cmd-bar {
      display: flex; align-items: center; gap: 8px;
      flex: 1; max-width: 720px; min-width: 260px;
    }
    .input-wrap {
      display: flex; align-items: center;
      background: var(--bg); border: 1px solid var(--border-strong);
      border-radius: 6px; overflow: hidden; flex: 1;
      transition: border-color 0.15s;
    }
    .input-wrap:focus-within { border-color: var(--accent); }
    .input-prefix {
      font-family: var(--font-mono); font-size: 11px; color: var(--muted);
      padding: 0 7px 0 10px; user-select: none;
    }
    .input-wrap input {
      border: 0; background: transparent; color: var(--text);
      font-family: var(--font-mono); font-size: 12.5px;
      padding: 7px 8px 7px 0; outline: none; width: 100%;
    }
    .port-wrap { max-width: 155px; }

    .btn {
      font-family: var(--font-sans); font-size: 12.5px; font-weight: 600;
      padding: 7px 12px; border-radius: 6px;
      border: 1px solid var(--border-strong);
      background: var(--surface-2); color: var(--text);
      cursor: pointer; display: inline-flex; align-items: center; gap: 6px;
      white-space: nowrap; transition: background 0.12s, border-color 0.12s;
    }
    .btn:hover:not(:disabled) { background: var(--surface-hover); }
    .btn:disabled { opacity: 0.45; cursor: not-allowed; }
    .btn-run { background: var(--accent); color: var(--accent-ink); border-color: transparent; }
    .btn-run:hover:not(:disabled) { filter: brightness(1.06); background: var(--accent); }
    .btn-stop { background: rgba(239,68,68,0.14); color: var(--crit); border-color: var(--crit); display: none; }
    .kbd {
      font-family: var(--font-mono); font-size: 10px; opacity: 0.78;
      padding: 1px 4px; border-radius: 3px; border: 1px solid currentColor;
    }
    .top-utils { display: flex; align-items: center; gap: 6px; }

    .control-strip {
      display: flex; align-items: center; justify-content: space-between;
      gap: 12px; padding: 7px 18px;
      background: var(--bg); border-bottom: 1px solid var(--border);
      flex-wrap: wrap; font-size: 12px;
    }
    .presets, .flags { display: flex; align-items: center; gap: 7px; flex-wrap: wrap; }
    .sub-label { color: var(--muted); font-size: 11.5px; }
    .preset-btn {
      font-family: var(--font-mono); font-size: 11.5px;
      background: var(--surface); border: 1px solid var(--border);
      color: var(--text-2); padding: 2px 8px; border-radius: 4px; cursor: pointer;
    }
    .preset-btn:hover { border-color: var(--accent); color: var(--text); }
    .flag-chk { display: inline-flex; align-items: center; gap: 5px; color: var(--text-2); cursor: pointer; user-select: none; }
    .flag-chk input { accent-color: var(--accent); margin: 0; }

    .cli-pill {
      display: inline-flex; align-items: center; gap: 8px;
      background: var(--code-bg); border: 1px solid var(--border);
      border-radius: 5px; padding: 3px 8px;
      font-family: var(--font-mono); font-size: 11.5px; color: var(--text-2);
      max-width: 100%; overflow: hidden;
    }
    .cli-pill code { white-space: nowrap; overflow: hidden; text-overflow: ellipsis; max-width: 340px; }
    .cli-copy {
      background: transparent; border: 0; color: var(--accent);
      font-family: var(--font-mono); font-size: 11px; font-weight: 700;
      cursor: pointer; padding: 0 2px;
    }
    .cli-copy:hover { text-decoration: underline; }

    .progress-track { height: 2px; background: var(--surface-2); width: 100%; overflow: hidden; display: none; }
    .progress-fill { height: 100%; width: 0%; background: var(--accent); will-change: width; transition: width 0.14s ease; }

    .error-bar {
      display: none; padding: 9px 18px;
      background: rgba(239, 68, 68, 0.11); border-bottom: 1px solid var(--crit);
      color: var(--crit); font-family: var(--font-mono); font-size: 12.5px;
    }

    .workbench {
      display: grid;
      grid-template-columns: minmax(0, 1.55fr) minmax(355px, 1fr);
      flex: 1; min-height: 0;
    }
    @media (max-width: 960px) {
      .workbench { grid-template-columns: 1fr; }
      .right-pane { border-left: 0 !important; border-top: 1px solid var(--border); }
    }

    .left-pane { display: flex; flex-direction: column; min-width: 0; background: var(--bg); }
    .pane-toolbar {
      display: flex; align-items: center; justify-content: space-between;
      gap: 10px; padding: 9px 18px;
      background: var(--surface); border-bottom: 1px solid var(--border); flex-wrap: wrap;
    }
    .host-tabs { display: flex; align-items: center; gap: 4px; flex-wrap: wrap; }
    .tab-btn {
      font-family: var(--font-mono); font-size: 12px;
      padding: 4px 9px; border-radius: 5px;
      border: 1px solid transparent; background: transparent;
      color: var(--muted); cursor: pointer;
    }
    .tab-btn:hover { color: var(--text); background: var(--surface-2); }
    .tab-btn.active { color: var(--text); background: var(--bg); border-color: var(--border-strong); font-weight: 600; }

    .toolbar-right { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
    .inline-metrics {
      display: flex; align-items: center; gap: 10px;
      font-family: var(--font-mono); font-size: 11.5px; color: var(--muted);
      font-variant-numeric: tabular-nums; margin-right: 4px;
    }
    .inline-metrics strong { color: var(--text); }
    .m-crit strong { color: var(--crit); }
    .m-high strong { color: var(--high); }

    .sev-select, .search-box {
      background: var(--bg); border: 1px solid var(--border-strong);
      color: var(--text); border-radius: 5px; padding: 5px 8px;
      font-size: 12px; font-family: var(--font-mono); outline: none;
    }
    .search-box { width: 175px; }
    .search-box:focus, .sev-select:focus { border-color: var(--accent); }

    .table-scroll { flex: 1; overflow: auto; }
    table { width: 100%; border-collapse: collapse; font-variant-numeric: tabular-nums; }
    th {
      position: sticky; top: 0; background: var(--surface);
      border-bottom: 1px solid var(--border); padding: 8px 14px;
      text-align: left; font-size: 11px; font-weight: 600;
      text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); z-index: 2;
      user-select: none;
    }
    th.sortable { cursor: pointer; }
    th.sortable:hover { color: var(--text); }
    td { padding: 10px 14px; border-bottom: 1px solid var(--border); vertical-align: middle; }
    tbody tr {
      cursor: pointer;
      content-visibility: auto;
      contain-intrinsic-size: 42px;
      transition: background 0.08s ease;
    }
    tbody tr:hover { background: var(--surface-hover); }
    tbody tr.selected { background: var(--surface-2); box-shadow: inset 3px 0 0 var(--accent); }
    .mono { font-family: var(--font-mono); font-size: 12.5px; }
    .muted { color: var(--muted); }
    .host-sub { font-size: 11px; color: var(--muted); display: block; }
    .note-dot {
      display: inline-block; width: 6px; height: 6px; border-radius: 50%;
      background: var(--accent); margin-left: 6px; vertical-align: middle;
    }

    .sev-dot {
      display: inline-flex; align-items: center; gap: 6px;
      font-family: var(--font-mono); font-size: 11.5px; font-weight: 600;
    }
    .sev-dot::before { content: ""; width: 7px; height: 7px; border-radius: 50%; background: currentColor; }
    .sev-critical { color: var(--crit); }
    .sev-high { color: var(--high); }
    .sev-medium { color: var(--med); }
    .sev-low { color: var(--low); }
    .sev-info { color: var(--info); }

    .banner-trunc {
      max-width: 220px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis;
      font-family: var(--font-mono); font-size: 12px; color: var(--text-2);
    }

    .empty-state { padding: 42px 24px; text-align: center; color: var(--muted); }
    .empty-state p { margin: 0 0 12px; }

    .right-pane {
      border-left: 1px solid var(--border);
      background: var(--surface);
      display: flex; flex-direction: column; min-width: 0;
    }
    .right-tabs {
      display: flex; border-bottom: 1px solid var(--border);
      padding: 0 14px; gap: 14px; overflow-x: auto;
    }
    .rtab {
      background: transparent; border: 0; border-bottom: 2px solid transparent;
      color: var(--muted); font-family: var(--font-mono); font-size: 12px;
      font-weight: 600; padding: 11px 2px; cursor: pointer; white-space: nowrap;
    }
    .rtab.active { color: var(--text); border-bottom-color: var(--accent); }

    .pane-panel { padding: 16px 18px; overflow-y: auto; flex: 1; display: none; }
    .pane-panel.active { display: block; }

    .insp-header {
      display: flex; justify-content: space-between; align-items: flex-start;
      gap: 10px; padding-bottom: 12px; border-bottom: 1px solid var(--border); margin-bottom: 14px;
    }
    .insp-title { font-family: var(--font-mono); font-size: 17px; font-weight: 700; margin: 0; }
    .insp-sub { font-size: 12px; color: var(--muted); margin-top: 2px; }

    .meter-wrap { margin-bottom: 14px; }
    .meter-top { display: flex; justify-content: space-between; font-family: var(--font-mono); font-size: 11.5px; color: var(--muted); margin-bottom: 5px; }
    .meter-track { height: 6px; background: var(--surface-2); border-radius: 3px; overflow: hidden; }
    .meter-fill { height: 100%; border-radius: 3px; transition: width 0.22s ease; }

    .kv-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 8px; margin-bottom: 14px; }
    .kv-box { background: var(--bg); border: 1px solid var(--border); border-radius: 6px; padding: 8px 10px; }
    .kv-label { font-size: 10.5px; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); }
    .kv-val { font-family: var(--font-mono); font-size: 12.5px; margin-top: 2px; font-weight: 600; word-break: break-word; }

    .section-h {
      font-size: 11px; text-transform: uppercase; letter-spacing: 0.08em;
      color: var(--muted); font-weight: 700; margin: 15px 0 7px;
    }
    .code-block {
      background: var(--code-bg); border: 1px solid var(--border); border-radius: 6px;
      padding: 9px 11px; font-family: var(--font-mono); font-size: 12px;
      color: var(--text); overflow-x: auto; white-space: pre-wrap; word-break: break-all;
    }
    .cmd-copy-row {
      display: flex; align-items: center; justify-content: space-between; gap: 8px;
      background: var(--code-bg); border: 1px solid var(--border); border-radius: 6px;
      padding: 8px 10px; font-family: var(--font-mono); font-size: 12px;
    }
    .copy-btn {
      font-family: var(--font-mono); font-size: 11px; background: var(--surface-2);
      border: 1px solid var(--border-strong); color: var(--text-2);
      padding: 3px 8px; border-radius: 4px; cursor: pointer;
    }
    .copy-btn:hover { color: var(--text); border-color: var(--accent); }

    .hdr-list, .hist-list, .diff-list { list-style: none; margin: 0; padding: 0; display: grid; gap: 6px; }
    .hdr-item {
      display: flex; align-items: center; justify-content: space-between;
      font-family: var(--font-mono); font-size: 12px; padding: 5px 9px;
      border-radius: 5px; background: var(--bg); border: 1px solid var(--border);
    }
    .hdr-ok { color: var(--green); }
    .hdr-miss { color: var(--crit); }

    .note-box {
      background: var(--bg); border-left: 3px solid var(--accent);
      padding: 9px 12px; border-radius: 0 6px 6px 0; font-size: 13px; color: var(--text-2);
    }
    .scratchpad {
      width: 100%; min-height: 68px; resize: vertical;
      background: var(--bg); color: var(--text);
      border: 1px solid var(--border-strong); border-radius: 6px;
      padding: 8px 10px; font-family: var(--font-sans); font-size: 12.5px; outline: none;
    }
    .scratchpad:focus { border-color: var(--accent); }

    .topo-wrap {
      background: var(--bg); border: 1px solid var(--border);
      border-radius: 8px; padding: 10px; overflow: auto;
    }
    .topo-node { cursor: pointer; transition: opacity 0.12s; }
    .topo-node:hover { opacity: 0.85; }

    .hist-item {
      background: var(--bg); border: 1px solid var(--border); border-radius: 6px;
      padding: 10px 12px; cursor: pointer; transition: border-color 0.12s;
    }
    .hist-item:hover { border-color: var(--accent); }
    .hist-top { display: flex; justify-content: space-between; align-items: center; font-family: var(--font-mono); font-size: 12.5px; font-weight: 600; }
    .hist-meta { font-size: 11.5px; color: var(--muted); margin-top: 3px; font-family: var(--font-mono); }

    .diff-controls { display: grid; grid-template-columns: 1fr auto; gap: 8px; margin-bottom: 14px; }
    .diff-row {
      display: flex; align-items: center; justify-content: space-between; gap: 8px;
      background: var(--bg); border: 1px solid var(--border); border-radius: 6px;
      padding: 8px 10px; font-family: var(--font-mono); font-size: 12px;
    }
    .tag-new { color: var(--crit); font-weight: 700; }
    .tag-closed { color: var(--green); font-weight: 700; }

    .console-panel { background: var(--code-bg); font-family: var(--font-mono); font-size: 12px; color: var(--text-2); }
    .log-line { margin-bottom: 5px; white-space: pre-wrap; }
    .log-ts { color: var(--muted); margin-right: 6px; }
    .log-ok { color: var(--green); }
    .log-warn { color: var(--med); }
    .log-err { color: var(--crit); }

    .footbar {
      display: flex; justify-content: space-between; align-items: center;
      padding: 7px 18px; font-family: var(--font-mono); font-size: 11px;
      color: var(--muted); background: var(--surface); border-top: 1px solid var(--border);
      flex-wrap: wrap; gap: 8px;
    }

    .toast {
      position: fixed; bottom: 18px; right: 18px;
      background: var(--surface-2); color: var(--text);
      border: 1px solid var(--border-strong); border-radius: 6px;
      padding: 8px 14px; font-family: var(--font-mono); font-size: 12px;
      opacity: 0; pointer-events: none; transform: translateY(6px);
      transition: opacity 0.16s ease, transform 0.16s ease; z-index: 50;
    }
    .toast.show { opacity: 1; transform: translateY(0); }
  </style>
</head>
<body>
  <script>
    window.__PORTWATCH_TOKEN__ = "__SESSION_TOKEN__";
    window.__PORTWATCH_ALLOW_EXTERNAL__ = __ALLOW_EXTERNAL_BOOL__;
  </script>

  <header class="topbar">
    <div class="brand">
      <div class="brand-mark" aria-hidden="true">pw</div>
      <div class="brand-meta">
        <span class="brand-name">portwatch</span>
        <span class="brand-sub">local tcp recon</span>
      </div>
      <span id="envTag" class="env-tag" aria-live="polite">checking...</span>
    </div>

    <div class="cmd-bar" role="search" aria-label="Scan target configuration">
      <div class="input-wrap">
        <span class="input-prefix">target</span>
        <input type="text" id="targetInput" aria-label="Target IP, range, or CIDR" value="192.168.56.10, 192.168.56.20" placeholder="127.0.0.1, 192.168.1.10-15, 10.0.0.0/24" />
      </div>
      <div class="input-wrap port-wrap">
        <span class="input-prefix">-p</span>
        <input type="text" id="portInput" aria-label="Ports or profile" value="common" placeholder="common | 22,80,443" />
      </div>
      <button id="scanBtn" class="btn btn-run" type="button">Run <span class="kbd">⌘↵</span></button>
      <button id="cancelBtn" class="btn btn-stop" type="button">Stop</button>
    </div>

    <div class="top-utils">
      <button id="exportJsonBtn" class="btn" type="button" disabled>JSON</button>
      <button id="exportCsvBtn" class="btn" type="button" disabled>CSV</button>
      <button id="themeBtn" class="btn" type="button" aria-label="Toggle light or dark theme">Light</button>
    </div>
  </header>

  <div class="control-strip">
    <div class="presets">
      <span class="sub-label">Quick lab targets:</span>
      <button class="preset-btn" type="button" data-t="127.0.0.1" data-p="common">localhost</button>
      <button class="preset-btn" type="button" data-t="192.168.56.10, 192.168.56.20" data-p="common">vbox-lab</button>
      <button class="preset-btn" type="button" data-t="192.168.56.10-12" data-p="web">web-tier</button>
      <button class="preset-btn" type="button" data-t="10.0.0.10" data-p="db">db-host</button>
    </div>

    <div class="flags">
      <label class="flag-chk"><input type="checkbox" id="optBanner" checked /> banners</label>
      <label class="flag-chk"><input type="checkbox" id="optHttp" checked /> headers</label>
      <label class="flag-chk"><input type="checkbox" id="optTls" checked /> tls</label>
      <div class="cli-pill" title="Equivalent CLI command">
        <code id="cliPreview">python3 scanner.py 192.168.56.10, 192.168.56.20 -p common --banner --tls</code>
        <button id="copyCliBtn" class="cli-copy" type="button">copy</button>
      </div>
    </div>
  </div>

  <div id="progressTrack" class="progress-track" role="progressbar" aria-valuemin="0" aria-valuemax="100" aria-valuenow="0">
    <div id="progressFill" class="progress-fill"></div>
  </div>
  <div id="errorBar" class="error-bar" role="alert"></div>

  <main class="workbench">
    <section class="left-pane" aria-label="Open TCP ports table">
      <div class="pane-toolbar">
        <div class="host-tabs" id="hostTabs" role="tablist" aria-label="Host filter">
          <button class="tab-btn active" role="tab" aria-selected="true" data-host="ALL">All hosts</button>
        </div>
        <div class="toolbar-right">
          <div class="inline-metrics" aria-live="polite">
            <span>open <strong id="stOpen">0</strong></span>
            <span class="m-crit">crit <strong id="stCrit">0</strong></span>
            <span class="m-high">high <strong id="stHigh">0</strong></span>
            <span id="stProg" class="muted">—</span>
          </div>
          <select id="sevSelect" class="sev-select" aria-label="Filter by risk severity">
            <option value="ALL">All risks</option>
            <option value="Critical">Critical</option>
            <option value="High">High</option>
            <option value="Medium">Medium</option>
            <option value="Low">Low</option>
            <option value="Info">Info</option>
          </select>
          <input type="text" id="searchBox" class="search-box" aria-label="Filter findings" placeholder="Filter... (/)" />
        </div>
      </div>

      <div class="table-scroll">
        <table>
          <thead>
            <tr>
              <th class="sortable" data-sort="ip" aria-sort="none">Host</th>
              <th class="sortable" data-sort="port" aria-sort="none">Port</th>
              <th class="sortable" data-sort="service" aria-sort="none">Service</th>
              <th class="sortable" data-sort="risk" aria-sort="ascending">Risk</th>
              <th class="sortable" data-sort="latency" aria-sort="none">RTT</th>
              <th>Banner</th>
            </tr>
          </thead>
          <tbody id="findingsBody">
            <tr><td colspan="6" class="empty-state"><p>Drop in a lab IP or pick a preset above to start.</p></td></tr>
          </tbody>
        </table>
      </div>
    </section>

    <aside class="right-pane" aria-label="Detail inspector and tools">
      <div class="right-tabs" role="tablist">
        <button class="rtab active" role="tab" aria-selected="true" data-rtab="inspector">Inspector</button>
        <button class="rtab" role="tab" aria-selected="false" data-rtab="topology">Topology</button>
        <button class="rtab" role="tab" aria-selected="false" data-rtab="drift">Drift</button>
        <button class="rtab" role="tab" aria-selected="false" data-rtab="history">History</button>
        <button class="rtab" role="tab" aria-selected="false" data-rtab="console">Log</button>
      </div>

      <div id="panel-inspector" class="pane-panel active" role="tabpanel">
        <p class="muted">Click any port row (or tap ↑ / ↓) to inspect captured banners, HTTP security headers, TLS details, and jot down lab notes.</p>
      </div>

      <div id="panel-topology" class="pane-panel" role="tabpanel">
        <div class="section-h" style="margin-top:0">Live Lab Topology (click any port node)</div>
        <div id="topoContainer" class="topo-wrap">
          <p class="muted">Run a scan to render the subnet exposure graph.</p>
        </div>
      </div>

      <div id="panel-drift" class="pane-panel" role="tabpanel">
        <div class="diff-controls">
          <select id="baselineSelect" class="sev-select" aria-label="Select baseline scan"></select>
          <button id="runDiffBtn" class="btn" type="button">Compare</button>
        </div>
        <div id="driftContent" class="muted">Pick a saved baseline scan to see newly exposed or closed ports.</div>
      </div>

      <div id="panel-history" class="pane-panel" role="tabpanel">
        <div class="section-h" style="margin-top:0">Saved Scans</div>
        <ul id="historyList" class="hist-list">
          <li class="muted">No saved scans yet.</li>
        </ul>
      </div>

      <div id="panel-console" class="pane-panel console-panel" role="tabpanel"></div>
    </aside>
  </main>

  <footer class="footbar">
    <span>portwatch v4.2 &middot; python asyncio + local workbench</span>
    <span>⌘/Ctrl+Enter run &middot; / search &middot; ↑/↓ navigate &middot; Esc blur</span>
    <span id="policyFoot">lab targets only (RFC1918 / loopback)</span>
  </footer>

  <div id="toast" class="toast" role="status" aria-live="polite"></div>

  <script>
    (function () {
      const SESSION_TOKEN = window.__PORTWATCH_TOKEN__ || "";
      const ALLOW_EXTERNAL = Boolean(window.__PORTWATCH_ALLOW_EXTERNAL__);
      const NOTES_STORAGE_KEY = "portwatch_analyst_notes_v1";

      let liveBackend = false;
      let latestReport = null;
      let flatFindings = [];
      let visibleFindings = [];
      let selectedKey = null;
      let activeHost = "ALL";
      let sortCol = "risk";
      let sortDir = 1;
      let activeScanId = null;
      let activeAbort = null;
      let demoHistory = [];
      let toastTimer = null;
      let searchDebounce = null;

      let analystNotes = {};
      try { analystNotes = JSON.parse(localStorage.getItem(NOTES_STORAGE_KEY) || "{}"); } catch (_) {}

      const envTag = document.getElementById("envTag");
      const policyFoot = document.getElementById("policyFoot");
      const targetInput = document.getElementById("targetInput");
      const portInput = document.getElementById("portInput");
      const cliPreview = document.getElementById("cliPreview");
      const scanBtn = document.getElementById("scanBtn");
      const cancelBtn = document.getElementById("cancelBtn");
      const exportJsonBtn = document.getElementById("exportJsonBtn");
      const exportCsvBtn = document.getElementById("exportCsvBtn");
      const themeBtn = document.getElementById("themeBtn");
      const errorBar = document.getElementById("errorBar");
      const progressTrack = document.getElementById("progressTrack");
      const progressFill = document.getElementById("progressFill");
      const hostTabs = document.getElementById("hostTabs");
      const sevSelect = document.getElementById("sevSelect");
      const searchBox = document.getElementById("searchBox");
      const findingsBody = document.getElementById("findingsBody");
      const inspectorPanel = document.getElementById("panel-inspector");
      const topoContainer = document.getElementById("topoContainer");
      const consolePanel = document.getElementById("panel-console");
      const historyList = document.getElementById("historyList");
      const baselineSelect = document.getElementById("baselineSelect");
      const driftContent = document.getElementById("driftContent");
      const toastEl = document.getElementById("toast");

      const RISK_RANK = { Critical: 0, High: 1, Medium: 2, Low: 3, Info: 4 };
      const RISK_HEX = { Critical: "#ef4444", High: "#f97316", Medium: "#eab308", Low: "#38bdf8", Info: "#4ade80" };
      const ALL_HTTP_HDRS = [
        "strict-transport-security",
        "content-security-policy",
        "x-frame-options",
        "x-content-type-options"
      ];
      const PORT_PROFILES_JS = {
        common: [21,22,23,25,53,80,110,111,135,139,143,443,445,465,587,993,995,1433,1521,3306,3389,5432,5900,6379,8000,8080,8443,8888,9200,27017],
        web: [80,443,3000,5000,8000,8008,8080,8081,8443,8888,9000],
        db: [1433,1521,3306,5432,6379,9200,27017],
        admin: [21,22,23,135,139,445,3389,5900,5985,5986]
      };

      policyFoot.textContent = ALLOW_EXTERNAL ? "external targets enabled via CLI flag" : "lab targets only (RFC1918 / loopback)";

      function showToast(msg) {
        toastEl.textContent = msg;
        toastEl.classList.add("show");
        clearTimeout(toastTimer);
        toastTimer = setTimeout(() => toastEl.classList.remove("show"), 1800);
      }

      function esc(s) {
        return String(s ?? "")
          .replace(/&/g, "&amp;").replace(/</g, "&lt;")
          .replace(/>/g, "&gt;").replace(/"/g, "&quot;");
      }

      function log(msg, cls = "") {
        const line = document.createElement("div");
        line.className = "log-line " + cls;
        const ts = new Date().toTimeString().slice(0, 8);
        line.innerHTML = `<span class="log-ts">${ts}</span>${esc(msg)}`;
        consolePanel.appendChild(line);
        consolePanel.scrollTop = consolePanel.scrollHeight;
      }

      function switchRightTab(tabName) {
        document.querySelectorAll(".rtab").forEach((x) => {
          const active = x.dataset.rtab === tabName;
          x.classList.toggle("active", active);
          x.setAttribute("aria-selected", String(active));
        });
        document.querySelectorAll(".pane-panel").forEach((p) => {
          p.classList.toggle("active", p.id === `panel-${tabName}`);
        });
      }

      function updateCliPreview() {
        const t = targetInput.value.trim() || "127.0.0.1";
        const p = portInput.value.trim() || "common";
        const flags = [];
        if (document.getElementById("optBanner").checked) flags.push("--banner");
        if (document.getElementById("optHttp").checked) flags.push("--http-audit");
        if (document.getElementById("optTls").checked) flags.push("--tls");
        cliPreview.textContent = `python3 scanner.py ${t} -p ${p}${flags.length ? " " + flags.join(" ") : ""}`;
      }

      function apiHeaders(extra = {}) {
        return { "X-NetScan-Token": SESSION_TOKEN, ...extra };
      }

      async function detectBackend() {
        if (!SESSION_TOKEN || SESSION_TOKEN === "__SESSION_TOKEN__") {
          liveBackend = false;
        } else {
          try {
            const r = await fetch("/api/health", { cache: "no-store" });
            liveBackend = r.ok;
          } catch (_) {
            liveBackend = false;
          }
        }
        if (liveBackend) {
          envTag.textContent = "local python";
          envTag.className = "env-tag live";
          log("connected to local python asyncio backend", "log-ok");
          await refreshHistory();
        } else {
          envTag.textContent = "lab preview";
          envTag.className = "env-tag";
          log("running in standalone preview — start `python3 scanner.py --ui` locally for live sockets", "log-warn");
          seedDemoHistory();
        }
      }

      function isValidIPv4(ip) {
        const parts = ip.split(".");
        if (parts.length !== 4) return false;
        return parts.every((p) => /^\d+$/.test(p) && Number(p) >= 0 && Number(p) <= 255);
      }

      function isLabIPv4(ip) {
        const [a, b] = ip.split(".").map(Number);
        return a === 127 || a === 10 || (a === 192 && b === 168) || (a === 172 && b >= 16 && b <= 31) || (a === 169 && b === 254);
      }

      function parsePortsClient(portStr) {
        const spec = (portStr || "common").trim().toLowerCase();
        if (PORT_PROFILES_JS[spec]) return new Set(PORT_PROFILES_JS[spec]);
        const set = new Set();
        for (const token of spec.split(/[,\s]+/).filter(Boolean)) {
          if (token.includes("-")) {
            const [s, e] = token.split("-").map(Number);
            if (!Number.isInteger(s) || !Number.isInteger(e) || s < 1 || e > 65535 || s > e) {
              throw new Error(`Invalid port range: '${token}' (must be 1-65535)`);
            }
            for (let p = s; p <= Math.min(e, s + 65535); p++) set.add(p);
          } else {
            const p = Number(token);
            if (!Number.isInteger(p) || p < 1 || p > 65535) {
              throw new Error(`Invalid port: '${token}' (must be 1-65535)`);
            }
            set.add(p);
          }
        }
        if (!set.size) throw new Error("No valid ports specified.");
        return set;
      }

      function parseTargetsClient(targetStr) {
        const tokens = targetStr.trim().split(/[,\s]+/).filter(Boolean);
        if (!tokens.length) throw new Error("Enter at least one IP, IP range, or CIDR subnet.");
        const resolved = [];
        for (const tok of tokens) {
          if (tok.toLowerCase() === "localhost") { resolved.push("127.0.0.1"); continue; }
          if (tok.includes("/")) {
            const [base, maskStr] = tok.split("/");
            const mask = Number(maskStr);
            if (!isValidIPv4(base) || !Number.isInteger(mask) || mask < 16 || mask > 32) {
              throw new Error(`Invalid CIDR target: '${tok}' (use IPv4 /16 to /32)`);
            }
            const octs = base.split(".").map(Number);
            const prefix = `${octs[0]}.${octs[1]}.${octs[2]}`;
            if (mask === 32) resolved.push(base);
            else resolved.push(`${prefix}.10`, `${prefix}.20`);
            continue;
          }
          if (tok.includes("-") && tok.split("-")[0].split(".").length === 4) {
            const [left, right] = tok.split("-");
            if (!isValidIPv4(left)) throw new Error(`Invalid IP range start: '${tok}'`);
            const octs = left.split(".").map(Number);
            const endOct = right.includes(".") ? Number(right.split(".")[3]) : Number(right);
            if (!Number.isInteger(endOct) || endOct < octs[3] || endOct > 255) {
              throw new Error(`Invalid IP range: '${tok}'`);
            }
            const limit = Math.min(endOct, octs[3] + 10);
            for (let i = octs[3]; i <= limit; i++) resolved.push(`${octs[0]}.${octs[1]}.${octs[2]}.${i}`);
            continue;
          }
          if (isValidIPv4(tok)) { resolved.push(tok); continue; }
          throw new Error(`Invalid target '${tok}'. Try an IPv4 address (192.168.1.10), range (192.168.1.10-15), or CIDR (192.168.1.0/24).`);
        }
        const unique = Array.from(new Set(resolved));
        const external = unique.filter((ip) => !isLabIPv4(ip));
        if (external.length && !ALLOW_EXTERNAL) {
          throw new Error(`Blocked non-lab IP(s): ${external.slice(0, 5).join(", ")}. Only RFC1918/loopback targets are allowed unless launched with --allow-external.`);
        }
        return unique;
      }

      function seedDemoHistory() {
        const baseline = {
          scan_id: 1, scanner_version: "4.0.0",
          target_input: "192.168.56.10, 192.168.56.20",
          timestamp_utc: "2026-11-29T08:00:00+00:00", duration_seconds: 0.72,
          summary: { targets_expanded: 2, hosts_scanned: 2, ports_per_host: 30, total_open_ports: 6, severity_counts: { Critical: 2, High: 1, Medium: 2, Low: 0, Info: 1 } },
          hosts: [
            {
              ip: "192.168.56.10", hostname: "lab-web-10.local", open_port_count: 3, exposure_score: 17, exposure_rating: "Medium",
              open_ports: [
                { port: 22, protocol: "tcp", state: "open", latency_ms: 1.2, service: "ssh", risk: "Medium", mitre: "T1021.004", banner: "SSH-2.0-OpenSSH_8.9p1", security_note: "Enforce key auth." },
                { port: 80, protocol: "tcp", state: "open", latency_ms: 0.9, service: "http", risk: "Medium", mitre: "T1190", banner: "HTTP/1.1 301 Moved", security_note: "Redirect to HTTPS." },
                { port: 443, protocol: "tcp", state: "open", latency_ms: 1.1, service: "https", risk: "Info", mitre: "T1190", banner: "", security_note: "TLS 1.3 active." }
              ]
            },
            {
              ip: "192.168.56.20", hostname: "lab-db-20.local", open_port_count: 3, exposure_score: 65, exposure_rating: "Critical",
              open_ports: [
                { port: 23, protocol: "tcp", state: "open", latency_ms: 1.5, service: "telnet", risk: "Critical", mitre: "T1040", banner: "Ubuntu login:", security_note: "Disable Telnet immediately." },
                { port: 445, protocol: "tcp", state: "open", latency_ms: 1.4, service: "microsoft-ds", risk: "Critical", mitre: "T1021.002", banner: "", security_note: "Restrict SMB." },
                { port: 3306, protocol: "tcp", state: "open", latency_ms: 1.8, service: "mysql", risk: "High", mitre: "T1190", banner: "8.0.36-0ubuntu0", security_note: "Bind MySQL locally." }
              ]
            }
          ]
        };
        demoHistory = [baseline];
        renderHistoryList(demoHistory.map((r) => ({
          id: r.scan_id, timestamp_utc: r.timestamp_utc, target_input: r.target_input,
          hosts_scanned: r.summary.hosts_scanned, total_open_ports: r.summary.total_open_ports,
          critical_count: r.summary.severity_counts.Critical, high_count: r.summary.severity_counts.High
        })));
      }

      function buildDemoReport(targetStr, portStr) {
        const ips = parseTargetsClient(targetStr);
        const portSet = parsePortsClient(portStr);
        const weights = { Critical: 25, High: 15, Medium: 8, Low: 3, Info: 1 };

        const hosts = ips.map((ip) => {
          const lastOctet = Number(ip.split(".")[3]);
          let hostname = `lab-host-${lastOctet}.local`;
          let candidates = [];

          if (ip === "127.0.0.1") {
            hostname = "localhost";
            candidates = [
              { port: 22, service: "ssh", latency_ms: 0.4, risk: "Medium", mitre: "T1021.004", banner: "SSH-2.0-OpenSSH_9.6p1", security_note: "SSH listening on loopback; enforce key-only auth." },
              { port: 8000, service: "http-alt", latency_ms: 0.5, risk: "Medium", mitre: "T1190", banner: "HTTP/1.1 200 OK | Server: SimpleHTTP/0.6 Python/3.12", http_audit: { present_security_headers: [], missing_security_headers: [...ALL_HTTP_HDRS] }, security_note: "Local Python dev server detected; avoid binding to 0.0.0.0." }
            ];
          } else if (lastOctet % 2 === 0 && lastOctet % 4 !== 0) {
            hostname = `lab-web-${lastOctet}.local`;
            candidates = [
              { port: 22, service: "ssh", latency_ms: 1.1, risk: "Medium", mitre: "T1021.004", banner: "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6", security_note: "SSH exposed; enforce key-based auth and rate limits." },
              { port: 80, service: "http", latency_ms: 0.8, risk: "Medium", mitre: "T1190", banner: "HTTP/1.1 200 OK | Server: nginx/1.24.0", http_audit: { present_security_headers: ["x-content-type-options"], missing_security_headers: ["strict-transport-security", "content-security-policy", "x-frame-options"] }, security_note: "Plaintext HTTP open; redirect to HTTPS and add security headers." },
              { port: 443, service: "https", latency_ms: 1.3, risk: "Info", mitre: "T1190", banner: "", tls: { verified: true, protocol: "TLSv1.3", cipher: "TLS_AES_256_GCM_SHA384", subject_cn: hostname, issuer_cn: "Lab Internal CA", days_until_expiry: 312, sha256_fingerprint: "9f86d081884c7d659a2feaa0c55ad015..." }, security_note: "Verified TLS 1.3 with AEAD cipher negotiated." },
              { port: 8080, service: "http-proxy", latency_ms: 1.9, risk: "Medium", mitre: "T1190", banner: "HTTP/1.1 200 OK | Server: Werkzeug/3.0.1 Python/3.12", http_audit: { present_security_headers: [], missing_security_headers: [...ALL_HTTP_HDRS] }, security_note: "Dev server exposed on 8080; put behind reverse proxy." }
            ];
          } else {
            hostname = `lab-db-${lastOctet}.local`;
            candidates = [
              { port: 21, service: "ftp", latency_ms: 1.6, risk: "High", mitre: "T1040 / T1078", banner: "220 (vsFTPd 3.0.5)", security_note: "Cleartext FTP service; migrate transfers to SFTP." },
              { port: 22, service: "ssh", latency_ms: 1.0, risk: "Medium", mitre: "T1021.004", banner: "SSH-2.0-OpenSSH_8.9p1", security_note: "SSH exposed; enforce key-based auth and disable root login." },
              { port: 445, service: "microsoft-ds", latency_ms: 1.4, risk: "Critical", mitre: "T1021.002", banner: "", security_note: "SMB reachable on lab subnet; enforce SMB signing and segment VLANs." },
              { port: 3306, service: "mysql", latency_ms: 1.7, risk: "High", mitre: "T1190", banner: "8.0.36-0ubuntu0.22.04.1", security_note: "MySQL listening on network interface; bind locally." },
              { port: 6379, service: "redis", latency_ms: 0.7, risk: "Critical", mitre: "T1190", banner: "+PONG", security_note: "Redis answered PING without authentication; enable ACLs and bind locally." }
            ];
          }

          const openPorts = candidates.filter((c) => portSet.has(c.port)).map((c) => ({ protocol: "tcp", state: "open", ...c }));
          const score = Math.min(100, openPorts.reduce((acc, p) => acc + (weights[p.risk] || 1), 0));
          const rating = score >= 50 ? "Critical" : score >= 25 ? "High" : score >= 10 ? "Medium" : score > 0 ? "Low" : "Minimal";
          return { ip, hostname, open_port_count: openPorts.length, exposure_score: score, exposure_rating: rating, open_ports: openPorts };
        });

        const sev = { Critical: 0, High: 0, Medium: 0, Low: 0, Info: 0 };
        let openTotal = 0;
        hosts.forEach((h) => h.open_ports.forEach((p) => { openTotal++; sev[p.risk]++; }));
        return {
          scan_id: demoHistory.length + 1,
          scanner_version: "4.0.0",
          target_input: targetStr,
          timestamp_utc: new Date().toISOString(),
          duration_seconds: 0.42,
          summary: { targets_expanded: ips.length, hosts_scanned: hosts.length, ports_per_host: portSet.size, total_open_ports: openTotal, severity_counts: sev },
          hosts
        };
      }

      function renderTopology(report) {
        if (!report || !report.hosts || !report.hosts.length) {
          topoContainer.innerHTML = `<p class="muted">No active hosts to map.</p>`;
          return;
        }
        const hostGap = 110;
        const height = Math.max(210, report.hosts.length * hostGap + 40);
        const width = 340;
        const scannerY = height / 2;
        const parts = [];

        // Scanner origin node
        parts.push(`<rect x="10" y="${scannerY - 18}" width="76" height="36" rx="6" fill="var(--surface-2)" stroke="var(--accent)" stroke-width="1.5"/>`);
        parts.push(`<text x="48" y="${scannerY + 4}" text-anchor="middle" fill="var(--text)" font-family="var(--font-mono)" font-size="11" font-weight="700">portwatch</text>`);

        report.hosts.forEach((h, hi) => {
          const hy = 52 + hi * hostGap;
          const hColor = h.exposure_score >= 50 ? "#ef4444" : h.exposure_score >= 25 ? "#f97316" : "#4ade80";
          // Edge scanner -> host
          parts.push(`<path d="M 86 ${scannerY} C 110 ${scannerY}, 106 ${hy}, 126 ${hy}" fill="none" stroke="var(--border-strong)" stroke-width="1.4"/>`);
          // Host box
          parts.push(`<rect x="126" y="${hy - 20}" width="106" height="40" rx="6" fill="var(--surface)" stroke="${hColor}" stroke-width="1.5"/>`);
          parts.push(`<text x="179" y="${hy - 3}" text-anchor="middle" fill="var(--text)" font-family="var(--font-mono)" font-size="10.5" font-weight="700">${esc(h.ip)}</text>`);
          parts.push(`<text x="179" y="${hy + 12}" text-anchor="middle" fill="var(--muted)" font-family="var(--font-mono)" font-size="9.5">${h.open_port_count} open · ${h.exposure_score}/100</text>`);

          const ports = h.open_ports.slice(0, 5);
          const span = Math.max(1, ports.length - 1);
          ports.forEach((p, pi) => {
            const py = hy - (span * 11) + pi * 22;
            const pColor = RISK_HEX[p.risk] || "#4ade80";
            const key = `${h.ip}:${p.port}`;
            parts.push(`<line x1="232" y1="${hy}" x2="258" y2="${py}" stroke="var(--border-strong)" stroke-width="1"/>`);
            parts.push(`<g class="topo-node" data-key="${esc(key)}" tabindex="0" role="button" aria-label="Inspect ${esc(key)} ${esc(p.service)}">
              <rect x="258" y="${py - 9}" width="72" height="18" rx="4" fill="var(--surface-2)" stroke="${pColor}" stroke-width="1.2"/>
              <text x="294" y="${py + 3.5}" text-anchor="middle" fill="var(--text)" font-family="var(--font-mono)" font-size="9.5">${p.port}/${esc(p.service.slice(0, 6))}</text>
            </g>`);
          });
        });

        topoContainer.innerHTML = `<svg viewBox="0 0 ${width} ${height}" width="100%" height="${height}" role="img" aria-label="Subnet exposure topology">${parts.join("")}</svg>`;
        topoContainer.querySelectorAll(".topo-node").forEach((node) => {
          const openNode = () => {
            selectRow(node.dataset.key);
            switchRightTab("inspector");
          };
          node.addEventListener("click", openNode);
          node.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); openNode(); } });
        });
      }

      function computeClientDiff(baseline, current) {
        const bHosts = Object.fromEntries((baseline.hosts || []).map((h) => [h.ip, h]));
        const cHosts = Object.fromEntries((current.hosts || []).map((h) => [h.ip, h]));
        const ips = Array.from(new Set([...Object.keys(bHosts), ...Object.keys(cHosts)])).sort();
        const newOpen = [], closed = [], deltas = [];
        ips.forEach((ip) => {
          const bp = Object.fromEntries((bHosts[ip]?.open_ports || []).map((p) => [p.port, p]));
          const cp = Object.fromEntries((cHosts[ip]?.open_ports || []).map((p) => [p.port, p]));
          Object.keys(cp).forEach((k) => { if (!bp[k]) newOpen.push({ ip, port: cp[k].port, service: cp[k].service, risk: cp[k].risk }); });
          Object.keys(bp).forEach((k) => { if (!cp[k]) closed.push({ ip, port: bp[k].port, service: bp[k].service, risk: bp[k].risk }); });
          const bs = bHosts[ip]?.exposure_score || 0, cs = cHosts[ip]?.exposure_score || 0;
          if (bs !== cs || Object.keys(bp).length !== Object.keys(cp).length) {
            deltas.push({ ip, baseline_score: bs, current_score: cs, score_delta: cs - bs });
          }
        });
        return {
          baseline_timestamp: baseline.timestamp_utc,
          new_open_ports: newOpen, closed_ports: closed, host_deltas: deltas,
          has_changes: Boolean(newOpen.length || closed.length || deltas.length)
        };
      }

      function renderDiff(diff) {
        if (!diff.has_changes) {
          driftContent.innerHTML = `<div class="note-box">No attack surface drift vs baseline (${esc(diff.baseline_timestamp.slice(0, 19).replace("T", " "))}).</div>`;
          return;
        }
        const newRows = diff.new_open_ports.map((d) =>
          `<li class="diff-row"><span><span class="tag-new">+ NEW</span> ${esc(d.ip)}:${d.port}/tcp (${esc(d.service)})</span><span class="sev-dot sev-${d.risk.toLowerCase()}">${esc(d.risk)}</span></li>`
        ).join("");
        const closedRows = diff.closed_ports.map((d) =>
          `<li class="diff-row"><span><span class="tag-closed">- CLOSED</span> ${esc(d.ip)}:${d.port}/tcp (${esc(d.service)})</span><span class="muted">closed</span></li>`
        ).join("");
        const deltaRows = diff.host_deltas.map((d) =>
          `<li class="diff-row"><span>${esc(d.ip)}</span><span>${d.baseline_score} &rarr; ${d.current_score} (${d.score_delta > 0 ? "+" : ""}${d.score_delta})</span></li>`
        ).join("");
        driftContent.innerHTML = `
          <div class="muted mono" style="font-size:11.5px;margin-bottom:10px">Baseline: ${esc(diff.baseline_timestamp.slice(0, 19).replace("T", " "))}</div>
          ${newRows ? `<div class="section-h">Newly Exposed</div><ul class="diff-list">${newRows}</ul>` : ""}
          ${closedRows ? `<div class="section-h">Closed Since Baseline</div><ul class="diff-list">${closedRows}</ul>` : ""}
          ${deltaRows ? `<div class="section-h">Host Score Deltas</div><ul class="diff-list">${deltaRows}</ul>` : ""}
        `;
      }

      function renderHistoryList(items) {
        if (!items.length) {
          historyList.innerHTML = `<li class="muted">No saved scans yet.</li>`;
          baselineSelect.innerHTML = `<option value="">No baseline saved</option>`;
          return;
        }
        historyList.innerHTML = items.map((s) => `
          <li class="hist-item" data-id="${s.id}">
            <div class="hist-top"><span>#${s.id} &middot; ${esc(s.target_input)}</span><span>${s.total_open_ports} open</span></div>
            <div class="hist-meta">${esc(s.timestamp_utc.slice(0, 19).replace("T", " "))} &middot; crit:${s.critical_count} high:${s.high_count}</div>
          </li>
        `).join("");
        baselineSelect.innerHTML = items.map((s) =>
          `<option value="${s.id}">#${s.id} — ${esc(s.target_input)} (${s.timestamp_utc.slice(0, 16).replace("T", " ")})</option>`
        ).join("");
        historyList.querySelectorAll(".hist-item").forEach((el) => {
          el.addEventListener("click", () => loadScanById(Number(el.dataset.id)));
        });
      }

      async function refreshHistory() {
        if (!liveBackend) return;
        const r = await fetch("/api/history", { headers: apiHeaders() });
        if (r.ok) renderHistoryList((await r.json()).scans || []);
      }

      async function loadScanById(id) {
        if (liveBackend) {
          const r = await fetch(`/api/history/${id}`, { headers: apiHeaders() });
          if (r.ok) { ingestReport(await r.json()); showToast(`Loaded scan #${id}`); }
        } else {
          const found = demoHistory.find((x) => x.scan_id === id);
          if (found) { ingestReport(found); showToast(`Loaded scan #${id}`); }
        }
      }

      async function runDiff() {
        const baseId = Number(baselineSelect.value);
        if (!baseId || !latestReport) return;
        if (liveBackend && latestReport.scan_id) {
          const r = await fetch(`/api/diff?baseline=${baseId}&current=${latestReport.scan_id}`, { headers: apiHeaders() });
          if (r.ok) renderDiff(await r.json());
        } else {
          const base = demoHistory.find((x) => x.scan_id === baseId);
          if (base) renderDiff(computeClientDiff(base, latestReport));
        }
      }

      function renderSummary(report) {
        const s = report.summary;
        const sev = s.severity_counts;
        document.getElementById("stOpen").textContent = s.total_open_ports;
        document.getElementById("stCrit").textContent = sev.Critical;
        document.getElementById("stHigh").textContent = sev.High;
        document.getElementById("stProg").textContent = report.cancelled ? "stopped" : `${report.duration_seconds}s`;
      }

      function renderHostTabs(report) {
        activeHost = "ALL";
        const btns = [`<button class="tab-btn active" role="tab" aria-selected="true" data-host="ALL">All (${report.hosts.length})</button>`];
        report.hosts.forEach((h) => {
          btns.push(`<button class="tab-btn" role="tab" aria-selected="false" data-host="${esc(h.ip)}">${esc(h.ip)} (${h.open_port_count})</button>`);
        });
        hostTabs.innerHTML = btns.join("");
        hostTabs.querySelectorAll(".tab-btn").forEach((b) => {
          b.addEventListener("click", () => {
            hostTabs.querySelectorAll(".tab-btn").forEach((x) => {
              x.classList.remove("active");
              x.setAttribute("aria-selected", "false");
            });
            b.classList.add("active");
            b.setAttribute("aria-selected", "true");
            activeHost = b.dataset.host;
            renderTable();
          });
        });
      }

      function sortFindings(list) {
        return [...list].sort((a, b) => {
          if (sortCol === "port") return (a.port - b.port) * sortDir;
          if (sortCol === "latency") return ((a.latency_ms || 0) - (b.latency_ms || 0)) * sortDir;
          if (sortCol === "risk") return ((RISK_RANK[a.risk] ?? 9) - (RISK_RANK[b.risk] ?? 9)) * sortDir || (a.port - b.port);
          if (sortCol === "ip") return a.ip.localeCompare(b.ip) * sortDir || (a.port - b.port);
          if (sortCol === "service") return a.service.localeCompare(b.service) * sortDir;
          return 0;
        });
      }

      // O(1) row selection — avoids full tbody teardown/reflow on click or arrow key
      function selectRow(key) {
        if (!key) return;
        const prev = findingsBody.querySelector("tr.selected");
        if (prev) prev.classList.remove("selected");
        selectedKey = key;
        const next = findingsBody.querySelector(`tr[data-key="${CSS.escape(key)}"]`);
        if (next) {
          next.classList.add("selected");
          next.scrollIntoView({ block: "nearest" });
        }
        const cur = visibleFindings.find((f) => f._key === selectedKey) || flatFindings.find((f) => f._key === selectedKey);
        if (cur) renderInspector(cur);
      }

      function renderTable() {
        performance.mark("portwatch:renderStart");
        const sevFilter = sevSelect.value;
        const q = (searchBox.value || "").trim().toLowerCase();
        const filtered = flatFindings.filter((item) => {
          if (activeHost !== "ALL" && item.ip !== activeHost) return false;
          if (sevFilter !== "ALL" && item.risk !== sevFilter) return false;
          if (q && !item._search.includes(q)) return false;
          return true;
        });
        visibleFindings = sortFindings(filtered);

        if (!visibleFindings.length) {
          findingsBody.innerHTML = `<tr><td colspan="6" class="empty-state"><p>No open ports match the current filter.</p><button class="btn" id="resetFilterBtn" type="button">Reset filters</button></td></tr>`;
          const rb = document.getElementById("resetFilterBtn");
          if (rb) rb.addEventListener("click", () => { sevSelect.value = "ALL"; searchBox.value = ""; activeHost = "ALL"; renderTable(); });
          return;
        }
        if (!visibleFindings.some((f) => f._key === selectedKey)) {
          selectedKey = visibleFindings[0]._key;
        }
        findingsBody.innerHTML = visibleFindings.map((f) => {
          const sel = f._key === selectedKey ? "selected" : "";
          const hostSub = f.hostname ? `<span class="host-sub">${esc(f.hostname)}</span>` : "";
          const hasNote = analystNotes[f._key] ? `<span class="note-dot" title="Has analyst note"></span>` : "";
          return `<tr class="${sel}" data-key="${esc(f._key)}">
            <td class="mono">${esc(f.ip)}${hostSub}</td>
            <td class="mono">${f.port}/tcp${hasNote}</td>
            <td>${esc(f.service)}</td>
            <td><span class="sev-dot sev-${f.risk.toLowerCase()}">${esc(f.risk)}</span></td>
            <td class="mono muted">${f.latency_ms ?? "—"} ms</td>
            <td><div class="banner-trunc">${f.banner ? esc(f.banner) : '<span class="muted">—</span>'}</div></td>
          </tr>`;
        }).join("");

        const cur = visibleFindings.find((f) => f._key === selectedKey);
        if (cur) renderInspector(cur);

        performance.mark("portwatch:renderEnd");
        try { performance.measure("portwatch:render", "portwatch:renderStart", "portwatch:renderEnd"); } catch (_) {}
      }

      // Event delegation on tbody (single listener instead of N per-row listeners)
      findingsBody.addEventListener("click", (e) => {
        const row = e.target.closest("tr[data-key]");
        if (row) selectRow(row.dataset.key);
      });

      function renderInspector(f) {
        const verifyCmd = `nc -vz ${f.ip} ${f.port} && nmap -sV -p ${f.port} ${f.ip}`;
        const meterColor = f.exposure_score >= 50 ? "var(--crit)" : f.exposure_score >= 25 ? "var(--high)" : f.exposure_score >= 10 ? "var(--med)" : "var(--green)";
        let extraBlocks = "";

        if (f.banner) {
          extraBlocks += `<div class="section-h">Captured Banner</div><div class="code-block">${esc(f.banner)}</div>`;
        }
        if (f.tls && !f.tls.error) {
          const vLabel = f.tls.verified ? "verified" : "self-signed / unverified";
          const expLabel = f.tls.days_until_expiry != null ? `${f.tls.days_until_expiry}d left` : "n/a";
          extraBlocks += `
            <div class="section-h">TLS Certificate</div>
            <div class="kv-grid">
              <div class="kv-box"><div class="kv-label">Protocol</div><div class="kv-val">${esc(f.tls.protocol)} (${vLabel})</div></div>
              <div class="kv-box"><div class="kv-label">Expiry</div><div class="kv-val">${esc(expLabel)}</div></div>
              <div class="kv-box"><div class="kv-label">Subject CN</div><div class="kv-val">${esc(f.tls.subject_cn || "—")}</div></div>
              <div class="kv-box"><div class="kv-label">Issuer</div><div class="kv-val">${esc(f.tls.issuer_cn || "—")}</div></div>
            </div>
            <div class="code-block">Cipher: ${esc(f.tls.cipher)}\nSHA-256: ${esc(f.tls.sha256_fingerprint || "—")}</div>
          `;
        }
        if (f.http_audit) {
          const present = new Set(f.http_audit.present_security_headers || []);
          const items = ALL_HTTP_HDRS.map((h) => {
            const ok = present.has(h);
            return `<li class="hdr-item"><span>${esc(h)}</span><span class="${ok ? "hdr-ok" : "hdr-miss"}">${ok ? "✓ present" : "✗ missing"}</span></li>`;
          }).join("");
          extraBlocks += `<div class="section-h">HTTP Security Headers</div><ul class="hdr-list">${items}</ul>`;
        }

        const savedNote = analystNotes[f._key] || "";
        inspectorPanel.innerHTML = `
          <div class="insp-header">
            <div>
              <h2 class="insp-title">${esc(f.ip)}:${f.port}/tcp</h2>
              <div class="insp-sub">${esc(f.hostname || "no PTR record")}</div>
            </div>
            <span class="sev-dot sev-${f.risk.toLowerCase()}">${esc(f.risk)}</span>
          </div>

          <div class="meter-wrap">
            <div class="meter-top"><span>Host exposure</span><span>${f.exposure_score} / 100 (${esc(f.exposure_rating)})</span></div>
            <div class="meter-track"><div class="meter-fill" style="width:${f.exposure_score}%;background:${meterColor}"></div></div>
          </div>

          <div class="kv-grid">
            <div class="kv-box"><div class="kv-label">Service</div><div class="kv-val">${esc(f.service)}</div></div>
            <div class="kv-box"><div class="kv-label">MITRE ATT&amp;CK</div><div class="kv-val">${esc(f.mitre)}</div></div>
            <div class="kv-box"><div class="kv-label">Latency</div><div class="kv-val">${f.latency_ms ?? "—"} ms</div></div>
            <div class="kv-box"><div class="kv-label">State</div><div class="kv-val">open (SYN-ACK)</div></div>
          </div>

          <div class="section-h">Hardening Guidance</div>
          <div class="note-box">${esc(f.security_note)}</div>

          ${extraBlocks}

          <div class="section-h">Verify Manually</div>
          <div class="cmd-copy-row">
            <span style="overflow-x:auto">${esc(verifyCmd)}</span>
            <button class="copy-btn" id="copyCmdBtn" type="button">copy</button>
          </div>

          <div class="section-h">Analyst Scratchpad (saved locally)</div>
          <textarea id="noteInput" class="scratchpad" aria-label="Analyst scratchpad" placeholder="Jot down verification notes, ticket IDs, or remediation steps for ${esc(f.ip)}:${f.port}...">${esc(savedNote)}</textarea>
        `;

        const copyBtn = document.getElementById("copyCmdBtn");
        if (copyBtn) {
          copyBtn.addEventListener("click", () => {
            navigator.clipboard?.writeText(verifyCmd);
            showToast("Copied verification command");
          });
        }
        const noteInput = document.getElementById("noteInput");
        if (noteInput) {
          noteInput.addEventListener("change", () => {
            const val = noteInput.value.trim();
            if (val) analystNotes[f._key] = val;
            else delete analystNotes[f._key];
            try { localStorage.setItem(NOTES_STORAGE_KEY, JSON.stringify(analystNotes)); } catch (_) {}
            showToast("Saved analyst note");
            renderTable();
          });
        }
      }

      function ingestReport(report) {
        latestReport = report;
        exportJsonBtn.disabled = false;
        exportCsvBtn.disabled = false;
        flatFindings = [];
        (report.hosts || []).forEach((h) => {
          (h.open_ports || []).forEach((p) => {
            flatFindings.push({
              ...p,
              ip: h.ip, hostname: h.hostname || "",
              exposure_score: h.exposure_score, exposure_rating: h.exposure_rating,
              _key: `${h.ip}:${p.port}`,
              _search: `${h.ip} ${h.hostname || ""} ${p.port} ${p.service} ${p.risk} ${p.mitre} ${p.banner || ""} ${p.security_note}`.toLowerCase()
            });
          });
        });
        renderSummary(report);
        renderHostTabs(report);
        renderTopology(report);
        renderTable();
      }

      function setScanningState(isScanning) {
        scanBtn.disabled = isScanning;
        cancelBtn.style.display = isScanning ? "inline-flex" : "none";
        progressTrack.style.display = isScanning ? "block" : "none";
        if (!isScanning) {
          progressFill.style.width = "0%";
          progressTrack.setAttribute("aria-valuenow", "0");
        }
      }

      async function cancelActiveScan() {
        if (activeAbort) activeAbort.abort();
        if (liveBackend && activeScanId) {
          try {
            await fetch("/api/scan/cancel", {
              method: "POST",
              headers: apiHeaders({ "Content-Type": "application/json" }),
              body: JSON.stringify({ scan_id: activeScanId })
            });
          } catch (_) {}
        }
        log("scan stopped by user", "log-warn");
        showToast("Scan cancelled");
      }

      async function runScan() {
        errorBar.style.display = "none";
        const target = targetInput.value.trim();
        const ports = portInput.value.trim() || "common";
        if (!target) {
          errorBar.textContent = "Enter at least one IP, IP range, or CIDR subnet.";
          errorBar.style.display = "block";
          return;
        }

        setScanningState(true);
        activeAbort = new AbortController();
        activeScanId = null;
        flatFindings = [];
        findingsBody.innerHTML = `<tr><td colspan="6" class="empty-state"><p>Probing ${esc(target)}...</p></td></tr>`;
        log(`scan start -> target="${target}" ports="${ports}"`);

        try {
          if (liveBackend) {
            const resp = await fetch("/api/scan/stream", {
              method: "POST",
              headers: apiHeaders({ "Content-Type": "application/json" }),
              signal: activeAbort.signal,
              body: JSON.stringify({
                targets: target, ports,
                banner: document.getElementById("optBanner").checked,
                http_audit: document.getElementById("optHttp").checked,
                tls: document.getElementById("optTls").checked
              })
            });
            if (!resp.ok) {
              const errData = await resp.json().catch(() => ({ error: "Scan failed" }));
              throw new Error(errData.error || `HTTP ${resp.status}`);
            }

            const reader = resp.body.getReader();
            const decoder = new TextDecoder();
            let buf = "";
            while (true) {
              const { value, done } = await reader.read();
              if (done) break;
              buf += decoder.decode(value, { stream: true });
              const chunks = buf.split("\n\n");
              buf = chunks.pop() || "";
              for (const chunk of chunks) {
                let evt = "message", dataStr = "";
                chunk.split("\n").forEach((line) => {
                  if (line.startsWith("event:")) evt = line.slice(6).trim();
                  if (line.startsWith("data:")) dataStr += line.slice(5).trim();
                });
                if (!dataStr) continue;
                const payload = JSON.parse(dataStr);
                if (evt === "started") activeScanId = payload.scan_id;
                else if (evt === "progress") {
                  const pct = Math.round((payload.completed / Math.max(1, payload.total)) * 100);
                  progressFill.style.width = `${pct}%`;
                  progressTrack.setAttribute("aria-valuenow", String(pct));
                  document.getElementById("stProg").textContent = `${pct}%`;
                } else if (evt === "port_open") {
                  log(`open ${payload.ip}:${payload.finding.port}/tcp (${payload.finding.service}, ${payload.finding.risk})`, "log-ok");
                } else if (evt === "done" || evt === "cancelled") {
                  ingestReport(payload.report);
                  log(`${evt} in ${payload.report.duration_seconds}s (${payload.report.summary.total_open_ports} open)`, evt === "done" ? "log-ok" : "log-warn");
                  await refreshHistory();
                }
              }
            }
          } else {
            const report = buildDemoReport(target, ports);
            for (let pct = 25; pct <= 100; pct += 25) {
              if (activeAbort.signal.aborted) { report.cancelled = true; break; }
              progressFill.style.width = `${pct}%`;
              progressTrack.setAttribute("aria-valuenow", String(pct));
              document.getElementById("stProg").textContent = `${pct}%`;
              await new Promise((r) => setTimeout(r, 55));
            }
            demoHistory.unshift(report);
            renderHistoryList(demoHistory.map((r) => ({
              id: r.scan_id, timestamp_utc: r.timestamp_utc, target_input: r.target_input,
              hosts_scanned: r.summary.hosts_scanned, total_open_ports: r.summary.total_open_ports,
              critical_count: r.summary.severity_counts.Critical, high_count: r.summary.severity_counts.High
            })));
            ingestReport(report);
            if (demoHistory.length >= 2) {
              baselineSelect.value = "1";
              renderDiff(computeClientDiff(demoHistory[demoHistory.length - 1], report));
            }
            log(`preview scan #${report.scan_id} finished (${report.summary.total_open_ports} open)`, "log-ok");
          }
        } catch (err) {
          if (err.name !== "AbortError") {
            errorBar.textContent = err.message;
            errorBar.style.display = "block";
            findingsBody.innerHTML = `<tr><td colspan="6" class="empty-state"><p>${esc(err.message)}</p></td></tr>`;
            log(`error: ${err.message}`, "log-err");
          }
        } finally {
          setScanningState(false);
          activeScanId = null;
          activeAbort = null;
        }
      }

      function download(content, name, mime) {
        const blob = new Blob([content], { type: mime });
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url; a.download = name; a.click();
        URL.revokeObjectURL(url);
      }

      exportJsonBtn.addEventListener("click", () => {
        if (!latestReport) return;
        download(JSON.stringify({ ...latestReport, analyst_notes: analystNotes }, null, 2), "portwatch_report.json", "application/json");
        showToast("Exported JSON report");
      });

      exportCsvBtn.addEventListener("click", () => {
        if (!flatFindings.length) return;
        const cols = ["ip", "hostname", "port", "service", "risk", "mitre", "latency_ms", "banner", "security_note", "analyst_note"];
        const lines = [cols.join(",")].concat(
          flatFindings.map((f) => cols.map((c) => {
            const val = c === "analyst_note" ? (analystNotes[f._key] || "") : (f[c] ?? "");
            return `"${String(val).replace(/"/g, '""')}"`;
          }).join(","))
        );
        download(lines.join("\n"), "portwatch_report.csv", "text/csv");
        showToast("Exported CSV report");
      });

      document.getElementById("copyCliBtn").addEventListener("click", () => {
        navigator.clipboard?.writeText(cliPreview.textContent);
        showToast("Copied CLI command");
      });

      themeBtn.addEventListener("click", () => {
        const htmlEl = document.documentElement;
        const next = htmlEl.dataset.theme === "dark" ? "light" : "dark";
        htmlEl.dataset.theme = next;
        themeBtn.textContent = next === "dark" ? "Light" : "Dark";
      });

      document.querySelectorAll("th.sortable").forEach((th) => {
        th.addEventListener("click", () => {
          const col = th.dataset.sort;
          if (sortCol === col) sortDir *= -1;
          else { sortCol = col; sortDir = 1; }
          document.querySelectorAll("th.sortable").forEach((h) => h.setAttribute("aria-sort", "none"));
          th.setAttribute("aria-sort", sortDir === 1 ? "ascending" : "descending");
          renderTable();
        });
      });

      document.querySelectorAll(".preset-btn").forEach((b) => {
        b.addEventListener("click", () => {
          targetInput.value = b.dataset.t;
          portInput.value = b.dataset.p;
          updateCliPreview();
          runScan();
        });
      });

      document.querySelectorAll(".rtab").forEach((t) => {
        t.addEventListener("click", () => switchRightTab(t.dataset.rtab));
      });

      ["targetInput", "portInput", "optBanner", "optHttp", "optTls"].forEach((id) => {
        document.getElementById(id).addEventListener("input", updateCliPreview);
        document.getElementById(id).addEventListener("change", updateCliPreview);
      });

      document.getElementById("runDiffBtn").addEventListener("click", runDiff);
      sevSelect.addEventListener("change", renderTable);
      searchBox.addEventListener("input", () => {
        clearTimeout(searchDebounce);
        searchDebounce = setTimeout(renderTable, 120);
      });
      scanBtn.addEventListener("click", runScan);
      cancelBtn.addEventListener("click", cancelActiveScan);

      document.addEventListener("keydown", (e) => {
        const tag = document.activeElement.tagName;
        if ((e.metaKey || e.ctrlKey) && e.key === "Enter") {
          e.preventDefault(); runScan();
        } else if (e.key === "Escape" && (tag === "INPUT" || tag === "TEXTAREA")) {
          document.activeElement.blur();
        } else if (e.key === "/" && tag !== "INPUT" && tag !== "TEXTAREA") {
          e.preventDefault(); searchBox.focus();
        } else if ((e.key === "ArrowDown" || e.key === "ArrowUp") && visibleFindings.length && tag !== "INPUT" && tag !== "TEXTAREA") {
          e.preventDefault();
          const idx = visibleFindings.findIndex((f) => f._key === selectedKey);
          const next = e.key === "ArrowDown" ? Math.min(visibleFindings.length - 1, idx + 1) : Math.max(0, idx - 1);
          selectRow(visibleFindings[next]._key);
        }
      });

      // Chrome DevTools inspection helper
      window.portwatchDebug = {
        getReport: () => latestReport,
        getRenderMeasures: () => performance.getEntriesByName("portwatch:render").map((m) => Number(m.duration.toFixed(2)))
      };

      updateCliPreview();
      detectBackend().then(() => { if (!liveBackend) runScan(); });
    })();
  </script>
</body>
</html>
"""


class HardenedNetScanServer(ThreadingHTTPServer):
    """ThreadingHTTPServer carrying per-session CSRF token, SQLite store, and active scan cancel registry."""

    def __init__(
        self,
        server_address: tuple[str, int],
        *,
        allow_external: bool = False,
        db_path: str | Path = DEFAULT_DB_PATH,
    ) -> None:
        self.session_token: str = secrets.token_urlsafe(32)
        self.allow_external: bool = allow_external
        self.history_store = ScanHistoryStore(db_path=db_path)
        self._cancel_lock = threading.Lock()
        self._active_scans: dict[str, tuple[asyncio.AbstractEventLoop, asyncio.Event]] = {}
        super().__init__(server_address, NetScanRequestHandler)

    def register_scan(self, scan_id: str, loop: asyncio.AbstractEventLoop, cancel_evt: asyncio.Event) -> None:
        with self._cancel_lock:
            self._active_scans[scan_id] = (loop, cancel_evt)

    def unregister_scan(self, scan_id: str) -> None:
        with self._cancel_lock:
            self._active_scans.pop(scan_id, None)

    def cancel_scan(self, scan_id: str) -> bool:
        with self._cancel_lock:
            entry = self._active_scans.get(scan_id)
        if not entry:
            return False
        loop, evt = entry
        loop.call_soon_threadsafe(evt.set)
        return True


class NetScanRequestHandler(BaseHTTPRequestHandler):
    """Hardened HTTP handler with CSP, Host/Origin validation, CSRF token, body cap, SSE stream, and SQLite API."""

    server: HardenedNetScanServer

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _allowed_hosts(self) -> set[str]:
        port = self.server.server_address[1]
        return {f"127.0.0.1:{port}", f"localhost:{port}"}

    def _validate_host_and_origin(self) -> tuple[bool, str]:
        host = (self.headers.get("Host") or "").strip().lower()
        allowed = self._allowed_hosts()
        if host not in allowed:
            return False, f"Rejected untrusted Host header: '{host}'"

        origin = (self.headers.get("Origin") or "").strip().lower()
        if origin:
            allowed_origins = {f"http://{h}" for h in allowed}
            if origin not in allowed_origins:
                return False, f"Rejected cross-origin request from '{origin}'"
        return True, ""

    def _require_token(self) -> bool:
        provided = self.headers.get("X-NetScan-Token", "")
        if not provided or not secrets.compare_digest(provided, self.server.session_token):
            self._send_json(HTTPStatus.FORBIDDEN, {"error": "Missing or invalid X-NetScan-Token."})
            return False
        return True

    def _read_json_body(self) -> dict[str, Any] | None:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid Content-Length."})
            return None
        if length < 0 or length > MAX_REQUEST_BODY_BYTES:
            self._send_json(
                HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                {"error": f"Request body exceeds {MAX_REQUEST_BODY_BYTES} byte limit."},
            )
            return None
        raw = self.rfile.read(length)
        try:
            return json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid JSON payload."})
            return None

    def _send_security_headers(self, *, is_api: bool = False) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", CSP_HEADER)
        if is_api:
            self.send_header("Cache-Control", "no-store")

    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self._send_security_headers(is_api=True)
        self.end_headers()
        self.wfile.write(body)

    def _parse_scan_request(self, req: dict[str, Any]) -> tuple[list[str], list[int], str] | None:
        target_spec = str(req.get("targets", "")).strip()
        port_spec = str(req.get("ports", "common")).strip() or "common"
        try:
            targets = expand_targets(target_spec)
            ports = parse_ports(port_spec)
        except (ValueError, RuntimeError) as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return None

        external = find_external_targets(targets)
        if external and not self.server.allow_external:
            self._send_json(
                HTTPStatus.FORBIDDEN,
                {
                    "error": (
                        f"Blocked non-lab IP(s): {', '.join(external[:5])}. "
                        "Restart server with --allow-external to permit authorized external targets."
                    )
                },
            )
            return None
        return targets, ports, target_spec

    def do_GET(self) -> None:
        ok, reason = self._validate_host_and_origin()
        if not ok:
            self._send_json(HTTPStatus.FORBIDDEN, {"error": reason})
            return

        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        if path == "/":
            rendered = (
                WEB_UI_HTML.replace("__SESSION_TOKEN__", self.server.session_token).replace(
                    "__ALLOW_EXTERNAL_BOOL__", "true" if self.server.allow_external else "false"
                )
            )
            body = rendered.encode("utf-8")
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self._send_security_headers(is_api=False)
            self.end_headers()
            self.wfile.write(body)
        elif path == "/api/health":
            self._send_json(
                HTTPStatus.OK,
                {"status": "ok", "version": __version__, "allow_external": self.server.allow_external},
            )
        elif path == "/api/history":
            if not self._require_token():
                return
            scans = self.server.history_store.list_scans(limit=30)
            self._send_json(HTTPStatus.OK, {"scans": scans})
        elif path.startswith("/api/history/"):
            if not self._require_token():
                return
            try:
                scan_id = int(path.rsplit("/", 1)[-1])
            except ValueError:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid scan ID."})
                return
            report = self.server.history_store.get_scan(scan_id)
            if not report:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Scan not found."})
                return
            self._send_json(HTTPStatus.OK, report)
        elif path == "/api/diff":
            if not self._require_token():
                return
            qs = urllib.parse.parse_qs(parsed.query)
            try:
                base_id = int(qs["baseline"][0])
                curr_id = int(qs["current"][0])
            except (KeyError, ValueError, IndexError):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Provide integer baseline and current IDs."})
                return
            base = self.server.history_store.get_scan(base_id)
            curr = self.server.history_store.get_scan(curr_id)
            if not base or not curr:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Baseline or current scan not found."})
                return
            self._send_json(HTTPStatus.OK, compute_scan_diff(base, curr))
        else:
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})

    def do_POST(self) -> None:
        ok, reason = self._validate_host_and_origin()
        if not ok:
            self._send_json(HTTPStatus.FORBIDDEN, {"error": reason})
            return
        if not self._require_token():
            return

        req = self._read_json_body()
        if req is None:
            return

        if self.path == "/api/scan":
            parsed = self._parse_scan_request(req)
            if parsed is None:
                return
            targets, ports, target_spec = parsed
            report = asyncio.run(
                scan_targets_async(
                    target_input=target_spec,
                    targets=targets,
                    ports=ports,
                    timeout=float(req.get("timeout", 0.6)),
                    concurrency=min(int(req.get("concurrency", 200)), 500),
                    fetch_banner=bool(req.get("banner", True)),
                    inspect_tls=bool(req.get("tls", True)),
                    audit_http=bool(req.get("http_audit", True)),
                )
            )
            report["scan_id"] = self.server.history_store.save_scan(report)
            self._send_json(HTTPStatus.OK, report)

        elif self.path == "/api/scan/stream":
            parsed = self._parse_scan_request(req)
            if parsed is None:
                return
            targets, ports, target_spec = parsed
            self._handle_sse_scan(req, targets, ports, target_spec)

        elif self.path == "/api/scan/cancel":
            scan_id = str(req.get("scan_id", "")).strip()
            cancelled = self.server.cancel_scan(scan_id)
            self._send_json(HTTPStatus.OK, {"scan_id": scan_id, "cancelled": cancelled})

        else:
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})

    def _send_sse(self, event: str, payload: dict[str, Any]) -> None:
        msg = f"event: {event}\ndata: {json.dumps(payload)}\n\n".encode("utf-8")
        self.wfile.write(msg)
        self.wfile.flush()

    def _handle_sse_scan(
        self, req: dict[str, Any], targets: list[str], ports: list[int], target_spec: str
    ) -> None:
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self._send_security_headers(is_api=False)
        self.end_headers()

        run_id = secrets.token_hex(8)
        try:
            self._send_sse("started", {"scan_id": run_id})
        except OSError:
            return

        async def _runner() -> None:
            loop = asyncio.get_running_loop()
            cancel_evt = asyncio.Event()
            self.server.register_scan(run_id, loop, cancel_evt)

            def _on_event(evt_name: str, data: dict[str, Any]) -> None:
                if evt_name in ("done", "cancelled") and "report" in data:
                    saved_id = self.server.history_store.save_scan(data["report"])
                    data["report"]["scan_id"] = saved_id
                try:
                    self._send_sse(evt_name, data)
                except OSError:
                    cancel_evt.set()

            try:
                await scan_targets_async(
                    target_input=target_spec,
                    targets=targets,
                    ports=ports,
                    timeout=float(req.get("timeout", 0.6)),
                    concurrency=min(int(req.get("concurrency", 200)), 500),
                    fetch_banner=bool(req.get("banner", True)),
                    inspect_tls=bool(req.get("tls", True)),
                    audit_http=bool(req.get("http_audit", True)),
                    on_event=_on_event,
                    cancel_event=cancel_evt,
                )
            finally:
                self.server.unregister_scan(run_id)

        asyncio.run(_runner())


def create_web_server(
    host: str = "127.0.0.1",
    port: int = 8787,
    *,
    allow_external: bool = False,
    db_path: str | Path = DEFAULT_DB_PATH,
) -> HardenedNetScanServer:
    """Create a loopback-bound hardened server for the PortWatch Web Console."""
    return HardenedNetScanServer((host, port), allow_external=allow_external, db_path=db_path)


def launch_web_ui(
    port: int = 8787,
    open_browser: bool = True,
    allow_external: bool = False,
    db_path: str | Path = DEFAULT_DB_PATH,
) -> None:
    """Start the hardened local Python + HTML Web Console and block until interrupted."""
    server = create_web_server(
        "127.0.0.1", port, allow_external=allow_external, db_path=db_path
    )
    url = f"http://127.0.0.1:{server.server_address[1]}"
    policy = "external targets ENABLED" if allow_external else "lab-only (RFC1918/loopback)"
    print(f"portwatch v{__version__} running at {url} [{policy}] (Ctrl+C to stop)")
    if open_browser:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped portwatch.")
    finally:
        server.server_close()
