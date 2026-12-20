"""Read-only Dark-Glass Web Studio ('PortRadar Flight-Deck') over stdlib `ThreadingHTTPServer`."""

from __future__ import annotations

import contextlib
import json
import urllib.parse
import webbrowser
from collections.abc import Callable
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from portradar.auditor import explain_owner
from portradar.collectors.live import capture_snapshot
from portradar.config import RadarConfig
from portradar.models import RadarSnapshot
from portradar.svg import render_radar_svg

_CSP_HEADER = (
    "default-src 'none'; "
    "style-src 'unsafe-inline'; "
    "script-src 'unsafe-inline'; "
    "img-src 'self' data:; "
    "connect-src 'self'; "
    "base-uri 'none'; "
    "form-action 'none'"
)

FLIGHT_DECK_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>PortRadar Flight-Deck — Local Port, Ancestry &amp; Exposure Studio</title>
  <style>
    :root {
      --bg: #060a14;
      --panel: rgba(13, 21, 38, 0.88);
      --panel-alt: #10192e;
      --border: rgba(148, 163, 184, 0.18);
      --text: #f1f5f9;
      --muted: #94a3b8;
      --emerald: #10b981;
      --rose: #f43f5e;
      --amber: #f59e0b;
      --cyan: #38bdf8;
      --violet: #a78bfa;
      --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, Roboto, sans-serif;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      min-height: 100vh;
      font-family: var(--sans);
      color: var(--text);
      background:
        radial-gradient(circle at 14% 18%, rgba(56, 189, 248, 0.10), transparent 38%),
        radial-gradient(circle at 86% 12%, rgba(244, 63, 94, 0.10), transparent 34%),
        linear-gradient(160deg, #050811 0%, #0a1120 55%, #070b16 100%);
    }
    header {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      padding: 14px 22px;
      border-bottom: 1px solid var(--border);
      background: rgba(9, 14, 28, 0.90);
      backdrop-filter: blur(12px);
      position: sticky;
      top: 0;
      z-index: 20;
    }
    .brand { display: flex; align-items: center; gap: 12px; }
    .brand-dot {
      width: 11px; height: 11px; border-radius: 50%;
      background: var(--emerald);
      box-shadow: 0 0 12px var(--emerald);
    }
    .brand h1 { margin: 0; font-size: 17px; letter-spacing: 0.2px; }
    .brand span { color: var(--muted); font-size: 12.5px; }
    .header-controls { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
    .badge-mode {
      font-family: var(--mono);
      font-size: 11px;
      padding: 5px 10px;
      border-radius: 6px;
      background: rgba(56, 189, 248, 0.14);
      border: 1px solid rgba(56, 189, 248, 0.35);
      color: #bae6fd;
    }
    .score-pill {
      font-family: var(--mono);
      font-weight: 700;
      font-size: 12px;
      padding: 6px 12px;
      border-radius: 7px;
      border: 1px solid var(--border);
    }
    button, a.btn {
      font-family: var(--sans);
      font-size: 12.5px;
      font-weight: 600;
      color: var(--text);
      background: #15213a;
      border: 1px solid var(--border);
      border-radius: 7px;
      padding: 6px 12px;
      cursor: pointer;
      text-decoration: none;
      transition: border-color 0.15s, background 0.15s;
    }
    button:hover, a.btn:hover { border-color: var(--cyan); background: #1a2a4a; }
    button.active {
      background: rgba(16, 185, 129, 0.18);
      border-color: var(--emerald);
      color: #a7f3d0;
    }
    main {
      max-width: 1460px;
      margin: 0 auto;
      padding: 18px 22px 32px;
      display: grid;
      grid-template-columns: 390px 1fr 380px;
      gap: 16px;
    }
    @media (max-width: 1220px) {
      main { grid-template-columns: 1fr; }
    }
    .card {
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 15px;
      backdrop-filter: blur(10px);
    }
    .card-title {
      margin: 0 0 12px;
      font-size: 12px;
      font-weight: 700;
      letter-spacing: 0.7px;
      text-transform: uppercase;
      color: var(--muted);
      display: flex;
      justify-content: space-between;
      align-items: center;
    }
    .kpi-strip {
      max-width: 1460px;
      margin: 16px auto 0;
      padding: 0 22px;
      display: grid;
      grid-template-columns: repeat(5, 1fr);
      gap: 12px;
    }
    @media (max-width: 960px) {
      .kpi-strip { grid-template-columns: repeat(2, 1fr); }
    }
    .kpi {
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 11px 14px;
    }
    .kpi-label { font-size: 11px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.5px; }
    .kpi-val { font-family: var(--mono); font-size: 20px; font-weight: 700; margin-top: 4px; }
    .toolbar {
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
      margin-bottom: 12px;
      align-items: center;
    }
    .search-box {
      flex: 1;
      min-width: 180px;
      background: #0a1020;
      color: var(--text);
      border: 1px solid var(--border);
      border-radius: 7px;
      padding: 7px 11px;
      font-size: 12.5px;
    }
    .pill {
      font-size: 11.5px;
      padding: 5px 10px;
      border-radius: 999px;
      background: #0e172c;
      border: 1px solid var(--border);
      color: var(--muted);
      cursor: pointer;
    }
    .pill.active {
      background: rgba(56, 189, 248, 0.18);
      border-color: var(--cyan);
      color: #e0f2fe;
    }
    table { width: 100%; border-collapse: collapse; font-size: 12.5px; }
    th {
      text-align: left;
      font-family: var(--mono);
      font-size: 10.5px;
      color: var(--muted);
      padding: 8px;
      border-bottom: 1px solid var(--border);
    }
    td { padding: 9px 8px; border-bottom: 1px solid rgba(148, 163, 184, 0.08); }
    tr.listener-row { cursor: pointer; transition: background 0.12s; }
    tr.listener-row:hover { background: rgba(56, 189, 248, 0.08); }
    tr.listener-row.selected { background: rgba(56, 189, 248, 0.16); }
    .tag {
      display: inline-block;
      font-family: var(--mono);
      font-size: 10.5px;
      font-weight: 700;
      padding: 2px 7px;
      border-radius: 5px;
    }
    .tag-wild { background: rgba(244, 63, 94, 0.2); color: #fda4af; border: 1px solid rgba(244, 63, 94, 0.45); }
    .tag-safe { background: rgba(16, 185, 129, 0.16); color: #6ee7b7; border: 1px solid rgba(16, 185, 129, 0.38); }
    .tag-warn { background: rgba(245, 158, 11, 0.18); color: #fcd34d; border: 1px solid rgba(245, 158, 11, 0.42); }
    .tree-node {
      font-family: var(--mono);
      font-size: 11.5px;
      padding: 6px 9px;
      margin: 4px 0;
      background: #0a1120;
      border-left: 2px solid var(--cyan);
      border-radius: 4px;
      word-break: break-all;
    }
    .cmd-box {
      font-family: var(--mono);
      font-size: 11.5px;
      background: #070c18;
      border: 1px solid var(--border);
      border-radius: 7px;
      padding: 9px 10px;
      margin-top: 6px;
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 8px;
      word-break: break-all;
    }
    .finding-item {
      background: rgba(244, 63, 94, 0.08);
      border: 1px solid rgba(244, 63, 94, 0.3);
      border-radius: 7px;
      padding: 9px 10px;
      margin-top: 8px;
      font-size: 12px;
    }
    #radarSvg { width: 100%; height: auto; display: block; }
    .radar-blip { cursor: pointer; }
  </style>
</head>
<body>
  <header>
    <div class="brand">
      <div class="brand-dot"></div>
      <div>
        <h1>PortRadar Flight-Deck</h1>
        <span>Read-Only Local Port, Process-Ancestry &amp; Exposure Studio</span>
      </div>
    </div>
    <div class="header-controls">
      <span id="modeBadge" class="badge-mode">LOADING</span>
      <span id="scoreBadge" class="score-pill">--/100</span>
      <button id="liveToggleBtn" class="active" type="button">Auto-Refresh: 2.5s</button>
      <button id="refreshNowBtn" type="button">Refresh</button>
      <a class="btn" href="/api/radar.svg" target="_blank" rel="noopener">Export SVG</a>
    </div>
  </header>

  <section class="kpi-strip">
    <div class="kpi"><div class="kpi-label">Active Listeners</div><div class="kpi-val" id="kpiTotal">0</div></div>
    <div class="kpi"><div class="kpi-label">0.0.0.0 Wildcard Exposed</div><div class="kpi-val" id="kpiWild" style="color:var(--rose)">0</div></div>
    <div class="kpi"><div class="kpi-label">127.0.0.1 Loopback Safe</div><div class="kpi-val" id="kpiSafe" style="color:var(--emerald)">0</div></div>
    <div class="kpi"><div class="kpi-label">Orphans / CLI Secrets</div><div class="kpi-val" id="kpiAlerts" style="color:var(--amber)">0</div></div>
    <div class="kpi"><div class="kpi-label">Listener RSS Memory</div><div class="kpi-val" id="kpiRss">0 MB</div></div>
  </section>

  <main>
    <!-- Left: Interactive Concentric Perimeter Radar -->
    <section class="card">
      <h2 class="card-title">
        <span>Concentric Perimeter Radar</span>
        <span style="font-family:var(--mono);font-size:10.5px">Click Any Blip</span>
      </h2>
      <svg id="radarSvg" viewBox="0 0 360 360" xmlns="http://www.w3.org/2000/svg"></svg>
      <div style="font-size:11.5px;color:var(--muted);margin-top:8px;line-height:1.5">
        <div><strong style="color:#fda4af">Outer Ring (0.0.0.0 / ::)</strong>: Reachable by peers on local Wi-Fi / LAN.</div>
        <div><strong style="color:#6ee7b7">Inner Core (127.0.0.1 / ::1)</strong>: Strictly isolated to local host loopback.</div>
      </div>
    </section>

    <!-- Center: Filterable Socket & Stack Table -->
    <section class="card">
      <h2 class="card-title">
        <span>Listening Sockets &amp; Git Attribution</span>
        <span id="visibleCount" style="font-family:var(--mono);font-size:11px">0 shown</span>
      </h2>
      <div class="toolbar">
        <input id="searchInput" class="search-box" type="search" placeholder="Filter by port, stack, repo, branch, PID, process..." />
      </div>
      <div class="toolbar" id="filterPills">
        <button type="button" class="pill active" data-filter="all">All</button>
        <button type="button" class="pill" data-filter="exposed">0.0.0.0 Exposed</button>
        <button type="button" class="pill" data-filter="orphan">Orphaned</button>
        <button type="button" class="pill" data-filter="ai_llm">AI / LLM</button>
        <button type="button" class="pill" data-filter="web_dev">Web Dev</button>
        <button type="button" class="pill" data-filter="database">Database</button>
      </div>
      <div style="overflow-x:auto">
        <table>
          <thead>
            <tr>
              <th>PORT</th>
              <th>SCOPE</th>
              <th>STACK / REPO</th>
              <th>PID</th>
              <th>RSS</th>
            </tr>
          </thead>
          <tbody id="listenerTbody"></tbody>
        </table>
      </div>
    </section>

    <!-- Right: "Why Is This Running?" Ancestry & Git Repo Inspector -->
    <section class="card">
      <h2 class="card-title">
        <span>Why Is This Running?</span>
        <span style="font-family:var(--mono);font-size:10.5px;color:var(--emerald)">READ-SAFE</span>
      </h2>
      <div id="inspectorPane" style="font-size:12.5px;color:var(--muted)">
        Select any port row or radar blip to inspect its full PID ancestry tree, Git repository &amp; branch, triggered PRAD001–PRAD008 findings, and safe copyable remediation commands.
      </div>
    </section>
  </main>

  <script>
    let latestSnapshot = null;
    let selectedPort = null;
    let activeFilter = "all";
    let autoRefresh = true;
    let timerId = null;

    function escHtml(val) {
      const div = document.createElement("div");
      div.textContent = String(val ?? "");
      return div.innerHTML;
    }

    function matchesFilter(item, query) {
      if (activeFilter === "exposed" && item.bind_scope !== "wildcard_public") return false;
      if (activeFilter === "orphan" && !item.is_orphan) return false;
      if (["ai_llm", "web_dev", "database"].includes(activeFilter) && item.stack_category !== activeFilter) return false;
      if (!query) return true;
      const hay = [
        item.port, item.endpoint, item.stack_name, item.process_name,
        item.git_display, item.cwd_display, item.pid, item.ancestry_chain
      ].join(" ").toLowerCase();
      return hay.includes(query);
    }

    function renderRadar(snapshot) {
      const svg = document.getElementById("radarSvg");
      const cx = 180, cy = 180, rOuter = 138, rMid = 98, rInner = 60;
      const parts = [
        `<circle cx="${cx}" cy="${cy}" r="${rOuter}" fill="rgba(244,63,94,0.05)" stroke="#f43f5e" stroke-width="1.4" stroke-dasharray="5 4"/>`,
        `<circle cx="${cx}" cy="${cy}" r="${rMid}" fill="none" stroke="rgba(56,189,248,0.3)" stroke-width="1" stroke-dasharray="3 4"/>`,
        `<circle cx="${cx}" cy="${cy}" r="${rInner}" fill="rgba(16,185,129,0.12)" stroke="#10b981" stroke-width="1.3"/>`,
        `<line x1="26" y1="${cy}" x2="334" y2="${cy}" stroke="rgba(148,163,184,0.16)"/>`,
        `<line x1="${cx}" y1="26" x2="${cx}" y2="334" stroke="rgba(148,163,184,0.16)"/>`,
        `<text x="${cx}" y="${cy - rOuter + 14}" text-anchor="middle" fill="#fda4af" font-family="monospace" font-size="9" font-weight="700">0.0.0.0 WILDCARD</text>`,
        `<text x="${cx}" y="${cy + 4}" text-anchor="middle" fill="#6ee7b7" font-family="monospace" font-size="9" font-weight="700">127.0.0.1</text>`
      ];

      const wild = snapshot.listeners.filter(l => l.bind_scope === "wildcard_public");
      const lan = snapshot.listeners.filter(l => l.bind_scope === "lan_interface" || l.bind_scope === "link_local");
      const loop = snapshot.listeners.filter(l => l.bind_scope === "loopback");

      function plotGroup(items, rad, altRad, offsetDeg) {
        items.forEach((item, idx) => {
          const ang = ((offsetDeg + (360 * idx / Math.max(1, items.length))) * Math.PI) / 180;
          const r = (altRad && idx % 2 === 1) ? altRad : rad;
          const x = (cx + r * Math.cos(ang)).toFixed(1);
          const y = (cy + r * Math.sin(ang)).toFixed(1);
          const isSel = item.port === selectedPort;
          const col = item.bind_scope === "wildcard_public" ? "#f43f5e" : ((item.is_orphan || item.had_cli_secret) ? "#f59e0b" : "#10b981");
          if (isSel) {
            parts.push(`<circle cx="${x}" cy="${y}" r="12" fill="none" stroke="#38bdf8" stroke-width="2"/>`);
          }
          parts.push(
            `<g class="radar-blip" data-port="${item.port}">` +
            `<circle cx="${x}" cy="${y}" r="6" fill="${col}" stroke="#060a14" stroke-width="1.5"/>` +
            `<text x="${x}" y="${(Number(y) - 9).toFixed(1)}" text-anchor="middle" fill="#e2e8f0" font-family="monospace" font-size="9.5" font-weight="700">:${item.port}</text>` +
            `</g>`
          );
        });
      }

      plotGroup(wild, rOuter, null, -55);
      plotGroup(lan, rMid, null, -20);
      plotGroup(loop, rInner, 38, -80);
      svg.innerHTML = parts.join("");

      svg.querySelectorAll(".radar-blip").forEach(el => {
        el.addEventListener("click", () => {
          selectPort(Number(el.getAttribute("data-port")));
        });
      });
    }

    function renderTable(snapshot) {
      const query = document.getElementById("searchInput").value.trim().toLowerCase();
      const filtered = snapshot.listeners.filter(l => matchesFilter(l, query));
      document.getElementById("visibleCount").textContent = `${filtered.length} of ${snapshot.listeners.length} shown`;

      const tbody = document.getElementById("listenerTbody");
      tbody.innerHTML = filtered.map(item => {
        const isSel = item.port === selectedPort ? "selected" : "";
        let scopeTag = `<span class="tag tag-safe">127.0.0.1</span>`;
        if (item.bind_scope === "wildcard_public") {
          scopeTag = `<span class="tag tag-wild">0.0.0.0 EXPOSED</span>`;
        } else if (item.bind_scope !== "loopback") {
          scopeTag = `<span class="tag tag-warn">${escHtml(item.bind_address)}</span>`;
        }
        const flags = [];
        if (item.is_orphan) flags.push(`<span class="tag tag-warn">ORPHAN</span>`);
        if (item.had_cli_secret) flags.push(`<span class="tag tag-wild">CLI SECRET</span>`);
        const repoLine = item.git_display ? `<div style="color:var(--cyan);font-family:var(--mono);font-size:11px;margin-top:2px">${escHtml(item.git_display)}</div>` : "";
        return `<tr class="listener-row ${isSel}" data-port="${item.port}">
          <td style="font-family:var(--mono);font-weight:700">:${item.port}<span style="color:var(--muted);font-weight:400">/${escHtml(item.protocol)}</span></td>
          <td>${scopeTag}</td>
          <td><div style="font-weight:600">${escHtml(item.stack_name)} ${flags.join(" ")}</div>${repoLine}</td>
          <td style="font-family:var(--mono)">${item.pid ?? "-"}</td>
          <td style="font-family:var(--mono)">${item.rss_mb.toFixed(0)} MB</td>
        </tr>`;
      }).join("");

      tbody.querySelectorAll(".listener-row").forEach(tr => {
        tr.addEventListener("click", () => selectPort(Number(tr.getAttribute("data-port"))));
      });
    }

    async function selectPort(port) {
      selectedPort = port;
      if (latestSnapshot) {
        renderRadar(latestSnapshot);
        renderTable(latestSnapshot);
      }
      const pane = document.getElementById("inspectorPane");
      try {
        const res = await fetch(`/api/why/${port}`);
        const data = await res.json();
        if (!data.found || !data.listeners.length) {
          pane.textContent = `Port :${port} is no longer active.`;
          return;
        }
        const entry = data.listeners[0];
        const l = entry.listener;
        const treeHtml = (l.ancestry || []).map((n, idx) =>
          `<div class="tree-node" style="margin-left:${idx * 10}px">` +
          `<strong>${escHtml(n.comm)}</strong> <span style="color:var(--muted)">(pid ${n.pid})</span>` +
          `<div style="color:var(--muted);font-size:10.5px;margin-top:2px">${escHtml(n.cmdline_redacted)}</div></div>`
        ).join("");

        const findingsHtml = (data.findings || []).map(f =>
          `<div class="finding-item">` +
          `<div style="font-weight:700;color:#fda4af">[${escHtml(f.severity.toUpperCase())}] ${escHtml(f.rule_id)} · ${escHtml(f.cwe)}</div>` +
          `<div style="margin-top:3px;color:var(--text)">${escHtml(f.title)}</div>` +
          `<div style="margin-top:4px;color:var(--muted)">${escHtml(f.remediation)}</div></div>`
        ).join("");

        const stopBlock = entry.graceful_stop_command
          ? `<div style="margin-top:12px"><div style="font-size:11px;color:var(--muted);text-transform:uppercase">Graceful Reclaim Command (Copy-Only)</div>` +
            `<div class="cmd-box"><code>${escHtml(entry.graceful_stop_command)}</code>` +
            `<button type="button" data-copy="${escHtml(entry.graceful_stop_command)}">Copy</button></div></div>`
          : "";

        pane.innerHTML = `
          <div style="color:var(--text);font-size:15px;font-weight:700">:${l.port} · ${escHtml(l.stack_name)}</div>
          <div style="font-family:var(--mono);font-size:11.5px;color:var(--cyan);margin-top:3px">${escHtml(l.endpoint)} (${escHtml(l.bind_scope)})</div>
          <p style="color:var(--muted);line-height:1.45;margin:10px 0">${escHtml(entry.why_summary)}</p>
          <div style="font-size:11.5px;color:var(--text);margin-bottom:8px">
            <div><strong>Workdir:</strong> <code>${escHtml(l.cwd_display || "n/a")}</code></div>
            <div><strong>Git Repo:</strong> <code>${escHtml(l.git_display || "none")}</code></div>
            <div><strong>Memory / Uptime:</strong> ${l.rss_mb.toFixed(1)} MB RSS · ${escHtml(l.uptime_human)}</div>
          </div>
          <div style="font-size:11px;color:var(--muted);text-transform:uppercase;margin-top:10px">PID Ancestry Tree</div>
          ${treeHtml || "<div>No PID ancestry available.</div>"}
          ${findingsHtml}
          <div style="margin-top:12px">
            <div style="font-size:11px;color:var(--muted);text-transform:uppercase">Safe Loopback Rebind Guidance</div>
            <div class="cmd-box"><span>${escHtml(entry.rebind_remediation)}</span></div>
          </div>
          ${stopBlock}
        `;
        pane.querySelectorAll("button[data-copy]").forEach(btn => {
          btn.addEventListener("click", () => {
            navigator.clipboard?.writeText(btn.getAttribute("data-copy"));
            btn.textContent = "Copied!";
            setTimeout(() => { btn.textContent = "Copy"; }, 1200);
          });
        });
      } catch (err) {
        pane.textContent = "Failed to load port details.";
      }
    }

    async function refreshSnapshot() {
      const res = await fetch("/api/snapshot");
      const snap = await res.json();
      latestSnapshot = snap;

      document.getElementById("modeBadge").textContent = snap.is_demo ? "DEMO WORKSTATION" : `LIVE · ${snap.platform_name.toUpperCase()}`;
      const scoreEl = document.getElementById("scoreBadge");
      scoreEl.textContent = `HYGIENE ${snap.score}/100 (${snap.grade})`;
      scoreEl.style.color = ["A+", "A"].includes(snap.grade) ? "#6ee7b7" : (["B", "C"].includes(snap.grade) ? "#fcd34d" : "#fda4af");

      document.getElementById("kpiTotal").textContent = snap.summary.total_listeners;
      document.getElementById("kpiWild").textContent = snap.summary.wildcard_exposed;
      document.getElementById("kpiSafe").textContent = snap.summary.loopback_safe;
      document.getElementById("kpiAlerts").textContent = snap.summary.orphaned_count + snap.summary.cli_secret_count;
      document.getElementById("kpiRss").textContent = `${snap.summary.total_rss_mb.toFixed(0)} MB`;

      if (selectedPort === null && snap.listeners.length > 0) {
        const defaultTarget = snap.listeners.find(l => l.port === 8000) || snap.listeners[0];
        selectedPort = defaultTarget.port;
        selectPort(selectedPort);
      } else {
        renderRadar(snap);
        renderTable(snap);
      }
    }

    document.getElementById("searchInput").addEventListener("input", () => {
      if (latestSnapshot) renderTable(latestSnapshot);
    });

    document.querySelectorAll("#filterPills .pill").forEach(btn => {
      btn.addEventListener("click", () => {
        document.querySelectorAll("#filterPills .pill").forEach(b => b.classList.remove("active"));
        btn.classList.add("active");
        activeFilter = btn.getAttribute("data-filter");
        if (latestSnapshot) renderTable(latestSnapshot);
      });
    });

    document.getElementById("refreshNowBtn").addEventListener("click", refreshSnapshot);
    document.getElementById("liveToggleBtn").addEventListener("click", (e) => {
      autoRefresh = !autoRefresh;
      e.currentTarget.classList.toggle("active", autoRefresh);
      e.currentTarget.textContent = autoRefresh ? "Auto-Refresh: 2.5s" : "Auto-Refresh: Paused";
    });

    refreshSnapshot();
    timerId = setInterval(() => { if (autoRefresh) refreshSnapshot(); }, 2500);
  </script>
</body>
</html>
"""


class RadarHTTPServer(ThreadingHTTPServer):
    """Typed `ThreadingHTTPServer` carrying the snapshot provider callback."""

    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        snapshot_provider: Callable[[], RadarSnapshot],
        demo: bool,
    ) -> None:
        self.snapshot_provider = snapshot_provider
        self.is_demo = demo
        super().__init__(server_address, RadarRequestHandler)


class RadarRequestHandler(BaseHTTPRequestHandler):
    """Strictly read-only HTTP handler with hardened CSP and `nosniff` headers."""

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        # Keep studio HTTP requests quiet and clean on stdout/stderr
        return

    def _send_payload(
        self,
        status: HTTPStatus,
        body: bytes,
        content_type: str,
        head_only: bool = False,
    ) -> None:
        self.send_response(int(status))
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", _CSP_HEADER)
        self.end_headers()
        if not head_only:
            self.wfile.write(body)

    def _send_json(
        self,
        status: HTTPStatus,
        payload: dict[str, object],
        head_only: bool = False,
    ) -> None:
        raw = json.dumps(payload, indent=2).encode("utf-8")
        self._send_payload(
            status=status,
            body=raw,
            content_type="application/json; charset=utf-8",
            head_only=head_only,
        )

    def _handle_read(self, head_only: bool) -> None:
        radar_srv = self.server
        if not isinstance(radar_srv, RadarHTTPServer):
            self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "invalid server"}, head_only)
            return

        parsed = urllib.parse.urlsplit(self.path)
        route = parsed.path.rstrip("/") or "/"

        if route == "/":
            self._send_payload(
                status=HTTPStatus.OK,
                body=FLIGHT_DECK_HTML.encode("utf-8"),
                content_type="text/html; charset=utf-8",
                head_only=head_only,
            )
            return

        if route == "/api/health":
            self._send_json(
                HTTPStatus.OK,
                {
                    "status": "ok",
                    "service": "portradar",
                    "read_only": True,
                    "demo": radar_srv.is_demo,
                },
                head_only=head_only,
            )
            return

        if route == "/api/snapshot":
            snap = radar_srv.snapshot_provider()
            self._send_json(HTTPStatus.OK, snap.to_dict(), head_only=head_only)
            return

        if route == "/api/radar.svg":
            snap = radar_srv.snapshot_provider()
            svg_bytes = render_radar_svg(snap).encode("utf-8")
            self._send_payload(
                status=HTTPStatus.OK,
                body=svg_bytes,
                content_type="image/svg+xml; charset=utf-8",
                head_only=head_only,
            )
            return

        if route.startswith("/api/why/"):
            port_token = route[len("/api/why/") :]
            if not port_token.isdigit():
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {"error": "Port parameter must be an integer between 1 and 65535."},
                    head_only=head_only,
                )
                return
            port_num = int(port_token)
            if not (1 <= port_num <= 65535):
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {"error": "Port parameter out of valid range (1..65535)."},
                    head_only=head_only,
                )
                return
            snap = radar_srv.snapshot_provider()
            report = explain_owner(snap, port=port_num)
            status = HTTPStatus.OK if report.get("found") else HTTPStatus.NOT_FOUND
            self._send_json(status, report, head_only=head_only)
            return

        self._send_json(
            HTTPStatus.NOT_FOUND,
            {"error": f"Route {route!r} not found."},
            head_only=head_only,
        )

    def do_GET(self) -> None:  # noqa: N802
        self._handle_read(head_only=False)

    def do_HEAD(self) -> None:  # noqa: N802
        self._handle_read(head_only=True)

    def _reject_mutation(self) -> None:
        self._send_json(
            HTTPStatus.METHOD_NOT_ALLOWED,
            {
                "error": "PortRadar Web Studio is strictly read-only; mutating HTTP methods are disabled."
            },
        )

    def do_POST(self) -> None:  # noqa: N802
        self._reject_mutation()

    def do_PUT(self) -> None:  # noqa: N802
        self._reject_mutation()

    def do_DELETE(self) -> None:  # noqa: N802
        self._reject_mutation()


def create_radar_server(
    host: str = "127.0.0.1",
    port: int = 7780,
    demo: bool = False,
    config: RadarConfig | None = None,
    snapshot_provider: Callable[[], RadarSnapshot] | None = None,
) -> RadarHTTPServer:
    """Instantiate a read-only `RadarHTTPServer` bound to `(host, port)`."""
    provider = (
        snapshot_provider
        if snapshot_provider is not None
        else (lambda: capture_snapshot(demo=demo, config=config))
    )
    return RadarHTTPServer((host, port), snapshot_provider=provider, demo=demo)


def run_studio_server(
    host: str = "127.0.0.1",
    port: int = 7780,
    demo: bool = False,
    open_browser: bool = False,
    config: RadarConfig | None = None,
) -> None:
    """Run the blocking PortRadar Flight-Deck HTTP server until interrupted."""
    server = create_radar_server(host=host, port=port, demo=demo, config=config)
    bound_host, bound_port = server.server_address[0], server.server_address[1]
    display_host = "127.0.0.1" if bound_host in {"0.0.0.0", ""} else str(bound_host)
    url = f"http://{display_host}:{bound_port}"
    mode = "demo" if demo else "live"
    print(f"PortRadar Flight-Deck ({mode}, read-only) listening at {url} — press Ctrl+C to stop.")
    if open_browser:
        with contextlib.suppress(Exception):
            webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
