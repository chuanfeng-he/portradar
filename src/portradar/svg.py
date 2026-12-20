"""Pure-vector, zero-script dark-glass SVG radar & shields badge renderers."""

from __future__ import annotations

import html
import math

from portradar.models import BindScope, Finding, PortListener, RadarSnapshot, Severity


def _esc(value: object) -> str:
    return html.escape(str(value), quote=True)


def _trunc(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    return text[: max(1, limit - 1)] + "…"


def _grade_palette(grade: str) -> tuple[str, str, str]:
    """Return `(accent_hex, bg_hex, border_hex)` for a letter grade."""
    if grade in {"A+", "A"}:
        return ("#10b981", "#062c22", "#059669")
    if grade in {"B", "C"}:
        return ("#f59e0b", "#2e1d05", "#d97706")
    return ("#fb7185", "#330b17", "#e11d48")


def _top_finding_for_listener(
    listener: PortListener,
    findings: tuple[Finding, ...],
) -> Finding | None:
    matched = [
        f
        for f in findings
        if f.port == listener.port and (f.pid == listener.pid or f.pid is None)
    ]
    if not matched:
        return None
    matched.sort(key=lambda f: (-f.severity.rank, f.rule_id))
    return matched[0]


def _listener_priority_key(
    listener: PortListener,
    findings: tuple[Finding, ...],
) -> tuple[int, int, int]:
    top_f = _top_finding_for_listener(listener, findings)
    sev_rank = top_f.severity.rank if top_f is not None else 0
    exp_rank = 1 if listener.bind_scope == BindScope.WILDCARD_PUBLIC else 0
    return (-sev_rank, -exp_rank, listener.port)


def render_radar_svg(snapshot: RadarSnapshot) -> str:
    """Render a 960x540 pure-CSS animated dark-glass Port & Process Topology Radar SVG."""
    cx, cy = 222.0, 282.0
    r_outer = 152.0
    r_mid = 110.0
    r_inner = 72.0
    r_core = 38.0

    grade_fg, grade_bg, grade_border = _grade_palette(snapshot.grade)
    mode_label = "DEMO WORKSTATION" if snapshot.is_demo else f"LIVE · {snapshot.platform_name.upper()}"

    wildcard_items = [
        item for item in snapshot.listeners if item.bind_scope == BindScope.WILDCARD_PUBLIC
    ]
    lan_items = [
        item
        for item in snapshot.listeners
        if item.bind_scope in (BindScope.LAN_INTERFACE, BindScope.LINK_LOCAL)
    ]
    loopback_items = [
        item for item in snapshot.listeners if item.bind_scope == BindScope.LOOPBACK
    ]

    blip_elements: list[str] = []

    def _plot_ring_group(
        group: list[PortListener],
        base_radius: float,
        start_deg: float,
        alternate_radius: float | None = None,
    ) -> None:
        count = len(group)
        if count == 0:
            return
        for idx, item in enumerate(group):
            angle_deg = start_deg + (360.0 * idx / count)
            angle_rad = math.radians(angle_deg)
            radius = (
                alternate_radius
                if (alternate_radius is not None and idx % 2 == 1)
                else base_radius
            )
            bx = cx + radius * math.cos(angle_rad)
            by = cy + radius * math.sin(angle_rad)

            top_f = _top_finding_for_listener(item, snapshot.findings)
            is_wild = item.bind_scope == BindScope.WILDCARD_PUBLIC
            has_warn = item.is_orphan or item.had_cli_secret or top_f is not None

            if is_wild:
                dot_color = "#f43f5e"
                pill_stroke = "#f43f5e"
                pill_fg = "#fecdd3"
            elif has_warn:
                dot_color = "#f59e0b"
                pill_stroke = "#d97706"
                pill_fg = "#fde68a"
            else:
                dot_color = "#10b981"
                pill_stroke = "#059669"
                pill_fg = "#a7f3d0"

            if is_wild:
                blip_elements.append(
                    f'    <circle cx="{bx:.1f}" cy="{by:.1f}" r="13" fill="none" '
                    f'stroke="{dot_color}" stroke-width="1.6" class="pulse-ring"/>'
                )

            blip_elements.append(
                f'    <circle cx="{bx:.1f}" cy="{by:.1f}" r="5.2" fill="{dot_color}" '
                f'stroke="#070b14" stroke-width="1.5"/>'
            )

            short_stack = _trunc(item.stack_name.split("/")[0].split()[0], 9)
            label_txt = f":{item.port} {short_stack}" if is_wild else f":{item.port}"
            pill_w = max(40, len(label_txt) * 6 + 12)
            on_left = math.cos(angle_rad) < -0.15
            lx = (bx - pill_w - 8.0) if on_left else (bx + 8.0)
            lx = max(28.0, min(414.0 - pill_w, lx))
            ly = max(108.0, min(458.0, by - 9.0))

            blip_elements.append(
                f'    <rect x="{lx:.1f}" y="{ly:.1f}" width="{pill_w}" height="18" rx="5" '
                f'fill="#0b1325" fill-opacity="0.92" stroke="{pill_stroke}" stroke-width="0.9"/>'
            )
            blip_elements.append(
                f'    <text x="{lx + pill_w / 2:.1f}" y="{ly + 12.5:.1f}" text-anchor="middle" '
                f'fill="{pill_fg}" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace" '
                f'font-size="9.5" font-weight="600">{_esc(label_txt)}</text>'
            )

    _plot_ring_group(wildcard_items, base_radius=r_outer, start_deg=-55.0)
    _plot_ring_group(lan_items, base_radius=r_mid, start_deg=-25.0)
    _plot_ring_group(
        loopback_items,
        base_radius=r_inner,
        start_deg=-80.0,
        alternate_radius=r_core + 6.0,
    )

    # Right-hand prioritized attribution rows (up to 11 rows)
    ordered = sorted(
        snapshot.listeners,
        key=lambda item: _listener_priority_key(item, snapshot.findings),
    )[:11]

    row_elements: list[str] = []
    row_start_y = 132
    row_h = 31

    for idx, item in enumerate(ordered):
        ry = row_start_y + idx * row_h
        top_f = _top_finding_for_listener(item, snapshot.findings)
        is_wild = item.bind_scope == BindScope.WILDCARD_PUBLIC

        row_bg = "#131c31" if idx % 2 == 0 else "#0e1628"
        if is_wild:
            row_bg = "#221120"

        row_elements.append(
            f'    <rect x="450" y="{ry}" width="478" height="27" rx="5" fill="{row_bg}" '
            f'stroke="#1e293b" stroke-width="0.8"/>'
        )

        # Column 1: Endpoint badge
        ep_bg = "#4c0519" if is_wild else "#062c22"
        ep_fg = "#fda4af" if is_wild else "#6ee7b7"
        ep_txt = f"0.0.0.0:{item.port}" if is_wild else f"127.0.0.1:{item.port}"
        if not is_wild and item.bind_scope != BindScope.LOOPBACK:
            ep_bg = "#2e1d05"
            ep_fg = "#fcd34d"
            ep_txt = _trunc(item.endpoint_display, 15)

        row_elements.append(
            f'    <rect x="456" y="{ry + 4}" width="96" height="19" rx="4" fill="{ep_bg}"/>'
        )
        row_elements.append(
            f'    <text x="504" y="{ry + 17}" text-anchor="middle" fill="{ep_fg}" '
            f'font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace" '
            f'font-size="9.5" font-weight="700">{_esc(ep_txt)}</text>'
        )

        # Column 2: Stack & Git Repo
        stack_txt = _trunc(item.stack_name, 19)
        repo_sub = f" · {_trunc(item.git_repo, 13)}" if item.git_repo else ""
        row_elements.append(
            f'    <text x="560" y="{ry + 17}" fill="#e2e8f0" '
            f'font-family="-apple-system, BlinkMacSystemFont, Segoe UI, Inter, sans-serif" '
            f'font-size="10.2" font-weight="600">{_esc(stack_txt)}'
            f'<tspan fill="#38bdf8" font-weight="500">{_esc(repo_sub)}</tspan></text>'
        )

        # Column 3: Compact process ancestry breadcrumb
        if item.ancestry:
            tail_nodes = item.ancestry[-3:]
            chain_txt = "→".join(n.comm for n in tail_nodes)
        else:
            chain_txt = item.process_name
        chain_txt = _trunc(chain_txt, 22)
        row_elements.append(
            f'    <text x="726" y="{ry + 17}" fill="#94a3b8" '
            f'font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace" '
            f'font-size="9.3">{_esc(chain_txt)}</text>'
        )

        # Column 4: Risk / Status Tag
        if top_f is not None:
            if top_f.severity == Severity.CRITICAL:
                tag_bg, tag_fg, tag_txt = ("#881337", "#fecdd3", top_f.rule_id)
            elif top_f.severity == Severity.HIGH:
                tag_bg, tag_fg, tag_txt = ("#78350f", "#fde68a", top_f.rule_id)
            elif top_f.severity == Severity.MEDIUM:
                tag_bg, tag_fg, tag_txt = ("#4c1d95", "#ddd6fe", top_f.rule_id)
            else:
                tag_bg, tag_fg, tag_txt = ("#1e3a8a", "#bfdbfe", top_f.rule_id)
        else:
            tag_bg, tag_fg, tag_txt = ("#064e3b", "#a7f3d0", "SAFE")

        row_elements.append(
            f'    <rect x="864" y="{ry + 4}" width="58" height="19" rx="4" fill="{tag_bg}"/>'
        )
        row_elements.append(
            f'    <text x="893" y="{ry + 17}" text-anchor="middle" fill="{tag_fg}" '
            f'font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace" '
            f'font-size="9.2" font-weight="700">{_esc(tag_txt)}</text>'
        )

    total_rss = sum(item.rss_mb for item in snapshot.listeners)
    orphan_cnt = sum(1 for item in snapshot.listeners if item.is_orphan)
    secret_cnt = sum(1 for item in snapshot.listeners if item.had_cli_secret)
    footer_summary = (
        f"{len(snapshot.listeners)} Listeners  ·  {len(wildcard_items)} Wildcard 0.0.0.0  ·  "
        f"{orphan_cnt} Orphan  ·  {secret_cnt} CLI Secret  ·  "
        f"{total_rss:.0f} MB RSS  ·  {len(snapshot.findings)} Findings"
    )

    sweep_x2 = cx + r_outer * math.cos(math.radians(-38.0))
    sweep_y2 = cy + r_outer * math.sin(math.radians(-38.0))
    sweep_x3 = cx + r_outer * math.cos(math.radians(4.0))
    sweep_y3 = cy + r_outer * math.sin(math.radians(4.0))

    svg_lines = [
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 960 540" width="960" height="540" '
        'role="img" aria-label="PortRadar Local Port, Ancestry and Exposure Topology">',
        "  <defs>",
        '    <linearGradient id="bgCanvas" x1="0%" y1="0%" x2="100%" y2="100%">',
        '      <stop offset="0%" stop-color="#060a14"/>',
        '      <stop offset="55%" stop-color="#0b1222"/>',
        '      <stop offset="100%" stop-color="#080d1a"/>',
        "    </linearGradient>",
        '    <radialGradient id="safeCore" cx="50%" cy="50%" r="50%">',
        '      <stop offset="0%" stop-color="#10b981" stop-opacity="0.24"/>',
        '      <stop offset="75%" stop-color="#10b981" stop-opacity="0.08"/>',
        '      <stop offset="100%" stop-color="#10b981" stop-opacity="0.02"/>',
        "    </radialGradient>",
        '    <radialGradient id="dangerHalo" cx="50%" cy="50%" r="50%">',
        '      <stop offset="72%" stop-color="#f43f5e" stop-opacity="0.0"/>',
        '      <stop offset="95%" stop-color="#f43f5e" stop-opacity="0.11"/>',
        '      <stop offset="100%" stop-color="#f43f5e" stop-opacity="0.20"/>',
        "    </radialGradient>",
        '    <linearGradient id="sweepBeam" x1="0%" y1="0%" x2="100%" y2="100%">',
        '      <stop offset="0%" stop-color="#38bdf8" stop-opacity="0.30"/>',
        '      <stop offset="100%" stop-color="#10b981" stop-opacity="0.02"/>',
        "    </linearGradient>",
        "    <style>",
        "      .radar-sweep {",
        f"        transform-origin: {cx:.0f}px {cy:.0f}px;",
        "        animation: spinSweep 9s linear infinite;",
        "      }",
        "      .pulse-ring {",
        "        transform-box: fill-box;",
        "        transform-origin: center;",
        "        animation: pulseDanger 2.4s ease-in-out infinite;",
        "      }",
        "      @keyframes spinSweep {",
        "        from { transform: rotate(0deg); }",
        "        to { transform: rotate(360deg); }",
        "      }",
        "      @keyframes pulseDanger {",
        "        0%, 100% { opacity: 0.90; stroke-width: 1.8; }",
        "        50% { opacity: 0.25; stroke-width: 3.4; }",
        "      }",
        "    </style>",
        "  </defs>",
        "",
        '  <rect x="1" y="1" width="958" height="538" rx="14" fill="url(#bgCanvas)" stroke="#1e293b" stroke-width="1.5"/>',
        "",
        "  <!-- Top Glass Header Bar -->",
        '  <rect x="16" y="14" width="928" height="44" rx="10" fill="#0f172a" fill-opacity="0.88" stroke="#1e293b" stroke-width="1"/>',
        '  <circle cx="36" cy="36" r="5.5" fill="#fb7185"/>',
        '  <circle cx="54" cy="36" r="5.5" fill="#fbbf24"/>',
        '  <circle cx="72" cy="36" r="5.5" fill="#34d399"/>',
        '  <text x="94" y="40" fill="#f8fafc" font-family="-apple-system, BlinkMacSystemFont, Segoe UI, Inter, sans-serif" font-size="14.5" font-weight="700">PortRadar</text>',
        '  <text x="174" y="40" fill="#94a3b8" font-family="-apple-system, BlinkMacSystemFont, Segoe UI, Inter, sans-serif" font-size="12">Local Port, Process-Ancestry &amp; Exposure Radar</text>',
        '  <rect x="572" y="24" width="154" height="24" rx="6" fill="#172554" stroke="#1d4ed8" stroke-width="0.9"/>',
        f'  <text x="649" y="40" text-anchor="middle" fill="#93c5fd" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace" font-size="10" font-weight="700">{_esc(mode_label)}</text>',
        f'  <rect x="738" y="22" width="194" height="28" rx="7" fill="{grade_bg}" stroke="{grade_border}" stroke-width="1.2"/>',
        f'  <text x="835" y="40" text-anchor="middle" fill="{grade_fg}" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace" font-size="11.5" font-weight="700">HYGIENE {snapshot.score}/100 · GRADE {_esc(snapshot.grade)}</text>',
        "",
        "  <!-- Left Pane: Concentric Exposure Perimeter Radar -->",
        '  <rect x="16" y="68" width="412" height="456" rx="12" fill="#0b1221" fill-opacity="0.90" stroke="#1e293b" stroke-width="1"/>',
        '  <text x="32" y="92" fill="#e2e8f0" font-family="-apple-system, BlinkMacSystemFont, Segoe UI, Inter, sans-serif" font-size="11.5" font-weight="700" letter-spacing="0.6">EXPOSURE PERIMETER RADAR</text>',
        '  <text x="412" y="92" text-anchor="end" fill="#64748b" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace" font-size="9.5">OUTER 0.0.0.0 · CORE 127.0.0.1</text>',
        "",
        f'  <circle cx="{cx:.0f}" cy="{cy:.0f}" r="{r_outer:.0f}" fill="url(#dangerHalo)" stroke="#f43f5e" stroke-width="1.4" stroke-dasharray="5 4"/>',
        f'  <circle cx="{cx:.0f}" cy="{cy:.0f}" r="{r_mid:.0f}" fill="none" stroke="#38bdf8" stroke-opacity="0.35" stroke-width="1" stroke-dasharray="3 4"/>',
        f'  <circle cx="{cx:.0f}" cy="{cy:.0f}" r="{r_inner:.0f}" fill="url(#safeCore)" stroke="#10b981" stroke-width="1.3"/>',
        f'  <circle cx="{cx:.0f}" cy="{cy:.0f}" r="{r_core:.0f}" fill="none" stroke="#10b981" stroke-opacity="0.35" stroke-width="0.9"/>',
        f'  <line x1="{cx - r_outer - 12:.0f}" y1="{cy:.0f}" x2="{cx + r_outer + 12:.0f}" y2="{cy:.0f}" stroke="#1e293b" stroke-width="1"/>',
        f'  <line x1="{cx:.0f}" y1="{cy - r_outer - 12:.0f}" x2="{cx:.0f}" y2="{cy + r_outer + 12:.0f}" stroke="#1e293b" stroke-width="1"/>',
        "",
        '  <g class="radar-sweep">',
        f'    <path d="M {cx:.1f} {cy:.1f} L {sweep_x2:.1f} {sweep_y2:.1f} A {r_outer:.1f} {r_outer:.1f} 0 0 1 {sweep_x3:.1f} {sweep_y3:.1f} Z" fill="url(#sweepBeam)"/>',
        "  </g>",
        "",
        f'  <text x="{cx:.0f}" y="{cy - r_outer + 14:.0f}" text-anchor="middle" fill="#fda4af" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace" font-size="8.8" font-weight="700">0.0.0.0 / :: WILDCARD PERIMETER</text>',
        f'  <text x="{cx:.0f}" y="{cy + 4:.0f}" text-anchor="middle" fill="#6ee7b7" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace" font-size="8.5" font-weight="700">127.0.0.1 SAFE</text>',
        "",
        "  <!-- Plotted Socket Blips -->",
        *blip_elements,
        "",
        "  <!-- Radar Legend -->",
        '  <circle cx="42" cy="500" r="4.5" fill="#f43f5e"/>',
        '  <text x="53" y="503.5" fill="#cbd5e1" font-family="-apple-system, BlinkMacSystemFont, Segoe UI, Inter, sans-serif" font-size="10">0.0.0.0 Wildcard Exposed</text>',
        '  <circle cx="198" cy="500" r="4.5" fill="#f59e0b"/>',
        '  <text x="209" y="503.5" fill="#cbd5e1" font-family="-apple-system, BlinkMacSystemFont, Segoe UI, Inter, sans-serif" font-size="10">Orphan / Secret</text>',
        '  <circle cx="312" cy="500" r="4.5" fill="#10b981"/>',
        '  <text x="323" y="503.5" fill="#cbd5e1" font-family="-apple-system, BlinkMacSystemFont, Segoe UI, Inter, sans-serif" font-size="10">127.0.0.1 Loopback</text>',
        "",
        "  <!-- Right Pane: Ancestry & Git Repo Attribution Table -->",
        '  <rect x="440" y="68" width="504" height="456" rx="12" fill="#0b1221" fill-opacity="0.90" stroke="#1e293b" stroke-width="1"/>',
        '  <text x="456" y="92" fill="#e2e8f0" font-family="-apple-system, BlinkMacSystemFont, Segoe UI, Inter, sans-serif" font-size="11.5" font-weight="700" letter-spacing="0.5">&quot;WHY IS THIS RUNNING?&quot; ANCESTRY &amp; GIT ATTRIBUTION</text>',
        '  <text x="458" y="118" fill="#64748b" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace" font-size="9.2" font-weight="700">ENDPOINT</text>',
        '  <text x="560" y="118" fill="#64748b" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace" font-size="9.2" font-weight="700">STACK &amp; GIT REPO</text>',
        '  <text x="726" y="118" fill="#64748b" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace" font-size="9.2" font-weight="700">ANCESTRY CHAIN</text>',
        '  <text x="893" y="118" text-anchor="middle" fill="#64748b" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace" font-size="9.2" font-weight="700">AUDIT</text>',
        "",
        *row_elements,
        "",
        '  <rect x="450" y="482" width="478" height="28" rx="6" fill="#0f172a" stroke="#1e293b" stroke-width="0.8"/>',
        f'  <text x="689" y="500" text-anchor="middle" fill="#94a3b8" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace" font-size="9.6">{_esc(footer_summary)}</text>',
        "</svg>",
        "",
    ]
    return "\n".join(svg_lines)


def render_badge_svg(snapshot: RadarSnapshot) -> str:
    """Render a crisp shields.io-style vector score badge (`portradar | <score>/100 <grade>`)."""
    label = "portradar"
    value = f"{snapshot.score}/100 {snapshot.grade}"

    if snapshot.grade in {"A+", "A"}:
        right_color = "#10b981"
    elif snapshot.grade in {"B", "C"}:
        right_color = "#d97706"
    else:
        right_color = "#e11d48"

    left_w = 68
    right_w = max(66, len(value) * 7 + 14)
    total_w = left_w + right_w

    return "\n".join(
        [
            f'<svg xmlns="http://www.w3.org/2000/svg" width="{total_w}" height="20" role="img" '
            f'aria-label="{_esc(label)}: {_esc(value)}">',
            f"  <title>{_esc(label)}: {_esc(value)}</title>",
            '  <linearGradient id="s" x2="0" y2="100%">',
            '    <stop offset="0" stop-color="#bbb" stop-opacity=".1"/>',
            '    <stop offset="1" stop-opacity=".1"/>',
            "  </linearGradient>",
            f'  <clipPath id="r"><rect width="{total_w}" height="20" rx="3" fill="#fff"/></clipPath>',
            '  <g clip-path="url(#r)">',
            f'    <rect width="{left_w}" height="20" fill="#1e293b"/>',
            f'    <rect x="{left_w}" width="{right_w}" height="20" fill="{right_color}"/>',
            f'    <rect width="{total_w}" height="20" fill="url(#s)"/>',
            "  </g>",
            '  <g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" '
            'text-rendering="geometricPrecision" font-size="11">',
            f'    <text x="{left_w / 2:.1f}" y="14" fill="#010101" fill-opacity=".3">{_esc(label)}</text>',
            f'    <text x="{left_w / 2:.1f}" y="13">{_esc(label)}</text>',
            f'    <text x="{left_w + right_w / 2:.1f}" y="14" fill="#010101" fill-opacity=".3" font-weight="bold">{_esc(value)}</text>',
            f'    <text x="{left_w + right_w / 2:.1f}" y="13" font-weight="bold">{_esc(value)}</text>',
            "  </g>",
            "</svg>",
            "",
        ]
    )
