from __future__ import annotations

import html
import json
import math
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from .attack_mapper import TACTIC_ORDER
from .models import (
    AttackCoverage,
    CoverageGap,
    DashboardReport,
    LogSourceCheck,
    QualityFinding,
)

_SEVERITY_COLORS = {
    "critical": "#e74c3c",
    "high": "#e67e22",
    "medium": "#f1c40f",
    "low": "#3498db",
    "info": "#95a5a6",
}


def _build_coverage_gauge_svg(covered: int, total: int, size: int = 160) -> str:
    """Build a radial gauge showing coverage percentage."""
    if total == 0:
        return ""
    pct = (covered / total) * 100
    cx, cy, r = size // 2, size // 2, size // 2 - 14
    circumference = 2 * math.pi * r
    filled = (pct / 100) * circumference

    if pct >= 70:
        color = "#3fb950"
    elif pct >= 40:
        color = "#d29922"
    else:
        color = "#f85149"

    return (
        f'<svg width="{size}" height="{size}" xmlns="http://www.w3.org/2000/svg">'
        f'<circle cx="{cx}" cy="{cy}" r="{r}" fill="none" stroke="#30363d" stroke-width="14"/>'
        f'<circle cx="{cx}" cy="{cy}" r="{r}" fill="none" stroke="{color}" stroke-width="14" '
        f'stroke-dasharray="{filled:.1f} {circumference:.1f}" stroke-linecap="round" '
        f'transform="rotate(-90 {cx} {cy})"/>'
        f'<text x="{cx}" y="{cy - 2}" fill="#e6edf3" font-size="22" text-anchor="middle" '
        f'font-family="monospace" font-weight="bold">{pct:.0f}%</text>'
        f'<text x="{cx}" y="{cy + 18}" fill="#8b949e" font-size="11" text-anchor="middle" '
        f'font-family="monospace">{covered}/{total}</text>'
        f'</svg>'
    )


def _build_quality_bar_svg(findings: list[QualityFinding], width: int = 400) -> str:
    """Build a severity distribution bar chart for quality findings."""
    if not findings:
        return ""
    sev_counts: Counter[str] = Counter()
    for f in findings:
        sev_counts[f.severity] += 1
    if not sev_counts:
        return ""

    bar_h = 28
    gap = 6
    label_w = 100
    chart_w = width - label_w - 50
    total_h = len(sev_counts) * (bar_h + gap) + gap
    max_val = max(sev_counts.values()) or 1

    lines = [f'<svg width="{width}" height="{total_h}" xmlns="http://www.w3.org/2000/svg">']
    y = gap
    for sev in ("critical", "high", "medium", "low", "info"):
        count = sev_counts.get(sev, 0)
        if count == 0:
            continue
        bar_w = int((count / max_val) * chart_w)
        color = _SEVERITY_COLORS.get(sev, "#95a5a6")
        lines.append(
            f'<text x="{label_w - 8}" y="{y + bar_h - 10}" fill="{color}" '
            f'font-size="12" text-anchor="end" font-family="monospace">'
            f'{sev.upper()}</text>'
            f'<rect x="{label_w}" y="{y}" width="{bar_w}" height="{bar_h - 4}" '
            f'rx="3" fill="{color}" opacity="0.8"/>'
            f'<text x="{label_w + bar_w + 6}" y="{y + bar_h - 10}" fill="#eee" '
            f'font-size="12" font-family="monospace">{count}</text>'
        )
        y += bar_h + gap
    lines.append("</svg>")
    return "\n".join(lines)


def _build_gap_priority_donut_svg(gaps: list[CoverageGap], size: int = 160) -> str:
    """Build a donut chart showing gap priorities."""
    if not gaps:
        return ""
    priority_counts: Counter[str] = Counter()
    for g in gaps:
        priority_counts[g.priority] += 1
    total = sum(priority_counts.values())
    if total == 0:
        return ""

    cx, cy, r = size // 2, size // 2, size // 2 - 16
    circumference = 2 * math.pi * r
    offset = 0
    slices, legend = [], []

    for priority in ("critical", "high", "medium", "low"):
        count = priority_counts.get(priority, 0)
        if count == 0:
            continue
        pct = count / total
        dash = pct * circumference
        color = _SEVERITY_COLORS.get(priority, "#95a5a6")
        slices.append(
            f'<circle cx="{cx}" cy="{cy}" r="{r}" fill="none" '
            f'stroke="{color}" stroke-width="24" '
            f'stroke-dasharray="{dash:.1f} {circumference - dash:.1f}" '
            f'stroke-dashoffset="{-offset:.1f}" '
            f'transform="rotate(-90 {cx} {cy})"/>'
        )
        offset += dash
        legend.append(
            f'<text x="{size + 8}" y="{24 + len(legend) * 18}" fill="{color}" '
            f'font-size="11" font-family="monospace">'
            f'● {priority} ({count})</text>'
        )

    return (
        f'<svg width="{size + 120}" height="{max(size, 24 + len(legend) * 18)}" '
        f'xmlns="http://www.w3.org/2000/svg">'
        f'<circle cx="{cx}" cy="{cy}" r="{r - 12}" fill="#0d1117"/>'
        + "".join(slices)
        + f'<text x="{cx}" y="{cy + 5}" fill="#e6edf3" font-size="18" '
        f'text-anchor="middle" font-family="monospace" font-weight="bold">'
        f'{total}</text>'
        + "".join(legend) + "</svg>"
    )


def generate_html_dashboard(report: DashboardReport) -> str:
    """Generate a static HTML dashboard."""
    s = report.summary
    tactics_covered = s.get("tactics_covered", 0)
    techniques_covered = s.get("techniques_covered", 0)
    total_rules = s.get("total_rules", 0)
    total_gaps = s.get("total_gaps", 0)
    quality_issues = s.get("quality_issues", 0)
    tactic_heatmap = s.get("tactic_heatmap", {})

    findings_html = _render_quality_findings(report.quality_findings)
    gaps_html = _render_gaps(report.gaps)
    rules_html = _render_rule_inventory(report.rules)
    heatmap_html = _render_tactic_heatmap(tactic_heatmap)
    coverage_html = _render_coverage_table(report.coverage)
    kql_html = _render_log_source_checks(report.log_source_checks)

    coverage_gauge = _build_coverage_gauge_svg(techniques_covered, techniques_covered + total_gaps)
    quality_bar = _build_quality_bar_svg(report.quality_findings)
    gap_donut = _build_gap_priority_donut_svg(report.gaps)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sentinel Detection Coverage Dashboard</title>
<style>
:root {{
    --bg: #0d1117;
    --surface: #161b22;
    --border: #30363d;
    --text: #e6edf3;
    --text-muted: #8b949e;
    --accent: #58a6ff;
    --green: #3fb950;
    --yellow: #d29922;
    --orange: #db6d28;
    --red: #f85149;
}}
* {{ box-sizing: border-box; margin: 0; padding: 0; }}
body {{
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Helvetica, Arial, sans-serif;
    background: var(--bg);
    color: var(--text);
    line-height: 1.6;
    padding: 24px;
    max-width: 1400px;
    margin: 0 auto;
}}
h1 {{ font-size: 1.8rem; margin-bottom: 8px; }}
h2 {{ font-size: 1.3rem; margin: 32px 0 16px; border-bottom: 1px solid var(--border); padding-bottom: 8px; }}
h3 {{ font-size: 1.1rem; margin: 16px 0 8px; }}
.subtitle {{ color: var(--text-muted); font-size: 0.9rem; margin-bottom: 24px; }}
.cards {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
    gap: 16px;
    margin-bottom: 32px;
}}
.card {{
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 20px;
    text-align: center;
}}
.card .value {{
    font-size: 2.4rem;
    font-weight: 700;
    color: var(--accent);
}}
.card .label {{
    font-size: 0.85rem;
    color: var(--text-muted);
    margin-top: 4px;
}}
.card.warning .value {{ color: var(--orange); }}
.card.danger .value {{ color: var(--red); }}
table {{
    width: 100%;
    border-collapse: collapse;
    margin-bottom: 24px;
    font-size: 0.9rem;
}}
th, td {{
    padding: 10px 12px;
    text-align: left;
    border-bottom: 1px solid var(--border);
}}
th {{
    background: var(--surface);
    font-weight: 600;
    position: sticky;
    top: 0;
}}
tr:hover {{ background: rgba(88, 166, 255, 0.05); }}
.badge {{
    display: inline-block;
    padding: 2px 8px;
    border-radius: 12px;
    font-size: 0.75rem;
    font-weight: 600;
    text-transform: uppercase;
}}
.badge-critical {{ background: var(--red); color: #fff; }}
.badge-high {{ background: var(--orange); color: #fff; }}
.badge-medium {{ background: var(--yellow); color: #000; }}
.badge-low {{ background: var(--accent); color: #000; }}
.heatmap-cell {{
    display: inline-block;
    min-width: 90px;
    padding: 8px 12px;
    margin: 4px;
    border-radius: 6px;
    text-align: center;
    font-size: 0.85rem;
    font-weight: 600;
}}
.heatmap-row {{ display: flex; flex-wrap: wrap; gap: 4px; margin-bottom: 16px; }}
pre {{
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 16px;
    overflow-x: auto;
    font-size: 0.85rem;
    margin-bottom: 16px;
    white-space: pre-wrap;
    word-wrap: break-word;
}}
.section {{ margin-bottom: 40px; }}
footer {{ color: var(--text-muted); font-size: 0.8rem; margin-top: 48px; text-align: center; }}
</style>
</head>
<body>

<h1>Sentinel Detection Coverage Dashboard</h1>
<p class="subtitle">Generated {datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")}</p>

<div class="cards">
    <div class="card">
        <div class="value">{total_rules}</div>
        <div class="label">Analytics Rules</div>
    </div>
    <div class="card">
        <div class="value">{tactics_covered}</div>
        <div class="label">Tactics Covered</div>
    </div>
    <div class="card">
        <div class="value">{techniques_covered}</div>
        <div class="label">Techniques Covered</div>
    </div>
    <div class="card {'warning' if total_gaps > 0 else ''}">
        <div class="value">{total_gaps}</div>
        <div class="label">Coverage Gaps</div>
    </div>
    <div class="card {'danger' if quality_issues > 0 else ''}">
        <div class="value">{quality_issues}</div>
        <div class="label">Quality Issues</div>
    </div>
</div>

<div class="section">
<h2>Tactic Coverage Heatmap</h2>
<div style="display:flex;gap:32px;align-items:flex-start;flex-wrap:wrap;margin-bottom:24px;">
  <div>{coverage_gauge}</div>
  <div>{gap_donut}</div>
</div>
{heatmap_html}
</div>

<div class="section">
<h2>Technique Coverage</h2>
{coverage_html}
</div>

<div class="section">
<h2>Coverage Gaps (High-Priority Techniques)</h2>
{gaps_html if report.gaps else '<p style="color: var(--green);">No gaps found in high-priority technique lists.</p>'}
</div>

<div class="section">
<h2>Rule Quality Issues</h2>
{f'<div style="margin-bottom:16px;">{quality_bar}</div>' if quality_bar else ''}
{findings_html if report.quality_findings else '<p style="color: var(--green);">No quality issues found.</p>'}
</div>

<div class="section">
<h2>Rule Inventory</h2>
{rules_html}
</div>

<div class="section">
<h2>Log Source Health Queries</h2>
<p style="color: var(--text-muted); margin-bottom: 16px;">Run these KQL queries in your Sentinel workspace to check log source health.</p>
{kql_html}
</div>

<footer>
    Sentinel Coverage Dashboard v0.1.0
</footer>

</body>
</html>"""


def _render_tactic_heatmap(heatmap: dict[str, int]) -> str:
    """Render the tactic heatmap as colored cells."""
    cells = []
    for tactic in TACTIC_ORDER:
        count = heatmap.get(tactic, 0)
        if count == 0:
            bg = "#30363d"
            fg = "#8b949e"
        elif count <= 2:
            bg = "#d29922"
            fg = "#000"
        elif count <= 4:
            bg = "#db6d28"
            fg = "#fff"
        else:
            bg = "#3fb950"
            fg = "#000"

        display = tactic
        for i, c in enumerate(tactic):
            if c.isupper() and i > 0:
                display = tactic[:i] + " " + tactic[i:]
                break

        cells.append(
            f'<div class="heatmap-cell" style="background:{bg};color:{fg};">'
            f"{html.escape(display)}<br>{count} rules</div>"
        )
    return f'<div class="heatmap-row">{"".join(cells)}</div>'


def _render_coverage_table(coverage: list[AttackCoverage]) -> str:
    """Render the technique coverage table."""
    if not coverage:
        return "<p>No technique coverage data.</p>"

    rows = []
    for cov in sorted(coverage, key=lambda c: c.technique_id):
        rules_str = html.escape(", ".join(cov.rules))
        rows.append(
            f"<tr><td>{html.escape(cov.technique_id)}</td>"
            f"<td>{html.escape(cov.technique_name)}</td>"
            f"<td>{html.escape(cov.tactic)}</td>"
            f"<td>{cov.count}</td>"
            f"<td>{rules_str}</td></tr>"
        )
    return (
        "<table><thead><tr><th>Technique</th><th>Name</th><th>Tactic</th>"
        "<th>Rules</th><th>Rule Names</th></tr></thead>"
        f"<tbody>{''.join(rows)}</tbody></table>"
    )


def _render_gaps(gaps: list[CoverageGap]) -> str:
    """Render the coverage gaps table."""
    rows = []
    for gap in gaps:
        badge_class = f"badge-{gap.priority}"
        rows.append(
            f'<tr><td><span class="badge {badge_class}">{html.escape(gap.priority)}</span></td>'
            f"<td>{html.escape(gap.technique_id)}</td>"
            f"<td>{html.escape(gap.technique_name)}</td>"
            f"<td>{html.escape(gap.tactic)}</td>"
            f"<td>{html.escape(gap.reason)}</td></tr>"
        )
    return (
        "<table><thead><tr><th>Priority</th><th>Technique</th><th>Name</th>"
        "<th>Tactic</th><th>Gap Reason</th></tr></thead>"
        f"<tbody>{''.join(rows)}</tbody></table>"
    )


def _render_quality_findings(findings: list[QualityFinding]) -> str:
    """Render quality findings table."""
    rows = []
    for f in findings:
        badge_class = f"badge-{f.severity}"
        rows.append(
            f'<tr><td><span class="badge {badge_class}">{html.escape(f.severity)}</span></td>'
            f"<td>{html.escape(f.rule_name)}</td>"
            f"<td>{html.escape(f.issue)}</td>"
            f"<td>{html.escape(f.recommendation)}</td></tr>"
        )
    return (
        "<table><thead><tr><th>Severity</th><th>Rule</th>"
        "<th>Issue</th><th>Recommendation</th></tr></thead>"
        f"<tbody>{''.join(rows)}</tbody></table>"
    )


def _render_rule_inventory(rules: list) -> str:
    """Render the full rule inventory table."""
    rows = []
    for rule in sorted(rules, key=lambda r: r.name):
        tactics = html.escape(", ".join(rule.tactics))
        techniques = html.escape(", ".join(rule.techniques))
        connectors = html.escape(", ".join(rule.data_connectors))
        status = "Enabled" if rule.enabled else "Disabled"
        badge_class = f"badge-{rule.severity.lower()}"
        rows.append(
            f"<tr><td>{html.escape(rule.name)}</td>"
            f'<td><span class="badge {badge_class}">{html.escape(rule.severity)}</span></td>'
            f"<td>{status}</td>"
            f"<td>{tactics}</td>"
            f"<td>{techniques}</td>"
            f"<td>{connectors}</td></tr>"
        )
    return (
        "<table><thead><tr><th>Rule Name</th><th>Severity</th><th>Status</th>"
        "<th>Tactics</th><th>Techniques</th><th>Data Sources</th></tr></thead>"
        f"<tbody>{''.join(rows)}</tbody></table>"
    )


def _render_log_source_checks(checks: list[LogSourceCheck]) -> str:
    """Render log source health check KQL queries."""
    sections = []
    for check in checks:
        sections.append(
            f"<h3>{html.escape(check.description)}</h3>\n"
            f"<pre>{html.escape(check.kql_query)}</pre>"
        )
    return "\n".join(sections)


def generate_markdown_report(report: DashboardReport) -> str:
    """Generate a Markdown report for a SOC manager."""
    s = report.summary
    lines: list[str] = []
    lines.append("# Sentinel Detection Coverage Report\n")
    lines.append(f"Generated: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}\n")

    lines.append("## Executive Summary\n")
    lines.append(f"- **Total analytics rules:** {s.get('total_rules', 0)}")
    lines.append(f"- **Tactics covered:** {s.get('tactics_covered', 0)} of {len(TACTIC_ORDER)}")
    lines.append(f"- **Techniques covered:** {s.get('techniques_covered', 0)}")
    lines.append(f"- **Coverage gaps (high-priority):** {s.get('total_gaps', 0)}")
    lines.append(f"- **Quality issues:** {s.get('quality_issues', 0)}")
    lines.append("")

    if report.gaps:
        lines.append("## Coverage Gaps\n")
        lines.append("| Priority | Technique | Name | Tactic |")
        lines.append("| --- | --- | --- | --- |")
        for gap in report.gaps:
            lines.append(
                f"| {gap.priority} | {gap.technique_id} | {gap.technique_name} | {gap.tactic} |"
            )
        lines.append("")

    if report.quality_findings:
        lines.append("## Quality Issues\n")
        lines.append("| Severity | Rule | Issue | Recommendation |")
        lines.append("| --- | --- | --- | --- |")
        for f in report.quality_findings:
            lines.append(
                f"| {f.severity} | {f.rule_name} | {f.issue} | {f.recommendation} |"
            )
        lines.append("")

    if report.coverage:
        lines.append("## Technique Coverage\n")
        lines.append("| Technique | Name | Tactic | Rules |")
        lines.append("| --- | --- | --- | --- |")
        for cov in sorted(report.coverage, key=lambda c: c.technique_id):
            rules_str = ", ".join(cov.rules)
            lines.append(
                f"| {cov.technique_id} | {cov.technique_name} | {cov.tactic} | {rules_str} |"
            )
        lines.append("")

    lines.append("## Rule Inventory\n")
    lines.append("| Rule | Severity | Tactics | Techniques |")
    lines.append("| --- | --- | --- | --- |")
    for rule in sorted(report.rules, key=lambda r: r.name):
        tactics = ", ".join(rule.tactics)
        techniques = ", ".join(rule.techniques)
        lines.append(f"| {rule.name} | {rule.severity} | {tactics} | {techniques} |")
    lines.append("")

    return "\n".join(lines)


def write_reports(
    report: DashboardReport,
    output_dir: Path,
    formats: list[str],
) -> list[Path]:
    """Write report files to the output directory."""
    output_dir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []

    if "html" in formats:
        html_path = output_dir / "dashboard.html"
        html_path.write_text(generate_html_dashboard(report), encoding="utf-8")
        written.append(html_path)

    if "md" in formats:
        md_path = output_dir / "report.md"
        md_path.write_text(generate_markdown_report(report), encoding="utf-8")
        written.append(md_path)

    if "json" in formats:
        json_path = output_dir / "report.json"
        json_path.write_text(
            json.dumps(report.summary, indent=2, default=str),
            encoding="utf-8",
        )
        written.append(json_path)

    return written
