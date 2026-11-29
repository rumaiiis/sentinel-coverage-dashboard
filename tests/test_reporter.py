from __future__ import annotations

from pathlib import Path

from sentinel_coverage.attack_mapper import build_coverage_matrix, build_tactic_heatmap
from sentinel_coverage.gap_analyzer import analyze_all_gaps
from sentinel_coverage.log_source_health import generate_health_checks
from sentinel_coverage.models import AnalyticsRule, DashboardReport
from sentinel_coverage.quality_checker import run_quality_checks
from sentinel_coverage.reporter import (
    generate_html_dashboard,
    generate_markdown_report,
    write_reports,
)


def _build_report(rules: list[AnalyticsRule]) -> DashboardReport:
    coverage = build_coverage_matrix(rules)
    heatmap = build_tactic_heatmap(rules)
    gaps = analyze_all_gaps(rules, coverage)
    quality = run_quality_checks(rules)
    checks = generate_health_checks(rules)
    unique_tactics = set()
    for r in rules:
        for t in r.tactics:
            unique_tactics.add(t)
    return DashboardReport(
        rules=rules,
        coverage=coverage,
        gaps=gaps,
        quality_findings=quality,
        log_source_checks=checks,
        summary={
            "total_rules": len(rules),
            "tactics_covered": len(unique_tactics),
            "techniques_covered": len(coverage),
            "total_gaps": len(gaps),
            "quality_issues": len(quality),
            "tactic_heatmap": heatmap,
        },
    )


def test_html_dashboard_contains_title(demo_rules: list[AnalyticsRule]) -> None:
    report = _build_report(demo_rules)
    html = generate_html_dashboard(report)
    assert "Sentinel Detection Coverage Dashboard" in html
    assert "15" in html


def test_html_dashboard_has_heatmap(demo_rules: list[AnalyticsRule]) -> None:
    report = _build_report(demo_rules)
    html = generate_html_dashboard(report)
    assert "Credential Access" in html or "CredentialAccess" in html


def test_html_dashboard_has_rule_inventory(demo_rules: list[AnalyticsRule]) -> None:
    report = _build_report(demo_rules)
    html = generate_html_dashboard(report)
    assert "Rule Inventory" in html
    assert "Brute Force" in html


def test_markdown_report_has_summary(demo_rules: list[AnalyticsRule]) -> None:
    report = _build_report(demo_rules)
    md = generate_markdown_report(report)
    assert "Executive Summary" in md
    assert "Total analytics rules" in md


def test_markdown_report_has_gaps(demo_rules: list[AnalyticsRule]) -> None:
    report = _build_report(demo_rules)
    md = generate_markdown_report(report)
    assert "Coverage Gaps" in md


def test_write_reports_creates_files(
    demo_rules: list[AnalyticsRule], tmp_path: Path
) -> None:
    report = _build_report(demo_rules)
    written = write_reports(report, tmp_path, ["html", "md", "json"])
    assert len(written) == 3
    for path in written:
        assert path.exists()
        assert path.stat().st_size > 0


def test_write_reports_html_only(
    demo_rules: list[AnalyticsRule], tmp_path: Path
) -> None:
    report = _build_report(demo_rules)
    written = write_reports(report, tmp_path, ["html"])
    assert len(written) == 1
    assert written[0].name == "dashboard.html"
