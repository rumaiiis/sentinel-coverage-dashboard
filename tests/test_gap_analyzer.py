from __future__ import annotations

from sentinel_coverage.attack_mapper import build_coverage_matrix
from sentinel_coverage.gap_analyzer import (
    IDENTITY_PRIORITY,
    PHISHING_PRIORITY,
    RANSOMWARE_PRIORITY,
    analyze_all_gaps,
    find_gaps,
)
from sentinel_coverage.models import AnalyticsRule, AttackCoverage


def test_finds_ransomware_gaps(demo_rules: list[AnalyticsRule]) -> None:
    coverage = build_coverage_matrix(demo_rules)
    gaps = find_gaps(coverage, RANSOMWARE_PRIORITY, "critical")
    gap_ids = {g.technique_id for g in gaps}
    assert "T1486" in gap_ids
    assert "T1490" in gap_ids
    assert "T1489" in gap_ids


def test_finds_phishing_gaps(demo_rules: list[AnalyticsRule]) -> None:
    coverage = build_coverage_matrix(demo_rules)
    gaps = find_gaps(coverage, PHISHING_PRIORITY, "high")
    gap_ids = {g.technique_id for g in gaps}
    assert "T1566.003" in gap_ids


def test_covered_technique_not_in_gaps() -> None:
    coverage = [
        AttackCoverage(
            tactic="CredentialAccess",
            technique_id="T1110",
            technique_name="Brute Force",
            rules=["Rule1"],
            count=1,
        )
    ]
    gaps = find_gaps(coverage, IDENTITY_PRIORITY, "high")
    gap_ids = {g.technique_id for g in gaps}
    assert "T1110" not in gap_ids


def test_analyze_all_deduplicates(demo_rules: list[AnalyticsRule]) -> None:
    coverage = build_coverage_matrix(demo_rules)
    gaps = analyze_all_gaps(demo_rules, coverage)
    technique_ids = [g.technique_id for g in gaps]
    assert len(technique_ids) == len(set(technique_ids))


def test_gaps_sorted_by_priority(demo_rules: list[AnalyticsRule]) -> None:
    coverage = build_coverage_matrix(demo_rules)
    gaps = analyze_all_gaps(demo_rules, coverage)
    priorities = [g.priority for g in gaps]
    priority_order = {"critical": 0, "high": 1, "medium": 2}
    mapped = [priority_order.get(p, 3) for p in priorities]
    assert mapped == sorted(mapped)


def test_no_gaps_when_fully_covered() -> None:
    coverage = []
    for tid, name in RANSOMWARE_PRIORITY.items():
        coverage.append(
            AttackCoverage(
                tactic="Various", technique_id=tid,
                technique_name=name, rules=["Rule"], count=1,
            )
        )
    gaps = find_gaps(coverage, RANSOMWARE_PRIORITY, "critical")
    assert len(gaps) == 0
