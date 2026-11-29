from __future__ import annotations

from sentinel_coverage.models import AnalyticsRule
from sentinel_coverage.quality_checker import (
    check_disabled_rule,
    check_high_severity_high_frequency,
    check_missing_attack_mapping,
    check_missing_description,
    check_missing_entity_mappings,
    check_overly_broad_query,
    run_quality_checks,
)


def test_missing_entity_mappings(rule_no_entities: AnalyticsRule) -> None:
    finding = check_missing_entity_mappings(rule_no_entities)
    assert finding is not None
    assert "entity" in finding.issue.lower()


def test_entity_mappings_present(sample_rule: AnalyticsRule) -> None:
    finding = check_missing_entity_mappings(sample_rule)
    assert finding is None


def test_missing_attack_mapping(rule_no_attack: AnalyticsRule) -> None:
    finding = check_missing_attack_mapping(rule_no_attack)
    assert finding is not None
    assert "ATT&CK" in finding.issue


def test_attack_mapping_present(sample_rule: AnalyticsRule) -> None:
    finding = check_missing_attack_mapping(sample_rule)
    assert finding is None


def test_disabled_rule(rule_disabled: AnalyticsRule) -> None:
    finding = check_disabled_rule(rule_disabled)
    assert finding is not None
    assert "disabled" in finding.issue.lower()


def test_enabled_rule(sample_rule: AnalyticsRule) -> None:
    finding = check_disabled_rule(sample_rule)
    assert finding is None


def test_missing_description() -> None:
    rule = AnalyticsRule(id="x", name="Short", description="too short")
    finding = check_missing_description(rule)
    assert finding is not None


def test_adequate_description(sample_rule: AnalyticsRule) -> None:
    finding = check_missing_description(sample_rule)
    assert finding is None


def test_broad_query_no_where() -> None:
    rule = AnalyticsRule(id="x", name="Broad", query="SecurityEvent")
    finding = check_overly_broad_query(rule)
    assert finding is not None
    assert "where" in finding.issue.lower()


def test_empty_query() -> None:
    rule = AnalyticsRule(id="x", name="Empty", query="")
    finding = check_overly_broad_query(rule)
    assert finding is not None
    assert "empty" in finding.issue.lower()


def test_good_query(sample_rule: AnalyticsRule) -> None:
    finding = check_overly_broad_query(sample_rule)
    assert finding is None


def test_high_severity_high_frequency() -> None:
    rule = AnalyticsRule(
        id="x", name="Noisy", severity="High",
        query_frequency="5m", query="x | where y",
    )
    finding = check_high_severity_high_frequency(rule)
    assert finding is not None


def test_run_quality_checks_on_demo(demo_rules: list[AnalyticsRule]) -> None:
    findings = run_quality_checks(demo_rules)
    assert isinstance(findings, list)
    for f in findings:
        assert f.rule_name
        assert f.issue
