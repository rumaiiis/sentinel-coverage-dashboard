from __future__ import annotations

from sentinel_coverage.attack_mapper import (
    build_coverage_matrix,
    build_tactic_heatmap,
    get_technique_name,
    get_technique_tactic,
)
from sentinel_coverage.models import AnalyticsRule


def test_technique_lookup_known() -> None:
    assert get_technique_name("T1110.001") == "Password Guessing"
    assert get_technique_tactic("T1110.001") == "CredentialAccess"


def test_technique_lookup_unknown() -> None:
    assert get_technique_name("T9999") == "T9999"
    assert get_technique_tactic("T9999") == "Unknown"


def test_build_coverage_matrix(demo_rules: list[AnalyticsRule]) -> None:
    coverage = build_coverage_matrix(demo_rules)
    assert len(coverage) > 0
    technique_ids = {c.technique_id for c in coverage}
    assert "T1110.001" in technique_ids


def test_coverage_matrix_counts(demo_rules: list[AnalyticsRule]) -> None:
    coverage = build_coverage_matrix(demo_rules)
    for cov in coverage:
        assert cov.count > 0
        assert len(cov.rules) == cov.count


def test_build_tactic_heatmap(demo_rules: list[AnalyticsRule]) -> None:
    heatmap = build_tactic_heatmap(demo_rules)
    assert "CredentialAccess" in heatmap
    assert heatmap["CredentialAccess"] > 0


def test_heatmap_includes_all_tactics() -> None:
    heatmap = build_tactic_heatmap([])
    assert len(heatmap) == 11
    for count in heatmap.values():
        assert count == 0


def test_disabled_rules_excluded() -> None:
    enabled = AnalyticsRule(
        id="e1", name="Enabled", tactics=["Execution"],
        techniques=["T1059"], enabled=True,
    )
    disabled = AnalyticsRule(
        id="d1", name="Disabled", tactics=["Execution"],
        techniques=["T1059"], enabled=False,
    )
    coverage = build_coverage_matrix([enabled, disabled])
    assert len(coverage) == 1
    assert coverage[0].count == 1
