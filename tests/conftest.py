from __future__ import annotations

from pathlib import Path

import pytest

from sentinel_coverage.models import AnalyticsRule
from sentinel_coverage.rule_loader import load_rules_from_directory


@pytest.fixture
def demo_rules_dir() -> Path:
    """Path to the bundled demo rules."""
    return Path(__file__).resolve().parent.parent / "samples" / "demo-rules"


@pytest.fixture
def demo_rules(demo_rules_dir: Path) -> list[AnalyticsRule]:
    """Load all demo rules."""
    return load_rules_from_directory(demo_rules_dir)


@pytest.fixture
def sample_rule() -> AnalyticsRule:
    """A minimal sample rule for unit tests."""
    return AnalyticsRule(
        id="test-001",
        name="Test Rule",
        description="A test detection rule for unit testing",
        severity="High",
        status="Available",
        tactics=["CredentialAccess"],
        techniques=["T1110.001"],
        query='SigninLogs | where ResultType != "0"',
        query_frequency="1h",
        data_connectors=["SigninLogs"],
        entity_mappings=[{"entityType": "Account", "fieldMappings": []}],
        enabled=True,
    )


@pytest.fixture
def rule_no_entities() -> AnalyticsRule:
    """A rule without entity mappings."""
    return AnalyticsRule(
        id="test-002",
        name="No Entity Rule",
        description="Missing entity mappings",
        severity="Medium",
        tactics=["Execution"],
        techniques=["T1059.001"],
        query='SecurityEvent | where EventID == 4688',
        entity_mappings=[],
        enabled=True,
    )


@pytest.fixture
def rule_no_attack() -> AnalyticsRule:
    """A rule without ATT&CK mappings."""
    return AnalyticsRule(
        id="test-003",
        name="No ATT&CK Rule",
        description="Missing ATT&CK mapping",
        severity="Low",
        tactics=[],
        techniques=[],
        query='SecurityEvent | where EventID == 1102',
        entity_mappings=[{"entityType": "Host", "fieldMappings": []}],
        enabled=True,
    )


@pytest.fixture
def rule_disabled() -> AnalyticsRule:
    """A disabled rule."""
    return AnalyticsRule(
        id="test-004",
        name="Disabled Rule",
        description="This rule is disabled",
        severity="High",
        status="Disabled",
        tactics=["DefenseEvasion"],
        techniques=["T1562.001"],
        query='SecurityEvent | where EventID == 4688',
        enabled=False,
    )
