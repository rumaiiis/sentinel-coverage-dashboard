from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class AnalyticsRule:
    """A single Sentinel analytics rule."""

    id: str
    name: str
    description: str = ""
    severity: str = "Medium"
    status: str = "Available"
    tactics: list[str] = field(default_factory=list)
    techniques: list[str] = field(default_factory=list)
    query: str = ""
    query_frequency: str = ""
    data_connectors: list[str] = field(default_factory=list)
    entity_mappings: list[dict[str, Any]] = field(default_factory=list)
    enabled: bool = True


@dataclass
class AttackCoverage:
    """Coverage for a single ATT&CK technique."""

    tactic: str
    technique_id: str
    technique_name: str
    rules: list[str] = field(default_factory=list)
    count: int = 0


@dataclass
class CoverageGap:
    """A missing detection for a high-priority technique."""

    technique_id: str
    technique_name: str
    tactic: str
    priority: str = "medium"
    reason: str = ""


@dataclass
class QualityFinding:
    """A quality issue found in an analytics rule."""

    rule_name: str
    issue: str
    severity: str = "medium"
    recommendation: str = ""


@dataclass
class LogSourceCheck:
    """A KQL health-check query template for a log source."""

    table_name: str
    kql_query: str
    description: str = ""


@dataclass
class DashboardReport:
    """Full dashboard report output."""

    rules: list[AnalyticsRule] = field(default_factory=list)
    coverage: list[AttackCoverage] = field(default_factory=list)
    gaps: list[CoverageGap] = field(default_factory=list)
    quality_findings: list[QualityFinding] = field(default_factory=list)
    log_source_checks: list[LogSourceCheck] = field(default_factory=list)
    summary: dict[str, Any] = field(default_factory=dict)
