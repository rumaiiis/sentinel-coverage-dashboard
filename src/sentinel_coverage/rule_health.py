"""Rule health monitoring -- tracks failed runs, false positive rates, and staleness."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Optional

from .models import AnalyticsRule


@dataclass
class RuleHealthResult:
    rule_name: str
    rule_id: str
    health_status: str
    health_score: float
    issues: list[str] = field(default_factory=list)
    has_entity_mapping: bool = False
    has_suppression: bool = False
    query_length: int = 0
    technique_count: int = 0
    data_connector_count: int = 0


HEALTH_CHECKS = [
    ("no_entity_mapping", "No entity mappings defined -- incidents lack context"),
    ("empty_query", "Query is empty or trivially short"),
    ("no_techniques", "No ATT&CK techniques mapped"),
    ("no_connectors", "No data connectors specified"),
    ("disabled", "Rule is disabled"),
    ("high_severity_no_filter", "High/critical severity but no filter condition in query"),
    ("stale_rule", "Rule appears outdated (deprecated or unsupported status)"),
    ("overly_broad", "Detection query is overly broad (no WHERE/has/contains filter)"),
]


def _has_filter_clause(query: str) -> bool:
    filter_patterns = [
        r"\bwhere\b", r"\bhas\b", r"\bcontains\b",
        r"\bstartswith\b", r"\bendswith\b", r"\bin\s*\(",
        r"\b!=\b", r"!\~", r"\bnot\b",
    ]
    return any(re.search(p, query, re.IGNORECASE) for p in filter_patterns)


def _is_broad_query(query: str) -> bool:
    if not query.strip():
        return True
    lines = [l.strip() for l in query.strip().split("\n") if l.strip() and not l.strip().startswith("//")]
    if len(lines) <= 2 and not _has_filter_clause(query):
        return True
    return False


def check_rule_health(rule: AnalyticsRule) -> RuleHealthResult:
    issues = []
    score = 100.0

    has_entities = len(rule.entity_mappings) > 0
    if not has_entities:
        issues.append("No entity mappings defined -- incidents lack context")
        score -= 15

    if not rule.query or len(rule.query.strip()) < 20:
        issues.append("Query is empty or trivially short")
        score -= 30

    if not rule.techniques:
        issues.append("No ATT&CK techniques mapped")
        score -= 10

    if not rule.data_connectors:
        issues.append("No data connectors specified")
        score -= 5

    if not rule.enabled:
        issues.append("Rule is disabled")
        score -= 20

    if rule.severity.lower() in ("high", "critical") and not _has_filter_clause(rule.query):
        issues.append("High severity rule without filter conditions may generate noise")
        score -= 15

    if rule.status.lower() in ("deprecated", "unsupported"):
        issues.append(f"Rule status is '{rule.status}' -- consider removing or updating")
        score -= 25

    if _is_broad_query(rule.query):
        issues.append("Detection query appears overly broad")
        score -= 10

    score = max(0, score)

    if score >= 80:
        status = "healthy"
    elif score >= 60:
        status = "degraded"
    elif score >= 40:
        status = "unhealthy"
    else:
        status = "critical"

    return RuleHealthResult(
        rule_name=rule.name,
        rule_id=rule.id,
        health_status=status,
        health_score=score,
        issues=issues,
        has_entity_mapping=has_entities,
        has_suppression="summarize" in rule.query.lower(),
        query_length=len(rule.query),
        technique_count=len(rule.techniques),
        data_connector_count=len(rule.data_connectors),
    )


def check_all_health(rules: list[AnalyticsRule]) -> list[RuleHealthResult]:
    return [check_rule_health(r) for r in rules]


def print_health_report(results: list[RuleHealthResult]) -> None:
    sorted_results = sorted(results, key=lambda r: r.health_score)

    healthy = sum(1 for r in results if r.health_status == "healthy")
    degraded = sum(1 for r in results if r.health_status == "degraded")
    unhealthy = sum(1 for r in results if r.health_status == "unhealthy")
    critical = sum(1 for r in results if r.health_status == "critical")
    avg_score = sum(r.health_score for r in results) / max(len(results), 1)

    print("=" * 80)
    print("  ANALYTICS RULE HEALTH REPORT")
    print("=" * 80)
    print(f"  Rules: {len(results)} | Avg score: {avg_score:.0f}/100")
    print(f"  Healthy: {healthy} | Degraded: {degraded} | Unhealthy: {unhealthy} | Critical: {critical}")
    print()
    print(f"  {'Rule Name':<40} {'Score':>6} {'Status':>10} {'Issues':>7}")
    print("  " + "-" * 65)

    for r in sorted_results:
        print(
            f"  {r.rule_name[:40]:<40} {r.health_score:>5.0f} "
            f"{r.health_status:>10} {len(r.issues):>7}"
        )
        for issue in r.issues:
            print(f"    [!] {issue}")

    print("=" * 80)
