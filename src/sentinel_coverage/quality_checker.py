from __future__ import annotations

from .models import AnalyticsRule, QualityFinding


def check_missing_entity_mappings(rule: AnalyticsRule) -> QualityFinding | None:
    """Flag rules without entity mappings."""
    if not rule.entity_mappings:
        return QualityFinding(
            rule_name=rule.name,
            issue="No entity mappings defined",
            severity="medium",
            recommendation=(
                "Add entityMappings so Sentinel can correlate alerts with "
                "entities (accounts, hosts, IPs) for investigation."
            ),
        )
    return None


def check_missing_attack_mapping(rule: AnalyticsRule) -> QualityFinding | None:
    """Flag rules without ATT&CK tactics or techniques."""
    if not rule.tactics and not rule.techniques:
        return QualityFinding(
            rule_name=rule.name,
            issue="No MITRE ATT&CK mapping (no tactics or techniques)",
            severity="medium",
            recommendation=(
                "Map this rule to at least one ATT&CK tactic and technique "
                "so it appears in coverage reports and Navigator layers."
            ),
        )
    return None


def check_disabled_rule(rule: AnalyticsRule) -> QualityFinding | None:
    """Flag disabled rules."""
    if not rule.enabled or rule.status.lower() == "disabled":
        return QualityFinding(
            rule_name=rule.name,
            issue="Rule is disabled",
            severity="high",
            recommendation=(
                "Review whether this rule should be re-enabled. "
                "If it was disabled due to noise, consider tuning the query "
                "rather than leaving the gap."
            ),
        )
    return None


def check_missing_description(rule: AnalyticsRule) -> QualityFinding | None:
    """Flag rules without a meaningful description."""
    if not rule.description or len(rule.description.strip()) < 20:
        return QualityFinding(
            rule_name=rule.name,
            issue="Missing or very short description",
            severity="low",
            recommendation="Add a description explaining what the rule detects and why it matters.",
        )
    return None


def check_overly_broad_query(rule: AnalyticsRule) -> QualityFinding | None:
    """Flag queries that may be too broad."""
    query = rule.query.lower().strip()
    if not query:
        return QualityFinding(
            rule_name=rule.name,
            issue="Empty query",
            severity="high",
            recommendation="This rule has no KQL query and will not detect anything.",
        )

    if "| where" not in query and "where " not in query:
        return QualityFinding(
            rule_name=rule.name,
            issue="Query has no where clause, may return excessive results",
            severity="medium",
            recommendation=(
                "Add filtering conditions to reduce false positives and "
                "query cost."
            ),
        )

    if query.strip().startswith("*") or "| union *" in query:
        return QualityFinding(
            rule_name=rule.name,
            issue="Query uses wildcard table reference",
            severity="medium",
            recommendation=(
                "Replace the wildcard with explicit table names to improve "
                "performance and predictability."
            ),
        )

    return None


def check_high_severity_high_frequency(rule: AnalyticsRule) -> QualityFinding | None:
    """Flag high-severity rules with very frequent scheduling that may cause alert fatigue."""
    if rule.severity.lower() in ("high", "critical"):
        freq = rule.query_frequency.lower().strip()
        if freq in ("5m", "10m", "5min", "10min"):
            return QualityFinding(
                rule_name=rule.name,
                issue=f"High-severity rule runs every {freq}, risk of alert fatigue",
                severity="low",
                recommendation=(
                    "Consider whether such frequent scheduling is necessary for a "
                    "high-severity rule. High firing rates can desensitise analysts."
                ),
            )
    return None


def run_quality_checks(rules: list[AnalyticsRule]) -> list[QualityFinding]:
    """Run all quality checks across all rules."""
    checks = [
        check_missing_entity_mappings,
        check_missing_attack_mapping,
        check_disabled_rule,
        check_missing_description,
        check_overly_broad_query,
        check_high_severity_high_frequency,
    ]

    findings: list[QualityFinding] = []
    for rule in rules:
        for check_fn in checks:
            finding = check_fn(rule)
            if finding:
                findings.append(finding)

    severity_order = {"high": 0, "medium": 1, "low": 2}
    findings.sort(key=lambda f: severity_order.get(f.severity, 3))
    return findings
