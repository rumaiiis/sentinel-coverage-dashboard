"""Score detection rule effectiveness based on trigger rates and false positive history."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class RuleMetrics:
    rule_id: str = ""
    rule_name: str = ""
    true_positives: int = 0
    false_positives: int = 0
    total_triggers: int = 0
    last_triggered: str = ""
    days_since_trigger: int = 0
    techniques_covered: list[str] = field(default_factory=list)
    data_sources: list[str] = field(default_factory=list)
    enabled: bool = True


@dataclass
class EffectivenessScore:
    rule_id: str = ""
    rule_name: str = ""
    score: float = 0.0
    grade: str = "F"
    precision: float = 0.0
    freshness: str = "stale"
    coverage_breadth: int = 0
    issues: list[str] = field(default_factory=list)
    recommendations: list[str] = field(default_factory=list)


def score_rule(metrics: RuleMetrics) -> EffectivenessScore:
    """Score a single detection rule's effectiveness."""
    issues: list[str] = []
    recs: list[str] = []
    score = 0.0

    if not metrics.enabled:
        return EffectivenessScore(
            rule_id=metrics.rule_id,
            rule_name=metrics.rule_name,
            score=0,
            grade="N/A",
            issues=["Rule is disabled"],
            recommendations=["Review and re-enable or remove"],
        )

    precision = 0.0
    if metrics.total_triggers > 0:
        precision = metrics.true_positives / metrics.total_triggers
        score += precision * 40
    else:
        issues.append("Never triggered")
        recs.append("Verify data source is connected and rule logic matches expected events")

    if metrics.false_positives > metrics.true_positives and metrics.total_triggers > 5:
        issues.append(f"High false positive rate: {metrics.false_positives}/{metrics.total_triggers}")
        recs.append("Tune detection logic to reduce false positives")

    if metrics.days_since_trigger <= 7:
        freshness = "active"
        score += 20
    elif metrics.days_since_trigger <= 30:
        freshness = "recent"
        score += 15
    elif metrics.days_since_trigger <= 90:
        freshness = "aging"
        score += 5
        issues.append(f"Not triggered in {metrics.days_since_trigger} days")
    else:
        freshness = "stale"
        issues.append(f"Stale: not triggered in {metrics.days_since_trigger} days")
        recs.append("Validate rule still works against current data sources")

    coverage = len(metrics.techniques_covered)
    score += min(coverage * 5, 20)

    if len(metrics.data_sources) >= 2:
        score += 10
    elif len(metrics.data_sources) == 1:
        score += 5
    else:
        issues.append("No data sources specified")
        recs.append("Document required data sources for this rule")

    if metrics.total_triggers > 10 and precision >= 0.8:
        score += 10

    score = min(score, 100)

    if score >= 80:
        grade = "A"
    elif score >= 60:
        grade = "B"
    elif score >= 40:
        grade = "C"
    elif score >= 20:
        grade = "D"
    else:
        grade = "F"

    return EffectivenessScore(
        rule_id=metrics.rule_id,
        rule_name=metrics.rule_name,
        score=round(score, 1),
        grade=grade,
        precision=round(precision, 2),
        freshness=freshness,
        coverage_breadth=coverage,
        issues=issues,
        recommendations=recs,
    )


def score_ruleset(rules: list[RuleMetrics]) -> list[EffectivenessScore]:
    """Score all rules and return sorted by effectiveness."""
    scores = [score_rule(r) for r in rules]
    scores.sort(key=lambda s: s.score, reverse=True)
    return scores


def format_effectiveness_report(scores: list[EffectivenessScore]) -> str:
    """Format effectiveness scores as terminal text."""
    if not scores:
        return "No rules to score."

    enabled = [s for s in scores if s.grade != "N/A"]
    disabled = [s for s in scores if s.grade == "N/A"]

    avg_score = sum(s.score for s in enabled) / len(enabled) if enabled else 0
    grade_dist: dict[str, int] = {}
    for s in enabled:
        grade_dist[s.grade] = grade_dist.get(s.grade, 0) + 1

    lines = [
        "Detection Rule Effectiveness Report",
        "=" * 60,
        f"Total rules: {len(scores)} ({len(enabled)} enabled, {len(disabled)} disabled)",
        f"Average score: {avg_score:.1f}/100",
        f"Grade distribution: {', '.join(f'{g}={c}' for g, c in sorted(grade_dist.items()))}",
        "",
        f"{'Rule':<35s} {'Score':>6s} {'Grade':>6s} {'Precision':>10s} {'Fresh':>8s}",
        "-" * 70,
    ]
    for s in enabled:
        prec_str = f"{s.precision:.0%}" if s.precision > 0 else "n/a"
        lines.append(
            f"{s.rule_name[:34]:<35s} {s.score:>5.1f} {s.grade:>6s} "
            f"{prec_str:>10s} {s.freshness:>8s}"
        )
        for issue in s.issues:
            lines.append(f"  ! {issue}")

    if disabled:
        lines.extend(["", "Disabled rules:"])
        for s in disabled:
            lines.append(f"  {s.rule_name}")

    return "\n".join(lines)
