from __future__ import annotations

from .attack_mapper import TECHNIQUE_DB
from .models import AnalyticsRule, AttackCoverage, CoverageGap

RANSOMWARE_PRIORITY: dict[str, str] = {
    "T1486": "Data Encrypted for Impact",
    "T1490": "Inhibit System Recovery",
    "T1489": "Service Stop",
    "T1047": "Windows Management Instrumentation",
    "T1059": "Command and Scripting Interpreter",
    "T1021": "Remote Services",
    "T1078": "Valid Accounts",
    "T1566": "Phishing",
    "T1053": "Scheduled Task/Job",
    "T1543": "Create or Modify System Process",
}

PHISHING_PRIORITY: dict[str, str] = {
    "T1566.001": "Spearphishing Attachment",
    "T1566.002": "Spearphishing Link",
    "T1566.003": "Spearphishing via Service",
    "T1534": "Internal Spearphishing",
    "T1598": "Phishing for Information",
}

IDENTITY_PRIORITY: dict[str, str] = {
    "T1110": "Brute Force",
    "T1078": "Valid Accounts",
    "T1136": "Create Account",
    "T1098": "Account Manipulation",
    "T1134": "Access Token Manipulation",
}


def _covered_technique_ids(coverage: list[AttackCoverage]) -> set[str]:
    """Extract the set of technique IDs that have at least one rule."""
    covered: set[str] = set()
    for cov in coverage:
        if cov.count > 0:
            covered.add(cov.technique_id)
    return covered


def _is_parent_covered(technique_id: str, covered: set[str]) -> bool:
    """Check if the parent technique is covered (for sub-technique gaps)."""
    if "." in technique_id:
        parent = technique_id.split(".")[0]
        return parent in covered
    return False


def _is_subtechnique_covered(technique_id: str, covered: set[str]) -> bool:
    """Check if any sub-technique of this parent is covered."""
    if "." not in technique_id:
        for cid in covered:
            if cid.startswith(technique_id + "."):
                return True
    return False


def find_gaps(
    coverage: list[AttackCoverage],
    priority_list: dict[str, str],
    priority_label: str,
) -> list[CoverageGap]:
    """Find uncovered techniques from a priority list."""
    covered = _covered_technique_ids(coverage)
    gaps: list[CoverageGap] = []

    for tech_id, tech_name in priority_list.items():
        if tech_id in covered:
            continue
        if _is_subtechnique_covered(tech_id, covered):
            continue

        tactic = TECHNIQUE_DB.get(tech_id, {}).get("tactic", "Unknown")
        reason = f"No detection rule covers {tech_id} ({tech_name})"

        if _is_parent_covered(tech_id, covered):
            reason += "; parent technique has coverage but this sub-technique does not"

        gaps.append(
            CoverageGap(
                technique_id=tech_id,
                technique_name=tech_name,
                tactic=tactic,
                priority=priority_label,
                reason=reason,
            )
        )

    return gaps


def analyze_all_gaps(
    rules: list[AnalyticsRule],
    coverage: list[AttackCoverage],
) -> list[CoverageGap]:
    """Run gap analysis across all priority lists."""
    all_gaps: list[CoverageGap] = []
    all_gaps.extend(find_gaps(coverage, RANSOMWARE_PRIORITY, "critical"))
    all_gaps.extend(find_gaps(coverage, PHISHING_PRIORITY, "high"))
    all_gaps.extend(find_gaps(coverage, IDENTITY_PRIORITY, "high"))

    seen: set[str] = set()
    deduped: list[CoverageGap] = []
    for gap in all_gaps:
        if gap.technique_id not in seen:
            seen.add(gap.technique_id)
            deduped.append(gap)

    priority_order = {"critical": 0, "high": 1, "medium": 2}
    deduped.sort(key=lambda g: priority_order.get(g.priority, 3))
    return deduped
