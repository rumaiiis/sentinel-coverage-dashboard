"""Cost estimation per analytics rule based on query complexity and data volume."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Optional

from .models import AnalyticsRule


@dataclass
class RuleCostEstimate:
    rule_name: str
    rule_id: str
    daily_cost_usd: float
    monthly_cost_usd: float
    query_frequency_hours: float
    estimated_scanned_gb: float
    cost_tier: str
    table_names: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


SENTINEL_INGESTION_PER_GB = 2.76
SENTINEL_ANALYTICS_PER_GB = 2.46
COMBINED_PER_GB = SENTINEL_INGESTION_PER_GB + SENTINEL_ANALYTICS_PER_GB

TABLE_DAILY_GB_ESTIMATES: dict[str, float] = {
    "SecurityEvent": 2.0,
    "WindowsEvent": 1.5,
    "Syslog": 1.0,
    "CommonSecurityLog": 0.8,
    "SigninLogs": 0.5,
    "AADNonInteractiveUserSignInLogs": 0.3,
    "AuditLogs": 0.2,
    "OfficeActivity": 0.4,
    "DeviceProcessEvents": 1.2,
    "DeviceNetworkEvents": 0.8,
    "DeviceFileEvents": 0.6,
    "DeviceLogonEvents": 0.3,
    "EmailEvents": 0.3,
    "ThreatIntelligenceIndicator": 0.1,
    "AzureActivity": 0.2,
    "AzureDiagnostics": 0.5,
    "DnsEvents": 0.7,
    "W3CIISLog": 0.4,
}

FREQUENCY_PATTERN = re.compile(r"PT?(\d+)([HM])", re.IGNORECASE)

KQL_TABLE_PATTERN = re.compile(r"\b([A-Z][A-Za-z]+(?:Events?|Logs?|Activity|Syslog|SecurityEvent))\b")


def _parse_frequency_hours(freq_str: str) -> float:
    if not freq_str:
        return 1.0
    match = FREQUENCY_PATTERN.search(freq_str)
    if not match:
        return 1.0
    value = int(match.group(1))
    unit = match.group(2).upper()
    if unit == "H":
        return float(value)
    elif unit == "M":
        return value / 60.0
    return 1.0


def _extract_tables(query: str) -> list[str]:
    tables = KQL_TABLE_PATTERN.findall(query)
    return list(dict.fromkeys(tables))


def estimate_rule_cost(rule: AnalyticsRule) -> RuleCostEstimate:
    freq_hours = _parse_frequency_hours(rule.query_frequency)
    runs_per_day = 24.0 / freq_hours if freq_hours > 0 else 24.0

    tables = _extract_tables(rule.query)
    total_daily_gb = sum(TABLE_DAILY_GB_ESTIMATES.get(t, 0.1) for t in tables)
    scan_fraction = min(freq_hours / 24.0, 1.0)
    estimated_scanned = total_daily_gb * scan_fraction * runs_per_day

    daily_cost = estimated_scanned * COMBINED_PER_GB
    monthly_cost = daily_cost * 30

    if monthly_cost > 100:
        tier = "high"
    elif monthly_cost > 25:
        tier = "medium"
    else:
        tier = "low"

    warnings = []
    if runs_per_day > 48:
        warnings.append(f"Rule runs {runs_per_day:.0f}x/day -- consider reducing frequency")
    if len(tables) > 3:
        warnings.append(f"Joins {len(tables)} tables -- cross-table queries are expensive")
    if "union" in rule.query.lower():
        warnings.append("Uses union operator -- scans multiple tables per run")

    return RuleCostEstimate(
        rule_name=rule.name,
        rule_id=rule.id,
        daily_cost_usd=daily_cost,
        monthly_cost_usd=monthly_cost,
        query_frequency_hours=freq_hours,
        estimated_scanned_gb=estimated_scanned,
        cost_tier=tier,
        table_names=tables,
        warnings=warnings,
    )


def estimate_all_costs(rules: list[AnalyticsRule]) -> list[RuleCostEstimate]:
    return [estimate_rule_cost(r) for r in rules]


def print_cost_report(estimates: list[RuleCostEstimate]) -> None:
    total_monthly = sum(e.monthly_cost_usd for e in estimates)
    sorted_est = sorted(estimates, key=lambda e: e.monthly_cost_usd, reverse=True)

    print("=" * 80)
    print("  ANALYTICS RULE COST ESTIMATION")
    print("=" * 80)
    print(f"  Total estimated monthly cost: ${total_monthly:,.2f}")
    print(f"  Rules analyzed: {len(estimates)}")
    print()
    print(
        f"  {'Rule Name':<40} {'Monthly':>10} {'Tier':>7} "
        f"{'Freq(h)':>8} {'GB/day':>8}"
    )
    print("  " + "-" * 72)

    for e in sorted_est:
        print(
            f"  {e.rule_name[:40]:<40} ${e.monthly_cost_usd:>8,.2f} "
            f"{e.cost_tier:>7} {e.query_frequency_hours:>8.1f} "
            f"{e.estimated_scanned_gb:>8.2f}"
        )
        for w in e.warnings:
            print(f"    [!] {w}")

    high = sum(1 for e in estimates if e.cost_tier == "high")
    med = sum(1 for e in estimates if e.cost_tier == "medium")
    low = sum(1 for e in estimates if e.cost_tier == "low")
    print(f"\n  Cost tiers: {high} high, {med} medium, {low} low")
    print("=" * 80)
