from __future__ import annotations

from .models import AnalyticsRule, LogSourceCheck

COMMON_TABLES = [
    "SecurityEvent",
    "SigninLogs",
    "AADNonInteractiveUserSignInLogs",
    "AuditLogs",
    "OfficeActivity",
    "DeviceProcessEvents",
    "DeviceNetworkEvents",
    "DeviceFileEvents",
    "DeviceLogonEvents",
    "Syslog",
    "CommonSecurityLog",
    "AzureActivity",
    "ThreatIntelligenceIndicator",
]


def generate_health_checks(rules: list[AnalyticsRule]) -> list[LogSourceCheck]:
    """Generate KQL health-check query templates based on rule data connectors."""
    tables_from_rules: set[str] = set()
    for rule in rules:
        for connector in rule.data_connectors:
            tables_from_rules.add(connector)
        for table in _extract_tables_from_query(rule.query):
            tables_from_rules.add(table)

    all_tables = sorted(tables_from_rules | set(COMMON_TABLES))
    checks: list[LogSourceCheck] = []

    checks.append(
        LogSourceCheck(
            table_name="(all referenced tables)",
            kql_query=_stale_tables_query(sorted(tables_from_rules)),
            description="Check which tables used by analytics rules have not received events in the last 24 hours",
        )
    )

    checks.append(
        LogSourceCheck(
            table_name="(all referenced tables)",
            kql_query=_silent_tables_7d_query(sorted(tables_from_rules)),
            description="Check which tables used by analytics rules have zero events in the last 7 days",
        )
    )

    checks.append(
        LogSourceCheck(
            table_name="(ingestion volume)",
            kql_query=_ingestion_trend_query(sorted(tables_from_rules)),
            description="Daily event counts per table over the last 30 days to spot ingestion drops or spikes",
        )
    )

    checks.append(
        LogSourceCheck(
            table_name="SentinelHealth",
            kql_query=_connector_health_query(),
            description="Check data connector health status from the SentinelHealth table",
        )
    )

    return checks


def _extract_tables_from_query(query: str) -> list[str]:
    """Extract table names referenced in a KQL query."""
    tables: list[str] = []
    known_tables = set(COMMON_TABLES)

    for token in query.replace("|", " ").replace("(", " ").replace(")", " ").split():
        if token in known_tables:
            tables.append(token)

    return tables


def _stale_tables_query(tables: list[str]) -> str:
    """Generate KQL to find tables with stale data (>24h since last event)."""
    if not tables:
        return "// No tables to check"

    unions = "\n".join(
        f'    {t} | summarize LastEvent=max(TimeGenerated) | extend TableName="{t}",'
        for t in tables
    )
    return f"""union
{unions}
| project TableName, LastEvent, AgeHours=datetime_diff("hour", now(), LastEvent)
| where AgeHours > 24
| sort by AgeHours desc"""


def _silent_tables_7d_query(tables: list[str]) -> str:
    """Generate KQL to find tables with zero events in 7 days."""
    if not tables:
        return "// No tables to check"

    unions = "\n".join(
        f'    {t} | where TimeGenerated > ago(7d) | summarize EventCount=count() | extend TableName="{t}",'
        for t in tables
    )
    return f"""union
{unions}
| where EventCount == 0
| project TableName, EventCount"""


def _ingestion_trend_query(tables: list[str]) -> str:
    """Generate KQL for daily ingestion volume trends."""
    if not tables:
        return "// No tables to check"

    unions = "\n".join(
        f'    {t} | where TimeGenerated > ago(30d) '
        f'| summarize DailyCount=count() by Day=bin(TimeGenerated, 1d) '
        f'| extend TableName="{t}",'
        for t in tables
    )
    return f"""union
{unions}
| project TableName, Day, DailyCount
| sort by TableName asc, Day asc"""


def _connector_health_query() -> str:
    """Generate KQL to check data connector health."""
    return """SentinelHealth
| where TimeGenerated > ago(24h)
| where SentinelResourceType == "Data connector"
| summarize
    LastStatus = arg_max(TimeGenerated, Status),
    EventCount = count()
    by SentinelResourceName
| project SentinelResourceName, LastStatus, Status, EventCount
| sort by Status asc"""
