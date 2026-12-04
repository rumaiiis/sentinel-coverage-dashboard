"""Gap remediation recommendations.

For each uncovered ATT&CK technique, suggest which Sentinel data connectors
and log tables would help build a detection.
"""

from __future__ import annotations

from .models import CoverageGap


LOG_SOURCE_MAP: dict[str, dict[str, list[str]]] = {
    "T1486": {
        "tables": ["SecurityEvent", "DeviceFileEvents", "DeviceProcessEvents"],
        "connectors": ["Microsoft Defender for Endpoint", "Windows Security Events"],
        "hint": "Look for vssadmin delete, bcdedit /set, and mass file rename patterns",
    },
    "T1490": {
        "tables": ["DeviceProcessEvents", "SecurityEvent"],
        "connectors": ["Microsoft Defender for Endpoint"],
        "hint": "Monitor vssadmin, wbadmin, and bcdedit commands that disable recovery",
    },
    "T1489": {
        "tables": ["DeviceProcessEvents", "SecurityEvent"],
        "connectors": ["Microsoft Defender for Endpoint", "Windows Security Events"],
        "hint": "Track net stop, sc stop, and taskkill targeting security/backup services",
    },
    "T1047": {
        "tables": ["DeviceProcessEvents", "SecurityEvent", "DeviceNetworkEvents"],
        "connectors": ["Microsoft Defender for Endpoint"],
        "hint": "Monitor wmic process call create and remote WMI connections (135/tcp)",
    },
    "T1059": {
        "tables": ["DeviceProcessEvents", "SecurityEvent"],
        "connectors": ["Microsoft Defender for Endpoint", "Windows Security Events"],
        "hint": "Watch for encoded PowerShell, cmd /c chains, and script interpreters",
    },
    "T1059.001": {
        "tables": ["DeviceProcessEvents", "SecurityEvent"],
        "connectors": ["Microsoft Defender for Endpoint"],
        "hint": "Detect -EncodedCommand, Invoke-Expression, and download cradles",
    },
    "T1021": {
        "tables": ["SigninLogs", "DeviceNetworkEvents", "SecurityEvent"],
        "connectors": ["Azure AD", "Microsoft Defender for Endpoint"],
        "hint": "Monitor RDP, SMB, SSH, and WinRM lateral connections between hosts",
    },
    "T1078": {
        "tables": ["SigninLogs", "AADNonInteractiveUserSignInLogs", "IdentityLogonEvents"],
        "connectors": ["Azure AD", "Microsoft Defender for Identity"],
        "hint": "Track impossible travel, unusual sign-in properties, and service account abuse",
    },
    "T1566": {
        "tables": ["EmailEvents", "EmailAttachmentInfo", "EmailUrlInfo"],
        "connectors": ["Microsoft Defender for Office 365"],
        "hint": "Correlate inbound email with attachment execution and URL clicks",
    },
    "T1566.001": {
        "tables": ["EmailEvents", "EmailAttachmentInfo", "DeviceFileEvents"],
        "connectors": ["Microsoft Defender for Office 365"],
        "hint": "Track attachment delivery followed by file writes and process creation",
    },
    "T1566.002": {
        "tables": ["EmailEvents", "EmailUrlInfo", "DeviceNetworkEvents"],
        "connectors": ["Microsoft Defender for Office 365"],
        "hint": "Detect URL click events followed by suspicious browser child processes",
    },
    "T1110": {
        "tables": ["SigninLogs", "AADNonInteractiveUserSignInLogs", "SecurityEvent"],
        "connectors": ["Azure AD", "Windows Security Events"],
        "hint": "Alert on repeated failed logins from single IP or against single account",
    },
    "T1136": {
        "tables": ["AuditLogs", "SecurityEvent"],
        "connectors": ["Azure AD", "Windows Security Events"],
        "hint": "Watch for new local/domain/cloud account creation outside change windows",
    },
    "T1098": {
        "tables": ["AuditLogs", "CloudAppEvents"],
        "connectors": ["Azure AD", "Microsoft Defender for Cloud Apps"],
        "hint": "Monitor role assignments, MFA changes, and app consent grants",
    },
    "T1053": {
        "tables": ["DeviceProcessEvents", "SecurityEvent"],
        "connectors": ["Microsoft Defender for Endpoint"],
        "hint": "Track schtasks /create and at.exe for persistence or lateral movement",
    },
    "T1543": {
        "tables": ["DeviceRegistryEvents", "SecurityEvent"],
        "connectors": ["Microsoft Defender for Endpoint"],
        "hint": "Detect new Windows services and service binary path changes",
    },
}


def recommend_for_gap(gap: CoverageGap) -> dict[str, list[str] | str]:
    """Return log source recommendations for a coverage gap."""
    info = LOG_SOURCE_MAP.get(gap.technique_id, {})
    if not info:
        parent = gap.technique_id.split(".")[0]
        info = LOG_SOURCE_MAP.get(parent, {})

    return {
        "technique_id": gap.technique_id,
        "technique_name": gap.technique_name,
        "tables": info.get("tables", ["Check MITRE data sources for this technique"]),
        "connectors": info.get("connectors", ["Review Sentinel Content Hub for relevant solutions"]),
        "hint": info.get("hint", "No specific guidance available"),
    }


def recommend_all_gaps(gaps: list[CoverageGap]) -> list[dict]:
    """Generate recommendations for all coverage gaps."""
    return [recommend_for_gap(g) for g in gaps]
