from __future__ import annotations

from .models import AnalyticsRule, AttackCoverage

TECHNIQUE_DB: dict[str, dict[str, str]] = {
    # Initial Access
    "T1189": {"name": "Drive-by Compromise", "tactic": "InitialAccess"},
    "T1190": {"name": "Exploit Public-Facing Application", "tactic": "InitialAccess"},
    "T1133": {"name": "External Remote Services", "tactic": "InitialAccess"},
    "T1200": {"name": "Hardware Additions", "tactic": "InitialAccess"},
    "T1566": {"name": "Phishing", "tactic": "InitialAccess"},
    "T1566.001": {"name": "Spearphishing Attachment", "tactic": "InitialAccess"},
    "T1566.002": {"name": "Spearphishing Link", "tactic": "InitialAccess"},
    "T1566.003": {"name": "Spearphishing via Service", "tactic": "InitialAccess"},
    "T1091": {"name": "Replication Through Removable Media", "tactic": "InitialAccess"},
    "T1195": {"name": "Supply Chain Compromise", "tactic": "InitialAccess"},
    "T1195.001": {"name": "Compromise Software Dependencies", "tactic": "InitialAccess"},
    "T1195.002": {"name": "Compromise Software Supply Chain", "tactic": "InitialAccess"},
    "T1199": {"name": "Trusted Relationship", "tactic": "InitialAccess"},
    "T1078": {"name": "Valid Accounts", "tactic": "InitialAccess"},
    "T1078.001": {"name": "Default Accounts", "tactic": "InitialAccess"},
    "T1078.002": {"name": "Domain Accounts", "tactic": "InitialAccess"},
    "T1078.003": {"name": "Local Accounts", "tactic": "InitialAccess"},
    "T1078.004": {"name": "Cloud Accounts", "tactic": "InitialAccess"},
    "T1534": {"name": "Internal Spearphishing", "tactic": "InitialAccess"},
    "T1598": {"name": "Phishing for Information", "tactic": "InitialAccess"},
    # Execution
    "T1059": {"name": "Command and Scripting Interpreter", "tactic": "Execution"},
    "T1059.001": {"name": "PowerShell", "tactic": "Execution"},
    "T1059.003": {"name": "Windows Command Shell", "tactic": "Execution"},
    "T1059.004": {"name": "Unix Shell", "tactic": "Execution"},
    "T1059.005": {"name": "Visual Basic", "tactic": "Execution"},
    "T1059.006": {"name": "Python", "tactic": "Execution"},
    "T1059.007": {"name": "JavaScript", "tactic": "Execution"},
    "T1203": {"name": "Exploitation for Client Execution", "tactic": "Execution"},
    "T1047": {"name": "Windows Management Instrumentation", "tactic": "Execution"},
    "T1053.005": {"name": "Scheduled Task", "tactic": "Execution"},
    "T1569": {"name": "System Services", "tactic": "Execution"},
    "T1569.002": {"name": "Service Execution", "tactic": "Execution"},
    "T1204": {"name": "User Execution", "tactic": "Execution"},
    "T1204.001": {"name": "Malicious Link", "tactic": "Execution"},
    "T1204.002": {"name": "Malicious File", "tactic": "Execution"},
    "T1106": {"name": "Native API", "tactic": "Execution"},
    # Persistence
    "T1098": {"name": "Account Manipulation", "tactic": "Persistence"},
    "T1098.001": {"name": "Additional Cloud Credentials", "tactic": "Persistence"},
    "T1197": {"name": "BITS Jobs", "tactic": "Persistence"},
    "T1547": {"name": "Boot or Logon Autostart Execution", "tactic": "Persistence"},
    "T1547.001": {"name": "Registry Run Keys / Startup Folder", "tactic": "Persistence"},
    "T1136": {"name": "Create Account", "tactic": "Persistence"},
    "T1136.001": {"name": "Local Account", "tactic": "Persistence"},
    "T1136.002": {"name": "Domain Account", "tactic": "Persistence"},
    "T1136.003": {"name": "Cloud Account", "tactic": "Persistence"},
    "T1543": {"name": "Create or Modify System Process", "tactic": "Persistence"},
    "T1543.003": {"name": "Windows Service", "tactic": "Persistence"},
    "T1053": {"name": "Scheduled Task/Job", "tactic": "Persistence"},
    "T1546": {"name": "Event Triggered Execution", "tactic": "Persistence"},
    "T1546.003": {"name": "WMI Event Subscription", "tactic": "Persistence"},
    "T1574": {"name": "Hijack Execution Flow", "tactic": "Persistence"},
    "T1574.001": {"name": "DLL Search Order Hijacking", "tactic": "Persistence"},
    "T1505": {"name": "Server Software Component", "tactic": "Persistence"},
    "T1505.003": {"name": "Web Shell", "tactic": "Persistence"},
    # Privilege Escalation
    "T1548": {"name": "Abuse Elevation Control Mechanism", "tactic": "PrivilegeEscalation"},
    "T1548.002": {"name": "Bypass User Account Control", "tactic": "PrivilegeEscalation"},
    "T1134": {"name": "Access Token Manipulation", "tactic": "PrivilegeEscalation"},
    "T1134.001": {"name": "Token Impersonation/Theft", "tactic": "PrivilegeEscalation"},
    "T1068": {"name": "Exploitation for Privilege Escalation", "tactic": "PrivilegeEscalation"},
    "T1484": {"name": "Domain Policy Modification", "tactic": "PrivilegeEscalation"},
    "T1484.001": {"name": "Group Policy Modification", "tactic": "PrivilegeEscalation"},
    "T1055": {"name": "Process Injection", "tactic": "PrivilegeEscalation"},
    "T1055.001": {"name": "DLL Injection", "tactic": "PrivilegeEscalation"},
    "T1055.012": {"name": "Process Hollowing", "tactic": "PrivilegeEscalation"},
    # Defense Evasion
    "T1562": {"name": "Impair Defenses", "tactic": "DefenseEvasion"},
    "T1562.001": {"name": "Disable or Modify Tools", "tactic": "DefenseEvasion"},
    "T1562.002": {"name": "Disable Windows Event Logging", "tactic": "DefenseEvasion"},
    "T1070": {"name": "Indicator Removal", "tactic": "DefenseEvasion"},
    "T1070.001": {"name": "Clear Windows Event Logs", "tactic": "DefenseEvasion"},
    "T1070.004": {"name": "File Deletion", "tactic": "DefenseEvasion"},
    "T1036": {"name": "Masquerading", "tactic": "DefenseEvasion"},
    "T1036.005": {"name": "Match Legitimate Name or Location", "tactic": "DefenseEvasion"},
    "T1027": {"name": "Obfuscated Files or Information", "tactic": "DefenseEvasion"},
    "T1218": {"name": "System Binary Proxy Execution", "tactic": "DefenseEvasion"},
    "T1218.011": {"name": "Rundll32", "tactic": "DefenseEvasion"},
    "T1112": {"name": "Modify Registry", "tactic": "DefenseEvasion"},
    "T1140": {"name": "Deobfuscate/Decode Files", "tactic": "DefenseEvasion"},
    "T1564": {"name": "Hide Artifacts", "tactic": "DefenseEvasion"},
    "T1564.001": {"name": "Hidden Files and Directories", "tactic": "DefenseEvasion"},
    "T1550": {"name": "Use Alternate Authentication Material", "tactic": "DefenseEvasion"},
    "T1550.002": {"name": "Pass the Hash", "tactic": "DefenseEvasion"},
    # Credential Access
    "T1110": {"name": "Brute Force", "tactic": "CredentialAccess"},
    "T1110.001": {"name": "Password Guessing", "tactic": "CredentialAccess"},
    "T1110.003": {"name": "Password Spraying", "tactic": "CredentialAccess"},
    "T1003": {"name": "OS Credential Dumping", "tactic": "CredentialAccess"},
    "T1003.001": {"name": "LSASS Memory", "tactic": "CredentialAccess"},
    "T1003.002": {"name": "Security Account Manager", "tactic": "CredentialAccess"},
    "T1003.003": {"name": "NTDS", "tactic": "CredentialAccess"},
    "T1003.006": {"name": "DCSync", "tactic": "CredentialAccess"},
    "T1555": {"name": "Credentials from Password Stores", "tactic": "CredentialAccess"},
    "T1552": {"name": "Unsecured Credentials", "tactic": "CredentialAccess"},
    "T1558": {"name": "Steal or Forge Kerberos Tickets", "tactic": "CredentialAccess"},
    "T1558.003": {"name": "Kerberoasting", "tactic": "CredentialAccess"},
    "T1539": {"name": "Steal Web Session Cookie", "tactic": "CredentialAccess"},
    "T1528": {"name": "Steal Application Access Token", "tactic": "CredentialAccess"},
    # Discovery
    "T1087": {"name": "Account Discovery", "tactic": "Discovery"},
    "T1087.001": {"name": "Local Account", "tactic": "Discovery"},
    "T1087.002": {"name": "Domain Account", "tactic": "Discovery"},
    "T1082": {"name": "System Information Discovery", "tactic": "Discovery"},
    "T1083": {"name": "File and Directory Discovery", "tactic": "Discovery"},
    "T1046": {"name": "Network Service Scanning", "tactic": "Discovery"},
    "T1135": {"name": "Network Share Discovery", "tactic": "Discovery"},
    "T1057": {"name": "Process Discovery", "tactic": "Discovery"},
    "T1016": {"name": "System Network Configuration Discovery", "tactic": "Discovery"},
    "T1033": {"name": "System Owner/User Discovery", "tactic": "Discovery"},
    "T1049": {"name": "System Network Connections Discovery", "tactic": "Discovery"},
    "T1018": {"name": "Remote System Discovery", "tactic": "Discovery"},
    "T1069": {"name": "Permission Groups Discovery", "tactic": "Discovery"},
    "T1069.001": {"name": "Local Groups", "tactic": "Discovery"},
    "T1069.002": {"name": "Domain Groups", "tactic": "Discovery"},
    # Lateral Movement
    "T1021": {"name": "Remote Services", "tactic": "LateralMovement"},
    "T1021.001": {"name": "Remote Desktop Protocol", "tactic": "LateralMovement"},
    "T1021.002": {"name": "SMB/Windows Admin Shares", "tactic": "LateralMovement"},
    "T1021.003": {"name": "Distributed Component Object Model", "tactic": "LateralMovement"},
    "T1021.004": {"name": "SSH", "tactic": "LateralMovement"},
    "T1021.006": {"name": "Windows Remote Management", "tactic": "LateralMovement"},
    "T1570": {"name": "Lateral Tool Transfer", "tactic": "LateralMovement"},
    "T1563": {"name": "Remote Service Session Hijacking", "tactic": "LateralMovement"},
    # Collection
    "T1560": {"name": "Archive Collected Data", "tactic": "Collection"},
    "T1119": {"name": "Automated Collection", "tactic": "Collection"},
    "T1115": {"name": "Clipboard Data", "tactic": "Collection"},
    "T1005": {"name": "Data from Local System", "tactic": "Collection"},
    "T1039": {"name": "Data from Network Shared Drive", "tactic": "Collection"},
    "T1074": {"name": "Data Staged", "tactic": "Collection"},
    "T1114": {"name": "Email Collection", "tactic": "Collection"},
    "T1114.002": {"name": "Remote Email Collection", "tactic": "Collection"},
    # Exfiltration
    "T1041": {"name": "Exfiltration Over C2 Channel", "tactic": "Exfiltration"},
    "T1048": {"name": "Exfiltration Over Alternative Protocol", "tactic": "Exfiltration"},
    "T1567": {"name": "Exfiltration Over Web Service", "tactic": "Exfiltration"},
    "T1567.002": {"name": "Exfiltration to Cloud Storage", "tactic": "Exfiltration"},
    "T1020": {"name": "Automated Exfiltration", "tactic": "Exfiltration"},
    "T1537": {"name": "Transfer Data to Cloud Account", "tactic": "Exfiltration"},
    # Impact
    "T1486": {"name": "Data Encrypted for Impact", "tactic": "Impact"},
    "T1490": {"name": "Inhibit System Recovery", "tactic": "Impact"},
    "T1489": {"name": "Service Stop", "tactic": "Impact"},
    "T1485": {"name": "Data Destruction", "tactic": "Impact"},
    "T1491": {"name": "Defacement", "tactic": "Impact"},
    "T1529": {"name": "System Shutdown/Reboot", "tactic": "Impact"},
    "T1496": {"name": "Resource Hijacking", "tactic": "Impact"},
    "T1531": {"name": "Account Access Removal", "tactic": "Impact"},
    "T1499": {"name": "Endpoint Denial of Service", "tactic": "Impact"},
    "T1657": {"name": "Financial Theft", "tactic": "Impact"},
}

TACTIC_ORDER = [
    "InitialAccess",
    "Execution",
    "Persistence",
    "PrivilegeEscalation",
    "DefenseEvasion",
    "CredentialAccess",
    "Discovery",
    "LateralMovement",
    "Collection",
    "Exfiltration",
    "Impact",
]


def get_technique_name(technique_id: str) -> str:
    """Look up a technique name by ID."""
    info = TECHNIQUE_DB.get(technique_id, {})
    return info.get("name", technique_id)


def get_technique_tactic(technique_id: str) -> str:
    """Look up the primary tactic for a technique."""
    info = TECHNIQUE_DB.get(technique_id, {})
    return info.get("tactic", "Unknown")


def build_coverage_matrix(rules: list[AnalyticsRule]) -> list[AttackCoverage]:
    """Build a coverage matrix mapping techniques to the rules that detect them."""
    coverage_map: dict[str, AttackCoverage] = {}

    for rule in rules:
        if not rule.enabled:
            continue
        for tech_id in rule.techniques:
            if tech_id not in coverage_map:
                tactic = ""
                if rule.tactics:
                    tactic = rule.tactics[0]
                elif tech_id in TECHNIQUE_DB:
                    tactic = TECHNIQUE_DB[tech_id].get("tactic", "")
                coverage_map[tech_id] = AttackCoverage(
                    tactic=tactic,
                    technique_id=tech_id,
                    technique_name=get_technique_name(tech_id),
                    rules=[],
                    count=0,
                )
            coverage_map[tech_id].rules.append(rule.name)
            coverage_map[tech_id].count += 1

    return sorted(coverage_map.values(), key=lambda c: c.technique_id)


def build_tactic_heatmap(rules: list[AnalyticsRule]) -> dict[str, int]:
    """Count rules per tactic for heatmap visualization."""
    heatmap: dict[str, int] = {t: 0 for t in TACTIC_ORDER}
    for rule in rules:
        if not rule.enabled:
            continue
        for tactic in rule.tactics:
            normalized = _normalize_tactic(tactic)
            if normalized in heatmap:
                heatmap[normalized] += 1
    return heatmap


def _normalize_tactic(tactic: str) -> str:
    """Normalize tactic name variations to canonical form."""
    lookup = {
        "initialaccess": "InitialAccess",
        "initial access": "InitialAccess",
        "execution": "Execution",
        "persistence": "Persistence",
        "privilegeescalation": "PrivilegeEscalation",
        "privilege escalation": "PrivilegeEscalation",
        "defenseevasion": "DefenseEvasion",
        "defense evasion": "DefenseEvasion",
        "defenceevasion": "DefenseEvasion",
        "defence evasion": "DefenseEvasion",
        "credentialaccess": "CredentialAccess",
        "credential access": "CredentialAccess",
        "discovery": "Discovery",
        "lateralmovement": "LateralMovement",
        "lateral movement": "LateralMovement",
        "collection": "Collection",
        "exfiltration": "Exfiltration",
        "impact": "Impact",
    }
    return lookup.get(tactic.lower().strip(), tactic)
