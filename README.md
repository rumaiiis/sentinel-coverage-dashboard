# Sentinel Coverage Dashboard

[![CI](https://github.com/rumaiiis/sentinel-coverage-dashboard/actions/workflows/ci.yml/badge.svg)](https://github.com/rumaiiis/sentinel-coverage-dashboard/actions/workflows/ci.yml)

Detection engineering health tool for Microsoft Sentinel. Reads analytics rules from exported YAML or ARM files, maps them to MITRE ATT&CK, finds gaps in high-priority techniques, checks rule quality, and generates a static HTML dashboard and Markdown report.

![sentinel-coverage-dashboard report](docs/screenshots/report.png)

*Dashboard generated in demo mode from the sentinel-defender-lab rules.*

## Overview

SOC teams accumulate detection rules over time, but measuring what those rules actually cover is harder than writing them. This tool answers three questions:

1. **What is covered?** Which ATT&CK techniques have detection rules, and how many?
2. **What is missing?** Which high-priority techniques (ransomware, phishing, identity attacks) have no detection?
3. **What needs fixing?** Which rules have quality issues such as missing entity mappings, no ATT&CK tags, or overly broad queries?

The output is a static HTML dashboard for the detection engineering team and a Markdown report suitable for a SOC manager.

## Features

- Load analytics rules from Sentinel YAML exports or ARM template JSON
- Map rules to MITRE ATT&CK tactics and techniques
- Generate an ATT&CK Navigator layer JSON file for visual coverage mapping
- Tactic heatmap showing rule density across the kill chain
- Gap analysis against three priority lists: ransomware, phishing, and identity
- Rule quality checks: missing entity mappings, missing ATT&CK tags, disabled rules, broad queries, missing descriptions
- KQL health-check query templates for log source monitoring
- Dark-themed HTML dashboard with summary cards, tables, and copyable KQL
- Markdown report for SOC manager distribution
- Demo mode using 15 rules from [sentinel-defender-lab](https://github.com/rumaiiis/sentinel-defender-lab)

## Architecture

```mermaid
flowchart TD
    A[Input Rules] --> B[Rule Loader]
    A1[YAML Files] --> B
    A2[ARM Templates] --> B

    B --> C[ATT&CK Mapper]
    B --> D[Gap Analyzer]
    B --> E[Quality Checker]
    B --> F[Log Source Health]

    C --> G[Coverage Matrix]
    C --> H[Navigator Layer]
    D --> I[Priority Gap Report]
    E --> J[Quality Findings]
    F --> K[KQL Templates]

    G --> L[Reporter]
    H --> L
    I --> L
    J --> L
    K --> L

    L --> M[HTML Dashboard]
    L --> N[Markdown Report]
    L --> O[Navigator JSON]
```

## Installation

```bash
git clone https://github.com/rumaiiis/sentinel-coverage-dashboard.git
cd sentinel-coverage-dashboard
pip install -e .
```

Or install dependencies directly:

```bash
pip install pyyaml jinja2 requests
```

## Usage

### Demo mode (no Azure subscription needed)

```bash
sentinel-coverage --demo -o output/
```

This loads 15 analytics rules from the bundled demo set and generates the full dashboard.

### Analyse local rule exports

```bash
sentinel-coverage -i /path/to/exported-rules/ -o output/
```

Point it at a directory containing YAML or ARM JSON files exported from Sentinel.

### Output files

```
output/
  dashboard.html          # Static HTML dashboard
  report.md               # Markdown report for SOC manager
  navigator-layer.json    # ATT&CK Navigator layer (import at attack-navigator)
```

## Demo Output

Running `sentinel-coverage --demo` against the 15 sentinel-defender-lab rules produces:

- **15 rules** across **7 tactics** covering **12 techniques**
- **Coverage gaps** in ransomware techniques (T1486, T1490, T1489) and phishing sub-techniques (T1566.003)
- **Quality findings** for rules that could benefit from additional entity mappings or ATT&CK refinement
- **KQL health-check templates** for SigninLogs, SecurityEvent, OfficeActivity, DeviceProcessEvents, and other referenced tables

The Navigator layer can be imported directly into the [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/) for visual inspection.

## Priority Gap Lists

The gap analyzer checks coverage against three curated technique lists:

### Ransomware

| Technique | Name |
| --- | --- |
| T1486 | Data Encrypted for Impact |
| T1490 | Inhibit System Recovery |
| T1489 | Service Stop |
| T1047 | Windows Management Instrumentation |
| T1059 | Command and Scripting Interpreter |
| T1021 | Remote Services |
| T1078 | Valid Accounts |
| T1566 | Phishing |
| T1053 | Scheduled Task/Job |
| T1543 | Create or Modify System Process |

### Phishing

| Technique | Name |
| --- | --- |
| T1566.001 | Spearphishing Attachment |
| T1566.002 | Spearphishing Link |
| T1566.003 | Spearphishing via Service |
| T1534 | Internal Spearphishing |
| T1598 | Phishing for Information |

### Identity

| Technique | Name |
| --- | --- |
| T1110 | Brute Force |
| T1078 | Valid Accounts |
| T1136 | Create Account |
| T1098 | Account Manipulation |
| T1134 | Access Token Manipulation |

## Quality Checks

| Check | Severity | Description |
| --- | --- | --- |
| Missing entity mappings | Medium | Rule has no entityMappings, limiting Sentinel correlation |
| Missing ATT&CK mapping | Medium | No tactics or techniques mapped |
| Disabled rule | High | Rule is not active, leaving a detection gap |
| Missing description | Low | Description is empty or too short for analyst context |
| Overly broad query | Medium | Query lacks where clause filtering |
| Alert fatigue risk | Low | High-severity rule with very frequent scheduling |

## Limitations

- **Offline analysis only.** The tool reads exported rule files. Live Azure integration (reading rules via REST API) is on the roadmap but not yet implemented.
- **Static ATT&CK reference.** The built-in technique database covers approximately 120 common techniques. Less common sub-techniques may not resolve to names.
- **Quality heuristics.** The query broadness check uses simple pattern matching (presence of where clause). It does not parse KQL syntax or evaluate query logic.
- **No execution.** Log source health queries are templates, not executed. Copy them into your Sentinel workspace to run.
- **Priority lists are opinionated.** The ransomware, phishing, and identity technique lists reflect common threat priorities. Your environment may need different priorities.

## Roadmap

- [x] YAML and ARM template rule loading
- [x] ATT&CK technique mapping and coverage matrix
- [x] ATT&CK Navigator layer generation
- [x] Gap analysis against priority technique lists
- [x] Rule quality checks
- [x] Log source health KQL templates
- [x] HTML dashboard and Markdown report
- [x] Demo mode with sentinel-defender-lab rules
- [ ] Live Azure REST API rule fetching
- [ ] KQL query execution for log source health (with Azure auth)
- [ ] Rule firing statistics (never-fired, noisy rules)
- [ ] Custom priority list configuration
- [ ] PDF report export
- [ ] Integration with Sentinel workbooks

## See Also

- [detection-as-code](https://github.com/rumaiiis/detection-as-code) -- CI/CD pipeline for Sigma rule validation and SIEM conversion
- [ai-agent-detection-pack](https://github.com/rumaiiis/ai-agent-detection-pack) -- Sigma rules for detecting LLM-driven offensive agents
- [soc-metrics-tracker](https://github.com/rumaiiis/soc-metrics-tracker) -- SOC performance metrics (MTTD, MTTR, FP rate) with HTML dashboards

## Author

**Rumais PP** · Cyber Threat Detection Engineer · [rumaiiis.github.io](https://rumaiiis.github.io) · [LinkedIn](https://www.linkedin.com/in/rumais-pp)

## License

MIT
