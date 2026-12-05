# Sentinel Coverage Dashboard

[![CI](https://github.com/rumaiiis/sentinel-coverage-dashboard/actions/workflows/ci.yml/badge.svg)](https://github.com/rumaiiis/sentinel-coverage-dashboard/actions/workflows/ci.yml)

![Python](https://img.shields.io/badge/python-3.9%2B-blue?style=flat-square) ![License](https://img.shields.io/badge/license-MIT-green?style=flat-square) [![Docs](https://img.shields.io/badge/docs-mkdocs-blue?style=flat-square)](https://rumaiiis.github.io/sentinel-coverage-dashboard)
[![CodeQL](https://github.com/rumaiiis/sentinel-coverage-dashboard/actions/workflows/codeql.yml/badge.svg)](https://github.com/rumaiiis/sentinel-coverage-dashboard/actions/workflows/codeql.yml)

What does your Sentinel detection actually cover? Feed it your exported analytics rules and find out: ATT&CK coverage map, gaps in the techniques that matter, and quality issues in the rules you already have.

```bash
sentinel-coverage --demo -o output/
```

![sentinel-coverage-dashboard report](docs/screenshots/report.png)

## How it works

Point it at a directory of exported Sentinel analytics rules (YAML or ARM JSON). It reads every rule, maps each to ATT&CK tactics and techniques, then runs three checks:

**Coverage mapping** builds a tactic heatmap showing rule density across the kill chain and exports an ATT&CK Navigator layer you can import directly.

**Gap analysis** checks your rules against three curated priority lists (ransomware, phishing, identity) and reports which high-priority techniques have zero coverage.

**Quality checks** flag rules with missing entity mappings, no ATT&CK tags, disabled state, empty descriptions, or overly broad queries. Also generates KQL health-check templates for every log source your rules reference.

Output: static HTML dashboard + Markdown report + Navigator layer JSON.

## Usage

```bash
# Demo mode, no Azure needed (uses 15 bundled rules)
sentinel-coverage --demo -o output/

# Your own exported rules
sentinel-coverage -i /path/to/exported-rules/ -o output/
```

Output structure:
```
output/
  dashboard.html          # HTML dashboard
  report.md               # Markdown report
  navigator-layer.json    # ATT&CK Navigator import file
```


## Docker

```bash
docker build -t rumaiiis/sentinel-coverage-dashboard .
docker run --rm rumaiiis/sentinel-coverage-dashboard --help
```

## Sample output

```text
$ sentinel-coverage --demo -o output/
[+] Loading 15 analytics rules from demo set...
[+] Mapped 15 rules to 12 ATT&CK techniques across 7 tactics

    Coverage by tactic:
    Initial Access       ██████░░░░  2 rules   (T1566, T1528)
    Persistence          ████████░░  3 rules   (T1053, T1543, T1547)
    Privilege Escalation ████░░░░░░  1 rule    (T1134)
    Credential Access    ██████░░░░  2 rules   (T1003, T1110)
    Lateral Movement     ████░░░░░░  2 rules   (T1021.001, T1021.002)
    Defense Evasion      ████████░░  3 rules   (T1036, T1070, T1562)
    Collection           ████░░░░░░  1 rule    (T1114)

[!] Gap analysis (ransomware priority):
    [-] T1486 Data Encrypted for Impact -- no coverage
    [-] T1490 Inhibit System Recovery   -- no coverage
    [-] T1489 Service Stop              -- no coverage
    [+] T1047 WMI                       -- covered
    [+] T1059 Scripting                 -- covered

[!] Quality issues: 3 rules missing entity mappings, 1 disabled

[*] Dashboard   -> output/dashboard.html
[*] Report      -> output/report.md
[*] Navigator   -> output/navigator-layer.json
```

## Gap analysis priority lists

### Ransomware
T1486 (Data Encrypted for Impact), T1490 (Inhibit System Recovery), T1489 (Service Stop), T1047 (WMI), T1059 (Scripting), T1021 (Remote Services), T1078 (Valid Accounts), T1566 (Phishing), T1053 (Scheduled Task), T1543 (System Process)

### Phishing
T1566.001 (Attachment), T1566.002 (Link), T1566.003 (via Service), T1534 (Internal Spearphishing), T1598 (Phishing for Information)

### Identity
T1110 (Brute Force), T1078 (Valid Accounts), T1136 (Create Account), T1098 (Account Manipulation), T1134 (Access Token Manipulation)

These lists are opinionated. They reflect common priorities across the engagements I've worked. Your environment might need different ones.

## Quality checks

| Check | What it catches |
| --- | --- |
| Missing entity mappings | Rule won't correlate in Sentinel incidents |
| Missing ATT&CK mapping | No tactic/technique attribution |
| Disabled rule | Detection gap, rule exists but doesn't fire |
| Missing description | Analysts have no context |
| Overly broad query | No where clause filtering |
| Alert fatigue risk | High severity + frequent schedule |

## Install

```bash
git clone https://github.com/rumaiiis/sentinel-coverage-dashboard.git
cd sentinel-coverage-dashboard
pip install -e .
```

## Limitations

- Reads exported files only. No live Azure API integration yet.
- Built-in ATT&CK reference covers ~120 common techniques. Rare sub-techniques may not resolve.
- Query broadness check is pattern-based, doesn't parse KQL syntax.
- KQL health-check templates are for copy-paste into Sentinel, not auto-executed.

## Related

- [detection-as-code](https://github.com/rumaiiis/detection-as-code) -- CI/CD for Sigma rule validation and SIEM conversion
- [sentinel-defender-lab](https://github.com/rumaiiis/sentinel-defender-lab) -- Sentinel + Defender detection lab (source of demo rules)
- [soc-metrics-tracker](https://github.com/rumaiiis/soc-metrics-tracker) -- SOC performance metrics tracking

## Author

**Rumais PP** -- Detection Engineer -- [rumaiiis.github.io](https://rumaiiis.github.io) -- [LinkedIn](https://www.linkedin.com/in/rumais-pp)

## License

MIT
