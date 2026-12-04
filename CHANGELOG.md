# Changelog

## 0.3.0

- Added gap analysis against curated priority lists (ransomware, phishing, identity)
- Added rule quality checks for missing entity mappings, disabled rules, broad queries, and alert fatigue risk
- Added KQL health-check template generation for referenced log sources
- Added JSON output format for CI pipeline integration
- Bundled 15 demo analytics rules for preview without Azure export

## 0.2.0

- Added static HTML dashboard with tactic heatmap and technique coverage table
- Added ATT&CK Navigator layer export (v4.x schema) for direct import
- Added Markdown report output with coverage-by-tactic summary
- Expanded built-in ATT&CK technique reference to ~120 entries across all tactics

## 0.1.0

- Initial release
- YAML and ARM JSON analytics rule loader with tactic/technique extraction
- ATT&CK coverage matrix builder mapping rules to techniques
- Tactic heatmap showing rule density across the kill chain
- CLI with --demo mode for preview without exported rules
