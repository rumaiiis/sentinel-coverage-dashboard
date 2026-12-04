# Sentinel Coverage Dashboard

Feed it your Sentinel analytics rules, get back an ATT&CK coverage map, gap analysis, and rule quality checks. Find out what your detections actually cover.

## Features

- **Coverage mapping** -- tactic heatmap + ATT&CK Navigator layer export
- **Gap analysis** -- checks against ransomware, phishing, and identity priority lists
- **Quality checks** -- missing entity mappings, no ATT&CK tags, disabled rules, broad queries
- **Gap recommendations** -- suggests log sources and data connectors for each gap
- **Trend tracking** -- SQLite snapshots to measure coverage improvement over time
- **Snapshot comparison** -- diff two points in time
- **Demo mode** -- 15 bundled rules, no Azure needed

## Quick links

- [Getting Started](getting-started.md) -- install and run your first analysis
- [Usage](usage.md) -- CLI flags and output
- [Architecture](architecture.md) -- analysis pipeline
- [API Reference](api.md) -- analysis modules
