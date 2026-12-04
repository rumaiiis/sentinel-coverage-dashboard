# Getting Started

## Installation

```bash
git clone https://github.com/rumaiiis/sentinel-coverage-dashboard.git
cd sentinel-coverage-dashboard
pip install -e .
```

## Demo run

```bash
sentinel-coverage --demo -o output/
```

This uses 15 bundled analytics rules and generates a full HTML dashboard, Markdown report, and Navigator layer.

## With real rules

Export your Sentinel analytics rules (YAML or ARM JSON) and point the tool at the directory:

```bash
sentinel-coverage --rules-dir ./exported-rules -o output/
```

## Trend tracking

```bash
# Save a snapshot
sentinel-coverage --demo --snapshot -o output/

# Later, compare
sentinel-coverage --demo --trends -o output/
```
