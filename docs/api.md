# API Reference

## Core modules

### `rule_parser.py`

Parses Sentinel analytics rules from YAML and ARM JSON formats. Extracts ATT&CK tags, query text, entity mappings, and rule metadata.

### `coverage_mapper.py`

Maps parsed rules to the ATT&CK matrix. Builds tactic-level heatmap and technique-level coverage map.

### `gap_analyzer.py`

Compares coverage against priority technique lists. Returns prioritized list of uncovered techniques.

### `quality_checker.py`

Flags rule quality issues:
- Missing entity mappings
- No ATT&CK tags
- Disabled state
- Empty descriptions
- Overly broad queries (high event volume tables without filters)

### `recommendations.py`

For each uncovered technique, suggests:
- Sentinel log tables that would provide visibility
- Data connectors to enable
- Detection approach hints

### `trend_tracker.py`

SQLite-backed snapshot storage and comparison.
- `save_snapshot()` -- store current coverage state
- `list_snapshots()` -- show history
- `compare(id_a, id_b)` -- diff two snapshots

### `reporter.py`

Generates HTML dashboard with tactic heatmap, gap tables, quality findings, and Navigator layer export.
