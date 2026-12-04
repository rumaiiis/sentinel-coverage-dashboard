# Architecture

## Analysis pipeline

```
Analytics Rules (YAML/ARM JSON)
    |
    v
Rule Parser         Extract tactic/technique tags, query, entities
    |
    v
Coverage Mapper     Map rules to ATT&CK matrix, build tactic heatmap
    |
    v
Gap Analyzer        Check against priority lists (ransomware, phishing, identity)
    |
    v
Quality Checker     Flag missing entities, disabled rules, broad queries
    |
    v
Recommender         Suggest log sources for each uncovered technique
    |
    v
Reporter            HTML dashboard + Markdown + Navigator layer
```

## Priority lists

Three built-in priority lists rank techniques by real-world prevalence:

- **Ransomware** -- techniques common in ransomware operations
- **Phishing** -- initial access and credential harvesting
- **Identity** -- Entra ID and Active Directory attacks

Gap analysis checks your coverage against these lists and flags high-priority gaps first.

## Trend tracking

SQLite stores timestamped coverage snapshots. Each snapshot records covered/uncovered techniques per tactic. The trend view shows coverage percentage over time.
