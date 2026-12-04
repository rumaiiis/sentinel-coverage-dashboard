# Usage

```bash
sentinel-coverage [OPTIONS]
```

| Flag | Description |
|------|-------------|
| `--rules-dir <path>` | Directory of exported analytics rules |
| `--demo` | Use 15 bundled demo rules |
| `-o, --output` | Output directory |
| `--snapshot` | Save coverage state to SQLite |
| `--trends` | Show coverage trend history |
| `--compare <id_a>,<id_b>` | Diff two snapshots |
| `--format` | Output format: html, markdown, json |

## Output files

- `output/dashboard.html` -- interactive HTML dashboard
- `output/report.md` -- Markdown coverage report
- `output/navigator_layer.json` -- ATT&CK Navigator import file
- `output/gaps.json` -- uncovered techniques with recommendations
