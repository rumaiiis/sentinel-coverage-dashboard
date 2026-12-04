# Contributing to Sentinel Coverage Dashboard

Contributions welcome. New ATT&CK mappings, gap analysis scenarios, rule quality checks, and report improvements all appreciated.

## Setup

```bash
git clone https://github.com/rumaiiis/sentinel-coverage-dashboard.git
cd sentinel-coverage-dashboard
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

## Running Tests

```bash
pytest
pytest --cov=sentinel_coverage
```

All tests run offline with mock Sentinel data.

## Code Style

- Format with **black** (line length 100)
- Lint with **ruff**
- Type hints encouraged

```bash
black --line-length 100 src/ tests/
ruff check src/ tests/
```

## What to Contribute

- **ATT&CK mappings** -- improve technique-to-rule mapping accuracy
- **Gap analysis scenarios** -- new attack scenarios (beyond ransomware and phishing)
- **Rule quality checks** -- additional validation logic for analytics rules
- **Navigator export** -- enhancements to ATT&CK Navigator layer generation
- **Report improvements** -- HTML dashboard enhancements
- **Bug fixes** -- edge cases in coverage calculation

## Adding a Gap Analysis Scenario

1. Define the scenario in the appropriate module
2. Map required MITRE ATT&CK techniques
3. Include expected data sources and detection opportunities
4. Write tests with mock rule sets
5. Update the README with the new scenario

## Submitting a PR

1. Fork the repo and create a feature branch
2. Write tests for new functionality
3. Run `pytest` and confirm all tests pass
4. Keep commits focused -- one logical change per commit
5. Open a PR describing the change and its impact on coverage analysis

## Data Rules

- All test data must be synthetic
- Use fictional Sentinel workspace names and rule IDs
- No real customer analytics rules or workspace configurations

## Questions

Open an issue for bugs, feature requests, or questions.
