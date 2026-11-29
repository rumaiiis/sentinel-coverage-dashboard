from __future__ import annotations

import json
import tempfile
from pathlib import Path

from sentinel_coverage.rule_loader import (
    load_arm_template,
    load_rules_from_directory,
    load_yaml_rule,
)


def test_load_yaml_rules(demo_rules_dir: Path) -> None:
    rules = load_rules_from_directory(demo_rules_dir)
    assert len(rules) == 15
    for rule in rules:
        assert rule.name
        assert rule.id


def test_yaml_rule_has_tactics(demo_rules_dir: Path) -> None:
    rules = load_rules_from_directory(demo_rules_dir)
    rules_with_tactics = [r for r in rules if r.tactics]
    assert len(rules_with_tactics) == 15


def test_yaml_rule_has_techniques(demo_rules_dir: Path) -> None:
    rules = load_rules_from_directory(demo_rules_dir)
    rules_with_techniques = [r for r in rules if r.techniques]
    assert len(rules_with_techniques) == 15


def test_yaml_rule_has_query(demo_rules_dir: Path) -> None:
    rules = load_rules_from_directory(demo_rules_dir)
    for rule in rules:
        assert rule.query.strip(), f"Rule {rule.name} has no query"


def test_load_arm_template() -> None:
    arm = {
        "resources": [
            {
                "type": "Microsoft.SecurityInsights/alertRules",
                "properties": {
                    "displayName": "ARM Test Rule",
                    "description": "Test rule from ARM template",
                    "severity": "High",
                    "tactics": ["Execution"],
                    "techniques": ["T1059"],
                    "query": "SecurityEvent | where EventID == 4688",
                    "enabled": True,
                },
            }
        ]
    }
    with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
        json.dump(arm, f)
        f.flush()
        rules = load_arm_template(Path(f.name))
    assert len(rules) == 1
    assert rules[0].name == "ARM Test Rule"
    assert rules[0].severity == "High"


def test_load_handles_invalid_yaml(tmp_path: Path) -> None:
    bad_file = tmp_path / "bad.yaml"
    bad_file.write_text("not: [valid: yaml: {{}")
    rule = load_yaml_rule(bad_file)
    assert rule is None


def test_load_handles_non_dict_yaml(tmp_path: Path) -> None:
    bad_file = tmp_path / "list.yaml"
    bad_file.write_text("- item1\n- item2\n")
    rule = load_yaml_rule(bad_file)
    assert rule is None


def test_load_missing_fields(tmp_path: Path) -> None:
    minimal = tmp_path / "minimal.yaml"
    minimal.write_text("id: min-001\nname: Minimal Rule\n")
    rule = load_yaml_rule(minimal)
    assert rule is not None
    assert rule.name == "Minimal Rule"
    assert rule.tactics == []
    assert rule.techniques == []
    assert rule.enabled is True
