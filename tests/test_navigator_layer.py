from __future__ import annotations

import json
import tempfile
from pathlib import Path

from sentinel_coverage.attack_mapper import build_coverage_matrix
from sentinel_coverage.models import AnalyticsRule, AttackCoverage
from sentinel_coverage.navigator_layer import generate_navigator_layer, write_navigator_layer


def test_layer_structure() -> None:
    coverage = [
        AttackCoverage(
            tactic="CredentialAccess",
            technique_id="T1110.001",
            technique_name="Password Guessing",
            rules=["Brute Force Rule"],
            count=1,
        )
    ]
    layer = generate_navigator_layer(coverage)
    assert layer["domain"] == "enterprise-attack"
    assert "versions" in layer
    assert "techniques" in layer
    assert len(layer["techniques"]) == 1


def test_layer_color_scoring() -> None:
    coverage = [
        AttackCoverage(tactic="Execution", technique_id="T1059",
                       technique_name="Scripting", rules=["R1"], count=1),
        AttackCoverage(tactic="Persistence", technique_id="T1053",
                       technique_name="Scheduled Task", rules=["R1", "R2", "R3"], count=3),
        AttackCoverage(tactic="Impact", technique_id="T1486",
                       technique_name="Encryption", rules=["R1", "R2", "R3", "R4"], count=4),
    ]
    layer = generate_navigator_layer(coverage)
    techs = {t["techniqueID"]: t for t in layer["techniques"]}
    assert techs["T1059"]["color"] == "#f5d033"
    assert techs["T1053"]["color"] == "#f5a623"
    assert techs["T1486"]["color"] == "#4caf50"


def test_layer_includes_rule_names_in_comment() -> None:
    coverage = [
        AttackCoverage(
            tactic="CredentialAccess",
            technique_id="T1110",
            technique_name="Brute Force",
            rules=["Rule A", "Rule B"],
            count=2,
        )
    ]
    layer = generate_navigator_layer(coverage)
    assert "Rule A" in layer["techniques"][0]["comment"]
    assert "Rule B" in layer["techniques"][0]["comment"]


def test_write_navigator_layer(tmp_path: Path) -> None:
    layer = generate_navigator_layer([])
    out = tmp_path / "layer.json"
    write_navigator_layer(layer, out)
    assert out.exists()
    data = json.loads(out.read_text())
    assert data["domain"] == "enterprise-attack"


def test_layer_from_demo_rules(demo_rules: list[AnalyticsRule]) -> None:
    coverage = build_coverage_matrix(demo_rules)
    layer = generate_navigator_layer(coverage)
    assert len(layer["techniques"]) == len(coverage)
    assert len(layer["techniques"]) > 0
