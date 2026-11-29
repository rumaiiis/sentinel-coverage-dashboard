from __future__ import annotations

import json
from pathlib import Path

from .attack_mapper import TACTIC_ORDER, _normalize_tactic
from .models import AttackCoverage


def _score_to_color(score: int) -> str:
    """Map rule count to a heat color."""
    if score == 0:
        return "#c0c0c0"
    if score == 1:
        return "#f5d033"
    if score <= 3:
        return "#f5a623"
    return "#4caf50"


def _tactic_to_shortname(tactic: str) -> str:
    """Convert tactic name to ATT&CK Navigator short name."""
    lookup = {
        "InitialAccess": "initial-access",
        "Execution": "execution",
        "Persistence": "persistence",
        "PrivilegeEscalation": "privilege-escalation",
        "DefenseEvasion": "defense-evasion",
        "CredentialAccess": "credential-access",
        "Discovery": "discovery",
        "LateralMovement": "lateral-movement",
        "Collection": "collection",
        "Exfiltration": "exfiltration",
        "Impact": "impact",
    }
    return lookup.get(tactic, tactic.lower())


def generate_navigator_layer(
    coverage: list[AttackCoverage],
    name: str = "Sentinel Detection Coverage",
    description: str = "",
) -> dict:
    """Generate an ATT&CK Navigator layer JSON structure."""
    techniques = []
    for cov in coverage:
        tactic_short = _tactic_to_shortname(_normalize_tactic(cov.tactic))
        comment = ", ".join(cov.rules) if cov.rules else ""
        techniques.append(
            {
                "techniqueID": cov.technique_id,
                "tactic": tactic_short,
                "score": cov.count,
                "color": _score_to_color(cov.count),
                "comment": comment,
                "enabled": True,
                "showSubtechniques": False,
            }
        )

    layer = {
        "name": name,
        "versions": {
            "attack": "14",
            "navigator": "4.9.1",
            "layer": "4.5",
        },
        "domain": "enterprise-attack",
        "description": description or f"Coverage layer with {len(techniques)} techniques mapped",
        "filters": {"platforms": ["Windows", "Linux", "macOS", "Azure AD", "Office 365"]},
        "sorting": 3,
        "layout": {
            "layout": "side",
            "aggregateFunction": "average",
            "showID": True,
            "showName": True,
        },
        "hideDisabled": False,
        "techniques": techniques,
        "gradient": {
            "colors": ["#c0c0c0", "#f5d033", "#f5a623", "#4caf50"],
            "minValue": 0,
            "maxValue": 4,
        },
        "legendItems": [
            {"label": "No coverage", "color": "#c0c0c0"},
            {"label": "1 rule", "color": "#f5d033"},
            {"label": "2-3 rules", "color": "#f5a623"},
            {"label": "4+ rules", "color": "#4caf50"},
        ],
    }
    return layer


def write_navigator_layer(layer: dict, output_path: Path) -> None:
    """Write the Navigator layer to a JSON file."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(layer, f, indent=2)
