from __future__ import annotations

import json
import logging
from pathlib import Path

import yaml

from .models import AnalyticsRule

logger = logging.getLogger(__name__)


def load_yaml_rule(path: Path) -> AnalyticsRule | None:
    """Load a single analytics rule from a YAML file."""
    try:
        with open(path, encoding="utf-8") as f:
            data = yaml.safe_load(f)
        if not isinstance(data, dict):
            logger.warning("Skipping %s: not a valid rule dict", path.name)
            return None
        return _parse_rule_dict(data, source=str(path))
    except Exception as exc:
        logger.warning("Failed to parse %s: %s", path.name, exc)
        return None


def load_arm_template(path: Path) -> list[AnalyticsRule]:
    """Load analytics rules from an ARM template JSON file."""
    rules: list[AnalyticsRule] = []
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except Exception as exc:
        logger.warning("Failed to parse ARM template %s: %s", path.name, exc)
        return rules

    resources = data.get("resources", [])
    for resource in resources:
        rtype = resource.get("type", "")
        if "alertRules" not in rtype:
            continue
        props = resource.get("properties", {})
        rule = _parse_arm_properties(props, source=str(path))
        if rule:
            rules.append(rule)
    return rules


def load_rules_from_directory(directory: Path) -> list[AnalyticsRule]:
    """Load all analytics rules from YAML and ARM JSON files in a directory."""
    rules: list[AnalyticsRule] = []
    if not directory.is_dir():
        logger.error("Not a directory: %s", directory)
        return rules

    for path in sorted(directory.iterdir()):
        if path.suffix in (".yaml", ".yml"):
            rule = load_yaml_rule(path)
            if rule:
                rules.append(rule)
        elif path.suffix == ".json":
            arm_rules = load_arm_template(path)
            rules.extend(arm_rules)

    logger.info("Loaded %d rules from %s", len(rules), directory)
    return rules


def _parse_rule_dict(data: dict, source: str = "") -> AnalyticsRule:
    """Parse a rule dictionary into an AnalyticsRule."""
    connectors: list[str] = []
    for conn in data.get("requiredDataConnectors", []):
        for dt in conn.get("dataTypes", []):
            if dt not in connectors:
                connectors.append(dt)

    status = data.get("status", "Available")
    enabled = status.lower() not in ("disabled",)

    return AnalyticsRule(
        id=str(data.get("id", "")),
        name=str(data.get("name", Path(source).stem if source else "unknown")),
        description=str(data.get("description", "")),
        severity=str(data.get("severity", "Medium")),
        status=status,
        tactics=data.get("tactics", []),
        techniques=data.get("relevantTechniques", []),
        query=str(data.get("query", "")),
        query_frequency=str(data.get("queryFrequency", "")),
        data_connectors=connectors,
        entity_mappings=data.get("entityMappings", []),
        enabled=enabled,
    )


def _parse_arm_properties(props: dict, source: str = "") -> AnalyticsRule | None:
    """Parse ARM template resource properties into an AnalyticsRule."""
    if not props.get("displayName") and not props.get("name"):
        return None

    connectors: list[str] = []
    for conn in props.get("requiredDataConnectors", []):
        for dt in conn.get("dataTypes", []):
            if dt not in connectors:
                connectors.append(dt)

    enabled = props.get("enabled", True)
    status = "Available" if enabled else "Disabled"

    techniques = props.get("techniques", props.get("relevantTechniques", []))

    return AnalyticsRule(
        id=str(props.get("alertRuleTemplateName", props.get("name", ""))),
        name=str(props.get("displayName", props.get("name", ""))),
        description=str(props.get("description", "")),
        severity=str(props.get("severity", "Medium")),
        status=status,
        tactics=props.get("tactics", []),
        techniques=techniques,
        query=str(props.get("query", "")),
        query_frequency=str(props.get("queryFrequency", "")),
        data_connectors=connectors,
        entity_mappings=props.get("entityMappings", []),
        enabled=enabled,
    )
