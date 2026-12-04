"""Coverage trend tracking with SQLite snapshots.

Stores coverage snapshots over time and generates trend data for
the dashboard. Each snapshot records rule count, technique coverage,
gap count, and per-tactic scores.
"""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .models import AttackCoverage, CoverageGap


def _connect(db_path: Path) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path))
    conn.execute("""
        CREATE TABLE IF NOT EXISTS snapshots (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            label TEXT DEFAULT '',
            total_rules INTEGER NOT NULL,
            techniques_covered INTEGER NOT NULL,
            total_gaps INTEGER NOT NULL,
            tactic_scores TEXT NOT NULL,
            technique_ids TEXT NOT NULL
        )
    """)
    conn.commit()
    return conn


def save_snapshot(
    db_path: Path,
    total_rules: int,
    coverage: list[AttackCoverage],
    gaps: list[CoverageGap],
    tactic_heatmap: dict[str, int],
    label: str = "",
) -> int:
    """Save a coverage snapshot and return its ID."""
    conn = _connect(db_path)
    technique_ids = sorted(c.technique_id for c in coverage if c.count > 0)
    now = datetime.now(timezone.utc).isoformat()

    cursor = conn.execute(
        """INSERT INTO snapshots
           (timestamp, label, total_rules, techniques_covered, total_gaps,
            tactic_scores, technique_ids)
           VALUES (?, ?, ?, ?, ?, ?, ?)""",
        (
            now,
            label,
            total_rules,
            len(technique_ids),
            len(gaps),
            json.dumps(tactic_heatmap),
            json.dumps(technique_ids),
        ),
    )
    conn.commit()
    snapshot_id = cursor.lastrowid
    conn.close()
    return snapshot_id


def get_snapshots(db_path: Path, limit: int = 20) -> list[dict[str, Any]]:
    """Retrieve recent snapshots for trend display."""
    if not db_path.exists():
        return []
    conn = _connect(db_path)
    rows = conn.execute(
        "SELECT id, timestamp, label, total_rules, techniques_covered, "
        "total_gaps, tactic_scores FROM snapshots "
        "ORDER BY id DESC LIMIT ?",
        (limit,),
    ).fetchall()
    conn.close()

    return [
        {
            "id": r[0],
            "timestamp": r[1],
            "label": r[2],
            "total_rules": r[3],
            "techniques_covered": r[4],
            "total_gaps": r[5],
            "tactic_scores": json.loads(r[6]),
        }
        for r in reversed(rows)
    ]


def compare_snapshots(db_path: Path, id_a: int, id_b: int) -> dict[str, Any]:
    """Compare two snapshots and return the diff."""
    if not db_path.exists():
        return {"error": "No snapshot database found"}

    conn = _connect(db_path)
    rows = conn.execute(
        "SELECT id, timestamp, label, total_rules, techniques_covered, "
        "total_gaps, tactic_scores, technique_ids "
        "FROM snapshots WHERE id IN (?, ?) ORDER BY id",
        (id_a, id_b),
    ).fetchall()
    conn.close()

    if len(rows) != 2:
        return {"error": f"Could not find snapshots {id_a} and {id_b}"}

    a, b = rows
    techs_a = set(json.loads(a[7]))
    techs_b = set(json.loads(b[7]))
    tactics_a = json.loads(a[6])
    tactics_b = json.loads(b[6])

    return {
        "snapshot_a": {"id": a[0], "timestamp": a[1], "label": a[2]},
        "snapshot_b": {"id": b[0], "timestamp": b[1], "label": b[2]},
        "rules_delta": b[3] - a[3],
        "techniques_delta": b[4] - a[4],
        "gaps_delta": b[5] - a[5],
        "techniques_added": sorted(techs_b - techs_a),
        "techniques_removed": sorted(techs_a - techs_b),
        "tactic_deltas": {
            t: tactics_b.get(t, 0) - tactics_a.get(t, 0)
            for t in set(list(tactics_a.keys()) + list(tactics_b.keys()))
            if tactics_b.get(t, 0) != tactics_a.get(t, 0)
        },
    }
