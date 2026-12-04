from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path

from .attack_mapper import build_coverage_matrix, build_tactic_heatmap
from .gap_analyzer import analyze_all_gaps
from .log_source_health import generate_health_checks
from .models import DashboardReport
from .navigator_layer import generate_navigator_layer, write_navigator_layer
from .quality_checker import run_quality_checks
from .reporter import write_reports
from .rule_loader import load_rules_from_directory


def _find_demo_rules() -> Path:
    """Locate the bundled demo rules directory."""
    candidates = [
        Path(__file__).resolve().parent.parent.parent / "samples" / "demo-rules",
        Path.cwd() / "samples" / "demo-rules",
    ]
    for path in candidates:
        if path.is_dir() and any(path.glob("*.yaml")):
            return path
    print("Error: could not locate demo rules directory.", file=sys.stderr)
    sys.exit(1)


def main(argv: list[str] | None = None) -> None:
    """CLI entry point."""
    parser = argparse.ArgumentParser(
        prog="sentinel-coverage",
        description="Detection engineering health tool for Microsoft Sentinel",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""\
examples:
  # Analyze detection rules from a local export directory
  sentinel-coverage -i ./exported-rules -o ./dashboard

  # Run with demo rules to preview the dashboard
  sentinel-coverage --demo

  # Generate HTML dashboard and ATT&CK Navigator layer
  sentinel-coverage -i ./rules --format html,nav -o ./coverage-report

  # Export all formats for quarterly detection review
  sentinel-coverage -i ./analytics-rules --format html,md,nav,json -o ./q4-review

  # Audit a specific rule set with verbose output
  sentinel-coverage -i ./sentinel-defender-rules -v -o ./audit

  # Quick gap analysis in Markdown for a team standup
  sentinel-coverage -i ./rules --format md -o ./weekly-gaps

  # CI pipeline: generate JSON for automated coverage tracking
  sentinel-coverage -i ./rules --format json -o ./ci-artifacts
""",
    )
    parser.add_argument(
        "-i", "--input",
        type=Path,
        help="Input directory containing YAML or ARM JSON analytics rules",
    )
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Use bundled demo rules from sentinel-defender-lab",
    )
    parser.add_argument(
        "-o", "--output",
        type=Path,
        default=Path("output"),
        help="Output directory (default: ./output)",
    )
    parser.add_argument(
        "--format",
        type=str,
        default="html,md,nav",
        help="Comma-separated output formats: html, md, nav, json (default: html,md,nav)",
    )
    parser.add_argument(
        "--navigator",
        action="store_true",
        default=True,
        help="Generate ATT&CK Navigator layer JSON (default: enabled)",
    )
    parser.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="Verbose logging output",
    )

    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(levelname)s: %(message)s",
    )
    logger = logging.getLogger(__name__)

    if args.demo:
        rules_dir = _find_demo_rules()
        logger.info("Using demo rules from %s", rules_dir)
    elif args.input:
        rules_dir = args.input
        if not rules_dir.is_dir():
            print(f"Error: {rules_dir} is not a directory.", file=sys.stderr)
            sys.exit(1)
    else:
        print("Error: specify --demo or -i <rules-directory>.", file=sys.stderr)
        sys.exit(1)

    rules = load_rules_from_directory(rules_dir)
    if not rules:
        print("No analytics rules found.", file=sys.stderr)
        sys.exit(1)

    logger.info("Loaded %d analytics rules", len(rules))

    coverage = build_coverage_matrix(rules)
    tactic_heatmap = build_tactic_heatmap(rules)
    gaps = analyze_all_gaps(rules, coverage)
    quality_findings = run_quality_checks(rules)
    log_checks = generate_health_checks(rules)

    unique_tactics = set()
    for rule in rules:
        for t in rule.tactics:
            unique_tactics.add(t)

    summary = {
        "total_rules": len(rules),
        "tactics_covered": len(unique_tactics),
        "techniques_covered": len(coverage),
        "total_gaps": len(gaps),
        "quality_issues": len(quality_findings),
        "tactic_heatmap": tactic_heatmap,
    }

    report = DashboardReport(
        rules=rules,
        coverage=coverage,
        gaps=gaps,
        quality_findings=quality_findings,
        log_source_checks=log_checks,
        summary=summary,
    )

    formats = [f.strip() for f in args.format.split(",")]
    written = write_reports(report, args.output, formats)

    if "nav" in formats or args.navigator:
        layer = generate_navigator_layer(coverage)
        nav_path = args.output / "navigator-layer.json"
        write_navigator_layer(layer, nav_path)
        written.append(nav_path)

    print(f"\nSentinel Coverage Dashboard")
    print(f"{'=' * 40}")
    print(f"Rules analyzed:      {len(rules)}")
    print(f"Tactics covered:     {len(unique_tactics)}")
    print(f"Techniques covered:  {len(coverage)}")
    print(f"Coverage gaps:       {len(gaps)}")
    print(f"Quality issues:      {len(quality_findings)}")
    print(f"\nOutput files:")
    for path in written:
        print(f"  {path}")


if __name__ == "__main__":
    main()
