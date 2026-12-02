"""CLI entry point for AI Crypto Security Reviewer."""

from __future__ import annotations

import argparse
import re
import sqlite3
import sys
from pathlib import Path

from ai_crypto_reviewer.config import PipelineConfig
from ai_crypto_reviewer.orchestrator import SecurityReviewPipeline


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ai-crypto-reviewer",
        description="Rule-based security review and suggested-patch pipeline for Python and C/C++.",
    )
    parser.add_argument("target", nargs="?", help="Path to the source file or directory to review")
    parser.add_argument("-o", "--output", default="review_output", help="Output directory for reports")
    parser.add_argument("-l", "--language", default="auto", choices=["auto", "python", "cpp", "c"],
                        help="Source language (auto-detect by default)")
    parser.add_argument("--min-severity", default="info", choices=["info", "low", "medium", "high", "critical"],
                        help="Minimum severity level to report")
    parser.add_argument("--max-findings", type=int, default=500, help="Maximum number of findings to report")
    parser.add_argument("--no-patch", action="store_true", help="Skip patch generation")
    parser.add_argument("--no-test", action="store_true", help="Skip patch testing")
    parser.add_argument("--no-flake8", action="store_true", help="Disable flake8 analysis")
    parser.add_argument("--no-bandit", action="store_true", help="Disable bandit analysis")
    parser.add_argument("--no-cppcheck", action="store_true", help="Disable cppcheck analysis")
    parser.add_argument("--config", help="Path to YAML configuration file")
    parser.add_argument("-v", "--verbose", action="store_true", help="Enable verbose output")
    parser.add_argument("--sarif", action="store_true", help="Also save a SARIF report for CI/CD integration")
    parser.add_argument("--evidence", action="store_true", help="Run offline evidence review without executing target code")
    parser.add_argument("--html", action="store_true", help="Save an offline HTML evidence report")
    parser.add_argument("--baseline", type=Path, help="Compare evidence against a saved baseline")
    parser.add_argument("--write-baseline", action="store_true", help="Save this scan as a review baseline")
    parser.add_argument("--cache", type=Path, help="Use this local SQLite scan cache")
    parser.add_argument("--mode", choices=["regex", "ast", "ast-flow"], help="Select the offline evidence analyzer")
    parser.add_argument("--source", action="append", default=[], help="Qualified input-source call for the evidence engine")
    parser.add_argument("--evaluate", action="store_true", help="Compare analyzers on packaged synthetic labels")
    parser.add_argument("--version", action="version", version="AI Crypto Security Reviewer 1.0.0")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.evaluate:
        if args.target:
            parser.error("--evaluate takes no target")
        from ai_crypto_reviewer.offline_evaluation import main as evaluate
        return evaluate(compare=True)
    if not args.target:
        parser.error("a target is required for a review")
    if any(not re.fullmatch(r"\w+(?:\.\w+)+", name) for name in args.source):
        parser.error("--source requires a qualified name, such as settings.read")

    # Build config from YAML if provided, otherwise from CLI args
    if args.config:
        config = PipelineConfig.from_yaml(args.config)
        config.target_path = args.target
    else:
        config = PipelineConfig(
            target_path=args.target,
            output_dir=args.output,
            language=args.language,
            min_severity=args.min_severity,
            max_findings=args.max_findings,
            auto_patch=not args.no_patch,
            run_tests=not args.no_test,
            verbose=args.verbose,
        )
        config.tools.flake8_enabled = not args.no_flake8
        config.tools.bandit_enabled = not args.no_bandit
        config.tools.cppcheck_enabled = not args.no_cppcheck

    # Validate
    errors = config.validate()
    if errors:
        for err in errors:
            print(f"Error: {err}", file=sys.stderr)
        return 1

    if (args.evidence or args.html or args.baseline or args.write_baseline
            or args.cache or args.mode or args.source):
        return run_evidence(args, config)

    # Run pipeline
    pipeline = SecurityReviewPipeline(config)
    try:
        report = pipeline.run()
    except Exception as e:
        print(f"Pipeline error: {e}", file=sys.stderr)
        return 2

    # Save report
    report_path = pipeline.save_report(report)
    print(f"\nReport saved to: {report_path}")
    if args.sarif:
        sarif_path = pipeline.save_sarif_report(report)
        print(f"SARIF report saved to: {sarif_path}")

    # Print summary
    print("\n" + report.summary)

    # Exit code based on findings
    if report.critical_findings:
        return 3
    if report.high_findings:
        return 2
    return 0


def run_evidence(args: argparse.Namespace, config: PipelineConfig) -> int:
    from ai_crypto_reviewer.evidence_reports import export_report
    from ai_crypto_reviewer.review_session import offline_review
    from ai_crypto_reviewer.tools.review_engine import ScanOptions
    from ai_crypto_reviewer.types import Severity

    if config.max_findings < 1:
        print("Error: --max-findings must be positive in evidence mode.", file=sys.stderr)
        return 1
    options = ScanOptions(
        mode=args.mode or "ast-flow",
        configured_sources=tuple(sorted(set(args.source))),
        language=config.language.lower(),
        check_weak_algorithms=config.check_weak_algorithms,
        check_key_sizes=config.check_key_sizes,
        check_random_sources=config.check_random_sources,
    )
    try:
        report, snapshot = offline_review(
            Path(config.target_path), options, minimum=Severity(config.min_severity),
            maximum=config.max_findings, suggest=config.auto_patch and not args.no_patch,
            cache_path=args.cache, baseline_path=args.baseline,
        )
        artifacts = export_report(Path(config.output_dir), report, snapshot, sarif=args.sarif,
                                  html=args.html, baseline=args.write_baseline)
    except (OSError, ValueError, sqlite3.Error) as error:
        print(f"Evidence review error: {error}", file=sys.stderr)
        return 1
    for artifact in artifacts:
        print(f"Report saved to {artifact}")
    print(report.summary)
    if report.critical_findings:
        return 3
    if report.high_findings or not report.scan["complete"]:
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
