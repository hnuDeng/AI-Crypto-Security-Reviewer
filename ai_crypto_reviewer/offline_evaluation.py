"""Run a small, hand-labeled regression check without external tools."""

import json
from collections import Counter
from importlib.resources import files
from time import perf_counter

from ai_crypto_reviewer.tools.static_analyzer import CppAnalyzer, PythonAnalyzer
from ai_crypto_reviewer.tools.review_engine import ScanOptions, scan_source


def evaluate_cases(cases):
    analyzers = {"python": PythonAnalyzer(), "c": CppAnalyzer()}
    results = []
    for case in cases:
        suffix = ".py" if case["language"] == "python" else ".c"
        findings = analyzers[case["language"]].analyze(case["id"] + suffix, case["source"])
        detected = any(finding.rule_id == case["rule_id"] for finding in findings)
        results.append({
            "id": case["id"],
            "language": case["language"],
            "rule_id": case["rule_id"],
            "expected": case["expected"],
            "detected": detected,
            "matched": detected == case["expected"],
        })

    summary = {
        "cases": len(results),
        "matched": sum(case["matched"] for case in results),
        "true_positives": sum(case["expected"] and case["detected"] for case in results),
        "true_negatives": sum(not case["expected"] and not case["detected"] for case in results),
        "false_positives": sum(not case["expected"] and case["detected"] for case in results),
        "false_negatives": sum(case["expected"] and not case["detected"] for case in results),
    }
    return {
        "mode": "synthetic_offline",
        "scope": "Handwritten rule-level regression cases; not real-world accuracy or security certification.",
        "summary": summary,
        "cases": results,
    }


def matches_label(finding, label):
    evidence = finding.metadata["evidence"]
    start, end = label["lines"]
    return (
        label["rule_id"] == finding.rule_id and
        start <= finding.line_number <= (finding.end_line or finding.line_number) <= end and
        (not label.get("sink") or label["sink"] == evidence["sink"]) and
        (not label.get("source") or label["source"] in {source["name"] for source in evidence["sources"]})
    )


def match_findings(findings, labels):
    """Maximum one-to-one matching prevents a finding from satisfying overlapping labels twice."""
    candidates = [[index for index, label in enumerate(labels) if matches_label(finding, label)]
                  for finding in findings]
    assignments = {}

    def assign(finding_index, attempted):
        for label_index in candidates[finding_index]:
            if label_index in attempted:
                continue
            attempted.add(label_index)
            previous = assignments.get(label_index)
            if previous is None or assign(previous, attempted):
                assignments[label_index] = finding_index
                return True
        return False

    for index in range(len(findings)):
        assign(index, set())
    used = set(assignments.values())
    rules = set(finding.rule_id for finding in findings) | {label["rule_id"] for label in labels}
    by_rule = {rule: Counter(true_positives=0, false_positives=0, false_negatives=0, duplicates=0)
               for rule in sorted(rules)}
    for index, finding in enumerate(findings):
        tally = by_rule[finding.rule_id]
        tally["true_positives" if index in used else "false_positives"] += 1
        if index not in used and candidates[index]:
            tally["duplicates"] += 1
    for index, label in enumerate(labels):
        if index not in assignments:
            by_rule[label["rule_id"]]["false_negatives"] += 1
    return by_rule


def compare_modes(cases):
    comparisons = []
    for mode in ("regex", "ast", "ast-flow"):
        for split in ("development", "acceptance"):
            started = perf_counter()
            options = ScanOptions(mode=mode)
            metrics = {}
            summary = Counter(true_positives=0, false_positives=0, false_negatives=0, duplicates=0,
                              parsed=0, coverage_complete=0, status_mismatches=0)
            case_rows = []
            for case in cases:
                if case["split"] != split:
                    continue
                scan = scan_source(case["id"] + ".py", case["source"], options)
                counts = match_findings(scan.findings, case["labels"])
                for rule_id, tally in counts.items():
                    metrics.setdefault(rule_id, Counter()).update(tally)
                    summary.update(tally)
                summary["parsed"] += scan.status in {"complete", "partial"}
                summary["coverage_complete"] += scan.status == "complete"
                summary["status_mismatches"] += scan.status != case.get("expected_status", "complete")
                case_rows.append({"id": case["id"], "family": case["family"], "status": scan.status,
                                  "by_rule": counts})

            comparisons.append({
                "mode": mode, "split": split, "summary": dict(summary, cases=len(case_rows)),
                "by_rule": metrics, "cases": case_rows,
                "cache_hits": 0, "duration_seconds": perf_counter() - started,
            })
    return {
        "mode": "synthetic_offline",
        "scope": "Handwritten defensive policy cases grouped by syntax family. Results describe this corpus.",
        "comparisons": comparisons,
    }


def main(*, compare=False):
    if compare:
        case_file = files("ai_crypto_reviewer").joinpath("data").joinpath("evidence_cases.json")
        cases = json.loads(case_file.read_text(encoding="utf-8"))
        report = compare_modes(cases)
        print(json.dumps(report, indent=2, ensure_ascii=False))
        rows = [row["summary"] for row in report["comparisons"] if row["mode"] == "ast-flow"]
        return int(any(row["false_positives"] or row["false_negatives"] or row["status_mismatches"] for row in rows))
    case_file = files("ai_crypto_reviewer").joinpath("data").joinpath("offline_cases.json")
    cases = json.loads(case_file.read_text(encoding="utf-8"))
    report = evaluate_cases(cases)
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0 if report["summary"]["matched"] == report["summary"]["cases"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
