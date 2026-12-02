"""Readable, append-only local exports for the evidence review mode."""

from __future__ import annotations

import itertools
import json
import os
from html import escape
from pathlib import Path

from ai_crypto_reviewer.sarif_report import report_to_sarif
from ai_crypto_reviewer.types import ReviewReport


def write_versioned(output: Path, name: str, extension: str, content: str) -> Path:
    output.mkdir(parents=True, exist_ok=True)
    for version in itertools.count(1):
        suffix = "" if version == 1 else f"_v{version}"
        scratch = output / f"{name}_writing{suffix}{extension}.tmp"
        try:
            handle = scratch.open("x", encoding="utf-8", newline="\n")
        except FileExistsError:
            continue
        try:
            with handle:
                handle.write(content)
                handle.flush()
                os.fsync(handle.fileno())
            destination = output / f"{name}{suffix}{extension}"
            try:
                os.link(scratch, destination)
            except FileExistsError:
                continue
            return destination
        finally:
            scratch.unlink()


def html_report(report: ReviewReport) -> str:
    data = report.to_dict()
    parts = ["""<!doctype html>
<html lang="en">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>Offline review evidence</title>
<style>
body { max-width: 60rem; margin: 2rem auto; padding: 0 1rem; background: #f2f5f4;
       color: #142524; font: 1rem/1.5 system-ui, sans-serif; }
article { background: white; margin: 1rem 0; padding: 1rem 1.25rem; border: 1px solid #bccdca; }
h1, h2, h3 { line-height: 1.2; } small { color: #415653; }
pre { padding: 1rem; white-space: pre-wrap; overflow-wrap: anywhere; background: #e8eeed; }
</style>
<h1>Offline review evidence</h1>""", f"<pre>{escape(data['summary'])}</pre>"]

    for heading, section in (("Findings", "findings"), ("Suppressed findings", "suppressed_findings")):
        parts.append(f"<h2>{heading}</h2>")
        if not data[section]:
            parts.append("<p>No matching findings in this report.</p>")
        for row in data[section]:
            details = f"{row['file']} · lines {row['line']}–{row['end_line']} · {row['scope']}"
            labels = f"{row['severity']} · {row['capability']} · rule version {row['rule_version']}"
            if "baseline_state" in row:
                labels += f" · {row['baseline_state']}"
            evidence = row["evidence"]
            sources = ", ".join(f"{entry['name']} at line {entry['line']}" for entry in evidence["sources"])
            assignments = ", ".join(f"{step['name']} at line {step['line']}" for step in evidence["steps"])
            parts.extend([
                f"<article><h3>{escape(row['rule_id'])} · {escape(row['message'])}</h3>",
                f"<p><small>{escape(details)}<br>{escape(labels)}</small></p>",
                f"<pre>{escape(row['snippet'])}</pre>",
                f"<p>{escape(evidence['argument_status'])} · {escape(sources or 'No source identified')}"
                f" → {escape(evidence['sink'] or 'Unknown sink')}</p>",
                f"<p>{escape(row['recommendation'])}</p>",
            ])
            if assignments:
                parts.append(f"<p>Tracked assignments · {escape(assignments)}</p>")
            if "suppression" in row:
                parts.append(f"<p>Suppressed by line {row['suppression']['line']} "
                             f"· {escape(row['suppression']['reason'])}</p>")
            parts.append("</article>")

    parts.append("<h2>Suggested patches</h2>")
    if not data["patches"]:
        parts.append("<p>No applicable patch templates.</p>")
    for patch in data["patches"]:
        parts.append(f"<article><h3>{escape(patch['description'])}</h3><pre>{escape(patch['diff'])}</pre>"
                     f"<p>Static rescan · {escape(patch['static_rescan']['state'])}</p></article>")

    parts.append("<h2>Scan coverage</h2><ul>")
    for file in data["scan"]["files"]:
        diagnostics = "".join(f"<li>{escape(item['reason'])}</li>" for item in file["diagnostics"])
        detail = f"<ul>{diagnostics}</ul>" if diagnostics else ""
        parts.append(f"<li>{escape(file['file'])} · {escape(file['status'])}{detail}</li>")
    parts.append("</ul>")

    if data["baseline_changes"]:
        parts.append("<h2>Previous findings absent from this report</h2><ul>")
        for row in data["baseline_changes"]:
            parts.append(f"<li>{escape(row['file'])} · {escape(row['rule_id'])} · {escape(row['state'])}</li>")
        parts.append("</ul>")
    return "\n".join(parts)


def export_report(output: Path, report: ReviewReport, snapshot: dict, *, sarif: bool,
                  html: bool, baseline: bool) -> list[Path]:
    artifacts = [("review_report", ".json", json.dumps(report.to_dict(), ensure_ascii=True, indent=2))]
    if sarif:
        artifacts.append(("review_report", ".sarif", json.dumps(report_to_sarif(report), ensure_ascii=True, indent=2)))
    if html:
        artifacts.append(("review_report", ".html", html_report(report)))
    if baseline:
        artifacts.append(("review_baseline", ".json", json.dumps(snapshot, ensure_ascii=True, indent=2)))
    return [write_versioned(output, name, extension, content) for name, extension, content in artifacts]
