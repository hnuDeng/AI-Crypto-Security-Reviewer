"""Persist and compare offline review results without running target code."""

from __future__ import annotations

import ast
import io
import json
import os
import re
import sqlite3
import stat
import tokenize
from collections import defaultdict
from contextlib import closing, nullcontext
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from time import perf_counter

from ai_crypto_reviewer.tools.code_parser import detect_language
from ai_crypto_reviewer.tools.review_engine import (
    ENGINE_VERSION, MAX_SOURCE_BYTES, RULE_VERSION, SEVERITY_RANK, FileScan, ScanOptions,
    digest, scan_source,
)
from ai_crypto_reviewer.types import Finding, Patch, ReviewReport, RunResult, Severity

BASELINE_VERSION = 1
CACHE_APPLICATION_ID = 0x52565731
IGNORED_DIRECTORIES = {
    ".git", ".venv", "venv", ".tox", ".pytest_cache", "node_modules",
    "__pycache__", "dist", "build", ".eggs",
}


@dataclass(frozen=True)
class Delta:
    fingerprint: str
    file: str
    rule_id: str


def is_link(path: Path) -> bool:
    flags = getattr(path.lstat(), "st_file_attributes", 0)
    return path.is_symlink() or bool(flags & stat.FILE_ATTRIBUTE_REPARSE_POINT)


def discover_sources(target: Path) -> tuple[dict[str, Path], list[dict]]:
    if target.is_file():
        return {target.name: target}, []

    errors = []
    files = {}

    def on_error(error):
        errors.append({"file": str(error.filename), "reason": str(error)})

    for directory, dirs, names in os.walk(target, onerror=on_error, followlinks=False):
        root = Path(directory)
        allowed = []
        for folder in sorted(dirs):
            if folder in IGNORED_DIRECTORIES or folder.endswith(".egg-info"):
                continue
            try:
                if not is_link(root / folder):
                    allowed.append(folder)
            except OSError as error:
                on_error(error)
        dirs[:] = allowed
        for name in sorted(names):
            candidate = root / name
            if detect_language(name) != "unknown":
                files[candidate.relative_to(target).as_posix()] = candidate
    return files, errors


def source_status(file: Path, relative: str, options: ScanOptions) -> tuple[str, str]:
    if is_link(file):
        return "skipped", "Linked source files are outside the offline scan."
    if not stat.S_ISREG(file.stat().st_mode):
        return "skipped", "The source is not a regular file."
    language = detect_language(relative)
    if options.language != "auto":
        allowed = {"python"} if options.language == "python" else {"c", "cpp", "c_header", "cpp_header"}
        if language not in allowed:
            return "skipped", "Source language is outside the requested scope."
    with file.open("rb") as handle:
        content = handle.read(MAX_SOURCE_BYTES + 1)
    if len(content) > MAX_SOURCE_BYTES:
        return "analysis_limit", "Source exceeds the file size budget."
    if language == "python":
        encoding, _ = tokenize.detect_encoding(io.BytesIO(content).readline)
    else:
        encoding = "utf-8-sig"
    source = content.decode(encoding).replace("\r\n", "\n").replace("\r", "\n")
    return "ready", source


class ReviewCache:
    """Versioned SQLite cache with transactional writes and one entry per file and policy."""

    def __init__(self, path: Path):
        self.db = sqlite3.connect(path)
        try:
            with self.db:
                self.db.execute("BEGIN IMMEDIATE")
                application = self.db.execute("PRAGMA application_id").fetchone()[0]
                if not application and not self.db.execute("SELECT name FROM sqlite_master").fetchone():
                    self.db.execute(f"PRAGMA application_id = {CACHE_APPLICATION_ID}")
                    self.db.execute("""CREATE TABLE file_scan (
                        scope TEXT, file TEXT, policy TEXT, content TEXT, result TEXT,
                        PRIMARY KEY (scope, file, policy)
                    )""")
                elif application != CACHE_APPLICATION_ID:
                    raise ValueError(f"Path does not identify a reviewer cache: {path}")
        except BaseException:
            self.db.close()
            raise

    def close(self) -> None:
        self.db.close()

    def scan(self, scope: str, file: str, source: str, options: ScanOptions) -> tuple[FileScan, bool]:
        key = (scope, file, options.identity())
        content = digest(source)
        row = self.db.execute(
            "SELECT result FROM file_scan WHERE scope = ? AND file = ? AND policy = ? AND content = ?",
            (*key, content),
        ).fetchone()
        if row:
            try:
                return FileScan.from_dict(json.loads(row[0])), True
            except (KeyError, TypeError, ValueError):
                pass
        result = scan_source(file, source, options)
        with self.db:
            self.db.execute("INSERT OR REPLACE INTO file_scan VALUES (?, ?, ?, ?, ?)",
                            (*key, content, json.dumps(result.to_dict(), ensure_ascii=True)))
        return result, False


def delta_row(finding: Finding) -> Delta:
    return Delta(finding.metadata["fingerprint"], finding.file_path, finding.rule_id)


def load_baseline(path: Path, scope: str, policy: str) -> dict:
    baseline = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(baseline, dict) or baseline.get("schema_version") != BASELINE_VERSION:
        raise ValueError("Unsupported review baseline format.")
    if baseline.get("target") != scope or baseline.get("policy") != policy:
        raise ValueError("Baseline target or scan policy differs from this review.")
    entries = baseline.get("entries")
    statuses = baseline.get("file_status")
    if (not isinstance(entries, list) or not isinstance(statuses, dict)
            or not isinstance(baseline.get("complete"), bool)):
        raise ValueError("Malformed review baseline.")
    if any(not isinstance(file, str) or not isinstance(status, str) for file, status in statuses.items()):
        raise ValueError("Malformed review baseline file statuses.")
    for row in entries:
        if (not isinstance(row, dict) or set(row) != {"fingerprint", "file", "rule_id"}
                or not all(isinstance(item, str) for item in row.values())
                or not re.fullmatch(r"[a-f0-9]{64}", row["fingerprint"])):
            raise ValueError("Malformed review baseline finding.")
        path_parts = PurePosixPath(row["file"])
        if (path_parts.is_absolute() or not path_parts.parts or ".." in path_parts.parts
                or ":" in row["file"] or "\\" in row["file"] or row["file"] not in statuses):
            raise ValueError("Malformed review baseline source path.")
    return baseline


def groups(rows):
    grouped = defaultdict(list)
    for row in rows:
        grouped[row.fingerprint].append(row)
    return grouped


def confirmed_absence(target: Path, file: str) -> bool:
    if target.is_file():
        return False
    item = target
    try:
        for part in PurePosixPath(file).parts:
            if part in IGNORED_DIRECTORIES or part.endswith(".egg-info"):
                return False
            item /= part
            if is_link(item):
                return False
    except FileNotFoundError:
        return True
    except OSError:
        return False
    return False


def compare_baseline(baseline, current, statuses, target, incomplete):
    previous = groups(Delta(**row) for row in baseline["entries"])
    current_groups = groups(delta_row(finding) for finding in current)
    for finding in current:
        key = finding.metadata["fingerprint"]
        if len(current_groups[key]) > 1 or len(previous.get(key, [])) > 1:
            state = "unverified"
        elif key in previous:
            state = "existing"
        else:
            state = "new" if baseline["complete"] else "unverified"
        finding.metadata["baseline_state"] = state

    changes = []
    for key, old_rows in previous.items():
        if key in current_groups:
            continue
        for old in old_rows:
            status = statuses.get(old.file)
            complete = status == "complete" or (status is None and confirmed_absence(target, old.file))
            state = "missing" if not incomplete and complete and len(old_rows) == 1 else "unverified"
            changes.append(dict(vars(old), state=state))
    return changes


def literal_suggestion(finding: Finding, original: str) -> Patch | None:
    """Replace a confirmed builtin eval of a simple, bounded literal with that literal."""
    if (finding.rule_id != "SEC101" or finding.line_number != finding.end_line
            or not finding.metadata.get("literal_template_eligible")):
        return None
    lines = original.split("\n")
    index = finding.line_number - 1
    start, end = finding.metadata["column"] - 1, finding.metadata["end_column"] - 1
    if not lines[index][:start].strip():
        return None
    try:
        call = ast.parse(lines[index][start:end], mode="eval").body
        if not isinstance(call, ast.Call) or len(call.args) != 1 or call.keywords:
            return None
        argument = call.args[0]
        if not isinstance(argument, ast.Constant) or not isinstance(argument.value, str):
            return None
        if len(argument.value) > 256:
            return None
        value = ast.parse(argument.value.strip(), mode="eval").body
        if not isinstance(value, ast.Constant) or type(value.value) not in (str, int, bool, type(None)):
            return None
    except (SyntaxError, ValueError, RecursionError):
        return None
    replacement = repr(value.value)
    # Retain parentheses when the surrounding expression could change literal parsing.
    line = lines[index]
    lines[index] = line[:start] + replacement + line[end:]
    try:
        ast.parse("\n".join(lines), filename=finding.file_path)
    except (SyntaxError, ValueError, RecursionError):
        lines[index] = line[:start] + "(" + replacement + ")" + line[end:]
    return Patch(finding.file_path, original, "\n".join(lines), "Replace literal evaluation with a constant.",
                 finding, finding.line_number, finding.end_line)


def check_suggestion(patch: Patch, before: FileScan, options: ScanOptions) -> dict:
    after = scan_source(patch.file_path, patch.patched_code, options)
    key = patch.finding.metadata["fingerprint"]
    original = groups(delta_row(item) for item in before.findings)
    current = groups(delta_row(item) for item in after.findings)
    new_high = [item.rule_id for item in after.findings
                if item.severity >= Severity.HIGH
                and len(current[item.metadata["fingerprint"]]) > len(original.get(item.metadata["fingerprint"], []))]
    if before.status != "complete" or after.status != "complete" or len(original[key]) != 1:
        state = "unverified"
    elif key in current:
        state = "existing"
    else:
        state = "missing"
    return {"state": state, "new_high_rules": sorted(set(new_high)),
            "scan_status": after.status, "passed": state == "missing" and not new_high}


def offline_review(target: Path, options: ScanOptions, *, minimum: Severity, maximum: int,
                   suggest: bool, cache_path: Path | None, baseline_path: Path | None):
    target = target.resolve()
    scope = str(target)
    policy = digest((options.identity(), minimum.value, maximum))
    started = perf_counter()
    baseline = load_baseline(baseline_path, scope, policy) if baseline_path else None
    files, discovery_errors = discover_sources(target)
    cache_context = nullcontext()
    if cache_path:
        if detect_language(cache_path.name) != "unknown" or cache_path.resolve() in files.values():
            raise ValueError("Cache path overlaps a scanned source file.")
        cache_context = closing(ReviewCache(cache_path))
    scans, sources, hits = {}, {}, 0
    with cache_context as cache:
        for file, path in files.items():
            try:
                status, content = source_status(path, file, options)
            except (OSError, UnicodeError, SyntaxError) as error:
                status, content = "read_error", str(error)
            if status != "ready":
                scans[file] = FileScan(status, diagnostics=[{"reason": content}])
                continue
            sources[file] = content
            if cache:
                scans[file], hit = cache.scan(scope, file, content, options)
                hits += hit
            else:
                scans[file] = scan_source(file, content, options)

    eligible = [finding for scan in scans.values() for finding in scan.findings if finding.severity >= minimum]
    suppressed = [finding for finding in eligible if "suppression" in finding.metadata]
    unsuppressed = [finding for finding in eligible if "suppression" not in finding.metadata]
    unsuppressed.sort(key=lambda item: (-SEVERITY_RANK[item.severity], item.file_path, item.line_number,
                                       item.metadata.get("column", 0), item.rule_id))
    truncated = len(unsuppressed) > maximum
    reported = unsuppressed[:maximum]
    status = {file: scan.status for file, scan in scans.items()}
    complete = not truncated and not discovery_errors and all(item == "complete" for item in status.values())
    changes = compare_baseline(baseline, reported + suppressed, status, target,
                               truncated or bool(discovery_errors)) if baseline else []

    report = ReviewReport(target_path=scope, findings=reported)
    report.suppressed_findings = suppressed
    report.baseline_changes = changes
    report.scan = {
        "engine_version": ENGINE_VERSION, "rule_version": RULE_VERSION, "mode": options.mode,
        "complete": complete, "truncated": truncated, "cache_hits": hits,
        "source_count": len(files), "duration_seconds": perf_counter() - started,
        "sources": list(options.configured_sources),
        "files": [{"file": file, "status": scan.status, "diagnostics": scan.diagnostics}
                  for file, scan in scans.items()],
        "discovery_errors": discovery_errors,
    }
    report.errors = [
        f"{file} ({scan.status}): {scan.diagnostics[0]['reason']}"
        for file, scan in scans.items() if scan.status in {"parse_error", "read_error", "analysis_limit", "unsupported"}
    ] + [row["reason"] for row in discovery_errors]
    if suggest:
        for finding in reported:
            patch = literal_suggestion(finding, sources[finding.file_path])
            if patch is not None and not patch.is_empty:
                check = check_suggestion(patch, scans[patch.file_path], options)
                report.patches.append(patch)
                report.static_rescans.append(check)
                report.test_results.append(RunResult(
                    check["passed"], f"fix_verify:{patch.file_path}:{finding.rule_id}",
                    f"Static rescan state {check['state']}. New high-risk rules: "
                    + (", ".join(check["new_high_rules"]) or "none detected"),
                ))
    report.summary = (
        f"Offline defensive review of {scope}\n"
        f"{len(reported)} findings, {len(suppressed)} suppressed, {len(files)} files.\n"
        f"Scan coverage: {'complete for selected rules' if complete else 'incomplete'}. "
        f"Tests: {report.sandbox_test_status}."
    )
    snapshot = {
        "schema_version": BASELINE_VERSION, "target": scope, "policy": policy,
        "complete": complete, "file_status": status,
        "entries": [vars(delta_row(item)) for item in reported + suppressed],
    }
    return report, snapshot
