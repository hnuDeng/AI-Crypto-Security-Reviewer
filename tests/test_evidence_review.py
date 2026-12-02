import json

from ai_crypto_reviewer.cli import main


def review(target, output, *options):
    main([str(target), "-o", str(output), "--evidence", *options])
    return json.loads((output / "review_report.json").read_text(encoding="utf-8"))


def write_source(directory, content, name="example.py"):
    directory.mkdir(exist_ok=True)
    source = directory / name
    source.write_text(content, encoding="utf-8")
    return source


def test_ast_resolves_aliases_and_ignores_comments_strings_and_shadowing(tmp_path):
    source = write_source(tmp_path, '''from builtins import eval as read_value
# eval("1")
description = 'eval("1")'
def local(read_value):
    read_value("1")
def shadow():
    eval("1")
    eval = local
def inspect_value():
    def nested():
        return read_value(
            "17"
        )
    return nested
''')
    findings = review(source, tmp_path / "reports", "--no-patch")["findings"]
    assert [(f["rule_id"], f["line"], f["end_line"], f["scope"]) for f in findings] == [
        ("SEC101", 11, 13, "inspect_value.nested"),
    ]


def test_flow_merges_branches_and_clears_overwritten_facts(tmp_path):
    source = write_source(tmp_path, '''import subprocess as process
def configuration(flag):
    value = input()
    if flag:
        value = "fixed"
    else:
        value = "prefix " + value
    enabled = True
    process.run(value, shell=enabled)
    value = "fixed"
    process.run(value, shell=enabled)
''')
    findings = review(source, tmp_path / "reports", "--no-patch")["findings"]
    assert [(f["rule_id"], f["line"], f["evidence"]["argument_status"]) for f in findings] == [
        ("SEC105", 9, "possible_input"),
        ("SEC105", 11, "constant"),
    ]
    assert findings[0]["evidence"]["sources"] == [{"name": "builtins.input", "line": 3}]


def test_known_safe_loader_and_crypto_argument_facts(tmp_path):
    source = write_source(tmp_path, '''import yaml as config
from cryptography.hazmat.primitives.asymmetric import rsa
from hashlib import new
loader = config.SafeLoader
config.load("color: blue", Loader=loader)
config.load("color: blue")
bits = 1024
rsa.generate_private_key(key_size=bits, public_exponent=65537)
new("m" + "d5")
''')
    findings = review(source, tmp_path / "reports", "--no-patch")["findings"]
    assert {(f["rule_id"], f["line"]) for f in findings} >= {
        ("SEC107", 6), ("CRYPTO-KEYSIZE", 8), ("SEC113", 9),
    }
    assert not any(f["line"] == 5 for f in findings)


def test_invalid_module_scope_is_a_parse_failure():
    from ai_crypto_reviewer.tools.review_engine import ScanOptions, scan_source
    assert scan_source('example.py', 'return 1\n', ScanOptions()).status == 'parse_error'


def test_loop_rebinding_marks_unresolved_call_partial():
    from ai_crypto_reviewer.tools.review_engine import ScanOptions, scan_source
    result = scan_source('example.py', """from math import sqrt as calculate
for point in (1, 4):
    estimate = calculate(point)
    calculate = float
""", ScanOptions())
    assert result.status == 'partial'
    assert any('calculate' in row['reason'] for row in result.diagnostics)


def test_baseline_stable_after_harmless_lines_and_parse_failure_unverified(tmp_path):
    project = tmp_path / "project"
    original = 'from builtins import eval as read_value\nvalue = read_value("17")\n'
    source = write_source(project, original)
    initial = review(project, tmp_path / "first", "--write-baseline", "--no-patch")
    baseline = tmp_path / "first" / "review_baseline.json"
    source.write_text("# Documentation\nmetadata = 1\n" + original, encoding="utf-8")
    following = review(project, tmp_path / "next", "--baseline", str(baseline), "--no-patch")
    assert following["findings"][0]["fingerprint"] == initial["findings"][0]["fingerprint"]
    assert following["findings"][0]["baseline_state"] == "existing"
    source.write_text("def invalid(\n", encoding="utf-8")
    failed = review(project, tmp_path / "failed", "--baseline", str(baseline), "--no-patch")
    assert failed["scan"]["files"][0]["status"] == "parse_error"
    assert failed["baseline_changes"][0]["state"] == "unverified"


def test_cache_suppressions_and_report_outputs(tmp_path):
    source = write_source(tmp_path, '''# reviewer: ignore SEC101 -- approved synthetic policy fixture
value = eval("17")
description = "# reviewer: ignore SEC101 -- <script>"
answer = eval("18")  # unrelated <script>
# reviewer: ignore SEC101
''')
    cache = tmp_path / "review_cache.sqlite"
    first = review(source, tmp_path / "first", "--no-patch", "--cache", str(cache))
    output = tmp_path / "next"
    second = review(source, output, "--no-patch", "--cache", str(cache), "--sarif", "--html")
    assert first["scan"]["cache_hits"] == 0
    assert second["scan"]["cache_hits"] == 1
    assert [f["line"] for f in second["findings"]] == [4]
    assert second["suppressed_findings"][0]["suppression"]["reason"] == "approved synthetic policy fixture"
    assert second["scan"]["files"][0]["diagnostics"]
    sarif = json.loads((output / "review_report.sarif").read_text(encoding="utf-8"))
    assert sarif["runs"][0]["results"][0]["partialFingerprints"]["reviewer/v1"]
    assert sarif["runs"][0]["results"][1]["suppressions"][0]["kind"] == "inSource"
    html = (output / "review_report.html").read_text(encoding="utf-8")
    assert "<script>" not in html and "&lt;script&gt;" in html
    changed = review(source, tmp_path / "changed", "--no-patch", "--cache", str(cache), "--mode", "ast")
    assert changed["scan"]["cache_hits"] == 0


def test_defensive_rescan_checks_patch_without_executing_target(tmp_path):
    source = write_source(tmp_path, '''raise RuntimeError("Source must never run")
result = eval("17")
''')
    report = review(source, tmp_path / "reports")
    assert source.read_text(encoding="utf-8").endswith('result = eval("17")\n')
    assert report["sandbox_test_status"] == "not_run"
    assert report["fix_verification_status"] == "passed"
    assert "+result = 17" in report["patches"][0]["diff"]
    assert report["patches"][0]["static_rescan"]["state"] == "missing"


def test_evaluation_compares_modes_in_separate_case_families(capsys):
    assert main(["--evaluate"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["mode"] == "synthetic_offline"
    assert {row["mode"] for row in report["comparisons"]} == {"regex", "ast", "ast-flow"}
    assert {row["split"] for row in report["comparisons"]} == {"development", "acceptance"}
    acceptance = next(row for row in report["comparisons"]
                      if row["mode"] == "ast-flow" and row["split"] == "acceptance")
    assert acceptance["summary"]["false_negatives"] == 0
    assert acceptance["summary"]["false_positives"] == 0


def test_late_module_shadow_is_not_bound_as_builtin(tmp_path):
    source = write_source(tmp_path, '''def inspect():
    return eval("17")
eval = inspect
''')
    report = review(source, tmp_path / "reports", "--no-patch")
    assert report["findings"] == []
    assert report["scan"]["files"][0]["status"] == "partial"


def test_branch_local_evidence_includes_assignment_lines(tmp_path):
    source = write_source(tmp_path, '''from settings import read as read_setting
def check(flag):
    source = read_setting()
    for item in flag:
        source = "prefix " + source
    alias = source
    return eval(alias)
''')
    report = review(source, tmp_path / "reports", "--source", "settings.read", "--no-patch")
    evidence = report["findings"][0]["evidence"]
    assert evidence["sources"] == [{"name": "settings.read", "line": 3}]
    assert {step["line"] for step in evidence["steps"]} == {3, 5, 6}


def test_truncated_scan_retains_highest_severity_and_does_not_resolve_previous(tmp_path):
    source = write_source(tmp_path, 'import hashlib\nhashlib.md5(b"blue")\n')
    review(source, tmp_path / "first", "--write-baseline", "--max-findings", "1", "--no-patch")
    source.write_text('import os\nos.system("sample")\neval("17")\n', encoding="utf-8")
    changed = review(source, tmp_path / "changed", "--baseline",
                     str(tmp_path / "first" / "review_baseline.json"), "--max-findings", "1", "--no-patch")
    assert changed["scan"]["truncated"] is True
    assert [f["rule_id"] for f in changed["findings"]] == ["SEC101"]
    assert changed["baseline_changes"][0]["state"] == "unverified"


def test_duplicate_fingerprints_are_unverified_after_one_duplicate_disappears(tmp_path):
    source = write_source(tmp_path, 'eval("17")\neval("17")\n')
    review(source, tmp_path / "first", "--write-baseline", "--no-patch")
    source.write_text('eval("17")\n', encoding="utf-8")
    changed = review(source, tmp_path / "changed", "--baseline",
                     str(tmp_path / "first" / "review_baseline.json"), "--no-patch")
    assert changed["findings"][0]["baseline_state"] == "unverified"
    assert changed["baseline_changes"] == []


def test_bare_eval_of_string_does_not_get_suggested_as_module_docstring(tmp_path):
    source = write_source(tmp_path, 'eval("\'configuration\'")\n')
    report = review(source, tmp_path / "reports")
    assert [f["rule_id"] for f in report["findings"]] == ["SEC101"]
    assert report["patches"] == []


def test_eval_inside_f_string_debug_expression_has_no_literal_template(tmp_path):
    source = write_source(tmp_path, """result = f"{eval('17')=}"\n""")
    report = review(source, tmp_path / "reports")
    assert [f["rule_id"] for f in report["findings"]] == ["SEC101"]
    assert report["patches"] == []


def test_conditional_callable_alias_marks_unresolved_binding(tmp_path):
    source = write_source(tmp_path, '''from builtins import eval as read_value
def report(flag, helper):
    reader = read_value
    flag and (reader := helper)
    return reader("17")
''')
    report = review(source, tmp_path / "reports", "--no-patch")
    assert report["findings"] == []
    assert report["scan"]["files"][0]["status"] == "partial"


def test_export_repeat_uses_a_readable_next_version(tmp_path):
    source = write_source(tmp_path, 'value = eval("17")\n')
    output = tmp_path / "reports"
    review(source, output, "--no-patch")
    source.write_text('value = 17\n', encoding="utf-8")
    prior = (output / "review_report.json").read_bytes()
    main([str(source), "-o", str(output), "--evidence", "--no-patch"])
    assert (output / "review_report.json").read_bytes() == prior
    assert json.loads((output / "review_report_v2.json").read_text(encoding="utf-8"))["findings"] == []


def test_unknown_shell_setting_keeps_previous_findings_unverified(tmp_path):
    source = write_source(tmp_path, 'import subprocess\nsubprocess.run(["sample"], shell=True)\n')
    review(source, tmp_path / "first", "--write-baseline", "--no-patch")
    source.write_text('import subprocess\nsubprocess.run(["sample"], shell=read_setting())\n',
                      encoding="utf-8")
    report = review(source, tmp_path / "next", "--baseline",
                    str(tmp_path / "first" / "review_baseline.json"), "--no-patch")
    assert report["scan"]["files"][0]["status"] == "partial"
    assert report["baseline_changes"][0]["state"] == "unverified"


def test_legacy_cli_truncation_prioritizes_critical_findings(tmp_path):
    source = write_source(tmp_path, 'import subprocess\nsubprocess.run(["sample"], shell=True)\neval("17")\n')
    output = tmp_path / "legacy"
    main([str(source), "-o", str(output), "--max-findings", "1", "--no-patch",
          "--no-test", "--no-flake8", "--no-bandit", "--no-cppcheck"])
    data = json.loads((output / "review_report.json").read_text(encoding="utf-8"))
    assert [f["rule_id"] for f in data["findings"]] == ["SEC101"]
