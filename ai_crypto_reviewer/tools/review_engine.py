"""Shared initial-scan and rescan engine for offline policy evidence."""

from __future__ import annotations

import ast
import hashlib
import io
import json
import re
import tokenize
from dataclasses import asdict, dataclass, field
from pathlib import Path

from ai_crypto_reviewer.tools.code_parser import detect_language
from ai_crypto_reviewer.tools.python_facts import Fact, PythonFacts, UNKNOWN
from ai_crypto_reviewer.tools.static_analyzer import CppAnalyzer, PythonAnalyzer
from ai_crypto_reviewer.types import Finding, Severity

ENGINE_VERSION = "5"
RULE_VERSION = "1"
MAX_SOURCE_BYTES = 1_000_000
MAX_AST_NODES = 30_000
SEVERITY_RANK = {severity: 4 - position for position, severity in enumerate(Severity)}

CALL_RULES = {
    "builtins.eval": "SEC101",
    "builtins.exec": "SEC102",
    "builtins.__import__": "SEC103",
    "os.system": "SEC104",
    "pickle.load": "SEC106",
    "pickle.loads": "SEC106",
    "tempfile.mktemp": "SEC108",
    "hashlib.md5": "SEC113",
    "hashlib.sha1": "SEC114",
    "marshal.load": "SEC125",
    "marshal.loads": "SEC125",
    "shelve.open": "SEC126",
}
SHELL_FUNCTIONS = {"run", "call", "Popen", "check_call", "check_output"}
PRNG_FUNCTIONS = {"random", "randint", "randrange", "choice", "choices", "getrandbits", "shuffle"}
SAFE_YAML_LOADERS = {"yaml.SafeLoader", "yaml.CSafeLoader", "yaml.loader.SafeLoader"}
RSA_FUNCTIONS = {
    "Crypto.PublicKey.RSA.generate": ("bits", 0),
    "Cryptodome.PublicKey.RSA.generate": ("bits", 0),
    "cryptography.hazmat.primitives.asymmetric.rsa.generate_private_key": ("key_size", 1),
    "rsa.newkeys": ("nbits", 0),
}
PYTHON_HEURISTICS = {"SEC117", "SEC119", "SEC124", "SEC129"}
KNOWN_RULES = (frozenset(rule[1] for rule in PythonAnalyzer.SECURITY_PATTERNS)
               | frozenset(rule[1] for rule in CppAnalyzer.SECURITY_PATTERNS)
               | {"CRYPTO-KEYSIZE", "CCRYPTO001", "CCRYPTO002"})
LEGACY_DESCRIPTORS = {rule[1]: rule[2:] for rule in PythonAnalyzer.SECURITY_PATTERNS}


@dataclass(frozen=True)
class ScanOptions:
    mode: str = "ast-flow"
    configured_sources: tuple[str, ...] = ()
    language: str = "auto"
    check_weak_algorithms: bool = True
    check_key_sizes: bool = True
    check_random_sources: bool = True

    def identity(self) -> str:
        return digest((ENGINE_VERSION, RULE_VERSION, asdict(self)))


@dataclass
class FileScan:
    status: str
    findings: list[Finding] = field(default_factory=list)
    diagnostics: list[dict] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "status": self.status,
            "diagnostics": self.diagnostics,
            "findings": [dict(asdict(finding), severity=finding.severity.value) for finding in self.findings],
        }

    @classmethod
    def from_dict(cls, data: dict) -> FileScan:
        findings = [Finding(**dict(row, severity=Severity(row["severity"]))) for row in data["findings"]]
        return cls(data["status"], findings, data["diagnostics"])


def digest(value: object) -> str:
    data = json.dumps(value, sort_keys=True, ensure_ascii=True).encode("ascii")
    return hashlib.sha256(data).hexdigest()


def first_argument(arguments: list[Fact], keywords: dict[str | None, Fact], name: str, index: int = 0) -> Fact:
    return keywords.get(name, arguments[index] if len(arguments) > index else UNKNOWN)


def call_rule(target: str, arguments: list[Fact], keywords: dict[str | None, Fact],
              options: ScanOptions) -> tuple[str, Fact] | None:
    argument = first_argument(arguments, keywords, "data")
    if target in CALL_RULES:
        rule_id = CALL_RULES[target]
        if rule_id in {"SEC113", "SEC114"} and (
            not options.check_weak_algorithms or keywords.get("usedforsecurity", UNKNOWN).value is False
        ):
            return None
        return rule_id, argument

    module, _, function = target.rpartition(".")
    if module == "subprocess" and function in SHELL_FUNCTIONS:
        shell = keywords.get("shell", UNKNOWN)
        if shell.constant and bool(shell.value):
            return "SEC130" if function == "call" else "SEC105", first_argument(arguments, keywords, "args")
    elif target == "yaml.load":
        loader = first_argument(arguments, keywords, "Loader", 1)
        if loader.qualified not in SAFE_YAML_LOADERS:
            return "SEC107", first_argument(arguments, keywords, "stream")
    elif target == "hashlib.new" and options.check_weak_algorithms:
        name = first_argument(arguments, keywords, "name")
        if isinstance(name.value, str) and keywords.get("usedforsecurity", UNKNOWN).value is not False:
            rule_id = {"md5": "SEC113", "sha1": "SEC114"}.get(name.value.lower())
            if rule_id:
                return rule_id, name
    elif target in RSA_FUNCTIONS and options.check_key_sizes:
        name, index = RSA_FUNCTIONS[target]
        bits = first_argument(arguments, keywords, name, index)
        if type(bits.value) is int and 0 < bits.value < 2048:
            return "CRYPTO-KEYSIZE", bits
    elif module == "random" and function in PRNG_FUNCTIONS and options.check_random_sources:
        return "SEC115", argument
    return None


def uncertain_parameter(target: str, arguments: list[Fact], keywords: dict[str | None, Fact],
                        options: ScanOptions) -> str | None:
    module, _, function = target.rpartition(".")
    if module == "subprocess" and function in SHELL_FUNCTIONS:
        shell = keywords.get("shell")
        if (shell is not None and not shell.constant) or (shell is None and None in keywords):
            return "shell setting"
    elif target in RSA_FUNCTIONS and options.check_key_sizes:
        name, index = RSA_FUNCTIONS[target]
        if type(first_argument(arguments, keywords, name, index).value) is not int:
            return "RSA key size"
    elif target == "hashlib.new" and options.check_weak_algorithms:
        if not isinstance(first_argument(arguments, keywords, "name").value, str):
            return "hash algorithm"
    return None


def context_key(statement: ast.stmt) -> str:
    if isinstance(statement, ast.Assign):
        return str([ast.dump(target, include_attributes=False) for target in statement.targets])
    if isinstance(statement, (ast.AnnAssign, ast.AugAssign)):
        return ast.dump(statement.target, include_attributes=False)
    return type(statement).__name__


def column(source_line: str, byte_offset: int) -> int:
    return len(source_line.encode("utf-8")[:byte_offset].decode("utf-8")) + 1


def call_finding(file: str, source_lines: list[str], node: ast.Call, scope: str,
                 statement: ast.stmt, target: str, rule_id: str, argument: Fact, mode: str) -> Finding:
    if rule_id == "CRYPTO-KEYSIZE":
        severity = Severity.CRITICAL if argument.value < 1024 else Severity.HIGH
        message = f"RSA key size is {argument.value} bits. Use at least 2048 bits."
        category = "weak_key_size"
        recommendation = "Choose an RSA key size of at least 2048 bits."
    else:
        severity, message, category = LEGACY_DESCRIPTORS[rule_id]
        recommendation = PythonAnalyzer._get_recommendation(rule_id)

    start = column(source_lines[node.lineno - 1], node.col_offset)
    end = column(source_lines[node.end_lineno - 1], node.end_col_offset)
    normalized = ast.dump(node, include_attributes=False)
    fingerprint = digest((file, scope, rule_id, target, normalized, context_key(statement)))
    evidence = {
        "sink": target,
        "argument_status": argument.status if mode == "ast-flow" else "unknown",
        "sources": [asdict(origin) for origin in argument.sources] if mode == "ast-flow" else [],
        "steps": [asdict(step) for step in argument.steps] if mode == "ast-flow" else [],
    }
    template = (rule_id == "SEC101" and isinstance(statement, (ast.Assign, ast.AnnAssign, ast.Return))
                and statement.value is node)
    return Finding(
        rule_id, severity, message, file, node.lineno, node.end_lineno, category, "review_engine",
        "\n".join(source_lines[node.lineno - 1:node.end_lineno]), recommendation,
        metadata={
            "column": start, "end_column": end, "scope": scope, "fingerprint": fingerprint,
            "capability": mode, "rule_version": RULE_VERSION, "evidence": evidence,
            "literal_template_eligible": template,
        },
    )


def heuristic_findings(file: str, source: str, language: str, selected: set[str] | None = None) -> list[Finding]:
    lines = source.split("\n")
    if selected is None:
        analyzer = PythonAnalyzer() if language == "python" else CppAnalyzer()
        findings = analyzer.analyze(file, source) if source.strip() else []
    else:
        findings = []
        for pattern, rule_id, severity, message, category in PythonAnalyzer.SECURITY_PATTERNS:
            if rule_id not in selected:
                continue
            for match in re.finditer(pattern, source):
                line = source.count("\n", 0, match.start()) + 1
                findings.append(Finding(rule_id, severity, message, file, line, category=category,
                                        tool="python_analyzer", recommendation=PythonAnalyzer._get_recommendation(rule_id)))
    for finding in findings:
        line = lines[finding.line_number - 1].strip()
        finding.metadata.update({
            "fingerprint": digest((file, finding.rule_id, line)),
            "scope": "<unknown>",
            "capability": "heuristic",
            "rule_version": RULE_VERSION,
            "evidence": {"sink": None, "argument_status": "unknown", "sources": [], "steps": []},
        })
    return findings


DIRECTIVE = re.compile(r"^#\s*reviewer:\s*ignore\s+([\w-]+)\s+--\s+(\S.*)$")


def python_comments(source: str) -> tuple[str, list[tokenize.TokenInfo]]:
    comments = []
    source_lines = [list(line) for line in source.split("\n")]
    ignored = {tokenize.STRING, tokenize.COMMENT, getattr(tokenize, "FSTRING_MIDDLE", -1)}
    for token in tokenize.generate_tokens(io.StringIO(source).readline):
        if token.type == tokenize.COMMENT:
            comments.append(token)
        if token.type not in ignored:
            continue
        for line in range(token.start[0], token.end[0] + 1):
            text = source_lines[line - 1]
            start = token.start[1] if line == token.start[0] else 0
            end = token.end[1] if line == token.end[0] else len(text)
            text[start:end] = [" "] * (end - start)
    return "\n".join("".join(line) for line in source_lines), comments


def apply_suppressions(scan: FileScan, comments: list[tokenize.TokenInfo]) -> None:
    for comment in comments:
        if not re.match(r"^#\s*reviewer:", comment.string):
            continue
        line, start = comment.start
        match = DIRECTIVE.fullmatch(comment.string.strip())
        if not match or match[1] not in KNOWN_RULES:
            scan.diagnostics.append({"line": line, "kind": "invalid_suppression",
                                     "reason": "Use reviewer: ignore RULE -- reason with a known rule."})
            continue

        standalone = not comment.line[:start].strip()
        matches = [
            finding for finding in scan.findings
            if match[1] == finding.rule_id and
            (finding.line_number == line + 1 if standalone else
             finding.line_number <= line <= (finding.end_line or finding.line_number))
        ]
        if len(matches) != 1 or "suppression" in matches[0].metadata:
            scan.diagnostics.append({"line": line, "kind": "unused_suppression",
                                     "reason": "Directive must match exactly one unsuppressed occurrence."})
        else:
            matches[0].metadata["suppression"] = {"line": line, "reason": match[2]}


def scan_source(file: str, source: str, options: ScanOptions) -> FileScan:
    """Inspect text only. Diagnostics distinguish incomplete coverage from empty results."""
    language = detect_language(file)
    if len(source.encode("utf-8")) > MAX_SOURCE_BYTES:
        return FileScan("analysis_limit", diagnostics=[{"reason": "Source exceeds the file size budget."}])
    if language in {"c", "cpp", "c_header", "cpp_header"}:
        return FileScan("complete", heuristic_findings(file, source, language))
    if language != "python":
        return FileScan("unsupported", diagnostics=[{"reason": "This source type has no offline adapter."}])
    try:
        tree = ast.parse(source, filename=file)
        if sum(1 for _ in ast.walk(tree)) > MAX_AST_NODES:
            return FileScan("analysis_limit", diagnostics=[{"reason": "Python syntax exceeds the node budget."}])
        compile(tree, file, "exec", dont_inherit=True)
        masked, comments = python_comments(source)
        if options.mode == "regex":
            scan = FileScan("complete", heuristic_findings(file, source, language))
        else:
            source_lines = source.split("\n")
            scan = FileScan("complete")

            def visit(node, scope, statement, target, arguments, keywords):
                if target.qualified:
                    match = call_rule(target.qualified, arguments, keywords, options)
                    if match:
                        scan.findings.append(call_finding(file, source_lines, node, scope, statement,
                                                          target.qualified, *match, options.mode))
                    elif parameter := uncertain_parameter(target.qualified, arguments, keywords, options):
                        scan.diagnostics.append({
                            "line": node.lineno, "kind": "analysis_limit",
                            "reason": f"Static analysis could not determine the {parameter} for {target.qualified}.",
                        })

            facts = PythonFacts(tree, visit, flow=options.mode == "ast-flow",
                                configured_sources=set(options.configured_sources))
            scan.diagnostics.extend(facts.diagnostics)
            if scan.diagnostics:
                scan.status = "partial"
            scan.findings.extend(heuristic_findings(file, masked, language, PYTHON_HEURISTICS))
        apply_suppressions(scan, comments)
        scan.findings.sort(key=lambda finding: (finding.line_number, finding.metadata.get("column", 0), finding.rule_id))
        return scan
    except (SyntaxError, tokenize.TokenError, ValueError) as error:
        return FileScan("parse_error", diagnostics=[{"line": getattr(error, "lineno", None),
                                                     "reason": getattr(error, "msg", str(error))}])
    except RecursionError:
        return FileScan("analysis_limit", diagnostics=[{"reason": "Python syntax exceeds the nesting budget."}])
