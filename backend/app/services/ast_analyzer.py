"""Python AST-based static security and code-quality analysis.

SAFETY: This module ONLY parses source text using Python's standard ``ast`` module.
It NEVER executes, compiles to bytecode for execution, or imports untrusted code.
"""

from __future__ import annotations

import ast
import textwrap
from typing import Any

from backend.app.services.rule_registry import (
    build_finding,
    deduplicate_findings,
    is_rule_suppressed,
    is_test_file,
    prioritize_findings,
    summarize_findings,
)


def _get_call_name(node: ast.Call, aliases: dict[str, str]) -> str:
    """Resolve a call expression to its dotted canonical name using tracked import aliases."""
    func = node.func
    if isinstance(func, ast.Name):
        return aliases.get(func.id, func.id)
    if isinstance(func, ast.Attribute):
        parts: list[str] = [func.attr]
        cur: ast.AST = func.value
        while isinstance(cur, ast.Attribute):
            parts.append(cur.attr)
            cur = cur.value
        if isinstance(cur, ast.Name):
            root = aliases.get(cur.id, cur.id)
            parts.append(root)
            return ".".join(reversed(parts))
    return ""


def _collect_import_aliases(tree: ast.AST) -> dict[str, str]:
    """Map local names to canonical module/symbol names from import statements."""
    aliases: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                local = alias.asname or alias.name
                aliases[local] = alias.name
        elif isinstance(node, ast.ImportFrom) and node.module:
            for alias in node.names:
                local = alias.asname or alias.name
                aliases[local] = f"{node.module}.{alias.name}"
    return aliases


def _line_text(lines: list[str], lineno: int) -> str:
    if 1 <= lineno <= len(lines):
        return lines[lineno - 1]
    return ""


def _is_dynamic_sql_arg(arg: ast.AST) -> bool:
    """Return True if an SQL argument is constructed via f-string, %, +, or .format()."""
    if isinstance(arg, ast.JoinedStr):
        return True
    if isinstance(arg, ast.BinOp) and isinstance(arg.op, (ast.Mod, ast.Add)):
        return True
    if (
        isinstance(arg, ast.Call)
        and isinstance(arg.func, ast.Attribute)
        and arg.func.attr == "format"
    ):
        return True
    return False


def _has_keyword_bool(call: ast.Call, name: str, expected: bool) -> bool:
    for kw in call.keywords:
        if kw.arg == name and isinstance(kw.value, ast.Constant) and kw.value.value is expected:
            return True
    return False


def _is_safe_yaml_loader(call: ast.Call, aliases: dict[str, str]) -> bool:
    for kw in call.keywords:
        if kw.arg == "Loader":
            loader_name = ""
            if isinstance(kw.value, ast.Attribute):
                loader_name = kw.value.attr
            elif isinstance(kw.value, ast.Name):
                loader_name = aliases.get(kw.value.id, kw.value.id)
            if any(safe in loader_name for safe in ("SafeLoader", "CSafeLoader", "BaseLoader")):
                return True
    return False


def _is_empty_handler_body(body: list[ast.stmt]) -> bool:
    if len(body) != 1:
        return False
    stmt = body[0]
    if isinstance(stmt, ast.Pass):
        return True
    if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant) and stmt.value.value is Ellipsis:
        return True
    return False


def _safe_parse_python(source: str) -> tuple[ast.Module | None, str]:
    """Safely parse Python source text into an AST without executing it."""
    if not source or not source.strip():
        return None, "empty"
    try:
        return ast.parse(source), "ok"
    except SyntaxError:
        try:
            dedented = textwrap.dedent(source)
            return ast.parse(dedented), "ok_dedented"
        except SyntaxError:
            return None, "syntax_error"


def analyze_python_ast(
    filename: str,
    source: str,
    *,
    line_offset: int = 0,
    include_suppressed: bool = False,
) -> dict[str, Any]:
    """
    Analyze Python source code with AST visitors.

    Returns a dictionary containing parse status and prioritized findings.
    Never executes untrusted code.
    """
    if not filename.lower().endswith(".py"):
        return {
            "filename": filename,
            "parse_status": "skipped_non_python",
            "findings": [],
        }

    tree, parse_status = _safe_parse_python(source)
    if tree is None:
        return {
            "filename": filename,
            "parse_status": parse_status,
            "findings": [],
        }

    lines = source.splitlines()
    aliases = _collect_import_aliases(tree)
    test_file = is_test_file(filename)
    findings: list[dict[str, Any]] = []

    def add_finding(
        *,
        rule_id: str,
        severity: str,
        title: str,
        message: str,
        recommendation: str,
        node: ast.AST,
        cwe_id: str,
        cwe_name: str,
        owasp_category: str | None = None,
        confidence: str = "high",
        category: str = "security",
    ) -> None:
        raw_lineno = int(getattr(node, "lineno", 1))
        text = _line_text(lines, raw_lineno)
        actual_lineno = raw_lineno + line_offset
        suppressed = is_rule_suppressed(text, rule_id)
        if suppressed and not include_suppressed:
            return
        findings.append(
            build_finding(
                rule_id=rule_id,
                severity=severity,
                title=title,
                message=message,
                recommendation=recommendation,
                filename=filename,
                line_number=actual_lineno,
                line=text or rule_id,
                category=category,
                cwe_id=cwe_id,
                cwe_name=cwe_name,
                owasp_category=owasp_category,
                confidence=confidence,
                source="ast_analyzer",
                suppressed=suppressed,
            )
        )

    for node in ast.walk(tree):
        # Calls
        if isinstance(node, ast.Call):
            call_name = _get_call_name(node, aliases)
            short_attr = node.func.attr if isinstance(node.func, ast.Attribute) else ""

            # AST001: Dangerous dynamic code execution (eval/exec/__import__)
            if call_name in {"eval", "exec", "builtins.eval", "builtins.exec", "__import__", "builtins.__import__"}:
                add_finding(
                    rule_id="AST001",
                    severity="High",
                    title=f"AST: Dynamic execution via {call_name}()",
                    message=f"Direct or aliased call to {call_name}() can execute arbitrary code.",
                    recommendation="Replace dynamic execution with ast.literal_eval(), explicit dispatch, or importlib with allowlisting.",
                    node=node,
                    cwe_id="CWE-94",
                    cwe_name="Improper Control of Generation of Code ('Code Injection')",
                    owasp_category="A03:2021-Injection",
                )

            # AST002: Command injection via shell=True or os.system / os.popen
            elif call_name in {"os.system", "os.popen"} or (
                call_name.startswith("subprocess.") and _has_keyword_bool(node, "shell", True)
            ):
                add_finding(
                    rule_id="AST002",
                    severity="High",
                    title=f"AST: Unsafe shell command execution ({call_name})",
                    message=f"Calling {call_name} invokes a system shell or passes commands unsafely.",
                    recommendation="Use subprocess.run([...], shell=False) with an explicit argument list.",
                    node=node,
                    cwe_id="CWE-78",
                    cwe_name="Improper Neutralization of Special Elements used in an OS Command",
                    owasp_category="A03:2021-Injection",
                )

            # AST003: Insecure deserialization (pickle, marshal, unsafe yaml.load)
            elif call_name in {"pickle.load", "pickle.loads", "marshal.load", "marshal.loads", "shelve.open"} or (
                call_name == "yaml.load" and not _is_safe_yaml_loader(node, aliases)
            ):
                add_finding(
                    rule_id="AST003",
                    severity="High",
                    title=f"AST: Unsafe deserialization ({call_name})",
                    message=f"{call_name}() may execute arbitrary code when processing untrusted data.",
                    recommendation="Use JSON or yaml.safe_load() / SafeLoader for untrusted inputs.",
                    node=node,
                    cwe_id="CWE-502",
                    cwe_name="Deserialization of Untrusted Data",
                    owasp_category="A08:2021-Software and Data Integrity Failures",
                )

            # AST004: SQL injection via dynamic query construction in execute/executemany
            elif short_attr in {"execute", "executemany"} and node.args and _is_dynamic_sql_arg(node.args[0]):
                add_finding(
                    rule_id="AST004",
                    severity="High",
                    title="AST: Dynamic SQL query construction",
                    message="SQL statement passed to execute() is built dynamically with formatting or concatenation.",
                    recommendation="Pass a static parameterized query template and bind parameters as the second argument.",
                    node=node,
                    cwe_id="CWE-89",
                    cwe_name="Improper Neutralization of Special Elements used in an SQL Command",
                    owasp_category="A03:2021-Injection",
                )

            # AST007: TLS verification disabled in requests/httpx (including multiline calls)
            elif call_name.startswith(("requests.", "httpx.")) and _has_keyword_bool(node, "verify", False):
                add_finding(
                    rule_id="AST007",
                    severity="High",
                    title=f"AST: Disabled TLS verification in {call_name}",
                    message="Setting verify=False disables certificate validation and permits MITM attacks.",
                    recommendation="Remove verify=False or supply a valid CA certificate bundle.",
                    node=node,
                    cwe_id="CWE-295",
                    cwe_name="Improper Certificate Validation",
                    owasp_category="A02:2021-Cryptographic Failures",
                )

        # AST005: Mutable default arguments
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            all_defaults = list(node.args.defaults) + [
                d for d in node.args.kw_defaults if d is not None
            ]
            for default in all_defaults:
                is_mutable_lit = isinstance(default, (ast.List, ast.Dict, ast.Set))
                is_mutable_call = (
                    isinstance(default, ast.Call)
                    and isinstance(default.func, ast.Name)
                    and default.func.id in {"list", "dict", "set"}
                    and not default.args
                    and not default.keywords
                )
                if is_mutable_lit or is_mutable_call:
                    add_finding(
                        rule_id="AST005",
                        severity="Medium",
                        title=f"AST: Mutable default argument in '{node.name}'",
                        message="Mutable default values are evaluated once at definition time and shared across invocations.",
                        recommendation="Use None as the default value and construct the container inside the function body.",
                        node=default,
                        cwe_id="CWE-670",
                        cwe_name="Always-Incorrect Control Flow Implementation",
                        confidence="high",
                        category="quality",
                    )

        # AST006: Empty bare or broad except handler
        elif isinstance(node, ast.ExceptHandler):
            is_broad = node.type is None or (
                isinstance(node.type, ast.Name) and node.type.id in {"Exception", "BaseException"}
            )
            if is_broad and _is_empty_handler_body(node.body):
                add_finding(
                    rule_id="AST006",
                    severity="Medium",
                    title="AST: Broad empty exception handler",
                    message="Broadly catching and silently ignoring exceptions masks bugs and security failures.",
                    recommendation="Catch specific exceptions, log actionable context, or re-raise.",
                    node=node,
                    cwe_id="CWE-396",
                    cwe_name="Declaration of Catch for Generic Exception",
                    owasp_category="A09:2021-Security Logging and Monitoring Failures",
                    confidence="high",
                    category="quality",
                )

        # AST008: assert statement in non-test production code
        elif isinstance(node, ast.Assert) and not test_file:
            add_finding(
                rule_id="AST008",
                severity="Low",
                title="AST: Use of assert in production code",
                message="assert statements are removed when Python runs with optimization (-O) and must not enforce validation or security checks.",
                recommendation="Raise an explicit ValueError, PermissionError, or HTTPException instead of using assert.",
                node=node,
                cwe_id="CWE-617",
                cwe_name="Reachable Assertion",
                confidence="medium",
                category="quality",
            )

    return {
        "filename": filename,
        "parse_status": parse_status,
        "findings": prioritize_findings(deduplicate_findings(findings)),
    }


def analyze_files_ast(analyzed_files: list[dict[str, Any]]) -> dict[str, Any]:
    """Run AST analysis across files that provide full source or reconstructible Python patches."""
    all_findings: list[dict[str, Any]] = []
    file_statuses: list[dict[str, str]] = []

    for file_data in analyzed_files:
        filename = file_data.get("filename") or "unknown"
        if not filename.lower().endswith(".py"):
            continue

        # Prefer full source code when available (e.g. direct scan endpoint or fetched file)
        full_source = file_data.get("source_code")
        line_offset = 0
        if isinstance(full_source, str) and full_source.strip():
            source = full_source
        else:
            details = file_data.get("added_line_details", [])
            if not details:
                continue
            source = "\n".join(d.get("content", "") for d in details if isinstance(d, dict))
            first_ln = next(
                (d.get("line_number") for d in details if isinstance(d, dict) and isinstance(d.get("line_number"), int)),
                1,
            )
            line_offset = max(0, first_ln - 1)

        result = analyze_python_ast(filename, source, line_offset=line_offset)
        file_statuses.append({"filename": filename, "parse_status": result["parse_status"]})
        all_findings.extend(result["findings"])

    summary = summarize_findings(prioritize_findings(deduplicate_findings(all_findings)))
    summary["files_analyzed"] = file_statuses
    return summary
