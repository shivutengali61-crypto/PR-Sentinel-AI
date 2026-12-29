"""Lightweight intraprocedural Python taint analyzer.

Tracks untrusted input sources through variable assignments, string interpolation,
formatting, concatenation, and containers to security-sensitive sinks, clearing
taint when values pass through recognized sanitizers.

SAFETY: Uses only ``ast.parse()`` — never executes analyzed code.
"""

from __future__ import annotations

import ast
import re
import textwrap
from dataclasses import dataclass
from typing import Any

from backend.app.services.rule_registry import (
    build_finding,
    deduplicate_findings,
    is_rule_suppressed,
    prioritize_findings,
    summarize_findings,
)

TAINTED_PARAM_PATTERN = re.compile(
    r"(?i)^(?:user_.*|req(?:uest)?|input.*|query.*|param.*|payload|body|form|"
    r"raw_.*|cmd|command|shell_cmd|filename|file_path|filepath|url|target_url|"
    r"untrusted.*|external.*|header.*|cookie.*|sql)$"
)

TAINT_SOURCE_CALLS = {
    "input",
    "builtins.input",
    "os.getenv",
    "os.environ.get",
    "request.args.get",
    "request.form.get",
    "request.headers.get",
    "request.cookies.get",
    "request.get_json",
    "request.query_params.get",
    "flask.request.args.get",
    "flask.request.form.get",
}

TAINT_SOURCE_ATTRIBUTES = {
    "request.args",
    "request.form",
    "request.json",
    "request.data",
    "request.values",
    "request.headers",
    "request.query_params",
    "request.path_params",
    "sys.argv",
}

SANITIZER_CALLS = {
    "int",
    "float",
    "bool",
    "uuid.UUID",
    "shlex.quote",
    "html.escape",
    "markupsafe.escape",
    "os.path.basename",
    "urllib.parse.quote",
    "urllib.parse.quote_plus",
    "re.escape",
    "bleach.clean",
}


@dataclass(frozen=True)
class SinkSpec:
    rule_id: str
    severity: str
    title: str
    cwe_id: str
    cwe_name: str
    owasp_category: str
    recommendation: str


SQL_SINK = SinkSpec(
    rule_id="TAINT001",
    severity="Critical",
    title="Tainted data flows into SQL query",
    cwe_id="CWE-89",
    cwe_name="Improper Neutralization of Special Elements used in an SQL Command",
    owasp_category="A03:2021-Injection",
    recommendation="Use parameterized SQL queries instead of passing tainted strings to execute().",
)

CMD_SINK = SinkSpec(
    rule_id="TAINT002",
    severity="Critical",
    title="Tainted data flows into OS command execution",
    cwe_id="CWE-78",
    cwe_name="Improper Neutralization of Special Elements used in an OS Command",
    owasp_category="A03:2021-Injection",
    recommendation="Avoid shell execution; pass an explicit argument list with shell=False and validate or quote inputs.",
)

EVAL_SINK = SinkSpec(
    rule_id="TAINT003",
    severity="Critical",
    title="Tainted data flows into dynamic code execution",
    cwe_id="CWE-94",
    cwe_name="Improper Control of Generation of Code ('Code Injection')",
    owasp_category="A03:2021-Injection",
    recommendation="Never pass untrusted input to eval(), exec(), or compile(). Use safe parsers like ast.literal_eval() or JSON.",
)

PATH_SINK = SinkSpec(
    rule_id="TAINT004",
    severity="High",
    title="Tainted data flows into filesystem path operation",
    cwe_id="CWE-22",
    cwe_name="Improper Limitation of a Pathname to a Restricted Directory",
    owasp_category="A01:2021-Broken Access Control",
    recommendation="Resolve paths and confirm they stay inside an allowed base directory (or strip directory components via basename).",
)

SSRF_SINK = SinkSpec(
    rule_id="TAINT005",
    severity="High",
    title="Tainted data flows into outbound HTTP request",
    cwe_id="CWE-918",
    cwe_name="Server-Side Request Forgery (SSRF)",
    owasp_category="A10:2021-Server-Side Request Forgery",
    recommendation="Validate URL schemes and hosts against an allowlist and block private/loopback/link-local IP ranges.",
)


@dataclass(frozen=True)
class TaintInfo:
    source_name: str
    source_line: int
    trace: tuple[str, ...]


def _resolve_expr_name(node: ast.AST, aliases: dict[str, str]) -> str:
    if isinstance(node, ast.Name):
        return aliases.get(node.id, node.id)
    if isinstance(node, ast.Attribute):
        parts = [node.attr]
        cur: ast.AST = node.value
        while isinstance(cur, ast.Attribute):
            parts.append(cur.attr)
            cur = cur.value
        if isinstance(cur, ast.Name):
            parts.append(aliases.get(cur.id, cur.id))
            return ".".join(reversed(parts))
    return ""


def _collect_aliases(tree: ast.AST) -> dict[str, str]:
    aliases: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                aliases[alias.asname or alias.name] = alias.name
        elif isinstance(node, ast.ImportFrom) and node.module:
            for alias in node.names:
                aliases[alias.asname or alias.name] = f"{node.module}.{alias.name}"
    return aliases


def _classify_sink(call: ast.Call, aliases: dict[str, str]) -> tuple[SinkSpec, ast.AST] | None:
    name = _resolve_expr_name(call.func, aliases)
    attr = call.func.attr if isinstance(call.func, ast.Attribute) else ""

    if not call.args:
        return None

    # SQL sinks
    if attr in {"execute", "executemany"}:
        return SQL_SINK, call.args[0]

    # OS command sinks
    if name in {"os.system", "os.popen"} or name in {
        "subprocess.run",
        "subprocess.Popen",
        "subprocess.call",
        "subprocess.check_output",
        "subprocess.check_call",
    }:
        # If subprocess uses list literal AND shell is not True, lower risk — still only flag shell=True or non-list first arg
        has_shell_true = any(
            kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True
            for kw in call.keywords
        )
        if name.startswith("subprocess.") and not has_shell_true and isinstance(call.args[0], ast.List):
            return None
        return CMD_SINK, call.args[0]

    # Code execution sinks
    if name in {"eval", "exec", "compile", "builtins.eval", "builtins.exec"}:
        return EVAL_SINK, call.args[0]

    # Filesystem path sinks
    if name in {"open", "builtins.open", "os.remove", "os.unlink", "shutil.rmtree"}:
        return PATH_SINK, call.args[0]

    # Outbound HTTP sinks (SSRF)
    if name in {
        "requests.get",
        "requests.post",
        "requests.put",
        "requests.delete",
        "requests.patch",
        "requests.request",
        "httpx.get",
        "httpx.post",
        "httpx.put",
        "httpx.delete",
        "httpx.patch",
        "httpx.request",
        "urllib.request.urlopen",
    }:
        url_arg = call.args[1] if name.endswith(".request") and len(call.args) > 1 else call.args[0]
        return SSRF_SINK, url_arg

    return None


def _expr_taint(
    node: ast.AST,
    env: dict[str, TaintInfo],
    aliases: dict[str, str],
) -> TaintInfo | None:
    """Evaluate whether an expression produces or propagates tainted data."""
    if isinstance(node, ast.Name):
        return env.get(node.id)

    if isinstance(node, ast.Constant):
        return None

    if isinstance(node, ast.Call):
        call_name = _resolve_expr_name(node.func, aliases)
        # Recognized sanitizer clears taint
        if call_name in SANITIZER_CALLS:
            return None
        # Direct taint source call
        if call_name in TAINT_SOURCE_CALLS:
            return TaintInfo(
                source_name=f"{call_name}()",
                source_line=int(getattr(node, "lineno", 1)),
                trace=(f"{call_name}()",),
            )
        # Propagate taint through string methods like .format(), .strip(), .join()
        if isinstance(node.func, ast.Attribute):
            recv_taint = _expr_taint(node.func.value, env, aliases)
            if recv_taint:
                return recv_taint
            for arg in node.args:
                arg_taint = _expr_taint(arg, env, aliases)
                if arg_taint:
                    return arg_taint
            for kw in node.keywords:
                kw_taint = _expr_taint(kw.value, env, aliases)
                if kw_taint:
                    return kw_taint
            return None
        # Propagate through generic helper calls if an argument is tainted
        for arg in node.args:
            arg_taint = _expr_taint(arg, env, aliases)
            if arg_taint:
                return arg_taint
        return None

    if isinstance(node, ast.Attribute):
        full = _resolve_expr_name(node, aliases)
        if full in TAINT_SOURCE_ATTRIBUTES:
            return TaintInfo(
                source_name=full,
                source_line=int(getattr(node, "lineno", 1)),
                trace=(full,),
            )
        return _expr_taint(node.value, env, aliases)

    if isinstance(node, ast.Subscript):
        full = _resolve_expr_name(node.value, aliases)
        if full in TAINT_SOURCE_ATTRIBUTES:
            return TaintInfo(
                source_name=full,
                source_line=int(getattr(node, "lineno", 1)),
                trace=(full,),
            )
        return _expr_taint(node.value, env, aliases)

    if isinstance(node, ast.JoinedStr):
        for val in node.values:
            if isinstance(val, ast.FormattedValue):
                found = _expr_taint(val.value, env, aliases)
                if found:
                    return found
        return None

    if isinstance(node, ast.BinOp):
        return _expr_taint(node.left, env, aliases) or _expr_taint(node.right, env, aliases)

    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        for elt in node.elts:
            found = _expr_taint(elt, env, aliases)
            if found:
                return found
        return None

    if isinstance(node, ast.Dict):
        for v in node.values:
            if v is not None:
                found = _expr_taint(v, env, aliases)
                if found:
                    return found
        return None

    if isinstance(node, ast.IfExp):
        return _expr_taint(node.body, env, aliases) or _expr_taint(node.orelse, env, aliases)

    return None


def _safe_parse(source: str) -> tuple[ast.Module | None, str]:
    if not source or not source.strip():
        return None, "empty"
    try:
        return ast.parse(source), "ok"
    except SyntaxError:
        try:
            return ast.parse(textwrap.dedent(source)), "ok_dedented"
        except SyntaxError:
            return None, "syntax_error"


def _analyze_stmt_block(
    stmts: list[ast.stmt],
    env: dict[str, TaintInfo],
    aliases: dict[str, str],
    filename: str,
    lines: list[str],
    line_offset: int,
    findings: list[dict[str, Any]],
    include_suppressed: bool,
) -> None:
    def check_calls_in_expr(expr: ast.AST) -> None:
        for sub in ast.walk(expr):
            if not isinstance(sub, ast.Call):
                continue
            sink_match = _classify_sink(sub, aliases)
            if not sink_match:
                continue
            spec, arg_node = sink_match
            taint = _expr_taint(arg_node, env, aliases)
            if not taint:
                continue

            raw_lineno = int(getattr(sub, "lineno", 1))
            text = lines[raw_lineno - 1] if 1 <= raw_lineno <= len(lines) else ""
            suppressed = is_rule_suppressed(text, spec.rule_id)
            if suppressed and not include_suppressed:
                continue

            sink_name = _resolve_expr_name(sub.func, aliases) or "sink"
            flow_path = list(taint.trace) + [f"{sink_name}()"]
            findings.append(
                build_finding(
                    rule_id=spec.rule_id,
                    severity=spec.severity,
                    title=spec.title,
                    message=(
                        f"Untrusted data originating from '{taint.source_name}' "
                        f"(line {taint.source_line + line_offset}) reaches '{sink_name}()' "
                        f"without sanitization."
                    ),
                    recommendation=spec.recommendation,
                    filename=filename,
                    line_number=raw_lineno + line_offset,
                    line=text or sink_name,
                    category="taint",
                    cwe_id=spec.cwe_id,
                    cwe_name=spec.cwe_name,
                    owasp_category=spec.owasp_category,
                    confidence="high",
                    source="taint_analyzer",
                    evidence=" -> ".join(flow_path),
                    suppressed=suppressed,
                    extra={
                        "taint_flow": {
                            "source": taint.source_name,
                            "source_line": taint.source_line + line_offset,
                            "sink": sink_name,
                            "sink_line": raw_lineno + line_offset,
                            "path": flow_path,
                        }
                    },
                )
            )

    for stmt in stmts:
        if isinstance(stmt, ast.Assign):
            check_calls_in_expr(stmt.value)
            val_taint = _expr_taint(stmt.value, env, aliases)
            for target in stmt.targets:
                if isinstance(target, ast.Name):
                    if val_taint:
                        env[target.id] = TaintInfo(
                            source_name=val_taint.source_name,
                            source_line=val_taint.source_line,
                            trace=val_taint.trace + (target.id,),
                        )
                    else:
                        # Reassigning to a clean/sanitized value removes taint
                        env.pop(target.id, None)

        elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
            check_calls_in_expr(stmt.value)
            val_taint = _expr_taint(stmt.value, env, aliases)
            if isinstance(stmt.target, ast.Name):
                if val_taint:
                    env[stmt.target.id] = TaintInfo(
                        source_name=val_taint.source_name,
                        source_line=val_taint.source_line,
                        trace=val_taint.trace + (stmt.target.id,),
                    )
                else:
                    env.pop(stmt.target.id, None)

        elif isinstance(stmt, ast.AugAssign):
            check_calls_in_expr(stmt.value)
            val_taint = _expr_taint(stmt.value, env, aliases)
            if isinstance(stmt.target, ast.Name) and val_taint:
                env[stmt.target.id] = TaintInfo(
                    source_name=val_taint.source_name,
                    source_line=val_taint.source_line,
                    trace=val_taint.trace + (stmt.target.id,),
                )

        elif isinstance(stmt, ast.Expr):
            check_calls_in_expr(stmt.value)

        elif isinstance(stmt, ast.Return) and stmt.value is not None:
            check_calls_in_expr(stmt.value)

        elif isinstance(stmt, (ast.If, ast.While)):
            check_calls_in_expr(stmt.test)
            branch_env_if = dict(env)
            branch_env_else = dict(env)
            _analyze_stmt_block(
                stmt.body, branch_env_if, aliases, filename, lines, line_offset, findings, include_suppressed
            )
            _analyze_stmt_block(
                stmt.orelse, branch_env_else, aliases, filename, lines, line_offset, findings, include_suppressed
            )
            # Merge tainted vars conservatively (may-taint)
            for k, v in branch_env_if.items():
                env.setdefault(k, v)
            for k, v in branch_env_else.items():
                env.setdefault(k, v)

        elif isinstance(stmt, (ast.For, ast.AsyncFor)):
            check_calls_in_expr(stmt.iter)
            _analyze_stmt_block(
                stmt.body, dict(env), aliases, filename, lines, line_offset, findings, include_suppressed
            )

        elif isinstance(stmt, (ast.With, ast.AsyncWith)):
            for item in stmt.items:
                check_calls_in_expr(item.context_expr)
            _analyze_stmt_block(
                stmt.body, env, aliases, filename, lines, line_offset, findings, include_suppressed
            )

        elif isinstance(stmt, ast.Try):
            _analyze_stmt_block(
                stmt.body, dict(env), aliases, filename, lines, line_offset, findings, include_suppressed
            )
            for handler in stmt.handlers:
                _analyze_stmt_block(
                    handler.body, dict(env), aliases, filename, lines, line_offset, findings, include_suppressed
                )
            _analyze_stmt_block(
                stmt.finalbody, env, aliases, filename, lines, line_offset, findings, include_suppressed
            )

        elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            fn_env: dict[str, TaintInfo] = {}
            all_args = list(stmt.args.posonlyargs) + list(stmt.args.args) + list(stmt.args.kwonlyargs)
            for arg in all_args:
                if TAINTED_PARAM_PATTERN.match(arg.arg):
                    fn_env[arg.arg] = TaintInfo(
                        source_name=f"param:{arg.arg}",
                        source_line=int(getattr(arg, "lineno", stmt.lineno)),
                        trace=(arg.arg,),
                    )
            _analyze_stmt_block(
                stmt.body, fn_env, aliases, filename, lines, line_offset, findings, include_suppressed
            )

        elif isinstance(stmt, ast.ClassDef):
            _analyze_stmt_block(
                stmt.body, dict(env), aliases, filename, lines, line_offset, findings, include_suppressed
            )


def analyze_python_taint(
    filename: str,
    source: str,
    *,
    line_offset: int = 0,
    include_suppressed: bool = False,
) -> dict[str, Any]:
    """Run lightweight taint analysis on Python source code without executing it."""
    if not filename.lower().endswith(".py"):
        return {
            "filename": filename,
            "parse_status": "skipped_non_python",
            "findings": [],
        }

    tree, parse_status = _safe_parse(source)
    if tree is None:
        return {
            "filename": filename,
            "parse_status": parse_status,
            "findings": [],
        }

    lines = source.splitlines()
    aliases = _collect_aliases(tree)
    findings: list[dict[str, Any]] = []
    module_env: dict[str, TaintInfo] = {}

    _analyze_stmt_block(
        tree.body,
        module_env,
        aliases,
        filename,
        lines,
        line_offset,
        findings,
        include_suppressed,
    )

    return {
        "filename": filename,
        "parse_status": parse_status,
        "findings": prioritize_findings(deduplicate_findings(findings)),
    }


def analyze_files_taint(analyzed_files: list[dict[str, Any]]) -> dict[str, Any]:
    """Run lightweight taint analysis across Python files in a review."""
    all_findings: list[dict[str, Any]] = []
    file_statuses: list[dict[str, str]] = []

    for file_data in analyzed_files:
        filename = file_data.get("filename") or "unknown"
        if not filename.lower().endswith(".py"):
            continue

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

        result = analyze_python_taint(filename, source, line_offset=line_offset)
        file_statuses.append({"filename": filename, "parse_status": result["parse_status"]})
        all_findings.extend(result["findings"])

    summary = summarize_findings(prioritize_findings(deduplicate_findings(all_findings)))
    summary["files_analyzed"] = file_statuses
    return summary
