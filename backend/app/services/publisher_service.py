"""Standard finding formatting, test suggestion generation, and diff-validated GitHub review publishing.

SAFETY:
- Review payloads are strictly advisory (event="COMMENT").
- This module never produces "APPROVE" or auto-merge actions.
- Inline comments are validated against actual added lines in the GitHub unified diff
  before being proposed for publishing.
"""

from __future__ import annotations

from typing import Any

RULE_SUGGESTED_TESTS: dict[str, str] = {
    "SEC001": "Assert no credentials are hardcoded and secrets are loaded via environment variables or a secret manager.",
    "SEC002": "Test that untrusted expressions passed into dynamic code paths are rejected or safely parsed.",
    "SEC003": "Test with SQL metacharacters (e.g., `' OR '1'='1`) and verify parameterized queries prevent injection.",
    "SEC004": "Test path traversal payloads (`../../etc/passwd`) and confirm access outside the base directory is blocked.",
    "SEC005": "Test with crafted untrusted serialized payloads and confirm safe parsing (e.g., JSON / SafeLoader) is enforced.",
    "SEC006": "Test requests targeting internal/metadata IPs (`127.0.0.1`, `169.254.169.254`) are denied by allowlist validation.",
    "SEC007": "Test with shell metacharacters (`; id`, `$(whoami)`) and verify subprocess calls avoid `shell=True`.",
    "SEC008": "Verify temporary files are created with restricted permissions using `tempfile.NamedTemporaryFile` or `mkstemp`.",
    "SEC009": "Verify outbound TLS clients keep certificate verification enabled (`verify=True`).",
    "SEC010": "Verify security-sensitive hashing uses SHA-256+ or password hashes (`bcrypt`/`argon2`), not MD5/SHA-1.",
    "SEC011": "Test HTML/JS special characters (`<script>alert(1)</script>`) are escaped and never rendered raw.",
    "SEC012": "Test XML input with external entity (XXE) declarations is rejected safely.",
    "SEC013": "Test JWT verification rejects `alg: none`, tampered signatures, and expired tokens.",
    "SEC014": "Verify security tokens use `secrets` CSPRNG and have sufficient entropy across repeated generations.",
    "SEC015": "Verify CORS headers only allow explicitly trusted origins and reject untrusted origins with credentials.",
    "SEC016": "Verify CI/secret scanning rejects provider token prefixes and tokens are injected at runtime only.",
    "SEC017": "Verify created files/directories do not grant world-writable (`0o777`/`0o666`) permissions.",
    "SEC018": "Verify production configuration forces `DEBUG=False` and disables interactive debuggers.",
    "SEC019": "Test template rendering with `{{7*7}}` payload to confirm user input is passed as data, not template source.",
    "SEC020": "Capture application logs during auth/API flows and assert secrets, passwords, and tokens are redacted.",
    "QUAL001": "Confirm structured logging is used instead of debug `print`/`console.log` statements.",
    "QUAL002": "Test failure paths raise explicit exceptions or log context instead of silently swallowing errors.",
    "QUAL003": "Resolve or track TODO/FIXME items with linked issue references and regression tests.",
    "QUAL004": "Call the function twice with default arguments and confirm state is not shared between invocations.",
    "AST001": "Test aliased dynamic execution sinks reject untrusted inputs.",
    "AST002": "Test subprocess invocations with untrusted arguments containing shell metacharacters.",
    "AST003": "Test YAML loading with `!!python/object` tags confirms `SafeLoader` prevents code execution.",
    "AST004": "Test dynamic SQL construction with quote/comment payloads and confirm bind parameters are used.",
    "AST005": "Verify repeated calls do not mutate shared default list/dict/set arguments.",
    "AST006": "Simulate an unexpected exception and confirm the handler logs or re-raises instead of suppressing it.",
    "AST007": "Verify HTTP client configuration enforces TLS certificate validation in multiline calls.",
    "AST008": "Test invalid input handling under `python -O` to confirm validation does not rely on `assert`.",
    "TAINT001": "Add an integration test passing SQL metacharacters from the request boundary to confirm query safety.",
    "TAINT002": "Add a unit test passing command metacharacters from the tainted source and verify execution is blocked.",
    "TAINT003": "Add a unit test verifying untrusted data from the source cannot reach dynamic evaluation sinks.",
    "TAINT004": "Add a unit test passing traversal sequences (`../`) from the source and confirm path containment.",
    "TAINT005": "Add a unit test passing internal loopback/metadata URLs from the source and confirm SSRF protection.",
}


def build_suggested_test(
    rule_id: str,
    category: str = "security",
    filename: str = "",
) -> str:
    """Return a concrete, actionable test recommendation for a finding."""
    normalized = (rule_id or "").upper()
    if normalized in RULE_SUGGESTED_TESTS:
        return RULE_SUGGESTED_TESTS[normalized]
    target = f" for `{filename}`" if filename else ""
    if category.lower() == "security":
        return f"Add a negative security unit test{target} with untrusted/boundary inputs verifying safe handling."
    return f"Add unit test coverage{target} exercising both normal and edge-case error paths."


def to_standard_finding_schema(finding: dict[str, Any]) -> dict[str, Any]:
    """Normalize any internal finding dict/record into the standard Project 03 schema."""
    rule_id = str(finding.get("rule_id") or "")
    category = str(finding.get("category") or "security").lower()
    filename = str(finding.get("file") or finding.get("filename") or "unknown")
    line = int(finding.get("line") or finding.get("line_number") or 1)
    severity = str(finding.get("severity") or "medium").lower()
    raw_conf = finding.get("confidence_score")
    if isinstance(raw_conf, (int, float)):
        confidence = round(float(raw_conf), 2)
    else:
        conf_label = str(finding.get("confidence") or "medium").lower()
        confidence = {"high": 0.92, "medium": 0.72, "low": 0.45}.get(conf_label, 0.72)

    suggested_test = finding.get("suggested_test") or build_suggested_test(
        rule_id=rule_id,
        category=category,
        filename=filename,
    )

    return {
        "title": str(finding.get("title") or "Code review finding"),
        "severity": severity,
        "category": category,
        "file": filename,
        "line": line,
        "confidence": confidence,
        "evidence": str(finding.get("evidence") or finding.get("code") or ""),
        "explanation": str(finding.get("explanation") or finding.get("message") or ""),
        "suggested_fix": str(finding.get("suggested_fix") or finding.get("recommendation") or ""),
        "suggested_test": str(suggested_test),
        # Helpful traceability fields
        "rule_id": rule_id or None,
        "cwe_id": finding.get("cwe_id"),
        "owasp_category": finding.get("owasp_category"),
        "risk_score": finding.get("risk_score"),
        "source": finding.get("source"),
        "status": finding.get("status", "open"),
    }


def extract_valid_diff_lines(diff_files: list[dict[str, Any]] | None) -> dict[str, set[int]]:
    """Build a map of filename -> set of valid added right-side line numbers from diff analysis."""
    valid_lines: dict[str, set[int]] = {}
    if not diff_files:
        return valid_lines
    for file_entry in diff_files:
        fname = str(file_entry.get("filename") or "")
        if not fname:
            continue
        lines: set[int] = set()
        for detail in file_entry.get("added_line_details") or []:
            ln = detail.get("line_number")
            if isinstance(ln, int) and ln >= 1:
                lines.add(ln)
        if lines:
            valid_lines[fname] = lines
    return valid_lines


def validate_finding_position(
    filename: str,
    line_number: int,
    valid_diff_lines: dict[str, set[int]],
) -> bool:
    """Return True if (filename, line_number) targets an added line inside the PR diff."""
    if not valid_diff_lines:
        return False
    file_lines = valid_diff_lines.get(filename)
    if not file_lines:
        return False
    return int(line_number) in file_lines


def format_inline_comment_body(finding: dict[str, Any]) -> str:
    """Format a single finding as clean GitHub-flavored Markdown."""
    std = to_standard_finding_schema(finding)
    sev_badge = std["severity"].upper()
    rule_part = f" (`{std['rule_id']}`)" if std.get("rule_id") else ""
    cwe_part = f" · {std['cwe_id']}" if std.get("cwe_id") else ""
    lines = [
        f"**[{sev_badge}] {std['title']}**{rule_part}{cwe_part}",
        "",
        f"**Explanation:** {std['explanation']}",
    ]
    if std["evidence"]:
        lines.extend(["", "**Evidence:**", f"```\n{std['evidence']}\n```"])
    if std["suggested_fix"]:
        lines.extend(["", f"**Suggested fix:** {std['suggested_fix']}"])
    if std["suggested_test"]:
        lines.extend(["", f"**Suggested test:** {std['suggested_test']}"])
    lines.extend(["", f"_Confidence: {int(std['confidence'] * 100)}% · Advisory only (human approval required)_"])
    return "\n".join(lines)


def build_github_review_payload(
    *,
    repository: str,
    pull_number: int,
    security_score: int,
    findings: list[dict[str, Any]],
    ai_summary: str | None = None,
    prompt_injection_detected: bool = False,
    policy_result: dict[str, Any] | None = None,
    diff_files: list[dict[str, Any]] | None = None,
    head_sha: str | None = None,
    max_inline_comments: int = 20,
) -> dict[str, Any]:
    """Build a strictly advisory GitHub PR Review API payload (`event="COMMENT"`) and Check Run draft."""
    valid_map = extract_valid_diff_lines(diff_files)

    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    inline_comments: list[dict[str, Any]] = []
    summary_only_findings: list[dict[str, Any]] = []

    for f in findings:
        std = to_standard_finding_schema(f)
        sev_key = std["severity"]
        if sev_key in sev_counts:
            sev_counts[sev_key] += 1

        # If diff lines were supplied, strictly validate inline target before adding.
        can_inline = (
            validate_finding_position(std["file"], std["line"], valid_map)
            if valid_map
            else bool(std["file"] and std["line"] >= 1 and f.get("diff_position_valid", True))
        )
        if can_inline and len(inline_comments) < max_inline_comments:
            inline_comments.append(
                {
                    "path": std["file"],
                    "line": std["line"],
                    "side": "RIGHT",
                    "body": format_inline_comment_body(f),
                    "position_validated": bool(valid_map),
                }
            )
        else:
            summary_only_findings.append(std)

    summary_lines = [
        "## PR Sentinel AI — Automated Security & Code Review",
        "",
        f"**Repository:** `{repository}`" + (f" · **PR:** #{pull_number}" if pull_number > 0 else ""),
        f"**Security Score:** `{security_score} / 100`",
        (
            f"**Findings:** {len(findings)} total "
            f"(Critical: {sev_counts['critical']}, High: {sev_counts['high']}, "
            f"Medium: {sev_counts['medium']}, Low: {sev_counts['low']})"
        ),
    ]

    if policy_result:
        verdict = str(policy_result.get("verdict") or "pass").upper()
        summary_lines.append(f"**Policy Gate (Advisory):** `{verdict}`")
        for violation in policy_result.get("violations") or []:
            summary_lines.append(f"- {violation.get('message')}")

    if prompt_injection_detected:
        summary_lines.extend(
            [
                "",
                "> **Security Warning:** Potential prompt-injection patterns were detected in untrusted PR content. "
                "All PR text was wrapped in randomized nonce delimiters and treated strictly as inert data.",
            ]
        )

    if ai_summary:
        summary_lines.extend(["", "### AI Summary", ai_summary])

    if findings:
        summary_lines.extend(["", "### Fix-First Priority"])
        for idx, f in enumerate(findings[:5], start=1):
            std = to_standard_finding_schema(f)
            summary_lines.append(
                f"{idx}. **[{std['severity'].upper()}]** `{std['file']}:{std['line']}` — {std['title']}"
            )

    if summary_only_findings:
        summary_lines.extend(
            [
                "",
                f"_Note: {len(summary_only_findings)} finding(s) could not be mapped to an added diff line and are summarized above._",
            ]
        )

    summary_lines.extend(
        [
            "",
            "---",
            "_PR Sentinel AI never automatically approves or merges pull requests. Human reviewers retain final decision authority._",
        ]
    )

    body = "\n".join(summary_lines)

    # Check Run conclusion is advisory only (never auto-approves merges)
    if sev_counts["critical"] > 0 or prompt_injection_detected:
        check_conclusion = "action_required"
    elif sev_counts["high"] > 0:
        check_conclusion = "neutral"
    else:
        check_conclusion = "success"

    review_payload: dict[str, Any] = {
        "event": "COMMENT",  # HARD SAFETY INVARIANT: never APPROVE
        "body": body,
        "comments": [
            {
                "path": c["path"],
                "line": c["line"],
                "side": c["side"],
                "body": c["body"],
            }
            for c in inline_comments
        ],
    }
    if head_sha:
        review_payload["commit_id"] = head_sha

    return {
        "advisory_only": True,
        "human_approval_required": True,
        "event": "COMMENT",
        "review_payload": review_payload,
        "inline_comments_count": len(inline_comments),
        "summary_only_count": len(summary_only_findings),
        "check_run_draft": {
            "name": "PR Sentinel AI Security Review",
            "head_sha": head_sha,
            "conclusion": check_conclusion,
            "output": {
                "title": f"Security score {security_score}/100 ({len(findings)} finding(s))",
                "summary": body,
            },
        },
        "standard_findings": [to_standard_finding_schema(f) for f in findings],
    }
