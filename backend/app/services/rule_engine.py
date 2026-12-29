"""Rule-based security and code-quality checks for pull request changes.

Preserves all legacy SEC001-SEC010 and QUAL001-QUAL002 rules while providing an
extensible RuleRegistry, additional rules (SEC011-SEC020, QUAL003-QUAL004),
CWE/OWASP metadata, inline suppression, false-positive reduction, and risk scoring.
"""

from __future__ import annotations

import re
from typing import Any

from backend.app.services.rule_registry import (
    LineContext,
    RuleDefinition,
    RuleRegistry,
    build_finding,
    deduplicate_findings,
    is_rule_suppressed,
    prioritize_findings,
    summarize_findings,
)

# ---------------------------------------------------------------------------
# Existing rule patterns (SEC001-SEC010, QUAL001-QUAL002) — preserved intact
# ---------------------------------------------------------------------------

# SEC001: Detect possible hardcoded credentials.
SECRET_PATTERN = re.compile(
    r"""(?i)\b(api_key|secret_key|password|passwd|access_token|client_secret|auth_token)\b"""
    r"""\s*[:=]\s*["']([^"']{6,})["']"""
)

PLACEHOLDER_VALUES = {
    "your_api_key",
    "your_secret",
    "change_me",
    "changeme",
    "example",
    "placeholder",
    "password",
    "your_password",
    "dummy",
    "test_value",
    "replace_me",
    "redacted",
}

PLACEHOLDER_PREFIXES = (
    "your_",
    "example_",
    "placeholder",
    "dummy_",
    "fake_",
    "mock_",
    "xxxx",
    "<",
    "${",
)

# SEC002: Detect dangerous dynamic execution.
DANGEROUS_EXECUTION_PATTERN = re.compile(r"\b(eval|exec)\s*\(")

# QUAL001: Detect debug output.
DEBUG_PATTERNS = [
    re.compile(r"\bprint\s*\("),
    re.compile(r"\bconsole\s*\.\s*log\s*\("),
]

# SEC003: Detect potential SQL injection.
SQL_INJECTION_PATTERNS = [
    re.compile(r"""(?i)\.execute\s*\(\s*f["']"""),
    re.compile(r"""(?i)\.execute\s*\([^)]*%\s*"""),
    re.compile(r"""(?i)\.execute\s*\([^)]*\.format\s*\("""),
    re.compile(r"""(?i)\.execute\s*\([^)]*\+\s*[A-Za-z_]\w*"""),
]

# SEC004: Detect common path traversal sequences.
PATH_TRAVERSAL_PATTERN = re.compile(
    r"""(?i)(?:(?<!\.)\.\.(?:/|\\(?![nrt"'\\]))|%2e%2e(?:%2f|%5c))"""
)

# SEC005: Detect potentially unsafe deserialization.
INSECURE_DESERIALIZATION_PATTERN = re.compile(
    r"\b(?:pickle\s*\.\s*(?:loads|load)|yaml\s*\.\s*load|marshal\s*\.\s*loads|shelve\s*\.\s*open)\s*\("
)

# SEC006: Detect potentially unsafe server-side HTTP requests.
SSRF_PATTERN = re.compile(
    r"\b(?:requests|httpx)\s*\.\s*(?:get|post|put|delete|patch|request)\s*\(\s*([A-Za-z_]\w*)"
)

# SEC007: Detect potential command injection.
COMMAND_INJECTION_PATTERNS = [
    re.compile(r"\bos\s*\.\s*system\s*\("),
    re.compile(r"\bsubprocess\s*\.\s*(?:run|Popen|call|check_output|check_call)\s*\(.*?\bshell\s*=\s*True\b"),
]

# SEC008: Detect insecure temporary file creation.
INSECURE_TEMP_FILE_PATTERN = re.compile(r"\btempfile\s*\.\s*mktemp\s*\(")

# SEC009: Detect disabled TLS certificate verification.
INSECURE_TLS_PATTERN = re.compile(
    r"\b(?:requests|httpx)\s*\.\s*(?:get|post|put|delete|patch|request)\s*\([^)]*\bverify\s*=\s*False\b"
)

# SEC010: Detect weak cryptographic hashing algorithms.
WEAK_CRYPTO_HASH_PATTERN = re.compile(r"\bhashlib\s*\.\s*(?:md5|sha1)\s*\(")

# ---------------------------------------------------------------------------
# New rule patterns (SEC011-SEC020, QUAL003-QUAL004)
# ---------------------------------------------------------------------------

# SEC011: Cross-Site Scripting (XSS) sinks.
XSS_PATTERNS = [
    re.compile(r"\bdangerouslySetInnerHTML\b"),
    re.compile(r"\.(?:innerHTML|outerHTML)\s*="),
    re.compile(r"\bdocument\s*\.\s*write\s*\("),
    re.compile(r"\bmark_safe\s*\("),
    re.compile(r"\|\s*safe\b"),
]

# SEC012: Unsafe XML parsing (XXE).
XXE_PATTERN = re.compile(
    r"\b(?:xml\.etree\.ElementTree|ET|lxml\.etree|xml\.dom\.minidom)\s*\.\s*(?:parse|fromstring|XMLParser)\s*\("
)

# SEC013: Insecure JWT configuration.
INSECURE_JWT_PATTERNS = [
    re.compile(r"""(?i)jwt\s*\.\s*decode\s*\([^)]*verify\s*=\s*False"""),
    re.compile(r"""(?i)["']verify_signature["']\s*:\s*False"""),
    re.compile(r"""(?i)algorithms\s*=\s*\[\s*["']none["']\s*\]"""),
]

# SEC014: Insecure PRNG used in security-sensitive context.
INSECURE_RANDOM_PATTERN = re.compile(
    r"\b(?:random\s*\.\s*(?:random|randint|randrange|choice|choices)|Math\s*\.\s*random)\s*\("
)
SECURITY_RANDOM_CONTEXT = re.compile(
    r"(?i)(?:token|secret|password|passwd|otp|nonce|session|csrf|api_key|salt|auth_code|verification_code|pin_code)"
)

# SEC015: Permissive wildcard CORS configuration.
PERMISSIVE_CORS_PATTERNS = [
    re.compile(r"""(?i)allow_origins\s*=\s*\[\s*["']\*["']\s*\]"""),
    re.compile(r"""(?i)["']Access-Control-Allow-Origin["']\s*[:=]\s*["']\*["']"""),
]

# SEC016: Known cloud/service secret token formats.
TOKEN_LEAK_PATTERNS = [
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bghp_[A-Za-z0-9]{36}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
    re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    re.compile(r"\bsk-proj-[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bsk_live_[A-Za-z0-9]{16,}\b"),
]

# SEC017: Overly permissive file permissions.
INSECURE_PERMISSIONS_PATTERNS = [
    re.compile(r"\bos\s*\.\s*chmod\s*\([^)]*0o(?:777|666)\b"),
    re.compile(r"\bchmod\s+(?:-R\s+)?0?(?:777|666)\b"),
]

# SEC018: Server debug mode enabled.
DEBUG_MODE_PATTERNS = [
    re.compile(r"\b(?:app\.run|FastAPI|Flask)\s*\([^)]*\bdebug\s*=\s*True\b"),
    re.compile(r"^\s*DEBUG\s*=\s*True\b"),
]

# SEC019: Unsafe template rendering / SSTI.
SSTI_PATTERNS = [
    re.compile(r"""\brender_template_string\s*\(\s*(?:f["']|[A-Za-z_]\w*)"""),
    re.compile(r"""\bjinja2\s*\.\s*Template\s*\(\s*(?:f["']|[A-Za-z_]\w*)"""),
]

# SEC020: Sensitive data logged directly.
SENSITIVE_LOG_PATTERN = re.compile(
    r"""(?i)\b(?:logger|logging|log)\s*\.\s*(?:debug|info|warn|warning|error|critical|exception)\s*\([^)]*\b(?:password|passwd|secret_key|api_key|access_token|authorization|private_key)\b"""
)

# QUAL003: Actionable TODO/FIXME/HACK markers.
TODO_MARKER_PATTERN = re.compile(r"(?:#|//)\s*(TODO|FIXME|HACK|XXX)\b[:\s-]*(.*)", re.IGNORECASE)

# QUAL004: Mutable default arguments in Python function definitions.
MUTABLE_DEFAULT_PATTERN = re.compile(
    r"^\s*(?:async\s+)?def\s+\w+\s*\([^)]*=\s*(?:\[\s*\]|\{\s*\}|set\s*\(\s*\))"
)

# Safe placeholder check for SEC001
def _is_placeholder_secret(value: str) -> bool:
    low = value.strip().lower()
    if low in PLACEHOLDER_VALUES:
        return True
    if any(low.startswith(prefix) for prefix in PLACEHOLDER_PREFIXES):
        return True
    if len(set(low)) <= 2 and len(low) >= 6:
        # e.g. "xxxxxx" or "******"
        return True
    return False


# ---------------------------------------------------------------------------
# Rule checkers
# ---------------------------------------------------------------------------

def _make_regex_checker(
    rule_id: str,
    severity: str,
    title: str,
    message: str,
    recommendation: str,
    patterns: list[re.Pattern[str]],
    *,
    category: str = "security",
    cwe_id: str | None = None,
    cwe_name: str | None = None,
    owasp_category: str | None = None,
    confidence: str = "high",
):
    def _check(ctx: LineContext) -> list[dict[str, Any]]:
        if ctx.is_comment:
            return []
        for pattern in patterns:
            if pattern.search(ctx.line):
                return [
                    build_finding(
                        rule_id=rule_id,
                        severity=severity,
                        title=title,
                        message=message,
                        recommendation=recommendation,
                        filename=ctx.filename,
                        line_number=ctx.line_number,
                        line=ctx.line,
                        category=category,
                        cwe_id=cwe_id,
                        cwe_name=cwe_name,
                        owasp_category=owasp_category,
                        confidence=confidence,
                        suppressed=is_rule_suppressed(ctx.line, rule_id),
                    )
                ]
        return []

    return _check


def _check_sec001(ctx: LineContext) -> list[dict[str, Any]]:
    if ctx.is_comment:
        return []
    match = SECRET_PATTERN.search(ctx.line)
    if not match:
        return []
    value = match.group(2)
    if _is_placeholder_secret(value):
        return []
    return [
        build_finding(
            rule_id="SEC001",
            severity="Critical",
            title="Possible hardcoded secret",
            message="A credential-like value appears directly in source code.",
            recommendation="Move the secret to an environment variable or secret manager.",
            filename=ctx.filename,
            line_number=ctx.line_number,
            line=ctx.line,
            category="security",
            cwe_id="CWE-798",
            cwe_name="Use of Hard-coded Credentials",
            owasp_category="A07:2021-Identification and Authentication Failures",
            confidence="high",
            suppressed=is_rule_suppressed(ctx.line, "SEC001"),
        )
    ]


def _check_sec014(ctx: LineContext) -> list[dict[str, Any]]:
    if ctx.is_comment:
        return []
    if INSECURE_RANDOM_PATTERN.search(ctx.line) and SECURITY_RANDOM_CONTEXT.search(ctx.line):
        return [
            build_finding(
                rule_id="SEC014",
                severity="Medium",
                title="Insecure randomness for security value",
                message="Non-cryptographic random generators are predictable and unsafe for tokens, OTPs, or secrets.",
                recommendation="Use Python's secrets module (e.g., secrets.token_urlsafe) or crypto.randomBytes in Node.js.",
                filename=ctx.filename,
                line_number=ctx.line_number,
                line=ctx.line,
                category="security",
                cwe_id="CWE-338",
                cwe_name="Use of Cryptographically Weak PRNG",
                owasp_category="A02:2021-Cryptographic Failures",
                confidence="medium",
                suppressed=is_rule_suppressed(ctx.line, "SEC014"),
            )
        ]
    return []


def _check_sec016(ctx: LineContext) -> list[dict[str, Any]]:
    if ctx.is_comment:
        return []
    for pattern in TOKEN_LEAK_PATTERNS:
        if pattern.search(ctx.line):
            # Redact sensitive token text from the stored snippet? Keep masked evidence for safety.
            match = pattern.search(ctx.line)
            masked = ctx.line
            if match:
                raw = match.group(0)
                if len(raw) > 10 and "PRIVATE KEY" not in raw:
                    masked = ctx.line.replace(raw, f"{raw[:6]}...{raw[-4:]}")
            return [
                build_finding(
                    rule_id="SEC016",
                    severity="Critical",
                    title="Known provider secret token detected",
                    message="Source code contains a pattern matching a cloud, GitHub, AI provider, or private key credential.",
                    recommendation="Revoke and rotate this credential immediately, and load secrets from a secure vault or environment variable.",
                    filename=ctx.filename,
                    line_number=ctx.line_number,
                    line=masked,
                    category="security",
                    cwe_id="CWE-798",
                    cwe_name="Use of Hard-coded Credentials",
                    owasp_category="A07:2021-Identification and Authentication Failures",
                    confidence="high",
                    evidence="Matched known provider credential signature (value masked).",
                    suppressed=is_rule_suppressed(ctx.line, "SEC016"),
                )
            ]
    return []


def _check_qual002_file(
    filename: str,
    normalized_lines: list[tuple[int, str]],
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for index, (line_number, line) in enumerate(normalized_lines):
        if re.match(r"^\s*except\b.*:\s*(#.*)?$", line):
            next_index = index + 1
            while next_index < len(normalized_lines):
                candidate = normalized_lines[next_index][1].strip()
                if not candidate or candidate.startswith("#"):
                    next_index += 1
                    continue
                if candidate == "pass":
                    findings.append(
                        build_finding(
                            rule_id="QUAL002",
                            severity="Medium",
                            title="Empty exception handler",
                            message="The exception is caught and silently ignored.",
                            recommendation="Handle the exception, log it, or re-raise it.",
                            filename=filename,
                            line_number=line_number,
                            line=line,
                            category="quality",
                            cwe_id="CWE-396",
                            cwe_name="Declaration of Catch for Generic Exception",
                            owasp_category="A09:2021-Security Logging and Monitoring Failures",
                            confidence="high",
                            suppressed=is_rule_suppressed(line, "QUAL002"),
                        )
                    )
                break
    return findings


def _check_qual003(ctx: LineContext) -> list[dict[str, Any]]:
    if not ctx.is_comment:
        return []
    match = TODO_MARKER_PATTERN.search(ctx.line)
    if not match:
        return []
    marker = match.group(1).upper()
    return [
        build_finding(
            rule_id="QUAL003",
            severity="Low",
            title=f"Actionable {marker} comment",
            message=f"A {marker} marker was added in the pull request; verify it is tracked before merging.",
            recommendation="Resolve the pending item or convert it to a tracked issue with an owner.",
            filename=ctx.filename,
            line_number=ctx.line_number,
            line=ctx.line,
            category="quality",
            cwe_id="CWE-546",
            cwe_name="Suspicious Comment",
            owasp_category=None,
            confidence="low",
            suppressed=is_rule_suppressed(ctx.line, "QUAL003"),
        )
    ]


# ---------------------------------------------------------------------------
# Default global rule registry
# ---------------------------------------------------------------------------

def build_default_registry() -> RuleRegistry:
    registry = RuleRegistry()

    registry.register(RuleDefinition(
        rule_id="SEC001",
        category="security",
        default_severity="Critical",
        title="Possible hardcoded secret",
        message="A credential-like value appears directly in source code.",
        recommendation="Move the secret to an environment variable or secret manager.",
        cwe_id="CWE-798",
        cwe_name="Use of Hard-coded Credentials",
        owasp_category="A07:2021-Identification and Authentication Failures",
        confidence="high",
        tags=["secrets", "credentials"],
        line_checker=_check_sec001,
    ))

    registry.register(RuleDefinition(
        rule_id="SEC002",
        category="security",
        default_severity="High",
        title="Dangerous dynamic execution",
        message="eval() or exec() can execute dynamically supplied code.",
        recommendation="Avoid dynamic execution. Use a safe parser or explicit logic.",
        cwe_id="CWE-94",
        cwe_name="Improper Control of Generation of Code ('Code Injection')",
        owasp_category="A03:2021-Injection",
        confidence="high",
        tags=["injection", "rce"],
        line_checker=_make_regex_checker(
            "SEC002",
            "High",
            "Dangerous dynamic execution",
            "eval() or exec() can execute dynamically supplied code.",
            "Avoid dynamic execution. Use a safe parser or explicit logic.",
            [DANGEROUS_EXECUTION_PATTERN],
            cwe_id="CWE-94",
            cwe_name="Improper Control of Generation of Code ('Code Injection')",
            owasp_category="A03:2021-Injection",
            confidence="high",
        ),
    ))

    registry.register(RuleDefinition(
        rule_id="SEC003",
        category="security",
        default_severity="High",
        title="Potential SQL injection",
        message="SQL execution appears to use string formatting or interpolation.",
        recommendation="Use parameterized SQL queries instead of building SQL strings.",
        cwe_id="CWE-89",
        cwe_name="Improper Neutralization of Special Elements used in an SQL Command",
        owasp_category="A03:2021-Injection",
        confidence="high",
        tags=["injection", "sql"],
        line_checker=_make_regex_checker(
            "SEC003",
            "High",
            "Potential SQL injection",
            "SQL execution appears to use string formatting or interpolation.",
            "Use parameterized SQL queries instead of building SQL strings.",
            SQL_INJECTION_PATTERNS,
            cwe_id="CWE-89",
            cwe_name="Improper Neutralization of Special Elements used in an SQL Command",
            owasp_category="A03:2021-Injection",
            confidence="high",
        ),
    ))

    registry.register(RuleDefinition(
        rule_id="SEC004",
        category="security",
        default_severity="High",
        title="Potential path traversal",
        message="A path traversal sequence may allow access outside the intended directory.",
        recommendation="Resolve and validate user-controlled paths against an allowed base directory.",
        cwe_id="CWE-22",
        cwe_name="Improper Limitation of a Pathname to a Restricted Directory",
        owasp_category="A01:2021-Broken Access Control",
        confidence="high",
        tags=["path-traversal", "filesystem"],
        line_checker=_make_regex_checker(
            "SEC004",
            "High",
            "Potential path traversal",
            "A path traversal sequence may allow access outside the intended directory.",
            "Resolve and validate user-controlled paths against an allowed base directory.",
            [PATH_TRAVERSAL_PATTERN],
            cwe_id="CWE-22",
            cwe_name="Improper Limitation of a Pathname to a Restricted Directory",
            owasp_category="A01:2021-Broken Access Control",
            confidence="high",
        ),
    ))

    registry.register(RuleDefinition(
        rule_id="SEC005",
        category="security",
        default_severity="High",
        title="Potential insecure deserialization",
        message="pickle.load(), pickle.loads(), or yaml.load() may process untrusted data unsafely.",
        recommendation="Avoid deserializing untrusted data with pickle. Use yaml.safe_load() for YAML and validate input sources.",
        cwe_id="CWE-502",
        cwe_name="Deserialization of Untrusted Data",
        owasp_category="A08:2021-Software and Data Integrity Failures",
        confidence="high",
        languages=["python"],
        tags=["deserialization", "rce"],
        line_checker=_make_regex_checker(
            "SEC005",
            "High",
            "Potential insecure deserialization",
            "pickle.load(), pickle.loads(), or yaml.load() may process untrusted data unsafely.",
            "Avoid deserializing untrusted data with pickle. Use yaml.safe_load() for YAML and validate input sources.",
            [INSECURE_DESERIALIZATION_PATTERN],
            cwe_id="CWE-502",
            cwe_name="Deserialization of Untrusted Data",
            owasp_category="A08:2021-Software and Data Integrity Failures",
            confidence="high",
        ),
    ))

    registry.register(RuleDefinition(
        rule_id="SEC006",
        category="security",
        default_severity="High",
        title="Potential Server-Side Request Forgery (SSRF)",
        message="An HTTP request uses a variable URL that may be controlled by an untrusted user.",
        recommendation="Validate and restrict destination URLs. Block private, loopback, and link-local IP addresses, and use an allowlist of trusted hosts.",
        cwe_id="CWE-918",
        cwe_name="Server-Side Request Forgery (SSRF)",
        owasp_category="A10:2021-Server-Side Request Forgery",
        confidence="medium",
        languages=["python"],
        tags=["ssrf", "network"],
        line_checker=_make_regex_checker(
            "SEC006",
            "High",
            "Potential Server-Side Request Forgery (SSRF)",
            "An HTTP request uses a variable URL that may be controlled by an untrusted user.",
            "Validate and restrict destination URLs. Block private, loopback, and link-local IP addresses, and use an allowlist of trusted hosts.",
            [SSRF_PATTERN],
            cwe_id="CWE-918",
            cwe_name="Server-Side Request Forgery (SSRF)",
            owasp_category="A10:2021-Server-Side Request Forgery",
            confidence="medium",
        ),
    ))

    registry.register(RuleDefinition(
        rule_id="SEC007",
        category="security",
        default_severity="High",
        title="Potential command injection",
        message="An operating-system command may be executed through an unsafe shell call.",
        recommendation="Avoid os.system(). Use subprocess with shell=False and pass command arguments as a list. Never pass untrusted input directly to a shell.",
        cwe_id="CWE-78",
        cwe_name="Improper Neutralization of Special Elements used in an OS Command",
        owasp_category="A03:2021-Injection",
        confidence="high",
        languages=["python"],
        tags=["command-injection", "rce"],
        line_checker=_make_regex_checker(
            "SEC007",
            "High",
            "Potential command injection",
            "An operating-system command may be executed through an unsafe shell call.",
            "Avoid os.system(). Use subprocess with shell=False and pass command arguments as a list. Never pass untrusted input directly to a shell.",
            COMMAND_INJECTION_PATTERNS,
            cwe_id="CWE-78",
            cwe_name="Improper Neutralization of Special Elements used in an OS Command",
            owasp_category="A03:2021-Injection",
            confidence="high",
        ),
    ))

    registry.register(RuleDefinition(
        rule_id="SEC008",
        category="security",
        default_severity="High",
        title="Insecure temporary file creation",
        message="tempfile.mktemp() generates a temporary filename without securely creating the file, potentially introducing a race condition.",
        recommendation="Use tempfile.NamedTemporaryFile() or tempfile.TemporaryFile() to create temporary files securely.",
        cwe_id="CWE-377",
        cwe_name="Insecure Temporary File",
        owasp_category="A01:2021-Broken Access Control",
        confidence="high",
        languages=["python"],
        tags=["filesystem", "race-condition"],
        line_checker=_make_regex_checker(
            "SEC008",
            "High",
            "Insecure temporary file creation",
            "tempfile.mktemp() generates a temporary filename without securely creating the file, potentially introducing a race condition.",
            "Use tempfile.NamedTemporaryFile() or tempfile.TemporaryFile() to create temporary files securely.",
            [INSECURE_TEMP_FILE_PATTERN],
            cwe_id="CWE-377",
            cwe_name="Insecure Temporary File",
            owasp_category="A01:2021-Broken Access Control",
            confidence="high",
        ),
    ))

    registry.register(RuleDefinition(
        rule_id="SEC009",
        category="security",
        default_severity="High",
        title="Insecure TLS certificate verification",
        message="TLS certificate verification is disabled, which may expose HTTPS requests to man-in-the-middle attacks.",
        recommendation="Keep certificate verification enabled. Configure a trusted CA bundle if needed.",
        cwe_id="CWE-295",
        cwe_name="Improper Certificate Validation",
        owasp_category="A02:2021-Cryptographic Failures",
        confidence="high",
        languages=["python"],
        tags=["tls", "crypto"],
        line_checker=_make_regex_checker(
            "SEC009",
            "High",
            "Insecure TLS certificate verification",
            "TLS certificate verification is disabled, which may expose HTTPS requests to man-in-the-middle attacks.",
            "Keep certificate verification enabled. Configure a trusted CA bundle if needed.",
            [INSECURE_TLS_PATTERN],
            cwe_id="CWE-295",
            cwe_name="Improper Certificate Validation",
            owasp_category="A02:2021-Cryptographic Failures",
            confidence="high",
        ),
    ))

    registry.register(RuleDefinition(
        rule_id="SEC010",
        category="security",
        default_severity="Medium",
        title="Weak cryptographic hash",
        message="The code uses MD5 or SHA-1, which are unsuitable for security-sensitive hashing.",
        recommendation="Use SHA-256 or SHA-3 for general integrity hashing. For passwords, use Argon2id, scrypt, or bcrypt.",
        cwe_id="CWE-328",
        cwe_name="Use of Weak Hash",
        owasp_category="A02:2021-Cryptographic Failures",
        confidence="high",
        languages=["python"],
        tags=["crypto", "hash"],
        line_checker=_make_regex_checker(
            "SEC010",
            "Medium",
            "Weak cryptographic hash",
            "The code uses MD5 or SHA-1, which are unsuitable for security-sensitive hashing.",
            "Use SHA-256 or SHA-3 for general integrity hashing. For passwords, use Argon2id, scrypt, or bcrypt.",
            [WEAK_CRYPTO_HASH_PATTERN],
            cwe_id="CWE-328",
            cwe_name="Use of Weak Hash",
            owasp_category="A02:2021-Cryptographic Failures",
            confidence="high",
        ),
    ))

    registry.register(RuleDefinition(
        rule_id="SEC011",
        category="security",
        default_severity="High",
        title="Potential Cross-Site Scripting (XSS)",
        message="Raw HTML injection sink detected; untrusted data may execute arbitrary scripts in the browser.",
        recommendation="Avoid injecting raw HTML. Use framework auto-escaping or sanitize with a strict allowlist (e.g., DOMPurify).",
        cwe_id="CWE-79",
        cwe_name="Improper Neutralization of Input During Web Page Generation ('XSS')",
        owasp_category="A03:2021-Injection",
        confidence="high",
        languages=["javascript", "typescript", "python", "html"],
        tags=["xss", "frontend"],
        line_checker=_make_regex_checker(
            "SEC011",
            "High",
            "Potential Cross-Site Scripting (XSS)",
            "Raw HTML injection sink detected; untrusted data may execute arbitrary scripts in the browser.",
            "Avoid injecting raw HTML. Use framework auto-escaping or sanitize with a strict allowlist (e.g., DOMPurify).",
            XSS_PATTERNS,
            cwe_id="CWE-79",
            cwe_name="Improper Neutralization of Input During Web Page Generation ('XSS')",
            owasp_category="A03:2021-Injection",
            confidence="high",
        ),
    ))

    registry.register(RuleDefinition(
        rule_id="SEC012",
        category="security",
        default_severity="High",
        title="Potential XML External Entity (XXE)",
        message="Standard XML parser may be vulnerable to entity expansion or external entity attacks on untrusted XML.",
        recommendation="Use defusedxml instead of standard xml/lxml parsers when processing untrusted XML input.",
        cwe_id="CWE-611",
        cwe_name="Improper Restriction of XML External Entity Reference",
        owasp_category="A05:2021-Security Misconfiguration",
        confidence="medium",
        languages=["python"],
        tags=["xxe", "xml"],
        line_checker=_make_regex_checker(
            "SEC012",
            "High",
            "Potential XML External Entity (XXE)",
            "Standard XML parser may be vulnerable to entity expansion or external entity attacks on untrusted XML.",
            "Use defusedxml instead of standard xml/lxml parsers when processing untrusted XML input.",
            [XXE_PATTERN],
            cwe_id="CWE-611",
            cwe_name="Improper Restriction of XML External Entity Reference",
            owasp_category="A05:2021-Security Misconfiguration",
            confidence="medium",
        ),
    ))

    registry.register(RuleDefinition(
        rule_id="SEC013",
        category="security",
        default_severity="High",
        title="Insecure JWT verification",
        message="JWT signature verification appears to be disabled or accepts the 'none' algorithm.",
        recommendation="Always enforce signature verification with an explicit allowlist of strong algorithms (e.g., RS256, HS256).",
        cwe_id="CWE-347",
        cwe_name="Improper Verification of Cryptographic Signature",
        owasp_category="A02:2021-Cryptographic Failures",
        confidence="high",
        tags=["jwt", "auth"],
        line_checker=_make_regex_checker(
            "SEC013",
            "High",
            "Insecure JWT verification",
            "JWT signature verification appears to be disabled or accepts the 'none' algorithm.",
            "Always enforce signature verification with an explicit allowlist of strong algorithms (e.g., RS256, HS256).",
            INSECURE_JWT_PATTERNS,
            cwe_id="CWE-347",
            cwe_name="Improper Verification of Cryptographic Signature",
            owasp_category="A02:2021-Cryptographic Failures",
            confidence="high",
        ),
    ))

    registry.register(RuleDefinition(
        rule_id="SEC014",
        category="security",
        default_severity="Medium",
        title="Insecure randomness for security value",
        message="Non-cryptographic random generators are predictable and unsafe for tokens, OTPs, or secrets.",
        recommendation="Use Python's secrets module (e.g., secrets.token_urlsafe) or crypto.randomBytes in Node.js.",
        cwe_id="CWE-338",
        cwe_name="Use of Cryptographically Weak PRNG",
        owasp_category="A02:2021-Cryptographic Failures",
        confidence="medium",
        tags=["crypto", "randomness"],
        line_checker=_check_sec014,
    ))

    registry.register(RuleDefinition(
        rule_id="SEC015",
        category="security",
        default_severity="High",
        title="Permissive wildcard CORS policy",
        message="Wildcard CORS origin ('*') allows any website to make cross-origin requests.",
        recommendation="Configure an explicit allowlist of trusted origins via environment settings.",
        cwe_id="CWE-942",
        cwe_name="Permissive Cross-domain Policy with Untrusted Domains",
        owasp_category="A05:2021-Security Misconfiguration",
        confidence="medium",
        tags=["cors", "config"],
        line_checker=_make_regex_checker(
            "SEC015",
            "High",
            "Permissive wildcard CORS policy",
            "Wildcard CORS origin ('*') allows any website to make cross-origin requests.",
            "Configure an explicit allowlist of trusted origins via environment settings.",
            PERMISSIVE_CORS_PATTERNS,
            cwe_id="CWE-942",
            cwe_name="Permissive Cross-domain Policy with Untrusted Domains",
            owasp_category="A05:2021-Security Misconfiguration",
            confidence="medium",
        ),
    ))

    registry.register(RuleDefinition(
        rule_id="SEC016",
        category="security",
        default_severity="Critical",
        title="Known provider secret token detected",
        message="Source code contains a pattern matching a cloud, GitHub, AI provider, or private key credential.",
        recommendation="Revoke and rotate this credential immediately, and load secrets from a secure vault or environment variable.",
        cwe_id="CWE-798",
        cwe_name="Use of Hard-coded Credentials",
        owasp_category="A07:2021-Identification and Authentication Failures",
        confidence="high",
        tags=["secrets", "tokens", "keys"],
        line_checker=_check_sec016,
    ))

    registry.register(RuleDefinition(
        rule_id="SEC017",
        category="security",
        default_severity="High",
        title="Overly permissive file permissions",
        message="Granting world-writable permissions (777/666) allows unauthorized modification of files.",
        recommendation="Apply least-privilege permissions (e.g., 0o600 for private files, 0o755 for executables).",
        cwe_id="CWE-732",
        cwe_name="Incorrect Permission Assignment for Critical Resource",
        owasp_category="A01:2021-Broken Access Control",
        confidence="high",
        tags=["permissions", "filesystem"],
        line_checker=_make_regex_checker(
            "SEC017",
            "High",
            "Overly permissive file permissions",
            "Granting world-writable permissions (777/666) allows unauthorized modification of files.",
            "Apply least-privilege permissions (e.g., 0o600 for private files, 0o755 for executables).",
            INSECURE_PERMISSIONS_PATTERNS,
            cwe_id="CWE-732",
            cwe_name="Incorrect Permission Assignment for Critical Resource",
            owasp_category="A01:2021-Broken Access Control",
            confidence="high",
        ),
    ))

    registry.register(RuleDefinition(
        rule_id="SEC018",
        category="security",
        default_severity="Medium",
        title="Debug mode enabled",
        message="Running a server with debug=True can expose stack traces, configuration details, or interactive debuggers.",
        recommendation="Disable debug mode in production and control it strictly via environment variables defaulting to False.",
        cwe_id="CWE-489",
        cwe_name="Active Debug Code",
        owasp_category="A05:2021-Security Misconfiguration",
        confidence="medium",
        languages=["python"],
        tags=["config", "debug"],
        line_checker=_make_regex_checker(
            "SEC018",
            "Medium",
            "Debug mode enabled",
            "Running a server with debug=True can expose stack traces, configuration details, or interactive debuggers.",
            "Disable debug mode in production and control it strictly via environment variables defaulting to False.",
            DEBUG_MODE_PATTERNS,
            cwe_id="CWE-489",
            cwe_name="Active Debug Code",
            owasp_category="A05:2021-Security Misconfiguration",
            confidence="medium",
        ),
    ))

    registry.register(RuleDefinition(
        rule_id="SEC019",
        category="security",
        default_severity="High",
        title="Potential Server-Side Template Injection (SSTI)",
        message="Rendering a dynamic template string may allow arbitrary code execution if user input is included.",
        recommendation="Use static template files with explicit context variables instead of building templates from dynamic strings.",
        cwe_id="CWE-94",
        cwe_name="Improper Control of Generation of Code ('Code Injection')",
        owasp_category="A03:2021-Injection",
        confidence="high",
        languages=["python"],
        tags=["ssti", "templates", "injection"],
        line_checker=_make_regex_checker(
            "SEC019",
            "High",
            "Potential Server-Side Template Injection (SSTI)",
            "Rendering a dynamic template string may allow arbitrary code execution if user input is included.",
            "Use static template files with explicit context variables instead of building templates from dynamic strings.",
            SSTI_PATTERNS,
            cwe_id="CWE-94",
            cwe_name="Improper Control of Generation of Code ('Code Injection')",
            owasp_category="A03:2021-Injection",
            confidence="high",
        ),
    ))

    registry.register(RuleDefinition(
        rule_id="SEC020",
        category="security",
        default_severity="Medium",
        title="Sensitive data may be exposed in logs",
        message="A log call references a secret, password, token, or authorization field.",
        recommendation="Redact or omit sensitive credentials and tokens before writing log messages.",
        cwe_id="CWE-532",
        cwe_name="Insertion of Sensitive Information into Log File",
        owasp_category="A09:2021-Security Logging and Monitoring Failures",
        confidence="medium",
        tags=["logging", "secrets"],
        line_checker=_make_regex_checker(
            "SEC020",
            "Medium",
            "Sensitive data may be exposed in logs",
            "A log call references a secret, password, token, or authorization field.",
            "Redact or omit sensitive credentials and tokens before writing log messages.",
            [SENSITIVE_LOG_PATTERN],
            cwe_id="CWE-532",
            cwe_name="Insertion of Sensitive Information into Log File",
            owasp_category="A09:2021-Security Logging and Monitoring Failures",
            confidence="medium",
        ),
    ))

    registry.register(RuleDefinition(
        rule_id="QUAL001",
        category="quality",
        default_severity="Low",
        title="Debug statement detected",
        message="Debug output may expose information or clutter production logs.",
        recommendation="Remove the debug statement or use structured application logging.",
        cwe_id="CWE-489",
        cwe_name="Active Debug Code",
        owasp_category=None,
        confidence="medium",
        tags=["debug", "logging"],
        line_checker=_make_regex_checker(
            "QUAL001",
            "Low",
            "Debug statement detected",
            "Debug output may expose information or clutter production logs.",
            "Remove the debug statement or use structured application logging.",
            DEBUG_PATTERNS,
            category="quality",
            cwe_id="CWE-489",
            cwe_name="Active Debug Code",
            confidence="medium",
        ),
    ))

    registry.register(RuleDefinition(
        rule_id="QUAL002",
        category="quality",
        default_severity="Medium",
        title="Empty exception handler",
        message="The exception is caught and silently ignored.",
        recommendation="Handle the exception, log it, or re-raise it.",
        cwe_id="CWE-396",
        cwe_name="Declaration of Catch for Generic Exception",
        owasp_category="A09:2021-Security Logging and Monitoring Failures",
        confidence="high",
        languages=["python"],
        tags=["error-handling", "maintainability"],
        file_checker=_check_qual002_file,
    ))

    registry.register(RuleDefinition(
        rule_id="QUAL003",
        category="quality",
        default_severity="Low",
        title="Actionable TODO/FIXME comment",
        message="An unresolved TODO, FIXME, HACK, or XXX marker was introduced.",
        recommendation="Resolve the pending item or convert it to a tracked issue with an owner.",
        cwe_id="CWE-546",
        cwe_name="Suspicious Comment",
        confidence="low",
        tags=["maintainability", "tech-debt"],
        line_checker=_check_qual003,
    ))

    registry.register(RuleDefinition(
        rule_id="QUAL004",
        category="quality",
        default_severity="Medium",
        title="Mutable default argument",
        message="Mutable default arguments (list/dict/set) are shared across function calls and cause subtle bugs.",
        recommendation="Default to None and initialize the mutable container inside the function body.",
        cwe_id="CWE-670",
        cwe_name="Always-Incorrect Control Flow Implementation",
        confidence="high",
        languages=["python"],
        tags=["bug", "python"],
        line_checker=_make_regex_checker(
            "QUAL004",
            "Medium",
            "Mutable default argument",
            "Mutable default arguments (list/dict/set) are shared across function calls and cause subtle bugs.",
            "Default to None and initialize the mutable container inside the function body.",
            [MUTABLE_DEFAULT_PATTERN],
            category="quality",
            cwe_id="CWE-670",
            cwe_name="Always-Incorrect Control Flow Implementation",
            confidence="high",
        ),
    ))

    return registry


rule_registry = build_default_registry()


# ---------------------------------------------------------------------------
# Normalization & Analysis Entrypoints (backward-compatible)
# ---------------------------------------------------------------------------

def _normalize_added_lines(added_lines: list[Any]) -> list[tuple[int, str]]:
    """Normalize added lines into (line_number, content) pairs."""
    normalized: list[tuple[int, str]] = []

    for index, item in enumerate(added_lines, start=1):
        if isinstance(item, str):
            line_number = index
            content = item
        elif isinstance(item, dict):
            content = item.get("content")
            line_number = item.get("line_number")

            if not isinstance(content, str):
                raise ValueError("Added line content must be a string.")

            if (
                not isinstance(line_number, int)
                or isinstance(line_number, bool)
                or line_number < 1
            ):
                line_number = index
        else:
            raise ValueError("Each added line must be a string or dictionary.")

        normalized.append((line_number, content))

    return normalized


def _is_comment_line(stripped: str, filename: str) -> bool:
    if stripped.startswith("#"):
        return True
    if filename.lower().endswith((".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".java", ".go", ".rs", ".c", ".cpp")):
        if stripped.startswith("//") or stripped.startswith("/*") or stripped.startswith("*"):
            return True
    return False


def analyze_added_lines(
    filename: str,
    added_lines: list[Any],
    *,
    registry: RuleRegistry | None = None,
    include_suppressed: bool = False,
) -> list[dict[str, Any]]:
    """Detect potential security and quality problems in newly added lines."""
    if not isinstance(added_lines, list):
        raise ValueError("Added lines must be a list.")

    active_registry = registry if registry is not None else rule_registry
    normalized_lines = _normalize_added_lines(added_lines)
    enabled_rules = active_registry.list_rules(enabled_only=True)

    findings: list[dict[str, Any]] = []
    line_rules = [r for r in enabled_rules if r.line_checker is not None]
    file_rules = [r for r in enabled_rules if r.file_checker is not None]

    for index, (line_number, line) in enumerate(normalized_lines):
        stripped = line.strip()
        if not stripped:
            continue

        ctx = LineContext(
            filename=filename,
            line_number=line_number,
            line=line,
            stripped=stripped,
            index=index,
            all_lines=normalized_lines,
            is_test_file=False,
            is_comment=_is_comment_line(stripped, filename),
        )

        for rule in line_rules:
            result = rule.line_checker(ctx)  # type: ignore[misc]
            if result:
                findings.extend(result)

    for rule in file_rules:
        result = rule.file_checker(filename, normalized_lines)  # type: ignore[misc]
        if result:
            findings.extend(result)

    if not include_suppressed:
        findings = [f for f in findings if not f.get("suppressed", False)]

    return prioritize_findings(deduplicate_findings(findings))


def analyze_changed_files(
    analyzed_files: list[dict[str, Any]],
    *,
    registry: RuleRegistry | None = None,
    include_suppressed: bool = False,
) -> dict[str, Any]:
    """Run all enabled rules against the added lines of changed files."""
    if not isinstance(analyzed_files, list):
        raise ValueError("Analyzed files must be a list.")

    all_findings: list[dict[str, Any]] = []
    suppressed_count = 0

    for file_data in analyzed_files:
        if not isinstance(file_data, dict):
            raise ValueError("Each analyzed file must be a dictionary.")

        filename = file_data.get("filename") or "unknown"
        added_lines = file_data.get(
            "added_line_details",
            file_data.get("added_lines", []),
        )

        if not isinstance(added_lines, list):
            raise ValueError("Added lines must be a list.")

        file_findings = analyze_added_lines(
            filename,
            added_lines,
            registry=registry,
            include_suppressed=True,
        )
        for finding in file_findings:
            if finding.get("suppressed", False):
                suppressed_count += 1
                if include_suppressed:
                    all_findings.append(finding)
            else:
                all_findings.append(finding)

    final_findings = prioritize_findings(deduplicate_findings(all_findings))
    return summarize_findings(final_findings, suppressed_count=suppressed_count)
