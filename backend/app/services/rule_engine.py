
"""Rule-based security and code-quality checks for pull request changes."""

import re
from typing import Any


# SEC001: Detect possible hardcoded credentials.
SECRET_PATTERN = re.compile(
    r"""(?i)\b(api_key|secret_key|password|passwd|access_token)\b"""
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
}


# SEC002: Detect dangerous dynamic execution.
DANGEROUS_EXECUTION_PATTERN = re.compile(
    r"\b(eval|exec)\s*\("
)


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
]


# SEC004: Detect common path traversal sequences.
PATH_TRAVERSAL_PATTERN = re.compile(
    r"""(?i)(?:\.\.[/\\]|%2e%2e(?:%2f|%5c))"""
)


# SEC005: Detect potentially unsafe deserialization.
INSECURE_DESERIALIZATION_PATTERN = re.compile(
    r"\b(?:pickle\s*\.\s*(?:loads|load)|yaml\s*\.\s*load)\s*\("
)


# SEC006: Detect potentially unsafe server-side HTTP requests.
SSRF_PATTERN = re.compile(
    r"\b(?:requests|httpx)\s*\.\s*"
    r"(?:get|post|put|delete|patch|request)\s*"
    r"\(\s*([A-Za-z_]\w*)"
)


# SEC007: Detect potential command injection.
COMMAND_INJECTION_PATTERNS = [
    re.compile(r"\bos\s*\.\s*system\s*\("),
    re.compile(
        r"\bsubprocess\s*\.\s*(?:run|Popen)\s*\("
        r".*?\bshell\s*=\s*True\b"
    ),
]


# SEC008: Detect insecure temporary file creation.
INSECURE_TEMP_FILE_PATTERN = re.compile(
    r"\btempfile\s*\.\s*mktemp\s*\("
)


# SEC009: Detect disabled TLS certificate verification.
INSECURE_TLS_PATTERN = re.compile(
    r"\b(?:requests|httpx)\s*\.\s*"
    r"(?:get|post|put|delete|patch|request)\s*"
    r"\([^)]*\bverify\s*=\s*False\b"
)


# SEC010: Detect weak cryptographic hashing algorithms.
WEAK_CRYPTO_HASH_PATTERN = re.compile(
    r"\bhashlib\s*\.\s*(?:md5|sha1)\s*\("
)


def _finding(
    rule_id: str,
    severity: str,
    title: str,
    message: str,
    recommendation: str,
    filename: str,
    line_number: int,
    line: str,
) -> dict[str, Any]:
    """Build a consistent finding response."""

    return {
        "rule_id": rule_id,
        "severity": severity,
        "title": title,
        "message": message,
        "recommendation": recommendation,
        "filename": filename,
        "line_number": line_number,
        "code": line.strip(),
    }


def _normalize_added_lines(
    added_lines: list[Any],
) -> list[tuple[int, str]]:
    """Normalize added lines into (line_number, content) pairs."""

    normalized = []

    for index, item in enumerate(added_lines, start=1):

        if isinstance(item, str):
            line_number = index
            content = item

        elif isinstance(item, dict):
            content = item.get("content")
            line_number = item.get("line_number")

            if not isinstance(content, str):
                raise ValueError(
                    "Added line content must be a string."
                )

            if (
                not isinstance(line_number, int)
                or isinstance(line_number, bool)
                or line_number < 1
            ):
                line_number = index

        else:
            raise ValueError(
                "Each added line must be a string or dictionary."
            )

        normalized.append((line_number, content))

    return normalized


def analyze_added_lines(
    filename: str,
    added_lines: list[Any],
) -> list[dict[str, Any]]:
    """Detect potential problems in newly added lines."""

    if not isinstance(added_lines, list):
        raise ValueError("Added lines must be a list.")

    findings = []

    normalized_lines = _normalize_added_lines(added_lines)

    for line_number, line in normalized_lines:
        stripped = line.strip()

        if not stripped or stripped.startswith("#"):
            continue

        # Rule 1: Potential hardcoded credentials.
        secret_match = SECRET_PATTERN.search(line)

        if secret_match:
            value = secret_match.group(2).lower()

            if value not in PLACEHOLDER_VALUES:
                findings.append(
                    _finding(
                        "SEC001",
                        "Critical",
                        "Possible hardcoded secret",
                        "A credential-like value appears directly in source code.",
                        "Move the secret to an environment variable or secret manager.",
                        filename,
                        line_number,
                        line,
                    )
                )

        # Rule 2: Dangerous dynamic execution.
        if DANGEROUS_EXECUTION_PATTERN.search(line):
            findings.append(
                _finding(
                    "SEC002",
                    "High",
                    "Dangerous dynamic execution",
                    "eval() or exec() can execute dynamically supplied code.",
                    "Avoid dynamic execution. Use a safe parser or explicit logic.",
                    filename,
                    line_number,
                    line,
                )
            )

        # Rule 3: Potential SQL injection.
        if any(
            pattern.search(line)
            for pattern in SQL_INJECTION_PATTERNS
        ):
            findings.append(
                _finding(
                    "SEC003",
                    "High",
                    "Potential SQL injection",
                    "SQL execution appears to use string formatting or interpolation.",
                    "Use parameterized SQL queries instead of building SQL strings.",
                    filename,
                    line_number,
                    line,
                )
            )

        # Rule 4: Path traversal detection.
        if PATH_TRAVERSAL_PATTERN.search(line):
            findings.append(
                _finding(
                    "SEC004",
                    "High",
                    "Potential path traversal",
                    "A path traversal sequence may allow access outside the intended directory.",
                    "Resolve and validate user-controlled paths against an allowed base directory.",
                    filename,
                    line_number,
                    line,
                )
            )

        # Rule 5: Insecure deserialization.
        if INSECURE_DESERIALIZATION_PATTERN.search(line):
            findings.append(
                _finding(
                    "SEC005",
                    "High",
                    "Potential insecure deserialization",
                    "pickle.load(), pickle.loads(), or yaml.load() may process untrusted data unsafely.",
                    "Avoid deserializing untrusted data with pickle. Use yaml.safe_load() for YAML and validate input sources.",
                    filename,
                    line_number,
                    line,
                )
            )

        # Rule 6: Potential Server-Side Request Forgery.
        if SSRF_PATTERN.search(line):
            findings.append(
                _finding(
                    "SEC006",
                    "High",
                    "Potential Server-Side Request Forgery (SSRF)",
                    "An HTTP request uses a variable URL that may be controlled by an untrusted user.",
                    "Validate and restrict destination URLs. Block private, loopback, and link-local IP addresses, and use an allowlist of trusted hosts.",
                    filename,
                    line_number,
                    line,
                )
            )

        # Rule 7: Potential command injection.
        if any(
            pattern.search(line)
            for pattern in COMMAND_INJECTION_PATTERNS
        ):
            findings.append(
                _finding(
                    "SEC007",
                    "High",
                    "Potential command injection",
                    "An operating-system command may be executed through an unsafe shell call.",
                    "Avoid os.system(). Use subprocess with shell=False and pass command arguments as a list. Never pass untrusted input directly to a shell.",
                    filename,
                    line_number,
                    line,
                )
            )

        # Rule 8: Insecure temporary file creation.
        if INSECURE_TEMP_FILE_PATTERN.search(line):
            findings.append(
                _finding(
                    "SEC008",
                    "High",
                    "Insecure temporary file creation",
                    "tempfile.mktemp() generates a temporary filename without securely creating the file, potentially introducing a race condition.",
                    "Use tempfile.NamedTemporaryFile() or tempfile.TemporaryFile() to create temporary files securely.",
                    filename,
                    line_number,
                    line,
                )
            )

        # Rule 9: Insecure TLS certificate verification.
        if INSECURE_TLS_PATTERN.search(line):
            findings.append(
                _finding(
                    "SEC009",
                    "High",
                    "Insecure TLS certificate verification",
                    "TLS certificate verification is disabled, which may expose HTTPS requests to man-in-the-middle attacks.",
                    "Keep certificate verification enabled. Configure a trusted CA bundle if needed.",
                    filename,
                    line_number,
                    line,
                )
            )

        # Rule 10: Weak cryptographic hashing.
        if WEAK_CRYPTO_HASH_PATTERN.search(line):
            findings.append(
                _finding(
                    "SEC010",
                    "Medium",
                    "Weak cryptographic hash",
                    "The code uses MD5 or SHA-1, which are unsuitable for security-sensitive hashing.",
                    "Use SHA-256 or SHA-3 for general integrity hashing. For passwords, use Argon2id, scrypt, or bcrypt.",
                    filename,
                    line_number,
                    line,
                )
            )

        # Rule 11: Debug output.
        if any(
            pattern.search(line)
            for pattern in DEBUG_PATTERNS
        ):
            findings.append(
                _finding(
                    "QUAL001",
                    "Low",
                    "Debug statement detected",
                    "Debug output may expose information or clutter production logs.",
                    "Remove the debug statement or use structured application logging.",
                    filename,
                    line_number,
                    line,
                )
            )

    # Rule 12: Empty exception handler.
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
                        _finding(
                            "QUAL002",
                            "Medium",
                            "Empty exception handler",
                            "The exception is caught and silently ignored.",
                            "Handle the exception, log it, or re-raise it.",
                            filename,
                            line_number,
                            line,
                        )
                    )

                break

    return findings


def analyze_changed_files(
    analyzed_files: list[dict[str, Any]],
) -> dict[str, Any]:
    """Run all rules against the added lines of changed files."""

    if not isinstance(analyzed_files, list):
        raise ValueError("Analyzed files must be a list.")

    all_findings = []

    for file_data in analyzed_files:
        if not isinstance(file_data, dict):
            raise ValueError(
                "Each analyzed file must be a dictionary."
            )

        filename = file_data.get("filename") or "unknown"

        added_lines = file_data.get(
            "added_line_details",
            file_data.get("added_lines", []),
        )

        if not isinstance(added_lines, list):
            raise ValueError("Added lines must be a list.")

        all_findings.extend(
            analyze_added_lines(filename, added_lines)
        )

    severity_counts = {
        "Critical": 0,
        "High": 0,
        "Medium": 0,
        "Low": 0,
    }

    for finding in all_findings:
        severity_counts[finding["severity"]] += 1

    return {
        "total_findings": len(all_findings),
        "severity_counts": severity_counts,
        "findings": all_findings,
    }
