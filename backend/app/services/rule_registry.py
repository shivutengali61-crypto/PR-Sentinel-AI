"""Extensible security and code-quality rule registry with CWE/OWASP metadata and risk scoring."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

SEVERITY_RANK: dict[str, int] = {
    "Critical": 4,
    "High": 3,
    "Medium": 2,
    "Low": 1,
}

SEVERITY_BASE_SCORE: dict[str, float] = {
    "Critical": 9.5,
    "High": 7.5,
    "Medium": 5.0,
    "Low": 2.5,
}

CONFIDENCE_MULTIPLIER: dict[str, float] = {
    "high": 1.0,
    "medium": 0.85,
    "low": 0.65,
}

CONFIDENCE_NUMERIC: dict[str, float] = {
    "high": 0.92,
    "medium": 0.72,
    "low": 0.45,
}

TEST_FILE_PATTERN = re.compile(
    r"(?:^|/)(?:tests?|__tests__|spec|fixtures)(?:/|$)"
    r"|(?:^|/)test_[^/]+\.py$"
    r"|_test\.py$"
    r"|\.(?:test|spec)\.(?:[jt]sx?|mjs|cjs)$",
    re.IGNORECASE,
)

SENSITIVE_FILE_PATTERN = re.compile(
    r"(?:auth|login|password|secret|token|cred|oauth|jwt|crypt|security|admin|payment|billing|db|sql|database|config|settings|middleware|permission|session)",
    re.IGNORECASE,
)

SUPPRESSION_PATTERN = re.compile(
    r"(?:#|//)\s*(?:nosec|pr-sentinel:\s*ignore)(?:\s*[:=]?\s*([A-Za-z0-9_,\s-]+))?",
    re.IGNORECASE,
)


def is_test_file(filename: str) -> bool:
    """Return True when filename looks like an automated test or fixture file."""
    if not filename:
        return False
    normalized = filename.replace("\\", "/")
    return bool(TEST_FILE_PATTERN.search(normalized))


def is_sensitive_file(filename: str) -> bool:
    """Return True when filename likely belongs to a security-sensitive module."""
    if not filename:
        return False
    return bool(SENSITIVE_FILE_PATTERN.search(filename))


def parse_suppression_ids(line: str) -> set[str] | None:
    """
    Parse inline suppression comments such as:
    - ``# nosec`` -> empty set meaning suppress all rules on this line
    - ``# nosec SEC002, SEC007`` -> ``{"SEC002", "SEC007"}``
    - ``// pr-sentinel: ignore SEC011`` -> ``{"SEC011"}``
    Returns None when no suppression marker exists on the line.
    """
    match = SUPPRESSION_PATTERN.search(line)
    if not match:
        return None
    raw_ids = match.group(1)
    if not raw_ids or not raw_ids.strip():
        return set()
    ids = {
        token.strip().upper()
        for token in re.split(r"[\s,]+", raw_ids.strip())
        if re.fullmatch(r"(?:SEC|QUAL|AST|TAINT)\d{3}", token.strip().upper())
    }
    return ids


def is_rule_suppressed(line: str, rule_id: str) -> bool:
    """Check whether rule_id is explicitly suppressed by an inline comment on line."""
    suppressed_ids = parse_suppression_ids(line)
    if suppressed_ids is None:
        return False
    if len(suppressed_ids) == 0:
        return True
    return rule_id.upper() in suppressed_ids


def compute_fingerprint(rule_id: str, filename: str, code: str) -> str:
    """Generate a stable SHA-256 fingerprint for finding deduplication across scans."""
    normalized_code = re.sub(r"\s+", " ", (code or "").strip())
    payload = f"{rule_id.upper()}|{filename}|{normalized_code}".encode()
    return hashlib.sha256(payload).hexdigest()[:16]


def compute_risk_score(
    severity: str,
    confidence: str,
    filename: str,
    rule_id: str = "",
) -> float:
    """Calculate a normalized 0.0-10.0 risk score for intelligent vulnerability prioritization."""
    base = SEVERITY_BASE_SCORE.get(severity, 5.0)
    conf_factor = CONFIDENCE_MULTIPLIER.get(confidence.lower(), 0.8)
    score = base * conf_factor

    if is_sensitive_file(filename):
        score += 0.6

    # Reduce noise for test files, except hardcoded secrets (still critical)
    if is_test_file(filename) and rule_id not in {"SEC001", "SEC016"}:
        score *= 0.65

    return round(min(10.0, max(0.5, score)), 2)


def build_finding(
    *,
    rule_id: str,
    severity: str,
    title: str,
    message: str,
    recommendation: str,
    filename: str,
    line_number: int,
    line: str,
    category: str = "security",
    cwe_id: str | None = None,
    cwe_name: str | None = None,
    owasp_category: str | None = None,
    confidence: str = "high",
    source: str = "rule_engine",
    evidence: str | None = None,
    suppressed: bool = False,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a standardized, enriched finding dictionary backward-compatible with v1."""
    stripped_code = line.strip()
    conf_level = confidence.lower() if confidence else "medium"
    test_file = is_test_file(filename)

    finding: dict[str, Any] = {
        # Legacy v1 fields (preserved verbatim)
        "rule_id": rule_id,
        "severity": severity,
        "title": title,
        "message": message,
        "recommendation": recommendation,
        "filename": filename,
        "line_number": line_number,
        "code": stripped_code,
        # Enriched v2 fields
        "category": category,
        "cwe_id": cwe_id,
        "cwe_name": cwe_name,
        "owasp_category": owasp_category,
        "confidence": conf_level,
        "confidence_score": CONFIDENCE_NUMERIC.get(conf_level, 0.72),
        "risk_score": compute_risk_score(severity, conf_level, filename, rule_id),
        "source": source,
        "fingerprint": compute_fingerprint(rule_id, filename, stripped_code),
        "evidence": evidence if evidence is not None else stripped_code,
        "is_test_file": test_file,
        "suppressed": suppressed,
    }
    if extra:
        finding.update(extra)
    return finding


@dataclass
class LineContext:
    """Context passed to registered line-level security/quality rules."""

    filename: str
    line_number: int
    line: str
    stripped: str
    index: int
    all_lines: list[tuple[int, str]]
    is_test_file: bool
    is_comment: bool


LineChecker = Callable[[LineContext], list[dict[str, Any]]]
FileChecker = Callable[[str, list[tuple[int, str]]], list[dict[str, Any]]]


@dataclass
class RuleDefinition:
    """Metadata and execution hook for a single SAST or code-quality rule."""

    rule_id: str
    category: str
    default_severity: str
    title: str
    message: str
    recommendation: str
    cwe_id: str | None = None
    cwe_name: str | None = None
    owasp_category: str | None = None
    confidence: str = "high"
    languages: list[str] = field(default_factory=lambda: ["python", "javascript", "typescript"])
    tags: list[str] = field(default_factory=list)
    enabled: bool = True
    line_checker: LineChecker | None = None
    file_checker: FileChecker | None = None

    def to_metadata(self) -> dict[str, Any]:
        """Serialize rule metadata for API and dashboard display."""
        return {
            "rule_id": self.rule_id,
            "category": self.category,
            "severity": self.default_severity,
            "title": self.title,
            "message": self.message,
            "recommendation": self.recommendation,
            "cwe_id": self.cwe_id,
            "cwe_name": self.cwe_name,
            "owasp_category": self.owasp_category,
            "confidence": self.confidence,
            "languages": list(self.languages),
            "tags": list(self.tags),
            "enabled": self.enabled,
        }


class RuleRegistry:
    """Central registry managing security and quality rules dynamically."""

    def __init__(self) -> None:
        self._rules: dict[str, RuleDefinition] = {}

    def register(self, rule: RuleDefinition, *, overwrite: bool = False) -> RuleDefinition:
        if rule.rule_id in self._rules and not overwrite:
            raise ValueError(f"Rule '{rule.rule_id}' is already registered.")
        self._rules[rule.rule_id] = rule
        return rule

    def unregister(self, rule_id: str) -> bool:
        return self._rules.pop(rule_id, None) is not None

    def get(self, rule_id: str) -> RuleDefinition | None:
        return self._rules.get(rule_id)

    def set_enabled(self, rule_id: str, enabled: bool) -> bool:
        rule = self._rules.get(rule_id)
        if not rule:
            return False
        rule.enabled = enabled
        return True

    def list_rules(
        self,
        *,
        category: str | None = None,
        severity: str | None = None,
        enabled_only: bool = False,
    ) -> list[RuleDefinition]:
        rules = list(self._rules.values())
        if category:
            rules = [r for r in rules if r.category.lower() == category.lower()]
        if severity:
            rules = [r for r in rules if r.default_severity.lower() == severity.lower()]
        if enabled_only:
            rules = [r for r in rules if r.enabled]
        return sorted(rules, key=lambda r: r.rule_id)

    def to_metadata_list(
        self,
        *,
        category: str | None = None,
        severity: str | None = None,
        enabled_only: bool = False,
    ) -> list[dict[str, Any]]:
        return [
            r.to_metadata()
            for r in self.list_rules(
                category=category,
                severity=severity,
                enabled_only=enabled_only,
            )
        ]

    def __len__(self) -> int:
        return len(self._rules)


def deduplicate_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """
    Deduplicate findings that share the same rule_id, filename, and line_number,
    preferring higher confidence / richer evidence when merging duplicates.
    """
    seen: dict[tuple[str, str, int], dict[str, Any]] = {}
    for finding in findings:
        key = (
            str(finding.get("rule_id", "")),
            str(finding.get("filename", "")),
            int(finding.get("line_number") or 0),
        )
        existing = seen.get(key)
        if existing is None:
            seen[key] = finding
            continue
        # Keep the higher-confidence / higher-risk version
        existing_score = (
            float(existing.get("confidence_score", 0.0)),
            float(existing.get("risk_score", 0.0)),
        )
        new_score = (
            float(finding.get("confidence_score", 0.0)),
            float(finding.get("risk_score", 0.0)),
        )
        if new_score > existing_score:
            seen[key] = finding
    return list(seen.values())


def prioritize_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Sort findings by severity rank, risk score, filename, and line number."""
    return sorted(
        findings,
        key=lambda f: (
            -float(f.get("risk_score", 0.0)),
            -SEVERITY_RANK.get(str(f.get("severity", "Low")), 0),
            str(f.get("filename", "")),
            int(f.get("line_number") or 0),
            str(f.get("rule_id", "")),
        ),
    )


def summarize_findings(
    findings: list[dict[str, Any]],
    *,
    suppressed_count: int = 0,
) -> dict[str, Any]:
    """Build aggregate counts and risk metrics compatible with v1 rule_analysis output."""
    severity_counts = {
        "Critical": 0,
        "High": 0,
        "Medium": 0,
        "Low": 0,
    }
    category_counts: dict[str, int] = {}
    rules_triggered: dict[str, int] = {}
    risk_scores: list[float] = []

    for finding in findings:
        sev = finding.get("severity", "Low")
        if sev in severity_counts:
            severity_counts[sev] += 1
        category = finding.get("category", "security")
        category_counts[category] = category_counts.get(category, 0) + 1
        rule_id = finding.get("rule_id", "UNKNOWN")
        rules_triggered[rule_id] = rules_triggered.get(rule_id, 0) + 1
        risk_scores.append(float(finding.get("risk_score", 0.0)))

    return {
        "total_findings": len(findings),
        "severity_counts": severity_counts,
        "category_counts": category_counts,
        "rules_triggered": rules_triggered,
        "risk_score_max": round(max(risk_scores), 2) if risk_scores else 0.0,
        "risk_score_avg": round(sum(risk_scores) / len(risk_scores), 2) if risk_scores else 0.0,
        "suppressed_count": suppressed_count,
        "findings": findings,
    }
