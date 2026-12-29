"""Advisory repository security policy engine for PR Sentinel AI.

Policies evaluate review findings and produce clear recommendations (`pass`, `warn`,
`changes_recommended`) without ever auto-approving or blocking merges without humans.
"""

from __future__ import annotations

from typing import Any

DEFAULT_SECURITY_POLICY: dict[str, Any] = {
    "max_critical": 0,
    "max_high": 2,
    "min_security_score": 70,
    "flag_prompt_injection": True,
    "require_tests_for_sensitive_changes": True,
}


def merge_policy(overrides: dict[str, Any] | None = None) -> dict[str, Any]:
    """Merge optional per-repository policy overrides over safe defaults."""
    policy = dict(DEFAULT_SECURITY_POLICY)
    if not isinstance(overrides, dict):
        return policy
    for key in DEFAULT_SECURITY_POLICY:
        if key in overrides and overrides[key] is not None:
            policy[key] = overrides[key]
    return policy


def evaluate_security_policy(
    *,
    security_score: int,
    findings: list[dict[str, Any]],
    prompt_injection_detected: bool = False,
    policy_overrides: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Evaluate a completed review against security policy thresholds."""
    policy = merge_policy(policy_overrides)

    critical_count = sum(1 for f in findings if str(f.get("severity", "")).lower() == "critical")
    high_count = sum(1 for f in findings if str(f.get("severity", "")).lower() == "high")
    sensitive_count = sum(
        1
        for f in findings
        if str(f.get("category", "security")).lower() == "security"
        and str(f.get("severity", "")).lower() in {"critical", "high"}
    )

    violations: list[dict[str, Any]] = []

    if critical_count > int(policy["max_critical"]):
        violations.append(
            {
                "rule": "max_critical",
                "level": "block_advisory",
                "message": (
                    f"{critical_count} Critical finding(s) exceed policy limit "
                    f"({policy['max_critical']})."
                ),
            }
        )

    if high_count > int(policy["max_high"]):
        violations.append(
            {
                "rule": "max_high",
                "level": "warn",
                "message": (
                    f"{high_count} High finding(s) exceed policy limit ({policy['max_high']})."
                ),
            }
        )

    if int(security_score) < int(policy["min_security_score"]):
        violations.append(
            {
                "rule": "min_security_score",
                "level": "warn",
                "message": (
                    f"Security score {security_score}/100 is below threshold "
                    f"{policy['min_security_score']}/100."
                ),
            }
        )

    if bool(policy["flag_prompt_injection"]) and prompt_injection_detected:
        violations.append(
            {
                "rule": "flag_prompt_injection",
                "level": "block_advisory",
                "message": "Prompt-injection pattern detected in untrusted PR input.",
            }
        )

    if bool(policy["require_tests_for_sensitive_changes"]) and sensitive_count > 0:
        violations.append(
            {
                "rule": "require_tests_for_sensitive_changes",
                "level": "info",
                "message": (
                    f"{sensitive_count} high-impact security finding(s) detected; "
                    "add regression tests before merge."
                ),
            }
        )

    if any(v["level"] == "block_advisory" for v in violations):
        verdict = "changes_recommended"
    elif any(v["level"] == "warn" for v in violations):
        verdict = "warn"
    else:
        verdict = "pass"

    return {
        "verdict": verdict,
        "advisory_only": True,
        "policy": policy,
        "violations": violations,
    }
