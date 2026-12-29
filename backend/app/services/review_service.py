"""Pull request review orchestration combining diff, SAST rules, AST, taint, and Gemini AI."""

from __future__ import annotations

import time
from typing import Any

from backend.app.core.config import settings
from backend.app.services.ai_review_service import (
    ai_review_provider,
    detect_prompt_injection,
)
from backend.app.services.ast_analyzer import analyze_files_ast
from backend.app.services.diff_analyzer import analyze_files
from backend.app.services.github_service import GitHubAPIError, github_service
from backend.app.services.policy_engine import evaluate_security_policy
from backend.app.services.publisher_service import (
    build_suggested_test,
    extract_valid_diff_lines,
    validate_finding_position,
)
from backend.app.services.rule_engine import analyze_changed_files
from backend.app.services.rule_registry import (
    deduplicate_findings,
    prioritize_findings,
    summarize_findings,
)
from backend.app.services.taint_analyzer import analyze_files_taint


def _enrich_findings(
    findings: list[dict[str, Any]],
    diff_files: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Attach recommended test scenarios and diff-line validity flags to findings."""
    valid_map = extract_valid_diff_lines(diff_files)
    enriched: list[dict[str, Any]] = []
    for item in findings:
        copy = dict(item)
        copy.setdefault(
            "suggested_test",
            build_suggested_test(
                rule_id=str(copy.get("rule_id") or ""),
                category=str(copy.get("category") or "security"),
                filename=str(copy.get("filename") or ""),
            ),
        )
        if valid_map:
            copy["diff_position_valid"] = validate_finding_position(
                str(copy.get("filename") or ""),
                int(copy.get("line_number") or 1),
                valid_map,
            )
        else:
            copy.setdefault("diff_position_valid", True)
        enriched.append(copy)
    return enriched


def compute_security_score(combined_summary: dict[str, Any]) -> int:
    """Compute a 0-100 PR security posture score based on severity-weighted findings."""
    counts = combined_summary.get("severity_counts", {})
    penalty = (
        counts.get("Critical", 0) * 28
        + counts.get("High", 0) * 14
        + counts.get("Medium", 0) * 6
        + counts.get("Low", 0) * 2
    )
    return max(0, min(100, 100 - penalty))


async def analyze_source_code(
    *,
    filename: str,
    source_code: str,
    include_ai: bool = False,
    policy_overrides: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Run SAST rules, Python AST, taint analysis, prompt-injection scan, and optional AI review on a direct snippet."""
    started = time.perf_counter()
    lines = source_code.splitlines()
    added_line_details = [
        {"line_number": idx, "content": line}
        for idx, line in enumerate(lines, start=1)
    ]
    analyzed_files = [
        {
            "filename": filename,
            "status": "added",
            "source_code": source_code,
            "added_lines": lines,
            "added_line_details": added_line_details,
        }
    ]

    rule_analysis = analyze_changed_files(analyzed_files)
    ast_analysis = analyze_files_ast(analyzed_files)
    taint_analysis = analyze_files_taint(analyzed_files)

    merged = _enrich_findings(
        prioritize_findings(
            deduplicate_findings(
                rule_analysis["findings"]
                + ast_analysis["findings"]
                + taint_analysis["findings"]
            )
        ),
        diff_files=analyzed_files,
    )
    combined_analysis = summarize_findings(
        merged,
        suppressed_count=rule_analysis.get("suppressed_count", 0),
    )

    static_indicators = detect_prompt_injection(source_code)

    if include_ai:
        ai_review = await ai_review_provider.review_pull_request(
            repository="direct-scan/snippet",
            pull_number=0,
            pull_request_title=f"Direct scan: {filename}",
            files=[{"filename": filename, "status": "added", "source_code": source_code}],
            static_findings=merged,
        )
        all_indicators = sorted(
            set(static_indicators) | set(ai_review.get("prompt_injection_indicators") or [])
        )
        ai_review["prompt_injection_detected"] = bool(all_indicators)
        ai_review["prompt_injection_indicators"] = all_indicators
    else:
        ai_review = {
            "status": "skipped",
            "provider": settings.active_llm_provider(),
            "model": settings.OPENAI_MODEL
            if settings.active_llm_provider() == "openai_compatible"
            else settings.GEMINI_MODEL,
            "available": bool(settings.GEMINI_API_KEY or settings.OPENAI_API_KEY),
            "message": "AI review was not requested for this scan.",
            "prompt_injection_detected": bool(static_indicators),
            "prompt_injection_indicators": static_indicators,
            "tokens_input": 0,
            "tokens_output": 0,
            "estimated_cost_usd": 0.0,
            "recommendations": [],
            "missing_tests": [],
            "maintainability_notes": [],
            "security_highlights": [],
        }

    score = compute_security_score(combined_analysis)
    policy_result = evaluate_security_policy(
        security_score=score,
        findings=merged,
        prompt_injection_detected=bool(ai_review.get("prompt_injection_detected")),
        policy_overrides=policy_overrides,
    )
    duration_ms = int((time.perf_counter() - started) * 1000)

    return {
        "filename": filename,
        "lines_scanned": len(lines),
        "security_score": score,
        "duration_ms": duration_ms,
        "policy": policy_result,
        "rule_analysis": rule_analysis,
        "ast_analysis": ast_analysis,
        "taint_analysis": taint_analysis,
        "combined_analysis": combined_analysis,
        "ai_review": ai_review,
    }


async def review_pull_request(
    owner: str,
    repo: str,
    pull_number: int,
    *,
    include_ai: bool = False,
    policy_overrides: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Fetch pull request details and analyze changed files with multi-stage engines."""
    started = time.perf_counter()
    try:
        # Step 1: Fetch pull request metadata.
        pull_request = await github_service.get_pull_request(
            owner=owner,
            repo=repo,
            pull_number=pull_number,
        )

        # Step 2: Fetch all changed files.
        changed_files = await github_service.get_pull_request_files(
            owner=owner,
            repo=repo,
            pull_number=pull_number,
        )

        # Step 3: Analyze the Git diff.
        diff_analysis = analyze_files(changed_files)

        # Step 4: Run security and code-quality rule engine (v1 preserved cleanly).
        rule_analysis = analyze_changed_files(diff_analysis["files"])

        # Step 5: Run Python AST and lightweight taint analysis.
        ast_analysis = analyze_files_ast(diff_analysis["files"])
        taint_analysis = analyze_files_taint(diff_analysis["files"])

        merged_findings = _enrich_findings(
            prioritize_findings(
                deduplicate_findings(
                    rule_analysis["findings"]
                    + ast_analysis["findings"]
                    + taint_analysis["findings"]
                )
            ),
            diff_files=diff_analysis["files"],
        )
        combined_analysis = summarize_findings(
            merged_findings,
            suppressed_count=rule_analysis.get("suppressed_count", 0),
        )

        # Detect prompt-injection patterns in PR title/body/patches even when AI is skipped
        raw_pr_text = "\n".join(
            [
                str(pull_request.get("title") or ""),
                str(pull_request.get("body") or ""),
                *(str(f.get("patch") or "") for f in changed_files),
            ]
        )
        static_indicators = detect_prompt_injection(raw_pr_text)

        # Step 6: Optional multi-provider AI review (graceful fallback if unavailable).
        if include_ai:
            ai_review = await ai_review_provider.review_pull_request(
                repository=f"{owner}/{repo}",
                pull_number=pull_number,
                pull_request_title=pull_request.get("title"),
                files=changed_files,
                static_findings=merged_findings,
            )
            all_indicators = sorted(
                set(static_indicators) | set(ai_review.get("prompt_injection_indicators") or [])
            )
            ai_review["prompt_injection_detected"] = bool(all_indicators)
            ai_review["prompt_injection_indicators"] = all_indicators
        else:
            ai_review = {
                "status": "skipped",
                "provider": settings.active_llm_provider(),
                "model": settings.OPENAI_MODEL
                if settings.active_llm_provider() == "openai_compatible"
                else settings.GEMINI_MODEL,
                "available": bool(settings.GEMINI_API_KEY or settings.OPENAI_API_KEY),
                "message": "AI review was not requested. Enable include_ai=true to run AI analysis.",
                "prompt_injection_detected": bool(static_indicators),
                "prompt_injection_indicators": static_indicators,
                "tokens_input": 0,
                "tokens_output": 0,
                "estimated_cost_usd": 0.0,
                "recommendations": [],
                "missing_tests": [],
                "maintainability_notes": [],
                "security_highlights": [],
            }

        score = compute_security_score(combined_analysis)
        policy_result = evaluate_security_policy(
            security_score=score,
            findings=merged_findings,
            prompt_injection_detected=bool(ai_review.get("prompt_injection_detected")),
            policy_overrides=policy_overrides,
        )
        duration_ms = int((time.perf_counter() - started) * 1000)

        # Step 7: Prepare the structured response (100% backward-compatible with v1).
        return {
            "message": "Pull request fetched successfully.",
            "repository": f"{owner}/{repo}",
            "pull_number": pull_number,
            "status": "fetched",
            "security_score": score,
            "duration_ms": duration_ms,
            "policy": policy_result,
            "pull_request": {
                "title": pull_request.get("title"),
                "state": pull_request.get("state"),
                "html_url": pull_request.get("html_url"),
                "user": (
                    pull_request.get("user", {}).get("login")
                    if isinstance(pull_request.get("user"), dict)
                    else None
                ),
                "base_branch": (
                    pull_request.get("base", {}).get("ref")
                    if isinstance(pull_request.get("base"), dict)
                    else None
                ),
                "head_branch": (
                    pull_request.get("head", {}).get("ref")
                    if isinstance(pull_request.get("head"), dict)
                    else None
                ),
                "head_sha": (
                    pull_request.get("head", {}).get("sha")
                    if isinstance(pull_request.get("head"), dict)
                    else None
                ),
            },
            "files_changed": len(changed_files),
            "diff_analysis": diff_analysis,
            "rule_analysis": rule_analysis,
            "ast_analysis": ast_analysis,
            "taint_analysis": taint_analysis,
            "combined_analysis": combined_analysis,
            "ai_review": ai_review,
            "github_rate_limit": github_service.last_rate_limit,
            "files": [
                {
                    "filename": file.get("filename"),
                    "status": file.get("status"),
                    "additions": file.get("additions"),
                    "deletions": file.get("deletions"),
                    "changes": file.get("changes"),
                    "patch": file.get("patch"),
                }
                for file in changed_files
            ],
        }

    except GitHubAPIError:
        raise
