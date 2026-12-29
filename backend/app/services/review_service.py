"""Pull request review orchestration combining diff, SAST rules, AST, taint, and Gemini AI."""

from __future__ import annotations

from typing import Any

from backend.app.core.config import settings
from backend.app.services.ai_review_service import ai_review_provider
from backend.app.services.ast_analyzer import analyze_files_ast
from backend.app.services.diff_analyzer import analyze_files
from backend.app.services.github_service import GitHubAPIError, github_service
from backend.app.services.rule_engine import analyze_changed_files
from backend.app.services.rule_registry import (
    deduplicate_findings,
    prioritize_findings,
    summarize_findings,
)
from backend.app.services.taint_analyzer import analyze_files_taint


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
) -> dict[str, Any]:
    """Run SAST rules, Python AST, taint analysis, and optional AI review on a direct snippet."""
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

    merged = prioritize_findings(
        deduplicate_findings(
            rule_analysis["findings"]
            + ast_analysis["findings"]
            + taint_analysis["findings"]
        )
    )
    combined_analysis = summarize_findings(
        merged,
        suppressed_count=rule_analysis.get("suppressed_count", 0),
    )

    if include_ai:
        ai_review = await ai_review_provider.review_pull_request(
            repository="direct-scan/snippet",
            pull_number=0,
            pull_request_title=f"Direct scan: {filename}",
            files=[{"filename": filename, "status": "added", "source_code": source_code}],
            static_findings=merged,
        )
    else:
        ai_review = {
            "status": "skipped",
            "provider": "gemini",
            "model": settings.GEMINI_MODEL,
            "available": bool(settings.GEMINI_API_KEY),
            "message": "AI review was not requested for this scan.",
            "prompt_injection_detected": False,
            "prompt_injection_indicators": [],
            "recommendations": [],
            "missing_tests": [],
            "maintainability_notes": [],
            "security_highlights": [],
        }

    return {
        "filename": filename,
        "lines_scanned": len(lines),
        "security_score": compute_security_score(combined_analysis),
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
) -> dict[str, Any]:
    """Fetch pull request details and analyze changed files with multi-stage engines."""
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

        merged_findings = prioritize_findings(
            deduplicate_findings(
                rule_analysis["findings"]
                + ast_analysis["findings"]
                + taint_analysis["findings"]
            )
        )
        combined_analysis = summarize_findings(
            merged_findings,
            suppressed_count=rule_analysis.get("suppressed_count", 0),
        )

        # Step 6: Optional Gemini AI review (graceful fallback if unavailable).
        if include_ai:
            ai_review = await ai_review_provider.review_pull_request(
                repository=f"{owner}/{repo}",
                pull_number=pull_number,
                pull_request_title=pull_request.get("title"),
                files=changed_files,
                static_findings=merged_findings,
            )
        else:
            ai_review = {
                "status": "skipped",
                "provider": "gemini",
                "model": settings.GEMINI_MODEL,
                "available": bool(settings.GEMINI_API_KEY),
                "message": "AI review was not requested. Enable include_ai=true to run Gemini analysis.",
                "prompt_injection_detected": False,
                "prompt_injection_indicators": [],
                "recommendations": [],
                "missing_tests": [],
                "maintainability_notes": [],
                "security_highlights": [],
            }

        # Step 7: Prepare the structured response (100% backward-compatible with v1).
        return {
            "message": "Pull request fetched successfully.",
            "repository": f"{owner}/{repo}",
            "pull_number": pull_number,
            "status": "fetched",
            "security_score": compute_security_score(combined_analysis),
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
