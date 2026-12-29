"""Persistence helpers for storing reviews, findings, AI recommendations, and audit logs."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from sqlalchemy.orm import Session

from backend.app.db.models import (
    AIRecommendationRecord,
    AuditLog,
    Finding,
    Repository,
    Review,
    User,
)


def log_audit_event(
    db: Session,
    *,
    action: str,
    resource_type: str,
    resource_id: str | None = None,
    actor: User | None = None,
    details: dict[str, Any] | None = None,
    ip_address: str | None = None,
) -> AuditLog:
    entry = AuditLog(
        actor_id=actor.id if actor else None,
        actor_email=actor.email if actor else None,
        action=action,
        resource_type=resource_type,
        resource_id=str(resource_id) if resource_id is not None else None,
        details_json=details,
        ip_address=ip_address,
    )
    db.add(entry)
    db.commit()
    db.refresh(entry)
    return entry


def persist_review_result(
    db: Session,
    *,
    result: dict[str, Any],
    review_type: str = "pull_request",
    user: User | None = None,
) -> Review:
    """Persist a completed PR or direct-snippet scan result along with all findings and AI notes."""
    repository_full = result.get("repository") or "direct-scan/snippet"
    owner, _, repo_name = repository_full.partition("/")

    repo_ref: Repository | None = None
    if review_type != "snippet" and owner and repo_name:
        repo_ref = (
            db.query(Repository)
            .filter(Repository.owner == owner, Repository.name == repo_name)
            .first()
        )
        if repo_ref:
            repo_ref.last_reviewed_at = datetime.now(UTC)

    pr_meta = result.get("pull_request") or {}
    diff_meta = result.get("diff_analysis") or {}
    combined = result.get("combined_analysis") or result.get("rule_analysis") or {}
    sev_counts = combined.get("severity_counts") or {}
    ai_review = result.get("ai_review") or {}

    policy = result.get("policy") or {}

    review = Review(
        repository_id=repo_ref.id if repo_ref else None,
        repository=repository_full,
        pull_number=int(result.get("pull_number") or 0),
        review_type=review_type,
        pr_title=pr_meta.get("title") or result.get("filename"),
        pr_state=pr_meta.get("state") or ("scanned" if review_type == "snippet" else None),
        pr_url=pr_meta.get("html_url"),
        pr_author=pr_meta.get("user") or (user.full_name if user else None),
        base_branch=pr_meta.get("base_branch"),
        head_branch=pr_meta.get("head_branch"),
        head_sha=pr_meta.get("head_sha"),
        status="completed",
        files_changed=int(result.get("files_changed") or (1 if review_type == "snippet" else 0)),
        total_additions=int(diff_meta.get("total_additions") or result.get("lines_scanned") or 0),
        total_deletions=int(diff_meta.get("total_deletions") or 0),
        total_findings=int(combined.get("total_findings") or 0),
        critical_count=int(sev_counts.get("Critical") or 0),
        high_count=int(sev_counts.get("High") or 0),
        medium_count=int(sev_counts.get("Medium") or 0),
        low_count=int(sev_counts.get("Low") or 0),
        suppressed_count=int(combined.get("suppressed_count") or 0),
        security_score=int(result.get("security_score", 100)),
        risk_score_max=float(combined.get("risk_score_max") or 0.0),
        duration_ms=int(result.get("duration_ms") or 0),
        ai_status=str(ai_review.get("status") or "skipped"),
        ai_provider=ai_review.get("provider"),
        ai_model=ai_review.get("model"),
        ai_tokens_input=int(ai_review.get("tokens_input") or 0),
        ai_tokens_output=int(ai_review.get("tokens_output") or 0),
        ai_estimated_cost_usd=float(ai_review.get("estimated_cost_usd") or 0.0),
        ai_summary=ai_review.get("summary"),
        ai_risk_level=ai_review.get("risk_level"),
        ai_missing_tests_json=ai_review.get("missing_tests") or [],
        ai_maintainability_json=ai_review.get("maintainability_notes") or [],
        ai_security_highlights_json=ai_review.get("security_highlights") or [],
        prompt_injection_detected=bool(ai_review.get("prompt_injection_detected")),
        prompt_injection_indicators_json=ai_review.get("prompt_injection_indicators") or [],
        policy_verdict=str(policy.get("verdict") or "pass"),
        policy_violations_json=policy.get("violations") or [],
        created_by_id=user.id if user else None,
    )
    db.add(review)
    db.flush()

    for f in combined.get("findings") or []:
        db.add(
            Finding(
                review_id=review.id,
                rule_id=str(f.get("rule_id") or "UNKNOWN"),
                severity=str(f.get("severity") or "Low"),
                category=str(f.get("category") or "security"),
                title=str(f.get("title") or "Finding"),
                message=str(f.get("message") or ""),
                recommendation=str(f.get("recommendation") or ""),
                suggested_test=f.get("suggested_test"),
                filename=str(f.get("filename") or "unknown"),
                line_number=int(f.get("line_number") or 1),
                diff_position_valid=bool(f.get("diff_position_valid", True)),
                code=str(f.get("code") or ""),
                evidence=f.get("evidence"),
                cwe_id=f.get("cwe_id"),
                cwe_name=f.get("cwe_name"),
                owasp_category=f.get("owasp_category"),
                confidence=str(f.get("confidence") or "medium"),
                confidence_score=float(f.get("confidence_score") or 0.7),
                risk_score=float(f.get("risk_score") or 5.0),
                source=str(f.get("source") or "rule_engine"),
                fingerprint=str(f.get("fingerprint") or ""),
                is_test_file=bool(f.get("is_test_file")),
                taint_flow_json=f.get("taint_flow"),
                status="open",
            )
        )

    for rec in ai_review.get("recommendations") or []:
        db.add(
            AIRecommendationRecord(
                review_id=review.id,
                title=str(rec.get("title") or "Recommendation"),
                severity=str(rec.get("severity") or "Medium"),
                category=str(rec.get("category") or "security"),
                filename=rec.get("filename"),
                line_number=rec.get("line_number"),
                explanation=str(rec.get("explanation") or ""),
                suggested_fix=str(rec.get("suggested_fix") or ""),
                recommended_tests_json=rec.get("recommended_tests") or [],
                confidence=str(rec.get("confidence") or "medium"),
            )
        )

    db.commit()
    db.refresh(review)
    return review
