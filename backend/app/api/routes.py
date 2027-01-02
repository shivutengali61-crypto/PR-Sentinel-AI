"""FastAPI routes for PR Sentinel AI.

Preserves all v1 endpoints (/api/health, /api/info, /api/review) and adds:
- Auth (/api/auth/register, /api/auth/login, /api/auth/me)
- Rule Registry (/api/rules)
- Direct Code Scan (/api/scan)
- Repositories (/api/repositories, live PR listing)
- Review History & Details (/api/reviews)
- Findings & Triage (/api/findings)
- Analytics & Settings & Audit Logs (/api/analytics, /api/settings/status, /api/audit-logs)
- Verified GitHub Webhooks with duplicate delivery prevention (/api/webhooks/github)
"""

from __future__ import annotations

import json
from collections import Counter
from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, Request, status
from fastapi.responses import PlainTextResponse
from sqlalchemy import desc, func
from sqlalchemy.orm import Session

from backend.app.api.schemas import (
    DirectCodeScanRequest,
    FindingStatusUpdateRequest,
    PullRequestReviewRequest,
    RepositoryCreateRequest,
    RepositoryPolicyUpdateRequest,
    ReviewPublishRequest,
    RuleToggleRequest,
    UserLoginRequest,
    UserRegisterRequest,
)
from backend.app.core.config import settings
from backend.app.core.security import (
    create_access_token,
    get_current_user,
    get_optional_user,
    hash_password,
    verify_password,
)
from backend.app.db.database import SessionLocal, check_db_health, get_db
from backend.app.db.models import (
    AIRecommendationRecord,
    AuditLog,
    Finding,
    Repository,
    Review,
    ReviewJob,
    User,
    WebhookEvent,
)
from backend.app.db.repository import log_audit_event, persist_review_result
from backend.app.services.ai_review_service import run_prompt_injection_self_test
from backend.app.services.github_service import (
    GitHubAPIError,
    github_service,
    verify_github_webhook_signature,
)
from backend.app.services.job_queue import (
    enqueue_webhook_review_job,
    execute_review_job,
    serialize_job,
)
from backend.app.services.policy_engine import DEFAULT_SECURITY_POLICY, merge_policy
from backend.app.services.publisher_service import (
    build_github_review_payload,
    build_suggested_test,
    to_standard_finding_schema,
)
from backend.app.services.review_service import analyze_source_code
from backend.app.services.review_service import review_pull_request as process_review
from backend.app.services.rule_engine import rule_registry

router = APIRouter()


def _serialize_user(user: User) -> dict[str, Any]:
    return {
        "id": user.id,
        "email": user.email,
        "full_name": user.full_name,
        "role": user.role,
        "is_active": user.is_active,
        "created_at": user.created_at.isoformat() if user.created_at else None,
    }


def _serialize_repo(repo: Repository, db: Session) -> dict[str, Any]:
    review_count = db.query(func.count(Review.id)).filter(Review.repository == repo.full_name).scalar() or 0
    open_findings = (
        db.query(func.count(Finding.id))
        .join(Review, Finding.review_id == Review.id)
        .filter(Review.repository == repo.full_name, Finding.status == "open")
        .scalar()
        or 0
    )
    avg_score = (
        db.query(func.avg(Review.security_score))
        .filter(Review.repository == repo.full_name)
        .scalar()
    )
    return {
        "id": repo.id,
        "owner": repo.owner,
        "name": repo.name,
        "full_name": repo.full_name,
        "default_branch": repo.default_branch,
        "description": repo.description,
        "html_url": repo.html_url or f"https://github.com/{repo.full_name}",
        "is_private": repo.is_private,
        "webhook_enabled": repo.webhook_enabled,
        "auto_review": repo.auto_review,
        "policy": merge_policy(repo.policy_config_json),
        "review_count": int(review_count),
        "open_findings": int(open_findings),
        "avg_security_score": round(float(avg_score), 1) if avg_score is not None else None,
        "last_reviewed_at": repo.last_reviewed_at.isoformat() if repo.last_reviewed_at else None,
        "created_at": repo.created_at.isoformat() if repo.created_at else None,
    }


def _serialize_finding(finding: Finding, repository: str | None = None) -> dict[str, Any]:
    suggested_test = finding.suggested_test or build_suggested_test(
        rule_id=finding.rule_id,
        category=finding.category,
        filename=finding.filename,
    )
    return {
        "id": finding.id,
        "review_id": finding.review_id,
        "repository": repository or (finding.review.repository if finding.review else None),
        "rule_id": finding.rule_id,
        "severity": finding.severity,
        "category": finding.category,
        "title": finding.title,
        "message": finding.message,
        "recommendation": finding.recommendation,
        "suggested_test": suggested_test,
        "filename": finding.filename,
        "line_number": finding.line_number,
        "diff_position_valid": bool(finding.diff_position_valid),
        "code": finding.code,
        "evidence": finding.evidence,
        "cwe_id": finding.cwe_id,
        "cwe_name": finding.cwe_name,
        "owasp_category": finding.owasp_category,
        "confidence": finding.confidence,
        "confidence_score": finding.confidence_score,
        "risk_score": finding.risk_score,
        "source": finding.source,
        "fingerprint": finding.fingerprint,
        "is_test_file": finding.is_test_file,
        "taint_flow": finding.taint_flow_json,
        "status": finding.status,
        "feedback_note": finding.feedback_note,
        "created_at": finding.created_at.isoformat() if finding.created_at else None,
    }


def _serialize_review_summary(review: Review) -> dict[str, Any]:
    return {
        "id": review.id,
        "repository_id": review.repository_id,
        "repository": review.repository,
        "pull_number": review.pull_number,
        "review_type": review.review_type,
        "pr_title": review.pr_title,
        "pr_state": review.pr_state,
        "pr_url": review.pr_url,
        "pr_author": review.pr_author,
        "base_branch": review.base_branch,
        "head_branch": review.head_branch,
        "head_sha": review.head_sha,
        "status": review.status,
        "files_changed": review.files_changed,
        "total_additions": review.total_additions,
        "total_deletions": review.total_deletions,
        "total_findings": review.total_findings,
        "severity_counts": {
            "Critical": review.critical_count,
            "High": review.high_count,
            "Medium": review.medium_count,
            "Low": review.low_count,
        },
        "suppressed_count": review.suppressed_count,
        "security_score": review.security_score,
        "risk_score_max": review.risk_score_max,
        "duration_ms": int(review.duration_ms or 0),
        "ai_status": review.ai_status,
        "ai_provider": review.ai_provider,
        "ai_model": review.ai_model,
        "ai_tokens_input": int(review.ai_tokens_input or 0),
        "ai_tokens_output": int(review.ai_tokens_output or 0),
        "ai_estimated_cost_usd": float(review.ai_estimated_cost_usd or 0.0),
        "ai_risk_level": review.ai_risk_level,
        "prompt_injection_detected": review.prompt_injection_detected,
        "prompt_injection_indicators": review.prompt_injection_indicators_json or [],
        "policy_verdict": review.policy_verdict or "pass",
        "policy_violations": review.policy_violations_json or [],
        "created_at": review.created_at.isoformat() if review.created_at else None,
    }


# ---------------------------------------------------------------------------
# Core v1 endpoints (100% backward-compatible)
# ---------------------------------------------------------------------------


@router.get("/health")
def health_check():
    db_ok = check_db_health()
    return {
        "status": "healthy" if db_ok else "degraded",
        "service": "PR Sentinel AI",
        "database": "connected" if db_ok else "unavailable",
        "rules_loaded": len(rule_registry),
        "ai_configured": bool(settings.GEMINI_API_KEY),
    }


@router.get("/info")
def application_info():
    return {
        "name": "PR Sentinel AI",
        "description": "AI-powered GitHub Pull Request Review Agent",
        "version": "1.0.0",
        "platform_version": settings.APP_VERSION,
        "rules_count": len(rule_registry),
        "capabilities": [
            "sast_rule_registry",
            "python_ast_analysis",
            "lightweight_taint_analysis",
            "gemini_ai_review",
            "github_pr_integration",
            "webhook_hmac_verification",
            "persistent_review_history",
            "risk_prioritization",
        ],
    }


@router.post("/review")
async def review_endpoint(
    request: PullRequestReviewRequest,
    db: Session = Depends(get_db),
    current_user: User | None = Depends(get_optional_user),
):
    try:
        if request.include_ai:
            result = await process_review(
                owner=request.owner,
                repo=request.repo,
                pull_number=request.pull_number,
                include_ai=True,
            )
        else:
            # Preserve exact v1 call signature for mocked unit tests
            result = await process_review(
                owner=request.owner,
                repo=request.repo,
                pull_number=request.pull_number,
            )

        # Persist completed review safely (never fail the review if DB write errors)
        try:
            saved = persist_review_result(
                db,
                result=result,
                review_type="pull_request",
                user=current_user,
            )
            result["review_id"] = saved.id
            log_audit_event(
                db,
                action="review.created",
                resource_type="review",
                resource_id=str(saved.id),
                actor=current_user,
                details={
                    "repository": f"{request.owner}/{request.repo}",
                    "pull_number": request.pull_number,
                    "include_ai": request.include_ai,
                },
            )
        except Exception:
            db.rollback()

        return result

    except GitHubAPIError as error:
        raise HTTPException(
            status_code=error.status_code,
            detail=error.message,
        ) from error


# ---------------------------------------------------------------------------
# Authentication
# ---------------------------------------------------------------------------


@router.post("/auth/register", status_code=status.HTTP_201_CREATED)
def register_user(payload: UserRegisterRequest, request: Request, db: Session = Depends(get_db)):
    email = payload.email.lower().strip()
    existing = db.query(User).filter(User.email == email).first()
    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this email already exists.",
        )

    is_first_user = (db.query(func.count(User.id)).scalar() or 0) == 0
    user = User(
        email=email,
        full_name=payload.full_name.strip(),
        password_hash=hash_password(payload.password),
        role="admin" if is_first_user else "developer",
    )
    db.add(user)
    db.commit()
    db.refresh(user)

    token = create_access_token(user.id, user.email, user.role)
    log_audit_event(
        db,
        action="auth.register",
        resource_type="user",
        resource_id=str(user.id),
        actor=user,
        ip_address=request.client.host if request.client else None,
    )
    return {
        "access_token": token,
        "token_type": "bearer",
        "user": _serialize_user(user),
    }


@router.post("/auth/login")
def login_user(payload: UserLoginRequest, request: Request, db: Session = Depends(get_db)):
    email = payload.email.lower().strip()
    user = db.query(User).filter(User.email == email, User.is_active.is_(True)).first()
    if not user or not verify_password(payload.password, user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password.",
        )

    token = create_access_token(user.id, user.email, user.role)
    log_audit_event(
        db,
        action="auth.login",
        resource_type="user",
        resource_id=str(user.id),
        actor=user,
        ip_address=request.client.host if request.client else None,
    )
    return {
        "access_token": token,
        "token_type": "bearer",
        "user": _serialize_user(user),
    }


@router.get("/auth/me")
def get_me(current_user: User = Depends(get_current_user)):
    return _serialize_user(current_user)


# ---------------------------------------------------------------------------
# Security Rule Registry
# ---------------------------------------------------------------------------


@router.get("/rules")
def list_rules(
    category: str | None = Query(default=None),
    severity: str | None = Query(default=None),
    enabled_only: bool = Query(default=False),
):
    rules = rule_registry.to_metadata_list(
        category=category,
        severity=severity,
        enabled_only=enabled_only,
    )
    return {"total": len(rules), "rules": rules}


@router.patch("/rules/{rule_id}")
def toggle_rule(
    rule_id: str,
    payload: RuleToggleRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    normalized_id = rule_id.upper()
    if not rule_registry.set_enabled(normalized_id, payload.enabled):
        raise HTTPException(status_code=404, detail=f"Rule '{normalized_id}' not found.")
    log_audit_event(
        db,
        action="rule.toggle",
        resource_type="rule",
        resource_id=normalized_id,
        actor=current_user,
        details={"enabled": payload.enabled},
    )
    rule = rule_registry.get(normalized_id)
    return rule.to_metadata()  # type: ignore[union-attr]


# ---------------------------------------------------------------------------
# Direct Code Scan (works offline without GitHub credentials)
# ---------------------------------------------------------------------------


@router.post("/scan")
async def direct_scan_endpoint(
    payload: DirectCodeScanRequest,
    db: Session = Depends(get_db),
    current_user: User | None = Depends(get_optional_user),
):
    result = await analyze_source_code(
        filename=payload.filename,
        source_code=payload.source_code,
        include_ai=payload.include_ai,
    )
    saved = persist_review_result(
        db,
        result=result,
        review_type="snippet",
        user=current_user,
    )
    result["review_id"] = saved.id
    log_audit_event(
        db,
        action="scan.direct",
        resource_type="review",
        resource_id=str(saved.id),
        actor=current_user,
        details={"filename": payload.filename, "findings": result["combined_analysis"]["total_findings"]},
    )
    return result


# ---------------------------------------------------------------------------
# Repository Management
# ---------------------------------------------------------------------------


@router.get("/repositories")
def list_repositories(db: Session = Depends(get_db)):
    repos = db.query(Repository).order_by(desc(Repository.created_at)).all()
    return {"total": len(repos), "repositories": [_serialize_repo(r, db) for r in repos]}


@router.post("/repositories", status_code=status.HTTP_201_CREATED)
async def create_repository(
    payload: RepositoryCreateRequest,
    db: Session = Depends(get_db),
    current_user: User | None = Depends(get_optional_user),
):
    full_name = f"{payload.owner}/{payload.name}"
    existing = db.query(Repository).filter(Repository.full_name == full_name).first()
    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Repository '{full_name}' is already tracked.",
        )

    description = payload.description
    default_branch = payload.default_branch
    is_private = False
    html_url = f"https://github.com/{full_name}"

    if payload.sync_from_github:
        try:
            gh_repo = await github_service.get_repository(payload.owner, payload.name)
            description = gh_repo.get("description") or description
            default_branch = gh_repo.get("default_branch") or default_branch
            is_private = bool(gh_repo.get("private", False))
            html_url = gh_repo.get("html_url") or html_url
        except GitHubAPIError as error:
            raise HTTPException(status_code=error.status_code, detail=error.message) from error

    repo = Repository(
        owner=payload.owner,
        name=payload.name,
        full_name=full_name,
        default_branch=default_branch,
        description=description,
        html_url=html_url,
        is_private=is_private,
        webhook_enabled=payload.webhook_enabled,
        auto_review=payload.auto_review,
        created_by_id=current_user.id if current_user else None,
    )
    db.add(repo)
    db.commit()
    db.refresh(repo)

    log_audit_event(
        db,
        action="repository.created",
        resource_type="repository",
        resource_id=str(repo.id),
        actor=current_user,
        details={"full_name": full_name},
    )
    return _serialize_repo(repo, db)


@router.get("/repositories/{repo_id}")
def get_repository(repo_id: int, db: Session = Depends(get_db)):
    repo = db.query(Repository).filter(Repository.id == repo_id).first()
    if not repo:
        raise HTTPException(status_code=404, detail="Repository not found.")
    return _serialize_repo(repo, db)


@router.delete("/repositories/{repo_id}")
def delete_repository(
    repo_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    repo = db.query(Repository).filter(Repository.id == repo_id).first()
    if not repo:
        raise HTTPException(status_code=404, detail="Repository not found.")
    full_name = repo.full_name
    db.delete(repo)
    db.commit()
    log_audit_event(
        db,
        action="repository.deleted",
        resource_type="repository",
        resource_id=str(repo_id),
        actor=current_user,
        details={"full_name": full_name},
    )
    return {"deleted": True, "id": repo_id}


@router.patch("/repositories/{repo_id}/policy")
def update_repository_policy(
    repo_id: int,
    payload: RepositoryPolicyUpdateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    repo = db.query(Repository).filter(Repository.id == repo_id).first()
    if not repo:
        raise HTTPException(status_code=404, detail="Repository not found.")

    current_policy = merge_policy(repo.policy_config_json)
    updates = payload.model_dump(exclude_none=True)
    auto_review_flag = updates.pop("auto_review", None)
    if auto_review_flag is not None:
        repo.auto_review = bool(auto_review_flag)
    if updates:
        try:
            current_policy = merge_policy({**current_policy, **updates})
        except ValueError as error:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=str(error),
            ) from error
        repo.policy_config_json = current_policy
    db.commit()
    db.refresh(repo)

    log_audit_event(
        db,
        action="repository.policy_updated",
        resource_type="repository",
        resource_id=str(repo.id),
        actor=current_user,
        details={"policy": current_policy, "auto_review": repo.auto_review},
    )
    return _serialize_repo(repo, db)


@router.get("/repositories/{owner}/{repo}/pulls")
async def list_repo_pull_requests(
    owner: str,
    repo: str,
    state: str = Query(default="open", pattern="^(open|closed|all)$"),
    per_page: int = Query(default=20, ge=1, le=100),
):
    try:
        pulls = await github_service.list_pull_requests(owner, repo, state=state, per_page=per_page)
        return {
            "repository": f"{owner}/{repo}",
            "total": len(pulls),
            "pull_requests": [
                {
                    "number": pr.get("number"),
                    "title": pr.get("title"),
                    "state": pr.get("state"),
                    "html_url": pr.get("html_url"),
                    "user": pr.get("user", {}).get("login") if isinstance(pr.get("user"), dict) else None,
                    "base_branch": pr.get("base", {}).get("ref") if isinstance(pr.get("base"), dict) else None,
                    "head_branch": pr.get("head", {}).get("ref") if isinstance(pr.get("head"), dict) else None,
                    "created_at": pr.get("created_at"),
                    "updated_at": pr.get("updated_at"),
                }
                for pr in pulls
            ],
            "github_rate_limit": github_service.last_rate_limit,
        }
    except GitHubAPIError as error:
        raise HTTPException(status_code=error.status_code, detail=error.message) from error


# ---------------------------------------------------------------------------
# Review History & Details
# ---------------------------------------------------------------------------


@router.get("/reviews")
def list_reviews(
    repository: str | None = Query(default=None),
    review_type: str | None = Query(default=None),
    search: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
):
    query = db.query(Review)
    if repository:
        query = query.filter(Review.repository == repository)
    if review_type:
        query = query.filter(Review.review_type == review_type)
    if search:
        term = f"%{search.strip()}%"
        query = query.filter(
            (Review.repository.ilike(term)) | (Review.pr_title.ilike(term))
        )

    total = query.count()
    reviews = query.order_by(desc(Review.created_at)).offset(offset).limit(limit).all()
    return {
        "total": total,
        "limit": limit,
        "offset": offset,
        "reviews": [_serialize_review_summary(r) for r in reviews],
    }


@router.get("/reviews/{review_id}")
def get_review_detail(review_id: int, db: Session = Depends(get_db)):
    review = db.query(Review).filter(Review.id == review_id).first()
    if not review:
        raise HTTPException(status_code=404, detail="Review not found.")

    findings = (
        db.query(Finding)
        .filter(Finding.review_id == review.id)
        .order_by(desc(Finding.risk_score), Finding.id)
        .all()
    )
    recs = (
        db.query(AIRecommendationRecord)
        .filter(AIRecommendationRecord.review_id == review.id)
        .order_by(AIRecommendationRecord.id)
        .all()
    )

    serialized_findings = [_serialize_finding(f, review.repository) for f in findings]
    policy_result = {
        "verdict": review.policy_verdict or "pass",
        "advisory_only": True,
        "violations": review.policy_violations_json or [],
    }
    draft = build_github_review_payload(
        repository=review.repository,
        pull_number=review.pull_number,
        security_score=review.security_score,
        findings=serialized_findings,
        ai_summary=review.ai_summary,
        prompt_injection_detected=review.prompt_injection_detected,
        policy_result=policy_result,
        head_sha=review.head_sha,
    )

    detail = _serialize_review_summary(review)
    detail["findings"] = serialized_findings
    detail["policy"] = policy_result
    detail["review_draft"] = {
        "event": draft["event"],
        "body": draft["review_payload"]["body"],
        "inline_comments_count": draft["inline_comments_count"],
        "summary_only_count": draft["summary_only_count"],
        "check_run_conclusion": draft["check_run_draft"]["conclusion"],
        "advisory_only": True,
        "human_approval_required": True,
    }
    detail["ai_review"] = {
        "status": review.ai_status,
        "provider": review.ai_provider,
        "model": review.ai_model,
        "tokens_input": int(review.ai_tokens_input or 0),
        "tokens_output": int(review.ai_tokens_output or 0),
        "estimated_cost_usd": float(review.ai_estimated_cost_usd or 0.0),
        "summary": review.ai_summary,
        "risk_level": review.ai_risk_level,
        "prompt_injection_detected": review.prompt_injection_detected,
        "prompt_injection_indicators": review.prompt_injection_indicators_json or [],
        "missing_tests": review.ai_missing_tests_json or [],
        "maintainability_notes": review.ai_maintainability_json or [],
        "security_highlights": review.ai_security_highlights_json or [],
        "recommendations": [
            {
                "id": rec.id,
                "title": rec.title,
                "severity": rec.severity,
                "category": rec.category,
                "filename": rec.filename,
                "line_number": rec.line_number,
                "explanation": rec.explanation,
                "suggested_fix": rec.suggested_fix,
                "recommended_tests": rec.recommended_tests_json or [],
                "confidence": rec.confidence,
            }
            for rec in recs
        ],
    }
    return detail


@router.get("/reviews/{review_id}/export")
def export_review_standard_format(review_id: int, db: Session = Depends(get_db)):
    review = db.query(Review).filter(Review.id == review_id).first()
    if not review:
        raise HTTPException(status_code=404, detail="Review not found.")

    findings = (
        db.query(Finding)
        .filter(Finding.review_id == review.id)
        .order_by(desc(Finding.risk_score), Finding.id)
        .all()
    )
    serialized_findings = [_serialize_finding(f, review.repository) for f in findings]
    policy_result = {
        "verdict": review.policy_verdict or "pass",
        "advisory_only": True,
        "violations": review.policy_violations_json or [],
    }
    payload = build_github_review_payload(
        repository=review.repository,
        pull_number=review.pull_number,
        security_score=review.security_score,
        findings=serialized_findings,
        ai_summary=review.ai_summary,
        prompt_injection_detected=review.prompt_injection_detected,
        policy_result=policy_result,
        head_sha=review.head_sha,
    )
    return {
        "review_id": review.id,
        "repository": review.repository,
        "pull_number": review.pull_number,
        "security_score": review.security_score,
        "policy": policy_result,
        "findings": [to_standard_finding_schema(f) for f in serialized_findings],
        **payload,
    }


@router.post("/reviews/{review_id}/publish")
async def publish_review_to_github(
    review_id: int,
    payload: ReviewPublishRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    if not payload.confirm_advisory_comment:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Explicit human confirmation (confirm_advisory_comment=true) is required to post to GitHub.",
        )

    review = db.query(Review).filter(Review.id == review_id).first()
    if not review:
        raise HTTPException(status_code=404, detail="Review not found.")
    if review.review_type != "pull_request" or review.pull_number < 1:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Only GitHub pull request reviews can be published to GitHub.",
        )

    owner, _, repo_name = review.repository.partition("/")
    if not owner or not repo_name:
        raise HTTPException(status_code=400, detail="Invalid repository name on review record.")

    findings = (
        db.query(Finding)
        .filter(Finding.review_id == review.id)
        .order_by(desc(Finding.risk_score), Finding.id)
        .all()
    )
    serialized_findings = [_serialize_finding(f, review.repository) for f in findings]
    draft = build_github_review_payload(
        repository=review.repository,
        pull_number=review.pull_number,
        security_score=review.security_score,
        findings=serialized_findings,
        ai_summary=review.ai_summary,
        prompt_injection_detected=review.prompt_injection_detected,
        policy_result={
            "verdict": review.policy_verdict or "pass",
            "violations": review.policy_violations_json or [],
        },
        head_sha=review.head_sha,
    )

    try:
        gh_res = await github_service.create_pull_request_review(
            owner=owner,
            repo=repo_name,
            pull_number=review.pull_number,
            body=draft["review_payload"]["body"],
            comments=draft["review_payload"]["comments"],
            commit_id=draft["review_payload"].get("commit_id"),
            event="COMMENT",
        )
    except GitHubAPIError as error:
        raise HTTPException(status_code=error.status_code, detail=error.message) from error

    log_audit_event(
        db,
        action="review.published_comment",
        resource_type="review",
        resource_id=str(review.id),
        actor=current_user,
        details={
            "repository": review.repository,
            "pull_number": review.pull_number,
            "event": "COMMENT",
            "inline_comments": draft["inline_comments_count"],
        },
    )
    return {
        "published": True,
        "event": "COMMENT",
        "advisory_only": True,
        "inline_comments_posted": draft["inline_comments_count"],
        "github_review_url": gh_res.get("html_url"),
    }


@router.delete("/reviews/{review_id}")
def delete_review(
    review_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    review = db.query(Review).filter(Review.id == review_id).first()
    if not review:
        raise HTTPException(status_code=404, detail="Review not found.")
    db.delete(review)
    db.commit()
    log_audit_event(
        db,
        action="review.deleted",
        resource_type="review",
        resource_id=str(review_id),
        actor=current_user,
    )
    return {"deleted": True, "id": review_id}


# ---------------------------------------------------------------------------
# Findings & Triage
# ---------------------------------------------------------------------------


@router.get("/findings")
def list_findings(
    severity: str | None = Query(default=None),
    rule_id: str | None = Query(default=None),
    finding_status: str | None = Query(default=None, alias="status"),
    category: str | None = Query(default=None),
    repository: str | None = Query(default=None),
    search: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
):
    query = db.query(Finding).join(Review, Finding.review_id == Review.id)
    if severity:
        query = query.filter(Finding.severity == severity)
    if rule_id:
        query = query.filter(Finding.rule_id == rule_id.upper())
    if finding_status:
        query = query.filter(Finding.status == finding_status)
    if category:
        query = query.filter(Finding.category == category)
    if repository:
        query = query.filter(Review.repository == repository)
    if search:
        term = f"%{search.strip()}%"
        query = query.filter(
            (Finding.title.ilike(term))
            | (Finding.filename.ilike(term))
            | (Finding.rule_id.ilike(term))
            | (Finding.cwe_id.ilike(term))
        )

    total = query.count()
    items = (
        query.order_by(desc(Finding.risk_score), desc(Finding.created_at))
        .offset(offset)
        .limit(limit)
        .all()
    )
    return {
        "total": total,
        "limit": limit,
        "offset": offset,
        "findings": [_serialize_finding(f) for f in items],
    }


@router.get("/findings/{finding_id}")
def get_finding_detail(finding_id: int, db: Session = Depends(get_db)):
    finding = db.query(Finding).filter(Finding.id == finding_id).first()
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found.")
    data = _serialize_finding(finding)
    if finding.review:
        data["review"] = _serialize_review_summary(finding.review)
    return data


@router.patch("/findings/{finding_id}")
def update_finding_status(
    finding_id: int,
    payload: FindingStatusUpdateRequest,
    db: Session = Depends(get_db),
    current_user: User | None = Depends(get_optional_user),
):
    finding = db.query(Finding).filter(Finding.id == finding_id).first()
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found.")
    previous_status = finding.status
    finding.status = payload.status
    if payload.feedback_note is not None:
        finding.feedback_note = payload.feedback_note.strip() or None
    db.commit()
    db.refresh(finding)
    log_audit_event(
        db,
        action="finding.status_updated",
        resource_type="finding",
        resource_id=str(finding_id),
        actor=current_user,
        details={"from": previous_status, "to": payload.status, "rule_id": finding.rule_id},
    )
    return _serialize_finding(finding)


# ---------------------------------------------------------------------------
# Security Analytics, Metrics, Settings Status & Audit Logs
# ---------------------------------------------------------------------------


@router.get("/analytics")
def get_analytics(db: Session = Depends(get_db)):
    reviews = db.query(Review).order_by(Review.created_at.asc()).all()
    findings = db.query(Finding).all()
    jobs = db.query(ReviewJob).all()
    repo_count = db.query(func.count(Repository.id)).scalar() or 0
    ai_rec_count = db.query(func.count(AIRecommendationRecord.id)).scalar() or 0

    severity_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    status_counts = {"open": 0, "acknowledged": 0, "resolved": 0, "false_positive": 0}
    category_counter: Counter[str] = Counter()
    rule_counter: Counter[str] = Counter()
    cwe_counter: Counter[str] = Counter()
    source_counter: Counter[str] = Counter()

    for f in findings:
        if f.severity in severity_counts:
            severity_counts[f.severity] += 1
        if f.status in status_counts:
            status_counts[f.status] += 1
        category_counter[f.category] += 1
        rule_counter[f.rule_id] += 1
        source_counter[f.source] += 1
        if f.cwe_id:
            cwe_counter[f.cwe_id] += 1

    avg_score = (
        round(sum(r.security_score for r in reviews) / len(reviews), 1)
        if reviews
        else 100.0
    )
    avg_duration_ms = (
        round(sum(int(r.duration_ms or 0) for r in reviews) / len(reviews), 1)
        if reviews
        else 0.0
    )
    total_ai_tokens = sum(int(r.ai_tokens_input or 0) + int(r.ai_tokens_output or 0) for r in reviews)
    total_ai_cost_usd = round(sum(float(r.ai_estimated_cost_usd or 0.0) for r in reviews), 6)
    prompt_injection_events = sum(1 for r in reviews if r.prompt_injection_detected)
    false_positive_rate = (
        round((status_counts["false_positive"] / len(findings)) * 100, 1)
        if findings
        else 0.0
    )

    queue_summary = {"queued": 0, "running": 0, "completed": 0, "failed": 0, "skipped": 0}
    for j in jobs:
        if j.status in queue_summary:
            queue_summary[j.status] += 1

    fix_first = sorted(
        (f for f in findings if f.status == "open"),
        key=lambda f: (float(f.risk_score or 0.0), f.created_at or datetime.min.replace(tzinfo=UTC)),
        reverse=True,
    )[:5]

    trend_by_day: dict[str, dict[str, Any]] = {}
    repo_scores: dict[str, list[int]] = {}
    for r in reviews:
        day = r.created_at.strftime("%Y-%m-%d") if r.created_at else datetime.now(UTC).strftime("%Y-%m-%d")
        bucket = trend_by_day.setdefault(
            day,
            {"date": day, "reviews": 0, "findings": 0, "scores": []},
        )
        bucket["reviews"] += 1
        bucket["findings"] += r.total_findings
        bucket["scores"].append(r.security_score)
        repo_scores.setdefault(r.repository, []).append(r.security_score)

    trend = [
        {
            "date": b["date"],
            "reviews": b["reviews"],
            "findings": b["findings"],
            "avg_security_score": round(sum(b["scores"]) / len(b["scores"]), 1),
        }
        for b in sorted(trend_by_day.values(), key=lambda x: x["date"])
    ]

    repo_breakdown = [
        {
            "repository": name,
            "reviews": len(scores),
            "avg_security_score": round(sum(scores) / len(scores), 1),
        }
        for name, scores in sorted(repo_scores.items(), key=lambda kv: sum(kv[1]) / len(kv[1]))
    ]

    return {
        "totals": {
            "repositories": int(repo_count),
            "reviews": len(reviews),
            "findings": len(findings),
            "open_findings": status_counts["open"],
            "resolved_findings": status_counts["resolved"],
            "false_positive_findings": status_counts["false_positive"],
            "false_positive_rate": false_positive_rate,
            "ai_recommendations": int(ai_rec_count),
            "rules_active": len(rule_registry.list_rules(enabled_only=True)),
            "avg_security_score": avg_score,
            "avg_review_duration_ms": avg_duration_ms,
            "total_ai_tokens": total_ai_tokens,
            "total_ai_cost_usd": total_ai_cost_usd,
            "prompt_injection_events": prompt_injection_events,
        },
        "queue_summary": queue_summary,
        "fix_first_priority": [_serialize_finding(f) for f in fix_first],
        "severity_distribution": severity_counts,
        "status_distribution": status_counts,
        "category_distribution": dict(category_counter),
        "source_distribution": dict(source_counter),
        "top_rules": [{"rule_id": k, "count": v} for k, v in rule_counter.most_common(10)],
        "top_cwes": [{"cwe_id": k, "count": v} for k, v in cwe_counter.most_common(10)],
        "trend": trend,
        "repository_breakdown": repo_breakdown,
    }


@router.get("/metrics", response_class=PlainTextResponse)
def prometheus_metrics(db: Session = Depends(get_db)):
    """Expose lightweight Prometheus-format observability metrics."""
    reviews_count = db.query(func.count(Review.id)).scalar() or 0
    findings_total = db.query(func.count(Finding.id)).scalar() or 0
    prompt_injections = (
        db.query(func.count(Review.id)).filter(Review.prompt_injection_detected.is_(True)).scalar()
        or 0
    )
    avg_dur = db.query(func.avg(Review.duration_ms)).scalar() or 0.0
    total_tokens = (
        db.query(func.sum(Review.ai_tokens_input + Review.ai_tokens_output)).scalar() or 0
    )
    total_cost = db.query(func.sum(Review.ai_estimated_cost_usd)).scalar() or 0.0

    lines = [
        "# HELP pr_sentinel_reviews_total Total pull request and snippet reviews executed.",
        "# TYPE pr_sentinel_reviews_total counter",
        f"pr_sentinel_reviews_total {int(reviews_count)}",
        "# HELP pr_sentinel_findings_total Total findings persisted across all reviews.",
        "# TYPE pr_sentinel_findings_total counter",
        f"pr_sentinel_findings_total {int(findings_total)}",
        "# HELP pr_sentinel_prompt_injection_detections_total Reviews where prompt-injection patterns were detected.",
        "# TYPE pr_sentinel_prompt_injection_detections_total counter",
        f"pr_sentinel_prompt_injection_detections_total {int(prompt_injections)}",
        "# HELP pr_sentinel_review_duration_ms_avg Average review duration in milliseconds.",
        "# TYPE pr_sentinel_review_duration_ms_avg gauge",
        f"pr_sentinel_review_duration_ms_avg {float(avg_dur):.2f}",
        "# HELP pr_sentinel_ai_tokens_total Total AI tokens consumed across reviews.",
        "# TYPE pr_sentinel_ai_tokens_total counter",
        f"pr_sentinel_ai_tokens_total {int(total_tokens)}",
        "# HELP pr_sentinel_ai_cost_usd_total Estimated cumulative AI cost in USD.",
        "# TYPE pr_sentinel_ai_cost_usd_total counter",
        f"pr_sentinel_ai_cost_usd_total {float(total_cost):.6f}",
    ]

    for sev in ("Critical", "High", "Medium", "Low"):
        cnt = db.query(func.count(Finding.id)).filter(Finding.severity == sev).scalar() or 0
        lines.append(f'pr_sentinel_findings_by_severity{{severity="{sev.lower()}"}} {int(cnt)}')

    for job_status in ("queued", "running", "completed", "failed", "skipped"):
        cnt = db.query(func.count(ReviewJob.id)).filter(ReviewJob.status == job_status).scalar() or 0
        lines.append(f'pr_sentinel_review_jobs{{status="{job_status}"}} {int(cnt)}')

    return "\n".join(lines) + "\n"


@router.get("/policies/default")
def get_default_policy():
    return {"advisory_only": True, "policy": DEFAULT_SECURITY_POLICY}


@router.post("/security/prompt-injection-test")
def run_injection_benchmark():
    """Run deterministic adversarial prompt-injection test cases against the detector."""
    return run_prompt_injection_self_test()


@router.get("/jobs")
def list_review_jobs(
    job_status: str | None = Query(default=None, alias="status"),
    limit: int = Query(default=25, ge=1, le=200),
    db: Session = Depends(get_db),
):
    query = db.query(ReviewJob)
    if job_status:
        query = query.filter(ReviewJob.status == job_status)
    jobs = query.order_by(desc(ReviewJob.created_at)).limit(limit).all()
    return {"total": len(jobs), "jobs": [serialize_job(j) for j in jobs]}


@router.post("/jobs/{job_id}/run")
async def run_queued_job(
    job_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    job = await execute_review_job(db, job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Review job not found.")
    log_audit_event(
        db,
        action="job.triggered_manually",
        resource_type="review_job",
        resource_id=str(job.id),
        actor=current_user,
        details={"status": job.status, "review_id": job.review_id},
    )
    return serialize_job(job)


@router.get("/settings/status")
def get_settings_status():
    return settings.public_status()


@router.get("/audit-logs")
def list_audit_logs(
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    logs = db.query(AuditLog).order_by(desc(AuditLog.created_at)).limit(limit).all()
    return {
        "total": len(logs),
        "logs": [
            {
                "id": entry.id,
                "actor_email": entry.actor_email,
                "action": entry.action,
                "resource_type": entry.resource_type,
                "resource_id": entry.resource_id,
                "details": entry.details_json,
                "ip_address": entry.ip_address,
                "created_at": entry.created_at.isoformat() if entry.created_at else None,
            }
            for entry in logs
        ],
    }


# ---------------------------------------------------------------------------
# GitHub Webhooks (HMAC verified + duplicate delivery prevention + async jobs)
# ---------------------------------------------------------------------------


async def _run_job_in_background(job_id: int) -> None:
    db = SessionLocal()
    try:
        await execute_review_job(db, job_id)
    finally:
        db.close()


@router.post("/webhooks/github")
async def github_webhook(
    request: Request,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
):
    if not settings.GITHUB_WEBHOOK_SECRET:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="GitHub webhook secret is not configured.",
        )

    raw_body = await request.body()
    signature = request.headers.get("X-Hub-Signature-256")
    if not verify_github_webhook_signature(raw_body, signature):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid webhook signature.",
        )

    delivery_id = request.headers.get("X-GitHub-Delivery")
    event_type = request.headers.get("X-GitHub-Event", "unknown")
    if not delivery_id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Missing X-GitHub-Delivery header.",
        )

    # Duplicate event prevention (idempotency)
    existing = db.query(WebhookEvent).filter(WebhookEvent.delivery_id == delivery_id).first()
    if existing:
        return {
            "status": "duplicate_ignored",
            "delivery_id": delivery_id,
            "event_type": event_type,
        }

    try:
        payload = json.loads(raw_body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid JSON webhook payload.",
        ) from error

    action = payload.get("action") if isinstance(payload, dict) else None
    repo_full = (
        payload.get("repository", {}).get("full_name")
        if isinstance(payload.get("repository"), dict)
        else None
    )
    pull_number = (
        payload.get("pull_request", {}).get("number")
        if isinstance(payload.get("pull_request"), dict)
        else None
    )

    event = WebhookEvent(
        delivery_id=delivery_id,
        event_type=event_type,
        action=action,
        repository=repo_full,
        pull_number=pull_number,
        status="received",
        payload_summary_json={
            "sender": payload.get("sender", {}).get("login")
            if isinstance(payload.get("sender"), dict)
            else None,
            "auto_comment_disabled": not settings.AUTO_POST_GITHUB_COMMENTS,
        },
    )
    db.add(event)
    db.commit()

    job = enqueue_webhook_review_job(
        db,
        delivery_id=delivery_id,
        event_type=event_type,
        action=action,
        repository=repo_full,
        pull_number=pull_number,
    )
    if job and job.status == "queued":
        background_tasks.add_task(_run_job_in_background, job.id)

    log_audit_event(
        db,
        action="webhook.received",
        resource_type="webhook_event",
        resource_id=delivery_id,
        details={
            "event_type": event_type,
            "action": action,
            "repository": repo_full,
            "job_id": job.id if job else None,
            "job_status": job.status if job else None,
        },
        ip_address=request.client.host if request.client else None,
    )

    return {
        "status": "accepted",
        "delivery_id": delivery_id,
        "event_type": event_type,
        "action": action,
        "repository": repo_full,
        "pull_number": pull_number,
        "job_id": job.id if job else None,
        "job_status": job.status if job else None,
        "auto_comment_posted": False,
    }