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

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import desc, func
from sqlalchemy.orm import Session

from backend.app.api.schemas import (
    DirectCodeScanRequest,
    FindingStatusUpdateRequest,
    PullRequestReviewRequest,
    RepositoryCreateRequest,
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
from backend.app.db.database import check_db_health, get_db
from backend.app.db.models import (
    AIRecommendationRecord,
    AuditLog,
    Finding,
    Repository,
    Review,
    User,
    WebhookEvent,
)
from backend.app.db.repository import log_audit_event, persist_review_result
from backend.app.services.github_service import (
    GitHubAPIError,
    github_service,
    verify_github_webhook_signature,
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
        "review_count": int(review_count),
        "open_findings": int(open_findings),
        "avg_security_score": round(float(avg_score), 1) if avg_score is not None else None,
        "last_reviewed_at": repo.last_reviewed_at.isoformat() if repo.last_reviewed_at else None,
        "created_at": repo.created_at.isoformat() if repo.created_at else None,
    }


def _serialize_finding(finding: Finding, repository: str | None = None) -> dict[str, Any]:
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
        "filename": finding.filename,
        "line_number": finding.line_number,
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
        "ai_status": review.ai_status,
        "ai_model": review.ai_model,
        "ai_risk_level": review.ai_risk_level,
        "prompt_injection_detected": review.prompt_injection_detected,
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

    detail = _serialize_review_summary(review)
    detail["findings"] = [_serialize_finding(f, review.repository) for f in findings]
    detail["ai_review"] = {
        "status": review.ai_status,
        "model": review.ai_model,
        "summary": review.ai_summary,
        "risk_level": review.ai_risk_level,
        "prompt_injection_detected": review.prompt_injection_detected,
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
# Security Analytics, Settings Status & Audit Logs
# ---------------------------------------------------------------------------


@router.get("/analytics")
def get_analytics(db: Session = Depends(get_db)):
    reviews = db.query(Review).order_by(Review.created_at.asc()).all()
    findings = db.query(Finding).all()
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
            "ai_recommendations": int(ai_rec_count),
            "rules_active": len(rule_registry.list_rules(enabled_only=True)),
            "avg_security_score": avg_score,
        },
        "severity_distribution": severity_counts,
        "status_distribution": status_counts,
        "category_distribution": dict(category_counter),
        "source_distribution": dict(source_counter),
        "top_rules": [{"rule_id": k, "count": v} for k, v in rule_counter.most_common(10)],
        "top_cwes": [{"cwe_id": k, "count": v} for k, v in cwe_counter.most_common(10)],
        "trend": trend,
        "repository_breakdown": repo_breakdown,
    }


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
# GitHub Webhooks (HMAC verified + duplicate delivery prevention)
# ---------------------------------------------------------------------------


@router.post("/webhooks/github")
async def github_webhook(request: Request, db: Session = Depends(get_db)):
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

    log_audit_event(
        db,
        action="webhook.received",
        resource_type="webhook_event",
        resource_id=delivery_id,
        details={"event_type": event_type, "action": action, "repository": repo_full},
        ip_address=request.client.host if request.client else None,
    )

    return {
        "status": "accepted",
        "delivery_id": delivery_id,
        "event_type": event_type,
        "action": action,
        "repository": repo_full,
        "pull_number": pull_number,
        "auto_comment_posted": False,
    }