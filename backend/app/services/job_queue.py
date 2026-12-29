"""Event-driven asynchronous review job queue with bounded retries.

Designed to decouple GitHub webhook reception from PR analysis work so slow
static/AI reviews never block webhook responses. Works out-of-the-box with
FastAPI background execution and SQLAlchemy persistence, while keeping the
job contract compatible with Redis/Celery workers in multi-node deployments.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from sqlalchemy.orm import Session

from backend.app.core.config import settings
from backend.app.db.models import Repository, ReviewJob
from backend.app.db.repository import log_audit_event, persist_review_result
from backend.app.services.review_service import review_pull_request

SUPPORTED_PR_ACTIONS = {"opened", "synchronize", "reopened"}


def serialize_job(job: ReviewJob) -> dict[str, Any]:
    return {
        "id": job.id,
        "delivery_id": job.delivery_id,
        "repository": job.repository,
        "pull_number": job.pull_number,
        "action": job.action,
        "status": job.status,
        "attempts": job.attempts,
        "max_attempts": job.max_attempts,
        "include_ai": job.include_ai,
        "error_message": job.error_message,
        "review_id": job.review_id,
        "started_at": job.started_at.isoformat() if job.started_at else None,
        "completed_at": job.completed_at.isoformat() if job.completed_at else None,
        "created_at": job.created_at.isoformat() if job.created_at else None,
    }


def enqueue_webhook_review_job(
    db: Session,
    *,
    delivery_id: str,
    event_type: str,
    action: str | None,
    repository: str | None,
    pull_number: int | None,
) -> ReviewJob | None:
    """Create a ReviewJob for supported pull_request webhook events."""
    if event_type != "pull_request" or action not in SUPPORTED_PR_ACTIONS:
        return None
    if not repository or not pull_number or pull_number < 1:
        return None

    repo_row = db.query(Repository).filter(Repository.full_name == repository).first()
    should_queue = bool(settings.WEBHOOK_AUTO_ENQUEUE and repo_row and repo_row.auto_review)

    job = ReviewJob(
        delivery_id=delivery_id,
        repository=repository,
        pull_number=int(pull_number),
        action=action,
        status="queued" if should_queue else "skipped",
        attempts=0,
        max_attempts=max(1, settings.JOB_MAX_ATTEMPTS),
        include_ai=bool(settings.AI_REVIEW_ENABLED),
        error_message=None
        if should_queue
        else "Repository auto_review is disabled (human trigger required).",
    )
    db.add(job)
    db.commit()
    db.refresh(job)
    return job


async def execute_review_job(db: Session, job_id: int) -> ReviewJob | None:
    """Run a queued or failed review job safely with status tracking."""
    job = db.query(ReviewJob).filter(ReviewJob.id == job_id).first()
    if not job:
        return None

    owner, _, repo_name = job.repository.partition("/")
    if not owner or not repo_name:
        job.status = "failed"
        job.error_message = "Invalid repository format; expected owner/repo."
        job.completed_at = datetime.now(UTC)
        db.commit()
        db.refresh(job)
        return job

    job.status = "running"
    job.attempts += 1
    job.started_at = datetime.now(UTC)
    job.error_message = None
    db.commit()

    repo_row = db.query(Repository).filter(Repository.full_name == job.repository).first()
    policy_overrides = repo_row.policy_config_json if repo_row else None

    try:
        result = await review_pull_request(
            owner=owner,
            repo=repo_name,
            pull_number=job.pull_number,
            include_ai=job.include_ai,
            policy_overrides=policy_overrides,
        )
        saved = persist_review_result(
            db,
            result=result,
            review_type="pull_request",
        )
        job.status = "completed"
        job.review_id = saved.id
        job.completed_at = datetime.now(UTC)
        db.commit()
        db.refresh(job)

        log_audit_event(
            db,
            action="job.completed",
            resource_type="review_job",
            resource_id=str(job.id),
            details={"repository": job.repository, "pull_number": job.pull_number, "review_id": saved.id},
        )
        return job
    except Exception as error:
        job.status = "failed"
        job.error_message = str(error)[:500]
        job.completed_at = datetime.now(UTC)
        db.commit()
        db.refresh(job)
        return job
