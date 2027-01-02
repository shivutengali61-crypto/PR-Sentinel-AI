"""Unit tests for job_queue, policy_engine, and config parsing helpers."""

from __future__ import annotations

import asyncio

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from backend.app.core.config import _parse_float, _parse_int
from backend.app.db.database import Base
from backend.app.db.models import Repository, ReviewJob
from backend.app.services.job_queue import (
    enqueue_webhook_review_job,
    execute_review_job,
    serialize_job,
)
from backend.app.services.policy_engine import (
    DEFAULT_SECURITY_POLICY,
    evaluate_security_policy,
    merge_policy,
)


@pytest.fixture()
def db_session(tmp_path):
    engine = create_engine(
        f"sqlite:///{tmp_path / 'job_queue_test.db'}",
        connect_args={"check_same_thread": False},
    )
    TestingSession = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    Base.metadata.create_all(bind=engine)
    session = TestingSession()
    try:
        yield session
    finally:
        session.close()
        engine.dispose()


def test_config_numeric_parsers_report_clear_errors(monkeypatch):
    monkeypatch.setenv("TEST_INT_BAD", "abc")
    with pytest.raises(ValueError, match="TEST_INT_BAD"):
        _parse_int("TEST_INT_BAD", 5)

    monkeypatch.setenv("TEST_INT_LOW", "-1")
    with pytest.raises(ValueError, match="must be >= 0"):
        _parse_int("TEST_INT_LOW", 5, minimum=0)

    monkeypatch.setenv("TEST_INT_OK", " 42 ")
    assert _parse_int("TEST_INT_OK", 5, minimum=0) == 42

    monkeypatch.setenv("TEST_FLOAT_BAD", "not-a-number")
    with pytest.raises(ValueError, match="TEST_FLOAT_BAD"):
        _parse_float("TEST_FLOAT_BAD", 10.0)

    monkeypatch.setenv("TEST_FLOAT_LOW", "0.0")
    with pytest.raises(ValueError, match="must be >= 0.1"):
        _parse_float("TEST_FLOAT_LOW", 10.0, minimum=0.1)


def test_merge_policy_overrides_and_validation():
    assert merge_policy(None) == DEFAULT_SECURITY_POLICY
    merged = merge_policy(
        {"max_high": 5, "max_critical": None, "unknown_key": 123}
    )
    assert merged["max_high"] == 5
    assert merged["max_critical"] == DEFAULT_SECURITY_POLICY["max_critical"]
    assert "unknown_key" not in merged

    with pytest.raises(ValueError, match="max_critical"):
        merge_policy({"max_critical": "invalid"})

    with pytest.raises(ValueError, match="boolean"):
        merge_policy({"max_high": True})

    with pytest.raises(ValueError, match=">= 0"):
        merge_policy({"max_high": -2})

    with pytest.raises(ValueError, match="between 0 and 100"):
        merge_policy({"min_security_score": 101})


def test_evaluate_security_policy_high_count_and_info_rules():
    result = evaluate_security_policy(
        security_score=80,
        findings=[
            {"severity": "High", "category": "security"},
            {"severity": "High", "category": "security"},
            {"severity": "High", "category": "security"},
        ],
    )
    assert result["verdict"] == "warn"
    assert result["advisory_only"] is True
    rule_names = {v["rule"] for v in result["violations"]}
    assert "max_high" in rule_names
    assert "require_tests_for_sensitive_changes" in rule_names


def test_enqueue_webhook_review_job_filtering_and_auto_review(db_session, monkeypatch):
    # Unsupported event or action returns None
    assert (
        enqueue_webhook_review_job(
            db_session,
            delivery_id="d1",
            event_type="push",
            action="opened",
            repository="org/repo",
            pull_number=1,
        )
        is None
    )
    assert (
        enqueue_webhook_review_job(
            db_session,
            delivery_id="d2",
            event_type="pull_request",
            action="closed",
            repository="org/repo",
            pull_number=1,
        )
        is None
    )
    assert (
        enqueue_webhook_review_job(
            db_session,
            delivery_id="d3",
            event_type="pull_request",
            action="opened",
            repository="org/repo",
            pull_number=0,
        )
        is None
    )

    # Repository without auto_review creates a skipped job
    skipped = enqueue_webhook_review_job(
        db_session,
        delivery_id="d4",
        event_type="pull_request",
        action="opened",
        repository="org/manual",
        pull_number=7,
    )
    assert skipped is not None
    assert skipped.status == "skipped"
    assert serialize_job(skipped)["repository"] == "org/manual"

    # Repository with auto_review=True creates a queued job
    repo = Repository(
        owner="org",
        name="auto",
        full_name="org/auto",
        auto_review=True,
    )
    db_session.add(repo)
    db_session.commit()
    monkeypatch.setattr("backend.app.services.job_queue.settings.WEBHOOK_AUTO_ENQUEUE", True)

    queued = enqueue_webhook_review_job(
        db_session,
        delivery_id="d5",
        event_type="pull_request",
        action="synchronize",
        repository="org/auto",
        pull_number=9,
    )
    assert queued is not None
    assert queued.status == "queued"
    assert queued.error_message is None


def test_execute_review_job_missing_invalid_and_exception(db_session, monkeypatch):
    # Missing job ID
    assert asyncio.run(execute_review_job(db_session, 99999)) is None

    # Invalid repository format
    bad_job = ReviewJob(
        delivery_id="bad-repo",
        repository="invalid-format",
        pull_number=1,
        action="opened",
        status="queued",
        attempts=0,
        max_attempts=3,
        include_ai=False,
    )
    db_session.add(bad_job)
    db_session.commit()
    failed_bad = asyncio.run(execute_review_job(db_session, bad_job.id))
    assert failed_bad is not None
    assert failed_bad.status == "failed"
    assert "owner/repo" in (failed_bad.error_message or "")

    # Unexpected exception during review marks job failed with message
    err_job = ReviewJob(
        delivery_id="err-job",
        repository="org/repo",
        pull_number=5,
        action="opened",
        status="queued",
        attempts=0,
        max_attempts=3,
        include_ai=False,
    )
    db_session.add(err_job)
    db_session.commit()

    async def _boom(**_kwargs):
        raise RuntimeError("Upstream GitHub error")

    monkeypatch.setattr("backend.app.services.job_queue.review_pull_request", _boom)
    failed_err = asyncio.run(execute_review_job(db_session, err_job.id))
    assert failed_err is not None
    assert failed_err.status == "failed"
    assert failed_err.attempts == 1
    assert "Upstream GitHub error" in (failed_err.error_message or "")


def test_execute_review_job_success(db_session, monkeypatch):
    job = ReviewJob(
        delivery_id="ok-job",
        repository="org/demo",
        pull_number=12,
        action="opened",
        status="queued",
        attempts=0,
        max_attempts=3,
        include_ai=False,
    )
    db_session.add(job)
    db_session.commit()

    async def _fake_review(**_kwargs):
        return {
            "repository": "org/demo",
            "pull_number": 12,
            "pull_request_title": "Demo PR",
            "files_changed": 1,
            "total_additions": 1,
            "total_deletions": 0,
            "security_score": 100,
            "risk_level": "Low",
            "findings": [],
            "finding_count": 0,
            "ai_review": {"status": "disabled"},
            "policy": {"verdict": "pass", "advisory_only": True, "violations": []},
        }

    monkeypatch.setattr("backend.app.services.job_queue.review_pull_request", _fake_review)
    done = asyncio.run(execute_review_job(db_session, job.id))
    assert done is not None
    assert done.status == "completed"
    assert done.attempts == 1
    assert done.review_id is not None
    assert done.completed_at is not None
