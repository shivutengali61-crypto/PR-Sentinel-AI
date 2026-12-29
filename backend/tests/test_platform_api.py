"""Integration and security tests for auth, DB persistence, webhooks, rules, scan, findings, and analytics."""

import hashlib
import hmac
import json

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from backend.app.db import models  # noqa: F401
from backend.app.db.database import Base, get_db
from backend.main import app


@pytest.fixture()
def isolated_client(tmp_path):
    db_file = tmp_path / "test_sentinel.db"
    test_engine = create_engine(
        f"sqlite:///{db_file}",
        connect_args={"check_same_thread": False},
    )
    TestingSession = sessionmaker(autocommit=False, autoflush=False, bind=test_engine)
    Base.metadata.create_all(bind=test_engine)

    def _override_get_db():
        db = TestingSession()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override_get_db
    with TestClient(app) as client:
        yield client
    app.dependency_overrides.clear()
    test_engine.dispose()


def _register_and_get_headers(client: TestClient, email="admin@example.com", password="StrongPassword123!"):
    res = client.post(
        "/api/auth/register",
        json={"email": email, "full_name": "Security Admin", "password": password},
    )
    assert res.status_code == 201
    token = res.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}, res.json()["user"]


def test_security_headers_and_settings_status_no_secrets(isolated_client, monkeypatch):
    monkeypatch.setattr("backend.app.core.config.settings.GEMINI_API_KEY", "super-secret-gemini-key")
    monkeypatch.setattr("backend.app.core.config.settings.GITHUB_TOKEN", "ghp_super_secret")

    res = isolated_client.get("/api/settings/status")
    assert res.status_code == 200
    assert res.headers["X-Content-Type-Options"] == "nosniff"
    assert res.headers["X-Frame-Options"] == "DENY"
    body_text = res.text
    assert "super-secret-gemini-key" not in body_text
    assert "ghp_super_secret" not in body_text
    assert res.json()["gemini_configured"] is True
    assert res.json()["github_token_configured"] is True


def test_auth_flow_and_protected_endpoints(isolated_client):
    # Unauthenticated access rejected
    assert isolated_client.get("/api/auth/me").status_code == 401
    assert isolated_client.get("/api/audit-logs").status_code == 401

    headers, user = _register_and_get_headers(isolated_client)
    assert user["role"] == "admin"

    # Duplicate email rejected
    dup = isolated_client.post(
        "/api/auth/register",
        json={"email": "admin@example.com", "full_name": "Dup", "password": "StrongPassword123!"},
    )
    assert dup.status_code == 409

    # Bad login rejected
    bad_login = isolated_client.post(
        "/api/auth/login",
        json={"email": "admin@example.com", "password": "WrongPassword!"},
    )
    assert bad_login.status_code == 401

    # Valid login succeeds
    good_login = isolated_client.post(
        "/api/auth/login",
        json={"email": "admin@example.com", "password": "StrongPassword123!"},
    )
    assert good_login.status_code == 200
    assert "access_token" in good_login.json()

    me = isolated_client.get("/api/auth/me", headers=headers)
    assert me.status_code == 200
    assert me.json()["email"] == "admin@example.com"


def test_rules_listing_and_authenticated_toggle(isolated_client):
    res = isolated_client.get("/api/rules")
    assert res.status_code == 200
    assert res.json()["total"] >= 24

    # Toggle requires auth
    unauth = isolated_client.patch("/api/rules/QUAL003", json={"enabled": False})
    assert unauth.status_code == 401

    headers, _ = _register_and_get_headers(isolated_client)
    off = isolated_client.patch("/api/rules/QUAL003", json={"enabled": False}, headers=headers)
    assert off.status_code == 200
    assert off.json()["enabled"] is False

    # Restore enabled state so global registry remains clean for other tests
    on = isolated_client.patch("/api/rules/QUAL003", json={"enabled": True}, headers=headers)
    assert on.status_code == 200
    assert on.json()["enabled"] is True


def test_direct_scan_persists_review_findings_and_feeds_analytics(isolated_client):
    headers, _ = _register_and_get_headers(isolated_client)

    code = (
        "import os, requests\n"
        "def handler(user_cmd, user_url):\n"
        "    api_key = 'sk_live_123456789'\n"
        "    os.system(user_cmd)\n"
        "    requests.get(user_url, verify=False)\n"
    )
    scan_res = isolated_client.post(
        "/api/scan",
        json={"filename": "app/handler.py", "source_code": code, "include_ai": False},
        headers=headers,
    )
    assert scan_res.status_code == 200
    data = scan_res.json()
    review_id = data["review_id"]
    assert data["security_score"] < 50
    assert data["combined_analysis"]["total_findings"] >= 4

    # Review history & detail
    reviews_res = isolated_client.get("/api/reviews")
    assert reviews_res.status_code == 200
    assert reviews_res.json()["total"] == 1

    detail = isolated_client.get(f"/api/reviews/{review_id}")
    assert detail.status_code == 200
    assert len(detail.json()["findings"]) >= 4

    # Findings list & triage status update
    findings_res = isolated_client.get("/api/findings?severity=Critical")
    assert findings_res.status_code == 200
    assert findings_res.json()["total"] >= 1
    first_finding_id = findings_res.json()["findings"][0]["id"]

    patch_res = isolated_client.patch(
        f"/api/findings/{first_finding_id}",
        json={"status": "resolved"},
        headers=headers,
    )
    assert patch_res.status_code == 200
    assert patch_res.json()["status"] == "resolved"

    # Analytics reflects persisted DB state
    analytics = isolated_client.get("/api/analytics")
    assert analytics.status_code == 200
    totals = analytics.json()["totals"]
    assert totals["reviews"] == 1
    assert totals["resolved_findings"] == 1
    assert len(analytics.json()["top_cwes"]) >= 1

    # Audit log captures actions
    audit = isolated_client.get("/api/audit-logs", headers=headers)
    assert audit.status_code == 200
    actions = {entry["action"] for entry in audit.json()["logs"]}
    assert {"auth.register", "scan.direct", "finding.status_updated"}.issubset(actions)


def test_repository_crud_and_delete_auth(isolated_client):
    headers, _ = _register_and_get_headers(isolated_client)

    create_res = isolated_client.post(
        "/api/repositories",
        json={"owner": "acme", "name": "payments-api", "description": "Core API"},
        headers=headers,
    )
    assert create_res.status_code == 201
    repo_id = create_res.json()["id"]

    dup = isolated_client.post(
        "/api/repositories",
        json={"owner": "acme", "name": "payments-api"},
        headers=headers,
    )
    assert dup.status_code == 409

    listing = isolated_client.get("/api/repositories")
    assert listing.status_code == 200
    assert listing.json()["total"] == 1

    assert isolated_client.delete(f"/api/repositories/{repo_id}").status_code == 401
    assert isolated_client.delete(f"/api/repositories/{repo_id}", headers=headers).status_code == 200
    assert isolated_client.get("/api/repositories").json()["total"] == 0


def test_github_webhook_hmac_and_duplicate_prevention(isolated_client, monkeypatch):
    secret = "webhook-test-secret-123"
    monkeypatch.setattr("backend.app.core.config.settings.GITHUB_WEBHOOK_SECRET", secret)

    payload = json.dumps({
        "action": "opened",
        "repository": {"full_name": "acme/web"},
        "pull_request": {"number": 42},
        "sender": {"login": "octocat"},
    }).encode("utf-8")
    sig = "sha256=" + hmac.new(secret.encode(), payload, hashlib.sha256).hexdigest()

    # Invalid signature rejected
    bad = isolated_client.post(
        "/api/webhooks/github",
        content=payload,
        headers={
            "Content-Type": "application/json",
            "X-Hub-Signature-256": "sha256=invalid",
            "X-GitHub-Delivery": "deliv-1",
            "X-GitHub-Event": "pull_request",
        },
    )
    assert bad.status_code == 401

    # Valid delivery accepted
    ok = isolated_client.post(
        "/api/webhooks/github",
        content=payload,
        headers={
            "Content-Type": "application/json",
            "X-Hub-Signature-256": sig,
            "X-GitHub-Delivery": "deliv-1",
            "X-GitHub-Event": "pull_request",
        },
    )
    assert ok.status_code == 200
    assert ok.json()["status"] == "accepted"
    assert ok.json()["auto_comment_posted"] is False

    # Replay with same delivery ID ignored
    replay = isolated_client.post(
        "/api/webhooks/github",
        content=payload,
        headers={
            "Content-Type": "application/json",
            "X-Hub-Signature-256": sig,
            "X-GitHub-Delivery": "deliv-1",
            "X-GitHub-Event": "pull_request",
        },
    )
    assert replay.status_code == 200
    assert replay.json()["status"] == "duplicate_ignored"
