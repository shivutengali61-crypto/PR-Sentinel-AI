"""Tests for enhanced GitHubService features and webhook HMAC signature verification."""

import asyncio
import hashlib
import hmac

import httpx

from backend.app.services.github_service import (
    GitHubService,
    verify_github_webhook_signature,
)
from backend.app.services.review_service import analyze_source_code


def test_webhook_signature_verification():
    body = b'{"action":"opened","number":42}'
    secret = "my-webhook-secret"
    digest = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    good_sig = f"sha256={digest}"

    assert verify_github_webhook_signature(body, good_sig, secret) is True
    assert verify_github_webhook_signature(body, "sha256=deadbeef", secret) is False
    assert verify_github_webhook_signature(body, good_sig, "wrong-secret") is False
    assert verify_github_webhook_signature(body, None, secret) is False
    assert verify_github_webhook_signature(body, digest, secret) is False
    assert verify_github_webhook_signature(body, good_sig, "") is False


def test_github_tracks_rate_limit_and_retries_503(monkeypatch):
    monkeypatch.setattr("backend.app.services.github_service.settings.GITHUB_MAX_RETRIES", 2)
    calls = {"n": 0}

    def handler(request: httpx.Request):
        calls["n"] += 1
        if calls["n"] == 1:
            return httpx.Response(503, json={"message": "temporary"}, request=request)
        return httpx.Response(
            200,
            json={"full_name": "org/repo", "default_branch": "main"},
            headers={
                "X-RateLimit-Limit": "5000",
                "X-RateLimit-Remaining": "4992",
                "X-RateLimit-Reset": "1735689600",
            },
            request=request,
        )

    service = GitHubService(transport=httpx.MockTransport(handler))
    repo = asyncio.run(service.get_repository("org", "repo"))
    assert calls["n"] == 2
    assert repo["full_name"] == "org/repo"
    assert service.last_rate_limit["remaining"] == 4992
    assert service.last_rate_limit["limit"] == 5000


def test_github_list_pull_requests_and_raw_diff():
    def handler(request: httpx.Request):
        if request.headers.get("Accept") == "application/vnd.github.v3.diff":
            return httpx.Response(200, text="diff --git a/a.py b/a.py\n+eval(x)\n", request=request)
        return httpx.Response(
            200,
            json=[{"number": 1, "title": "First PR"}, {"number": 2, "title": "Second PR"}],
            request=request,
        )

    service = GitHubService(transport=httpx.MockTransport(handler))
    prs = asyncio.run(service.list_pull_requests("org", "repo"))
    diff = asyncio.run(service.get_pull_request_diff("org", "repo", 1))
    assert len(prs) == 2
    assert "eval(x)" in diff


def test_analyze_source_code_combines_rules_ast_and_taint():
    code = (
        "import os\n"
        "def run(user_cmd):\n"
        "    os.system(user_cmd)\n"
        "    api_key = 'sk_live_123456789'\n"
    )
    res = asyncio.run(analyze_source_code(filename="app.py", source_code=code, include_ai=False))
    assert res["security_score"] < 60
    assert res["rule_analysis"]["total_findings"] >= 2
    assert res["ast_analysis"]["total_findings"] >= 1
    assert res["taint_analysis"]["total_findings"] >= 1
    combined_ids = {f["rule_id"] for f in res["combined_analysis"]["findings"]}
    assert {"SEC001", "SEC007", "AST002", "TAINT002"}.issubset(combined_ids)
