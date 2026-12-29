
import pytest
from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient

from backend.app.services.github_service import GitHubAPIError
from backend.main import app


client = TestClient(app)


def test_root_endpoint():
    response = client.get("/")

    assert response.status_code == 200
    assert response.json()["status"] == "running"


def test_health_endpoint():
    response = client.get("/api/health")

    assert response.status_code == 200
    assert response.json()["status"] == "healthy"


def test_info_endpoint():
    response = client.get("/api/info")

    assert response.status_code == 200
    assert response.json()["name"] == "PR Sentinel AI"
    assert response.json()["description"] == (
        "AI-powered GitHub Pull Request Review Agent"
    )
    assert response.json()["version"] == "1.0.0"


@patch(
    "backend.app.services.review_service.github_service.get_pull_request_files",
    new_callable=AsyncMock,
)
@patch(
    "backend.app.services.review_service.github_service.get_pull_request",
    new_callable=AsyncMock,
)
def test_review_endpoint(mock_pull_request, mock_files):

    mock_pull_request.return_value = {
        "title": "Test Pull Request",
        "state": "open",
        "html_url": "https://github.com/test/repo/pull/10",
        "user": {"login": "test-user"},
        "base": {"ref": "main"},
        "head": {"ref": "feature"},
    }

    mock_files.return_value = [
        {
            "filename": "main.py",
            "status": "modified",
            "additions": 5,
            "deletions": 2,
            "changes": 7,
            "patch": (
                "@@ -1,2 +1,2 @@\n"
                "-old_function()\n"
                "+new_function()\n"
            ),
        }
    ]

    response = client.post(
        "/api/review",
        json={
            "owner": "shivutengali61-crypto",
            "repo": "PR-Sentinel-AI",
            "pull_number": 10,
        },
    )

    assert response.status_code == 200

    data = response.json()

    # Basic review response.
    assert data["status"] == "fetched"
    assert data["pull_number"] == 10
    assert data["files_changed"] == 1
    assert data["pull_request"]["title"] == "Test Pull Request"

    # Diff analyzer integration.
    analysis = data["diff_analysis"]

    assert analysis["files_changed"] == 1
    assert analysis["total_additions"] == 5
    assert analysis["total_deletions"] == 2

    # Individual file analysis.
    analyzed_file = analysis["files"][0]

    assert analyzed_file["filename"] == "main.py"
    assert analyzed_file["patch_available"] is True
    assert analyzed_file["patch_additions"] == 1
    assert analyzed_file["patch_deletions"] == 1
    assert analyzed_file["added_lines"] == ["new_function()"]
    assert analyzed_file["removed_lines"] == ["old_function()"]

    mock_pull_request.assert_awaited_once()
    mock_files.assert_awaited_once()


def test_review_invalid_pull_number():
    response = client.post(
        "/api/review",
        json={
            "owner": "shivutengali61-crypto",
            "repo": "PR-Sentinel-AI",
            "pull_number": 0,
        },
    )

    assert response.status_code == 422


def test_review_missing_fields():
    response = client.post(
        "/api/review",
        json={"owner": "shivutengali61-crypto"},
    )

    assert response.status_code == 422


def test_review_invalid_repository_name():
    response = client.post(
        "/api/review",
        json={
            "owner": "shivutengali61-crypto",
            "repo": "invalid repo!",
            "pull_number": 10,
        },
    )

    assert response.status_code == 422


def test_review_invalid_owner_name():
    response = client.post(
        "/api/review",
        json={
            "owner": "invalid owner!",
            "repo": "PR-Sentinel-AI",
            "pull_number": 10,
        },
    )

    assert response.status_code == 422


def test_review_missing_pull_number():
    response = client.post(
        "/api/review",
        json={
            "owner": "shivutengali61-crypto",
            "repo": "PR-Sentinel-AI",
        },
    )

    assert response.status_code == 422


@pytest.mark.parametrize(
    "status_code, message",
    [
        (401, "GitHub authentication failed."),
        (403, "GitHub access forbidden or API rate limit exceeded."),
        (404, "Pull request or repository not found."),
        (502, "GitHub returned an invalid response."),
        (503, "Unable to connect to GitHub."),
        (504, "GitHub API request timed out."),
    ],
)
@patch(
    "backend.app.api.routes.process_review",
    new_callable=AsyncMock,
)
def test_review_github_error(
    mock_review,
    status_code,
    message,
):
    mock_review.side_effect = GitHubAPIError(
        status_code,
        message,
    )

    response = client.post(
        "/api/review",
        json={
            "owner": "test-user",
            "repo": "test-repo",
            "pull_number": 10,
        },
    )

    assert response.status_code == status_code
    assert response.json()["detail"] == message

@patch(
    "backend.app.services.review_service.github_service.get_pull_request_files",
    new_callable=AsyncMock,
)
@patch(
    "backend.app.services.review_service.github_service.get_pull_request",
    new_callable=AsyncMock,
)
def test_review_endpoint_returns_rule_findings(
    mock_pull_request,
    mock_files,
):
    mock_pull_request.return_value = {
        "title": "Security Test PR",
        "state": "open",
        "html_url": "https://github.com/example/repo/pull/1",
        "user": {"login": "developer"},
        "base": {"ref": "main"},
        "head": {"ref": "feature"},
    }

    mock_files.return_value = [
        {
            "filename": "main.py",
            "status": "modified",
            "additions": 1,
            "deletions": 0,
            "changes": 1,
            "patch": "@@ -1,0 +2 @@\n+eval(user_input)",
        }
    ]

    response = client.post(
        "/api/review",
        json={
            "owner": "example",
            "repo": "repo",
            "pull_number": 1,
        },
    )

    assert response.status_code == 200

    data = response.json()

    assert data["rule_analysis"]["total_findings"] == 1

    finding = data["rule_analysis"]["findings"][0]

    assert finding["rule_id"] == "SEC002"
    assert finding["severity"] == "High"
    assert finding["filename"] == "main.py"
