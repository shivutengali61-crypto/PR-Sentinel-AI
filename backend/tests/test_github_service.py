
import asyncio

import httpx
import pytest

from backend.app.services.github_service import (
    GitHubAPIError,
    GitHubService,
)


def test_get_pull_request_success():
    """Test successful GitHub pull request retrieval."""

    def handler(request):
        return httpx.Response(
            200,
            json={
                "number": 10,
                "title": "Test Pull Request",
                "state": "open",
            },
            request=request,
        )

    transport = httpx.MockTransport(handler)
    service = GitHubService(transport=transport)

    result = asyncio.run(
        service.get_pull_request("test-owner", "test-repo", 10)
    )

    assert result["number"] == 10
    assert result["title"] == "Test Pull Request"
    assert result["state"] == "open"


def test_get_pull_request_files_success():
    """Test successful changed-file retrieval."""

    def handler(request):
        return httpx.Response(
            200,
            json=[
                {
                    "filename": "main.py",
                    "status": "modified",
                },
                {
                    "filename": "test.py",
                    "status": "added",
                },
            ],
            request=request,
        )

    service = GitHubService(
        transport=httpx.MockTransport(handler)
    )

    result = asyncio.run(
        service.get_pull_request_files(
            "test-owner", "test-repo", 10
        )
    )

    assert len(result) == 2
    assert result[0]["filename"] == "main.py"
    assert result[1]["filename"] == "test.py"


def test_pull_request_files_pagination():
    """Test retrieving changed files across multiple pages."""

    def handler(request):
        if request.url.params.get("page") == "2":
            return httpx.Response(
                200,
                json=[
                    {"filename": "second.py", "status": "added"}
                ],
                request=request,
            )

        return httpx.Response(
            200,
            json=[
                {"filename": "first.py", "status": "modified"}
            ],
            headers={
                "Link": (
                    '<https://api.github.com/repos/test-owner/'
                    'test-repo/pulls/10/files?per_page=100&page=2>; '
                    'rel="next"'
                )
            },
            request=request,
        )

    service = GitHubService(
        transport=httpx.MockTransport(handler)
    )

    result = asyncio.run(
        service.get_pull_request_files(
            "test-owner", "test-repo", 10
        )
    )

    assert len(result) == 2
    assert result[0]["filename"] == "first.py"
    assert result[1]["filename"] == "second.py"


def test_github_401_error():
    """Test GitHub authentication failure."""

    def handler(request):
        return httpx.Response(
            401,
            json={"message": "Bad credentials"},
            request=request,
        )

    service = GitHubService(
        transport=httpx.MockTransport(handler)
    )

    with pytest.raises(GitHubAPIError) as error:
        asyncio.run(
            service.get_pull_request(
                "test-owner", "test-repo", 10
            )
        )

    assert error.value.status_code == 401
    assert error.value.message == "GitHub authentication failed."


def test_github_404_error():
    """Test missing GitHub resource."""

    def handler(request):
        return httpx.Response(
            404,
            json={"message": "Not Found"},
            request=request,
        )

    service = GitHubService(
        transport=httpx.MockTransport(handler)
    )

    with pytest.raises(GitHubAPIError) as error:
        asyncio.run(
            service.get_pull_request(
                "test-owner", "test-repo", 10
            )
        )

    assert error.value.status_code == 404
    assert error.value.message == (
        "Pull request or repository not found."
    )


def test_github_timeout():
    """Test GitHub API timeout handling."""

    def handler(request):
        raise httpx.ReadTimeout(
            "Request timed out",
            request=request,
        )

    service = GitHubService(
        transport=httpx.MockTransport(handler)
    )

    with pytest.raises(GitHubAPIError) as error:
        asyncio.run(
            service.get_pull_request(
                "test-owner", "test-repo", 10
            )
        )

    assert error.value.status_code == 504
    assert error.value.message == "GitHub API request timed out."

def test_github_403_error():
    """Test GitHub permission or rate-limit failure."""

    def handler(request):
        return httpx.Response(
            403,
            json={"message": "API rate limit exceeded"},
            request=request,
        )

    service = GitHubService(
        transport=httpx.MockTransport(handler)
    )

    with pytest.raises(GitHubAPIError) as error:
        asyncio.run(
            service.get_pull_request(
                "test-owner", "test-repo", 10
            )
        )

    assert error.value.status_code == 403
    assert error.value.message == (
        "GitHub access forbidden or API rate limit exceeded."
    )


def test_github_502_error():
    """Test unexpected GitHub API failure."""

    def handler(request):
        return httpx.Response(
            500,
            json={"message": "Internal Server Error"},
            request=request,
        )

    service = GitHubService(
        transport=httpx.MockTransport(handler)
    )

    with pytest.raises(GitHubAPIError) as error:
        asyncio.run(
            service.get_pull_request(
                "test-owner", "test-repo", 10
            )
        )

    assert error.value.status_code == 500
    assert error.value.message == (
        "GitHub API request failed."
    )


def test_invalid_github_json():
    """Test invalid JSON returned by GitHub."""

    def handler(request):
        return httpx.Response(
            200,
            content=b"Invalid JSON",
            request=request,
        )

    service = GitHubService(
        transport=httpx.MockTransport(handler)
    )

    with pytest.raises(GitHubAPIError) as error:
        asyncio.run(
            service.get_pull_request(
                "test-owner", "test-repo", 10
            )
        )

    assert error.value.status_code == 502
    assert error.value.message == (
        "GitHub returned an invalid response."
    )


def test_empty_pull_request_files():
    """Test a pull request containing no changed files."""

    def handler(request):
        return httpx.Response(
            200,
            json=[],
            request=request,
        )

    service = GitHubService(
        transport=httpx.MockTransport(handler)
    )

    result = asyncio.run(
        service.get_pull_request_files(
            "test-owner", "test-repo", 10
        )
    )

    assert result == []

def test_github_authentication_header(monkeypatch):
    """Test that GitHub authentication header is included."""

    monkeypatch.setattr(
        "backend.app.services.github_service.settings.GITHUB_TOKEN",
        "test-token-123",
    )

    def handler(request):
        assert request.headers["Authorization"] == (
            "Bearer test-token-123"
        )

        return httpx.Response(
            200,
            json={"number": 10},
            request=request,
        )

    service = GitHubService(
        transport=httpx.MockTransport(handler)
    )

    result = asyncio.run(
        service.get_pull_request(
            "test-owner", "test-repo", 10
        )
    )

    assert result["number"] == 10
