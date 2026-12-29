"""GitHub REST API client with pagination, rate-limit tracking, retries, and webhook verification.

Preserves all v1 error codes and messages while adding repository metadata,
PR listing, diff retrieval, rate-limit inspection, and HMAC-SHA256 webhook verification.

SAFETY: Never posts comments or submits pull request reviews automatically.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
from typing import Any

import httpx

from backend.app.core.config import settings


class GitHubAPIError(Exception):
    """Represents an error returned by the GitHub integration."""

    def __init__(
        self,
        status_code: int,
        message: str,
        *,
        rate_limit_remaining: int | None = None,
        rate_limit_reset: int | None = None,
    ):
        self.status_code = status_code
        self.message = message
        self.rate_limit_remaining = rate_limit_remaining
        self.rate_limit_reset = rate_limit_reset
        super().__init__(message)


def verify_github_webhook_signature(
    payload_body: bytes,
    signature_header: str | None,
    secret: str | None = None,
) -> bool:
    """
    Verify GitHub ``X-Hub-Signature-256`` header using constant-time HMAC comparison.

    Returns False if secret or header is missing, malformed, or does not match.
    """
    active_secret = secret if secret is not None else settings.GITHUB_WEBHOOK_SECRET
    if not active_secret or not signature_header:
        return False
    if not signature_header.startswith("sha256="):
        return False
    expected_digest = hmac.new(
        active_secret.encode("utf-8"),
        payload_body,
        hashlib.sha256,
    ).hexdigest()
    provided_digest = signature_header.removeprefix("sha256=").strip()
    return hmac.compare_digest(expected_digest, provided_digest)


def _parse_int_header(headers: httpx.Headers, key: str) -> int | None:
    raw = headers.get(key)
    if raw and raw.isdigit():
        return int(raw)
    return None


class GitHubService:
    """Handles communication with the GitHub REST API."""

    def __init__(self, transport=None):
        self.base_url = settings.GITHUB_API_URL
        self.timeout = 20.0
        self.transport = transport
        self.last_rate_limit: dict[str, int | None] = {
            "limit": None,
            "remaining": None,
            "reset": None,
        }

    def _get_headers(self, accept: str = "application/vnd.github+json") -> dict[str, str]:
        headers = {
            "Accept": accept,
            "X-GitHub-Api-Version": "2022-11-28",
        }
        if settings.GITHUB_TOKEN:
            headers["Authorization"] = f"Bearer {settings.GITHUB_TOKEN}"
        return headers

    def _record_rate_limit(self, response: httpx.Response) -> None:
        self.last_rate_limit = {
            "limit": _parse_int_header(response.headers, "X-RateLimit-Limit"),
            "remaining": _parse_int_header(response.headers, "X-RateLimit-Remaining"),
            "reset": _parse_int_header(response.headers, "X-RateLimit-Reset"),
        }

    async def _request(
        self,
        url: str,
        params: dict[str, Any] | None = None,
        accept: str = "application/vnd.github+json",
    ) -> httpx.Response:
        """Send a GET request with bounded retries on transient gateway failures."""
        max_attempts = max(1, settings.GITHUB_MAX_RETRIES + 1)

        for attempt in range(max_attempts):
            try:
                async with httpx.AsyncClient(
                    timeout=self.timeout,
                    transport=self.transport,
                ) as client:
                    response = await client.get(
                        url,
                        headers=self._get_headers(accept=accept),
                        params=params,
                    )

                self._record_rate_limit(response)

                if response.status_code in {502, 503, 504} and attempt < max_attempts - 1:
                    await asyncio.sleep(0.15 * (2**attempt))
                    continue

                response.raise_for_status()
                return response

            except httpx.HTTPStatusError as error:
                status = error.response.status_code
                self._record_rate_limit(error.response)

                if status == 401:
                    message = "GitHub authentication failed."
                elif status == 403:
                    message = "GitHub access forbidden or API rate limit exceeded."
                elif status == 404:
                    message = "Pull request or repository not found."
                else:
                    message = "GitHub API request failed."

                raise GitHubAPIError(
                    status,
                    message,
                    rate_limit_remaining=self.last_rate_limit.get("remaining"),
                    rate_limit_reset=self.last_rate_limit.get("reset"),
                ) from error

            except httpx.TimeoutException as error:
                raise GitHubAPIError(
                    504, "GitHub API request timed out."
                ) from error

            except httpx.RequestError as error:
                raise GitHubAPIError(
                    503, "Unable to connect to GitHub."
                ) from error

        raise GitHubAPIError(502, "GitHub API request failed.")

    async def _request_json(self, url: str, params: dict[str, Any] | None = None):
        """Send a request and parse JSON while handling common GitHub API errors."""
        response = await self._request(url, params=params)
        try:
            return response.json(), response
        except ValueError as error:
            raise GitHubAPIError(
                502, "GitHub returned an invalid response."
            ) from error

    async def get_repository(self, owner: str, repo: str) -> dict[str, Any]:
        """Fetch repository metadata from GitHub."""
        url = f"{self.base_url}/repos/{owner}/{repo}"
        data, _ = await self._request_json(url)
        if not isinstance(data, dict):
            raise GitHubAPIError(502, "Unexpected GitHub repository response.")
        return data

    async def list_pull_requests(
        self,
        owner: str,
        repo: str,
        *,
        state: str = "open",
        per_page: int = 30,
        max_pages: int = 3,
    ) -> list[dict[str, Any]]:
        """List pull requests for a repository using pagination."""
        url: str | None = f"{self.base_url}/repos/{owner}/{repo}/pulls"
        params: dict[str, Any] | None = {"state": state, "per_page": min(100, max(1, per_page))}
        results: list[dict[str, Any]] = []
        pages = 0

        while url and pages < max_pages:
            data, response = await self._request_json(url, params=params)
            if not isinstance(data, list):
                raise GitHubAPIError(502, "Unexpected GitHub pull requests response.")
            results.extend(data)
            pages += 1
            next_link = response.links.get("next")
            url = next_link["url"] if next_link else None
            params = None

        return results

    async def get_pull_request(self, owner: str, repo: str, pull_number: int):
        """Fetch a GitHub pull request."""
        url = f"{self.base_url}/repos/{owner}/{repo}/pulls/{pull_number}"
        data, _ = await self._request_json(url)
        return data

    async def get_pull_request_diff(self, owner: str, repo: str, pull_number: int) -> str:
        """Fetch the raw unified diff for a GitHub pull request."""
        url = f"{self.base_url}/repos/{owner}/{repo}/pulls/{pull_number}"
        response = await self._request(url, accept="application/vnd.github.v3.diff")
        return response.text

    async def get_pull_request_files(self, owner: str, repo: str, pull_number: int):
        """Fetch all changed files using GitHub pagination."""
        url: str | None = f"{self.base_url}/repos/{owner}/{repo}/pulls/{pull_number}/files"
        files: list[dict[str, Any]] = []
        params: dict[str, Any] | None = {"per_page": 100}

        while url:
            data, response = await self._request_json(url, params=params)
            if not isinstance(data, list):
                raise GitHubAPIError(502, "Unexpected GitHub files response.")

            files.extend(data)
            next_link = response.links.get("next")
            url = next_link["url"] if next_link else None
            # Parameters are already included in the next URL.
            params = None

        return files

    async def create_pull_request_review(
        self,
        owner: str,
        repo: str,
        pull_number: int,
        *,
        body: str,
        comments: list[dict[str, Any]] | None = None,
        commit_id: str | None = None,
        event: str = "COMMENT",
    ) -> dict[str, Any]:
        """Submit an advisory GitHub pull request review comment.

        SAFETY INVARIANT: Only ``COMMENT`` events are permitted. PR Sentinel AI
        never automatically approves, requests-changes as a merge gate, or merges PRs.
        """
        if event.upper() != "COMMENT":
            raise GitHubAPIError(
                400,
                "Safety policy allows only advisory COMMENT reviews; auto-approve is forbidden.",
            )
        if not settings.GITHUB_TOKEN:
            raise GitHubAPIError(
                401,
                "GITHUB_TOKEN must be configured to publish pull request review comments.",
            )

        url = f"{self.base_url}/repos/{owner}/{repo}/pulls/{pull_number}/reviews"
        payload: dict[str, Any] = {
            "event": "COMMENT",
            "body": body,
        }
        if commit_id:
            payload["commit_id"] = commit_id
        if comments:
            payload["comments"] = comments

        try:
            async with httpx.AsyncClient(
                timeout=self.timeout,
                transport=self.transport,
            ) as client:
                response = await client.post(
                    url,
                    headers=self._get_headers(),
                    json=payload,
                )
            self._record_rate_limit(response)
            response.raise_for_status()
            data = response.json()
            if not isinstance(data, dict):
                raise GitHubAPIError(502, "Unexpected GitHub review publish response.")
            return data
        except httpx.HTTPStatusError as error:
            self._record_rate_limit(error.response)
            status = error.response.status_code
            raise GitHubAPIError(
                status,
                f"GitHub refused review comment publish (HTTP {status}).",
                rate_limit_remaining=self.last_rate_limit.get("remaining"),
                rate_limit_reset=self.last_rate_limit.get("reset"),
            ) from error
        except httpx.TimeoutException as error:
            raise GitHubAPIError(504, "GitHub API request timed out.") from error
        except httpx.RequestError as error:
            raise GitHubAPIError(503, "Unable to connect to GitHub.") from error


github_service = GitHubService()
