
import httpx

from backend.app.core.config import settings


class GitHubAPIError(Exception):
    """Represents an error returned by the GitHub integration."""

    def __init__(self, status_code: int, message: str):
        self.status_code = status_code
        self.message = message
        super().__init__(message)


class GitHubService:
    """Handles communication with the GitHub REST API."""

    def __init__(self, transport=None):
        self.base_url = settings.GITHUB_API_URL
        self.timeout = 20.0
        self.transport = transport

    def _get_headers(self):
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }

        if settings.GITHUB_TOKEN:
            headers["Authorization"] = (
                f"Bearer {settings.GITHUB_TOKEN}"
            )

        return headers

    async def _request_json(self, url, params=None):
        """Send a request and handle common GitHub API errors."""

        try:
            async with httpx.AsyncClient(
                timeout=self.timeout,
                transport=self.transport,
            ) as client:
                response = await client.get(
                    url,
                    headers=self._get_headers(),
                    params=params,
                )

            response.raise_for_status()
            return response.json(), response

        except httpx.HTTPStatusError as error:
            status = error.response.status_code

            if status == 401:
                message = "GitHub authentication failed."
            elif status == 403:
                message = (
                    "GitHub access forbidden or API rate limit exceeded."
                )
            elif status == 404:
                message = (
                    "Pull request or repository not found."
                )
            else:
                message = "GitHub API request failed."

            raise GitHubAPIError(status, message) from error

        except httpx.TimeoutException as error:
            raise GitHubAPIError(
                504, "GitHub API request timed out."
            ) from error

        except httpx.RequestError as error:
            raise GitHubAPIError(
                503, "Unable to connect to GitHub."
            ) from error

        except ValueError as error:
            raise GitHubAPIError(
                502, "GitHub returned an invalid response."
            ) from error

    async def get_pull_request(
        self, owner: str, repo: str, pull_number: int
    ):
        """Fetch a GitHub pull request."""

        url = (
            f"{self.base_url}/repos/{owner}/{repo}"
            f"/pulls/{pull_number}"
        )

        data, _ = await self._request_json(url)
        return data

    async def get_pull_request_files(
        self, owner: str, repo: str, pull_number: int
    ):
        """Fetch all changed files using GitHub pagination."""

        url = (
            f"{self.base_url}/repos/{owner}/{repo}"
            f"/pulls/{pull_number}/files"
        )

        files = []
        params = {"per_page": 100}

        while url:
            data, response = await self._request_json(
                url, params=params
            )

            if not isinstance(data, list):
                raise GitHubAPIError(
                    502, "Unexpected GitHub files response."
                )

            files.extend(data)

            next_link = response.links.get("next")
            url = next_link["url"] if next_link else None

            # Parameters are already included in the next URL.
            params = None

        return files


github_service = GitHubService()
