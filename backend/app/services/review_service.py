
from backend.app.services.diff_analyzer import analyze_files
from backend.app.services.github_service import (
    GitHubAPIError,
    github_service,
)
from backend.app.services.rule_engine import analyze_changed_files


async def review_pull_request(
    owner: str,
    repo: str,
    pull_number: int,
):
    """
    Fetch pull request details and analyze changed files.
    """

    try:
        # Step 1: Fetch pull request metadata.
        pull_request = await github_service.get_pull_request(
            owner=owner,
            repo=repo,
            pull_number=pull_number,
        )

        # Step 2: Fetch all changed files.
        changed_files = await github_service.get_pull_request_files(
            owner=owner,
            repo=repo,
            pull_number=pull_number,
        )

        # Step 3: Analyze the Git diff.
        diff_analysis = analyze_files(changed_files)

        # Step 4: Run security and code-quality rules.
        rule_analysis = analyze_changed_files(
            diff_analysis["files"]
        )

        # Step 5: Prepare the structured response.
        return {
            "message": "Pull request fetched successfully.",
            "repository": f"{owner}/{repo}",
            "pull_number": pull_number,
            "status": "fetched",
            "pull_request": {
                "title": pull_request.get("title"),
                "state": pull_request.get("state"),
                "html_url": pull_request.get("html_url"),
                "user": (
                    pull_request.get("user", {}).get("login")
                    if isinstance(pull_request.get("user"), dict)
                    else None
                ),
                "base_branch": (
                    pull_request.get("base", {}).get("ref")
                    if isinstance(pull_request.get("base"), dict)
                    else None
                ),
                "head_branch": (
                    pull_request.get("head", {}).get("ref")
                    if isinstance(pull_request.get("head"), dict)
                    else None
                ),
            },
            "files_changed": len(changed_files),
            "diff_analysis": diff_analysis,
            "rule_analysis": rule_analysis,
            "files": [
                {
                    "filename": file.get("filename"),
                    "status": file.get("status"),
                    "additions": file.get("additions"),
                    "deletions": file.get("deletions"),
                    "changes": file.get("changes"),
                    "patch": file.get("patch"),
                }
                for file in changed_files
            ],
        }

    except GitHubAPIError:
        # Preserve the original GitHub error for the API layer.
        raise
