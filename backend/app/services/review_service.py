def review_pull_request(owner: str, repo: str, pull_number: int):
    return {
        "message": "Pull Request details received successfully",
        "repository": f"{owner}/{repo}",
        "pull_number": pull_number,
        "status": "pending_review"
    }