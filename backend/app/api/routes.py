from fastapi import APIRouter, HTTPException

from backend.app.api.schemas import PullRequestReviewRequest
from backend.app.services.github_service import GitHubAPIError
from backend.app.services.review_service import (
    review_pull_request as process_review,
)

router = APIRouter()


@router.get("/health")
def health_check():
    return {
        "status": "healthy",
        "service": "PR Sentinel AI",
    }


@router.get("/info")
def application_info():
    return {
        "name": "PR Sentinel AI",
        "description": "AI-powered GitHub Pull Request Review Agent",
        "version": "1.0.0",
    }


@router.post("/review")
async def review_endpoint(request: PullRequestReviewRequest):
    try:
        return await process_review(
            owner=request.owner,
            repo=request.repo,
            pull_number=request.pull_number,
        )

    except GitHubAPIError as error:
        raise HTTPException(
            status_code=error.status_code,
            detail=error.message,
        ) from error