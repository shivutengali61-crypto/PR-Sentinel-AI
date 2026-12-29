
from fastapi import APIRouter

router = APIRouter()


@router.get("/api/health")
def health_check():
    return {
        "status": "healthy",
        "service": "PR Sentinel AI"
    }


@router.get("/api/info")
def application_info():
    return {
        "name": "PR Sentinel AI",
        "description": "AI-powered GitHub Pull Request Review Agent",
        "version": "1.0.0"
    }

from fastapi import APIRouter

router = APIRouter()


@router.get("/health")
def health_check():
    return {
        "status": "healthy",
        "service": "PR Sentinel AI"
    }


@router.get("/info")
def application_info():
    return {
        "name": "PR Sentinel AI",
        "description": "AI-powered GitHub Pull Request Review Agent",
        "version": "1.0.0"
    }           
from fastapi import APIRouter

router = APIRouter()


@router.get("/health")
def health_check():
    return {
        "status": "healthy",
        "service": "PR Sentinel AI"
    }


@router.get("/info")
def application_info():
    return {
        "name": "PR Sentinel AI",
        "description": "AI-powered GitHub Pull Request Review Agent",
        "version": "1.0.0"
    }
from backend.app.api.schemas import PullRequestReviewRequest


@router.post("/review")
def review_pull_request(request: PullRequestReviewRequest):
    return {
        "message": "Pull Request details received successfully",
        "repository": f"{request.owner}/{request.repo}",
        "pull_number": request.pull_number,
        "status": "pending_review"
    }