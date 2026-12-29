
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
