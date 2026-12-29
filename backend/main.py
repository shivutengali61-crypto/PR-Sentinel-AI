from fastapi import FastAPI

from backend.app.api.routes import router
from backend.app.core.config import settings

app = FastAPI(
    title=settings.APP_NAME,
    description="AI-powered GitHub Pull Request Review Agent",
    version=settings.APP_VERSION,
    debug=settings.DEBUG
)

app.include_router(router, prefix="/api")


@app.get("/")
def root():
    return {
        "message": "Welcome to PR Sentinel AI",
        "status": "running"
    }
