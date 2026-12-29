
from pydantic import BaseModel, Field


class PullRequestReviewRequest(BaseModel):
    owner: str = Field(
        min_length=1,
        max_length=100,
        pattern=r"^[A-Za-z0-9_.-]+$",
        description="GitHub repository owner"
    )

    repo: str = Field(
        min_length=1,
        max_length=100,
        pattern=r"^[A-Za-z0-9_.-]+$",
        description="GitHub repository name"
    )

    pull_number: int = Field(
        ge=1,
        description="GitHub Pull Request number"
    )
