"""Pydantic request and response schemas for PR Sentinel AI API."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, EmailStr, Field


class PullRequestReviewRequest(BaseModel):
    owner: str = Field(
        min_length=1,
        max_length=100,
        pattern=r"^[A-Za-z0-9_.-]+$",
        description="GitHub repository owner",
    )
    repo: str = Field(
        min_length=1,
        max_length=100,
        pattern=r"^[A-Za-z0-9_.-]+$",
        description="GitHub repository name",
    )
    pull_number: int = Field(
        ge=1,
        description="GitHub Pull Request number",
    )
    include_ai: bool = Field(
        default=False,
        description="Run optional Gemini AI code review alongside static analysis",
    )


class DirectCodeScanRequest(BaseModel):
    filename: str = Field(
        min_length=1,
        max_length=300,
        description="Target filename (e.g. app/auth.py) used for language-specific analysis",
    )
    source_code: str = Field(
        min_length=1,
        max_length=100_000,
        description="Source code content to analyze statically (never executed)",
    )
    include_ai: bool = Field(
        default=False,
        description="Run optional Gemini AI code review alongside static analysis",
    )


class UserRegisterRequest(BaseModel):
    email: EmailStr
    full_name: str = Field(min_length=2, max_length=150)
    password: str = Field(min_length=8, max_length=128)


class UserLoginRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=128)


class RepositoryCreateRequest(BaseModel):
    owner: str = Field(
        min_length=1,
        max_length=100,
        pattern=r"^[A-Za-z0-9_.-]+$",
    )
    name: str = Field(
        min_length=1,
        max_length=100,
        pattern=r"^[A-Za-z0-9_.-]+$",
    )
    default_branch: str = Field(default="main", min_length=1, max_length=100)
    description: str | None = Field(default=None, max_length=1000)
    webhook_enabled: bool = False
    auto_review: bool = False
    sync_from_github: bool = False


class FindingStatusUpdateRequest(BaseModel):
    status: Literal["open", "acknowledged", "resolved", "false_positive"]
    feedback_note: str | None = Field(default=None, max_length=1000)


class RuleToggleRequest(BaseModel):
    enabled: bool


class RepositoryPolicyUpdateRequest(BaseModel):
    max_critical: int | None = Field(default=None, ge=0, le=100)
    max_high: int | None = Field(default=None, ge=0, le=100)
    min_security_score: int | None = Field(default=None, ge=0, le=100)
    flag_prompt_injection: bool | None = None
    require_tests_for_sensitive_changes: bool | None = None
    auto_review: bool | None = None


class ReviewPublishRequest(BaseModel):
    confirm_advisory_comment: bool = Field(
        default=False,
        description="Explicit human confirmation to publish an advisory COMMENT review (never approves/merges).",
    )
