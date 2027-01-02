"""Application configuration loaded from environment variables.

Preserves all v1 Settings attributes for backward compatibility while adding
configuration for Gemini AI, PostgreSQL/SQLAlchemy, JWT auth, webhooks, CORS,
and rate limiting.
"""

from __future__ import annotations

import os
import secrets

from dotenv import load_dotenv

# Load environment variables from the project's .env file (never committed)
load_dotenv()


def _parse_bool(value: str | None, default: bool = False) -> bool:
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _parse_csv(value: str | None, default: list[str]) -> list[str]:
    if not value or not value.strip():
        return list(default)
    return [item.strip() for item in value.split(",") if item.strip()]


def _parse_int(name: str, default: int, *, minimum: int | None = None) -> int:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        parsed = int(raw.strip())
    except ValueError as error:
        raise ValueError(
            f"Invalid integer for environment variable {name!r}: {raw!r}."
        ) from error
    if minimum is not None and parsed < minimum:
        raise ValueError(
            f"Environment variable {name!r} must be >= {minimum} (got {parsed})."
        )
    return parsed


def _parse_float(name: str, default: float, *, minimum: float | None = None) -> float:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        parsed = float(raw.strip())
    except ValueError as error:
        raise ValueError(
            f"Invalid number for environment variable {name!r}: {raw!r}."
        ) from error
    if minimum is not None and parsed < minimum:
        raise ValueError(
            f"Environment variable {name!r} must be >= {minimum} (got {parsed})."
        )
    return parsed


_DEFAULT_JWT_SECRET = secrets.token_urlsafe(48)


class Settings:
    # Application metadata (v1 preserved)
    APP_NAME: str = os.getenv("APP_NAME", "PR Sentinel AI")
    APP_VERSION: str = os.getenv("APP_VERSION", "2.0.0")
    APP_ENV: str = os.getenv("APP_ENV", "development")
    DEBUG: bool = _parse_bool(os.getenv("DEBUG"), default=False)

    # GitHub integration (v1 preserved + webhook & safety controls)
    GITHUB_TOKEN: str | None = os.getenv("GITHUB_TOKEN") or None
    GITHUB_API_URL: str = os.getenv("GITHUB_API_URL", "https://api.github.com")
    GITHUB_WEBHOOK_SECRET: str | None = os.getenv("GITHUB_WEBHOOK_SECRET") or None
    GITHUB_MAX_RETRIES: int = _parse_int("GITHUB_MAX_RETRIES", 2, minimum=0)
    # Explicit authorization safeguard: never auto-post PR comments unless enabled
    AUTO_POST_GITHUB_COMMENTS: bool = _parse_bool(
        os.getenv("AUTO_POST_GITHUB_COMMENTS"), default=False
    )

    # Multi-provider AI routing & Gemini AI integration
    LLM_PROVIDER: str = os.getenv("LLM_PROVIDER", "auto").strip().lower()
    GEMINI_API_KEY: str | None = os.getenv("GEMINI_API_KEY") or None
    GEMINI_MODEL: str = os.getenv("GEMINI_MODEL", "gemini-2.5-flash")
    GEMINI_API_URL: str = os.getenv(
        "GEMINI_API_URL", "https://generativelanguage.googleapis.com/v1beta"
    )
    GEMINI_TIMEOUT_SECONDS: float = _parse_float("GEMINI_TIMEOUT_SECONDS", 30.0, minimum=0.1)
    GEMINI_MAX_RETRIES: int = _parse_int("GEMINI_MAX_RETRIES", 2, minimum=0)
    AI_REVIEW_ENABLED: bool = _parse_bool(os.getenv("AI_REVIEW_ENABLED"), default=True)

    # OpenAI-compatible provider (OpenAI, Ollama, vLLM, Groq, OpenRouter, etc.)
    OPENAI_API_KEY: str | None = os.getenv("OPENAI_API_KEY") or None
    OPENAI_API_BASE_URL: str = os.getenv("OPENAI_API_BASE_URL", "https://api.openai.com/v1")
    OPENAI_MODEL: str = os.getenv("OPENAI_MODEL", "gpt-4o-mini")
    OPENAI_TIMEOUT_SECONDS: float = _parse_float("OPENAI_TIMEOUT_SECONDS", 30.0, minimum=0.1)

    # Async webhook job queue controls
    WEBHOOK_AUTO_ENQUEUE: bool = _parse_bool(os.getenv("WEBHOOK_AUTO_ENQUEUE"), default=True)
    JOB_MAX_ATTEMPTS: int = _parse_int("JOB_MAX_ATTEMPTS", 3, minimum=1)

    # Database (PostgreSQL primary; SQLite fallback for local dev/testing)
    DATABASE_URL: str = os.getenv("DATABASE_URL", "sqlite:///./pr_sentinel.db")

    # Authentication & Security
    JWT_SECRET_KEY: str = os.getenv("JWT_SECRET_KEY") or _DEFAULT_JWT_SECRET
    JWT_EXPIRE_MINUTES: int = _parse_int("JWT_EXPIRE_MINUTES", 1440, minimum=1)
    JWT_ALGORITHM: str = "HS256"

    # CORS (explicit allowlist — never wildcard with credentials)
    CORS_ORIGINS: list[str] = _parse_csv(
        os.getenv("CORS_ORIGINS"),
        ["http://localhost:3000", "http://127.0.0.1:3000"],
    )

    # Rate limiting
    RATE_LIMIT_ENABLED: bool = _parse_bool(os.getenv("RATE_LIMIT_ENABLED"), default=True)
    RATE_LIMIT_REQUESTS: int = _parse_int("RATE_LIMIT_REQUESTS", 120, minimum=1)
    RATE_LIMIT_WINDOW_SECONDS: int = _parse_int("RATE_LIMIT_WINDOW_SECONDS", 60, minimum=1)

    # Analysis bounds
    MAX_PR_FILES_FOR_AI: int = _parse_int("MAX_PR_FILES_FOR_AI", 20, minimum=1)
    MAX_DIFF_CHARS_FOR_AI: int = _parse_int("MAX_DIFF_CHARS_FOR_AI", 24000, minimum=1)

    def is_jwt_secret_ephemeral(self) -> bool:
        return not os.getenv("JWT_SECRET_KEY")

    def active_llm_provider(self) -> str:
        """Resolve the currently selected LLM provider name without exposing secrets."""
        mode = self.LLM_PROVIDER
        if mode == "openai_compatible":
            return "openai_compatible"
        if mode == "gemini":
            return "gemini"
        if self.GEMINI_API_KEY:
            return "gemini"
        if self.OPENAI_API_KEY:
            return "openai_compatible"
        return "gemini"

    def public_status(self) -> dict[str, object]:
        """Return safe non-secret configuration status for API/UI diagnostics."""
        return {
            "app_name": self.APP_NAME,
            "version": self.APP_VERSION,
            "environment": self.APP_ENV,
            "github_token_configured": bool(self.GITHUB_TOKEN),
            "github_webhook_secret_configured": bool(self.GITHUB_WEBHOOK_SECRET),
            "llm_provider": self.LLM_PROVIDER,
            "active_llm_provider": self.active_llm_provider(),
            "gemini_configured": bool(self.GEMINI_API_KEY),
            "gemini_model": self.GEMINI_MODEL,
            "openai_compatible_configured": bool(self.OPENAI_API_KEY),
            "openai_model": self.OPENAI_MODEL,
            "openai_base_url": self.OPENAI_API_BASE_URL,
            "ai_review_enabled": self.AI_REVIEW_ENABLED,
            "auto_post_github_comments": self.AUTO_POST_GITHUB_COMMENTS,
            "webhook_auto_enqueue": self.WEBHOOK_AUTO_ENQUEUE,
            "database_dialect": self.DATABASE_URL.split(":", 1)[0].split("+", 1)[0],
            "rate_limit_enabled": self.RATE_LIMIT_ENABLED,
            "cors_origins": self.CORS_ORIGINS,
        }


settings = Settings()
