
import os

from dotenv import load_dotenv


# Load environment variables from the project's .env file
load_dotenv()


class Settings:
    APP_NAME: str = os.getenv(
        "APP_NAME",
        "PR Sentinel AI"
    )

    APP_VERSION: str = os.getenv(
        "APP_VERSION",
        "1.0.0"
    )

    APP_ENV: str = os.getenv(
        "APP_ENV",
        "development"
    )

    DEBUG: bool = os.getenv(
        "DEBUG",
        "false"
    ).lower() == "true"

    # GitHub integration
    GITHUB_TOKEN: str | None = os.getenv("GITHUB_TOKEN")

    GITHUB_API_URL: str = "https://api.github.com"


settings = Settings()
