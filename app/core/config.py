from functools import lru_cache
from typing import Literal

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Typed runtime configuration loaded from environment variables."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    app_name: str = "DataScrub"
    app_env: Literal["development", "test", "production"] = "development"
    database_url: str = "postgresql+asyncpg://datascrub:datascrub@db:5432/datascrub"
    groq_api_key: SecretStr | None = None
    groq_model: str = "openai/gpt-oss-20b"
    groq_base_url: str = "https://api.groq.com/openai/v1"

    max_file_bytes: int = Field(default=10 * 1024 * 1024, ge=1)
    max_batch_bytes: int = Field(default=50 * 1024 * 1024, ge=1)
    max_files_per_batch: int = Field(default=20, ge=1, le=100)
    max_document_chars: int = Field(default=500_000, ge=1)
    max_pdf_pages: int = Field(default=200, ge=1, le=2_000)
    ocr_enabled: bool = True
    ocr_language: str = "eng"
    default_phone_region: str = Field(default="PK", min_length=2, max_length=2)
    chat_history_messages: int = Field(default=12, ge=0, le=50)
    ai_context_max_chars: int = Field(default=120_000, ge=1_000)
    groq_timeout_seconds: float = Field(default=45.0, ge=1, le=120)
    groq_max_retries: int = Field(default=2, ge=0, le=5)
    groq_repair_attempts: int = Field(default=1, ge=0, le=1)
    groq_max_output_tokens: int = Field(default=1_024, ge=256, le=65_536)
    groq_reasoning_effort: Literal["low", "medium", "high"] = "low"
    max_chat_messages_stored: int = Field(default=100, ge=2, le=1_000)

    @field_validator("database_url")
    @classmethod
    def require_postgresql(cls, value: str) -> str:
        if not value.startswith(("postgresql+asyncpg://", "postgresql://")):
            raise ValueError("DATABASE_URL must use PostgreSQL; SQLite is not supported")
        return value

    @field_validator("default_phone_region")
    @classmethod
    def uppercase_region(cls, value: str) -> str:
        return value.upper()


@lru_cache
def get_settings() -> Settings:
    return Settings()
