"""Runtime configuration."""
from __future__ import annotations

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="HGUARD_", extra="ignore")
    database_url: str = "sqlite:///hguard.db"
    api_host: str = "127.0.0.1"
    api_port: int = 8101


settings = Settings()
