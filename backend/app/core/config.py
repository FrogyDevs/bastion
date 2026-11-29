"""Typed application settings, loaded from environment variables.

Missing or invalid required settings fail fast with a clear message
(see `load_settings`). Secrets are held as `SecretStr` so they never show up
in reprs, logs or error messages.
"""

from __future__ import annotations

from functools import lru_cache
from typing import Literal

from pydantic import Field, SecretStr, ValidationError
from pydantic_settings import BaseSettings, SettingsConfigDict

LogLevel = Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"]


class ConfigError(RuntimeError):
    """Raised when required configuration is missing or invalid."""


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=None,
        case_sensitive=False,
        extra="ignore",
        frozen=True,
    )

    # Required
    app_env: Literal["development", "test", "production"]
    database_url: SecretStr = Field(
        description="PostgreSQL URL, e.g. postgresql://user:pass@host:5432/db",
    )

    # Optional
    log_level: LogLevel = "INFO"
    api_root_path: str = Field(default="", pattern=r"^(/[A-Za-z0-9._-]+)*$")
    worker_heartbeat_path: str = "/tmp/kmusoc-worker-heartbeat"  # noqa: S108
    worker_heartbeat_interval_s: float = Field(default=10.0, gt=0)

    # Reserved for the optional AI add-on (milestone M7). Read but unused in v1.
    ai_enabled: bool = False
    ai_endpoint: str | None = None
    ai_model: str | None = None


def load_settings() -> Settings:
    """Load settings from the environment or raise `ConfigError`.

    The error message names every missing or invalid variable but never
    echoes the offending values (they may be secrets).
    """
    try:
        return Settings()  # values come from the environment
    except ValidationError as exc:
        problems: list[str] = []
        for err in exc.errors():
            name = ".".join(str(part) for part in err["loc"]).upper()
            if err["type"] == "missing":
                problems.append(f"{name} is required but not set")
            else:
                problems.append(f"{name} is invalid: {err['msg']}")
        raise ConfigError("Invalid configuration: " + "; ".join(problems)) from None


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return load_settings()
