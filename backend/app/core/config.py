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

from app.enrich.store import DEFAULT_DATA_DIR as DEFAULT_ENRICH_DATA_DIR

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
    # Swagger UI and the OpenAPI schema. Off by default: they map the whole API
    # for anyone who reaches it. Turn on only on a development machine.
    api_docs: bool = False
    # Secrets at rest (CA key, later SSH executor keys): AES-256-GCM master key file.
    master_key_file: str = "/run/secrets/master_key"

    # Server enrollment (WP-05)
    public_url: str | None = Field(
        default=None,
        pattern=r"^https?://[A-Za-z0-9.-]+(:[0-9]{1,5})?(/[A-Za-z0-9._/-]*)?$",
        description="URL servers use to reach the API, e.g. https://soc.example.ch/api",
    )
    receiver_host: str | None = Field(
        default=None,
        pattern=r"^[A-Za-z0-9]([A-Za-z0-9-]{0,62})(\.[A-Za-z0-9]([A-Za-z0-9-]{0,62}))*$",
        description="DNS name servers use to reach the syslog TLS receiver",
    )
    receiver_port: int = Field(default=6514, ge=1, le=65535)
    enrollment_token_ttl_s: int = Field(default=3600, ge=60, le=86400)
    server_cert_validity_days: int = Field(default=365, ge=1, le=825)
    server_kit_dir: str = "/srv/server-kit"

    # Syslog TLS receiver (WP-06). Defaults suit a KMU with up to a few hundred servers.
    receiver_extra_names: str = Field(
        default="",
        pattern=r"^[A-Za-z0-9.,-]*$",
        description="Extra DNS names for the receiver certificate, comma separated",
    )
    receiver_max_message_bytes: int = Field(default=16 * 1024, ge=1024, le=1024 * 1024)
    receiver_hard_max_frame_bytes: int = Field(default=256 * 1024, ge=1024, le=8 * 1024 * 1024)
    receiver_max_connections: int = Field(default=1000, ge=1)
    receiver_max_connections_per_server: int = Field(default=4, ge=1)
    receiver_server_rate_msgs_per_s: float = Field(default=500.0, gt=0)
    receiver_server_burst_msgs: float = Field(default=2000.0, gt=0)
    receiver_queue_per_server: int = Field(default=1000, ge=1)
    receiver_idle_timeout_s: float = Field(default=900.0, gt=0)
    receiver_identity_cache_s: float = Field(default=30.0, ge=0)
    receiver_identity_recheck_s: float = Field(default=60.0, gt=0)
    receiver_stats_interval_s: float = Field(default=60.0, gt=0)
    receiver_cert_validity_days: int = Field(default=30, ge=1, le=397)
    receiver_heartbeat_path: str = "/tmp/bastion-receiver-heartbeat"  # noqa: S108

    worker_heartbeat_path: str = "/tmp/bastion-worker-heartbeat"  # noqa: S108
    worker_heartbeat_interval_s: float = Field(default=10.0, gt=0)
    worker_normalize_interval_s: float = Field(default=5.0, gt=0)
    worker_normalize_batch: int = Field(default=2000, ge=1, le=50000)
    worker_retention_interval_s: float = Field(default=86400.0, gt=0)
    worker_detect_interval_s: float = Field(default=30.0, gt=0)

    # Default for tenants without a `retention_days` setting (WP-08).
    retention_days_default: int = Field(default=90, ge=1, le=3650)

    # Offline enrichment databases (WP-15), written by scripts/update-enrichment.sh.
    enrich_data_dir: str = DEFAULT_ENRICH_DATA_DIR

    # Admin login and the API (WP-21).
    auth_require_totp: bool = True
    auth_session_idle_minutes: int = Field(default=30, ge=5, le=480)
    auth_session_absolute_hours: int = Field(default=12, ge=1, le=72)
    auth_cookie_secure: bool = True  # only false for plain-http lab setups
    auth_max_failures: int = Field(default=5, ge=3, le=20)  # then the account locks
    auth_lockout_minutes: int = Field(default=15, ge=1, le=1440)
    auth_ip_max_failures: int = Field(default=30, ge=5, le=1000)  # per address, 15 min
    api_rate_per_minute: int = Field(default=300, ge=10, le=10000)  # per client address
    # Proxies whose X-Forwarded-For is believed (the UI's nginx), comma-separated CIDRs.
    trusted_proxies: str = Field(default="127.0.0.1", pattern=r"^[0-9a-fA-F.:/, ]*$")
    # Who may connect to the API at all (the raw TCP peer, before X-Forwarded-For):
    # the UI's nginx and loopback in the compose stack. Empty = no restriction.
    api_allowed_peers: str = Field(default="", pattern=r"^[0-9a-fA-F.:/, ]*$")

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
