from __future__ import annotations

import json
from pathlib import Path
from typing import Annotated, Any, Literal

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

_DEFAULT_RULES_PATH = Path(__file__).resolve().parent / "rules" / "signatures.yaml"


class Settings(BaseSettings):
    """Runtime configuration for SentinelShield loaded from SENTINELSHIELD_* env vars."""

    model_config = SettingsConfigDict(
        env_prefix="SENTINELSHIELD_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    host: str = "127.0.0.1"
    port: int = Field(default=8000, ge=1, le=65535)
    db_path: Path = Path("data/sentinelshield.db")
    log_path: Path = Path("logs/security_events.jsonl")
    rules_path: Path = _DEFAULT_RULES_PATH
    rate_limit_window_seconds: int = Field(default=60, ge=1)
    rate_limit_max_requests: int = Field(default=20, ge=1)
    brute_force_threshold: int = Field(default=5, ge=1)
    scan_threshold: int = Field(default=8, ge=1)
    temp_ban_seconds: int = Field(default=120, ge=0)
    perm_ban_violation_threshold: int = Field(default=3, ge=1)
    trust_proxy_headers: bool = True
    suspicious_action: Literal["allow", "block"] = "allow"
    protected_prefixes: Annotated[tuple[str, ...], NoDecode] = ("/app",)

    @field_validator("protected_prefixes", mode="before")
    @classmethod
    def _parse_protected_prefixes(cls, value: Any) -> tuple[str, ...]:
        if isinstance(value, str):
            stripped = value.strip()
            if not stripped:
                return ()
            if stripped.startswith("["):
                parsed = json.loads(stripped)
                return tuple(str(item).strip() for item in parsed if str(item).strip())
            return tuple(part.strip() for part in stripped.split(",") if part.strip())
        if isinstance(value, (list, tuple, set)):
            return tuple(str(item).strip() for item in value if str(item).strip())
        return (str(value).strip(),)


def get_settings() -> Settings:
    """Return a freshly evaluated Settings instance from environment variables."""
    return Settings()
