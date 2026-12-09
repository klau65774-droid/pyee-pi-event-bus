"""Runtime configuration for Raspberry Pi 4B (4 GB RAM) event bus defaults."""

from __future__ import annotations

from functools import lru_cache

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class PiEventBusSettings(BaseSettings):
    """Typed non-sensitive configuration bound to PI_BUS_* environment variables."""

    model_config = SettingsConfigDict(env_prefix="PI_BUS_", case_sensitive=False, extra="ignore")

    total_ram_mb: int = Field(default=4096, ge=512, le=4096)
    os_reserve_mb: int = Field(default=1536, ge=256, le=8192)
    max_ai_ram_mb: int = Field(default=2560, ge=256, le=2560)
    thermal_warn_c: float = Field(default=75.0, ge=45.0, le=75.0)
    thermal_critical_c: float = Field(default=80.0, ge=50.0, le=80.0)
    max_queue_depth: int = Field(default=512, ge=8, le=8192)
    max_listeners_per_event: int = Field(default=32, ge=1, le=256)
    listener_timeout_ms: float = Field(default=50.0, ge=1.0, le=5000.0)
    breaker_failure_threshold: int = Field(default=3, ge=1, le=20)
    breaker_reset_ms: float = Field(default=5000.0, ge=100.0, le=60000.0)
    sqlite_busy_timeout_ms: int = Field(default=2000, ge=100, le=30000)
    max_request_bytes: int = Field(default=262144, ge=1024, le=2097152)
    max_json_depth: int = Field(default=32, ge=4, le=32)
    replay_ttl_seconds: int = Field(default=300, ge=10, le=86400)
    cors_origins: list[str] = Field(
        default_factory=lambda: [
            "http://127.0.0.1:5173",
            "http://localhost:5173",
            "http://127.0.0.1:4173",
            "http://localhost:4173",
        ]
    )
    sealed_dir: str = Field(default="")

    @model_validator(mode="after")
    def validate_hardware_bounds(self) -> PiEventBusSettings:
        if self.os_reserve_mb >= self.total_ram_mb or self.max_ai_ram_mb > self.total_ram_mb - self.os_reserve_mb:
            raise ValueError("AI RAM budget exceeds available RAM after the OS reserve")
        if self.thermal_critical_c <= self.thermal_warn_c:
            raise ValueError("Critical temperature must exceed warning temperature")
        return self


@lru_cache(maxsize=1)
def get_settings() -> PiEventBusSettings:
    """Return cached PiEventBusSettings instance."""
    return PiEventBusSettings()
