"""Central Backend Configuration Settings for DRISTHI."""

import os
from pathlib import Path
from typing import Any, List, Optional, Union
from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


# Root directory of the backend module
BACKEND_DIR = Path(__file__).resolve().parent.parent.parent
PROJECT_ROOT = BACKEND_DIR.parent


class BackendSettings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="allow")

    PROJECT_NAME: str = "DRISTHI Central Backend & Threat Telemetry"
    VERSION: str = "1.0.0"
    API_V1_PREFIX: str = "/api"
    DEBUG: bool = False

    # Database: Default to local SQLite file if PostgreSQL is not specified
    # Format for PostgreSQL: postgresql+psycopg://postgres:postgres@localhost:5432/drishti
    DATABASE_URL: str = os.getenv(
        "DATABASE_URL",
        f"sqlite:///{PROJECT_ROOT / 'var' / 'data' / 'drishti_central.db'}"
    )

    # Environment mode: development, staging, production
    DRISHTI_ENV: str = os.getenv("DRISHTI_ENV", "")
    ENV: str = os.getenv("ENV", "")

    # Authentication Secret for Ingestion (Shared with Person 1's collector)
    BACKEND_API_KEY: Optional[str] = os.getenv("BACKEND_API_KEY", "")

    # Multi-Tenant Isolation
    DEFAULT_TENANT_ID: str = os.getenv("DEFAULT_TENANT_ID", os.getenv("TENANT_ID", "tenant-apex-001"))

    # Allowed CORS Origins for Dashboard UI
    FRONTEND_ORIGINS: Optional[str] = os.getenv("FRONTEND_ORIGINS", None)
    CORS_ORIGINS: List[str] = [
        "http://localhost:3000",
        "http://localhost:5173",
        "http://127.0.0.1:3000",
        "http://127.0.0.1:5173",
        "http://localhost:8080",
    ]

    @field_validator("CORS_ORIGINS", mode="before")
    @classmethod
    def assemble_cors_origins(cls, v: Any) -> List[str]:
        default_origins = [
            "http://localhost:3000",
            "http://localhost:5173",
            "http://127.0.0.1:3000",
            "http://127.0.0.1:5173",
            "http://localhost:8080",
        ]
        origins_to_check = os.getenv("FRONTEND_ORIGINS") or os.getenv("CORS_ORIGINS")
        if origins_to_check:
            if origins_to_check.strip().startswith("["):
                import json
                try:
                    return json.loads(origins_to_check)
                except Exception:
                    pass
            parsed = [i.strip() for i in origins_to_check.split(",") if i.strip()]
            if parsed:
                # Merge with default development origins, preserving uniqueness
                return list(dict.fromkeys(default_origins + parsed))
        if isinstance(v, list):
            return v
        return default_origins

    # Session Lifecycle Thresholds
    SESSION_IDLE_TIMEOUT_SECONDS: int = 1800  # 30 mins idle -> session closed
    MAX_BATCH_INGESTION_SIZE: int = 200

    # Webhook Delivery & Verification Settings
    WEBHOOK_TIMEOUT_SECONDS: int = int(os.getenv("WEBHOOK_TIMEOUT_SECONDS", "5"))
    WEBHOOK_MAX_RETRIES: int = int(os.getenv("WEBHOOK_MAX_RETRIES", "3"))
    WEBHOOK_ALLOW_INTERNAL_URLS: bool = os.getenv("WEBHOOK_ALLOW_INTERNAL_URLS", "false").lower() in ("true", "1", "yes")
    STRIPE_WEBHOOK_SECRET: Optional[str] = None
    STRIPE_WEBHOOK_TOLERANCE_SECONDS: int = int(os.getenv("STRIPE_WEBHOOK_TOLERANCE_SECONDS", "300"))

    # Cross-Service Breadcrumb Lateral Movement Correlation Settings
    BREADCRUMB_CORRELATION_WINDOW_SECONDS: int = int(os.getenv("BREADCRUMB_CORRELATION_WINDOW_SECONDS", "86400"))
    BREADCRUMB_ALLOW_CROSS_IP_CORRELATION: bool = os.getenv(
        "BREADCRUMB_ALLOW_CROSS_IP_CORRELATION", "true"
    ).lower() in ("true", "1", "yes")

    # Alert Tiering & Incident Aggregation Settings
    INCIDENT_CORRELATION_WINDOW_SECONDS: int = int(os.getenv("INCIDENT_CORRELATION_WINDOW_SECONDS", "7200"))
    BRUTE_FORCE_FAILURE_THRESHOLD: int = int(os.getenv("BRUTE_FORCE_FAILURE_THRESHOLD", "3"))
    DEFAULT_WEBHOOK_ALERT_THRESHOLD: str = os.getenv("DEFAULT_WEBHOOK_ALERT_THRESHOLD", "HIGH").upper()

    # Phase 3 RL Adaptive Deception Engine Settings
    RL_DEFAULT_EXECUTION_MODE: str = os.getenv("RL_DEFAULT_EXECUTION_MODE", "shadow").lower()
    RL_DEFAULT_ARTIFACT_PATH: str = os.getenv(
        "RL_DEFAULT_ARTIFACT_PATH",
        str(PROJECT_ROOT / "rl_engine" / "artifacts" / "linucb_v1.json"),
    )
    RL_DEFAULT_V2_ARTIFACT_PATH: str = os.getenv(
        "RL_DEFAULT_V2_ARTIFACT_PATH",
        str(PROJECT_ROOT / "rl_engine" / "artifacts" / "linucb_v2.json"),
    )



settings = BackendSettings()

_BACKEND_API_KEY_PLACEHOLDERS = {
    "your_backend_api_key",
    "changeme",
    "replace_me",
    "placeholder",
}


def validate_production_security() -> None:
    """Refuses to start in production when BACKEND_API_KEY is missing, blank, or a template placeholder."""
    drishti_env = (os.getenv("DRISHTI_ENV") or settings.DRISHTI_ENV or "").strip().lower()
    generic_env = (os.getenv("ENV") or settings.ENV or "").strip().lower()
    if drishti_env != "production" and generic_env != "production":
        return

    raw_key = settings.BACKEND_API_KEY if isinstance(settings.BACKEND_API_KEY, str) else ""
    cleaned_key = raw_key.strip()
    if not cleaned_key or cleaned_key.lower() in _BACKEND_API_KEY_PLACEHOLDERS:
        raise RuntimeError(
            "Refusing to start DRISHTI in production without a valid BACKEND_API_KEY. "
            "Set a strong non-placeholder BACKEND_API_KEY environment variable when "
            "DRISHTI_ENV=production or ENV=production."
        )
