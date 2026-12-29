"""Central Backend Configuration Settings for DRISTHI."""

import importlib.util
import json
import os
from pathlib import Path
from typing import Any, List, Optional
from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


# Root directory of the backend module
BACKEND_DIR = Path(__file__).resolve().parent.parent.parent
PROJECT_ROOT = BACKEND_DIR.parent

_DEFAULT_DEV_CORS_ORIGINS = [
    "http://localhost:3000",
    "http://localhost:5173",
    "http://127.0.0.1:3000",
    "http://127.0.0.1:5173",
    "http://localhost:8080",
]


def normalize_database_url(raw_url: str) -> str:
    """Normalize PostgreSQL URLs to SQLAlchemy's installed psycopg driver.

    Render supplies `postgres://` or `postgresql://` connection strings without
    an explicit DBAPI driver; rewrite those to `postgresql+psycopg://` when
    psycopg (v3) is installed (leaving explicit `+driver` and SQLite URLs intact).
    """
    url = (raw_url or "").strip()
    if not url:
        return url

    if url.startswith("postgres://"):
        remainder = url[len("postgres://"):]
        has_driver = False
    elif url.startswith("postgresql://"):
        remainder = url[len("postgresql://"):]
        has_driver = False
    else:
        return url

    if not has_driver:
        if importlib.util.find_spec("psycopg") is not None:
            return f"postgresql+psycopg://{remainder}"
        if importlib.util.find_spec("psycopg2") is not None:
            return f"postgresql://{remainder}"
        return f"postgresql+psycopg://{remainder}"
    return url


def normalize_origin(raw_host_or_origin: str) -> Optional[str]:
    """Convert a bare hostname (e.g. Render FRONTEND_HOST) or URL to a CORS origin."""
    cleaned = (raw_host_or_origin or "").strip().rstrip("/")
    if not cleaned:
        return None
    if cleaned.startswith("http://") or cleaned.startswith("https://"):
        return cleaned
    if "://" in cleaned:
        return None
    return f"https://{cleaned}"


def resolve_cors_origins(
    base_origins: Optional[List[str]] = None,
    frontend_origins: Optional[str] = None,
    frontend_host: Optional[str] = None,
) -> List[str]:
    """Build deduplicated CORS origin list from defaults, FRONTEND_ORIGINS, and FRONTEND_HOST."""
    origins: List[str] = list(_DEFAULT_DEV_CORS_ORIGINS)
    if isinstance(base_origins, list):
        origins.extend(base_origins)

    raw_origins = frontend_origins if frontend_origins is not None else (
        os.getenv("FRONTEND_ORIGINS") or os.getenv("CORS_ORIGINS")
    )
    if raw_origins:
        stripped = raw_origins.strip()
        if stripped.startswith("["):
            try:
                parsed_json = json.loads(stripped)
                if isinstance(parsed_json, list):
                    origins = [str(i).strip().rstrip("/") for i in parsed_json if str(i).strip()]
            except Exception:
                pass
        else:
            parsed = [i.strip().rstrip("/") for i in stripped.split(",") if i.strip()]
            if parsed:
                origins.extend(parsed)

    raw_host = frontend_host if frontend_host is not None else os.getenv("FRONTEND_HOST")
    if raw_host:
        normalized_host = normalize_origin(raw_host)
        if normalized_host:
            origins.append(normalized_host)

    return list(dict.fromkeys(o for o in origins if o))


class BackendSettings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="allow")

    PROJECT_NAME: str = "DRISTHI Central Backend & Threat Telemetry"
    VERSION: str = "1.0.0"
    API_V1_PREFIX: str = "/api"
    DEBUG: bool = False

    # Database: Default to local SQLite file if PostgreSQL is not specified
    # Format for PostgreSQL: postgresql+psycopg://postgres:postgres@localhost:5432/drishti
    DATABASE_URL: str = normalize_database_url(
        os.getenv(
            "DATABASE_URL",
            f"sqlite:///{PROJECT_ROOT / 'var' / 'data' / 'drishti_central.db'}"
        )
    )

    @field_validator("DATABASE_URL", mode="before")
    @classmethod
    def _normalize_db_url(cls, v: Any) -> str:
        return normalize_database_url(str(v) if v is not None else "")

    # Environment mode: development, staging, production
    DRISHTI_ENV: str = os.getenv("DRISHTI_ENV", "")
    ENV: str = os.getenv("ENV", "")

    # Authentication Secret for Ingestion (Shared with Person 1's collector)
    BACKEND_API_KEY: Optional[str] = os.getenv("BACKEND_API_KEY", "")

    # Multi-Tenant Isolation
    DEFAULT_TENANT_ID: str = os.getenv("DEFAULT_TENANT_ID", os.getenv("TENANT_ID", "tenant-apex-001"))

    # Allowed CORS Origins for Dashboard UI
    FRONTEND_ORIGINS: Optional[str] = os.getenv("FRONTEND_ORIGINS", None)
    FRONTEND_HOST: Optional[str] = os.getenv("FRONTEND_HOST", None)
    CORS_ORIGIN_REGEX: Optional[str] = os.getenv("CORS_ORIGIN_REGEX", None)
    CORS_ORIGINS: List[str] = list(_DEFAULT_DEV_CORS_ORIGINS)

    @field_validator("CORS_ORIGINS", mode="before", check_fields=True)
    @classmethod
    def assemble_cors_origins(cls, v: Any) -> List[str]:
        return resolve_cors_origins(
            base_origins=v if isinstance(v, list) else None,
        )

    def model_post_init(self, __context: Any) -> None:
        self.DATABASE_URL = normalize_database_url(self.DATABASE_URL)
        self.CORS_ORIGINS = resolve_cors_origins(
            base_origins=self.CORS_ORIGINS,
            frontend_origins=self.FRONTEND_ORIGINS,
            frontend_host=self.FRONTEND_HOST,
        )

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


def resolve_cors_origin_regex(raw_regex: Optional[str] = None) -> Optional[str]:
    """Return normalized CORS origin regex string, or None when unset/blank."""
    value = raw_regex if raw_regex is not None else os.getenv("CORS_ORIGIN_REGEX", settings.CORS_ORIGIN_REGEX)
    cleaned = (value or "").strip()
    return cleaned or None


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
