"""Pydantic schemas for SaaS Website Connector endpoints."""

from __future__ import annotations

from datetime import datetime
from typing import Dict, List, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator

from backend.app.core.beacon import normalize_website_origin
from backend.app.models.monitored_website import DEFAULT_TRAP_PATHS


def normalize_trap_paths(raw_paths: Optional[List[str]]) -> List[str]:
    """Validates and deduplicates decoy trap URL paths."""
    if raw_paths is None:
        return list(DEFAULT_TRAP_PATHS)
    if not isinstance(raw_paths, list):
        raise ValueError("trap_paths must be a list of URL paths")
    if len(raw_paths) == 0:
        return list(DEFAULT_TRAP_PATHS)
    if len(raw_paths) > 32:
        raise ValueError("A maximum of 32 trap paths may be configured per website")

    cleaned: List[str] = []
    seen = set()
    for item in raw_paths:
        if not isinstance(item, str):
            raise ValueError("Each trap path must be a string")
        path = item.strip()
        if not path:
            continue
        if not path.startswith("/"):
            raise ValueError(f"Trap path '{path}' must start with '/'")
        if len(path) > 128:
            raise ValueError(f"Trap path '{path}' exceeds 128 characters")
        if any(ch.isspace() or ch in ("\r", "\n", "\x00") for ch in path):
            raise ValueError(f"Trap path '{path}' contains invalid whitespace or control characters")
        if path not in seen:
            seen.add(path)
            cleaned.append(path)

    return cleaned or list(DEFAULT_TRAP_PATHS)


class WebsiteCreateRequest(BaseModel):
    name: str = Field(..., min_length=2, max_length=128, description="Display name for the website")
    origin: str = Field(
        ...,
        min_length=8,
        max_length=255,
        description="Normalized origin (e.g., https://shop.example.com)",
    )
    trap_paths: Optional[List[str]] = Field(
        default=None,
        description="Optional list of decoy paths (defaults to /.env, /wp-login.php, /admin/backup, /api/internal/debug)",
    )

    @field_validator("name", mode="before")
    @classmethod
    def _strip_name(cls, value: str) -> str:
        if isinstance(value, str):
            cleaned = value.strip()
            if len(cleaned) < 2:
                raise ValueError("name must be at least 2 characters")
            return cleaned
        return value

    @field_validator("origin", mode="before")
    @classmethod
    def _validate_origin(cls, value: str) -> str:
        return normalize_website_origin(value)

    @field_validator("trap_paths")
    @classmethod
    def _validate_trap_paths(cls, value: Optional[List[str]]) -> Optional[List[str]]:
        if value is None:
            return None
        return normalize_trap_paths(value)


class WebsiteResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    site_id: str
    tenant_id: str
    name: str
    origin: str
    trap_paths: List[str]
    is_active: bool
    connection_status: str
    last_event_at: Optional[datetime] = None
    created_at: Optional[datetime] = None


class WebsiteDeleteResponse(BaseModel):
    status: str = "success"
    site_id: str
    action: str = "deleted"


class WebsiteConnectorsResponse(BaseModel):
    site_id: str
    tenant_id: str
    name: str
    origin: str
    trap_paths: List[str]
    backend_url: str
    token_placeholder: str = "<DRISHTI_INGEST_TOKEN>"
    snippets: Dict[str, str]


ALLOWED_TRAP_TYPES = (
    "honeypot_link_click",
    "honeypot_form_fill",
    "hidden_admin_probe",
    "robots_bait_hit",
    "custom_trap",
    "test_trap",
)


class BeaconEventPayload(BaseModel):
    trap_type: str = Field(..., min_length=2, max_length=64)
    page_path: Optional[str] = Field(default="/", max_length=256)
    detail: Optional[str] = Field(default=None, max_length=256)

    @field_validator("trap_type", mode="before")
    @classmethod
    def _normalize_trap_type(cls, value: str) -> str:
        if not isinstance(value, str):
            raise ValueError("trap_type must be a string")
        cleaned = value.strip().lower()
        if not cleaned or len(cleaned) > 64:
            raise ValueError("trap_type must be between 1 and 64 characters")
        allowed = set(ALLOWED_TRAP_TYPES)
        if cleaned not in allowed:
            raise ValueError(f"Unsupported trap_type '{cleaned}'")
        return cleaned

    @field_validator("page_path", mode="before")
    @classmethod
    def _sanitize_page_path(cls, value: Optional[str]) -> str:
        if value is None:
            return "/"
        if not isinstance(value, str):
            return "/"
        cleaned = value.strip()[:256]
        if not cleaned.startswith("/"):
            cleaned = "/" + cleaned
        return cleaned


class BeaconAcceptedResponse(BaseModel):
    status: str = "accepted"
    site_id: str
    trap_type: str
    persisted: int
    event_id: Optional[str] = None
