"""Pydantic schemas for Tenant-Scoped Workspace API Keys and auth verification."""

from datetime import datetime
from typing import Optional

from pydantic import BaseModel, ConfigDict, Field


class WorkspaceAPIKeyCreateRequest(BaseModel):
    label: Optional[str] = Field(
        None,
        max_length=128,
        description="Optional short human-readable description (e.g., SOC Dashboard)",
    )


class WorkspaceAPIKeyResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    tenant_id: str
    key_prefix: str
    label: Optional[str] = None
    is_active: bool
    created_at: datetime
    last_used_at: Optional[datetime] = None
    revoked_at: Optional[datetime] = None


class WorkspaceAPIKeyCreatedResponse(WorkspaceAPIKeyResponse):
    """Returned ONCE at key creation. Raw API key is never retrievable again."""

    api_key: str = Field(..., description="Raw workspace API key (store securely; shown once)")


class AuthVerifyResponse(BaseModel):
    valid: bool = True
    tenant_id: str
    key_prefix: str
