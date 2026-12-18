"""Pydantic schemas for Tenant Management."""

from datetime import datetime
from typing import Optional
from pydantic import BaseModel, ConfigDict, Field, field_validator

_VALID_THRESHOLDS = ("SUSPICIOUS", "HIGH", "CRITICAL")


class TenantBase(BaseModel):
    name: str = Field(..., min_length=1, max_length=128)
    description: Optional[str] = Field(None, max_length=256)
    webhook_alert_threshold: str = Field(
        default="HIGH",
        description="Minimum incident tier that dispatches webhooks: SUSPICIOUS, HIGH, or CRITICAL",
    )

    @field_validator("webhook_alert_threshold")
    @classmethod
    def validate_threshold(cls, v: str) -> str:
        clean = v.strip().upper()
        if clean not in _VALID_THRESHOLDS:
            raise ValueError(
                f"Invalid webhook_alert_threshold '{v}'. Must be one of {list(_VALID_THRESHOLDS)}"
            )
        return clean


class TenantCreate(TenantBase):
    tenant_id: str = Field(..., min_length=3, max_length=64)


class TenantUpdate(BaseModel):
    name: Optional[str] = Field(None, min_length=1, max_length=128)
    description: Optional[str] = Field(None, max_length=256)
    webhook_alert_threshold: Optional[str] = Field(
        None,
        description="Minimum incident tier that dispatches webhooks: SUSPICIOUS, HIGH, or CRITICAL",
    )

    @field_validator("webhook_alert_threshold")
    @classmethod
    def validate_threshold(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        clean = v.strip().upper()
        if clean not in _VALID_THRESHOLDS:
            raise ValueError(
                f"Invalid webhook_alert_threshold '{v}'. Must be one of {list(_VALID_THRESHOLDS)}"
            )
        return clean


class TenantResponse(TenantBase):
    model_config = ConfigDict(from_attributes=True)

    tenant_id: str
    is_active: bool = True
    created_at: Optional[datetime] = None
