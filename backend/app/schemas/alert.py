"""Pydantic schemas for Security Alerts (Person 3)."""

from datetime import datetime
from typing import Any, Dict, List, Literal, Optional
from pydantic import BaseModel, ConfigDict, Field, model_validator


class SecurityAlertBase(BaseModel):
    title: str
    threat_category: str
    severity: str = "low"  # low, medium, high, critical
    risk_score: float = 0.0
    confidence: float = 1.0
    description: str
    summary: Optional[str] = None
    source_ip: Optional[str] = None
    asset_id: Optional[str] = None
    session_id: Optional[str] = None
    attacker_id: Optional[str] = None
    related_event_ids: List[str] = Field(default_factory=list)
    mitre_techniques: List[Dict[str, Any]] = Field(default_factory=list)
    evidence: Dict[str, Any] = Field(default_factory=dict)
    recommended_actions: List[str] = Field(default_factory=list)
    status: str = "new"


class SecurityAlertCreate(SecurityAlertBase):
    alert_id: Optional[str] = None
    tenant_id: str = "tenant-apex-001"


AlertStatusLiteral = Literal["new", "acknowledged", "investigating", "resolved"]


class SecurityAlertUpdate(BaseModel):
    status: Optional[AlertStatusLiteral] = None
    summary: Optional[str] = Field(None, max_length=512)
    recommended_actions: Optional[List[str]] = None


class SecurityAlertResponse(SecurityAlertBase):
    model_config = ConfigDict(from_attributes=True)

    alert_id: str
    tenant_id: str
    created_at: Optional[datetime] = None
    updated_at: Optional[datetime] = None


class PaginatedAlertsResponse(BaseModel):
    total: int
    page: int
    page_size: int
    total_pages: int
    items: List[SecurityAlertResponse]
    limit: Optional[int] = None

    @model_validator(mode="after")
    def sync_limit(self) -> "PaginatedAlertsResponse":
        if self.limit is None:
            self.limit = self.page_size
        return self
