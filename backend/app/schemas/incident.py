"""Pydantic schemas for Alert Tiering and Incident Aggregation."""

from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, ConfigDict, Field, field_validator


class AlertTier(str, Enum):
    NOISE = "NOISE"
    SUSPICIOUS = "SUSPICIOUS"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class IncidentStatus(str, Enum):
    OPEN = "open"
    INVESTIGATING = "investigating"
    RESOLVED = "resolved"
    FALSE_POSITIVE = "false_positive"


TIER_RANK: Dict[str, int] = {
    AlertTier.NOISE.value: 0,
    AlertTier.SUSPICIOUS.value: 1,
    AlertTier.HIGH.value: 2,
    AlertTier.CRITICAL.value: 3,
}

TIER_MAX_SCORE: Dict[str, int] = {
    AlertTier.NOISE.value: 20,
    AlertTier.SUSPICIOUS.value: 50,
    AlertTier.HIGH.value: 80,
    AlertTier.CRITICAL.value: 100,
}

VALID_WEBHOOK_THRESHOLDS = {
    AlertTier.SUSPICIOUS.value,
    AlertTier.HIGH.value,
    AlertTier.CRITICAL.value,
}


def normalize_tier(value: str) -> str:
    clean = value.strip().upper()
    if clean not in TIER_RANK:
        raise ValueError(f"Invalid alert tier '{value}'. Must be one of {list(TIER_RANK.keys())}")
    return clean


def tier_rank(value: Optional[str]) -> int:
    if not value:
        return 0
    return TIER_RANK.get(value.strip().upper(), 0)


class ThreatAssessment(BaseModel):
    """Result of deterministic alert tiering for a single security event."""

    score: int = Field(..., ge=1, le=100)
    tier: AlertTier
    reasons: List[str] = Field(default_factory=list)


class IncidentStatusUpdate(BaseModel):
    status: str = Field(..., description="New status: open, investigating, resolved, false_positive")

    @field_validator("status")
    @classmethod
    def validate_status(cls, v: str) -> str:
        clean = v.strip().lower()
        valid = {s.value for s in IncidentStatus}
        if clean not in valid:
            raise ValueError(f"Invalid status '{v}'. Must be one of {sorted(valid)}")
        return clean


class IncidentResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    tenant_id: str
    attacker_ip: str
    status: str
    severity: str
    risk_score: int
    mitre_techniques: List[str] = Field(default_factory=list)
    assets_touched: List[str] = Field(default_factory=list)
    honeytokens_used: List[str] = Field(default_factory=list)
    event_count: int
    highest_webhook_tier: Optional[str] = None
    summary: str
    first_seen_at: datetime
    last_seen_at: datetime
    created_at: datetime
    updated_at: datetime


class IncidentTimelineEvent(BaseModel):
    event_id: str
    session_id: Optional[str] = None
    source_ip: str
    source_port: Optional[int] = None
    source_service: str
    asset_id: str
    event_type: str
    username: Optional[str] = None
    severity: str
    threat_score: Optional[int] = None
    alert_tier: Optional[str] = None
    status: str
    timestamp: datetime
    activity: Dict[str, Any] = Field(default_factory=dict)
    metadata: Dict[str, Any] = Field(default_factory=dict)
    mitre_techniques: List[Dict[str, Any]] = Field(default_factory=list)


class IncidentDetailResponse(IncidentResponse):
    timeline: List[IncidentTimelineEvent] = Field(default_factory=list)


class PaginatedIncidentsResponse(BaseModel):
    total: int
    page: int
    page_size: int
    limit: int
    total_pages: int
    items: List[IncidentResponse]
