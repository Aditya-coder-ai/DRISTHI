"""Schemas for Rule-Based Detection Engine."""

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
import uuid
from pydantic import BaseModel, Field


class DetectionResult(BaseModel):
    """Structured result generated when a detection rule matches suspicious activity."""
    detection_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    tenant_id: str
    rule_id: str
    detection_category: str  # SSH, FTP, HTTP, DATABASE, HONEYTOKEN
    title: str
    description: str
    severity: str  # low, medium, high, critical
    confidence: float  # 0.0 to 1.0
    related_event_ids: List[str] = Field(default_factory=list)
    evidence: Dict[str, Any] = Field(default_factory=dict)
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    source_ip: str
    asset_id: str
    source_service: str
    username: Optional[str] = None
    session_id: Optional[str] = None


class RuleConfig(BaseModel):
    """Configuration options for a detection rule."""
    rule_id: str
    enabled: bool = True
    threshold: int = 3
    time_window_seconds: int = 300
    custom_params: Dict[str, Any] = Field(default_factory=dict)
