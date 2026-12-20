"""Pydantic schemas for Person 3's Threat Intelligence and Event Consumption Layer.

Defines the normalized internal event representation, processing statuses,
batch delivery results, and consumer metrics.
"""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional
import uuid

from pydantic import BaseModel, ConfigDict, Field, field_validator


class ThreatEventCategory(str, Enum):
    """High-level behavioral categories for threat analysis."""
    AUTHENTICATION = "AUTHENTICATION"
    COMMAND_EXECUTION = "COMMAND_EXECUTION"
    FILE_TRANSFER = "FILE_TRANSFER"
    DATABASE_QUERY = "DATABASE_QUERY"
    HONEYTOKEN_ACTIVATION = "HONEYTOKEN_ACTIVATION"
    RECONNAISSANCE_PROBE = "RECONNAISSANCE_PROBE"
    SESSION_LIFECYCLE = "SESSION_LIFECYCLE"
    GENERIC = "GENERIC"


class EventProcessingStatus(str, Enum):
    """Lifecycle status of an event within Person 3's consumption pipeline."""
    RECEIVED = "RECEIVED"
    NORMALIZED = "NORMALIZED"
    QUEUED = "QUEUED"
    PROCESSED = "PROCESSED"
    DUPLICATE = "DUPLICATE"
    FAILED = "FAILED"


class IntelligenceEvent(BaseModel):
    """Normalized internal security event envelope for Person 3.

    Preserves all original fields from Person 1's SecurityEvent and Person 2's AttackEvent,
    including the untouched raw payload for forensic auditability.
    """
    model_config = ConfigDict(frozen=True)

    event_id: str = Field(
        ...,
        description="Unique UUID identifying the security event",
    )
    tenant_id: str = Field(
        ...,
        description="Tenant identifier for strict multi-tenant isolation",
    )
    timestamp: datetime = Field(
        ...,
        description="Strict UTC ISO 8601 timestamp of the observed event",
    )
    source_ip: str = Field(
        ...,
        description="Originating attacker or client IP address",
    )
    source_port: Optional[int] = Field(
        default=None,
        description="Originating client port number if captured",
    )
    source_service: str = Field(
        ...,
        description="Deception service category (ssh, ftp, web, database, etc.)",
    )
    asset_id: str = Field(
        ...,
        description="Deceptive asset identifier (e.g., ssh-001, ftp-001, web-001, db-001)",
    )
    event_type: str = Field(
        ...,
        description="Specific event classification string (e.g., login_failed, command_execution)",
    )
    event_category: ThreatEventCategory = Field(
        default=ThreatEventCategory.GENERIC,
        description="High-level behavioral categorization for detection modules",
    )
    session_id: Optional[str] = Field(
        default=None,
        description="Associated attacker session identifier if correlated",
    )
    username: Optional[str] = Field(
        default=None,
        description="Attempted or authenticated username during the interaction",
    )
    status: str = Field(
        default="attempt",
        description="Observed interaction outcome (success, failed, executed, detected, etc.)",
    )
    severity: str = Field(
        default="low",
        description="Normalized severity level: low, medium, high, critical",
    )
    honeytoken_id: Optional[str] = Field(
        default=None,
        description="Identifier of triggered honeytoken or canary credential if applicable",
    )
    trigger_type: Optional[str] = Field(
        default=None,
        description="Classification of trigger (credential_use, credential_reuse, file_access, etc.)",
    )
    activity: Dict[str, Any] = Field(
        default_factory=dict,
        description="Captured behavioral details (command, query, filename, HTTP path)",
    )
    metadata: Dict[str, Any] = Field(
        default_factory=dict,
        description="Service-specific contextual metadata",
    )
    raw_payload: Dict[str, Any] = Field(
        default_factory=dict,
        description="Complete unmodified original event payload for forensic verification",
    )

    @field_validator("timestamp", mode="before")
    @classmethod
    def ensure_utc_datetime(cls, v: Any) -> datetime:
        if isinstance(v, datetime):
            return v.astimezone(timezone.utc)
        if isinstance(v, str):
            cleaned = v.replace("Z", "+00:00")
            dt = datetime.fromisoformat(cleaned)
            return dt.astimezone(timezone.utc)
        raise ValueError(f"Invalid timestamp value: {v}")

    @field_validator("tenant_id")
    @classmethod
    def validate_tenant_id(cls, v: str) -> str:
        if not v or not v.strip():
            raise ValueError("tenant_id cannot be empty or blank")
        return v.strip()


class EventBatchResult(BaseModel):
    """Result summary of a batch event consumption run."""
    total_received: int = 0
    total_processed: int = 0
    duplicates_skipped: int = 0
    failed_count: int = 0
    errors: List[str] = Field(default_factory=list)
    processed_event_ids: List[str] = Field(default_factory=list)


class ConsumerHealthStats(BaseModel):
    """Operational health and telemetry metrics for the Person 3 Event Consumer."""
    status: str = "healthy"
    active_tenants: List[str] = Field(default_factory=list)
    queue_depths: Dict[str, int] = Field(default_factory=dict)
    total_consumed: int = 0
    total_duplicates_skipped: int = 0
    total_errors: int = 0
    registered_subscribers: int = 0
    last_event_timestamp: Optional[datetime] = None

