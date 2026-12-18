"""Pydantic schemas for Cross-Service Breadcrumb Graph and Lateral Movement Incidents."""

from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from backend.app.schemas.honeytoken import HoneytokenType


class BreadcrumbStatus(str, Enum):
    ACTIVE = "active"
    TRIGGERED = "triggered"
    REVOKED = "revoked"


class ArtifactFormat(str, Enum):
    AUTO = "auto"
    ENV_FILE = "env_file"
    DB_BACKUP_CONF = "db_backup_conf"
    WEB_CONFIG_NOTE = "web_config_note"
    GENERIC_NOTE = "generic_note"


class CorrelationMatchType(str, Enum):
    SAME_SESSION_PATH = "same_session_path"
    SAME_IP_PATH = "same_ip_path"
    SAME_IP_ASSET = "same_ip_asset"
    CROSS_IP_RECENT_PATH = "cross_ip_recent_path"


_SENSITIVE_METADATA_TERMS = (
    "password",
    "passwd",
    "secret",
    "private_key",
    "token_secret",
    "access_key",
    "api_key",
    "connection_string",
    "creds",
)


def sanitize_breadcrumb_metadata(meta: Dict[str, Any]) -> Dict[str, Any]:
    """Recursively redacts sensitive credential fields from breadcrumb metadata."""
    sanitized: Dict[str, Any] = {}
    for key, val in (meta or {}).items():
        if isinstance(val, dict):
            sanitized[key] = sanitize_breadcrumb_metadata(val)
        elif isinstance(key, str) and (
            key.endswith("_redacted") or key.endswith("_length")
        ):
            sanitized[key] = val
        elif isinstance(key, str) and any(term in key.lower() for term in _SENSITIVE_METADATA_TERMS):
            sanitized[f"{key}_redacted"] = True
            if isinstance(val, str):
                sanitized[f"{key}_length"] = len(val)
        else:
            sanitized[key] = val
    return sanitized


class BreadcrumbHoneytokenGenerateSpec(BaseModel):
    """Inline request specification to generate a new honeytoken while creating a breadcrumb link."""

    token_type: str = Field(
        ...,
        description="Type of fake credential to generate (aws_iam, ssh_credential, database_credential, api_token, custom)",
    )
    name: str = Field(..., min_length=2, max_length=128, description="Descriptive label for the generated honeytoken")
    description: Optional[str] = Field(None, max_length=256)
    expires_in_days: Optional[int] = Field(None, ge=1, le=365)
    metadata: Dict[str, Any] = Field(default_factory=dict)

    @field_validator("token_type")
    @classmethod
    def validate_token_type(cls, v: str) -> str:
        clean = v.strip().lower()
        valid = [t.value for t in HoneytokenType]
        if clean not in valid:
            raise ValueError(f"Invalid token_type '{clean}'. Must be one of {valid}")
        return clean

    @field_validator("metadata")
    @classmethod
    def sanitize_meta(cls, v: Dict[str, Any]) -> Dict[str, Any]:
        return sanitize_breadcrumb_metadata(v)


class BreadcrumbCreate(BaseModel):
    """Request body to create a cross-service breadcrumb link."""

    source_asset_id: str = Field(..., min_length=2, max_length=64, description="Asset ID where the bait artifact is planted")
    target_asset_id: str = Field(..., min_length=2, max_length=64, description="Asset ID where the bait credential works")
    placement_path: str = Field(..., min_length=1, max_length=256, description="Bait file/config path on the source asset")
    honeytoken_id: Optional[str] = Field(None, min_length=3, max_length=64, description="Existing honeytoken ID to link")
    generate_honeytoken: Optional[BreadcrumbHoneytokenGenerateSpec] = Field(
        None,
        description="Generate a new honeytoken bound to target_asset_id when creating the link",
    )
    tenant_id: Optional[str] = Field(None, max_length=64, description="Tenant ID (must match authenticated tenant if supplied)")
    description: Optional[str] = Field(None, max_length=256)
    artifact_format: ArtifactFormat = Field(default=ArtifactFormat.AUTO)
    metadata: Dict[str, Any] = Field(default_factory=dict, description="Non-secret metadata (e.g., host, port, database overrides)")

    @field_validator("source_asset_id", "target_asset_id", "placement_path", mode="before")
    @classmethod
    def strip_required(cls, v: Any) -> Any:
        if isinstance(v, str):
            clean = v.strip()
            if not clean:
                raise ValueError("Field cannot be empty or blank")
            return clean
        return v

    @field_validator("honeytoken_id", "tenant_id", "description", mode="before")
    @classmethod
    def strip_optional(cls, v: Any) -> Any:
        if isinstance(v, str):
            clean = v.strip()
            return clean if clean else None
        return v

    @field_validator("metadata")
    @classmethod
    def sanitize_meta(cls, v: Dict[str, Any]) -> Dict[str, Any]:
        return sanitize_breadcrumb_metadata(v)

    @model_validator(mode="after")
    def validate_link_constraints(self) -> "BreadcrumbCreate":
        if self.source_asset_id == self.target_asset_id:
            raise ValueError("source_asset_id and target_asset_id must be distinct assets")
        has_existing = self.honeytoken_id is not None
        has_generate = self.generate_honeytoken is not None
        if has_existing == has_generate:
            raise ValueError("Provide exactly one of 'honeytoken_id' or 'generate_honeytoken'")
        return self


class BreadcrumbArtifact(BaseModel):
    """Generated bait artifact ready to plant on the source honeypot.

    Note: Plaintext decoy secrets are only included once when a new honeytoken
    is generated in the same request; they are never persisted or logged.
    """

    artifact_type: str
    filename: str
    placement_path: str
    target_host: Optional[str] = None
    target_port: Optional[int] = None
    content: str
    contains_plaintext_secret: bool = False
    note: Optional[str] = None


class BreadcrumbLinkResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    tenant_id: str
    source_asset_id: str
    target_asset_id: str
    honeytoken_id: str
    placement_path: str
    description: Optional[str] = None
    status: str
    trigger_count: int
    artifact_type: Optional[str] = None
    metadata: Dict[str, Any] = Field(default_factory=dict)
    created_at: datetime
    updated_at: datetime
    last_triggered_at: Optional[datetime] = None


class BreadcrumbCreateResponse(BreadcrumbLinkResponse):
    """Response returned upon creating a breadcrumb link, including provisioning artifact."""

    honeytoken_type: str
    honeytoken_value_masked: str
    artifact: BreadcrumbArtifact


class BreadcrumbGraphNode(BaseModel):
    id: str
    asset_id: str
    name: str
    asset_type: str
    environment: str
    status: str
    service: Optional[str] = None
    hostname: Optional[str] = None
    port: Optional[int] = None


class BreadcrumbGraphEdge(BaseModel):
    id: str
    source: str
    target: str
    source_asset_id: str
    target_asset_id: str
    honeytoken_id: str
    honeytoken_type: Optional[str] = None
    token_value_masked: Optional[str] = None
    placement_path: str
    description: Optional[str] = None
    status: str
    trigger_count: int
    artifact_type: Optional[str] = None
    created_at: Optional[datetime] = None
    last_triggered_at: Optional[datetime] = None


class BreadcrumbGraphSummary(BaseModel):
    node_count: int
    edge_count: int
    active_edges: int
    triggered_edges: int
    revoked_edges: int
    total_triggers: int
    incident_count: int


class BreadcrumbGraphResponse(BaseModel):
    tenant_id: str
    nodes: List[BreadcrumbGraphNode]
    edges: List[BreadcrumbGraphEdge]
    summary: BreadcrumbGraphSummary


class LateralMovementIncidentResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    incident_id: str
    tenant_id: str
    breadcrumb_link_id: str
    honeytoken_id: str
    source_asset_id: str
    target_asset_id: str
    source_event_id: Optional[str] = None
    target_event_id: str
    source_ip: str
    source_session_id: Optional[str] = None
    target_session_id: Optional[str] = None
    correlation_match_type: str
    placement_path: str
    severity: str
    kill_chain_summary: str
    mitre_techniques: List[str] = Field(default_factory=list)
    detected_at: datetime
    created_at: datetime


class PaginatedLateralMovementIncidentsResponse(BaseModel):
    total: int
    page: int
    page_size: int
    limit: int
    total_pages: int
    items: List[LateralMovementIncidentResponse]


class BreadcrumbDeleteResponse(BaseModel):
    status: str = "success"
    id: str
    action: str
