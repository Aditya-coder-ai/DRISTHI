"""Pydantic schemas for Write-Only Ingest Tokens and Persona Deployment Bundles."""

from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class IngestTokenStatus(str, Enum):
    ACTIVE = "active"
    REVOKED = "revoked"
    EXPIRED = "expired"


DEFAULT_INGEST_SCOPES = (
    "events:write",
    "heartbeat:write",
    "deploy:register",
)

OPTIONAL_RL_SCOPES = (
    "rl:decide",
    "rl:feedback",
)

ALLOWED_INGEST_SCOPES = DEFAULT_INGEST_SCOPES + OPTIONAL_RL_SCOPES


class DecoyPersona(str, Enum):
    LEGACY_STAGING_SERVER = "legacy-staging-server"
    CORPORATE_FILE_DROP = "corporate-file-drop"
    FULL_DECOY_STACK = "full-decoy-stack"


class IngestTokenCreateRequest(BaseModel):
    name: str = Field(..., min_length=2, max_length=128, description="Human-readable label for this token")
    asset_id: Optional[str] = Field(None, min_length=2, max_length=64, description="Optional pre-bound asset ID")
    tenant_id: Optional[str] = Field(None, max_length=64, description="Optional tenant check (must match auth context)")
    scopes: List[str] = Field(
        default_factory=lambda: list(DEFAULT_INGEST_SCOPES),
        description="Write-only scopes (default: events:write, heartbeat:write, deploy:register; opt-in: rl:decide, rl:feedback)",
    )
    include_rl_scopes: bool = Field(
        default=False,
        description="Opt-in helper to append rl:decide and rl:feedback without changing default least-privilege scopes",
    )
    persona: Optional[str] = Field(None, max_length=64)
    expires_in_days: int = Field(default=90, ge=1, le=365, description="Token lifetime in days")

    @field_validator("scopes")
    @classmethod
    def validate_scopes(cls, v: List[str]) -> List[str]:
        if not v:
            raise ValueError("At least one ingest scope is required")
        allowed = set(ALLOWED_INGEST_SCOPES)
        cleaned: List[str] = []
        for scope in v:
            s = scope.strip().lower()
            if s not in allowed:
                raise ValueError(
                    f"Disallowed scope '{scope}'. Only write-only scopes {list(ALLOWED_INGEST_SCOPES)} are permitted."
                )
            if s not in cleaned:
                cleaned.append(s)
        return cleaned

    @model_validator(mode="after")
    def append_opt_in_rl_scopes(self) -> "IngestTokenCreateRequest":
        if self.include_rl_scopes:
            for scope in OPTIONAL_RL_SCOPES:
                if scope not in self.scopes:
                    self.scopes.append(scope)
        return self


class IngestTokenResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    tenant_id: str
    asset_id: Optional[str] = None
    name: str
    token_prefix: str
    scopes: List[str]
    persona: Optional[str] = None
    status: str
    expires_at: Optional[datetime] = None
    last_used_at: Optional[datetime] = None
    created_at: datetime
    updated_at: datetime


class IngestTokenCreatedResponse(IngestTokenResponse):
    """Returned ONCE at token creation. Plaintext token is never retrievable again."""

    token: str = Field(..., description="Raw write-only ingest token (store securely; shown once)")


class V1DeploymentHeartbeatRequest(BaseModel):
    """Request schema for POST /api/v1/deployments/heartbeat."""

    deployment_id: str = Field(..., min_length=3, max_length=64)
    status: Optional[str] = Field(None)
    version: Optional[str] = Field(None, max_length=64)
    deploy_metadata: Optional[Dict[str, Any]] = Field(None)


class GenerateBundleRequest(BaseModel):
    persona: DecoyPersona = Field(..., description="Built-in decoy persona template")
    environment: str = Field(..., min_length=2, max_length=32, description="e.g., aws-vpc-prod, on-prem-lan")
    backend_url: Optional[str] = Field(
        None,
        max_length=256,
        description="DRISHTI backend base URL reachable by the Event Forwarder (e.g., https://drishti.example.com)",
    )
    version: str = Field(default="1.0.0", max_length=64)
    expires_in_days: int = Field(default=90, ge=1, le=365)
    include_rl_scopes: bool = Field(
        default=False,
        description="Opt-in to grant rl:decide and rl:feedback scopes to the generated bundle ingest token",
    )

    @field_validator("environment", "version", mode="before")
    @classmethod
    def strip_strings(cls, v: Any) -> Any:
        if isinstance(v, str):
            clean = v.strip()
            if not clean:
                raise ValueError("Field cannot be blank")
            return clean
        return v


class GenerateBundleResponse(BaseModel):
    persona: str
    environment: str
    tenant_id: str
    bundle_id: str
    services: List[str]
    asset_ids: List[str]
    breadcrumb_link_id: Optional[str] = None
    ingest_token: IngestTokenResponse
    cli_command: str
    docker_compose_filename: str
    docker_compose_yaml: str
    security_notes: List[str] = Field(default_factory=list)
