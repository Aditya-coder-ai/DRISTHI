"""Pydantic schemas for Multi-Tenant Live Attacker Blocklist Feed (EDL & STIX 2.1)."""

from __future__ import annotations

from datetime import datetime
from enum import Enum
import ipaddress
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator

VALID_FEED_SEVERITIES = ("SUSPICIOUS", "HIGH", "CRITICAL")
DEFAULT_FEED_SCOPES = ("threat_intel:blocklist:read",)


class BlocklistRuleType(str, Enum):
    ALLOW = "allow"
    BLOCK = "block"


class FeedFormat(str, Enum):
    TEXT = "text"
    JSON = "json"
    STIX = "stix"


class FeedTokenStatus(str, Enum):
    ACTIVE = "active"
    REVOKED = "revoked"
    EXPIRED = "expired"


def canonicalize_ip_or_cidr(raw: str) -> str:
    """Validates and canonicalizes an IPv4/IPv6 host address or CIDR network."""
    cleaned = (raw or "").strip()
    if not cleaned:
        raise ValueError("cidr_or_ip cannot be empty")
    if "/" in cleaned:
        net = ipaddress.ip_network(cleaned, strict=False)
        if (net.version == 4 and net.prefixlen == 32) or (net.version == 6 and net.prefixlen == 128):
            return str(net.network_address)
        return str(net)
    return str(ipaddress.ip_address(cleaned))


class ThreatFeedConfigResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    tenant_id: str
    min_severity: str
    ttl_hours: int
    include_private_ips: bool
    include_resolved: bool
    max_entries: int
    created_at: Optional[datetime] = None
    updated_at: Optional[datetime] = None


class ThreatFeedConfigUpdate(BaseModel):
    min_severity: Optional[str] = Field(None, description="SUSPICIOUS, HIGH, or CRITICAL")
    ttl_hours: Optional[int] = Field(None, ge=1, le=8760)
    include_private_ips: Optional[bool] = None
    include_resolved: Optional[bool] = None
    max_entries: Optional[int] = Field(None, ge=1, le=50000)

    @field_validator("min_severity")
    @classmethod
    def _validate_severity(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        clean = value.strip().upper()
        if clean not in VALID_FEED_SEVERITIES:
            raise ValueError(f"Invalid min_severity '{value}'. Must be one of {list(VALID_FEED_SEVERITIES)}")
        return clean


class BlocklistRuleCreate(BaseModel):
    rule_type: BlocklistRuleType
    cidr_or_ip: str = Field(..., min_length=2, max_length=64)
    reason: Optional[str] = Field(None, max_length=256)
    expires_at: Optional[datetime] = None

    @field_validator("cidr_or_ip")
    @classmethod
    def _validate_cidr_or_ip(cls, value: str) -> str:
        return canonicalize_ip_or_cidr(value)


class BlocklistRuleResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    rule_id: str
    tenant_id: str
    rule_type: str
    cidr_or_ip: str
    reason: Optional[str] = None
    expires_at: Optional[datetime] = None
    created_at: datetime


class BlocklistRuleDeleteResponse(BaseModel):
    status: str = "success"
    rule_id: str
    action: str = "deleted"


class FeedTokenCreateRequest(BaseModel):
    name: str = Field(..., min_length=2, max_length=128)
    expires_in_days: int = Field(default=90, ge=1, le=365)

    @field_validator("name", mode="before")
    @classmethod
    def _strip_name(cls, value: Any) -> Any:
        if isinstance(value, str):
            clean = value.strip()
            if not clean:
                raise ValueError("name cannot be blank")
            return clean
        return value


class FeedTokenResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    token_id: str
    tenant_id: str
    name: str
    token_prefix: str
    scopes: List[str]
    status: str
    expires_at: Optional[datetime] = None
    last_used_at: Optional[datetime] = None
    created_at: datetime


class FeedTokenCreatedResponse(FeedTokenResponse):
    """Returned ONCE at mint time. Raw token is never stored or logged."""

    token: str = Field(..., description="Read-only threat feed token (shown once)")


class BlocklistEntry(BaseModel):
    indicator: str
    ip_version: int
    is_cidr: bool
    source: str  # incident | manual_block | incident+manual_block
    highest_severity: str
    max_risk_score: int
    incident_count: int
    incident_ids: List[str] = Field(default_factory=list)
    mitre_techniques: List[str] = Field(default_factory=list)
    reason: Optional[str] = None
    first_seen_at: datetime
    last_seen_at: datetime
    expires_at: datetime


class BlocklistJSONResponse(BaseModel):
    tenant_id: str
    generated_at: datetime
    count: int
    min_severity: str
    ttl_hours: int
    entries: List[BlocklistEntry]


class ContainmentSnippetsResponse(BaseModel):
    tenant_id: str
    feed_url_text: str
    feed_url_json: str
    feed_url_stix: str
    token_placeholder: str = "<DRISHTI_FEED_TOKEN>"
    snippets: Dict[str, str]
