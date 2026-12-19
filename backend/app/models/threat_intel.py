"""SQLAlchemy models for Multi-Tenant Live Attacker Blocklist Feed (EDL & STIX 2.1)."""

from datetime import datetime, timezone
from typing import Any, Dict

import sqlalchemy as sa
from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
)
from sqlalchemy.dialects import postgresql
from sqlalchemy.orm import relationship

from backend.app.database.base import Base

JSONType = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")


class ThreatFeedConfig(Base):
    """Per-tenant blocklist feed aggregation and anti-self-DoS policy."""

    __tablename__ = "threat_feed_configs"

    tenant_id = Column(
        String(64),
        ForeignKey("tenants.tenant_id", ondelete="CASCADE"),
        primary_key=True,
        index=True,
    )
    min_severity = Column(String(16), nullable=False, default="HIGH")  # SUSPICIOUS | HIGH | CRITICAL
    ttl_hours = Column(Integer, nullable=False, default=168)           # 1..8760 (default 7 days)
    include_private_ips = Column(Boolean, nullable=False, default=False)
    include_resolved = Column(Boolean, nullable=False, default=False)
    max_entries = Column(Integer, nullable=False, default=10000)       # 1..50000
    created_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )
    updated_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
    )

    tenant = relationship("Tenant", backref="threat_feed_config")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "tenant_id": self.tenant_id,
            "min_severity": self.min_severity,
            "ttl_hours": self.ttl_hours,
            "include_private_ips": bool(self.include_private_ips),
            "include_resolved": bool(self.include_resolved),
            "max_entries": self.max_entries,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
        }


class BlocklistRule(Base):
    """Per-tenant allowlist and manual block IP/CIDR override rules."""

    __tablename__ = "blocklist_rules"

    rule_id = Column(String(64), primary_key=True, index=True)
    tenant_id = Column(
        String(64),
        ForeignKey("tenants.tenant_id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    rule_type = Column(String(16), nullable=False)  # allow | block
    cidr_or_ip = Column(String(64), nullable=False)
    reason = Column(String(256), nullable=True)
    expires_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
        index=True,
    )

    tenant = relationship("Tenant", backref="blocklist_rules")

    __table_args__ = (
        Index("ix_blocklist_rules_tenant_type", "tenant_id", "rule_type"),
    )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "tenant_id": self.tenant_id,
            "rule_type": self.rule_type,
            "cidr_or_ip": self.cidr_or_ip,
            "reason": self.reason,
            "expires_at": self.expires_at.isoformat() if self.expires_at else None,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }


class ThreatFeedToken(Base):
    """Read-only feed-scoped credential for firewalls/WAFs/SOAR polling the EDL."""

    __tablename__ = "threat_feed_tokens"

    token_id = Column(String(64), primary_key=True, index=True)
    tenant_id = Column(
        String(64),
        ForeignKey("tenants.tenant_id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    name = Column(String(128), nullable=False)
    token_prefix = Column(String(32), nullable=False, index=True)
    token_hash = Column(String(128), nullable=False, unique=True, index=True)
    scopes = Column(JSONType, nullable=False, default=lambda: ["threat_intel:blocklist:read"])
    status = Column(String(16), nullable=False, default="active", index=True)  # active | revoked | expired
    expires_at = Column(DateTime(timezone=True), nullable=True)
    last_used_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )

    tenant = relationship("Tenant", backref="threat_feed_tokens")

    __table_args__ = (
        Index("ix_threat_feed_tokens_tenant_status", "tenant_id", "status"),
    )

    def to_dict(self) -> Dict[str, Any]:
        """Never exposes raw token or token_hash in API serialization."""
        return {
            "token_id": self.token_id,
            "tenant_id": self.tenant_id,
            "name": self.name,
            "token_prefix": self.token_prefix,
            "scopes": self.scopes or [],
            "status": self.status,
            "expires_at": self.expires_at.isoformat() if self.expires_at else None,
            "last_used_at": self.last_used_at.isoformat() if self.last_used_at else None,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }
