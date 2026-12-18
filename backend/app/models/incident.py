"""SQLAlchemy model for Aggregated Security Incidents (Kill-Chain Stories)."""

from datetime import datetime, timezone
from typing import Any, Dict
import sqlalchemy as sa
from sqlalchemy import Column, DateTime, ForeignKey, Index, Integer, String, Text
from sqlalchemy.dialects import postgresql
from sqlalchemy.orm import relationship

from backend.app.database.base import Base

JSONType = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")


class Incident(Base):
    """Represents a tenant-scoped evolving attacker session/campaign kill-chain story."""

    __tablename__ = "incidents"

    id = Column(String(64), primary_key=True, index=True)
    tenant_id = Column(
        String(64),
        ForeignKey("tenants.tenant_id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    attacker_ip = Column(String(64), nullable=False, index=True)
    status = Column(String(32), default="open", nullable=False, index=True)
    severity = Column(String(16), nullable=False, index=True)  # SUSPICIOUS, HIGH, CRITICAL
    risk_score = Column(Integer, default=0, nullable=False)
    mitre_techniques = Column(JSONType, default=list, nullable=False)
    assets_touched = Column(JSONType, default=list, nullable=False)
    honeytokens_used = Column(JSONType, default=list, nullable=False)
    event_count = Column(Integer, default=0, nullable=False)
    highest_webhook_tier = Column(String(16), nullable=True)
    summary = Column(Text, nullable=False)
    first_seen_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    last_seen_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
        index=True,
    )
    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    updated_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        nullable=False,
    )

    tenant = relationship("Tenant", backref="incidents")
    events = relationship("AttackEvent", back_populates="incident")

    __table_args__ = (
        Index("ix_incidents_tenant_last_seen", "tenant_id", "last_seen_at"),
        Index("ix_incidents_tenant_status", "tenant_id", "status"),
        Index("ix_incidents_tenant_severity", "tenant_id", "severity"),
        Index("ix_incidents_tenant_ip", "tenant_id", "attacker_ip"),
    )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "tenant_id": self.tenant_id,
            "attacker_ip": self.attacker_ip,
            "status": self.status,
            "severity": self.severity,
            "risk_score": self.risk_score,
            "mitre_techniques": self.mitre_techniques or [],
            "assets_touched": self.assets_touched or [],
            "honeytokens_used": self.honeytokens_used or [],
            "event_count": self.event_count,
            "highest_webhook_tier": self.highest_webhook_tier,
            "summary": self.summary,
            "first_seen_at": self.first_seen_at.isoformat() if self.first_seen_at else None,
            "last_seen_at": self.last_seen_at.isoformat() if self.last_seen_at else None,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
        }
