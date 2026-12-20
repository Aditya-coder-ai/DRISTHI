"""Security Alert SQLAlchemy model for Person 3's Threat Intelligence Engine."""

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from sqlalchemy import Column, String, Integer, Float, Text, DateTime, ForeignKey, Index, JSON
from sqlalchemy.dialects import postgresql
from backend.app.database.base import Base

JSONType = JSON().with_variant(postgresql.JSONB(), "postgresql")


class SecurityAlert(Base):
    __tablename__ = "security_alerts"

    alert_id = Column(String(64), primary_key=True, index=True)
    tenant_id = Column(
        String(64),
        ForeignKey("tenants.tenant_id", ondelete="CASCADE", name="fk_security_alerts_tenant_id"),
        nullable=False,
        default="tenant-apex-001",
        index=True,
    )
    title = Column(String(256), nullable=False)
    threat_category = Column(String(64), nullable=False, index=True)
    severity = Column(String(16), nullable=False, default="low", index=True)  # low, medium, high, critical
    risk_score = Column(Float, nullable=False, default=0.0)
    confidence = Column(Float, nullable=False, default=1.0)
    description = Column(Text, nullable=False)
    summary = Column(String(512), nullable=True)
    source_ip = Column(String(64), nullable=True, index=True)
    asset_id = Column(String(64), nullable=True, index=True)
    session_id = Column(String(64), nullable=True, index=True)
    attacker_id = Column(String(64), nullable=True, index=True)
    related_event_ids = Column(JSONType, nullable=False, default=list)
    mitre_techniques = Column(JSONType, nullable=False, default=list)
    evidence = Column(JSONType, nullable=False, default=dict)
    recommended_actions = Column(JSONType, nullable=False, default=list)
    status = Column(String(32), nullable=False, default="new", index=True)  # new, acknowledged, investigating, resolved
    created_at = Column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))
    updated_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
    )

    __table_args__ = (
        Index("ix_alerts_tenant_severity_time", "tenant_id", "severity", "created_at"),
        Index("ix_alerts_tenant_source_ip", "tenant_id", "source_ip"),
        Index("ix_alerts_tenant_status", "tenant_id", "status"),
    )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "alert_id": self.alert_id,
            "tenant_id": self.tenant_id,
            "title": self.title,
            "threat_category": self.threat_category,
            "severity": self.severity,
            "risk_score": self.risk_score,
            "confidence": self.confidence,
            "description": self.description,
            "summary": self.summary,
            "source_ip": self.source_ip,
            "asset_id": self.asset_id,
            "session_id": self.session_id,
            "attacker_id": self.attacker_id,
            "related_event_ids": self.related_event_ids or [],
            "mitre_techniques": self.mitre_techniques or [],
            "evidence": self.evidence or {},
            "recommended_actions": self.recommended_actions or [],
            "status": self.status,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
        }
