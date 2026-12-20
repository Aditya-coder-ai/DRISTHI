"""SQLAlchemy models for Cross-Service Breadcrumb Graph and Lateral Movement Incidents."""

from datetime import datetime, timezone
from typing import Any, Dict
import sqlalchemy as sa
from sqlalchemy import (
    CheckConstraint,
    Column,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.dialects import postgresql
from sqlalchemy.orm import relationship

from backend.app.database.base import Base

JSONType = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")


class BreadcrumbLink(Base):
    """Represents a tenant-scoped deception edge linking a bait placement to a target asset."""

    __tablename__ = "breadcrumb_links"

    id = Column(String(64), primary_key=True, index=True)
    tenant_id = Column(
        String(64),
        ForeignKey("tenants.tenant_id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    source_asset_id = Column(
        String(64),
        ForeignKey("deceptive_assets.asset_id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    target_asset_id = Column(
        String(64),
        ForeignKey("deceptive_assets.asset_id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    honeytoken_id = Column(
        String(64),
        ForeignKey("honeytokens.token_id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    placement_path = Column(String(256), nullable=False)
    description = Column(String(256), nullable=True)
    status = Column(String(32), default="active", nullable=False, index=True)
    trigger_count = Column(Integer, default=0, nullable=False)
    artifact_type = Column(String(32), nullable=True)
    link_metadata = Column("metadata", JSONType, default=dict, nullable=False)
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
    last_triggered_at = Column(DateTime(timezone=True), nullable=True)

    tenant = relationship("Tenant", backref="breadcrumb_links")
    source_asset = relationship(
        "DeceptiveAsset",
        foreign_keys=[source_asset_id],
        backref="outgoing_breadcrumbs",
    )
    target_asset = relationship(
        "DeceptiveAsset",
        foreign_keys=[target_asset_id],
        backref="incoming_breadcrumbs",
    )
    honeytoken = relationship("Honeytoken", backref="breadcrumb_links")

    __table_args__ = (
        CheckConstraint("source_asset_id != target_asset_id", name="ck_breadcrumb_distinct_assets"),
        UniqueConstraint(
            "tenant_id",
            "source_asset_id",
            "target_asset_id",
            "honeytoken_id",
            "placement_path",
            name="uq_breadcrumb_link_edge",
        ),
        Index("ix_breadcrumbs_tenant_status", "tenant_id", "status"),
        Index("ix_breadcrumbs_tenant_token", "tenant_id", "honeytoken_id"),
        Index("ix_breadcrumbs_tenant_target", "tenant_id", "target_asset_id"),
        Index("ix_breadcrumbs_tenant_source", "tenant_id", "source_asset_id"),
    )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "tenant_id": self.tenant_id,
            "source_asset_id": self.source_asset_id,
            "target_asset_id": self.target_asset_id,
            "honeytoken_id": self.honeytoken_id,
            "placement_path": self.placement_path,
            "description": self.description,
            "status": self.status,
            "trigger_count": self.trigger_count,
            "artifact_type": self.artifact_type,
            "metadata": self.link_metadata or {},
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
            "last_triggered_at": self.last_triggered_at.isoformat() if self.last_triggered_at else None,
        }


class LateralMovementIncident(Base):
    """Records a correlated cross-service lateral movement kill-chain incident."""

    __tablename__ = "lateral_movement_incidents"

    incident_id = Column(String(64), primary_key=True, index=True)
    tenant_id = Column(
        String(64),
        ForeignKey("tenants.tenant_id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    breadcrumb_link_id = Column(
        String(64),
        ForeignKey("breadcrumb_links.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    honeytoken_id = Column(
        String(64),
        ForeignKey("honeytokens.token_id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    source_asset_id = Column(
        String(64),
        ForeignKey("deceptive_assets.asset_id", ondelete="CASCADE"),
        nullable=False,
    )
    target_asset_id = Column(
        String(64),
        ForeignKey("deceptive_assets.asset_id", ondelete="CASCADE"),
        nullable=False,
    )
    source_event_id = Column(
        String(64),
        ForeignKey("attack_events.event_id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    target_event_id = Column(
        String(64),
        ForeignKey("attack_events.event_id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    source_ip = Column(String(64), nullable=False, index=True)
    source_session_id = Column(String(64), nullable=True)
    target_session_id = Column(String(64), nullable=True)
    correlation_match_type = Column(String(32), nullable=False)
    placement_path = Column(String(256), nullable=False)
    severity = Column(String(16), default="critical", nullable=False)
    kill_chain_summary = Column(Text, nullable=False)
    mitre_techniques = Column(JSONType, default=list, nullable=False)
    detected_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )

    tenant = relationship("Tenant", backref="lateral_movement_incidents")
    breadcrumb_link = relationship("BreadcrumbLink", backref="incidents")
    honeytoken = relationship("Honeytoken", backref="lateral_movement_incidents")
    source_asset = relationship("DeceptiveAsset", foreign_keys=[source_asset_id])
    target_asset = relationship("DeceptiveAsset", foreign_keys=[target_asset_id])
    source_event = relationship("AttackEvent", foreign_keys=[source_event_id])
    target_event = relationship("AttackEvent", foreign_keys=[target_event_id])

    __table_args__ = (
        UniqueConstraint(
            "breadcrumb_link_id",
            "target_event_id",
            name="uq_incident_link_target_event",
        ),
        Index("ix_lm_incidents_tenant_time", "tenant_id", "detected_at"),
    )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "incident_id": self.incident_id,
            "tenant_id": self.tenant_id,
            "breadcrumb_link_id": self.breadcrumb_link_id,
            "honeytoken_id": self.honeytoken_id,
            "source_asset_id": self.source_asset_id,
            "target_asset_id": self.target_asset_id,
            "source_event_id": self.source_event_id,
            "target_event_id": self.target_event_id,
            "source_ip": self.source_ip,
            "source_session_id": self.source_session_id,
            "target_session_id": self.target_session_id,
            "correlation_match_type": self.correlation_match_type,
            "placement_path": self.placement_path,
            "severity": self.severity,
            "kill_chain_summary": self.kill_chain_summary,
            "mitre_techniques": self.mitre_techniques or [],
            "detected_at": self.detected_at.isoformat() if self.detected_at else None,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }
