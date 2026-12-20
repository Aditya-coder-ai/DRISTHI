"""SQLAlchemy model for Write-Only, Asset-Scoped Ingest Tokens."""

from datetime import datetime, timezone
from typing import Any, Dict
import sqlalchemy as sa
from sqlalchemy import Column, DateTime, ForeignKey, Index, String
from sqlalchemy.dialects import postgresql
from sqlalchemy.orm import relationship

from backend.app.database.base import Base

JSONType = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")


class IngestToken(Base):
    """Represents a hashed, write-only token issued to honeypot/forwarder deployments."""

    __tablename__ = "ingest_tokens"

    id = Column(String(64), primary_key=True, index=True)
    tenant_id = Column(
        String(64),
        ForeignKey("tenants.tenant_id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    asset_id = Column(
        String(64),
        ForeignKey("deceptive_assets.asset_id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    name = Column(String(128), nullable=False)
    token_prefix = Column(String(32), nullable=False, index=True)
    token_hash = Column(String(64), nullable=False, unique=True, index=True)
    scopes = Column(JSONType, default=list, nullable=False)
    persona = Column(String(64), nullable=True)
    status = Column(String(16), default="active", nullable=False, index=True)  # active, revoked, expired
    expires_at = Column(DateTime(timezone=True), nullable=True)
    last_used_at = Column(DateTime(timezone=True), nullable=True)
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

    tenant = relationship("Tenant", backref="ingest_tokens")
    asset = relationship("DeceptiveAsset", backref="ingest_tokens")

    __table_args__ = (
        Index("ix_ingest_tokens_tenant_status", "tenant_id", "status"),
        Index("ix_ingest_tokens_tenant_asset", "tenant_id", "asset_id"),
    )

    def to_dict(self) -> Dict[str, Any]:
        """Returns safe token metadata without exposing token_hash or plaintext."""
        return {
            "id": self.id,
            "tenant_id": self.tenant_id,
            "asset_id": self.asset_id,
            "name": self.name,
            "token_prefix": self.token_prefix,
            "scopes": self.scopes or [],
            "persona": self.persona,
            "status": self.status,
            "expires_at": self.expires_at.isoformat() if self.expires_at else None,
            "last_used_at": self.last_used_at.isoformat() if self.last_used_at else None,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
        }
