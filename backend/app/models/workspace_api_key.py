"""SQLAlchemy 2.0 model for Tenant-Scoped Workspace API Keys."""

from datetime import datetime, timezone
from typing import Any, Dict, Optional

import sqlalchemy as sa
from sqlalchemy import Boolean, DateTime, ForeignKey, Index, Integer, String
from sqlalchemy.orm import Mapped, mapped_column, relationship

from backend.app.database.base import Base


class WorkspaceAPIKey(Base):
    """Represents a hashed, tenant-scoped workspace API key for dashboard and WS auth."""

    __tablename__ = "workspace_api_keys"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    tenant_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey(
            "tenants.tenant_id",
            ondelete="CASCADE",
            name="fk_workspace_api_keys_tenant_id",
        ),
        nullable=False,
        index=True,
    )
    key_prefix: Mapped[str] = mapped_column(String(24), nullable=False, index=True)
    key_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True, index=True)
    label: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    is_active: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=True,
        server_default=sa.true(),
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
        server_default=sa.func.current_timestamp(),
    )
    last_used_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    revoked_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    tenant = relationship("Tenant", backref="workspace_api_keys")

    __table_args__ = (
        Index("ix_workspace_api_keys_tenant_active", "tenant_id", "is_active"),
    )

    def to_dict(self) -> Dict[str, Any]:
        """Returns safe key metadata without exposing key_hash or raw key."""
        return {
            "id": self.id,
            "tenant_id": self.tenant_id,
            "key_prefix": self.key_prefix,
            "label": self.label,
            "is_active": bool(self.is_active),
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "last_used_at": self.last_used_at.isoformat() if self.last_used_at else None,
            "revoked_at": self.revoked_at.isoformat() if self.revoked_at else None,
        }
