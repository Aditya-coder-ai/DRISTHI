"""SQLAlchemy 2.0 model for customer-registered Monitored Websites."""

from datetime import datetime, timezone
import secrets
from typing import Any, Dict, List, Optional

import sqlalchemy as sa
from sqlalchemy import Boolean, DateTime, ForeignKey, Index, Integer, String
from sqlalchemy.dialects import postgresql
from sqlalchemy.orm import Mapped, mapped_column, relationship

from backend.app.database.base import Base

JSONType = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")

SITE_ID_PREFIX = "drishti_site_"
DEFAULT_TRAP_PATHS: tuple[str, ...] = (
    "/.env",
    "/wp-login.php",
    "/admin/backup",
    "/api/internal/debug",
)


def generate_site_id() -> str:
    """Generates a unique public website identifier: drishti_site_<24-hex-chars>."""
    return f"{SITE_ID_PREFIX}{secrets.token_hex(12)}"


class MonitoredWebsite(Base):
    """Represents an external customer website connected via JS beacon or edge connector."""

    __tablename__ = "monitored_websites"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    site_id: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
        unique=True,
        index=True,
        default=generate_site_id,
    )
    tenant_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey(
            "tenants.tenant_id",
            ondelete="CASCADE",
            name="fk_monitored_websites_tenant_id",
        ),
        nullable=False,
        index=True,
    )
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    origin: Mapped[str] = mapped_column(String(255), nullable=False)
    trap_paths_json: Mapped[List[str]] = mapped_column(
        JSONType,
        nullable=False,
        default=lambda: list(DEFAULT_TRAP_PATHS),
    )
    is_active: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=True,
        server_default=sa.true(),
    )
    last_event_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
        server_default=sa.func.current_timestamp(),
    )

    tenant = relationship("Tenant", backref="monitored_websites")

    __table_args__ = (
        Index("ix_monitored_websites_tenant_active", "tenant_id", "is_active"),
    )

    def to_dict(self) -> Dict[str, Any]:
        """Returns safe public/admin metadata for the connected website."""
        trap_paths = self.trap_paths_json if isinstance(self.trap_paths_json, list) else list(DEFAULT_TRAP_PATHS)
        return {
            "id": self.id,
            "site_id": self.site_id,
            "tenant_id": self.tenant_id,
            "name": self.name,
            "origin": self.origin,
            "trap_paths": list(trap_paths),
            "is_active": bool(self.is_active),
            "connection_status": "connected" if self.last_event_at is not None else "waiting",
            "last_event_at": self.last_event_at.isoformat() if self.last_event_at else None,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }
