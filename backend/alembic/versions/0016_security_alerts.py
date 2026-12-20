"""0016 - Security Alerts

Creates security_alerts table for storing structured threat intelligence alerts,
rule matches, evidence details, and recommended actions.

Revision ID: 0016_security_alerts
Revises: 0015_drop_legacy_attacker_ip_uq
"""

from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql


revision: str = "0016_security_alerts"
down_revision: Union[str, None] = "0015_drop_legacy_attacker_ip_uq"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

JSONType = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")


def upgrade() -> None:
    op.create_table(
        "security_alerts",
        sa.Column("alert_id", sa.String(length=64), nullable=False),
        sa.Column("tenant_id", sa.String(length=64), nullable=False, server_default="tenant-apex-001"),
        sa.Column("title", sa.String(length=256), nullable=False),
        sa.Column("threat_category", sa.String(length=64), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False, server_default="low"),
        sa.Column("risk_score", sa.Float(), nullable=False, server_default="0.0"),
        sa.Column("confidence", sa.Float(), nullable=False, server_default="1.0"),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("summary", sa.String(length=512), nullable=True),
        sa.Column("source_ip", sa.String(length=64), nullable=True),
        sa.Column("asset_id", sa.String(length=64), nullable=True),
        sa.Column("session_id", sa.String(length=64), nullable=True),
        sa.Column("attacker_id", sa.String(length=64), nullable=True),
        sa.Column("related_event_ids", JSONType, nullable=False),
        sa.Column("mitre_techniques", JSONType, nullable=False),
        sa.Column("evidence", JSONType, nullable=False),
        sa.Column("recommended_actions", JSONType, nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False, server_default="new"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("alert_id"),
    )
    op.create_index("ix_security_alerts_alert_id", "security_alerts", ["alert_id"])
    op.create_index("ix_security_alerts_tenant_id", "security_alerts", ["tenant_id"])
    op.create_index("ix_security_alerts_threat_category", "security_alerts", ["threat_category"])
    op.create_index("ix_security_alerts_severity", "security_alerts", ["severity"])
    op.create_index("ix_security_alerts_status", "security_alerts", ["status"])
    op.create_index("ix_security_alerts_source_ip", "security_alerts", ["source_ip"])
    op.create_index("ix_security_alerts_asset_id", "security_alerts", ["asset_id"])
    op.create_index("ix_security_alerts_session_id", "security_alerts", ["session_id"])
    op.create_index("ix_security_alerts_attacker_id", "security_alerts", ["attacker_id"])
    op.create_index(
        "ix_alerts_tenant_severity_time",
        "security_alerts",
        ["tenant_id", "severity", "created_at"],
    )
    op.create_index(
        "ix_alerts_tenant_source_ip",
        "security_alerts",
        ["tenant_id", "source_ip"],
    )
    op.create_index(
        "ix_alerts_tenant_status",
        "security_alerts",
        ["tenant_id", "status"],
    )


def downgrade() -> None:
    op.drop_table("security_alerts")
