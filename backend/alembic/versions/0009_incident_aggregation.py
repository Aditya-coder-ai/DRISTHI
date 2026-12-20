"""0009 - Alert Tiering and Incident Aggregation Engine

Creates the incidents table and adds additive columns to attack_events,
tenants, and webhook_deliveries for incident linking, scoring, per-tenant
webhook alert thresholds, and webhook deduplication.

Revision ID: 0009_incident_aggregation
Revises: 0008_breadcrumb_graph
"""

from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql


revision: str = "0009_incident_aggregation"
down_revision: Union[str, None] = "0008_breadcrumb_graph"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

JSONType = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")


def upgrade() -> None:
    # 1. Create incidents table
    op.create_table(
        "incidents",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("tenant_id", sa.String(length=64), nullable=False),
        sa.Column("attacker_ip", sa.String(length=64), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False, server_default="open"),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("risk_score", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("mitre_techniques", JSONType, nullable=False, server_default="[]"),
        sa.Column("assets_touched", JSONType, nullable=False, server_default="[]"),
        sa.Column("honeytokens_used", JSONType, nullable=False, server_default="[]"),
        sa.Column("event_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("highest_webhook_tier", sa.String(length=16), nullable=True),
        sa.Column("summary", sa.Text(), nullable=False),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.current_timestamp()),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.current_timestamp()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.current_timestamp()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.current_timestamp()),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.tenant_id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )

    op.create_index("ix_incidents_id", "incidents", ["id"])
    op.create_index("ix_incidents_tenant_id", "incidents", ["tenant_id"])
    op.create_index("ix_incidents_attacker_ip", "incidents", ["attacker_ip"])
    op.create_index("ix_incidents_status", "incidents", ["status"])
    op.create_index("ix_incidents_severity", "incidents", ["severity"])
    op.create_index("ix_incidents_last_seen_at", "incidents", ["last_seen_at"])
    op.create_index("ix_incidents_tenant_last_seen", "incidents", ["tenant_id", "last_seen_at"])
    op.create_index("ix_incidents_tenant_status", "incidents", ["tenant_id", "status"])
    op.create_index("ix_incidents_tenant_severity", "incidents", ["tenant_id", "severity"])
    op.create_index("ix_incidents_tenant_ip", "incidents", ["tenant_id", "attacker_ip"])

    # 2. Additive columns on attack_events
    with op.batch_alter_table("attack_events", schema=None) as batch_op:
        batch_op.add_column(sa.Column("incident_id", sa.String(length=64), nullable=True))
        batch_op.add_column(sa.Column("threat_score", sa.Integer(), nullable=True, server_default="0"))
        batch_op.add_column(sa.Column("alert_tier", sa.String(length=16), nullable=True, server_default="NOISE"))
        batch_op.create_foreign_key(
            "fk_attack_events_incident_id",
            "incidents",
            ["incident_id"],
            ["id"],
            ondelete="SET NULL",
        )
        batch_op.create_index("ix_attack_events_incident_id", ["incident_id"])
        batch_op.create_index("ix_attack_events_alert_tier", ["alert_tier"])

    # 3. Additive column on tenants for per-tenant webhook alert threshold
    with op.batch_alter_table("tenants", schema=None) as batch_op:
        batch_op.add_column(
            sa.Column("webhook_alert_threshold", sa.String(length=16), nullable=False, server_default="HIGH")
        )

    # 4. Additive columns on webhook_deliveries for incident-based deduplication
    with op.batch_alter_table("webhook_deliveries", schema=None) as batch_op:
        batch_op.add_column(sa.Column("incident_id", sa.String(length=64), nullable=True))
        batch_op.add_column(sa.Column("escalated_tier", sa.String(length=16), nullable=True))
        batch_op.create_foreign_key(
            "fk_webhook_deliveries_incident_id",
            "incidents",
            ["incident_id"],
            ["id"],
            ondelete="SET NULL",
        )
        batch_op.create_index("ix_webhook_deliveries_incident_id", ["incident_id"])
        batch_op.create_index(
            "ix_deliveries_incident_integration_tier",
            ["incident_id", "integration_id", "escalated_tier"],
        )


def downgrade() -> None:
    with op.batch_alter_table("webhook_deliveries", schema=None) as batch_op:
        batch_op.drop_index("ix_deliveries_incident_integration_tier")
        batch_op.drop_index("ix_webhook_deliveries_incident_id")
        batch_op.drop_constraint("fk_webhook_deliveries_incident_id", type_="foreignkey")
        batch_op.drop_column("escalated_tier")
        batch_op.drop_column("incident_id")

    with op.batch_alter_table("tenants", schema=None) as batch_op:
        batch_op.drop_column("webhook_alert_threshold")

    with op.batch_alter_table("attack_events", schema=None) as batch_op:
        batch_op.drop_index("ix_attack_events_alert_tier")
        batch_op.drop_index("ix_attack_events_incident_id")
        batch_op.drop_constraint("fk_attack_events_incident_id", type_="foreignkey")
        batch_op.drop_column("alert_tier")
        batch_op.drop_column("threat_score")
        batch_op.drop_column("incident_id")

    op.drop_index("ix_incidents_tenant_ip", table_name="incidents")
    op.drop_index("ix_incidents_tenant_severity", table_name="incidents")
    op.drop_index("ix_incidents_tenant_status", table_name="incidents")
    op.drop_index("ix_incidents_tenant_last_seen", table_name="incidents")
    op.drop_index("ix_incidents_last_seen_at", table_name="incidents")
    op.drop_index("ix_incidents_severity", table_name="incidents")
    op.drop_index("ix_incidents_status", table_name="incidents")
    op.drop_index("ix_incidents_attacker_ip", table_name="incidents")
    op.drop_index("ix_incidents_tenant_id", table_name="incidents")
    op.drop_index("ix_incidents_id", table_name="incidents")
    op.drop_table("incidents")
