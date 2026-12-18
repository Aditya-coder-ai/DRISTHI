"""0008 - Cross-Service Breadcrumb Graph and Lateral Movement Incidents

Creates breadcrumb_links and lateral_movement_incidents tables for tracking
cross-service honeytoken links and correlated lateral movement incidents.

Revision ID: 0008_breadcrumb_graph
Revises: 0007_webhook_deliveries
"""

from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql


revision: str = "0008_breadcrumb_graph"
down_revision: Union[str, None] = "0007_webhook_deliveries"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

JSONType = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")


def upgrade() -> None:
    # 1. Create breadcrumb_links table
    op.create_table(
        "breadcrumb_links",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("tenant_id", sa.String(length=64), nullable=False),
        sa.Column("source_asset_id", sa.String(length=64), nullable=False),
        sa.Column("target_asset_id", sa.String(length=64), nullable=False),
        sa.Column("honeytoken_id", sa.String(length=64), nullable=False),
        sa.Column("placement_path", sa.String(length=256), nullable=False),
        sa.Column("description", sa.String(length=256), nullable=True),
        sa.Column("status", sa.String(length=32), nullable=False, server_default="active"),
        sa.Column("trigger_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("artifact_type", sa.String(length=32), nullable=True),
        sa.Column("metadata", JSONType, nullable=False, server_default="{}"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.current_timestamp()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.current_timestamp()),
        sa.Column("last_triggered_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint("source_asset_id != target_asset_id", name="ck_breadcrumb_distinct_assets"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.tenant_id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["source_asset_id"], ["deceptive_assets.asset_id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["target_asset_id"], ["deceptive_assets.asset_id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["honeytoken_id"], ["honeytokens.token_id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "tenant_id",
            "source_asset_id",
            "target_asset_id",
            "honeytoken_id",
            "placement_path",
            name="uq_breadcrumb_link_edge",
        ),
    )

    op.create_index("ix_breadcrumb_links_id", "breadcrumb_links", ["id"])
    op.create_index("ix_breadcrumb_links_tenant_id", "breadcrumb_links", ["tenant_id"])
    op.create_index("ix_breadcrumb_links_source_asset_id", "breadcrumb_links", ["source_asset_id"])
    op.create_index("ix_breadcrumb_links_target_asset_id", "breadcrumb_links", ["target_asset_id"])
    op.create_index("ix_breadcrumb_links_honeytoken_id", "breadcrumb_links", ["honeytoken_id"])
    op.create_index("ix_breadcrumb_links_status", "breadcrumb_links", ["status"])
    op.create_index("ix_breadcrumbs_tenant_status", "breadcrumb_links", ["tenant_id", "status"])
    op.create_index("ix_breadcrumbs_tenant_token", "breadcrumb_links", ["tenant_id", "honeytoken_id"])
    op.create_index("ix_breadcrumbs_tenant_target", "breadcrumb_links", ["tenant_id", "target_asset_id"])
    op.create_index("ix_breadcrumbs_tenant_source", "breadcrumb_links", ["tenant_id", "source_asset_id"])

    # 2. Create lateral_movement_incidents table
    op.create_table(
        "lateral_movement_incidents",
        sa.Column("incident_id", sa.String(length=64), nullable=False),
        sa.Column("tenant_id", sa.String(length=64), nullable=False),
        sa.Column("breadcrumb_link_id", sa.String(length=64), nullable=False),
        sa.Column("honeytoken_id", sa.String(length=64), nullable=False),
        sa.Column("source_asset_id", sa.String(length=64), nullable=False),
        sa.Column("target_asset_id", sa.String(length=64), nullable=False),
        sa.Column("source_event_id", sa.String(length=64), nullable=True),
        sa.Column("target_event_id", sa.String(length=64), nullable=False),
        sa.Column("source_ip", sa.String(length=64), nullable=False),
        sa.Column("source_session_id", sa.String(length=64), nullable=True),
        sa.Column("target_session_id", sa.String(length=64), nullable=True),
        sa.Column("correlation_match_type", sa.String(length=32), nullable=False),
        sa.Column("placement_path", sa.String(length=256), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False, server_default="critical"),
        sa.Column("kill_chain_summary", sa.Text(), nullable=False),
        sa.Column("mitre_techniques", JSONType, nullable=False, server_default="[]"),
        sa.Column("detected_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.current_timestamp()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.current_timestamp()),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.tenant_id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["breadcrumb_link_id"], ["breadcrumb_links.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["honeytoken_id"], ["honeytokens.token_id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["source_asset_id"], ["deceptive_assets.asset_id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["target_asset_id"], ["deceptive_assets.asset_id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["source_event_id"], ["attack_events.event_id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["target_event_id"], ["attack_events.event_id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("incident_id"),
        sa.UniqueConstraint(
            "breadcrumb_link_id",
            "target_event_id",
            name="uq_incident_link_target_event",
        ),
    )

    op.create_index("ix_lateral_movement_incidents_incident_id", "lateral_movement_incidents", ["incident_id"])
    op.create_index("ix_lateral_movement_incidents_tenant_id", "lateral_movement_incidents", ["tenant_id"])
    op.create_index("ix_lateral_movement_incidents_breadcrumb_link_id", "lateral_movement_incidents", ["breadcrumb_link_id"])
    op.create_index("ix_lateral_movement_incidents_honeytoken_id", "lateral_movement_incidents", ["honeytoken_id"])
    op.create_index("ix_lateral_movement_incidents_source_event_id", "lateral_movement_incidents", ["source_event_id"])
    op.create_index("ix_lateral_movement_incidents_target_event_id", "lateral_movement_incidents", ["target_event_id"])
    op.create_index("ix_lateral_movement_incidents_source_ip", "lateral_movement_incidents", ["source_ip"])
    op.create_index("ix_lm_incidents_tenant_time", "lateral_movement_incidents", ["tenant_id", "detected_at"])


def downgrade() -> None:
    op.drop_index("ix_lm_incidents_tenant_time", table_name="lateral_movement_incidents")
    op.drop_index("ix_lateral_movement_incidents_source_ip", table_name="lateral_movement_incidents")
    op.drop_index("ix_lateral_movement_incidents_target_event_id", table_name="lateral_movement_incidents")
    op.drop_index("ix_lateral_movement_incidents_source_event_id", table_name="lateral_movement_incidents")
    op.drop_index("ix_lateral_movement_incidents_honeytoken_id", table_name="lateral_movement_incidents")
    op.drop_index("ix_lateral_movement_incidents_breadcrumb_link_id", table_name="lateral_movement_incidents")
    op.drop_index("ix_lateral_movement_incidents_tenant_id", table_name="lateral_movement_incidents")
    op.drop_index("ix_lateral_movement_incidents_incident_id", table_name="lateral_movement_incidents")
    op.drop_table("lateral_movement_incidents")

    op.drop_index("ix_breadcrumbs_tenant_source", table_name="breadcrumb_links")
    op.drop_index("ix_breadcrumbs_tenant_target", table_name="breadcrumb_links")
    op.drop_index("ix_breadcrumbs_tenant_token", table_name="breadcrumb_links")
    op.drop_index("ix_breadcrumbs_tenant_status", table_name="breadcrumb_links")
    op.drop_index("ix_breadcrumb_links_status", table_name="breadcrumb_links")
    op.drop_index("ix_breadcrumb_links_honeytoken_id", table_name="breadcrumb_links")
    op.drop_index("ix_breadcrumb_links_target_asset_id", table_name="breadcrumb_links")
    op.drop_index("ix_breadcrumb_links_source_asset_id", table_name="breadcrumb_links")
    op.drop_index("ix_breadcrumb_links_tenant_id", table_name="breadcrumb_links")
    op.drop_index("ix_breadcrumb_links_id", table_name="breadcrumb_links")
    op.drop_table("breadcrumb_links")
