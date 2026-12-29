"""0019 - Monitored Websites for SaaS Website Connector

Creates the monitored_websites table for origin-locked JS tripwire beacons
and edge decoy connector templates.

Revision ID: 0019_monitored_websites
Revises: 0018_workspace_api_keys
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql


revision: str = "0019_monitored_websites"
down_revision: Union[str, None] = "0018_workspace_api_keys"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

JSONType = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")


def upgrade() -> None:
    op.create_table(
        "monitored_websites",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("site_id", sa.String(length=64), nullable=False),
        sa.Column("tenant_id", sa.String(length=64), nullable=False),
        sa.Column("name", sa.String(length=128), nullable=False),
        sa.Column("origin", sa.String(length=255), nullable=False),
        sa.Column("trap_paths_json", JSONType, nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("last_event_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.current_timestamp(),
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["tenants.tenant_id"],
            name="fk_monitored_websites_tenant_id",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("site_id", name="uq_monitored_websites_site_id"),
    )

    op.create_index("ix_monitored_websites_site_id", "monitored_websites", ["site_id"], unique=True)
    op.create_index("ix_monitored_websites_tenant_id", "monitored_websites", ["tenant_id"])
    op.create_index(
        "ix_monitored_websites_tenant_active",
        "monitored_websites",
        ["tenant_id", "is_active"],
    )


def downgrade() -> None:
    op.drop_index("ix_monitored_websites_tenant_active", table_name="monitored_websites")
    op.drop_index("ix_monitored_websites_tenant_id", table_name="monitored_websites")
    op.drop_index("ix_monitored_websites_site_id", table_name="monitored_websites")
    op.drop_table("monitored_websites")
