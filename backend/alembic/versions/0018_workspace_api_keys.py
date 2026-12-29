"""0018 - Tenant-Scoped Workspace API Keys

Creates the workspace_api_keys table for hashed, tenant-scoped dashboard and
WebSocket authentication keys.

Revision ID: 0018_workspace_api_keys
Revises: 0017_security_alerts_tenant_fk
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "0018_workspace_api_keys"
down_revision: Union[str, None] = "0017_security_alerts_tenant_fk"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "workspace_api_keys",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("tenant_id", sa.String(length=64), nullable=False),
        sa.Column("key_prefix", sa.String(length=24), nullable=False),
        sa.Column("key_hash", sa.String(length=64), nullable=False),
        sa.Column("label", sa.String(length=128), nullable=True),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.current_timestamp(),
        ),
        sa.Column("last_used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["tenants.tenant_id"],
            name="fk_workspace_api_keys_tenant_id",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("key_hash", name="uq_workspace_api_keys_key_hash"),
    )

    op.create_index("ix_workspace_api_keys_tenant_id", "workspace_api_keys", ["tenant_id"])
    op.create_index("ix_workspace_api_keys_key_prefix", "workspace_api_keys", ["key_prefix"])
    op.create_index("ix_workspace_api_keys_key_hash", "workspace_api_keys", ["key_hash"], unique=True)
    op.create_index(
        "ix_workspace_api_keys_tenant_active",
        "workspace_api_keys",
        ["tenant_id", "is_active"],
    )


def downgrade() -> None:
    op.drop_index("ix_workspace_api_keys_tenant_active", table_name="workspace_api_keys")
    op.drop_index("ix_workspace_api_keys_key_hash", table_name="workspace_api_keys")
    op.drop_index("ix_workspace_api_keys_key_prefix", table_name="workspace_api_keys")
    op.drop_index("ix_workspace_api_keys_tenant_id", table_name="workspace_api_keys")
    op.drop_table("workspace_api_keys")
