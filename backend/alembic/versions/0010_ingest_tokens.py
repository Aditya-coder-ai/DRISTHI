"""0010 - Write-Only Asset-Scoped Ingest Tokens

Creates the ingest_tokens table for scoped, hashed honeypot-to-backend tokens.

Revision ID: 0010_ingest_tokens
Revises: 0009_incident_aggregation
"""

from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql


revision: str = "0010_ingest_tokens"
down_revision: Union[str, None] = "0009_incident_aggregation"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

JSONType = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")


def upgrade() -> None:
    op.create_table(
        "ingest_tokens",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("tenant_id", sa.String(length=64), nullable=False),
        sa.Column("asset_id", sa.String(length=64), nullable=True),
        sa.Column("name", sa.String(length=128), nullable=False),
        sa.Column("token_prefix", sa.String(length=32), nullable=False),
        sa.Column("token_hash", sa.String(length=64), nullable=False),
        sa.Column("scopes", JSONType, nullable=False, server_default="[]"),
        sa.Column("persona", sa.String(length=64), nullable=True),
        sa.Column("status", sa.String(length=16), nullable=False, server_default="active"),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.current_timestamp()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.current_timestamp()),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.tenant_id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["asset_id"], ["deceptive_assets.asset_id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("token_hash", name="uq_ingest_tokens_token_hash"),
    )

    op.create_index("ix_ingest_tokens_id", "ingest_tokens", ["id"])
    op.create_index("ix_ingest_tokens_tenant_id", "ingest_tokens", ["tenant_id"])
    op.create_index("ix_ingest_tokens_asset_id", "ingest_tokens", ["asset_id"])
    op.create_index("ix_ingest_tokens_token_prefix", "ingest_tokens", ["token_prefix"])
    op.create_index("ix_ingest_tokens_token_hash", "ingest_tokens", ["token_hash"], unique=True)
    op.create_index("ix_ingest_tokens_status", "ingest_tokens", ["status"])
    op.create_index("ix_ingest_tokens_tenant_status", "ingest_tokens", ["tenant_id", "status"])
    op.create_index("ix_ingest_tokens_tenant_asset", "ingest_tokens", ["tenant_id", "asset_id"])


def downgrade() -> None:
    op.drop_index("ix_ingest_tokens_tenant_asset", table_name="ingest_tokens")
    op.drop_index("ix_ingest_tokens_tenant_status", table_name="ingest_tokens")
    op.drop_index("ix_ingest_tokens_status", table_name="ingest_tokens")
    op.drop_index("ix_ingest_tokens_token_hash", table_name="ingest_tokens")
    op.drop_index("ix_ingest_tokens_token_prefix", table_name="ingest_tokens")
    op.drop_index("ix_ingest_tokens_asset_id", table_name="ingest_tokens")
    op.drop_index("ix_ingest_tokens_tenant_id", table_name="ingest_tokens")
    op.drop_index("ix_ingest_tokens_id", table_name="ingest_tokens")
    op.drop_table("ingest_tokens")
