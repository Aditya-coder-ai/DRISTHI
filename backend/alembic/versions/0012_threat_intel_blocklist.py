"""0012 - Multi-Tenant Threat Intel Blocklist Feed (EDL & STIX 2.1)

Creates threat_feed_configs, blocklist_rules, and threat_feed_tokens tables.

Revision ID: 0012_threat_intel_blocklist
Revises: 0011_rl_adaptive_deception
"""

from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql


revision: str = "0012_threat_intel_blocklist"
down_revision: Union[str, None] = "0011_rl_adaptive_deception"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

JSONType = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")


def upgrade() -> None:
    # 1. Per-tenant threat feed configuration
    op.create_table(
        "threat_feed_configs",
        sa.Column("tenant_id", sa.String(length=64), nullable=False),
        sa.Column("min_severity", sa.String(length=16), nullable=False, server_default="HIGH"),
        sa.Column("ttl_hours", sa.Integer(), nullable=False, server_default="168"),
        sa.Column("include_private_ips", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("include_resolved", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("max_entries", sa.Integer(), nullable=False, server_default="10000"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.current_timestamp()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.current_timestamp()),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.tenant_id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("tenant_id"),
    )
    op.create_index("ix_threat_feed_configs_tenant_id", "threat_feed_configs", ["tenant_id"])

    # 2. Per-tenant allowlist and manual block rules
    op.create_table(
        "blocklist_rules",
        sa.Column("rule_id", sa.String(length=64), nullable=False),
        sa.Column("tenant_id", sa.String(length=64), nullable=False),
        sa.Column("rule_type", sa.String(length=16), nullable=False),
        sa.Column("cidr_or_ip", sa.String(length=64), nullable=False),
        sa.Column("reason", sa.String(length=256), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.current_timestamp()),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.tenant_id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("rule_id"),
    )
    op.create_index("ix_blocklist_rules_rule_id", "blocklist_rules", ["rule_id"])
    op.create_index("ix_blocklist_rules_tenant_id", "blocklist_rules", ["tenant_id"])
    op.create_index("ix_blocklist_rules_created_at", "blocklist_rules", ["created_at"])
    op.create_index("ix_blocklist_rules_tenant_type", "blocklist_rules", ["tenant_id", "rule_type"])

    # 3. Dedicated read-only feed-scoped tokens
    op.create_table(
        "threat_feed_tokens",
        sa.Column("token_id", sa.String(length=64), nullable=False),
        sa.Column("tenant_id", sa.String(length=64), nullable=False),
        sa.Column("name", sa.String(length=128), nullable=False),
        sa.Column("token_prefix", sa.String(length=32), nullable=False),
        sa.Column("token_hash", sa.String(length=128), nullable=False),
        sa.Column("scopes", JSONType, nullable=False, server_default='["threat_intel:blocklist:read"]'),
        sa.Column("status", sa.String(length=16), nullable=False, server_default="active"),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.current_timestamp()),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.tenant_id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("token_id"),
        sa.UniqueConstraint("token_hash", name="uq_threat_feed_tokens_token_hash"),
    )
    op.create_index("ix_threat_feed_tokens_token_id", "threat_feed_tokens", ["token_id"])
    op.create_index("ix_threat_feed_tokens_tenant_id", "threat_feed_tokens", ["tenant_id"])
    op.create_index("ix_threat_feed_tokens_token_prefix", "threat_feed_tokens", ["token_prefix"])
    op.create_index("ix_threat_feed_tokens_token_hash", "threat_feed_tokens", ["token_hash"], unique=True)
    op.create_index("ix_threat_feed_tokens_status", "threat_feed_tokens", ["status"])
    op.create_index("ix_threat_feed_tokens_tenant_status", "threat_feed_tokens", ["tenant_id", "status"])


def downgrade() -> None:
    op.drop_index("ix_threat_feed_tokens_tenant_status", table_name="threat_feed_tokens")
    op.drop_index("ix_threat_feed_tokens_status", table_name="threat_feed_tokens")
    op.drop_index("ix_threat_feed_tokens_token_hash", table_name="threat_feed_tokens")
    op.drop_index("ix_threat_feed_tokens_token_prefix", table_name="threat_feed_tokens")
    op.drop_index("ix_threat_feed_tokens_tenant_id", table_name="threat_feed_tokens")
    op.drop_index("ix_threat_feed_tokens_token_id", table_name="threat_feed_tokens")
    op.drop_table("threat_feed_tokens")

    op.drop_index("ix_blocklist_rules_tenant_type", table_name="blocklist_rules")
    op.drop_index("ix_blocklist_rules_created_at", table_name="blocklist_rules")
    op.drop_index("ix_blocklist_rules_tenant_id", table_name="blocklist_rules")
    op.drop_index("ix_blocklist_rules_rule_id", table_name="blocklist_rules")
    op.drop_table("blocklist_rules")

    op.drop_index("ix_threat_feed_configs_tenant_id", table_name="threat_feed_configs")
    op.drop_table("threat_feed_configs")
