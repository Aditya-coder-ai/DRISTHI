"""0011 - Phase 3 RL Adaptive Deception Engine

Creates tenant-scoped tables for RL policy configurations, decision audit logs,
and experience replay transitions.

Revision ID: 0011_rl_adaptive_deception
Revises: 0010_ingest_tokens
"""

from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql


revision: str = "0011_rl_adaptive_deception"
down_revision: Union[str, None] = "0010_ingest_tokens"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

JSONType = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")


def upgrade() -> None:
    # 1. Per-tenant RL policy configs & isolated model state
    op.create_table(
        "rl_tenant_policies",
        sa.Column("tenant_id", sa.String(length=64), nullable=False),
        sa.Column("execution_mode", sa.String(length=16), nullable=False, server_default="shadow"),
        sa.Column("policy_type", sa.String(length=32), nullable=False, server_default="linucb"),
        sa.Column("policy_version", sa.String(length=64), nullable=False, server_default="linucb-v1"),
        sa.Column("max_lures_per_session", sa.Integer(), nullable=False, server_default="2"),
        sa.Column("max_depth_increases_per_session", sa.Integer(), nullable=False, server_default="2"),
        sa.Column("max_cross_service_baits_per_session", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("tarpit_min_ms", sa.Integer(), nullable=False, server_default="300"),
        sa.Column("tarpit_max_ms", sa.Integer(), nullable=False, server_default="800"),
        sa.Column("exploration_alpha", sa.Float(), nullable=False, server_default="0.35"),
        sa.Column("online_learning_enabled", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("model_state", JSONType, nullable=True),
        sa.Column("evaluation_metrics", JSONType, nullable=False, server_default="{}"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.current_timestamp()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.current_timestamp()),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.tenant_id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("tenant_id"),
    )
    op.create_index("ix_rl_tenant_policies_tenant_id", "rl_tenant_policies", ["tenant_id"])

    # 2. Decision audit and explainability logs
    op.create_table(
        "rl_decision_logs",
        sa.Column("decision_id", sa.String(length=64), nullable=False),
        sa.Column("tenant_id", sa.String(length=64), nullable=False),
        sa.Column("session_id", sa.String(length=64), nullable=False),
        sa.Column("asset_id", sa.String(length=64), nullable=True),
        sa.Column("policy_version", sa.String(length=64), nullable=False),
        sa.Column("policy_type", sa.String(length=32), nullable=False),
        sa.Column("execution_mode", sa.String(length=16), nullable=False),
        sa.Column("state_vector", JSONType, nullable=False, server_default="[]"),
        sa.Column("state_snapshot", JSONType, nullable=False, server_default="{}"),
        sa.Column("recommended_action_id", sa.Integer(), nullable=False),
        sa.Column("recommended_action", sa.String(length=64), nullable=False),
        sa.Column("executed_action_id", sa.Integer(), nullable=False),
        sa.Column("executed_action", sa.String(length=64), nullable=False),
        sa.Column("guardrail_override", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("guardrail_reason", sa.String(length=256), nullable=True),
        sa.Column("action_scores", JSONType, nullable=False, server_default="{}"),
        sa.Column("confidence", sa.Float(), nullable=False, server_default="0.0"),
        sa.Column("directive_payload", JSONType, nullable=False, server_default="{}"),
        sa.Column("reasoning", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.current_timestamp()),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.tenant_id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("decision_id"),
    )
    op.create_index("ix_rl_decision_logs_decision_id", "rl_decision_logs", ["decision_id"])
    op.create_index("ix_rl_decision_logs_tenant_id", "rl_decision_logs", ["tenant_id"])
    op.create_index("ix_rl_decision_logs_session_id", "rl_decision_logs", ["session_id"])
    op.create_index("ix_rl_decision_logs_asset_id", "rl_decision_logs", ["asset_id"])
    op.create_index("ix_rl_decision_logs_created_at", "rl_decision_logs", ["created_at"])
    op.create_index("ix_rl_decisions_tenant_created", "rl_decision_logs", ["tenant_id", "created_at"])
    op.create_index("ix_rl_decisions_tenant_session_created", "rl_decision_logs", ["tenant_id", "session_id", "created_at"])
    op.create_index("ix_rl_decisions_tenant_executed_action", "rl_decision_logs", ["tenant_id", "executed_action"])

    # 3. Tenant-scoped experience replay transitions
    op.create_table(
        "rl_experience_logs",
        sa.Column("experience_id", sa.String(length=64), nullable=False),
        sa.Column("tenant_id", sa.String(length=64), nullable=False),
        sa.Column("session_id", sa.String(length=64), nullable=False),
        sa.Column("decision_id", sa.String(length=64), nullable=True),
        sa.Column("state_vector", JSONType, nullable=False, server_default="[]"),
        sa.Column("action", sa.Integer(), nullable=False),
        sa.Column("action_name", sa.String(length=64), nullable=False),
        sa.Column("reward", sa.Float(), nullable=False),
        sa.Column("reward_breakdown", JSONType, nullable=False, server_default="{}"),
        sa.Column("next_state_vector", JSONType, nullable=True),
        sa.Column("done", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("policy_version", sa.String(length=64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.current_timestamp()),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.tenant_id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["decision_id"], ["rl_decision_logs.decision_id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("experience_id"),
    )
    op.create_index("ix_rl_experience_logs_experience_id", "rl_experience_logs", ["experience_id"])
    op.create_index("ix_rl_experience_logs_tenant_id", "rl_experience_logs", ["tenant_id"])
    op.create_index("ix_rl_experience_logs_session_id", "rl_experience_logs", ["session_id"])
    op.create_index("ix_rl_experience_logs_decision_id", "rl_experience_logs", ["decision_id"])
    op.create_index("ix_rl_experience_tenant_created", "rl_experience_logs", ["tenant_id", "created_at"])
    op.create_index("ix_rl_experience_tenant_session", "rl_experience_logs", ["tenant_id", "session_id"])
    op.create_index("ix_rl_experience_tenant_policy_ver", "rl_experience_logs", ["tenant_id", "policy_version"])


def downgrade() -> None:
    op.drop_index("ix_rl_experience_tenant_policy_ver", table_name="rl_experience_logs")
    op.drop_index("ix_rl_experience_tenant_session", table_name="rl_experience_logs")
    op.drop_index("ix_rl_experience_tenant_created", table_name="rl_experience_logs")
    op.drop_index("ix_rl_experience_logs_decision_id", table_name="rl_experience_logs")
    op.drop_index("ix_rl_experience_logs_session_id", table_name="rl_experience_logs")
    op.drop_index("ix_rl_experience_logs_tenant_id", table_name="rl_experience_logs")
    op.drop_index("ix_rl_experience_logs_experience_id", table_name="rl_experience_logs")
    op.drop_table("rl_experience_logs")

    op.drop_index("ix_rl_decisions_tenant_executed_action", table_name="rl_decision_logs")
    op.drop_index("ix_rl_decisions_tenant_session_created", table_name="rl_decision_logs")
    op.drop_index("ix_rl_decisions_tenant_created", table_name="rl_decision_logs")
    op.drop_index("ix_rl_decision_logs_created_at", table_name="rl_decision_logs")
    op.drop_index("ix_rl_decision_logs_asset_id", table_name="rl_decision_logs")
    op.drop_index("ix_rl_decision_logs_session_id", table_name="rl_decision_logs")
    op.drop_index("ix_rl_decision_logs_tenant_id", table_name="rl_decision_logs")
    op.drop_index("ix_rl_decision_logs_decision_id", table_name="rl_decision_logs")
    op.drop_table("rl_decision_logs")

    op.drop_index("ix_rl_tenant_policies_tenant_id", table_name="rl_tenant_policies")
    op.drop_table("rl_tenant_policies")
