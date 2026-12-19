"""SQLAlchemy models for the Phase 3 RL Adaptive Deception Engine."""

from datetime import datetime, timezone
from typing import Any, Dict

import sqlalchemy as sa
from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
)
from sqlalchemy.dialects import postgresql
from sqlalchemy.orm import relationship

from backend.app.database.base import Base

JSONType = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")


class RLTenantPolicy(Base):
    """Per-tenant RL execution mode, safety guardrails, and isolated model weights."""

    __tablename__ = "rl_tenant_policies"

    tenant_id = Column(
        String(64),
        ForeignKey("tenants.tenant_id", ondelete="CASCADE"),
        primary_key=True,
        index=True,
    )
    execution_mode = Column(String(16), nullable=False, default="shadow")  # disabled | shadow | active
    policy_type = Column(String(32), nullable=False, default="linucb")     # linucb | rule_baseline
    policy_version = Column(String(64), nullable=False, default="linucb-v1")
    max_lures_per_session = Column(Integer, nullable=False, default=2)
    max_depth_increases_per_session = Column(Integer, nullable=False, default=2)
    max_cross_service_baits_per_session = Column(Integer, nullable=False, default=1)
    tarpit_min_ms = Column(Integer, nullable=False, default=300)
    tarpit_max_ms = Column(Integer, nullable=False, default=800)
    exploration_alpha = Column(Float, nullable=False, default=0.35)
    online_learning_enabled = Column(Boolean, nullable=False, default=False)
    model_state = Column(JSONType, nullable=True)  # Tenant-isolated serialized LinUCB matrices
    evaluation_metrics = Column(JSONType, nullable=False, default=dict)
    created_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )
    updated_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
    )

    tenant = relationship("Tenant", backref="rl_policy_config")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "tenant_id": self.tenant_id,
            "execution_mode": self.execution_mode,
            "policy_type": self.policy_type,
            "policy_version": self.policy_version,
            "max_lures_per_session": self.max_lures_per_session,
            "max_depth_increases_per_session": self.max_depth_increases_per_session,
            "max_cross_service_baits_per_session": self.max_cross_service_baits_per_session,
            "tarpit_min_ms": self.tarpit_min_ms,
            "tarpit_max_ms": self.tarpit_max_ms,
            "exploration_alpha": self.exploration_alpha,
            "online_learning_enabled": self.online_learning_enabled,
            "has_custom_model_state": self.model_state is not None,
            "evaluation_metrics": self.evaluation_metrics or {},
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
        }


class RLDecisionLog(Base):
    """Immutable audit and explainability log for every RL policy evaluation."""

    __tablename__ = "rl_decision_logs"

    decision_id = Column(String(64), primary_key=True, index=True)
    tenant_id = Column(
        String(64),
        ForeignKey("tenants.tenant_id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    session_id = Column(String(64), nullable=False, index=True)
    asset_id = Column(String(64), nullable=True, index=True)
    policy_version = Column(String(64), nullable=False)
    policy_type = Column(String(32), nullable=False)
    execution_mode = Column(String(16), nullable=False)
    state_vector = Column(JSONType, nullable=False, default=list)
    state_snapshot = Column(JSONType, nullable=False, default=dict)
    recommended_action_id = Column(Integer, nullable=False)
    recommended_action = Column(String(64), nullable=False)
    executed_action_id = Column(Integer, nullable=False)
    executed_action = Column(String(64), nullable=False)
    guardrail_override = Column(Boolean, nullable=False, default=False)
    guardrail_reason = Column(String(256), nullable=True)
    ineligible_reasons = Column(JSONType, nullable=True, default=dict)
    action_scores = Column(JSONType, nullable=False, default=dict)
    confidence = Column(Float, nullable=False, default=0.0)
    directive_payload = Column(JSONType, nullable=False, default=dict)
    reasoning = Column(Text, nullable=False)
    created_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
        index=True,
    )

    tenant = relationship("Tenant", backref="rl_decision_logs")

    __table_args__ = (
        Index("ix_rl_decisions_tenant_created", "tenant_id", "created_at"),
        Index("ix_rl_decisions_tenant_session_created", "tenant_id", "session_id", "created_at"),
        Index("ix_rl_decisions_tenant_executed_action", "tenant_id", "executed_action"),
    )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "decision_id": self.decision_id,
            "tenant_id": self.tenant_id,
            "session_id": self.session_id,
            "asset_id": self.asset_id,
            "policy_version": self.policy_version,
            "policy_type": self.policy_type,
            "execution_mode": self.execution_mode,
            "state_vector": self.state_vector or [],
            "state_snapshot": self.state_snapshot or {},
            "recommended_action_id": self.recommended_action_id,
            "recommended_action": self.recommended_action,
            "executed_action_id": self.executed_action_id,
            "executed_action": self.executed_action,
            "guardrail_override": self.guardrail_override,
            "guardrail_reason": self.guardrail_reason,
            "ineligible_reasons": self.ineligible_reasons or {},
            "action_scores": self.action_scores or {},
            "confidence": self.confidence,
            "directive_payload": self.directive_payload or {},
            "reasoning": self.reasoning,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }


class RLExperienceLog(Base):
    """Strictly tenant-scoped RL transitions (s, a, r, s', done) for feedback and training."""

    __tablename__ = "rl_experience_logs"

    experience_id = Column(String(64), primary_key=True, index=True)
    tenant_id = Column(
        String(64),
        ForeignKey("tenants.tenant_id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    session_id = Column(String(64), nullable=False, index=True)
    decision_id = Column(
        String(64),
        ForeignKey("rl_decision_logs.decision_id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    state_vector = Column(JSONType, nullable=False, default=list)
    action = Column(Integer, nullable=False)
    action_name = Column(String(64), nullable=False)
    reward = Column(Float, nullable=False)
    reward_breakdown = Column(JSONType, nullable=False, default=dict)
    next_state_vector = Column(JSONType, nullable=True)
    done = Column(Boolean, nullable=False, default=False)
    policy_version = Column(String(64), nullable=False)
    created_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )

    tenant = relationship("Tenant", backref="rl_experience_logs")
    decision = relationship("RLDecisionLog", backref="experiences")

    __table_args__ = (
        Index("ix_rl_experience_tenant_created", "tenant_id", "created_at"),
        Index("ix_rl_experience_tenant_session", "tenant_id", "session_id"),
        Index("ix_rl_experience_tenant_policy_ver", "tenant_id", "policy_version"),
    )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "experience_id": self.experience_id,
            "tenant_id": self.tenant_id,
            "session_id": self.session_id,
            "decision_id": self.decision_id,
            "state_vector": self.state_vector or [],
            "action": self.action,
            "action_name": self.action_name,
            "reward": self.reward,
            "reward_breakdown": self.reward_breakdown or {},
            "next_state_vector": self.next_state_vector,
            "done": self.done,
            "policy_version": self.policy_version,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }
