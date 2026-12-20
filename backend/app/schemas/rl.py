"""Pydantic API schemas for the Phase 3 RL Adaptive Deception Engine."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from rl_engine.schemas import ACTION_DIM, ExecutionMode, RewardBreakdown, SessionState


class RLStateSnapshotInput(BaseModel):
    """Optional real-time session state snapshot passed by a honeypot or caller."""

    asset_type: Optional[str] = Field(None, description="ssh, ftp, web, database")
    session_duration_sec: Optional[float] = Field(None, ge=0.0)
    event_count: Optional[int] = Field(None, ge=0)
    command_rate: Optional[float] = Field(None, ge=0.0)
    auth_failure_ratio: Optional[float] = Field(None, ge=0.0, le=1.0)
    unique_mitre_techniques_count: Optional[int] = Field(None, ge=0)
    honeytoken_accessed: Optional[bool] = None
    cross_service_pivot_detected: Optional[bool] = None
    current_risk_score: Optional[float] = Field(None, ge=0.0, le=100.0)
    previous_action_id: Optional[int] = Field(None, ge=0, le=ACTION_DIM - 1)
    observed_techniques: Optional[List[str]] = None
    observed_tactics: Optional[List[str]] = None
    technique_counts: Optional[Dict[str, int]] = None
    tactic_counts: Optional[Dict[str, int]] = None
    recent_techniques: Optional[List[str]] = None
    recent_tactics: Optional[List[str]] = None


class RLDecideRequest(BaseModel):
    """Request body for POST /api/v1/rl/decide."""

    session_id: str = Field(..., min_length=2, max_length=64)
    asset_id: Optional[str] = Field(None, max_length=64)
    state_snapshot: Optional[RLStateSnapshotInput] = None
    explore: bool = Field(
        default=False,
        description="Enable UCB exploration bonus (recommended False for production serving).",
    )

    @field_validator("session_id", "asset_id", mode="before")
    @classmethod
    def _strip(cls, value: Any) -> Any:
        if isinstance(value, str):
            clean = value.strip()
            return clean if clean else None
        return value


class RLDecideResponse(BaseModel):
    """Structured directive response returned by POST /api/v1/rl/decide."""

    decision_id: str
    tenant_id: str
    session_id: str
    action: str
    action_id: int
    recommended_action: str
    recommended_action_id: int
    directive_payload: Dict[str, Any] = Field(default_factory=dict)
    confidence: float
    execution_mode: str
    guardrail_override: bool
    guardrail_reason: Optional[str] = None
    ineligible_reasons: Dict[str, str] = Field(default_factory=dict)
    action_scores: Dict[str, float] = Field(default_factory=dict)
    policy_version: str
    policy_type: str
    reasoning: str
    state_snapshot: Dict[str, Any] = Field(default_factory=dict)
    created_at: datetime

    @field_validator("ineligible_reasons", mode="before")
    @classmethod
    def _coerce_ineligible_reasons(cls, value: Any) -> Dict[str, str]:
        if value is None:
            return {}
        return {str(k): str(v) for k, v in dict(value).items()}


class RLFeedbackRequest(BaseModel):
    """Request body for POST /api/v1/rl/feedback."""

    session_id: str = Field(..., min_length=2, max_length=64)
    decision_id: Optional[str] = Field(None, max_length=64)
    action_id: Optional[int] = Field(None, ge=0, le=ACTION_DIM - 1)
    prev_state: Optional[SessionState] = None
    next_state: Optional[SessionState] = None
    next_state_snapshot: Optional[RLStateSnapshotInput] = None
    done: bool = Field(default=False)
    abrupt_disconnect: bool = Field(default=False)
    newly_observed_mitre_count: Optional[int] = Field(None, ge=0)
    honeytoken_triggered_this_step: Optional[bool] = None
    pivot_detected_this_step: Optional[bool] = None

    @field_validator("session_id", "decision_id", mode="before")
    @classmethod
    def _strip(cls, value: Any) -> Any:
        if isinstance(value, str):
            clean = value.strip()
            return clean if clean else None
        return value


class RLFeedbackResponse(BaseModel):
    """Persisted transition summary returned by POST /api/v1/rl/feedback."""

    experience_id: str
    tenant_id: str
    session_id: str
    decision_id: Optional[str] = None
    action: int
    action_name: str
    reward: float
    reward_breakdown: RewardBreakdown
    done: bool
    policy_version: str
    model_updated: bool
    created_at: datetime


class RLPolicyConfigResponse(BaseModel):
    """Active tenant RL policy configuration and evaluation metrics."""

    model_config = ConfigDict(from_attributes=True)

    tenant_id: str
    execution_mode: str
    policy_type: str
    policy_version: str
    max_lures_per_session: int
    max_depth_increases_per_session: int
    max_cross_service_baits_per_session: int
    tarpit_min_ms: int
    tarpit_max_ms: int
    exploration_alpha: float
    online_learning_enabled: bool
    has_custom_model_state: bool
    artifact_loaded: bool = False
    evaluation_metrics: Dict[str, Any] = Field(default_factory=dict)
    updated_at: Optional[datetime] = None


class RLPolicyConfigUpdate(BaseModel):
    """Patch payload for PATCH /api/v1/rl/policy."""

    execution_mode: Optional[str] = Field(None, description="disabled, shadow, or active")
    policy_type: Optional[str] = Field(None, description="linucb, linucb_v2, or rule_baseline")
    max_lures_per_session: Optional[int] = Field(None, ge=0, le=10)
    max_depth_increases_per_session: Optional[int] = Field(None, ge=0, le=10)
    max_cross_service_baits_per_session: Optional[int] = Field(None, ge=0, le=5)
    tarpit_min_ms: Optional[int] = Field(None, ge=100, le=1500)
    tarpit_max_ms: Optional[int] = Field(None, ge=100, le=2000)
    exploration_alpha: Optional[float] = Field(None, ge=0.0, le=5.0)
    online_learning_enabled: Optional[bool] = None

    @field_validator("execution_mode")
    @classmethod
    def _validate_mode(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        clean = value.strip().lower()
        valid = {m.value for m in ExecutionMode}
        if clean not in valid:
            raise ValueError(f"Invalid execution_mode '{value}'. Must be one of {sorted(valid)}")
        return clean

    @field_validator("policy_type")
    @classmethod
    def _validate_policy_type(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        clean = value.strip().lower()
        valid = {"linucb", "linucb_v2", "rule_baseline"}
        if clean not in valid:
            raise ValueError(f"Invalid policy_type '{value}'. Must be one of {sorted(valid)}")
        return clean

    @model_validator(mode="after")
    def _validate_tarpit_bounds(self) -> "RLPolicyConfigUpdate":
        if (
            self.tarpit_min_ms is not None
            and self.tarpit_max_ms is not None
            and self.tarpit_min_ms > self.tarpit_max_ms
        ):
            raise ValueError("tarpit_min_ms must be <= tarpit_max_ms")
        return self


class RLDecisionLogItem(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    decision_id: str
    tenant_id: str
    session_id: str
    asset_id: Optional[str] = None
    policy_version: str
    policy_type: str
    execution_mode: str
    recommended_action_id: int
    recommended_action: str
    executed_action_id: int
    executed_action: str
    guardrail_override: bool
    guardrail_reason: Optional[str] = None
    ineligible_reasons: Dict[str, str] = Field(default_factory=dict)
    action_scores: Dict[str, float] = Field(default_factory=dict)
    confidence: float
    directive_payload: Dict[str, Any] = Field(default_factory=dict)
    reasoning: str
    state_snapshot: Dict[str, Any] = Field(default_factory=dict)
    created_at: datetime

    @field_validator("ineligible_reasons", mode="before")
    @classmethod
    def _coerce_ineligible_reasons(cls, value: Any) -> Dict[str, str]:
        if value is None:
            return {}
        return {str(k): str(v) for k, v in dict(value).items()}


class PaginatedRLDecisionsResponse(BaseModel):
    total: int
    page: int
    page_size: int
    limit: int
    total_pages: int
    items: List[RLDecisionLogItem]
