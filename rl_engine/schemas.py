"""Typed MDP schemas for the DRISHTI Adaptive Deception Engine."""

from __future__ import annotations

from enum import Enum, IntEnum
import math
from typing import Any, Dict, List, Optional, Tuple
import numpy as np
from pydantic import BaseModel, Field, field_validator, model_validator

FEATURE_SCHEMA_VERSION = "1.0"
ASSET_TYPES: Tuple[str, ...] = ("ssh", "ftp", "web", "database")
DURATION_NORM_CAP_SEC = 1800.0
EVENT_COUNT_NORM_CAP = 200.0
COMMAND_RATE_NORM_CAP = 60.0
MITRE_COUNT_NORM_CAP = 10.0


class DeceptionAction(IntEnum):
    """Discrete, non-destructive deception levers executable mid-session."""

    OBSERVE_PASSIVE = 0
    INJECT_LURE_FILE = 1
    APPLY_LIGHT_TARPIT = 2
    INCREASE_DECEPTION_DEPTH = 3
    SURFACE_CROSS_SERVICE_BAIT = 4
    ESCALATE_CONTAINMENT = 5


ACTION_DIM = len(DeceptionAction)

AGGRESSIVE_ACTIONS = frozenset(
    {
        DeceptionAction.INJECT_LURE_FILE,
        DeceptionAction.APPLY_LIGHT_TARPIT,
        DeceptionAction.INCREASE_DECEPTION_DEPTH,
        DeceptionAction.SURFACE_CROSS_SERVICE_BAIT,
    }
)


class ExecutionMode(str, Enum):
    """Per-tenant RL engine execution guardrail modes."""

    DISABLED = "disabled"
    SHADOW = "shadow"
    ACTIVE = "active"


FEATURE_NAMES: Tuple[str, ...] = (
    "asset_is_ssh",
    "asset_is_ftp",
    "asset_is_web",
    "asset_is_database",
    "session_duration_sec_norm",
    "event_count_norm",
    "command_rate_norm",
    "auth_failure_ratio",
    "unique_mitre_techniques_norm",
    "honeytoken_accessed",
    "cross_service_pivot_detected",
    "current_risk_score_norm",
    "prev_action_observe_passive",
    "prev_action_inject_lure_file",
    "prev_action_apply_light_tarpit",
    "prev_action_increase_deception_depth",
    "prev_action_surface_cross_service_bait",
    "prev_action_escalate_containment",
)

STATE_DIM = len(FEATURE_NAMES)  # 18


def _norm_log1p(value: float, cap: float) -> float:
    safe_val = max(0.0, float(value))
    if not math.isfinite(safe_val):
        return 1.0
    return float(min(1.0, math.log1p(safe_val) / math.log1p(cap)))


class SessionState(BaseModel):
    """Structured state snapshot extracted from an active attacker session."""

    asset_type: str = Field(default="ssh", description="Normalized honeypot type: ssh, ftp, web, database, unknown")
    session_duration_sec: float = Field(default=0.0, ge=0.0)
    event_count: int = Field(default=0, ge=0)
    command_rate: float = Field(default=0.0, ge=0.0, description="Events or commands per minute")
    auth_failure_ratio: float = Field(default=0.0, ge=0.0, le=1.0)
    unique_mitre_techniques_count: int = Field(default=0, ge=0)
    honeytoken_accessed: bool = Field(default=False)
    cross_service_pivot_detected: bool = Field(default=False)
    current_risk_score: float = Field(default=0.0, ge=0.0, le=100.0)
    previous_action_id: int = Field(default=int(DeceptionAction.OBSERVE_PASSIVE), ge=0, le=ACTION_DIM - 1)

    # ATT&CK-aware session features (schema 2.0, backward-compatible defaults for v1)
    observed_techniques: List[str] = Field(default_factory=list)
    observed_tactics: List[str] = Field(default_factory=list)
    technique_counts: Dict[str, int] = Field(default_factory=dict)
    tactic_counts: Dict[str, int] = Field(default_factory=dict)
    recent_techniques: List[str] = Field(default_factory=list)
    recent_tactics: List[str] = Field(default_factory=list)

    @field_validator("asset_type", mode="before")
    @classmethod
    def _clean_asset_type(cls, value: Any) -> str:
        from rl_engine.features import normalize_asset_type

        return normalize_asset_type(value)

    @field_validator("session_duration_sec", "command_rate", "auth_failure_ratio", "current_risk_score", mode="before")
    @classmethod
    def _clamp_finite(cls, value: Any) -> float:
        num = float(value if value is not None else 0.0)
        if not math.isfinite(num):
            return 0.0
        return max(0.0, num)

    @field_validator("auth_failure_ratio")
    @classmethod
    def _clamp_ratio(cls, value: float) -> float:
        return min(1.0, max(0.0, value))

    @field_validator("current_risk_score")
    @classmethod
    def _clamp_risk(cls, value: float) -> float:
        return min(100.0, max(0.0, value))

    def to_vector(self) -> np.ndarray:
        """Encodes state into a normalized fixed-length float64 vector of size STATE_DIM (18)."""
        vec = np.zeros(STATE_DIM, dtype=np.float64)

        if self.asset_type in ASSET_TYPES:
            vec[ASSET_TYPES.index(self.asset_type)] = 1.0

        vec[4] = _norm_log1p(self.session_duration_sec, DURATION_NORM_CAP_SEC)
        vec[5] = _norm_log1p(float(self.event_count), EVENT_COUNT_NORM_CAP)
        vec[6] = _norm_log1p(self.command_rate, COMMAND_RATE_NORM_CAP)
        vec[7] = float(min(1.0, max(0.0, self.auth_failure_ratio)))
        vec[8] = float(min(1.0, self.unique_mitre_techniques_count / MITRE_COUNT_NORM_CAP))
        vec[9] = 1.0 if self.honeytoken_accessed else 0.0
        vec[10] = 1.0 if self.cross_service_pivot_detected else 0.0
        vec[11] = float(min(1.0, max(0.0, self.current_risk_score / 100.0)))

        prev_idx = int(self.previous_action_id)
        if 0 <= prev_idx < ACTION_DIM:
            vec[12 + prev_idx] = 1.0

        return vec

    def to_vector_v2(self) -> np.ndarray:
        """Encodes state into the deterministic 51-dim ATT&CK-aware feature vector (schema 2.0)."""
        from rl_engine.attack_features import build_attack_feature_vector

        return build_attack_feature_vector(
            base_v1_vector=self.to_vector(),
            observed_techniques=self.observed_techniques,
            observed_tactics=self.observed_tactics,
            technique_counts=self.technique_counts,
            tactic_counts=self.tactic_counts,
            recent_techniques=self.recent_techniques,
            recent_tactics=self.recent_tactics,
        )

    def to_snapshot(self) -> Dict[str, Any]:
        """Returns a JSON-serializable, secret-free dictionary snapshot of the state."""
        return {
            "asset_type": self.asset_type,
            "session_duration_sec": round(self.session_duration_sec, 3),
            "event_count": self.event_count,
            "command_rate": round(self.command_rate, 3),
            "auth_failure_ratio": round(self.auth_failure_ratio, 4),
            "unique_mitre_techniques_count": self.unique_mitre_techniques_count,
            "honeytoken_accessed": self.honeytoken_accessed,
            "cross_service_pivot_detected": self.cross_service_pivot_detected,
            "current_risk_score": round(self.current_risk_score, 2),
            "previous_action_id": self.previous_action_id,
            "previous_action": DeceptionAction(self.previous_action_id).name,
            "observed_techniques": list(self.observed_techniques),
            "observed_tactics": list(self.observed_tactics),
            "technique_counts": dict(self.technique_counts),
            "tactic_counts": dict(self.tactic_counts),
            "recent_techniques": list(self.recent_techniques),
            "recent_tactics": list(self.recent_tactics),
        }


class RewardBreakdown(BaseModel):
    """Explainable decomposition of a step reward."""

    dwell_time_bonus: float = 0.0
    mitre_technique_bonus: float = 0.0
    honeytoken_bonus: float = 0.0
    cross_service_pivot_bonus: float = 0.0
    abrupt_disconnect_penalty: float = 0.0
    bot_waste_penalty: float = 0.0
    total: float = 0.0


class PolicyDecision(BaseModel):
    """Raw recommendation produced by a DeceptionPolicy before guardrails."""

    action: DeceptionAction
    action_scores: Dict[str, float] = Field(default_factory=dict)
    confidence: float = Field(default=0.0, ge=0.0, le=1.0)
    policy_version: str
    policy_type: str
    reasoning: str


class GuardrailConfig(BaseModel):
    """Tenant-level safety constraints enforced on every RL decision."""

    max_lures_per_session: int = Field(default=2, ge=0, le=10)
    max_depth_increases_per_session: int = Field(default=2, ge=0, le=10)
    max_cross_service_baits_per_session: int = Field(default=1, ge=0, le=5)
    tarpit_min_ms: int = Field(default=300, ge=100, le=1500)
    tarpit_max_ms: int = Field(default=800, ge=100, le=2000)
    allowed_actions: List[int] = Field(
        default_factory=lambda: [int(a) for a in DeceptionAction]
    )

    @model_validator(mode="after")
    def _validate_bounds(self) -> "GuardrailConfig":
        if self.tarpit_min_ms > self.tarpit_max_ms:
            raise ValueError("tarpit_min_ms must be <= tarpit_max_ms")
        valid_ids = {int(a) for a in DeceptionAction}
        self.allowed_actions = sorted({a for a in self.allowed_actions if a in valid_ids})
        if int(DeceptionAction.OBSERVE_PASSIVE) not in self.allowed_actions:
            self.allowed_actions.insert(0, int(DeceptionAction.OBSERVE_PASSIVE))
        return self


class GuardrailResult(BaseModel):
    """Post-guardrail decision safe to emit to a honeypot and log for audit."""

    recommended_action: DeceptionAction
    executed_action: DeceptionAction
    execution_mode: ExecutionMode
    guardrail_override: bool = False
    guardrail_reason: Optional[str] = None
    directive_payload: Dict[str, Any] = Field(default_factory=dict)
    reasoning: str
