"""DRISHTI Phase 3 - RL-Based Adaptive Deception Engine.

Pure, DB-free package implementing:
- MDP schemas (SessionState, DeceptionAction, RewardBreakdown, PolicyDecision)
- Feature normalization and reward computation
- Policies (DeceptionPolicy ABC, RandomPolicy, RuleBaselinePolicy, AdaptiveRLPolicy/LinUCB)
- Safety guardrails (disabled, shadow, active modes + per-session caps)
- Gymnasium-compatible adversarial simulator (DrishtiDeceptionEnv)
"""

from rl_engine.schemas import (
    ACTION_DIM,
    AGGRESSIVE_ACTIONS,
    ASSET_TYPES,
    FEATURE_NAMES,
    FEATURE_SCHEMA_VERSION,
    STATE_DIM,
    DeceptionAction,
    ExecutionMode,
    GuardrailConfig,
    GuardrailResult,
    PolicyDecision,
    RewardBreakdown,
    SessionState,
)
from rl_engine.features import (
    is_automated_scanner,
    is_human_interactive,
    normalize_asset_type,
    build_session_state,
)
from rl_engine.reward import compute_reward
from rl_engine.guardrails import apply_guardrails, build_directive_payload
from rl_engine.policies import (
    AdaptiveRLPolicy,
    DeceptionPolicy,
    RandomPolicy,
    RuleBaselinePolicy,
    load_policy_artifact,
)

__all__ = [
    "ACTION_DIM",
    "AGGRESSIVE_ACTIONS",
    "ASSET_TYPES",
    "FEATURE_NAMES",
    "FEATURE_SCHEMA_VERSION",
    "STATE_DIM",
    "AdaptiveRLPolicy",
    "DeceptionAction",
    "DeceptionPolicy",
    "ExecutionMode",
    "GuardrailConfig",
    "GuardrailResult",
    "PolicyDecision",
    "RandomPolicy",
    "RewardBreakdown",
    "RuleBaselinePolicy",
    "SessionState",
    "apply_guardrails",
    "build_directive_payload",
    "build_session_state",
    "compute_reward",
    "is_automated_scanner",
    "is_human_interactive",
    "load_policy_artifact",
    "normalize_asset_type",
]
