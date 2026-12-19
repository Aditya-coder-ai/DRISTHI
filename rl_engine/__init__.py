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
    apply_event_mitre_mappings,
    is_automated_scanner,
    is_human_interactive,
    normalize_asset_type,
    build_session_state,
)
from rl_engine.attack_features import (
    ATTACK_FEATURE_SCHEMA_VERSION,
    FEATURE_NAMES_V2,
    STATE_DIM_V2,
    SUPPORTED_TACTICS,
    SUPPORTED_TECHNIQUES,
    UNKNOWN_TECHNIQUE_BUCKETS,
    build_attack_feature_vector,
    extract_mitre_stats_from_mappings,
    parse_tactics,
    unknown_technique_bucket,
)
from rl_engine.eligibility import compute_eligible_actions
from rl_engine.reward import compute_reward
from rl_engine.guardrails import apply_guardrails, build_directive_payload
from rl_engine.policies import (
    AdaptiveRLPolicy,
    DeceptionPolicy,
    RandomPolicy,
    RuleBaselinePolicy,
    load_policy_artifact,
)
from rl_engine.policies_v2 import AdaptiveRLPolicyV2, load_policy_v2_artifact

__all__ = [
    "ACTION_DIM",
    "AGGRESSIVE_ACTIONS",
    "ASSET_TYPES",
    "ATTACK_FEATURE_SCHEMA_VERSION",
    "FEATURE_NAMES",
    "FEATURE_NAMES_V2",
    "FEATURE_SCHEMA_VERSION",
    "STATE_DIM",
    "STATE_DIM_V2",
    "SUPPORTED_TACTICS",
    "SUPPORTED_TECHNIQUES",
    "UNKNOWN_TECHNIQUE_BUCKETS",
    "AdaptiveRLPolicy",
    "AdaptiveRLPolicyV2",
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
    "apply_event_mitre_mappings",
    "apply_guardrails",
    "build_attack_feature_vector",
    "build_directive_payload",
    "build_session_state",
    "compute_eligible_actions",
    "compute_reward",
    "extract_mitre_stats_from_mappings",
    "is_automated_scanner",
    "is_human_interactive",
    "load_policy_artifact",
    "load_policy_v2_artifact",
    "normalize_asset_type",
    "parse_tactics",
    "unknown_technique_bucket",
]
