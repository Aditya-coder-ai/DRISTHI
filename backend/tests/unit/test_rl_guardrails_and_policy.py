"""Unit tests for RL guardrails, RuleBaselinePolicy, and LinUCB AdaptiveRLPolicy."""

import numpy as np
import pytest

from rl_engine.guardrails import apply_guardrails
from rl_engine.policies import AdaptiveRLPolicy, RuleBaselinePolicy, load_policy_artifact
from rl_engine.schemas import (
    DeceptionAction,
    ExecutionMode,
    GuardrailConfig,
    PolicyDecision,
    SessionState,
)


def _make_decision(action: DeceptionAction) -> PolicyDecision:
    return PolicyDecision(
        action=action,
        action_scores={a.name: (1.0 if a == action else 0.0) for a in DeceptionAction},
        confidence=0.85,
        policy_version="test-v1",
        policy_type="linucb",
        reasoning=f"Recommended {action.name}",
    )


def test_shadow_and_disabled_modes_never_execute_active_interventions():
    state = SessionState(asset_type="ssh", session_duration_sec=35.0, event_count=4, command_rate=4.0)
    cfg = GuardrailConfig()
    decision = _make_decision(DeceptionAction.INJECT_LURE_FILE)

    shadow_res = apply_guardrails(decision, ExecutionMode.SHADOW, state, cfg)
    assert shadow_res.recommended_action == DeceptionAction.INJECT_LURE_FILE
    assert shadow_res.executed_action == DeceptionAction.OBSERVE_PASSIVE
    assert shadow_res.guardrail_override is True
    assert shadow_res.guardrail_reason == "shadow_mode_observe_only"
    assert shadow_res.directive_payload["intervention"] is False

    disabled_res = apply_guardrails(decision, ExecutionMode.DISABLED, state, cfg)
    assert disabled_res.executed_action == DeceptionAction.OBSERVE_PASSIVE
    assert disabled_res.guardrail_override is True
    assert disabled_res.guardrail_reason == "execution_mode_disabled"


def test_active_mode_rate_limits_and_tarpit_bounds():
    state = SessionState(asset_type="ssh", session_duration_sec=40.0, event_count=6, command_rate=12.0, current_risk_score=70.0)
    cfg = GuardrailConfig(max_lures_per_session=2, max_depth_increases_per_session=1, max_cross_service_baits_per_session=1)

    # First two lure drops allowed
    r1 = apply_guardrails(
        _make_decision(DeceptionAction.INJECT_LURE_FILE),
        ExecutionMode.ACTIVE,
        state,
        cfg,
        session_action_counts={int(DeceptionAction.INJECT_LURE_FILE): 0},
    )
    assert r1.executed_action == DeceptionAction.INJECT_LURE_FILE
    assert r1.guardrail_override is False
    assert r1.directive_payload["non_destructive"] is True

    # Third lure blocked
    r3 = apply_guardrails(
        _make_decision(DeceptionAction.INJECT_LURE_FILE),
        ExecutionMode.ACTIVE,
        state,
        cfg,
        session_action_counts={int(DeceptionAction.INJECT_LURE_FILE): 2},
    )
    assert r3.executed_action == DeceptionAction.OBSERVE_PASSIVE
    assert r3.guardrail_override is True
    assert "max_lures_per_session_reached" in (r3.guardrail_reason or "")

    # Depth increase cap enforced
    rd = apply_guardrails(
        _make_decision(DeceptionAction.INCREASE_DECEPTION_DEPTH),
        ExecutionMode.ACTIVE,
        state,
        cfg,
        session_action_counts={int(DeceptionAction.INCREASE_DECEPTION_DEPTH): 1},
    )
    assert rd.executed_action == DeceptionAction.OBSERVE_PASSIVE
    assert rd.guardrail_override is True

    # Cross-service bait blocked if no distinct target asset exists
    rb = apply_guardrails(
        _make_decision(DeceptionAction.SURFACE_CROSS_SERVICE_BAIT),
        ExecutionMode.ACTIVE,
        state,
        cfg,
        session_action_counts={},
        has_distinct_target_asset=False,
    )
    assert rb.executed_action == DeceptionAction.OBSERVE_PASSIVE
    assert rb.guardrail_reason == "no_distinct_target_asset_available"

    # Light tarpit latency strictly bounded in [300, 800]
    rt = apply_guardrails(
        _make_decision(DeceptionAction.APPLY_LIGHT_TARPIT),
        ExecutionMode.ACTIVE,
        state,
        cfg,
    )
    assert rt.executed_action == DeceptionAction.APPLY_LIGHT_TARPIT
    assert 300 <= rt.directive_payload["latency_ms"] <= 800


def test_rule_baseline_policy_heuristics():
    policy = RuleBaselinePolicy()

    scanner = SessionState(
        asset_type="ssh", session_duration_sec=10.0, event_count=15, command_rate=40.0, auth_failure_ratio=0.95
    )
    assert policy.select_action(scanner).action == DeceptionAction.APPLY_LIGHT_TARPIT

    low_scanner = SessionState(
        asset_type="web", session_duration_sec=6.0, event_count=4, command_rate=30.0, auth_failure_ratio=0.5
    )
    assert policy.select_action(low_scanner).action == DeceptionAction.OBSERVE_PASSIVE

    human = SessionState(
        asset_type="ssh", session_duration_sec=35.0, event_count=4, command_rate=4.0, auth_failure_ratio=0.1, unique_mitre_techniques_count=1
    )
    assert policy.select_action(human).action == DeceptionAction.INJECT_LURE_FILE

    htk_human = human.model_copy(update={"honeytoken_accessed": True})
    assert policy.select_action(htk_human).action == DeceptionAction.SURFACE_CROSS_SERVICE_BAIT

    pivoted = htk_human.model_copy(update={"cross_service_pivot_detected": True, "current_risk_score": 95.0})
    assert policy.select_action(pivoted).action == DeceptionAction.ESCALATE_CONTAINMENT


def test_linucb_learning_clone_isolation_and_artifact_roundtrip(tmp_path):
    policy = AdaptiveRLPolicy(alpha=0.35, lambda_reg=1.0, policy_version="linucb-test")
    state = SessionState(asset_type="ftp", session_duration_sec=25.0, event_count=4, command_rate=4.0, unique_mitre_techniques_count=2)

    # Cold-start tie breaks safely to OBSERVE_PASSIVE
    assert policy.select_action(state, explore=False).action == DeceptionAction.OBSERVE_PASSIVE

    # Teach positive reward for INCREASE_DECEPTION_DEPTH in this context
    for _ in range(12):
        policy.update(state, DeceptionAction.INCREASE_DECEPTION_DEPTH, 6.0)
        policy.update(state, DeceptionAction.INJECT_LURE_FILE, -3.0)

    decision = policy.select_action(state, explore=False)
    assert decision.action == DeceptionAction.INCREASE_DECEPTION_DEPTH
    assert 0.0 <= decision.confidence <= 1.0

    # Clone isolation: mutating clone must NOT change original
    cloned = policy.clone()
    cloned.update(state, DeceptionAction.OBSERVE_PASSIVE, 100.0)
    assert policy.total_updates != cloned.total_updates

    # JSON & NPZ roundtrip
    json_path = policy.save_json(tmp_path / "policy.json")
    npz_path = policy.save_npz(tmp_path / "policy.npz")

    loaded_json = load_policy_artifact(json_path)
    loaded_npz = load_policy_artifact(npz_path)
    assert np.allclose(loaded_json.A, policy.A)
    assert np.allclose(loaded_json.b, policy.b)
    assert np.allclose(loaded_npz.A, policy.A)
    assert np.allclose(loaded_npz.b, policy.b)

    with pytest.raises(ValueError, match="Incompatible artifact dimensions"):
        AdaptiveRLPolicy.from_state_dict({"state_dim": 99, "action_dim": 6, "A": [], "b": []})


def test_linucb_train_eval_serving_alpha_separation(tmp_path):
    policy = AdaptiveRLPolicy(
        alpha=0.35,
        train_alpha=4.0,
        eval_alpha=0.0,
        lambda_reg=1.0,
        policy_version="linucb-alpha-test",
    )
    state = SessionState(asset_type="ssh", session_duration_sec=30.0, event_count=3, command_rate=3.0)

    # Pure exploitation when explore=False or alpha_override=0.0
    exploit_dec = policy.select_action(state, explore=True, alpha_override=0.0)
    assert "effective_alpha=0.00" in exploit_dec.reasoning
    assert "greedy exploitation" in exploit_dec.reasoning

    # Exploration uses serving alpha=0.35 (never train_alpha=4.0)
    explore_dec = policy.select_action(state, explore=True)
    assert "effective_alpha=0.35" in explore_dec.reasoning

    # Metadata survives clone, JSON, and pickle-free NPZ roundtrips
    cloned = policy.clone()
    assert cloned.alpha == 0.35 and cloned.train_alpha == 4.0 and cloned.eval_alpha == 0.0
    loaded_json = load_policy_artifact(policy.save_json(tmp_path / "sep.json"))
    loaded_npz = load_policy_artifact(policy.save_npz(tmp_path / "sep.npz"))
    for loaded in (loaded_json, loaded_npz):
        assert loaded.alpha == 0.35
        assert loaded.train_alpha == 4.0
        assert loaded.eval_alpha == 0.0
