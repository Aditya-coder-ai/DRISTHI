"""Unit tests for ATT&CK-aware SessionState, schema v2.0 features, eligibility, and LinUCB v2."""

from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import subprocess
import sys

import numpy as np
import pytest

from rl_engine.attack_features import (
    ATTACK_FEATURE_SCHEMA_VERSION,
    FEATURE_NAMES_V2,
    STATE_DIM_V2,
    SUPPORTED_TACTICS,
    SUPPORTED_TECHNIQUES,
    UNKNOWN_TECHNIQUE_BUCKETS,
    parse_tactics,
    unknown_technique_bucket,
)
from rl_engine.eligibility import compute_eligible_actions
from rl_engine.features import apply_event_mitre_mappings, build_session_state
from rl_engine.policies import AdaptiveRLPolicy
from rl_engine.policies_v2 import AdaptiveRLPolicyV2, load_policy_v2_artifact
from rl_engine.schemas import STATE_DIM, DeceptionAction, GuardrailConfig, SessionState


def test_parse_tactics_handles_multi_tactic_strings_and_deduplicates():
    assert parse_tactics("Initial Access / Defense Evasion") == ["Initial Access", "Defense Evasion"]
    assert parse_tactics("Initial Access / Defense Evasion / Lateral Movement") == [
        "Initial Access",
        "Defense Evasion",
        "Lateral Movement",
    ]
    assert parse_tactics("credential access, Credential Access; discovery") == [
        "Credential Access",
        "Discovery",
    ]
    assert parse_tactics(None) == []
    assert parse_tactics("") == []


def test_session_state_incremental_updates_and_recent_window():
    state = SessionState(asset_type="ssh", session_duration_sec=25.0, event_count=2, command_rate=4.0)

    # Event 1: T1078 with multi-tactic string + T1021.004
    state = apply_event_mitre_mappings(
        state,
        [
            ("T1078", "Initial Access / Defense Evasion"),
            ("T1021.004", "Lateral Movement"),
        ],
    )
    assert state.observed_techniques == ["T1078", "T1021.004"]
    assert state.observed_tactics == ["Initial Access", "Defense Evasion", "Lateral Movement"]
    assert state.technique_counts == {"T1078": 1, "T1021.004": 1}
    assert state.tactic_counts == {"Initial Access": 1, "Defense Evasion": 1, "Lateral Movement": 1}

    # Event 2..6: push beyond recent_window=5 and repeat T1078 with 3 tactics
    state = apply_event_mitre_mappings(
        state,
        [
            ("T1082", "Discovery"),
            ("T1083", "Discovery"),
            ("T1552.001", "Credential Access"),
            ("T1552", "Credential Access"),
            ("T1078", "Initial Access / Defense Evasion / Lateral Movement"),
            ("T1021", "Lateral Movement"),
        ],
    )
    assert state.technique_counts["T1078"] == 2
    assert state.tactic_counts["Lateral Movement"] == 3
    assert state.tactic_counts["Discovery"] == 2
    assert len(state.recent_techniques) == 5
    assert state.recent_techniques[-2:] == ["T1078", "T1021"]
    assert "Lateral Movement" in state.recent_tactics

    # Persistence and reconstruction via snapshot roundtrip
    snap = state.to_snapshot()
    snap.pop("previous_action", None)
    rebuilt = SessionState(**snap)
    assert rebuilt.observed_techniques == state.observed_techniques
    assert rebuilt.observed_tactics == state.observed_tactics
    assert rebuilt.technique_counts == state.technique_counts
    assert rebuilt.tactic_counts == state.tactic_counts
    assert rebuilt.recent_techniques == state.recent_techniques
    assert rebuilt.recent_tactics == state.recent_tactics
    assert np.allclose(rebuilt.to_vector_v2(), state.to_vector_v2())


def test_v2_feature_vector_dimensions_ordering_and_v1_compatibility():
    now = datetime.now(timezone.utc)
    state = build_session_state(
        primary_service="ssh",
        first_seen=now - timedelta(seconds=60),
        last_seen=now,
        events=[{"event_type": "command_execution", "status": "executed", "source_service": "ssh"}],
        mitre_mappings=[
            ("T1078", "Initial Access / Defense Evasion / Lateral Movement"),
            ("T1552.001", "Credential Access"),
            ("T1552", "Credential Access"),
            ("T1021", "Lateral Movement"),
            ("T9999.001", "Discovery"),  # unseen technique -> reserved blake2b bucket
        ],
    )

    v1 = state.to_vector()
    v2 = state.to_vector_v2()
    assert v1.shape == (STATE_DIM,)
    assert v2.shape == (STATE_DIM_V2,)
    assert len(FEATURE_NAMES_V2) == STATE_DIM_V2
    assert np.allclose(v2[:STATE_DIM], v1)
    assert np.all(np.isfinite(v2))
    assert np.all((v2 >= 0.0) & (v2 <= 1.0))

    # Tactic binary flags
    tac_offset = STATE_DIM
    for idx, tac in enumerate(SUPPORTED_TACTICS):
        expected = 1.0 if tac in {"Credential Access", "Defense Evasion", "Discovery", "Initial Access", "Lateral Movement"} else 0.0
        assert v2[tac_offset + idx] == expected

    # Technique binary flags for T1078, T1552, T1552.001, T1021
    tech_offset = tac_offset + len(SUPPORTED_TACTICS)
    for tid in ("T1078", "T1552", "T1552.001", "T1021"):
        assert v2[tech_offset + SUPPORTED_TECHNIQUES.index(tid)] == 1.0
    assert v2[tech_offset + SUPPORTED_TECHNIQUES.index("T1048")] == 0.0

    # Unknown technique landed in its deterministic blake2b bucket
    unk_offset = tech_offset + len(SUPPORTED_TECHNIQUES)
    bucket = unknown_technique_bucket("T9999.001")
    assert 0 <= bucket < UNKNOWN_TECHNIQUE_BUCKETS
    assert v2[unk_offset + bucket] > 0.0

    # Determinism across processes with different PYTHONHASHSEED (proves built-in hash() is NOT used)
    code = "from rl_engine.attack_features import unknown_technique_bucket; print(unknown_technique_bucket('T9999.001'))"
    r1 = subprocess.run(
        [sys.executable, "-c", code],
        env={**os.environ, "PYTHONHASHSEED": "1"},
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    r2 = subprocess.run(
        [sys.executable, "-c", code],
        env={**os.environ, "PYTHONHASHSEED": "9999"},
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    assert r1 == r2 == str(bucket)


def test_missing_mitre_mappings_produce_safe_zero_attack_features():
    now = datetime.now(timezone.utc)
    state = build_session_state(
        primary_service="ftp",
        first_seen=now,
        last_seen=now,
        events=[{"event_type": "session_connect", "status": "success", "source_service": "ftp"}],
        mitre_mappings=[],
    )
    assert state.observed_techniques == []
    assert state.observed_tactics == []
    assert state.technique_counts == {}
    assert state.tactic_counts == {}
    v2 = state.to_vector_v2()
    assert v2.shape == (STATE_DIM_V2,)
    assert np.all(np.isfinite(v2))
    assert np.all(v2[STATE_DIM:] == 0.0)


def test_action_eligibility_restrictions_and_non_1_to_1_tactics():
    cfg = GuardrailConfig(max_lures_per_session=2, max_depth_increases_per_session=1, max_cross_service_baits_per_session=1)
    state = apply_event_mitre_mappings(
        SessionState(asset_type="ssh", current_risk_score=45.0),
        [("T1078", "Initial Access / Defense Evasion"), ("T1552.001", "Credential Access")],
    )

    # Multiple actions remain eligible (not 1-to-1 tactic mapping), while unauthorized containment is blocked
    eligible, reasons = compute_eligible_actions(
        state,
        cfg,
        session_action_counts={int(DeceptionAction.INJECT_LURE_FILE): 2, int(DeceptionAction.INCREASE_DECEPTION_DEPTH): 1},
        has_distinct_target_asset=False,
        allow_autonomous_containment=False,
    )
    assert DeceptionAction.OBSERVE_PASSIVE in eligible
    assert DeceptionAction.APPLY_LIGHT_TARPIT in eligible
    assert DeceptionAction.INJECT_LURE_FILE not in eligible
    assert DeceptionAction.INCREASE_DECEPTION_DEPTH not in eligible
    assert DeceptionAction.SURFACE_CROSS_SERVICE_BAIT not in eligible
    assert DeceptionAction.ESCALATE_CONTAINMENT not in eligible
    assert "autonomous_containment_not_authorized" == reasons["ESCALATE_CONTAINMENT"]

    # Even with authorization, low-risk/non-escalation tactic cannot trigger containment
    _, reasons_low = compute_eligible_actions(state, cfg, allow_autonomous_containment=True)
    assert DeceptionAction.ESCALATE_CONTAINMENT.name in reasons_low

    # With authorization + Lateral Movement tactic (T1021), containment becomes eligible
    lm_state = apply_event_mitre_mappings(state, [("T1021", "Lateral Movement")])
    elig_lm, _ = compute_eligible_actions(lm_state, cfg, allow_autonomous_containment=True)
    assert DeceptionAction.ESCALATE_CONTAINMENT in elig_lm


def test_linucb_v2_learning_eligibility_mask_and_v1_weight_rejection(tmp_path):
    policy = AdaptiveRLPolicyV2(alpha=0.35, train_alpha=4.0, eval_alpha=0.0, policy_version="linucb-v2-test")
    state = apply_event_mitre_mappings(
        SessionState(asset_type="ssh", session_duration_sec=40.0, event_count=4, command_rate=4.0),
        [("T1078", "Initial Access / Defense Evasion / Lateral Movement"), ("T1552.001", "Credential Access")],
    )

    # Teach huge reward for INJECT_LURE_FILE, moderate reward for INCREASE_DECEPTION_DEPTH
    for _ in range(10):
        policy.update(state, DeceptionAction.INJECT_LURE_FILE, 12.0)
        policy.update(state, DeceptionAction.INCREASE_DECEPTION_DEPTH, 5.0)

    assert policy.select_action(state).action == DeceptionAction.INJECT_LURE_FILE

    # Restrict INJECT_LURE_FILE -> v2 MUST pick INCREASE_DECEPTION_DEPTH (never the ineligible action)
    dec_masked = policy.select_action(
        state,
        eligible_actions=[DeceptionAction.OBSERVE_PASSIVE, DeceptionAction.INCREASE_DECEPTION_DEPTH],
    )
    assert dec_masked.action == DeceptionAction.INCREASE_DECEPTION_DEPTH
    assert "INJECT_LURE_FILE" not in dec_masked.action_scores

    # Save/load roundtrip (JSON & pickle-free NPZ)
    loaded_json = load_policy_v2_artifact(policy.save_json(tmp_path / "v2.json"))
    loaded_npz = load_policy_v2_artifact(policy.save_npz(tmp_path / "v2.npz"))
    assert np.allclose(loaded_json.A, policy.A)
    assert np.allclose(loaded_npz.A, policy.A)
    assert loaded_npz.feature_schema_version == ATTACK_FEATURE_SCHEMA_VERSION

    # Strict cross-version rejection: v1 weights MUST NOT load into v2 and vice versa
    v1_policy = AdaptiveRLPolicy(policy_version="linucb-v1-test")
    with pytest.raises(ValueError, match="Incompatible"):
        AdaptiveRLPolicyV2.from_state_dict(v1_policy.to_state_dict())
    with pytest.raises(ValueError, match="Incompatible"):
        AdaptiveRLPolicy.from_state_dict(policy.to_state_dict())


def test_linucb_v1_optional_eligibility_masking_and_default_unchanged():
    policy = AdaptiveRLPolicy(alpha=0.35, train_alpha=4.0, eval_alpha=0.0, policy_version="linucb-v1-mask-test")
    state = SessionState(asset_type="ssh", session_duration_sec=40.0, event_count=4, command_rate=4.0)

    for _ in range(10):
        policy.update(state, DeceptionAction.INJECT_LURE_FILE, 12.0)
        policy.update(state, DeceptionAction.INCREASE_DECEPTION_DEPTH, 5.0)

    # Default unmasked behavior (eligible_actions=None) scores all 6 arms and picks best overall
    dec_default = policy.select_action(state)
    assert dec_default.action == DeceptionAction.INJECT_LURE_FILE
    assert len(dec_default.action_scores) == len(DeceptionAction)
    assert "eligible=" not in dec_default.reasoning

    # Masked selection restricts argmax and action_scores strictly to eligible actions
    dec_masked = policy.select_action(
        state,
        eligible_actions=[DeceptionAction.OBSERVE_PASSIVE, DeceptionAction.INCREASE_DECEPTION_DEPTH],
    )
    assert dec_masked.action == DeceptionAction.INCREASE_DECEPTION_DEPTH
    assert set(dec_masked.action_scores.keys()) == {"OBSERVE_PASSIVE", "INCREASE_DECEPTION_DEPTH"}
    assert "eligible=2/6" in dec_masked.reasoning

    # Empty eligible_actions safely falls back to OBSERVE_PASSIVE
    dec_empty = policy.select_action(state, eligible_actions=[])
    assert dec_empty.action == DeceptionAction.OBSERVE_PASSIVE


def test_ablation_metrics_artifact_and_pickle_free_npz():
    artifacts_dir = Path("rl_engine/artifacts")
    metrics_path = artifacts_dir / "linucb_v2_metrics.json"
    npz_path = artifacts_dir / "linucb_v2.npz"
    assert metrics_path.exists()
    assert npz_path.exists()

    report = json.loads(metrics_path.read_text(encoding="utf-8"))
    benchmarks = report["benchmarks"]
    for key in (
        "random",
        "rule_baseline",
        "linucb_v1_unmasked",
        "linucb_v1_masked",
        "linucb_v2_unmasked",
        "linucb_v2_masked",
    ):
        assert key in benchmarks
    assert benchmarks["linucb_v1_masked"]["enforce_eligibility"] is True
    assert benchmarks["linucb_v1_masked"]["ineligible_actions_selected"] == 0
    assert benchmarks["linucb_v2_masked"]["enforce_eligibility"] is True
    assert benchmarks["linucb_v2_masked"]["ineligible_actions_selected"] == 0

    ablation = report["ablation_summary"]
    for delta_key in ("masking_only_delta", "attack_features_only_delta", "combined_delta"):
        assert delta_key in ablation
        assert "mean_episode_reward" in ablation[delta_key]
        assert "per_persona_reward" in ablation[delta_key]

    with np.load(npz_path, allow_pickle=False) as npz_data:
        assert "A" in npz_data and "b" in npz_data and "metadata_json" in npz_data
