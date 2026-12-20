#!/usr/bin/env python3
"""Offline training and controlled 6-way ablation CLI for DRISHTI LinUCB v2 (ATT&CK-aware).

Evaluates random, rule_baseline, linucb_v1_unmasked, linucb_v1_masked,
linucb_v2_unmasked, and linucb_v2_masked under identical training/eval seeds so
masking uplift and pure ATT&CK-feature uplift are cleanly decomposed.

Writes separate versioned artifacts (linucb_v2.json, linucb_v2.npz, linucb_v2_metrics.json)
and NEVER modifies or overwrites existing linucb_v1.* artifacts.
"""

from __future__ import annotations

import argparse
from collections import defaultdict
from datetime import datetime, timezone
import json
from pathlib import Path
import sys
from typing import Any, Dict, List

import numpy as np

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from rl_engine.attack_features import ATTACK_FEATURE_SCHEMA_VERSION, STATE_DIM_V2
from rl_engine.eligibility import compute_eligible_actions
from rl_engine.policies import (
    DEFAULT_SERVING_ALPHA,
    AdaptiveRLPolicy,
    DeceptionPolicy,
    RandomPolicy,
    RuleBaselinePolicy,
)
from rl_engine.policies_v2 import AdaptiveRLPolicyV2
from rl_engine.schemas import STATE_DIM, GuardrailConfig
from rl_engine.simulator import AttackerPersona, DrishtiDeceptionEnv

HUMAN_PERSONAS = {AttackerPersona.OPPORTUNISTIC_HUMAN.value, AttackerPersona.CAUTIOUS_APT.value}

ABLATION_ORDER = (
    "random",
    "rule_baseline",
    "linucb_v1_unmasked",
    "linucb_v1_masked",
    "linucb_v2_unmasked",
    "linucb_v2_masked",
)


def _compute_delta(after: Dict[str, Any], before: Dict[str, Any]) -> Dict[str, Any]:
    """Computes rounded metric deltas (after - before) including per-persona reward."""
    per_persona_reward: Dict[str, float] = {}
    after_pp = after.get("per_persona", {})
    before_pp = before.get("per_persona", {})
    for persona in sorted(set(after_pp.keys()) | set(before_pp.keys())):
        a_r = float(after_pp.get(persona, {}).get("mean_reward", 0.0))
        b_r = float(before_pp.get(persona, {}).get("mean_reward", 0.0))
        per_persona_reward[persona] = round(a_r - b_r, 4)

    return {
        "mean_episode_reward": round(float(after["mean_episode_reward"]) - float(before["mean_episode_reward"]), 4),
        "avg_human_dwell_sec": round(float(after["avg_human_dwell_sec"]) - float(before["avg_human_dwell_sec"]), 2),
        "avg_unique_ttps": round(float(after["avg_unique_ttps"]) - float(before["avg_unique_ttps"]), 3),
        "premature_disconnect_rate": round(
            float(after["premature_disconnect_rate"]) - float(before["premature_disconnect_rate"]),
            4,
        ),
        "honeytoken_capture_rate": round(
            float(after["honeytoken_capture_rate"]) - float(before["honeytoken_capture_rate"]),
            4,
        ),
        "pivot_capture_rate": round(
            float(after["pivot_capture_rate"]) - float(before["pivot_capture_rate"]),
            4,
        ),
        "ineligible_actions_selected": int(after["ineligible_actions_selected"]) - int(before["ineligible_actions_selected"]),
        "per_persona_reward": per_persona_reward,
    }


def _train_bandit(
    policy: AdaptiveRLPolicy | AdaptiveRLPolicyV2,
    *,
    episodes: int,
    seed: int,
    train_alpha: float,
    use_eligibility: bool,
) -> None:
    """Trains a LinUCB v1 or v2 policy in-memory on deterministic simulator rollouts."""
    env = DrishtiDeceptionEnv(seed=seed)
    guardrail_cfg = GuardrailConfig()
    for ep in range(episodes):
        env.reset(seed=seed + ep)
        done = False
        session_counts: Dict[int, int] = defaultdict(int)
        while not done:
            state_before = env.current_state.model_copy()
            eligible = None
            if use_eligibility:
                eligible, _ = compute_eligible_actions(
                    state_before,
                    guardrail_cfg,
                    session_counts,
                    has_distinct_target_asset=True,
                    allow_autonomous_containment=True,
                )
            decision = policy.select_action(
                state_before,
                explore=True,
                alpha_override=train_alpha,
                eligible_actions=eligible,
            )
            session_counts[int(decision.action)] += 1
            _, reward, terminated, truncated, _ = env.step(int(decision.action))
            policy.update(state_before, decision.action, reward)
            done = bool(terminated or truncated)


def evaluate_policy_detailed(
    policy: DeceptionPolicy,
    *,
    episodes: int,
    seed: int,
    eval_alpha: float = 0.0,
    enforce_eligibility: bool = False,
) -> Dict[str, Any]:
    env = DrishtiDeceptionEnv(seed=seed)
    guardrail_cfg = GuardrailConfig()

    rewards: List[float] = []
    human_dwells: List[float] = []
    all_ttps: List[int] = []
    abrupt_disconnects = 0
    honeytoken_hits = 0
    pivot_hits = 0
    ineligible_selected = 0
    action_by_tactic: Dict[str, Dict[str, int]] = defaultdict(lambda: defaultdict(int))
    per_persona: Dict[str, Dict[str, List[float]]] = {
        p.value: {"rewards": [], "dwell": [], "ttps": [], "disconnects": []} for p in AttackerPersona
    }

    for ep in range(episodes):
        _, info = env.reset(seed=seed + ep)
        persona = str(info["persona"])
        ep_reward = 0.0
        done = False
        last_info = info
        session_counts: Dict[int, int] = defaultdict(int)

        while not done:
            cur_state = env.current_state
            eligible, _ = compute_eligible_actions(
                cur_state,
                guardrail_cfg,
                session_counts,
                has_distinct_target_asset=True,
                allow_autonomous_containment=True,
            )
            if isinstance(policy, AdaptiveRLPolicyV2):
                decision = policy.select_action(
                    cur_state,
                    explore=(eval_alpha > 0.0),
                    alpha_override=eval_alpha,
                    eligible_actions=(eligible if enforce_eligibility else None),
                )
            elif isinstance(policy, AdaptiveRLPolicy):
                decision = policy.select_action(
                    cur_state,
                    explore=(eval_alpha > 0.0),
                    alpha_override=eval_alpha,
                    eligible_actions=(eligible if enforce_eligibility else None),
                )
            else:
                decision = policy.select_action(cur_state, explore=False)

            if decision.action not in eligible:
                ineligible_selected += 1

            tactics = cur_state.recent_tactics or cur_state.observed_tactics or ["(none)"]
            for t in tactics:
                action_by_tactic[t][decision.action.name] += 1

            session_counts[int(decision.action)] += 1
            _, reward, terminated, truncated, last_info = env.step(int(decision.action))
            ep_reward += float(reward)
            done = bool(terminated or truncated)

        snap = last_info["state_snapshot"]
        dwell = float(snap["session_duration_sec"])
        ttps = int(snap["unique_mitre_techniques_count"])
        abrupt = bool(last_info["abrupt_disconnect"])

        rewards.append(ep_reward)
        all_ttps.append(ttps)
        if persona in HUMAN_PERSONAS:
            human_dwells.append(dwell)
        if abrupt:
            abrupt_disconnects += 1
        if snap["honeytoken_accessed"]:
            honeytoken_hits += 1
        if snap["cross_service_pivot_detected"]:
            pivot_hits += 1

        bucket = per_persona[persona]
        bucket["rewards"].append(ep_reward)
        bucket["dwell"].append(dwell)
        bucket["ttps"].append(float(ttps))
        bucket["disconnects"].append(1.0 if abrupt else 0.0)

    feature_dim = STATE_DIM_V2 if isinstance(policy, AdaptiveRLPolicyV2) else STATE_DIM
    return {
        "policy_type": policy.policy_type,
        "policy_version": policy.policy_version,
        "feature_dim": feature_dim,
        "enforce_eligibility": bool(enforce_eligibility),
        "episodes": episodes,
        "mean_episode_reward": round(float(np.mean(rewards)), 4) if rewards else 0.0,
        "std_episode_reward": round(float(np.std(rewards)), 4) if rewards else 0.0,
        "avg_human_dwell_sec": round(float(np.mean(human_dwells)), 2) if human_dwells else 0.0,
        "avg_unique_ttps": round(float(np.mean(all_ttps)), 3) if all_ttps else 0.0,
        "premature_disconnect_rate": round(abrupt_disconnects / max(1, episodes), 4),
        "honeytoken_capture_rate": round(honeytoken_hits / max(1, episodes), 4),
        "pivot_capture_rate": round(pivot_hits / max(1, episodes), 4),
        "ineligible_actions_selected": int(ineligible_selected),
        "action_distribution_by_tactic": {k: dict(v) for k, v in sorted(action_by_tactic.items())},
        "per_persona": {
            p_name: {
                "episodes": len(vals["rewards"]),
                "mean_reward": round(float(np.mean(vals["rewards"])), 4) if vals["rewards"] else 0.0,
                "mean_dwell_sec": round(float(np.mean(vals["dwell"])), 2) if vals["dwell"] else 0.0,
                "mean_unique_ttps": round(float(np.mean(vals["ttps"])), 3) if vals["ttps"] else 0.0,
                "premature_disconnect_rate": round(float(np.mean(vals["disconnects"])), 4) if vals["disconnects"] else 0.0,
            }
            for p_name, vals in per_persona.items()
        },
    }


def train_linucb_v2(
    *,
    episodes: int = 1500,
    eval_episodes: int = 300,
    seed: int = 42,
    train_alpha: float = 4.0,
    eval_alpha: float = 0.0,
    serving_alpha: float = DEFAULT_SERVING_ALPHA,
    lambda_reg: float = 1.0,
    policy_version: str = "linucb-v2",
) -> tuple[AdaptiveRLPolicyV2, Dict[str, Any]]:
    # Train all four LinUCB arms in-memory under identical seed/episodes/hyperparameters
    # (never touches existing rl_engine/artifacts/linucb_v1.* files).
    v1_unmasked = AdaptiveRLPolicy(
        alpha=train_alpha,
        train_alpha=train_alpha,
        eval_alpha=eval_alpha,
        lambda_reg=lambda_reg,
        policy_version="linucb-v1-unmasked-ablation",
    )
    _train_bandit(v1_unmasked, episodes=episodes, seed=seed, train_alpha=train_alpha, use_eligibility=False)

    v1_masked = AdaptiveRLPolicy(
        alpha=train_alpha,
        train_alpha=train_alpha,
        eval_alpha=eval_alpha,
        lambda_reg=lambda_reg,
        policy_version="linucb-v1-masked-ablation",
    )
    _train_bandit(v1_masked, episodes=episodes, seed=seed, train_alpha=train_alpha, use_eligibility=True)

    v2_unmasked = AdaptiveRLPolicyV2(
        alpha=train_alpha,
        train_alpha=train_alpha,
        eval_alpha=eval_alpha,
        lambda_reg=lambda_reg,
        policy_version="linucb-v2-unmasked-ablation",
    )
    _train_bandit(v2_unmasked, episodes=episodes, seed=seed, train_alpha=train_alpha, use_eligibility=False)

    v2_masked = AdaptiveRLPolicyV2(
        alpha=train_alpha,
        train_alpha=train_alpha,
        eval_alpha=eval_alpha,
        lambda_reg=lambda_reg,
        policy_version=policy_version,
    )
    _train_bandit(v2_masked, episodes=episodes, seed=seed, train_alpha=train_alpha, use_eligibility=True)

    eval_seed = seed + 100_000
    benchmarks: Dict[str, Any] = {
        "random": evaluate_policy_detailed(
            RandomPolicy(seed=eval_seed),
            episodes=eval_episodes,
            seed=eval_seed,
            enforce_eligibility=False,
        ),
        "rule_baseline": evaluate_policy_detailed(
            RuleBaselinePolicy(),
            episodes=eval_episodes,
            seed=eval_seed,
            enforce_eligibility=False,
        ),
        "linucb_v1_unmasked": evaluate_policy_detailed(
            v1_unmasked,
            episodes=eval_episodes,
            seed=eval_seed,
            eval_alpha=eval_alpha,
            enforce_eligibility=False,
        ),
        "linucb_v1_masked": evaluate_policy_detailed(
            v1_masked,
            episodes=eval_episodes,
            seed=eval_seed,
            eval_alpha=eval_alpha,
            enforce_eligibility=True,
        ),
        "linucb_v2_unmasked": evaluate_policy_detailed(
            v2_unmasked,
            episodes=eval_episodes,
            seed=eval_seed,
            eval_alpha=eval_alpha,
            enforce_eligibility=False,
        ),
        "linucb_v2_masked": evaluate_policy_detailed(
            v2_masked,
            episodes=eval_episodes,
            seed=eval_seed,
            eval_alpha=eval_alpha,
            enforce_eligibility=True,
        ),
    }

    ablation_summary = {
        "masking_only_delta": _compute_delta(benchmarks["linucb_v1_masked"], benchmarks["linucb_v1_unmasked"]),
        "attack_features_only_delta": _compute_delta(benchmarks["linucb_v2_masked"], benchmarks["linucb_v1_masked"]),
        "combined_delta": _compute_delta(benchmarks["linucb_v2_masked"], benchmarks["linucb_v1_unmasked"]),
        "unmasked_attack_features_delta": _compute_delta(
            benchmarks["linucb_v2_unmasked"], benchmarks["linucb_v1_unmasked"]
        ),
    }

    v2_masked.alpha = float(max(0.0, serving_alpha))
    report = {
        "policy_version": policy_version,
        "algorithm": "Disjoint LinUCB v2 (ATT&CK-aware)",
        "feature_schema_version": ATTACK_FEATURE_SCHEMA_VERSION,
        "state_dim": STATE_DIM_V2,
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "seed": seed,
        "eval_seed": eval_seed,
        "train_episodes": episodes,
        "eval_episodes": eval_episodes,
        "train_alpha": train_alpha,
        "eval_alpha": eval_alpha,
        "serving_alpha": serving_alpha,
        "lambda_reg": lambda_reg,
        "total_updates": v2_masked.total_updates,
        "action_counts": [int(c) for c in v2_masked.action_counts.tolist()],
        "benchmarks": benchmarks,
        "ablation_summary": ablation_summary,
    }
    v2_masked.eval_metrics = report
    return v2_masked, report


def main() -> int:
    parser = argparse.ArgumentParser(description="Train and run 6-way ablation comparing DRISHTI LinUCB v1 vs v2.")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--episodes", type=int, default=1500)
    parser.add_argument("--eval-episodes", type=int, default=300)
    parser.add_argument("--train-alpha", type=float, default=4.0)
    parser.add_argument("--eval-alpha", type=float, default=0.0)
    parser.add_argument("--serving-alpha", type=float, default=DEFAULT_SERVING_ALPHA)
    parser.add_argument("--lambda-reg", type=float, default=1.0)
    parser.add_argument("--version", type=str, default="linucb-v2")
    parser.add_argument("--output-dir", type=str, default=str(PROJECT_ROOT / "rl_engine" / "artifacts"))
    args = parser.parse_args()

    policy, report = train_linucb_v2(
        episodes=args.episodes,
        eval_episodes=args.eval_episodes,
        seed=args.seed,
        train_alpha=args.train_alpha,
        eval_alpha=args.eval_alpha,
        serving_alpha=args.serving_alpha,
        lambda_reg=args.lambda_reg,
        policy_version=args.version,
    )

    out_dir = Path(args.output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    safe_name = args.version.replace("-", "_")
    json_path = policy.save_json(out_dir / f"{safe_name}.json")
    npz_path = policy.save_npz(out_dir / f"{safe_name}.npz")
    metrics_path = out_dir / f"{safe_name}_metrics.json"
    metrics_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    print("=== DRISHTI LinUCB v2 Controlled 6-Way Ablation Benchmark ===")
    print(
        f"Schema: {ATTACK_FEATURE_SCHEMA_VERSION} (dim={STATE_DIM_V2}) | "
        f"Train={args.episodes} (seed={args.seed}, alpha={args.train_alpha}) | "
        f"Eval={args.eval_episodes} (eval_seed={report['eval_seed']}, eval_alpha={args.eval_alpha})"
    )
    print(
        f"{'Variant':<22} {'Dim':>4} {'Mask':>5} {'Reward':>10} {'Dwell(s)':>10} "
        f"{'TTPs':>7} {'DiscRate':>10} {'HTCap':>7} {'PivCap':>7} {'Inelig':>7}"
    )
    print("-" * 98)
    for key in ABLATION_ORDER:
        m = report["benchmarks"][key]
        mask_lbl = "yes" if m["enforce_eligibility"] else "no"
        print(
            f"{key:<22} {m['feature_dim']:>4d} {mask_lbl:>5} "
            f"{m['mean_episode_reward']:>10.4f} {m['avg_human_dwell_sec']:>10.2f} "
            f"{m['avg_unique_ttps']:>7.3f} {m['premature_disconnect_rate']:>10.4f} "
            f"{m['honeytoken_capture_rate']:>7.4f} {m['pivot_capture_rate']:>7.4f} "
            f"{m['ineligible_actions_selected']:>7d}"
        )

    print("\n=== Ablation Decomposition (Deltas) ===")
    print(
        f"{'Delta':<32} {'Reward':>10} {'Dwell(s)':>10} {'TTPs':>8} "
        f"{'DiscRate':>10} {'HTCap':>8} {'PivCap':>8} {'Inelig':>7}"
    )
    print("-" * 100)
    for d_key in ("masking_only_delta", "attack_features_only_delta", "combined_delta"):
        d = report["ablation_summary"][d_key]
        print(
            f"{d_key:<32} {d['mean_episode_reward']:>+10.4f} {d['avg_human_dwell_sec']:>+10.2f} "
            f"{d['avg_unique_ttps']:>+8.3f} {d['premature_disconnect_rate']:>+10.4f} "
            f"{d['honeytoken_capture_rate']:>+8.4f} {d['pivot_capture_rate']:>+8.4f} "
            f"{d['ineligible_actions_selected']:>+7d}"
        )

    print("\nPer-persona reward deltas:")
    for d_key in ("masking_only_delta", "attack_features_only_delta", "combined_delta"):
        print(f"  {d_key}: {report['ablation_summary'][d_key]['per_persona_reward']}")

    print(f"\nSaved: {json_path}, {npz_path}, {metrics_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
