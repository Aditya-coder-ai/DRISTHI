#!/usr/bin/env python3
"""Offline training and benchmarking CLI for the DRISHTI Adaptive Deception Engine.

Trains a Disjoint LinUCB policy in DrishtiDeceptionEnv, benchmarks it against
RandomPolicy and RuleBaselinePolicy, and saves a versioned artifact + metrics report.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import sys
from typing import Any, Dict, List

import numpy as np

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from rl_engine.policies import (
    DEFAULT_SERVING_ALPHA,
    AdaptiveRLPolicy,
    DeceptionPolicy,
    RandomPolicy,
    RuleBaselinePolicy,
)
from rl_engine.simulator import AttackerPersona, DrishtiDeceptionEnv

HUMAN_PERSONAS = {AttackerPersona.OPPORTUNISTIC_HUMAN.value, AttackerPersona.CAUTIOUS_APT.value}


def evaluate_policy(
    policy: DeceptionPolicy,
    *,
    episodes: int,
    seed: int,
    explore: bool = False,
    eval_alpha: float = 0.0,
) -> Dict[str, Any]:
    """Evaluates a policy deterministically across seeded episodes in DrishtiDeceptionEnv."""
    env = DrishtiDeceptionEnv(seed=seed)

    rewards: List[float] = []
    human_dwells: List[float] = []
    all_ttps: List[int] = []
    abrupt_disconnects = 0
    honeytoken_hits = 0
    pivot_hits = 0
    per_persona: Dict[str, Dict[str, List[float]]] = {
        p.value: {"rewards": [], "dwell": [], "ttps": [], "disconnects": []} for p in AttackerPersona
    }

    for ep in range(episodes):
        obs, info = env.reset(seed=seed + ep)
        persona = str(info["persona"])
        ep_reward = 0.0
        done = False
        last_info = info

        while not done:
            if isinstance(policy, AdaptiveRLPolicy):
                decision = policy.select_action(
                    env.current_state,
                    explore=(explore or eval_alpha > 0.0),
                    alpha_override=eval_alpha,
                )
            else:
                decision = policy.select_action(env.current_state, explore=explore)
            obs, reward, terminated, truncated, last_info = env.step(int(decision.action))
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

    persona_summary = {
        p_name: {
            "episodes": len(vals["rewards"]),
            "mean_reward": round(float(np.mean(vals["rewards"])), 4) if vals["rewards"] else 0.0,
            "mean_dwell_sec": round(float(np.mean(vals["dwell"])), 2) if vals["dwell"] else 0.0,
            "mean_unique_ttps": round(float(np.mean(vals["ttps"])), 3) if vals["ttps"] else 0.0,
            "premature_disconnect_rate": round(float(np.mean(vals["disconnects"])), 4) if vals["disconnects"] else 0.0,
        }
        for p_name, vals in per_persona.items()
    }

    return {
        "policy_type": policy.policy_type,
        "policy_version": policy.policy_version,
        "episodes": episodes,
        "mean_episode_reward": round(float(np.mean(rewards)), 4) if rewards else 0.0,
        "std_episode_reward": round(float(np.std(rewards)), 4) if rewards else 0.0,
        "avg_human_dwell_sec": round(float(np.mean(human_dwells)), 2) if human_dwells else 0.0,
        "avg_unique_ttps": round(float(np.mean(all_ttps)), 3) if all_ttps else 0.0,
        "premature_disconnect_rate": round(abrupt_disconnects / max(1, episodes), 4),
        "honeytoken_capture_rate": round(honeytoken_hits / max(1, episodes), 4),
        "pivot_capture_rate": round(pivot_hits / max(1, episodes), 4),
        "per_persona": persona_summary,
    }


def train_linucb(
    *,
    episodes: int = 1500,
    eval_episodes: int = 300,
    seed: int = 42,
    alpha: float = 4.0,
    eval_alpha: float = 0.0,
    serving_alpha: float = DEFAULT_SERVING_ALPHA,
    lambda_reg: float = 1.0,
    policy_version: str = "linucb-v1",
) -> tuple[AdaptiveRLPolicy, Dict[str, Any]]:
    """Trains AdaptiveRLPolicy (LinUCB) and produces comparative benchmark metrics.

    Decouples high-exploration training alpha from held-out eval_alpha and live serving_alpha.
    """
    train_alpha = float(max(0.0, alpha))
    eval_alpha_val = float(max(0.0, eval_alpha))
    serving_alpha_val = float(max(0.0, serving_alpha))

    env = DrishtiDeceptionEnv(seed=seed)
    policy = AdaptiveRLPolicy(
        alpha=train_alpha,
        train_alpha=train_alpha,
        eval_alpha=eval_alpha_val,
        lambda_reg=lambda_reg,
        policy_version=policy_version,
    )

    for ep in range(episodes):
        env.reset(seed=seed + ep)
        done = False
        while not done:
            state_before = env.current_state.model_copy()
            decision = policy.select_action(state_before, explore=True, alpha_override=train_alpha)
            _, reward, terminated, truncated, _ = env.step(int(decision.action))
            policy.update(state_before, decision.action, reward)
            done = bool(terminated or truncated)

    # Use a distinct evaluation seed range and greedy/low-exploration eval_alpha
    eval_seed = seed + 100_000
    random_metrics = evaluate_policy(
        RandomPolicy(seed=eval_seed), episodes=eval_episodes, seed=eval_seed, explore=False
    )
    rule_metrics = evaluate_policy(
        RuleBaselinePolicy(), episodes=eval_episodes, seed=eval_seed, explore=False
    )
    rl_metrics = evaluate_policy(
        policy,
        episodes=eval_episodes,
        seed=eval_seed,
        explore=(eval_alpha_val > 0.0),
        eval_alpha=eval_alpha_val,
    )

    # Persist safe serving_alpha in the saved artifact so live serving never defaults to train_alpha
    policy.alpha = serving_alpha_val

    report = {
        "policy_version": policy_version,
        "algorithm": "Disjoint LinUCB",
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "seed": seed,
        "eval_seed": eval_seed,
        "train_episodes": episodes,
        "eval_episodes": eval_episodes,
        "train_alpha": train_alpha,
        "eval_alpha": eval_alpha_val,
        "serving_alpha": serving_alpha_val,
        "hyperparameters": {
            "train_alpha": train_alpha,
            "eval_alpha": eval_alpha_val,
            "serving_alpha": serving_alpha_val,
            "lambda_reg": lambda_reg,
        },
        "total_updates": policy.total_updates,
        "action_counts": [int(c) for c in policy.action_counts.tolist()],
        "benchmarks": {
            "random": random_metrics,
            "rule_baseline": rule_metrics,
            "linucb": rl_metrics,
        },
    }
    policy.eval_metrics = report
    return policy, report


def parse_args(argv: List[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Train and benchmark DRISHTI RL deception policy.")
    parser.add_argument("--seed", type=int, default=42, help="Reproducible random seed.")
    parser.add_argument("--episodes", type=int, default=1500, help="Number of training episodes.")
    parser.add_argument("--eval-episodes", type=int, default=300, help="Number of evaluation episodes.")
    parser.add_argument("--alpha", type=float, default=4.0, help="LinUCB training exploration coefficient (train_alpha).")
    parser.add_argument(
        "--eval-alpha",
        type=float,
        default=0.0,
        help="LinUCB exploration coefficient during held-out evaluation (0.0 = pure exploitation).",
    )
    parser.add_argument(
        "--serving-alpha",
        type=float,
        default=DEFAULT_SERVING_ALPHA,
        help="Safe low-exploration serving alpha written to the artifact.",
    )
    parser.add_argument("--lambda-reg", type=float, default=1.0, help="Ridge regularization parameter.")
    parser.add_argument("--version", type=str, default="linucb-v1", help="Policy artifact version tag.")
    parser.add_argument(
        "--output-dir",
        type=str,
        default=str(PROJECT_ROOT / "rl_engine" / "artifacts"),
        help="Directory to write versioned policy artifact and evaluation report.",
    )
    parser.add_argument(
        "--format",
        choices=("json", "npz", "both"),
        default="both",
        help="Artifact serialization format.",
    )
    return parser.parse_args(argv)


def main(argv: List[str] | None = None) -> int:
    args = parse_args(argv)
    policy, report = train_linucb(
        episodes=args.episodes,
        eval_episodes=args.eval_episodes,
        seed=args.seed,
        alpha=args.alpha,
        eval_alpha=args.eval_alpha,
        serving_alpha=args.serving_alpha,
        lambda_reg=args.lambda_reg,
        policy_version=args.version,
    )

    out_dir = Path(args.output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    safe_name = args.version.replace("-", "_")

    saved_paths: List[str] = []
    if args.format in ("json", "both"):
        saved_paths.append(str(policy.save_json(out_dir / f"{safe_name}.json")))
    if args.format in ("npz", "both"):
        saved_paths.append(str(policy.save_npz(out_dir / f"{safe_name}.npz")))

    metrics_path = out_dir / f"{safe_name}_metrics.json"
    metrics_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    saved_paths.append(str(metrics_path))

    print("=== DRISHTI RL Offline Training & Benchmark Report ===")
    print(f"Seed: {args.seed} | Train Episodes: {args.episodes} | Eval Episodes: {args.eval_episodes}")
    print(f"{'Policy':<18} {'Mean Reward':>12} {'Human Dwell(s)':>16} {'Avg TTPs':>10} {'Premature Disc':>16}")
    print("-" * 76)
    for key in ("random", "rule_baseline", "linucb"):
        m = report["benchmarks"][key]
        print(
            f"{m['policy_type']:<18} "
            f"{m['mean_episode_reward']:>12.4f} "
            f"{m['avg_human_dwell_sec']:>16.2f} "
            f"{m['avg_unique_ttps']:>10.3f} "
            f"{m['premature_disconnect_rate']:>16.4f}"
        )
    print("\nSaved artifacts:")
    for p in saved_paths:
        print(f"  - {p}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
