"""ATT&CK-aware Disjoint LinUCB v2 policy (schema 2.0, 51-dim context).

Kept strictly separate from v1 AdaptiveRLPolicy so v1 weights (18-dim, schema 1.0)
and v2 weights (51-dim, schema 2.0) can never be accidentally interchanged.
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple
import numpy as np

from rl_engine.attack_features import (
    ATTACK_FEATURE_SCHEMA_VERSION,
    STATE_DIM_V2,
)
from rl_engine.policies import DEFAULT_SERVING_ALPHA, DeceptionPolicy
from rl_engine.schemas import ACTION_DIM, DeceptionAction, PolicyDecision, SessionState


def _augment_context_v2(vec: np.ndarray) -> np.ndarray:
    arr = np.asarray(vec, dtype=np.float64).reshape(-1)
    if arr.shape[0] != STATE_DIM_V2:
        raise ValueError(f"Expected v2 state vector of length {STATE_DIM_V2}, got {arr.shape[0]}")
    out = np.empty(STATE_DIM_V2 + 1, dtype=np.float64)
    out[0] = 1.0
    out[1:] = arr
    return out


class AdaptiveRLPolicyV2(DeceptionPolicy):
    """Disjoint LinUCB v2 using the 51-dim ATT&CK-aware context vector + action eligibility."""

    policy_type = "linucb_v2"
    feature_schema_version = ATTACK_FEATURE_SCHEMA_VERSION

    def __init__(
        self,
        *,
        alpha: float = DEFAULT_SERVING_ALPHA,
        train_alpha: Optional[float] = None,
        eval_alpha: Optional[float] = None,
        lambda_reg: float = 1.0,
        policy_version: str = "linucb-v2",
        eval_metrics: Optional[Dict[str, Any]] = None,
    ):
        super().__init__(policy_version=policy_version)
        self.alpha = float(max(0.0, alpha))
        self.train_alpha: Optional[float] = (
            float(max(0.0, train_alpha)) if train_alpha is not None else None
        )
        self.eval_alpha: Optional[float] = (
            float(max(0.0, eval_alpha)) if eval_alpha is not None else None
        )
        self.lambda_reg = float(max(1e-6, lambda_reg))
        self.state_dim = STATE_DIM_V2
        self.context_dim = STATE_DIM_V2 + 1
        self.action_dim = ACTION_DIM
        self.eval_metrics: Dict[str, Any] = dict(eval_metrics or {})

        self.A: np.ndarray = np.array(
            [self.lambda_reg * np.eye(self.context_dim, dtype=np.float64) for _ in range(self.action_dim)],
            dtype=np.float64,
        )
        self.b: np.ndarray = np.zeros((self.action_dim, self.context_dim), dtype=np.float64)
        self.action_counts: np.ndarray = np.zeros(self.action_dim, dtype=np.int64)
        self.total_updates: int = 0
        self.created_at: str = datetime.now(timezone.utc).isoformat()

    def clone(self) -> "AdaptiveRLPolicyV2":
        copied = AdaptiveRLPolicyV2(
            alpha=self.alpha,
            train_alpha=self.train_alpha,
            eval_alpha=self.eval_alpha,
            lambda_reg=self.lambda_reg,
            policy_version=self.policy_version,
            eval_metrics=dict(self.eval_metrics),
        )
        copied.A = self.A.copy()
        copied.b = self.b.copy()
        copied.action_counts = self.action_counts.copy()
        copied.total_updates = int(self.total_updates)
        copied.created_at = self.created_at
        return copied

    def _score_action(self, x: np.ndarray, action_idx: int, alpha: float) -> Tuple[float, float, float]:
        A_a = self.A[action_idx]
        b_a = self.b[action_idx]
        theta_a = np.linalg.solve(A_a, b_a)
        inv_x = np.linalg.solve(A_a, x)
        mean_val = float(theta_a @ x)
        unc_val = float(np.sqrt(max(0.0, float(x @ inv_x))))
        return mean_val, unc_val, mean_val + alpha * unc_val

    def select_action(
        self,
        state: SessionState,
        *,
        explore: bool = False,
        alpha_override: Optional[float] = None,
        eligible_actions: Optional[Iterable[DeceptionAction | int]] = None,
    ) -> PolicyDecision:
        """Selects the highest-scoring eligible defensive action using the 51-dim ATT&CK vector."""
        x = _augment_context_v2(state.to_vector_v2())
        if alpha_override is not None:
            effective_alpha = float(max(0.0, alpha_override))
        else:
            effective_alpha = self.alpha if explore else 0.0

        if eligible_actions is None:
            candidates: List[DeceptionAction] = list(DeceptionAction)
        else:
            seen = set()
            candidates = []
            for raw_a in eligible_actions:
                act = DeceptionAction(int(raw_a))
                if act not in seen:
                    seen.add(act)
                    candidates.append(act)
            candidates.sort(key=lambda a: int(a))
            if not candidates:
                candidates = [DeceptionAction.OBSERVE_PASSIVE]

        action_scores: Dict[str, float] = {}
        best_action = candidates[0]
        best_mean, best_unc, best_score = self._score_action(x, int(best_action), effective_alpha)
        action_scores[best_action.name] = round(best_score, 4)

        for act in candidates[1:]:
            mean_v, unc_v, ucb_v = self._score_action(x, int(act), effective_alpha)
            action_scores[act.name] = round(ucb_v, 4)
            if ucb_v > best_score + 1e-12:
                best_action = act
                best_mean, best_unc, best_score = mean_v, unc_v, ucb_v

        confidence = float(np.clip(1.0 / (1.0 + best_unc), 0.0, 1.0))
        mode_label = "UCB exploration" if effective_alpha > 0.0 else "greedy exploitation"
        tactic_summary = ",".join(state.recent_tactics or state.observed_tactics) or "none"
        restricted_count = ACTION_DIM - len(candidates)
        reasoning = (
            f"LinUCB-v2 ({mode_label}, effective_alpha={effective_alpha:.2f}, schema=2.0, "
            f"eligible={len(candidates)}/{ACTION_DIM}, restricted={restricted_count}, "
            f"tactics={tactic_summary}) selected {best_action.name} "
            f"(pred={best_mean:.3f}, unc={best_unc:.3f}, score={best_score:.3f}, "
            f"arm_updates={int(self.action_counts[int(best_action)])})."
        )

        return PolicyDecision(
            action=best_action,
            action_scores=action_scores,
            confidence=round(confidence, 4),
            policy_version=self.policy_version,
            policy_type=self.policy_type,
            reasoning=reasoning,
        )

    def update(self, state: SessionState, action: DeceptionAction | int, reward: float) -> None:
        self.update_vector(state.to_vector_v2(), int(action), float(reward))

    def update_vector(self, state_vector: np.ndarray, action_id: int, reward: float) -> None:
        if not (0 <= int(action_id) < self.action_dim):
            raise ValueError(f"Invalid action_id {action_id}; expected 0..{self.action_dim - 1}")
        x = _augment_context_v2(state_vector)
        r = float(reward)
        if not np.isfinite(r):
            return
        idx = int(action_id)
        self.A[idx] += np.outer(x, x)
        self.b[idx] += r * x
        self.action_counts[idx] += 1
        self.total_updates += 1

    def to_state_dict(self) -> Dict[str, Any]:
        return {
            "policy_type": self.policy_type,
            "policy_version": self.policy_version,
            "feature_schema_version": self.feature_schema_version,
            "state_dim": self.state_dim,
            "context_dim": self.context_dim,
            "action_dim": self.action_dim,
            "alpha": self.alpha,
            "train_alpha": self.train_alpha,
            "eval_alpha": self.eval_alpha,
            "lambda_reg": self.lambda_reg,
            "total_updates": int(self.total_updates),
            "action_counts": [int(c) for c in self.action_counts.tolist()],
            "A": self.A.tolist(),
            "b": self.b.tolist(),
            "eval_metrics": self.eval_metrics,
            "created_at": self.created_at,
        }

    @classmethod
    def from_state_dict(cls, data: Dict[str, Any]) -> "AdaptiveRLPolicyV2":
        if data.get("policy_type") != cls.policy_type:
            raise ValueError(
                f"Incompatible policy_type for LinUCB v2: expected '{cls.policy_type}', "
                f"got '{data.get('policy_type')}'"
            )
        if str(data.get("feature_schema_version")) != ATTACK_FEATURE_SCHEMA_VERSION:
            raise ValueError(
                f"Incompatible feature_schema_version for LinUCB v2: expected '{ATTACK_FEATURE_SCHEMA_VERSION}', "
                f"got '{data.get('feature_schema_version')}'"
            )
        if data.get("state_dim") != STATE_DIM_V2 or data.get("action_dim") != ACTION_DIM:
            raise ValueError(
                f"Incompatible artifact dimensions for LinUCB v2: expected state_dim={STATE_DIM_V2}, "
                f"action_dim={ACTION_DIM}, got state_dim={data.get('state_dim')}, action_dim={data.get('action_dim')}"
            )

        policy = cls(
            alpha=float(data.get("alpha", DEFAULT_SERVING_ALPHA)),
            train_alpha=(float(data["train_alpha"]) if data.get("train_alpha") is not None else None),
            eval_alpha=(float(data["eval_alpha"]) if data.get("eval_alpha") is not None else None),
            lambda_reg=float(data.get("lambda_reg", 1.0)),
            policy_version=str(data.get("policy_version", "linucb-v2")),
            eval_metrics=dict(data.get("eval_metrics") or {}),
        )
        A_arr = np.asarray(data["A"], dtype=np.float64)
        b_arr = np.asarray(data["b"], dtype=np.float64)
        counts_arr = np.asarray(data.get("action_counts", [0] * ACTION_DIM), dtype=np.int64)
        expected_A = (ACTION_DIM, STATE_DIM_V2 + 1, STATE_DIM_V2 + 1)
        expected_b = (ACTION_DIM, STATE_DIM_V2 + 1)
        if A_arr.shape != expected_A or b_arr.shape != expected_b:
            raise ValueError(f"Malformed LinUCB v2 matrices: A={A_arr.shape}, b={b_arr.shape}")
        policy.A = A_arr
        policy.b = b_arr
        policy.action_counts = counts_arr
        policy.total_updates = int(data.get("total_updates", int(counts_arr.sum())))
        if data.get("created_at"):
            policy.created_at = str(data["created_at"])
        return policy

    def save_json(self, path: str | Path) -> Path:
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(self.to_state_dict(), indent=2), encoding="utf-8")
        return target

    def save_npz(self, path: str | Path) -> Path:
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        meta = {
            "policy_type": self.policy_type,
            "policy_version": self.policy_version,
            "feature_schema_version": self.feature_schema_version,
            "state_dim": self.state_dim,
            "context_dim": self.context_dim,
            "action_dim": self.action_dim,
            "alpha": self.alpha,
            "train_alpha": self.train_alpha,
            "eval_alpha": self.eval_alpha,
            "lambda_reg": self.lambda_reg,
            "total_updates": int(self.total_updates),
            "eval_metrics": self.eval_metrics,
            "created_at": self.created_at,
        }
        np.savez_compressed(
            target,
            A=self.A,
            b=self.b,
            action_counts=self.action_counts,
            metadata_json=np.asarray(json.dumps(meta)),
        )
        return target

    @classmethod
    def load_npz(cls, path: str | Path) -> "AdaptiveRLPolicyV2":
        with np.load(Path(path), allow_pickle=False) as data:
            raw_meta = data["metadata_json"]
            meta_str = str(raw_meta.item() if raw_meta.ndim == 0 else raw_meta[0])
            meta = json.loads(meta_str)
            meta["A"] = data["A"].tolist()
            meta["b"] = data["b"].tolist()
            meta["action_counts"] = data["action_counts"].tolist()
            return cls.from_state_dict(meta)


def load_policy_v2_artifact(path: str | Path) -> AdaptiveRLPolicyV2:
    target = Path(path)
    if target.suffix.lower() == ".npz":
        return AdaptiveRLPolicyV2.load_npz(target)
    raw = json.loads(target.read_text(encoding="utf-8"))
    return AdaptiveRLPolicyV2.from_state_dict(raw)
