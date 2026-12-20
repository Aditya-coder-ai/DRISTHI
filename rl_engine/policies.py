"""Deception policy interfaces and implementations (Random, RuleBaseline, LinUCB)."""

from __future__ import annotations

from abc import ABC, abstractmethod
from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple
import numpy as np

from rl_engine.features import is_automated_scanner, is_human_interactive
from rl_engine.schemas import (
    ACTION_DIM,
    FEATURE_SCHEMA_VERSION,
    STATE_DIM,
    DeceptionAction,
    PolicyDecision,
    SessionState,
)


def _augment_context(vec: np.ndarray) -> np.ndarray:
    """Prepends an explicit intercept term (1.0) to the 18-dim state vector."""
    arr = np.asarray(vec, dtype=np.float64).reshape(-1)
    if arr.shape[0] != STATE_DIM:
        raise ValueError(f"Expected state vector of length {STATE_DIM}, got {arr.shape[0]}")
    out = np.empty(STATE_DIM + 1, dtype=np.float64)
    out[0] = 1.0
    out[1:] = arr
    return out


class DeceptionPolicy(ABC):
    """Abstract base interface for adaptive deception policies."""

    policy_type: str = "base"

    def __init__(self, policy_version: str = "v0"):
        self.policy_version = policy_version

    @abstractmethod
    def select_action(self, state: SessionState, *, explore: bool = False) -> PolicyDecision:
        """Evaluates a SessionState and returns an action recommendation with scores and reasoning."""

    def update(self, state: SessionState, action: DeceptionAction | int, reward: float) -> None:
        """Optional online learning hook (no-op for static policies)."""
        return None


class RandomPolicy(DeceptionPolicy):
    """Deterministic seeded uniform random baseline for offline benchmarking."""

    policy_type = "random"

    def __init__(self, seed: int = 42, policy_version: str = "random-v1"):
        super().__init__(policy_version=policy_version)
        self._rng = np.random.default_rng(seed)

    def select_action(self, state: SessionState, *, explore: bool = False) -> PolicyDecision:
        idx = int(self._rng.integers(0, ACTION_DIM))
        action = DeceptionAction(idx)
        scores = {a.name: (1.0 if int(a) == idx else 0.0) for a in DeceptionAction}
        return PolicyDecision(
            action=action,
            action_scores=scores,
            confidence=round(1.0 / ACTION_DIM, 4),
            policy_version=self.policy_version,
            policy_type=self.policy_type,
            reasoning=f"Uniform random baseline selected {action.name}.",
        )


class RuleBaselinePolicy(DeceptionPolicy):
    """Deterministic heuristic baseline for cold-start fallback and benchmarking."""

    policy_type = "rule_baseline"

    def __init__(self, policy_version: str = "rule-baseline-v1"):
        super().__init__(policy_version=policy_version)

    def select_action(self, state: SessionState, *, explore: bool = False) -> PolicyDecision:
        scores: Dict[str, float] = {a.name: 0.0 for a in DeceptionAction}

        if state.cross_service_pivot_detected or state.current_risk_score >= 85.0:
            chosen = DeceptionAction.ESCALATE_CONTAINMENT
            scores[chosen.name] = 1.0
            reason = "High risk score or cross-service pivot detected; escalating containment while keeping session observable."
        elif is_automated_scanner(state):
            if state.auth_failure_ratio >= 0.9 and state.event_count >= 10:
                chosen = DeceptionAction.APPLY_LIGHT_TARPIT
                scores[chosen.name] = 0.75
                reason = "High-rate brute-force scanner detected; applying light tarpit to throttle probing."
            else:
                chosen = DeceptionAction.OBSERVE_PASSIVE
                scores[chosen.name] = 0.70
                reason = "Automated scanner detected; observing passively to avoid wasting lures."
        elif state.honeytoken_accessed and not state.cross_service_pivot_detected:
            chosen = DeceptionAction.SURFACE_CROSS_SERVICE_BAIT
            scores[chosen.name] = 0.85
            reason = "Attacker accessed a honeytoken; surfacing cross-service breadcrumb bait to capture lateral movement."
        elif is_human_interactive(state):
            if state.unique_mitre_techniques_count >= 3 and state.previous_action_id != int(DeceptionAction.INCREASE_DECEPTION_DEPTH):
                chosen = DeceptionAction.INCREASE_DECEPTION_DEPTH
                scores[chosen.name] = 0.80
                reason = "Confirmed interactive attacker exploring multiple TTPs; increasing deception depth."
            elif state.previous_action_id == int(DeceptionAction.OBSERVE_PASSIVE) and state.session_duration_sec >= 20.0:
                chosen = DeceptionAction.INJECT_LURE_FILE
                scores[chosen.name] = 0.78
                reason = "Interactive session sustained; injecting contextual canary lure file."
            else:
                chosen = DeceptionAction.OBSERVE_PASSIVE
                scores[chosen.name] = 0.60
                reason = "Monitoring interactive session passively before next intervention."
        else:
            chosen = DeceptionAction.OBSERVE_PASSIVE
            scores[chosen.name] = 0.55
            reason = "Insufficient signal for active deception; observing passively."

        return PolicyDecision(
            action=chosen,
            action_scores=scores,
            confidence=round(float(scores[chosen.name]), 4),
            policy_version=self.policy_version,
            policy_type=self.policy_type,
            reasoning=reason,
        )


DEFAULT_SERVING_ALPHA = 0.35


class AdaptiveRLPolicy(DeceptionPolicy):
    """Disjoint LinUCB Contextual Bandit using NumPy only.

    For each discrete action a in {0..5}, maintains ridge matrix A_a in R^{d x d}
    and reward-weighted context vector b_a in R^d where d = STATE_DIM + 1 (bias term).
    """

    policy_type = "linucb"

    def __init__(
        self,
        *,
        alpha: float = DEFAULT_SERVING_ALPHA,
        train_alpha: Optional[float] = None,
        eval_alpha: Optional[float] = None,
        lambda_reg: float = 1.0,
        policy_version: str = "linucb-v1",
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
        self.context_dim = STATE_DIM + 1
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

    def clone(self) -> "AdaptiveRLPolicy":
        """Returns an isolated deep copy so tenant updates never mutate a shared base artifact."""
        copied = AdaptiveRLPolicy(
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

    def _score_all(self, x: np.ndarray, alpha: float) -> Tuple[np.ndarray, np.ndarray, np.ndarray]:
        means = np.zeros(self.action_dim, dtype=np.float64)
        uncertainties = np.zeros(self.action_dim, dtype=np.float64)
        ucb_scores = np.zeros(self.action_dim, dtype=np.float64)

        for a in range(self.action_dim):
            A_a = self.A[a]
            b_a = self.b[a]
            theta_a = np.linalg.solve(A_a, b_a)
            inv_x = np.linalg.solve(A_a, x)
            mean_val = float(theta_a @ x)
            unc_val = float(np.sqrt(max(0.0, float(x @ inv_x))))
            means[a] = mean_val
            uncertainties[a] = unc_val
            ucb_scores[a] = mean_val + alpha * unc_val

        return means, uncertainties, ucb_scores

    def select_action(
        self,
        state: SessionState,
        *,
        explore: bool = False,
        alpha_override: Optional[float] = None,
        eligible_actions: Optional[Iterable[DeceptionAction | int]] = None,
    ) -> PolicyDecision:
        x = _augment_context(state.to_vector())
        if alpha_override is not None:
            effective_alpha = float(max(0.0, alpha_override))
        else:
            effective_alpha = self.alpha if explore else 0.0
        means, uncertainties, ucb_scores = self._score_all(x, effective_alpha)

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

        # Deterministic tie-breaking favoring lowest eligible action id (OBSERVE_PASSIVE is 0)
        best_action = candidates[0]
        best_idx = int(best_action)
        best_score = float(ucb_scores[best_idx])
        for act in candidates[1:]:
            a = int(act)
            candidate = float(ucb_scores[a])
            if candidate > best_score + 1e-12:
                best_score = candidate
                best_idx = a
                best_action = act

        chosen = best_action
        action_scores = {
            act.name: round(float(ucb_scores[int(act)]), 4) for act in candidates
        }

        # Confidence combines inverse posterior uncertainty (calibrated via Ridge covariance)
        chosen_unc = float(uncertainties[best_idx])
        confidence = float(np.clip(1.0 / (1.0 + chosen_unc), 0.0, 1.0))

        mode_label = (
            "UCB exploration"
            if effective_alpha > 0.0
            else "greedy exploitation"
        )
        if eligible_actions is None:
            reasoning = (
                f"LinUCB ({mode_label}, effective_alpha={effective_alpha:.2f}) selected {chosen.name} "
                f"(pred={means[best_idx]:.3f}, unc={chosen_unc:.3f}, score={ucb_scores[best_idx]:.3f}, "
                f"arm_updates={int(self.action_counts[best_idx])})."
            )
        else:
            restricted_count = self.action_dim - len(candidates)
            reasoning = (
                f"LinUCB ({mode_label}, effective_alpha={effective_alpha:.2f}, "
                f"eligible={len(candidates)}/{self.action_dim}, restricted={restricted_count}) "
                f"selected {chosen.name} "
                f"(pred={means[best_idx]:.3f}, unc={chosen_unc:.3f}, score={ucb_scores[best_idx]:.3f}, "
                f"arm_updates={int(self.action_counts[best_idx])})."
            )

        return PolicyDecision(
            action=chosen,
            action_scores=action_scores,
            confidence=round(confidence, 4),
            policy_version=self.policy_version,
            policy_type=self.policy_type,
            reasoning=reasoning,
        )

    def update(self, state: SessionState, action: DeceptionAction | int, reward: float) -> None:
        """Performs an exact ridge-regression update for the executed arm."""
        self.update_vector(state.to_vector(), int(action), float(reward))

    def update_vector(self, state_vector: np.ndarray, action_id: int, reward: float) -> None:
        """Updates LinUCB sufficient statistics directly from a normalized state vector."""
        if not (0 <= int(action_id) < self.action_dim):
            raise ValueError(f"Invalid action_id {action_id}; expected 0..{self.action_dim - 1}")
        x = _augment_context(state_vector)
        r = float(reward)
        if not np.isfinite(r):
            return
        idx = int(action_id)
        self.A[idx] += np.outer(x, x)
        self.b[idx] += r * x
        self.action_counts[idx] += 1
        self.total_updates += 1

    def to_state_dict(self) -> Dict[str, Any]:
        """Serializes the policy to a JSON-safe dictionary (for DB storage or .json artifacts)."""
        return {
            "policy_type": self.policy_type,
            "policy_version": self.policy_version,
            "feature_schema_version": FEATURE_SCHEMA_VERSION,
            "state_dim": STATE_DIM,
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
    def from_state_dict(cls, data: Dict[str, Any]) -> "AdaptiveRLPolicy":
        """Reconstructs an AdaptiveRLPolicy from a serialized dictionary."""
        if data.get("state_dim") != STATE_DIM or data.get("action_dim") != ACTION_DIM:
            raise ValueError(
                f"Incompatible artifact dimensions: expected state_dim={STATE_DIM}, action_dim={ACTION_DIM}, "
                f"got state_dim={data.get('state_dim')}, action_dim={data.get('action_dim')}"
            )
        policy = cls(
            alpha=float(data.get("alpha", DEFAULT_SERVING_ALPHA)),
            train_alpha=(float(data["train_alpha"]) if data.get("train_alpha") is not None else None),
            eval_alpha=(float(data["eval_alpha"]) if data.get("eval_alpha") is not None else None),
            lambda_reg=float(data.get("lambda_reg", 1.0)),
            policy_version=str(data.get("policy_version", "linucb-v1")),
            eval_metrics=dict(data.get("eval_metrics") or {}),
        )
        A_arr = np.asarray(data["A"], dtype=np.float64)
        b_arr = np.asarray(data["b"], dtype=np.float64)
        counts_arr = np.asarray(data.get("action_counts", [0] * ACTION_DIM), dtype=np.int64)
        expected_A = (ACTION_DIM, STATE_DIM + 1, STATE_DIM + 1)
        expected_b = (ACTION_DIM, STATE_DIM + 1)
        if A_arr.shape != expected_A or b_arr.shape != expected_b:
            raise ValueError(f"Malformed LinUCB matrices: A={A_arr.shape}, b={b_arr.shape}")
        policy.A = A_arr
        policy.b = b_arr
        policy.action_counts = counts_arr
        policy.total_updates = int(data.get("total_updates", int(counts_arr.sum())))
        if data.get("created_at"):
            policy.created_at = str(data["created_at"])
        return policy

    def save_json(self, path: str | Path) -> Path:
        """Persists policy artifact as a portable JSON file."""
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(self.to_state_dict(), indent=2), encoding="utf-8")
        return target

    def save_npz(self, path: str | Path) -> Path:
        """Persists policy artifact as a compact NumPy .npz archive."""
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        meta = {
            "policy_type": self.policy_type,
            "policy_version": self.policy_version,
            "feature_schema_version": FEATURE_SCHEMA_VERSION,
            "state_dim": STATE_DIM,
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
    def load_npz(cls, path: str | Path) -> "AdaptiveRLPolicy":
        """Loads policy artifact from a .npz archive without pickle execution risk."""
        with np.load(Path(path), allow_pickle=False) as data:
            raw_meta = data["metadata_json"]
            meta_str = str(raw_meta.item() if raw_meta.ndim == 0 else raw_meta[0])
            meta = json.loads(meta_str)
            meta["A"] = data["A"].tolist()
            meta["b"] = data["b"].tolist()
            meta["action_counts"] = data["action_counts"].tolist()
            return cls.from_state_dict(meta)


def load_policy_artifact(path: str | Path) -> AdaptiveRLPolicy:
    """Loads a versioned AdaptiveRLPolicy artifact from .json or .npz."""
    target = Path(path)
    if target.suffix.lower() == ".npz":
        return AdaptiveRLPolicy.load_npz(target)
    raw = json.loads(target.read_text(encoding="utf-8"))
    return AdaptiveRLPolicy.from_state_dict(raw)
