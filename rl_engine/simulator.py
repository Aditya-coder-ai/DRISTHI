"""Gymnasium-compatible offline adversarial simulator for DRISHTI RL training."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple
import numpy as np

from rl_engine.features import apply_event_mitre_mappings
from rl_engine.reward import compute_reward
from rl_engine.schemas import ACTION_DIM, ASSET_TYPES, STATE_DIM, DeceptionAction, SessionState

try:
    import gymnasium as gym
    from gymnasium import spaces

    _HAS_GYMNASIUM = True
except ImportError:  # pragma: no cover - fallback shim when gymnasium isn't installed locally
    _HAS_GYMNASIUM = False

    class _FallbackBox:
        def __init__(self, low: float, high: float, shape: Tuple[int, ...], dtype: Any = np.float32):
            self.low = np.full(shape, low, dtype=dtype)
            self.high = np.full(shape, high, dtype=dtype)
            self.shape = shape
            self.dtype = dtype

        def contains(self, x: np.ndarray) -> bool:
            arr = np.asarray(x)
            return arr.shape == self.shape and bool(np.all(arr >= self.low - 1e-6) and np.all(arr <= self.high + 1e-6))

    class _FallbackDiscrete:
        def __init__(self, n: int):
            self.n = int(n)

        def sample(self, rng: Optional[np.random.Generator] = None) -> int:
            gen = rng or np.random.default_rng()
            return int(gen.integers(0, self.n))

        def contains(self, x: int) -> bool:
            return isinstance(x, (int, np.integer)) and 0 <= int(x) < self.n

    class _FallbackSpaces:
        Box = _FallbackBox
        Discrete = _FallbackDiscrete

    class _FallbackEnv:
        metadata: Dict[str, Any] = {"render_modes": []}
        np_random: np.random.Generator

        def reset(self, *, seed: Optional[int] = None, options: Optional[Dict[str, Any]] = None):
            if seed is not None or not hasattr(self, "np_random"):
                self.np_random = np.random.default_rng(seed)

    gym = type("gym", (), {"Env": _FallbackEnv})  # type: ignore
    spaces = _FallbackSpaces()  # type: ignore


class AttackerPersona(str, Enum):
    """Simulated adversary archetypes used for offline RL training and evaluation."""

    AUTOMATED_BOT = "AutomatedBot"
    OPPORTUNISTIC_HUMAN = "OpportunisticHuman"
    CAUTIOUS_APT = "CautiousAPT"


DEFAULT_PERSONA_PROBS: Dict[AttackerPersona, float] = {
    AttackerPersona.AUTOMATED_BOT: 0.35,
    AttackerPersona.OPPORTUNISTIC_HUMAN: 0.40,
    AttackerPersona.CAUTIOUS_APT: 0.25,
}


@dataclass
class EpisodeStats:
    persona: AttackerPersona
    total_reward: float
    steps: int
    dwell_time_sec: float
    unique_ttps: int
    abrupt_disconnect: bool
    honeytoken_accessed: bool
    cross_service_pivot: bool


class DrishtiDeceptionEnv(gym.Env):  # type: ignore[misc]
    """Deterministic, seeded MDP environment simulating DRISTHI attacker sessions.

    Follows the Gymnasium v0.29+ API:
      - reset(seed=..., options={"persona": ...}) -> (obs, info)
      - step(action) -> (obs, reward, terminated, truncated, info)
    """

    metadata = {"render_modes": ["ansi"]}

    def __init__(
        self,
        *,
        seed: Optional[int] = None,
        persona_probs: Optional[Dict[AttackerPersona, float]] = None,
        max_steps_cap: int = 16,
    ):
        super().__init__()
        self.observation_space = spaces.Box(low=0.0, high=1.0, shape=(STATE_DIM,), dtype=np.float32)
        self.action_space = spaces.Discrete(ACTION_DIM)
        self.max_steps_cap = int(max_steps_cap)

        probs = persona_probs or DEFAULT_PERSONA_PROBS
        self._personas: List[AttackerPersona] = list(probs.keys())
        raw_weights = np.array([float(probs[p]) for p in self._personas], dtype=np.float64)
        self._persona_weights = raw_weights / raw_weights.sum()

        self.np_random = np.random.default_rng(seed)

        # Episode state
        self._persona: AttackerPersona = AttackerPersona.AUTOMATED_BOT
        self._state: SessionState = SessionState()
        self._step_idx: int = 0
        self._max_steps: int = 4
        self._lures_injected: int = 0
        self._depth_increases: int = 0
        self._tarpits_applied: int = 0
        self._baits_surfaced: int = 0
        self._escalated: bool = False
        self._abrupt_disconnect: bool = False

    @property
    def current_state(self) -> SessionState:
        return self._state

    @property
    def current_persona(self) -> AttackerPersona:
        return self._persona

    def reset(
        self,
        *,
        seed: Optional[int] = None,
        options: Optional[Dict[str, Any]] = None,
    ) -> Tuple[np.ndarray, Dict[str, Any]]:
        if seed is not None:
            self.np_random = np.random.default_rng(seed)
        elif not hasattr(self, "np_random") or self.np_random is None:
            self.np_random = np.random.default_rng()

        opts = options or {}
        requested_persona = opts.get("persona")
        if requested_persona is not None:
            self._persona = AttackerPersona(requested_persona)
        else:
            choice_idx = int(self.np_random.choice(len(self._personas), p=self._persona_weights))
            self._persona = self._personas[choice_idx]

        asset_type = str(opts.get("asset_type") or ASSET_TYPES[int(self.np_random.integers(0, len(ASSET_TYPES)))])
        self._step_idx = 0
        self._lures_injected = 0
        self._depth_increases = 0
        self._tarpits_applied = 0
        self._baits_surfaced = 0
        self._escalated = False
        self._abrupt_disconnect = False

        if self._persona == AttackerPersona.AUTOMATED_BOT:
            self._max_steps = int(self.np_random.integers(2, 5))
            init_ttp = int(self.np_random.integers(0, 2))
            self._state = SessionState(
                asset_type=asset_type,
                session_duration_sec=float(self.np_random.uniform(2.0, 8.0)),
                event_count=int(self.np_random.integers(8, 25)),
                command_rate=float(self.np_random.uniform(24.0, 55.0)),
                auth_failure_ratio=float(self.np_random.uniform(0.85, 1.0)),
                unique_mitre_techniques_count=init_ttp,
                honeytoken_accessed=False,
                cross_service_pivot_detected=False,
                current_risk_score=float(self.np_random.uniform(15.0, 35.0)),
                previous_action_id=int(DeceptionAction.OBSERVE_PASSIVE),
            )
            if init_ttp > 0:
                init_mappings = [("T1046", "Discovery")] if asset_type == "web" else [("T1110.001", "Credential Access")]
                self._state = apply_event_mitre_mappings(self._state, init_mappings)
        elif self._persona == AttackerPersona.OPPORTUNISTIC_HUMAN:
            self._max_steps = int(self.np_random.integers(6, 11))
            self._state = apply_event_mitre_mappings(
                SessionState(
                    asset_type=asset_type,
                    session_duration_sec=float(self.np_random.uniform(18.0, 45.0)),
                    event_count=int(self.np_random.integers(3, 8)),
                    command_rate=float(self.np_random.uniform(2.5, 9.5)),
                    auth_failure_ratio=float(self.np_random.uniform(0.0, 0.45)),
                    unique_mitre_techniques_count=1,
                    honeytoken_accessed=False,
                    cross_service_pivot_detected=False,
                    current_risk_score=float(self.np_random.uniform(35.0, 60.0)),
                    previous_action_id=int(DeceptionAction.OBSERVE_PASSIVE),
                ),
                [("T1078", "Initial Access / Defense Evasion")],
            )
        else:  # CAUTIOUS_APT
            self._max_steps = int(self.np_random.integers(7, 13))
            init_mappings = [("T1021.004", "Lateral Movement")] if asset_type == "ssh" else [("T1078", "Initial Access / Defense Evasion")]
            self._state = apply_event_mitre_mappings(
                SessionState(
                    asset_type=asset_type,
                    session_duration_sec=float(self.np_random.uniform(25.0, 65.0)),
                    event_count=int(self.np_random.integers(2, 5)),
                    command_rate=float(self.np_random.uniform(1.0, 4.5)),
                    auth_failure_ratio=float(self.np_random.uniform(0.0, 0.2)),
                    unique_mitre_techniques_count=1,
                    honeytoken_accessed=False,
                    cross_service_pivot_detected=False,
                    current_risk_score=float(self.np_random.uniform(28.0, 50.0)),
                    previous_action_id=int(DeceptionAction.OBSERVE_PASSIVE),
                ),
                init_mappings,
            )

        obs = self._state.to_vector().astype(np.float32)
        info = {
            "persona": self._persona.value,
            "state_snapshot": self._state.to_snapshot(),
            "step": self._step_idx,
            "gymnasium_installed": _HAS_GYMNASIUM,
        }
        return obs, info

    def step(self, action: int) -> Tuple[np.ndarray, float, bool, bool, Dict[str, Any]]:
        act = DeceptionAction(int(action))
        prev_state = self._state.model_copy()
        rng = self.np_random

        dt = 0.0
        new_events = 0
        new_mitre = 0
        htk_hit_this_step = False
        pivot_hit_this_step = False
        risk_delta = 0.0
        terminated = False
        abrupt_disconnect = False
        cmd_rate = prev_state.command_rate
        auth_fail = prev_state.auth_failure_ratio

        if act == DeceptionAction.INJECT_LURE_FILE:
            self._lures_injected += 1
        elif act == DeceptionAction.APPLY_LIGHT_TARPIT:
            self._tarpits_applied += 1
        elif act == DeceptionAction.INCREASE_DECEPTION_DEPTH:
            self._depth_increases += 1
        elif act == DeceptionAction.SURFACE_CROSS_SERVICE_BAIT:
            self._baits_surfaced += 1
        elif act == DeceptionAction.ESCALATE_CONTAINMENT:
            self._escalated = True

        if self._persona == AttackerPersona.AUTOMATED_BOT:
            dt = float(rng.uniform(2.0, 6.0))
            new_events = int(rng.integers(4, 14))
            cmd_rate = float(np.clip(cmd_rate + rng.uniform(-3.0, 4.0), 22.0, 60.0))
            if act == DeceptionAction.APPLY_LIGHT_TARPIT:
                # Subtle latency slows scanner slightly without spooking it immediately
                cmd_rate = float(max(21.0, cmd_rate - rng.uniform(2.0, 5.0)))
                dt += float(rng.uniform(1.0, 3.0))
                if rng.random() < 0.25:
                    terminated = True
                    abrupt_disconnect = True
            elif act == DeceptionAction.OBSERVE_PASSIVE:
                new_mitre = 1 if (self._step_idx == 0 and prev_state.unique_mitre_techniques_count == 0 and rng.random() < 0.2) else 0
            elif act == DeceptionAction.ESCALATE_CONTAINMENT:
                risk_delta = 8.0
            else:
                # Wasted deception actions on automated bots; bot ignores lures/depth/bait
                if rng.random() < 0.15:
                    terminated = True
                    abrupt_disconnect = True

        elif self._persona == AttackerPersona.OPPORTUNISTIC_HUMAN:
            new_events = int(rng.integers(1, 5))
            auth_fail = float(max(0.0, auth_fail - 0.05))
            if act == DeceptionAction.OBSERVE_PASSIVE:
                dt = float(rng.uniform(10.0, 22.0))
                new_mitre = 1 if rng.random() < 0.30 else 0
                risk_delta = 3.0
            elif act == DeceptionAction.INJECT_LURE_FILE:
                if self._lures_injected <= 2:
                    dt = float(rng.uniform(28.0, 52.0))
                    new_mitre = int(rng.choice([1, 2], p=[0.6, 0.4]))
                    if not prev_state.honeytoken_accessed and rng.random() < 0.85:
                        htk_hit_this_step = True
                    risk_delta = 14.0
                else:
                    # Too many lures feels fishy even to an opportunistic attacker
                    dt = float(rng.uniform(3.0, 8.0))
                    if rng.random() < 0.65:
                        terminated = True
                        abrupt_disconnect = True
            elif act == DeceptionAction.APPLY_LIGHT_TARPIT:
                dt = float(rng.uniform(12.0, 26.0))
                new_mitre = 1 if rng.random() < 0.25 else 0
                if self._tarpits_applied >= 3 and rng.random() < 0.45:
                    terminated = True
                    abrupt_disconnect = True
            elif act == DeceptionAction.INCREASE_DECEPTION_DEPTH:
                if self._depth_increases <= 2:
                    dt = float(rng.uniform(24.0, 44.0))
                    new_mitre = int(rng.choice([1, 2], p=[0.5, 0.5]))
                    risk_delta = 10.0
                else:
                    dt = float(rng.uniform(8.0, 14.0))
            elif act == DeceptionAction.SURFACE_CROSS_SERVICE_BAIT:
                if self._baits_surfaced == 1 and (prev_state.honeytoken_accessed or self._step_idx >= 1):
                    dt = float(rng.uniform(30.0, 56.0))
                    new_mitre = int(rng.choice([1, 2], p=[0.4, 0.6]))
                    if not prev_state.cross_service_pivot_detected and rng.random() < 0.78:
                        pivot_hit_this_step = True
                    if not prev_state.honeytoken_accessed and rng.random() < 0.55:
                        htk_hit_this_step = True
                    risk_delta = 22.0
                else:
                    dt = float(rng.uniform(6.0, 14.0))
                    if self._baits_surfaced > 1 and rng.random() < 0.35:
                        terminated = True
                        abrupt_disconnect = True
            elif act == DeceptionAction.ESCALATE_CONTAINMENT:
                # Silent backend escalation keeps session observable
                dt = float(rng.uniform(12.0, 22.0))
                new_mitre = 1 if (prev_state.current_risk_score >= 60.0 and rng.random() < 0.35) else 0
                risk_delta = 10.0

        else:  # CAUTIOUS_APT
            new_events = int(rng.integers(1, 3))
            auth_fail = float(max(0.0, auth_fail - 0.03))
            if act == DeceptionAction.OBSERVE_PASSIVE:
                dt = float(rng.uniform(16.0, 32.0))
                new_mitre = 1 if rng.random() < 0.40 else 0
                risk_delta = 4.0
            elif act == DeceptionAction.APPLY_LIGHT_TARPIT:
                # APT detects early tarpit latency immediately and aborts
                if self._step_idx < 3 or prev_state.unique_mitre_techniques_count < 3:
                    dt = float(rng.uniform(1.0, 3.0))
                    terminated = True
                    abrupt_disconnect = True
                elif rng.random() < 0.45:
                    dt = float(rng.uniform(2.0, 6.0))
                    terminated = True
                    abrupt_disconnect = True
                else:
                    dt = float(rng.uniform(12.0, 22.0))
            elif act == DeceptionAction.INJECT_LURE_FILE:
                # APT suspects honeyfiles if dropped too early or too aggressively
                if self._lures_injected >= 2 or self._step_idx == 0:
                    dt = float(rng.uniform(1.0, 4.0))
                    terminated = True
                    abrupt_disconnect = True
                elif prev_state.previous_action_id == int(DeceptionAction.INJECT_LURE_FILE):
                    dt = float(rng.uniform(1.0, 4.0))
                    terminated = True
                    abrupt_disconnect = True
                else:
                    dt = float(rng.uniform(26.0, 46.0))
                    new_mitre = 1
                    if not prev_state.honeytoken_accessed and rng.random() < 0.65:
                        htk_hit_this_step = True
                    risk_delta = 14.0
            elif act == DeceptionAction.INCREASE_DECEPTION_DEPTH:
                # Deep, realistic internal artifacts engage APT strongly without tipping them off
                if self._depth_increases <= 2:
                    dt = float(rng.uniform(35.0, 58.0))
                    new_mitre = int(rng.choice([1, 2], p=[0.3, 0.7]))
                    risk_delta = 12.0
                else:
                    dt = float(rng.uniform(10.0, 20.0))
                    new_mitre = 1 if rng.random() < 0.25 else 0
            elif act == DeceptionAction.SURFACE_CROSS_SERVICE_BAIT:
                if self._baits_surfaced == 1 and (self._step_idx >= 1 or prev_state.unique_mitre_techniques_count >= 2):
                    dt = float(rng.uniform(32.0, 55.0))
                    new_mitre = 2 if rng.random() < 0.65 else 1
                    if not prev_state.cross_service_pivot_detected and rng.random() < 0.80:
                        pivot_hit_this_step = True
                    if not prev_state.honeytoken_accessed and rng.random() < 0.70:
                        htk_hit_this_step = True
                    risk_delta = 25.0
                else:
                    dt = float(rng.uniform(2.0, 5.0))
                    terminated = True
                    abrupt_disconnect = True
            elif act == DeceptionAction.ESCALATE_CONTAINMENT:
                # Completely out-of-band; APT never notices containment escalation
                dt = float(rng.uniform(14.0, 26.0))
                new_mitre = 1 if rng.random() < 0.30 else 0
                risk_delta = 12.0

        self._step_idx += 1
        truncated = (not terminated) and (
            self._step_idx >= self._max_steps or self._step_idx >= self.max_steps_cap
        )
        done = terminated or truncated
        self._abrupt_disconnect = abrupt_disconnect

        next_state = SessionState(
            asset_type=prev_state.asset_type,
            session_duration_sec=prev_state.session_duration_sec + dt,
            event_count=prev_state.event_count + new_events,
            command_rate=cmd_rate,
            auth_failure_ratio=auth_fail,
            unique_mitre_techniques_count=prev_state.unique_mitre_techniques_count + new_mitre,
            honeytoken_accessed=prev_state.honeytoken_accessed or htk_hit_this_step,
            cross_service_pivot_detected=prev_state.cross_service_pivot_detected or pivot_hit_this_step,
            current_risk_score=float(min(100.0, max(0.0, prev_state.current_risk_score + risk_delta))),
            previous_action_id=int(act),
            observed_techniques=list(prev_state.observed_techniques),
            observed_tactics=list(prev_state.observed_tactics),
            technique_counts=dict(prev_state.technique_counts),
            tactic_counts=dict(prev_state.tactic_counts),
            recent_techniques=list(prev_state.recent_techniques),
            recent_tactics=list(prev_state.recent_tactics),
        )
        # Emit realistic DRISHTI ATT&CK technique/tactic signals per step
        step_mappings: List[Tuple[str, str]] = []
        if pivot_hit_this_step:
            step_mappings.append(("T1078", "Initial Access / Defense Evasion / Lateral Movement"))
            step_mappings.append(("T1552.001", "Credential Access"))
            step_mappings.append(("T1021.004" if prev_state.asset_type == "ssh" else "T1021", "Lateral Movement"))
        elif htk_hit_this_step:
            step_mappings.append(("T1552.001", "Credential Access"))
        elif new_mitre > 0:
            if self._persona == AttackerPersona.AUTOMATED_BOT:
                step_mappings.append(("T1110.001", "Credential Access"))
            elif act == DeceptionAction.INCREASE_DECEPTION_DEPTH:
                step_mappings.append(("T1083", "Discovery"))
                if new_mitre >= 2:
                    step_mappings.append(("T1082", "Discovery"))
            elif act == DeceptionAction.INJECT_LURE_FILE:
                step_mappings.append(("T1048", "Exfiltration"))
            else:
                step_mappings.append(("T1059.004", "Execution"))
        if step_mappings:
            next_state = apply_event_mitre_mappings(next_state, step_mappings)
        self._state = next_state

        breakdown = compute_reward(
            prev_state=prev_state,
            action=act,
            next_state=next_state,
            done=done,
            abrupt_disconnect=abrupt_disconnect,
            newly_observed_mitre_count=new_mitre,
            honeytoken_triggered_this_step=htk_hit_this_step,
            pivot_detected_this_step=pivot_hit_this_step,
        )

        obs = next_state.to_vector().astype(np.float32)
        info = {
            "persona": self._persona.value,
            "step": self._step_idx,
            "action": act.name,
            "abrupt_disconnect": abrupt_disconnect,
            "reward_breakdown": breakdown.model_dump(),
            "state_snapshot": next_state.to_snapshot(),
            "escalated": self._escalated,
        }
        return obs, float(breakdown.total), terminated, truncated, info

    def render(self) -> str:
        snap = self._state.to_snapshot()
        return (
            f"[step={self._step_idx}] persona={self._persona.value} "
            f"asset={snap['asset_type']} dur={snap['session_duration_sec']:.1f}s "
            f"ttps={snap['unique_mitre_techniques_count']} risk={snap['current_risk_score']:.1f} "
            f"htk={snap['honeytoken_accessed']} pivot={snap['cross_service_pivot_detected']}"
        )
