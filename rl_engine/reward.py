"""Deterministic reward computation for the DRISHTI Adaptive Deception MDP."""

from __future__ import annotations

from typing import Optional

from rl_engine.features import is_automated_scanner
from rl_engine.schemas import AGGRESSIVE_ACTIONS, DeceptionAction, RewardBreakdown, SessionState

# Reward weights and safety caps
DWELL_STEP_CAP_SEC = 60.0
DWELL_WEIGHT_PER_SEC = 0.05  # Max +3.0 per step for human-like sessions
MITRE_TECHNIQUE_BONUS = 2.5
MITRE_STEP_CAP = 10.0
HONEYTOKEN_INTERACTION_BONUS = 4.0
CROSS_SERVICE_PIVOT_BONUS = 6.0
ABRUPT_DISCONNECT_PENALTY = -5.0
BOT_WASTE_LURE_OR_DEPTH_PENALTY = -2.5
BOT_WASTE_CROSS_SERVICE_PENALTY = -2.0


def compute_reward(
    prev_state: SessionState,
    action: DeceptionAction | int,
    next_state: SessionState,
    done: bool = False,
    *,
    abrupt_disconnect: bool = False,
    newly_observed_mitre_count: Optional[int] = None,
    honeytoken_triggered_this_step: Optional[bool] = None,
    pivot_detected_this_step: Optional[bool] = None,
) -> RewardBreakdown:
    """Computes an explainable reward signal balancing intel capture vs. attacker suspicion."""
    act = DeceptionAction(int(action))

    # 1. Positive: dwell time delta (capped per step; zeroed out for obvious scanner spam)
    dwell_delta = max(0.0, float(next_state.session_duration_sec) - float(prev_state.session_duration_sec))
    dwell_capped = min(dwell_delta, DWELL_STEP_CAP_SEC)
    if is_automated_scanner(next_state) and not next_state.honeytoken_accessed:
        dwell_bonus = 0.0
    else:
        dwell_bonus = dwell_capped * DWELL_WEIGHT_PER_SEC

    # 2. Positive: newly observed unique MITRE ATT&CK techniques
    if newly_observed_mitre_count is not None:
        mitre_delta = max(0, int(newly_observed_mitre_count))
    else:
        mitre_delta = max(0, next_state.unique_mitre_techniques_count - prev_state.unique_mitre_techniques_count)
    mitre_bonus = min(MITRE_STEP_CAP, mitre_delta * MITRE_TECHNIQUE_BONUS)

    # 3. Positive: honeytoken / breadcrumb interaction
    htk_hit = (
        bool(honeytoken_triggered_this_step)
        if honeytoken_triggered_this_step is not None
        else (not prev_state.honeytoken_accessed and next_state.honeytoken_accessed)
    )
    honeytoken_bonus = HONEYTOKEN_INTERACTION_BONUS if htk_hit else 0.0

    # 4. Positive: cross-service lateral movement captured
    pivot_hit = (
        bool(pivot_detected_this_step)
        if pivot_detected_this_step is not None
        else (not prev_state.cross_service_pivot_detected and next_state.cross_service_pivot_detected)
    )
    pivot_bonus = CROSS_SERVICE_PIVOT_BONUS if pivot_hit else 0.0

    # 5. Negative: abrupt disconnect immediately following an aggressive action
    disconnect_penalty = 0.0
    if done and abrupt_disconnect and act in AGGRESSIVE_ACTIONS:
        disconnect_penalty = ABRUPT_DISCONNECT_PENALTY

    # 6. Negative: wasting expensive deception levers on obvious automated bots/scanners
    bot_penalty = 0.0
    if is_automated_scanner(prev_state):
        if act in (DeceptionAction.INJECT_LURE_FILE, DeceptionAction.INCREASE_DECEPTION_DEPTH):
            bot_penalty = BOT_WASTE_LURE_OR_DEPTH_PENALTY
        elif act == DeceptionAction.SURFACE_CROSS_SERVICE_BAIT:
            bot_penalty = BOT_WASTE_CROSS_SERVICE_PENALTY

    total = dwell_bonus + mitre_bonus + honeytoken_bonus + pivot_bonus + disconnect_penalty + bot_penalty

    return RewardBreakdown(
        dwell_time_bonus=round(dwell_bonus, 4),
        mitre_technique_bonus=round(mitre_bonus, 4),
        honeytoken_bonus=round(honeytoken_bonus, 4),
        cross_service_pivot_bonus=round(pivot_bonus, 4),
        abrupt_disconnect_penalty=round(disconnect_penalty, 4),
        bot_waste_penalty=round(bot_penalty, 4),
        total=round(total, 4),
    )
