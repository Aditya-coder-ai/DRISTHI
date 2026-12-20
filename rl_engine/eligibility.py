"""Defensive action eligibility rules for ATT&CK-aware LinUCB v2.

Enforces safety constraints and policy restrictions BEFORE action selection so
ineligible actions can never be picked by argmax. Deliberately does NOT assume a
one-to-one mapping between ATT&CK tactics and defensive actions.
"""

from __future__ import annotations

from typing import Dict, List, Mapping, Optional, Tuple

from rl_engine.attack_features import parse_tactics
from rl_engine.schemas import DeceptionAction, GuardrailConfig, SessionState

_HIGH_SEVERITY_TACTICS = frozenset({"Lateral Movement", "Exfiltration"})


def compute_eligible_actions(
    state: SessionState,
    config: GuardrailConfig,
    session_action_counts: Optional[Mapping[int, int]] = None,
    *,
    has_distinct_target_asset: bool = True,
    allow_autonomous_containment: bool = False,
) -> Tuple[List[DeceptionAction], Dict[str, str]]:
    """Determines which defensive actions LinUCB v2 is permitted to consider.

    Returns:
        (eligible_actions, ineligible_reasons_by_action_name)
    """
    counts = dict(session_action_counts or {})
    allowlisted = set(config.allowed_actions)
    eligible: List[DeceptionAction] = []
    reasons: Dict[str, str] = {}

    observed_tactics = {
        t
        for raw in (state.observed_tactics or [])
        for t in parse_tactics(raw)
    }
    for raw_t, cnt in (state.tactic_counts or {}).items():
        if cnt > 0:
            observed_tactics.update(parse_tactics(raw_t))

    for action in DeceptionAction:
        if action == DeceptionAction.OBSERVE_PASSIVE:
            eligible.append(action)
            continue

        if int(action) not in allowlisted:
            reasons[action.name] = "action_not_allowlisted"
            continue

        if action == DeceptionAction.INJECT_LURE_FILE:
            used = int(counts.get(int(action), 0))
            if used >= config.max_lures_per_session:
                reasons[action.name] = f"max_lures_per_session_reached ({used}/{config.max_lures_per_session})"
                continue

        elif action == DeceptionAction.INCREASE_DECEPTION_DEPTH:
            used = int(counts.get(int(action), 0))
            if used >= config.max_depth_increases_per_session:
                reasons[action.name] = (
                    f"max_depth_increases_per_session_reached ({used}/{config.max_depth_increases_per_session})"
                )
                continue

        elif action == DeceptionAction.SURFACE_CROSS_SERVICE_BAIT:
            used = int(counts.get(int(action), 0))
            if used >= config.max_cross_service_baits_per_session:
                reasons[action.name] = (
                    f"max_cross_service_baits_per_session_reached ({used}/{config.max_cross_service_baits_per_session})"
                )
                continue
            if not has_distinct_target_asset:
                reasons[action.name] = "no_distinct_target_asset_available"
                continue

        elif action == DeceptionAction.ESCALATE_CONTAINMENT:
            # Never permit autonomous containment without explicit authorization & corroborating signal
            if not allow_autonomous_containment:
                reasons[action.name] = "autonomous_containment_not_authorized"
                continue
            has_escalation_signal = (
                state.current_risk_score >= 60.0
                or state.cross_service_pivot_detected
                or bool(observed_tactics & _HIGH_SEVERITY_TACTICS)
            )
            if not has_escalation_signal:
                reasons[action.name] = "insufficient_risk_or_tactic_signal_for_containment"
                continue

        eligible.append(action)

    # Guarantee OBSERVE_PASSIVE is always present as safe fallback
    if not eligible:
        eligible = [DeceptionAction.OBSERVE_PASSIVE]

    return eligible, reasons
