"""Safety guardrails, execution-mode enforcement, and directive payload builders."""

from __future__ import annotations

from typing import Any, Dict, List, Mapping, Optional

from rl_engine.schemas import (
    DeceptionAction,
    ExecutionMode,
    GuardrailConfig,
    GuardrailResult,
    PolicyDecision,
    SessionState,
)

# Non-secret contextual lure templates per honeypot type
CONTEXTUAL_LURES: Dict[str, List[Dict[str, str]]] = {
    "ssh": [
        {"filename": "aws_prod_keys.txt", "placement_path": "/home/ops/.aws/aws_prod_keys.txt", "token_type": "aws_iam"},
        {"filename": ".env", "placement_path": "/opt/app/.env", "token_type": "api_token"},
    ],
    "ftp": [
        {"filename": "payroll_backup.sql", "placement_path": "/backups/finance/payroll_backup.sql", "token_type": "database_credential"},
        {"filename": "aws_prod_keys.txt", "placement_path": "/exports/cloud/aws_prod_keys.txt", "token_type": "aws_iam"},
    ],
    "web": [
        {"filename": ".env", "placement_path": "/var/www/admin/.env", "token_type": "api_token"},
        {"filename": "config_backup.json", "placement_path": "/admin/backups/config_backup.json", "token_type": "api_token"},
    ],
    "database": [
        {"filename": "payroll_backup.sql", "placement_path": "public.payroll_backup_exports", "token_type": "database_credential"},
        {"filename": "service_accounts.csv", "placement_path": "internal.service_accounts_canary", "token_type": "api_token"},
    ],
    "unknown": [
        {"filename": ".env", "placement_path": "/tmp/.env", "token_type": "api_token"},
        {"filename": "aws_prod_keys.txt", "placement_path": "/tmp/aws_prod_keys.txt", "token_type": "aws_iam"},
    ],
}

DEPTH_PROFILES: Dict[str, Dict[str, Any]] = {
    "ssh": {
        "unlock_paths": ["/opt/internal/releases", "/srv/backups/archive", "/etc/deploy"],
        "depth_level_increment": 1,
    },
    "ftp": {
        "unlock_paths": ["/archive/2026-q3", "/finance/reconciliation", "/internal/snapshots"],
        "depth_level_increment": 1,
    },
    "web": {
        "hidden_endpoints": ["/admin/internal/metrics", "/admin/api/v1/exports", "/admin/debug/status"],
        "depth_level_increment": 1,
    },
    "database": {
        "decoy_tables": ["internal.audit_tokens", "finance.ledger_archive", "ops.replication_peers"],
        "depth_level_increment": 1,
    },
    "unknown": {
        "unlock_paths": ["/internal/archive"],
        "depth_level_increment": 1,
    },
}


def compute_tarpit_ms(state: SessionState, config: GuardrailConfig) -> int:
    """Computes a realistic, bounded response delay in milliseconds."""
    lo = int(config.tarpit_min_ms)
    hi = int(config.tarpit_max_ms)
    # Slightly higher latency for high-rate or high-risk sessions, staying subtle and bounded
    rate_factor = min(1.0, state.command_rate / 40.0)
    risk_factor = min(1.0, state.current_risk_score / 100.0)
    blend = 0.6 * rate_factor + 0.4 * risk_factor
    raw_ms = int(round(lo + blend * (hi - lo)))
    return max(lo, min(hi, raw_ms))


def build_directive_payload(
    action: DeceptionAction,
    state: SessionState,
    config: GuardrailConfig,
    *,
    lure_index: int = 0,
    extra_payload: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Builds exact, non-secret, non-destructive execution parameters for a honeypot."""
    asset_key = state.asset_type if state.asset_type in CONTEXTUAL_LURES else "unknown"

    if action == DeceptionAction.OBSERVE_PASSIVE:
        payload: Dict[str, Any] = {"mode": "passive", "intervention": False}
    elif action == DeceptionAction.INJECT_LURE_FILE:
        candidates = CONTEXTUAL_LURES[asset_key]
        chosen = candidates[lure_index % len(candidates)]
        payload = {
            "mode": "inject_lure",
            "asset_type": asset_key,
            "filename": chosen["filename"],
            "placement_path": chosen["placement_path"],
            "token_type": chosen["token_type"],
            "non_destructive": True,
        }
    elif action == DeceptionAction.APPLY_LIGHT_TARPIT:
        payload = {
            "mode": "light_tarpit",
            "latency_ms": compute_tarpit_ms(state, config),
            "jitter_ms": 50,
            "non_destructive": True,
        }
    elif action == DeceptionAction.INCREASE_DECEPTION_DEPTH:
        profile = DEPTH_PROFILES.get(asset_key, DEPTH_PROFILES["unknown"])
        payload = {
            "mode": "increase_depth",
            "asset_type": asset_key,
            **profile,
            "non_destructive": True,
        }
    elif action == DeceptionAction.SURFACE_CROSS_SERVICE_BAIT:
        payload = {
            "mode": "surface_cross_service_bait",
            "source_asset_type": asset_key,
            "preferred_target_service": "database" if asset_key != "database" else "ssh",
            "non_destructive": True,
        }
    elif action == DeceptionAction.ESCALATE_CONTAINMENT:
        payload = {
            "mode": "escalate_containment",
            "keep_observable": True,
            "escalate_severity": "critical",
            "trigger_hmac_webhook": True,
            "non_destructive": True,
        }
    else:
        payload = {"mode": "passive", "intervention": False}

    if extra_payload:
        for k, v in extra_payload.items():
            # Defense in depth: never permit raw secrets in directive payloads
            lower = str(k).lower()
            if any(bad in lower for bad in ("password", "secret", "private_key", "connection_string", "access_key")):
                continue
            payload[k] = v

    return payload


def apply_guardrails(
    decision: PolicyDecision,
    execution_mode: ExecutionMode,
    state: SessionState,
    config: GuardrailConfig,
    session_action_counts: Optional[Mapping[int, int]] = None,
    *,
    has_distinct_target_asset: bool = True,
) -> GuardrailResult:
    """Enforces execution mode (disabled/shadow/active) and per-session safety caps."""
    counts = dict(session_action_counts or {})
    recommended = decision.action
    mode = ExecutionMode(execution_mode)

    if mode == ExecutionMode.DISABLED:
        return GuardrailResult(
            recommended_action=recommended,
            executed_action=DeceptionAction.OBSERVE_PASSIVE,
            execution_mode=mode,
            guardrail_override=(recommended != DeceptionAction.OBSERVE_PASSIVE),
            guardrail_reason="execution_mode_disabled",
            directive_payload={"mode": "disabled", "intervention": False},
            reasoning="RL engine is disabled for this tenant; returning OBSERVE_PASSIVE.",
        )

    if mode == ExecutionMode.SHADOW:
        return GuardrailResult(
            recommended_action=recommended,
            executed_action=DeceptionAction.OBSERVE_PASSIVE,
            execution_mode=mode,
            guardrail_override=(recommended != DeceptionAction.OBSERVE_PASSIVE),
            guardrail_reason="shadow_mode_observe_only",
            directive_payload={
                "mode": "observe_only",
                "intervention": False,
                "shadow_recommended_action": recommended.name,
            },
            reasoning=(
                f"Shadow mode active: policy recommended {recommended.name}, "
                f"but OBSERVE_PASSIVE was returned to keep live decoys untouched. ({decision.reasoning})"
            ),
        )

    # ACTIVE mode safety checks
    if int(recommended) not in set(config.allowed_actions):
        return GuardrailResult(
            recommended_action=recommended,
            executed_action=DeceptionAction.OBSERVE_PASSIVE,
            execution_mode=mode,
            guardrail_override=True,
            guardrail_reason="action_not_allowlisted",
            directive_payload=build_directive_payload(DeceptionAction.OBSERVE_PASSIVE, state, config),
            reasoning=f"Guardrail blocked non-allowlisted action {recommended.name}; falling back to OBSERVE_PASSIVE.",
        )

    if recommended == DeceptionAction.INJECT_LURE_FILE:
        used = int(counts.get(int(DeceptionAction.INJECT_LURE_FILE), 0))
        if used >= config.max_lures_per_session:
            return GuardrailResult(
                recommended_action=recommended,
                executed_action=DeceptionAction.OBSERVE_PASSIVE,
                execution_mode=mode,
                guardrail_override=True,
                guardrail_reason=f"max_lures_per_session_reached ({used}/{config.max_lures_per_session})",
                directive_payload=build_directive_payload(DeceptionAction.OBSERVE_PASSIVE, state, config),
                reasoning=(
                    f"Rate limit enforced: {used}/{config.max_lures_per_session} lure injections already issued "
                    "for this session; falling back to OBSERVE_PASSIVE."
                ),
            )
        directive = build_directive_payload(recommended, state, config, lure_index=used)
        return GuardrailResult(
            recommended_action=recommended,
            executed_action=recommended,
            execution_mode=mode,
            guardrail_override=False,
            guardrail_reason=None,
            directive_payload=directive,
            reasoning=decision.reasoning,
        )

    if recommended == DeceptionAction.INCREASE_DECEPTION_DEPTH:
        used = int(counts.get(int(DeceptionAction.INCREASE_DECEPTION_DEPTH), 0))
        if used >= config.max_depth_increases_per_session:
            return GuardrailResult(
                recommended_action=recommended,
                executed_action=DeceptionAction.OBSERVE_PASSIVE,
                execution_mode=mode,
                guardrail_override=True,
                guardrail_reason=(
                    f"max_depth_increases_per_session_reached ({used}/{config.max_depth_increases_per_session})"
                ),
                directive_payload=build_directive_payload(DeceptionAction.OBSERVE_PASSIVE, state, config),
                reasoning=(
                    f"Rate limit enforced: {used}/{config.max_depth_increases_per_session} depth increases already "
                    "issued for this session; falling back to OBSERVE_PASSIVE."
                ),
            )

    if recommended == DeceptionAction.SURFACE_CROSS_SERVICE_BAIT:
        used = int(counts.get(int(DeceptionAction.SURFACE_CROSS_SERVICE_BAIT), 0))
        if used >= config.max_cross_service_baits_per_session:
            return GuardrailResult(
                recommended_action=recommended,
                executed_action=DeceptionAction.OBSERVE_PASSIVE,
                execution_mode=mode,
                guardrail_override=True,
                guardrail_reason=(
                    f"max_cross_service_baits_per_session_reached ({used}/{config.max_cross_service_baits_per_session})"
                ),
                directive_payload=build_directive_payload(DeceptionAction.OBSERVE_PASSIVE, state, config),
                reasoning=(
                    f"Rate limit enforced: {used}/{config.max_cross_service_baits_per_session} cross-service baits "
                    "already surfaced; falling back to OBSERVE_PASSIVE."
                ),
            )
        if not has_distinct_target_asset:
            return GuardrailResult(
                recommended_action=recommended,
                executed_action=DeceptionAction.OBSERVE_PASSIVE,
                execution_mode=mode,
                guardrail_override=True,
                guardrail_reason="no_distinct_target_asset_available",
                directive_payload=build_directive_payload(DeceptionAction.OBSERVE_PASSIVE, state, config),
                reasoning="No distinct target decoy asset found for tenant; falling back to OBSERVE_PASSIVE.",
            )

    directive = build_directive_payload(recommended, state, config)
    return GuardrailResult(
        recommended_action=recommended,
        executed_action=recommended,
        execution_mode=mode,
        guardrail_override=False,
        guardrail_reason=None,
        directive_payload=directive,
        reasoning=decision.reasoning,
    )
