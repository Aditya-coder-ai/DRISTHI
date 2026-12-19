"""Tenant-isolated orchestration service for the Phase 3 RL Adaptive Deception Engine."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
import uuid

import numpy as np
from sqlalchemy import desc, func
from sqlalchemy.orm import Session

from backend.app.core.config import settings
from backend.app.core.exceptions import (
    CrossTenantAccessDeniedException,
    ResourceNotFoundException,
)
from backend.app.core.logging import logger
from backend.app.core.security import sanitize_credentials
from backend.app.models.asset import DeceptiveAsset
from backend.app.models.attacker import AttackerProfile
from backend.app.models.breadcrumb import LateralMovementIncident
from backend.app.models.event import AttackEvent
from backend.app.models.incident import Incident
from backend.app.models.mitre import MitreMapping
from backend.app.models.rl import RLDecisionLog, RLExperienceLog, RLTenantPolicy
from backend.app.models.session import AttackerSession
from backend.app.schemas.breadcrumb import BreadcrumbCreate, BreadcrumbHoneytokenGenerateSpec
from backend.app.schemas.honeytoken import HoneytokenGenerateRequest
from backend.app.schemas.rl import (
    RLDecideRequest,
    RLFeedbackRequest,
    RLPolicyConfigUpdate,
    RLStateSnapshotInput,
)
from backend.app.services.breadcrumb_service import BreadcrumbConflictError, BreadcrumbService
from backend.app.services.honeytoken_service import HoneytokenService
from backend.app.services.webhook_service import WebhookDeliveryService
from backend.app.websocket.manager import ws_manager
from rl_engine.features import build_session_state, normalize_asset_type
from rl_engine.guardrails import CONTEXTUAL_LURES, apply_guardrails
from rl_engine.policies import (
    DEFAULT_SERVING_ALPHA,
    AdaptiveRLPolicy,
    DeceptionPolicy,
    RuleBaselinePolicy,
    load_policy_artifact,
)
from rl_engine.reward import compute_reward
from rl_engine.schemas import (
    ACTION_DIM,
    DeceptionAction,
    ExecutionMode,
    GuardrailConfig,
    SessionState,
)

# Read-only cache of the versioned base artifact keyed by (resolved_path, mtime_ns).
# Callers MUST always call .clone() before any mutation or tenant binding.
_BASE_ARTIFACT_CACHE: Dict[Tuple[str, int], AdaptiveRLPolicy] = {}

_FORBIDDEN_BROADCAST_TERMS = (
    "password",
    "passwd",
    "secret",
    "private_key",
    "access_key",
    "connection_string",
    "raw_creds",
    "generated_credentials",
    "token_value",
)


def _strip_secret_fields(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Defense-in-depth recursive sanitizer allowing only masked token references."""
    cleaned: Dict[str, Any] = {}
    for key, val in (payload or {}).items():
        lk = str(key).lower()
        if lk == "token_value_masked":
            cleaned[key] = val
            continue
        if any(term in lk for term in _FORBIDDEN_BROADCAST_TERMS) and not lk.endswith(("_masked", "_length", "_hash")):
            continue
        if isinstance(val, dict):
            cleaned[key] = _strip_secret_fields(val)
        else:
            cleaned[key] = val
    return sanitize_credentials(cleaned)


def load_cached_base_artifact(artifact_path: Optional[str] = None) -> Optional[AdaptiveRLPolicy]:
    """Safely loads and caches the immutable base LinUCB artifact if present on disk."""
    raw_path = artifact_path or settings.RL_DEFAULT_ARTIFACT_PATH
    if not raw_path:
        return None
    target = Path(raw_path)
    if not target.exists():
        return None
    try:
        stat = target.stat()
        cache_key = (str(target.resolve()), stat.st_mtime_ns)
        cached = _BASE_ARTIFACT_CACHE.get(cache_key)
        if cached is not None:
            return cached
        loaded = load_policy_artifact(target)
        _BASE_ARTIFACT_CACHE.clear()
        _BASE_ARTIFACT_CACHE[cache_key] = loaded
        return loaded
    except Exception as exc:
        logger.warning("Failed to load RL base artifact from %s: %s", target, exc)
        return None


class RLService:
    """Strictly tenant-scoped RL decisioning, guardrail enforcement, feedback, and audit service."""

    def __init__(
        self,
        db: Session,
        tenant_id: str,
        *,
        artifact_path: Optional[str] = None,
    ):
        self.db = db
        self.tenant_id = tenant_id.strip()
        self.artifact_path = artifact_path

    # ------------------------------------------------------------------
    # Tenant Policy Configuration & Model Loading
    # ------------------------------------------------------------------

    def _default_execution_mode(self) -> str:
        raw = (settings.RL_DEFAULT_EXECUTION_MODE or ExecutionMode.SHADOW.value).strip().lower()
        valid = {m.value for m in ExecutionMode}
        return raw if raw in valid else ExecutionMode.SHADOW.value

    def get_policy_record(self) -> Optional[RLTenantPolicy]:
        return (
            self.db.query(RLTenantPolicy)
            .filter(RLTenantPolicy.tenant_id == self.tenant_id)
            .first()
        )

    def get_policy_config(self) -> Dict[str, Any]:
        """Returns tenant RL config (safe shadow defaults if not yet persisted)."""
        record = self.get_policy_record()
        base_artifact = load_cached_base_artifact(self.artifact_path)

        if record is not None:
            data = record.to_dict()
            data["artifact_loaded"] = (record.model_state is not None) or (base_artifact is not None)
            if not data["evaluation_metrics"] and base_artifact is not None:
                data["evaluation_metrics"] = base_artifact.eval_metrics or {}
            return data

        return {
            "tenant_id": self.tenant_id,
            "execution_mode": self._default_execution_mode(),
            "policy_type": "linucb" if base_artifact is not None else "rule_baseline",
            "policy_version": base_artifact.policy_version if base_artifact is not None else "rule-baseline-v1",
            "max_lures_per_session": 2,
            "max_depth_increases_per_session": 2,
            "max_cross_service_baits_per_session": 1,
            "tarpit_min_ms": 300,
            "tarpit_max_ms": 800,
            "exploration_alpha": DEFAULT_SERVING_ALPHA,
            "online_learning_enabled": False,
            "has_custom_model_state": False,
            "artifact_loaded": base_artifact is not None,
            "evaluation_metrics": base_artifact.eval_metrics if base_artifact is not None else {},
            "updated_at": None,
        }

    def update_policy_config(self, payload: RLPolicyConfigUpdate) -> Dict[str, Any]:
        """Creates or updates this tenant's RL execution mode and guardrail configuration."""
        record = self.get_policy_record()
        now = datetime.now(timezone.utc)
        base_artifact = load_cached_base_artifact(self.artifact_path)

        if record is None:
            record = RLTenantPolicy(
                tenant_id=self.tenant_id,
                execution_mode=self._default_execution_mode(),
                policy_type="linucb" if base_artifact is not None else "rule_baseline",
                policy_version=base_artifact.policy_version if base_artifact is not None else "rule-baseline-v1",
                max_lures_per_session=2,
                max_depth_increases_per_session=2,
                max_cross_service_baits_per_session=1,
                tarpit_min_ms=300,
                tarpit_max_ms=800,
                exploration_alpha=DEFAULT_SERVING_ALPHA,
                online_learning_enabled=False,
                evaluation_metrics=(base_artifact.eval_metrics if base_artifact is not None else {}),
                created_at=now,
                updated_at=now,
            )
            self.db.add(record)

        updates = payload.model_dump(exclude_unset=True)
        merged_min = updates.get("tarpit_min_ms", record.tarpit_min_ms)
        merged_max = updates.get("tarpit_max_ms", record.tarpit_max_ms)
        if merged_min > merged_max:
            raise ValueError(f"tarpit_min_ms ({merged_min}) must be <= tarpit_max_ms ({merged_max})")

        for field, value in updates.items():
            if value is not None:
                setattr(record, field, value)

        if payload.policy_type == "rule_baseline":
            record.policy_version = "rule-baseline-v1"
        elif payload.policy_type == "linucb" and base_artifact is not None and record.model_state is None:
            record.policy_version = base_artifact.policy_version
            record.evaluation_metrics = base_artifact.eval_metrics or {}

        record.updated_at = now
        self.db.commit()
        self.db.refresh(record)
        return self.get_policy_config()

    def _build_guardrail_config(self, cfg: Dict[str, Any]) -> GuardrailConfig:
        return GuardrailConfig(
            max_lures_per_session=int(cfg["max_lures_per_session"]),
            max_depth_increases_per_session=int(cfg["max_depth_increases_per_session"]),
            max_cross_service_baits_per_session=int(cfg["max_cross_service_baits_per_session"]),
            tarpit_min_ms=int(cfg["tarpit_min_ms"]),
            tarpit_max_ms=int(cfg["tarpit_max_ms"]),
        )

    def _load_active_policy(self, record: Optional[RLTenantPolicy], cfg: Dict[str, Any]) -> DeceptionPolicy:
        """Loads this tenant's isolated policy instance (never sharing mutable weights)."""
        policy_type = str(cfg["policy_type"]).lower()
        if policy_type == "rule_baseline":
            return RuleBaselinePolicy(policy_version="rule-baseline-v1")

        # 1. Prefer tenant-isolated weights stored in DB
        if record is not None and record.model_state:
            try:
                policy = AdaptiveRLPolicy.from_state_dict(record.model_state)
                policy.alpha = float(cfg["exploration_alpha"])
                return policy
            except Exception as exc:
                logger.warning("Failed to deserialize RL model_state for tenant %s: %s", self.tenant_id, exc)

        # 2. Otherwise clone the immutable base artifact
        base_artifact = load_cached_base_artifact(self.artifact_path)
        if base_artifact is not None:
            cloned = base_artifact.clone()
            cloned.alpha = float(cfg["exploration_alpha"])
            return cloned

        # 3. Cold-start safe fallback
        return RuleBaselinePolicy(policy_version="rule-baseline-v1")

    # ------------------------------------------------------------------
    # State Extraction & Tenant Boundary Checks
    # ------------------------------------------------------------------

    def _require_tenant_session_if_exists(self, session_id: str) -> Optional[AttackerSession]:
        session = (
            self.db.query(AttackerSession)
            .filter(AttackerSession.session_id == session_id)
            .first()
        )
        if session is not None and session.tenant_id != self.tenant_id:
            raise CrossTenantAccessDeniedException(
                f"Access denied: session '{session_id}' belongs to another tenant"
            )
        return session

    def _require_tenant_asset_if_exists(self, asset_id: str) -> Optional[DeceptiveAsset]:
        asset = (
            self.db.query(DeceptiveAsset)
            .filter(DeceptiveAsset.asset_id == asset_id)
            .first()
        )
        if asset is not None and asset.tenant_id != self.tenant_id:
            raise CrossTenantAccessDeniedException(
                f"Access denied: asset '{asset_id}' belongs to another tenant"
            )
        return asset

    def _session_action_counts(self, session_id: str) -> Dict[int, int]:
        rows = (
            self.db.query(RLDecisionLog.executed_action_id, func.count(RLDecisionLog.decision_id))
            .filter(
                RLDecisionLog.tenant_id == self.tenant_id,
                RLDecisionLog.session_id == session_id,
            )
            .group_by(RLDecisionLog.executed_action_id)
            .all()
        )
        return {int(action_id): int(cnt) for action_id, cnt in rows}

    def _last_executed_action_id(self, session_id: str) -> int:
        last_row = (
            self.db.query(RLDecisionLog.executed_action_id)
            .filter(
                RLDecisionLog.tenant_id == self.tenant_id,
                RLDecisionLog.session_id == session_id,
            )
            .order_by(desc(RLDecisionLog.created_at))
            .first()
        )
        if last_row is None:
            return int(DeceptionAction.OBSERVE_PASSIVE)
        val = int(last_row[0])
        return val if 0 <= val < ACTION_DIM else int(DeceptionAction.OBSERVE_PASSIVE)

    def extract_session_state(
        self,
        session: AttackerSession,
        *,
        asset_id_hint: Optional[str] = None,
    ) -> Tuple[SessionState, Optional[AttackEvent], Optional[str]]:
        """Extracts a normalized SessionState strictly from this tenant's DB models."""
        events = (
            self.db.query(AttackEvent)
            .filter(
                AttackEvent.tenant_id == self.tenant_id,
                AttackEvent.session_id == session.session_id,
            )
            .order_by(AttackEvent.timestamp.asc())
            .all()
        )
        event_ids = [ev.event_id for ev in events]

        mitre_ids: List[str] = []
        if event_ids:
            m_rows = (
                self.db.query(MitreMapping.technique_id)
                .filter(MitreMapping.event_id.in_(event_ids))
                .all()
            )
            mitre_ids = [str(r[0]) for r in m_rows if r[0]]

        lm_exists = (
            self.db.query(LateralMovementIncident.incident_id)
            .filter(
                LateralMovementIncident.tenant_id == self.tenant_id,
                (
                    (LateralMovementIncident.source_session_id == session.session_id)
                    | (LateralMovementIncident.target_session_id == session.session_id)
                ),
            )
            .first()
            is not None
        )

        incident_risk: Optional[float] = None
        incident_ids = [ev.incident_id for ev in events if ev.incident_id]
        if incident_ids:
            inc = (
                self.db.query(Incident)
                .filter(Incident.tenant_id == self.tenant_id, Incident.id.in_(incident_ids))
                .order_by(desc(Incident.risk_score))
                .first()
            )
            if inc is not None:
                incident_risk = float(inc.risk_score or 0.0)

        attacker_risk: Optional[float] = None
        if session.attacker_id:
            atk = (
                self.db.query(AttackerProfile)
                .filter(
                    AttackerProfile.tenant_id == self.tenant_id,
                    AttackerProfile.attacker_id == session.attacker_id,
                )
                .first()
            )
            if atk is not None:
                attacker_risk = float(atk.risk_score or 0.0)

        latest_event = events[-1] if events else None
        resolved_asset_id = asset_id_hint or (latest_event.asset_id if latest_event else None)

        primary_service: Optional[str] = None
        if latest_event and latest_event.source_service:
            primary_service = latest_event.source_service
        elif session.services_accessed:
            primary_service = session.services_accessed[-1]
        elif resolved_asset_id:
            asset = (
                self.db.query(DeceptiveAsset)
                .filter(
                    DeceptiveAsset.tenant_id == self.tenant_id,
                    DeceptiveAsset.asset_id == resolved_asset_id,
                )
                .first()
            )
            if asset is not None:
                primary_service = asset.asset_type

        event_dicts = [
            {
                "event_type": ev.event_type,
                "status": ev.status,
                "source_service": ev.source_service,
                "threat_score": ev.threat_score,
                "activity": ev.activity or {},
                "metadata": ev.metadata_ or {},
            }
            for ev in events
        ]

        prev_action_id = self._last_executed_action_id(session.session_id)
        state = build_session_state(
            primary_service=primary_service,
            first_seen=session.first_seen,
            last_seen=session.last_seen,
            events=event_dicts,
            mitre_technique_ids=mitre_ids,
            has_lateral_movement_incident=lm_exists,
            incident_risk_score=incident_risk,
            attacker_risk_score=attacker_risk,
            previous_action_id=prev_action_id,
            session_event_count_override=session.event_count,
            services_accessed=session.services_accessed or [],
        )
        return state, latest_event, resolved_asset_id

    @staticmethod
    def _overlay_snapshot(base: SessionState, snapshot: RLStateSnapshotInput) -> SessionState:
        merged = base.model_dump()
        for key, value in snapshot.model_dump(exclude_unset=True).items():
            if value is not None:
                merged[key] = value
        return SessionState(**merged)

    @staticmethod
    def _state_from_snapshot(snapshot: RLStateSnapshotInput, prev_action_id: int) -> SessionState:
        raw = snapshot.model_dump(exclude_none=True)
        raw.setdefault("previous_action_id", prev_action_id)
        return SessionState(**raw)

    # ------------------------------------------------------------------
    # Active-Mode Side Effects (Strictly Masked & Tenant-Scoped)
    # ------------------------------------------------------------------

    def _find_source_asset(self, asset_id_hint: Optional[str], asset_type: str) -> Optional[DeceptiveAsset]:
        if asset_id_hint:
            asset = (
                self.db.query(DeceptiveAsset)
                .filter(
                    DeceptiveAsset.tenant_id == self.tenant_id,
                    DeceptiveAsset.asset_id == asset_id_hint,
                )
                .first()
            )
            if asset is not None:
                return asset

        assets = (
            self.db.query(DeceptiveAsset)
            .filter(
                DeceptiveAsset.tenant_id == self.tenant_id,
                DeceptiveAsset.status == "active",
            )
            .all()
        )
        for asset in assets:
            if normalize_asset_type(asset.asset_type) == asset_type:
                return asset
        return assets[0] if assets else None

    def _find_target_asset(self, source_asset_id: str, preferred_type: str) -> Optional[DeceptiveAsset]:
        candidates = (
            self.db.query(DeceptiveAsset)
            .filter(
                DeceptiveAsset.tenant_id == self.tenant_id,
                DeceptiveAsset.status == "active",
                DeceptiveAsset.asset_id != source_asset_id,
            )
            .all()
        )
        for cand in candidates:
            if normalize_asset_type(cand.asset_type) == preferred_type:
                return cand
        return candidates[0] if candidates else None

    def _execute_active_side_effects(
        self,
        *,
        executed_action: DeceptionAction,
        directive_payload: Dict[str, Any],
        state: SessionState,
        session: Optional[AttackerSession],
        latest_event: Optional[AttackEvent],
        asset_id: Optional[str],
        decision_id: str,
    ) -> Dict[str, Any]:
        """Executes safe, tenant-scoped side effects without ever returning raw secrets."""
        payload = dict(directive_payload)

        if executed_action == DeceptionAction.INJECT_LURE_FILE:
            source_asset = self._find_source_asset(asset_id, state.asset_type)
            if source_asset is not None:
                try:
                    asset_key = state.asset_type if state.asset_type in CONTEXTUAL_LURES else "unknown"
                    token_type = str(payload.get("token_type") or "api_token")
                    filename = str(payload.get("filename") or CONTEXTUAL_LURES[asset_key][0]["filename"])
                    placement_path = str(payload.get("placement_path") or f"/tmp/{filename}")
                    htk_svc = HoneytokenService(self.db, self.tenant_id)
                    req = HoneytokenGenerateRequest(
                        asset_id=source_asset.asset_id,
                        token_type=token_type,
                        name=f"RL Lure {filename} ({decision_id[-6:]})",
                        description="Auto-provisioned canary lure via RL adaptive deception engine",
                        metadata={
                            "filename": filename,
                            "placement_path": placement_path,
                            "planted_by": "rl_engine",
                            "decision_id": decision_id,
                            "session_id": session.session_id if session else None,
                        },
                    )
                    token, _raw_creds_discarded = htk_svc.generate_honeytoken(req)
                    payload.update(
                        {
                            "asset_id": source_asset.asset_id,
                            "honeytoken_id": token.token_id,
                            "token_value_masked": token.token_value_masked,
                            "provisioning_status": "created",
                        }
                    )
                except Exception as exc:
                    logger.warning("RL lure honeytoken provisioning failed safely: %s", exc)
                    payload["provisioning_status"] = "skipped"
            else:
                payload["provisioning_status"] = "skipped_no_tenant_asset"

        elif executed_action == DeceptionAction.SURFACE_CROSS_SERVICE_BAIT:
            source_asset = self._find_source_asset(asset_id, state.asset_type)
            preferred_type = str(payload.get("preferred_target_service") or "database")
            target_asset = (
                self._find_target_asset(source_asset.asset_id, preferred_type)
                if source_asset is not None
                else None
            )
            if source_asset is not None and target_asset is not None:
                try:
                    placement_path = f"/home/ops/.config/service_link_{decision_id[-6:]}.conf"
                    bc_token_type = (
                        "database_credential"
                        if normalize_asset_type(target_asset.asset_type) == "database"
                        else "ssh_credential"
                        if normalize_asset_type(target_asset.asset_type) == "ssh"
                        else "api_token"
                    )
                    bc_svc = BreadcrumbService(self.db, self.tenant_id)
                    bc_req = BreadcrumbCreate(
                        source_asset_id=source_asset.asset_id,
                        target_asset_id=target_asset.asset_id,
                        placement_path=placement_path,
                        description="Cross-service bait surfaced by RL adaptive deception engine",
                        generate_honeytoken=BreadcrumbHoneytokenGenerateSpec(
                            token_type=bc_token_type,
                            name=f"RL Bait {source_asset.asset_id}->{target_asset.asset_id} ({decision_id[-6:]})",
                            metadata={
                                "planted_by": "rl_engine",
                                "decision_id": decision_id,
                            },
                        ),
                    )
                    link, honeytoken, _artifact_discarded = bc_svc.create_breadcrumb(bc_req)
                    payload.update(
                        {
                            "breadcrumb_link_id": link.id,
                            "source_asset_id": source_asset.asset_id,
                            "target_asset_id": target_asset.asset_id,
                            "honeytoken_id": honeytoken.token_id,
                            "token_value_masked": honeytoken.token_value_masked,
                            "placement_path": link.placement_path,
                            "provisioning_status": "created",
                        }
                    )
                except (BreadcrumbConflictError, Exception) as exc:
                    logger.warning("RL cross-service breadcrumb creation failed safely: %s", exc)
                    payload["provisioning_status"] = "skipped"
            else:
                payload["provisioning_status"] = "skipped_no_distinct_target"

        elif executed_action == DeceptionAction.ESCALATE_CONTAINMENT:
            if session is not None:
                session.status = "escalated"
                session.updated_at = datetime.now(timezone.utc)
            if latest_event is not None and latest_event.incident_id:
                try:
                    WebhookDeliveryService.dispatch_incident_async(
                        {
                            "incident_id": latest_event.incident_id,
                            "event_id": latest_event.event_id,
                            "tier": "CRITICAL",
                            "event_name": "rl.containment_escalated",
                        }
                    )
                    payload["containment_webhook"] = "dispatched_incident_webhook"
                except Exception as exc:
                    logger.warning("RL containment incident webhook dispatch failed safely: %s", exc)
                    payload["containment_webhook"] = "failed_safe"
            elif latest_event is not None:
                try:
                    WebhookDeliveryService.dispatch_async({"event_id": latest_event.event_id})
                    payload["containment_webhook"] = "dispatched_event_webhook"
                except Exception as exc:
                    logger.warning("RL containment event webhook dispatch failed safely: %s", exc)
                    payload["containment_webhook"] = "failed_safe"
            else:
                payload["containment_webhook"] = "skipped_no_source_event"

        return _strip_secret_fields(payload)

    # ------------------------------------------------------------------
    # Public Core Workflows
    # ------------------------------------------------------------------

    def decide(self, req: RLDecideRequest) -> RLDecisionLog:
        """Evaluates policy for a session, enforces tenant guardrails, logs & broadcasts."""
        session = self._require_tenant_session_if_exists(req.session_id)
        if req.asset_id:
            self._require_tenant_asset_if_exists(req.asset_id)

        if session is None and req.state_snapshot is None:
            raise ResourceNotFoundException(
                f"Session '{req.session_id}' not found for tenant '{self.tenant_id}'. "
                "Provide state_snapshot for pre-ingestion evaluation."
            )

        latest_event: Optional[AttackEvent] = None
        resolved_asset_id = req.asset_id
        prev_action_id = self._last_executed_action_id(req.session_id)

        if session is not None:
            base_state, latest_event, db_asset_id = self.extract_session_state(
                session, asset_id_hint=req.asset_id
            )
            resolved_asset_id = req.asset_id or db_asset_id
            state = (
                self._overlay_snapshot(base_state, req.state_snapshot)
                if req.state_snapshot is not None
                else base_state
            )
        else:
            state = self._state_from_snapshot(req.state_snapshot, prev_action_id=prev_action_id)  # type: ignore[arg-type]

        record = self.get_policy_record()
        cfg = self.get_policy_config()
        mode = ExecutionMode(cfg["execution_mode"])
        guardrail_cfg = self._build_guardrail_config(cfg)
        policy = self._load_active_policy(record, cfg)

        # Compute policy recommendation:
        # Pure exploitation (effective_alpha=0.0) whenever online_learning_enabled=False or mode != ACTIVE.
        # Only explore using the tenant's configured exploration_alpha (never inheriting training alpha=4.0).
        allow_explore = bool(
            req.explore
            and mode == ExecutionMode.ACTIVE
            and cfg.get("online_learning_enabled", False)
        )
        effective_alpha = float(cfg["exploration_alpha"]) if allow_explore else 0.0
        if isinstance(policy, AdaptiveRLPolicy):
            decision = policy.select_action(
                state,
                explore=allow_explore,
                alpha_override=effective_alpha,
            )
        else:
            decision = policy.select_action(state, explore=allow_explore)

        # Check distinct target asset availability strictly inside this tenant
        source_asset = self._find_source_asset(resolved_asset_id, state.asset_type)
        has_distinct_target = (
            self._find_target_asset(
                source_asset.asset_id,
                "database" if state.asset_type != "database" else "ssh",
            )
            is not None
            if source_asset is not None
            else False
        )

        # Enforce server-side per-session rate limits & mode guardrails
        session_counts = self._session_action_counts(req.session_id)
        guardrail_result = apply_guardrails(
            decision=decision,
            execution_mode=mode,
            state=state,
            config=guardrail_cfg,
            session_action_counts=session_counts,
            has_distinct_target_asset=has_distinct_target,
        )

        decision_id = f"rld-{uuid.uuid4().hex[:12]}"
        directive_payload = guardrail_result.directive_payload
        if mode == ExecutionMode.ACTIVE:
            directive_payload = self._execute_active_side_effects(
                executed_action=guardrail_result.executed_action,
                directive_payload=directive_payload,
                state=state,
                session=session,
                latest_event=latest_event,
                asset_id=resolved_asset_id,
                decision_id=decision_id,
            )
        else:
            directive_payload = _strip_secret_fields(directive_payload)

        now = datetime.now(timezone.utc)
        log_entry = RLDecisionLog(
            decision_id=decision_id,
            tenant_id=self.tenant_id,
            session_id=req.session_id,
            asset_id=resolved_asset_id,
            policy_version=decision.policy_version,
            policy_type=decision.policy_type,
            execution_mode=mode.value,
            state_vector=[round(float(v), 6) for v in state.to_vector().tolist()],
            state_snapshot=state.to_snapshot(),
            recommended_action_id=int(guardrail_result.recommended_action),
            recommended_action=guardrail_result.recommended_action.name,
            executed_action_id=int(guardrail_result.executed_action),
            executed_action=guardrail_result.executed_action.name,
            guardrail_override=guardrail_result.guardrail_override,
            guardrail_reason=guardrail_result.guardrail_reason,
            action_scores=decision.action_scores,
            confidence=decision.confidence,
            directive_payload=directive_payload,
            reasoning=guardrail_result.reasoning,
            created_at=now,
        )
        self.db.add(log_entry)
        self.db.commit()
        self.db.refresh(log_entry)

        # Broadcast redacted rl.action_selected event over WebSocket
        ws_frame = {
            "type": "rl.action_selected",
            "tenant_id": self.tenant_id,
            "data": {
                "decision_id": log_entry.decision_id,
                "tenant_id": self.tenant_id,
                "session_id": log_entry.session_id,
                "asset_id": log_entry.asset_id,
                "action": log_entry.executed_action,
                "action_id": log_entry.executed_action_id,
                "recommended_action": log_entry.recommended_action,
                "execution_mode": log_entry.execution_mode,
                "guardrail_override": log_entry.guardrail_override,
                "guardrail_reason": log_entry.guardrail_reason,
                "confidence": log_entry.confidence,
                "policy_version": log_entry.policy_version,
                "directive_payload": _strip_secret_fields(log_entry.directive_payload or {}),
                "reasoning": log_entry.reasoning,
                "timestamp": now.isoformat(),
            },
        }
        try:
            ws_manager.broadcast_sync(ws_frame)
        except Exception as ws_exc:
            logger.debug("WebSocket broadcast failed safely for rl.action_selected: %s", ws_exc)

        return log_entry

    def record_feedback(
        self,
        req: RLFeedbackRequest,
        *,
        bound_asset_id: Optional[str] = None,
    ) -> Tuple[RLExperienceLog, bool, bool]:
        """Computes reward from step/terminal outcome and persists tenant-scoped ExperienceLog.

        Idempotent on (tenant_id, decision_id) when decision_id is provided.
        Returns: (experience_log, model_updated, created)
        """
        session = self._require_tenant_session_if_exists(req.session_id)

        decision_log: Optional[RLDecisionLog] = None
        if req.decision_id:
            decision_log = (
                self.db.query(RLDecisionLog)
                .filter(RLDecisionLog.decision_id == req.decision_id)
                .first()
            )
            if decision_log is None:
                raise ResourceNotFoundException(f"Decision '{req.decision_id}' not found")
            if decision_log.tenant_id != self.tenant_id:
                raise CrossTenantAccessDeniedException(
                    f"Access denied: decision '{req.decision_id}' belongs to another tenant"
                )
            if decision_log.session_id != req.session_id:
                raise CrossTenantAccessDeniedException(
                    f"Access denied: decision '{req.decision_id}' does not belong to session '{req.session_id}'"
                )
            if bound_asset_id and decision_log.asset_id and decision_log.asset_id != bound_asset_id:
                raise CrossTenantAccessDeniedException(
                    f"Ingest token is bound to asset '{bound_asset_id}' and cannot submit feedback for '{decision_log.asset_id}'"
                )

            existing_exp = (
                self.db.query(RLExperienceLog)
                .filter(
                    RLExperienceLog.tenant_id == self.tenant_id,
                    RLExperienceLog.decision_id == req.decision_id,
                )
                .first()
            )
            if existing_exp is not None:
                return existing_exp, False, False
        else:
            decision_log = (
                self.db.query(RLDecisionLog)
                .filter(
                    RLDecisionLog.tenant_id == self.tenant_id,
                    RLDecisionLog.session_id == req.session_id,
                )
                .order_by(desc(RLDecisionLog.created_at))
                .first()
            )

        # Resolve previous state & executed action
        if req.prev_state is not None:
            prev_state = req.prev_state
        elif decision_log is not None and decision_log.state_snapshot:
            snap = dict(decision_log.state_snapshot)
            snap.pop("previous_action", None)
            prev_state = SessionState(**snap)
        elif session is not None:
            prev_state, _, _ = self.extract_session_state(session)
        else:
            prev_state = SessionState()

        if req.action_id is not None:
            action_id = int(req.action_id)
        elif decision_log is not None:
            action_id = int(decision_log.executed_action_id)
        else:
            action_id = int(DeceptionAction.OBSERVE_PASSIVE)

        # Resolve next state
        if req.next_state is not None:
            next_state = req.next_state
        elif session is not None:
            db_next, _, _ = self.extract_session_state(session)
            next_state = (
                self._overlay_snapshot(db_next, req.next_state_snapshot)
                if req.next_state_snapshot is not None
                else db_next
            )
        elif req.next_state_snapshot is not None:
            next_state = self._overlay_snapshot(prev_state, req.next_state_snapshot)
        else:
            next_state = prev_state.model_copy()

        breakdown = compute_reward(
            prev_state=prev_state,
            action=action_id,
            next_state=next_state,
            done=req.done,
            abrupt_disconnect=req.abrupt_disconnect,
            newly_observed_mitre_count=req.newly_observed_mitre_count,
            honeytoken_triggered_this_step=req.honeytoken_triggered_this_step,
            pivot_detected_this_step=req.pivot_detected_this_step,
        )

        record = self.get_policy_record()
        cfg = self.get_policy_config()
        policy_version = (
            decision_log.policy_version if decision_log is not None else str(cfg["policy_version"])
        )

        now = datetime.now(timezone.utc)
        exp_entry = RLExperienceLog(
            experience_id=f"rle-{uuid.uuid4().hex[:12]}",
            tenant_id=self.tenant_id,
            session_id=req.session_id,
            decision_id=decision_log.decision_id if decision_log is not None else None,
            state_vector=[round(float(v), 6) for v in prev_state.to_vector().tolist()],
            action=action_id,
            action_name=DeceptionAction(action_id).name,
            reward=breakdown.total,
            reward_breakdown=breakdown.model_dump(),
            next_state_vector=[round(float(v), 6) for v in next_state.to_vector().tolist()],
            done=req.done,
            policy_version=policy_version,
            created_at=now,
        )
        self.db.add(exp_entry)

        # Optional tenant-isolated online LinUCB update (never mutates shared base artifact)
        model_updated = False
        if (
            record is not None
            and record.online_learning_enabled
            and str(record.policy_type).lower() == "linucb"
        ):
            if record.model_state:
                tenant_policy = AdaptiveRLPolicy.from_state_dict(record.model_state)
            else:
                base_artifact = load_cached_base_artifact(self.artifact_path)
                tenant_policy = (
                    base_artifact.clone()
                    if base_artifact is not None
                    else AdaptiveRLPolicy(
                        alpha=float(record.exploration_alpha),
                        policy_version=f"{record.policy_version}-tenant",
                    )
                )
            tenant_policy.update_vector(
                np.asarray(prev_state.to_vector(), dtype=np.float64),
                action_id,
                breakdown.total,
            )
            record.model_state = tenant_policy.to_state_dict()
            record.updated_at = now
            model_updated = True

        self.db.commit()
        self.db.refresh(exp_entry)
        return exp_entry, model_updated, True

    def list_decisions(
        self,
        *,
        page: int = 1,
        page_size: int = 20,
        session_id: Optional[str] = None,
        execution_mode: Optional[str] = None,
        action: Optional[str] = None,
    ) -> Tuple[List[RLDecisionLog], int]:
        """Lists recent decision logs strictly scoped to this tenant."""
        query = self.db.query(RLDecisionLog).filter(RLDecisionLog.tenant_id == self.tenant_id)
        if session_id:
            query = query.filter(RLDecisionLog.session_id == session_id.strip())
        if execution_mode:
            query = query.filter(RLDecisionLog.execution_mode == execution_mode.strip().lower())
        if action:
            query = query.filter(RLDecisionLog.executed_action == action.strip().upper())

        total = query.count()
        items = (
            query.order_by(desc(RLDecisionLog.created_at))
            .offset((page - 1) * page_size)
            .limit(page_size)
            .all()
        )
        return items, total
