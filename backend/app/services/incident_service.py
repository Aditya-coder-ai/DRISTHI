"""Incident Aggregation Engine (Session-to-Story) for DRISTHI."""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import PurePosixPath
from typing import Dict, List, Optional, Tuple
import uuid

from sqlalchemy import desc
from sqlalchemy.orm import Session

from backend.app.core.config import settings
from backend.app.core.logging import logger
from backend.app.models.event import AttackEvent
from backend.app.models.incident import Incident
from backend.app.models.mitre import MitreMapping
from backend.app.models.tenant import Tenant
from backend.app.schemas.incident import (
    AlertTier,
    IncidentStatus,
    TIER_MAX_SCORE,
    ThreatAssessment,
    VALID_WEBHOOK_THRESHOLDS,
    tier_rank,
)
from backend.app.utils.timestamps import ensure_utc

_ACTIVE_INCIDENT_STATUSES = (IncidentStatus.OPEN.value, IncidentStatus.INVESTIGATING.value)
_INCIDENT_SCAN_LIMIT = 100
_NOISE_BACKFILL_LIMIT = 200


@dataclass
class AggregationResult:
    incident: Optional[Incident]
    action: Optional[str]  # "created", "updated", or None (for unlinked NOISE)
    should_dispatch_webhook: bool = False
    webhook_tier: Optional[str] = None
    webhook_event_name: Optional[str] = None


def _short_filename(event: AttackEvent) -> Optional[str]:
    meta = event.metadata_ or {}
    act = event.activity or {}
    raw = act.get("filename") or meta.get("filename") or act.get("path") or meta.get("path")
    if not raw or not isinstance(raw, str):
        return None
    name = PurePosixPath(raw.replace("\\", "/")).name
    return name if name and name not in (".", "..") else raw


def _build_kill_chain_summary(incident: Incident, events: List[AttackEvent]) -> str:
    """Generates a concise, secret-free 1-2 sentence kill-chain narrative."""
    ordered = sorted(events, key=lambda e: ensure_utc(e.timestamp))
    ip = incident.attacker_ip

    failed_count = sum(
        1 for e in ordered
        if (e.event_type or "").lower() in ("login_failed", "login_attempt") and (e.status or "").lower() == "failed"
    )
    steps: List[str] = []
    seen_steps = set()

    def add_step(text: str) -> None:
        if text not in seen_steps:
            seen_steps.add(text)
            steps.append(text)

    if failed_count >= 3:
        add_step(f"performed {failed_count} failed login attempts")

    for ev in ordered:
        ev_type = (ev.event_type or "").lower()
        svc = (ev.source_service or ev.asset_id or "service").upper()
        meta = ev.metadata_ or {}
        act = ev.activity or {}

        if ev_type == "login_success":
            add_step(f"logged into {ev.asset_id} ({svc})")
        elif ev_type in ("file_download", "file_upload"):
            fname = _short_filename(ev) or "a decoy file"
            verb = "downloaded" if ev_type == "file_download" else "uploaded"
            add_step(f"{verb} {fname} on {ev.asset_id}")
        elif ev_type == "command_execution":
            cmd_raw = str(act.get("command") or meta.get("command") or "").strip()
            if cmd_raw:
                cmd_token = cmd_raw.split()[0][:32]
                add_step(f"executed shell commands ({cmd_token}) on {ev.asset_id}")
            else:
                add_step(f"executed shell commands on {ev.asset_id}")
        elif ev_type == "query_execution":
            add_step(f"executed SQL queries on {ev.asset_id} ({svc})")
        elif ev_type == "database_enumeration":
            add_step(f"enumerated databases on {ev.asset_id}")
        elif ev_type == "suspicious_request":
            add_step(f"probed {ev.asset_id} ({svc}) for exposed paths")
        elif meta.get("lateral_movement_detected"):
            lm = meta.get("lateral_movement") or {}
            src_asset = lm.get("source_asset_id") or "a decoy service"
            tgt_asset = lm.get("target_asset_id") or ev.asset_id
            add_step(f"pivoted from {src_asset} to {tgt_asset} using bait credentials")
        elif ev_type in ("canary_triggered", "credential_reuse") or meta.get("canary_triggered") or meta.get("credential_reuse"):
            add_step(f"triggered honeytoken credentials on {ev.asset_id} ({svc})")

    if not steps:
        assets_str = ", ".join(incident.assets_touched or []) or "deceptive assets"
        steps.append(f"interacted with {assets_str}")

    if len(steps) == 1:
        action_clause = steps[0]
    elif len(steps) == 2:
        action_clause = f"{steps[0]} and {steps[1]}"
    else:
        shown = steps[:4]
        action_clause = ", ".join(shown[:-1]) + f", and {shown[-1]}"

    sentence_1 = f"Attacker {ip} {action_clause}."
    mitre_count = len(incident.mitre_techniques or [])
    if mitre_count > 0:
        sentence_2 = (
            f"Classified as {incident.severity} (risk score {incident.risk_score}/100) "
            f"across {len(incident.assets_touched or [])} asset(s) with {mitre_count} mapped MITRE technique(s)."
        )
        return f"{sentence_1} {sentence_2}"
    return f"{sentence_1} Classified as {incident.severity} (risk score {incident.risk_score}/100)."


def _compute_risk_score(
    severity: str,
    max_event_score: int,
    assets_count: int,
    mitre_count: int,
) -> int:
    """Computes bounded cumulative risk score capped strictly inside the incident's tier band."""
    bonus = min(10, 2 * max(0, assets_count - 1) + 2 * max(0, mitre_count - 1))
    cap = TIER_MAX_SCORE.get(severity, 100)
    return min(cap, max(1, max_event_score + bonus))


class IncidentAggregationService:
    """Groups scored security events into evolving tenant-scoped Incidents."""

    def __init__(self, db: Session):
        self.db = db

    def get_tenant_webhook_threshold(self, tenant_id: str) -> str:
        """Returns tenant-configured webhook alert threshold, defaulting to HIGH."""
        tenant = self.db.query(Tenant).filter(Tenant.tenant_id == tenant_id).first()
        if tenant and tenant.webhook_alert_threshold:
            clean = tenant.webhook_alert_threshold.strip().upper()
            if clean in VALID_WEBHOOK_THRESHOLDS:
                return clean
        fallback = (settings.DEFAULT_WEBHOOK_ALERT_THRESHOLD or AlertTier.HIGH.value).strip().upper()
        return fallback if fallback in VALID_WEBHOOK_THRESHOLDS else AlertTier.HIGH.value

    def _find_active_incident(
        self,
        event: AttackEvent,
        honeytoken_id: Optional[str],
    ) -> Optional[Incident]:
        """Finds the most recent open/investigating incident inside the correlation window."""
        event_ts = ensure_utc(event.timestamp)
        window_seconds = max(1, int(settings.INCIDENT_CORRELATION_WINDOW_SECONDS))
        window_start = event_ts - timedelta(seconds=window_seconds)

        candidates = self.db.query(Incident).filter(
            Incident.tenant_id == event.tenant_id,
            Incident.status.in_(_ACTIVE_INCIDENT_STATUSES),
        ).order_by(desc(Incident.last_seen_at)).limit(_INCIDENT_SCAN_LIMIT).all()

        # Pass 1: exact attacker_ip match within window
        for inc in candidates:
            inc_last = ensure_utc(inc.last_seen_at)
            inc_first = ensure_utc(inc.first_seen_at)
            if inc.attacker_ip == event.source_ip and (
                window_start <= inc_last <= event_ts + timedelta(seconds=window_seconds)
                and inc_first <= event_ts + timedelta(seconds=window_seconds)
                and abs((event_ts - inc_last).total_seconds()) <= window_seconds
            ):
                return inc

        # Pass 2: shared active honeytoken_id (distributed attacker IP pivot)
        if honeytoken_id:
            for inc in candidates:
                inc_last = ensure_utc(inc.last_seen_at)
                if (
                    honeytoken_id in (inc.honeytokens_used or [])
                    and abs((event_ts - inc_last).total_seconds()) <= window_seconds
                ):
                    return inc

        return None

    def _backfill_recent_noise_events(self, incident: Incident, trigger_event: AttackEvent) -> List[AttackEvent]:
        """Links recent unlinked NOISE events from the same tenant + IP onto a newly created Incident."""
        event_ts = ensure_utc(trigger_event.timestamp)
        window_start = event_ts - timedelta(seconds=max(1, int(settings.INCIDENT_CORRELATION_WINDOW_SECONDS)))

        candidates = self.db.query(AttackEvent).filter(
            AttackEvent.tenant_id == trigger_event.tenant_id,
            AttackEvent.source_ip == trigger_event.source_ip,
            AttackEvent.incident_id.is_(None),
            AttackEvent.event_id != trigger_event.event_id,
        ).order_by(desc(AttackEvent.timestamp)).limit(_NOISE_BACKFILL_LIMIT).all()

        backfilled: List[AttackEvent] = []
        for cand in candidates:
            cand_ts = ensure_utc(cand.timestamp)
            if window_start <= cand_ts <= event_ts:
                cand.incident_id = incident.id
                backfilled.append(cand)
        return backfilled

    def _collect_event_mitre_ids(self, event_ids: List[str]) -> List[str]:
        if not event_ids:
            return []
        rows = self.db.query(MitreMapping.technique_id).filter(
            MitreMapping.event_id.in_(event_ids)
        ).all()
        return sorted({r[0] for r in rows if r[0]})

    def aggregate_event(
        self,
        event: AttackEvent,
        assessment: ThreatAssessment,
    ) -> AggregationResult:
        """Persists event score/tier and creates or updates its enclosing Incident.

        Does NOT commit; caller (IngestionService) commits atomically.
        """
        event.threat_score = assessment.score
        event.alert_tier = assessment.tier.value

        # Single NOISE events are logged for telemetry only — never spam incidents/WS/webhooks
        if assessment.tier == AlertTier.NOISE:
            self.db.flush()
            return AggregationResult(incident=None, action=None)

        meta = event.metadata_ or {}
        raw_token_id = meta.get("honeytoken_id") or (meta.get("lateral_movement") or {}).get("honeytoken_id")
        honeytoken_id = str(raw_token_id).strip() if raw_token_id else None

        now = datetime.now(timezone.utc)
        event_ts = ensure_utc(event.timestamp)
        incident = self._find_active_incident(event, honeytoken_id)

        if incident is None:
            incident = Incident(
                id=f"inc-{uuid.uuid4().hex[:12]}",
                tenant_id=event.tenant_id,
                attacker_ip=event.source_ip,
                status=IncidentStatus.OPEN.value,
                severity=assessment.tier.value,
                risk_score=assessment.score,
                mitre_techniques=[],
                assets_touched=[event.asset_id],
                honeytokens_used=[honeytoken_id] if honeytoken_id else [],
                event_count=1,
                highest_webhook_tier=None,
                summary="",
                first_seen_at=event_ts,
                last_seen_at=event_ts,
                created_at=now,
                updated_at=now,
            )
            self.db.add(incident)
            self.db.flush()

            event.incident_id = incident.id
            backfilled = self._backfill_recent_noise_events(incident, event)
            all_events = backfilled + [event]

            # Merge assets, first/last timestamps, and MITRE techniques
            assets: List[str] = []
            for ev in sorted(all_events, key=lambda x: ensure_utc(x.timestamp)):
                if ev.asset_id and ev.asset_id not in assets:
                    assets.append(ev.asset_id)
            if backfilled:
                earliest = min(ensure_utc(e.timestamp) for e in all_events)
                incident.first_seen_at = earliest

            mitre_ids = self._collect_event_mitre_ids([e.event_id for e in all_events])
            max_score = max(int(e.threat_score or 0) for e in all_events)

            incident.assets_touched = list(assets)
            incident.mitre_techniques = list(mitre_ids)
            incident.event_count = len(all_events)
            incident.risk_score = _compute_risk_score(
                incident.severity, max_score, len(assets), len(mitre_ids)
            )
            incident.summary = _build_kill_chain_summary(incident, all_events)
            action = "created"
            webhook_event_name = "incident.created"
        else:
            event.incident_id = incident.id
            # Merge into existing active incident
            prev_severity = incident.severity
            if tier_rank(assessment.tier.value) > tier_rank(prev_severity):
                incident.severity = assessment.tier.value

            inc_first = ensure_utc(incident.first_seen_at)
            inc_last = ensure_utc(incident.last_seen_at)
            if event_ts < inc_first:
                incident.first_seen_at = event_ts
            if event_ts > inc_last:
                incident.last_seen_at = event_ts

            assets = list(incident.assets_touched or [])
            if event.asset_id and event.asset_id not in assets:
                assets.append(event.asset_id)
            incident.assets_touched = assets

            tokens_used = list(incident.honeytokens_used or [])
            if honeytoken_id and honeytoken_id not in tokens_used:
                tokens_used.append(honeytoken_id)
            incident.honeytokens_used = tokens_used

            self.db.flush()
            linked_events = self.db.query(AttackEvent).filter(
                AttackEvent.incident_id == incident.id
            ).order_by(AttackEvent.timestamp.asc()).all()

            mitre_ids = self._collect_event_mitre_ids([e.event_id for e in linked_events])
            max_score = max((int(e.threat_score or 0) for e in linked_events), default=assessment.score)

            incident.mitre_techniques = list(mitre_ids)
            incident.event_count = len(linked_events)
            incident.risk_score = _compute_risk_score(
                incident.severity, max_score, len(assets), len(mitre_ids)
            )
            incident.summary = _build_kill_chain_summary(incident, linked_events)
            incident.updated_at = now
            action = "updated"
            webhook_event_name = (
                "incident.escalated"
                if tier_rank(incident.severity) > tier_rank(prev_severity)
                else "incident.updated"
            )

        # Determine deduplicated webhook dispatch decision
        tenant_threshold = self.get_tenant_webhook_threshold(event.tenant_id)
        should_dispatch = False
        dispatch_tier: Optional[str] = None
        if tier_rank(incident.severity) >= tier_rank(tenant_threshold):
            if incident.highest_webhook_tier is None or tier_rank(incident.severity) > tier_rank(incident.highest_webhook_tier):
                should_dispatch = True
                dispatch_tier = incident.severity
                incident.highest_webhook_tier = incident.severity

        self.db.flush()

        logger.info(
            "Aggregated event %s into incident_id=%s (action=%s, tier=%s, score=%d, webhook=%s)",
            event.event_id,
            incident.id,
            action,
            incident.severity,
            incident.risk_score,
            should_dispatch,
        )

        return AggregationResult(
            incident=incident,
            action=action,
            should_dispatch_webhook=should_dispatch,
            webhook_tier=dispatch_tier,
            webhook_event_name=webhook_event_name,
        )
