"""Feature extraction and normalization helpers (pure Python, DB-free)."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from rl_engine.attack_features import (
    RECENT_WINDOW_SIZE,
    extract_mitre_stats_from_mappings,
    normalize_technique_id,
    parse_tactics,
)
from rl_engine.schemas import DeceptionAction, SessionState

_ASSET_TYPE_MAP = {
    "ssh": "ssh",
    "ssh_honeypot": "ssh",
    "cowrie": "ssh",
    "ftp": "ftp",
    "ftp_honeypot": "ftp",
    "web": "web",
    "http": "web",
    "https": "web",
    "http_honeypot": "web",
    "web_admin": "web",
    "database": "database",
    "db": "database",
    "postgresql": "database",
    "postgres": "database",
    "mysql": "database",
    "database_honeypot": "database",
}

_AUTH_EVENT_TYPES = frozenset({"login_attempt", "login_failed", "login_success", "auth_attempt", "auth_failed"})
_HONEYTOKEN_EVENT_TYPES = frozenset({"canary_triggered", "bait_credential_trigger", "credential_reuse"})


def _ensure_utc(dt: Any) -> datetime:
    if dt is None:
        return datetime.now(timezone.utc)
    if isinstance(dt, str):
        dt = datetime.fromisoformat(dt.replace("Z", "+00:00"))
    if getattr(dt, "tzinfo", None) is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def normalize_asset_type(raw: Optional[str]) -> str:
    """Normalizes backend source_service or asset_type strings to canonical honeypot categories."""
    if not raw:
        return "unknown"
    key = str(raw).strip().lower()
    if key in _ASSET_TYPE_MAP:
        return _ASSET_TYPE_MAP[key]
    if "ssh" in key:
        return "ssh"
    if "ftp" in key:
        return "ftp"
    if "web" in key or "http" in key:
        return "web"
    if "db" in key or "sql" in key or "data" in key:
        return "database"
    return "unknown"


def is_automated_scanner(state: SessionState) -> bool:
    """Classifies whether a session behaves like a high-rate automated scanner/brute-forcer."""
    if state.command_rate >= 20.0:
        return True
    if (
        state.auth_failure_ratio >= 0.8
        and state.event_count >= 5
        and state.unique_mitre_techniques_count <= 1
        and not state.honeytoken_accessed
        and not state.cross_service_pivot_detected
    ):
        return True
    return False


def is_human_interactive(state: SessionState) -> bool:
    """Classifies whether a session exhibits interactive human exploration."""
    if is_automated_scanner(state):
        return False
    if state.honeytoken_accessed or state.cross_service_pivot_detected:
        return True
    if state.unique_mitre_techniques_count >= 1 and state.command_rate < 20.0:
        return True
    if state.session_duration_sec >= 15.0 and state.event_count >= 2 and state.auth_failure_ratio < 0.7:
        return True
    return False


def apply_event_mitre_mappings(
    state: SessionState,
    mappings: Iterable[Tuple[Optional[str], Optional[str]]],
    *,
    recent_window: int = RECENT_WINDOW_SIZE,
) -> SessionState:
    """Incrementally updates a SessionState with (technique_id, tactic) pairs from an AttackEvent."""
    observed_techs = list(state.observed_techniques)
    observed_tech_set = set(observed_techs)
    observed_tactics = list(state.observed_tactics)
    observed_tactic_set = set(observed_tactics)
    tech_counts = dict(state.technique_counts)
    tactic_counts = dict(state.tactic_counts)
    recent_techs = list(state.recent_techniques)
    recent_tactics = list(state.recent_tactics)

    for raw_tid, raw_tactic in mappings:
        tid = normalize_technique_id(raw_tid)
        if tid:
            if tid not in observed_tech_set:
                observed_tech_set.add(tid)
                observed_techs.append(tid)
            tech_counts[tid] = int(tech_counts.get(tid, 0)) + 1
            if tid in recent_techs:
                recent_techs.remove(tid)
            recent_techs.append(tid)
            if len(recent_techs) > recent_window:
                recent_techs = recent_techs[-recent_window:]

        for tactic in parse_tactics(raw_tactic):
            if tactic not in observed_tactic_set:
                observed_tactic_set.add(tactic)
                observed_tactics.append(tactic)
            tactic_counts[tactic] = int(tactic_counts.get(tactic, 0)) + 1
            if tactic in recent_tactics:
                recent_tactics.remove(tactic)
            recent_tactics.append(tactic)
            if len(recent_tactics) > recent_window:
                recent_tactics = recent_tactics[-recent_window:]

    return state.model_copy(
        update={
            "unique_mitre_techniques_count": max(
                state.unique_mitre_techniques_count,
                len(observed_tech_set),
            ),
            "observed_techniques": observed_techs,
            "observed_tactics": observed_tactics,
            "technique_counts": tech_counts,
            "tactic_counts": tactic_counts,
            "recent_techniques": recent_techs,
            "recent_tactics": recent_tactics,
        }
    )


def build_session_state(
    *,
    primary_service: Optional[str],
    first_seen: Any,
    last_seen: Any,
    events: Sequence[Dict[str, Any]],
    mitre_technique_ids: Optional[Iterable[str]] = None,
    mitre_mappings: Optional[Iterable[Tuple[Optional[str], Optional[str]]]] = None,
    has_lateral_movement_incident: bool = False,
    incident_risk_score: Optional[float] = None,
    attacker_risk_score: Optional[float] = None,
    previous_action_id: int = int(DeceptionAction.OBSERVE_PASSIVE),
    session_event_count_override: Optional[int] = None,
    services_accessed: Optional[Sequence[str]] = None,
) -> SessionState:
    """Builds a normalized SessionState from plain event/session dictionaries."""
    start_dt = _ensure_utc(first_seen)
    end_dt = _ensure_utc(last_seen)
    duration_sec = max(0.0, (end_dt - start_dt).total_seconds())

    event_count = max(
        int(session_event_count_override) if session_event_count_override is not None else len(events),
        len(events),
    )

    # Compute command/event rate per minute using a floor of 0.1 min (6s) to prevent division blow-up
    effective_minutes = max(duration_sec / 60.0, 0.1)
    command_like_count = 0
    auth_attempts = 0
    auth_failures = 0
    honeytoken_accessed = False
    pivot_detected = bool(has_lateral_movement_incident)
    max_event_threat_score = 0.0
    derived_mitre_ids: Set[str] = set(mitre_technique_ids or ())

    inferred_service = primary_service
    for ev in events:
        if not inferred_service and ev.get("source_service"):
            inferred_service = ev.get("source_service")

        ev_type = str(ev.get("event_type") or "").strip().lower()
        ev_status = str(ev.get("status") or "").strip().lower()
        meta = ev.get("metadata") or {}
        activity = ev.get("activity") or {}

        if ev_type in _AUTH_EVENT_TYPES:
            auth_attempts += 1
            if ev_type == "login_failed" or ev_status == "failed":
                auth_failures += 1

        if ev_type in ("command_execution", "query_execution", "file_download", "file_upload", "suspicious_request", "database_enumeration") or activity.get("command") or activity.get("query"):
            command_like_count += 1

        if (
            ev_type in _HONEYTOKEN_EVENT_TYPES
            or meta.get("canary_triggered")
            or meta.get("canary_file_read")
            or meta.get("bait_credential_triggered")
            or meta.get("honeytoken_id")
        ):
            honeytoken_accessed = True

        if meta.get("lateral_movement_detected") or meta.get("credential_reuse"):
            pivot_detected = True

        score = ev.get("threat_score")
        if score is not None:
            try:
                max_event_threat_score = max(max_event_threat_score, float(score))
            except (TypeError, ValueError):
                pass

        for m in ev.get("mitre_techniques") or ():
            if isinstance(m, str) and m.strip():
                derived_mitre_ids.add(m.strip())
            elif isinstance(m, dict) and m.get("technique_id"):
                derived_mitre_ids.add(str(m["technique_id"]).strip())

    # If multiple distinct services were accessed in this session, count as pivot signal if accompanied by bait/reuse
    if services_accessed and len({normalize_asset_type(s) for s in services_accessed if s}) > 1 and honeytoken_accessed:
        pivot_detected = True

    activity_numerator = command_like_count if command_like_count >= max(1, event_count // 2) else event_count
    command_rate = float(activity_numerator) / effective_minutes if event_count > 0 else 0.0
    auth_failure_ratio = float(auth_failures) / float(auth_attempts) if auth_attempts > 0 else 0.0

    risk_candidates = [max_event_threat_score]
    if incident_risk_score is not None:
        risk_candidates.append(float(incident_risk_score))
    if max_event_threat_score <= 0.0 and incident_risk_score is None and attacker_risk_score is not None:
        risk_candidates.append(float(attacker_risk_score))
    current_risk_score = min(100.0, max(0.0, max(risk_candidates)))

    prev_action_val = int(previous_action_id) if 0 <= int(previous_action_id) < len(DeceptionAction) else 0

    # Aggregate chronological ATT&CK mappings (handles missing, multi-mapping, and multi-tactic strings)
    mapping_pairs: List[Tuple[Optional[str], Optional[str]]] = []
    if mitre_mappings is not None:
        mapping_pairs.extend(mitre_mappings)
    else:
        for ev in events:
            for m in ev.get("mitre_techniques") or ():
                if isinstance(m, dict) and m.get("technique_id"):
                    mapping_pairs.append((m.get("technique_id"), m.get("tactic")))
                elif isinstance(m, str) and m.strip():
                    mapping_pairs.append((m.strip(), None))
        if not mapping_pairs and mitre_technique_ids:
            mapping_pairs.extend((tid, None) for tid in mitre_technique_ids)

    attack_stats = extract_mitre_stats_from_mappings(mapping_pairs)
    for tid in attack_stats["observed_techniques"]:  # type: ignore[union-attr]
        derived_mitre_ids.add(tid)

    return SessionState(
        asset_type=normalize_asset_type(inferred_service),
        session_duration_sec=duration_sec,
        event_count=event_count,
        command_rate=command_rate,
        auth_failure_ratio=auth_failure_ratio,
        unique_mitre_techniques_count=len(derived_mitre_ids),
        honeytoken_accessed=honeytoken_accessed,
        cross_service_pivot_detected=pivot_detected,
        current_risk_score=current_risk_score,
        previous_action_id=prev_action_val,
        observed_techniques=attack_stats["observed_techniques"],  # type: ignore[arg-type]
        observed_tactics=attack_stats["observed_tactics"],        # type: ignore[arg-type]
        technique_counts=attack_stats["technique_counts"],        # type: ignore[arg-type]
        tactic_counts=attack_stats["tactic_counts"],              # type: ignore[arg-type]
        recent_techniques=attack_stats["recent_techniques"],      # type: ignore[arg-type]
        recent_tactics=attack_stats["recent_tactics"],            # type: ignore[arg-type]
    )
