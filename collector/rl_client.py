"""Opt-in, non-blocking, fail-open RL shadow loop client for the DRISHTI Event Forwarder.

Strictly decoupled from honeypot services and backend internals:
- Never modifies live honeypots (default mode='shadow').
- Never raises exceptions or stalls event forwarding / retry queues.
- Never logs raw ingest tokens, API keys, or honeytoken secrets.
"""

from __future__ import annotations

from collections import OrderedDict
from datetime import datetime, timezone
import time
from typing import Any, Callable, Dict, Iterable, List, Optional, Set
from urllib.parse import urlparse

import httpx

from shared.config import settings
from shared.event_schema import SecurityEvent
from shared.logger import get_logger

logger = get_logger("RLShadowClient")

_AUTH_EVENTS = frozenset({"login_attempt", "login_failed", "login_success", "auth_attempt", "auth_failed"})
_HONEYTOKEN_EVENTS = frozenset({"canary_triggered", "bait_credential_trigger", "credential_reuse", "honeytoken_trigger"})
_MAX_TRACKED_SESSIONS = 4096


def _normalize_service_type(event: SecurityEvent) -> str:
    raw = (event.source_service or event.protocol or "unknown").strip().lower()
    if "ssh" in raw or "cowrie" in raw:
        return "ssh"
    if "ftp" in raw:
        return "ftp"
    if "web" in raw or "http" in raw:
        return "web"
    if "db" in raw or "sql" in raw or "data" in raw or "postgres" in raw or "mysql" in raw:
        return "database"
    return "unknown"


def _parse_event_timestamp(raw_ts: str) -> float:
    try:
        return datetime.fromisoformat(raw_ts.replace("Z", "+00:00")).astimezone(timezone.utc).timestamp()
    except Exception:
        return time.time()


def derive_backend_base_url(
    backend_base_url: Optional[str],
    api_url: Optional[str],
) -> Optional[str]:
    """Extracts scheme://host[:port] base URL from explicit base URL or ingest endpoint URL."""
    if backend_base_url and backend_base_url.strip():
        return backend_base_url.strip().rstrip("/")
    if not api_url or not api_url.strip():
        return None
    parsed = urlparse(api_url.strip())
    if parsed.scheme and parsed.netloc:
        return f"{parsed.scheme}://{parsed.netloc}".rstrip("/")
    return None


class RLShadowClient:
    """Best-effort RL /decide and /feedback client for shadow-mode forwarder loops."""

    def __init__(
        self,
        *,
        enabled: Optional[bool] = None,
        mode: Optional[str] = None,
        backend_base_url: Optional[str] = None,
        ingest_token: Optional[str] = None,
        api_key: Optional[str] = None,
        timeout_seconds: Optional[float] = None,
        session_ttl_seconds: Optional[int] = None,
        max_sessions: int = _MAX_TRACKED_SESSIONS,
        http_client_factory: Optional[Callable[..., Any]] = None,
        clock: Callable[[], float] = time.monotonic,
    ):
        self.enabled = bool(settings.DRISHTI_RL_ENABLED if enabled is None else enabled)
        raw_mode = (settings.DRISHTI_RL_MODE if mode is None else mode) or "shadow"
        self.mode = raw_mode.strip().lower()
        self.backend_base_url = (backend_base_url or "").rstrip("/") or None
        self.ingest_token = ingest_token
        self.api_key = api_key
        self.timeout_seconds = float(
            settings.DRISHTI_RL_TIMEOUT_SECONDS if timeout_seconds is None else timeout_seconds
        )
        self.session_ttl_seconds = max(
            1,
            int(settings.DRISHTI_RL_SESSION_TTL_SECONDS if session_ttl_seconds is None else session_ttl_seconds),
        )
        self.max_sessions = max(1, int(max_sessions))
        self._http_client_factory = http_client_factory or httpx.Client
        self._clock = clock
        self._sessions: "OrderedDict[str, Dict[str, Any]]" = OrderedDict()

    def _headers(self) -> Dict[str, str]:
        headers = {
            "Content-Type": "application/json",
            "User-Agent": "Drishti-RL-Shadow-Client/1.0",
        }
        if self.ingest_token:
            headers["X-Drishti-Ingest-Token"] = self.ingest_token
        elif self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
            headers["X-API-Key"] = self.api_key
        return headers

    def _can_call_backend(self) -> bool:
        return bool(self.enabled and self.backend_base_url)

    def _build_snapshot(self, entry: Dict[str, Any]) -> Dict[str, Any]:
        duration_sec = max(0.0, float(entry["last_event_ts"]) - float(entry["first_event_ts"]))
        effective_minutes = max(duration_sec / 60.0, 0.1)
        event_count = int(entry["event_count"])
        auth_attempts = int(entry["auth_attempts"])
        auth_failures = int(entry["auth_failures"])
        return {
            "asset_type": entry["asset_type"],
            "session_duration_sec": round(duration_sec, 3),
            "event_count": event_count,
            "command_rate": round(event_count / effective_minutes, 3),
            "auth_failure_ratio": round(auth_failures / auth_attempts, 4) if auth_attempts > 0 else 0.0,
            "unique_mitre_techniques_count": int(entry["mitre_count"]),
            "honeytoken_accessed": bool(entry["honeytoken_hit"]),
            "cross_service_pivot_detected": bool(entry["pivot_hit"]),
        }

    def _update_session_entry(self, event: SecurityEvent) -> Optional[tuple[str, Dict[str, Any], bool, bool]]:
        meta = event.metadata or {}
        raw_sid = meta.get("session_id")
        if not raw_sid or not str(raw_sid).strip():
            return None
        session_id = str(raw_sid).strip()
        event_ts = _parse_event_timestamp(event.timestamp)
        now_mono = self._clock()

        entry = self._sessions.get(session_id)
        if entry is None:
            while len(self._sessions) >= self.max_sessions:
                self._sessions.popitem(last=False)
            entry = {
                "last_decision_id": None,
                "first_event_ts": event_ts,
                "last_event_ts": event_ts,
                "last_seen_monotonic": now_mono,
                "event_count": 0,
                "auth_attempts": 0,
                "auth_failures": 0,
                "mitre_ids": set(),
                "mitre_count": 0,
                "honeytoken_hit": False,
                "pivot_hit": False,
                "asset_type": _normalize_service_type(event),
                "asset_id": event.asset_id,
            }
            self._sessions[session_id] = entry
        else:
            self._sessions.move_to_end(session_id)
            entry["last_seen_monotonic"] = now_mono
            if event_ts < entry["first_event_ts"]:
                entry["first_event_ts"] = event_ts
            if event_ts > entry["last_event_ts"]:
                entry["last_event_ts"] = event_ts
            entry["asset_type"] = _normalize_service_type(event)
            entry["asset_id"] = event.asset_id

        entry["event_count"] += 1
        ev_type = (event.event_type or "").strip().lower()
        ev_status = (event.status or "").strip().lower()
        if ev_type in _AUTH_EVENTS:
            entry["auth_attempts"] += 1
            if ev_type == "login_failed" or ev_status == "failed":
                entry["auth_failures"] += 1

        mitre_ids: Set[str] = entry["mitre_ids"]
        raw_mitre = meta.get("mitre_techniques")
        if isinstance(raw_mitre, list):
            for item in raw_mitre:
                if isinstance(item, str) and item.strip():
                    mitre_ids.add(item.strip())
                elif isinstance(item, dict) and item.get("technique_id"):
                    mitre_ids.add(str(item["technique_id"]).strip())
        if mitre_ids:
            entry["mitre_count"] = max(int(entry["mitre_count"]), len(mitre_ids))

        prev_htk = bool(entry["honeytoken_hit"])
        prev_pivot = bool(entry["pivot_hit"])
        is_htk = bool(
            ev_type in _HONEYTOKEN_EVENTS
            or event.honeytoken_id
            or meta.get("canary_triggered")
            or meta.get("canary_file_read")
            or meta.get("bait_credential_triggered")
            or meta.get("honeytoken_id")
        )
        is_pivot = bool(meta.get("lateral_movement_detected") or meta.get("credential_reuse"))
        if is_htk:
            entry["honeytoken_hit"] = True
        if is_pivot:
            entry["pivot_hit"] = True

        htk_delta = is_htk and not prev_htk
        pivot_delta = is_pivot and not prev_pivot
        return session_id, entry, htk_delta, pivot_delta

    def _post_json(self, path: str, payload: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        if not self.backend_base_url:
            return None
        url = f"{self.backend_base_url}{path}"
        try:
            with self._http_client_factory(timeout=self.timeout_seconds) as client:
                resp = client.post(url, json=payload, headers=self._headers())
            if resp.status_code in (200, 201):
                try:
                    data = resp.json()
                    return data if isinstance(data, dict) else None
                except Exception:
                    return None
            logger.warning("RL call %s returned HTTP %d (fail-open)", path, resp.status_code)
            return None
        except Exception as exc:
            logger.warning("RL call %s failed safely (fail-open): %s", path, exc)
            return None

    def on_events_delivered(self, events: Iterable[SecurityEvent]) -> int:
        """Processes delivered events through best-effort shadow RL feedback/decide calls.

        Returns the number of /api/v1/rl/decide recommendations received.
        """
        if not self._can_call_backend():
            return 0

        decisions_received = 0
        for event in events:
            try:
                updated = self._update_session_entry(event)
                if updated is None:
                    continue
                session_id, entry, htk_delta, pivot_delta = updated
                snapshot = self._build_snapshot(entry)

                prior_decision_id = entry.get("last_decision_id")
                if prior_decision_id:
                    self._post_json(
                        "/api/v1/rl/feedback",
                        {
                            "session_id": session_id,
                            "decision_id": prior_decision_id,
                            "next_state_snapshot": snapshot,
                            "honeytoken_triggered_this_step": htk_delta,
                            "pivot_detected_this_step": pivot_delta,
                            "done": False,
                        },
                    )

                decide_payload: Dict[str, Any] = {
                    "session_id": session_id,
                    "asset_id": entry.get("asset_id"),
                    "state_snapshot": snapshot,
                    "explore": False,
                }
                result = self._post_json("/api/v1/rl/decide", decide_payload)
                if result and result.get("decision_id"):
                    entry["last_decision_id"] = str(result["decision_id"])
                    decisions_received += 1
                    logger.info(
                        "RL decision recorded: session_id=%s execution_mode=%s "
                        "recommended_action=%s executed_action=%s confidence=%s",
                        session_id,
                        result.get("execution_mode", self.mode),
                        result.get("recommended_action"),
                        result.get("action"),
                        result.get("confidence"),
                    )
            except Exception as exc:
                logger.warning("RL shadow hook skipped event safely (fail-open): %s", exc)
        return decisions_received

    def sweep_expired_sessions(self) -> int:
        """Evicts idle sessions (>= TTL) and sends best-effort terminal feedback (done=True)."""
        if not self._can_call_backend() or not self._sessions:
            return 0

        now_mono = self._clock()
        expired_ids: List[str] = [
            sid
            for sid, entry in self._sessions.items()
            if (now_mono - float(entry["last_seen_monotonic"])) >= self.session_ttl_seconds
        ]

        evicted = 0
        for sid in expired_ids:
            entry = self._sessions.pop(sid, None)
            if entry is None:
                continue
            evicted += 1
            last_decision_id = entry.get("last_decision_id")
            if last_decision_id:
                try:
                    self._post_json(
                        "/api/v1/rl/feedback",
                        {
                            "session_id": sid,
                            "decision_id": last_decision_id,
                            "next_state_snapshot": self._build_snapshot(entry),
                            "done": True,
                        },
                    )
                except Exception as exc:
                    logger.warning("RL terminal feedback failed safely for session %s: %s", sid, exc)
        return evicted
