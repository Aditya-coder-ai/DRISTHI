"""Deterministic Alert Tiering & Threat Scoring Engine for DRISTHI."""

from datetime import timedelta
from typing import List, Optional
from sqlalchemy import desc
from sqlalchemy.orm import Session

from backend.app.core.config import settings
from backend.app.models.breadcrumb import BreadcrumbLink
from backend.app.models.event import AttackEvent
from backend.app.models.honeytoken import Honeytoken
from backend.app.schemas.breadcrumb import BreadcrumbStatus
from backend.app.schemas.honeytoken import HoneytokenStatus
from backend.app.schemas.incident import AlertTier, ThreatAssessment
from backend.app.services.breadcrumb_service import BreadcrumbCorrelationService
from backend.app.utils.timestamps import ensure_utc

_PRIVESC_EXFIL_CMD_TOKENS = (
    "sudo",
    "/etc/shadow",
    "chmod +s",
    "chmod u+s",
    "rm -rf",
    "curl ",
    "wget ",
    "scp ",
    "nc ",
    "ncat ",
    "netcat ",
    "exfil",
)
_PRIVESC_EXFIL_CMD_PREFIXES = ("curl", "wget", "scp", "nc", "ncat", "netcat")

_CRITICAL_SQL_TOKENS = ("drop table", "union select", "into outfile", "into dumpfile", "executive_compensation")
_SENSITIVE_SQL_TABLES = ("payroll", "customer_accounts", "transaction_history", "employee_records", "credentials")
_SENSITIVE_FILE_TOKENS = ("payroll", "backup", ".sql", ".env", ".csv", "secret", "credential", "passwd", "id_rsa", "shadow", ".conf")
_SENSITIVE_CMD_PATHS = (".env", "/etc/passwd", ".conf", "id_rsa", "authorized_keys", "credentials")
_FAILED_LOGIN_SCAN_LIMIT = 100


class AlertTieringService:
    """Scores every ingested security event on a 1-100 scale and assigns an alert tier."""

    def __init__(self, db: Session):
        self.db = db

    def _has_active_honeytoken_match(self, event: AttackEvent) -> bool:
        """Checks whether event metadata references an active/triggered honeytoken for this tenant."""
        meta = event.metadata_ or {}
        target_ts = ensure_utc(event.timestamp)
        token: Optional[Honeytoken] = None

        raw_token_id = meta.get("honeytoken_id")
        if raw_token_id:
            token = self.db.query(Honeytoken).filter(
                Honeytoken.token_id == str(raw_token_id).strip(),
                Honeytoken.tenant_id == event.tenant_id,
            ).first()
        elif meta.get("token_hash"):
            token = self.db.query(Honeytoken).filter(
                Honeytoken.token_hash == str(meta["token_hash"]).strip().lower(),
                Honeytoken.tenant_id == event.tenant_id,
            ).first()

        if not token:
            return False
        if token.status in (HoneytokenStatus.REVOKED.value, HoneytokenStatus.EXPIRED.value):
            return False
        if token.expires_at and ensure_utc(token.expires_at) <= target_ts:
            return False
        return True

    def _is_canary_file_read(self, event: AttackEvent) -> bool:
        """Returns True if the event accessed a canary placement path on its asset."""
        meta = event.metadata_ or {}
        if meta.get("canary_file_read"):
            return True

        links = self.db.query(BreadcrumbLink).filter(
            BreadcrumbLink.tenant_id == event.tenant_id,
            BreadcrumbLink.source_asset_id == event.asset_id,
            BreadcrumbLink.status.in_([BreadcrumbStatus.ACTIVE.value, BreadcrumbStatus.TRIGGERED.value]),
        ).all()
        for link in links:
            if BreadcrumbCorrelationService._matches_placement_path(event, link.placement_path):
                return True
        return False

    def _count_recent_failed_logins(self, event: AttackEvent) -> int:
        """Counts failed login events from the same tenant + source_ip inside the correlation window."""
        event_ts = ensure_utc(event.timestamp)
        window_start = event_ts - timedelta(seconds=max(1, int(settings.INCIDENT_CORRELATION_WINDOW_SECONDS)))

        candidates = self.db.query(AttackEvent).filter(
            AttackEvent.tenant_id == event.tenant_id,
            AttackEvent.source_ip == event.source_ip,
            AttackEvent.event_type.in_(["login_failed", "login_attempt"]),
            AttackEvent.status == "failed",
            AttackEvent.event_id != event.event_id,
        ).order_by(desc(AttackEvent.timestamp)).limit(_FAILED_LOGIN_SCAN_LIMIT).all()

        prior_count = 0
        for cand in candidates:
            cand_ts = ensure_utc(cand.timestamp)
            if window_start <= cand_ts <= event_ts:
                prior_count += 1
        return prior_count + 1

    def score_event(self, event: AttackEvent) -> ThreatAssessment:
        """Deterministically computes numeric threat score (1-100) and AlertTier for an event."""
        event_type = (event.event_type or "").strip().lower()
        status = (event.status or "").strip().lower()
        activity = event.activity or {}
        meta = event.metadata_ or {}

        command = str(activity.get("command") or meta.get("command") or meta.get("input") or "").strip().lower()
        query = str(activity.get("query") or meta.get("query") or "").strip().lower()
        path_text = " ".join(
            str(x)
            for x in (
                activity.get("path") or "",
                activity.get("filename") or "",
                meta.get("path") or "",
                meta.get("filename") or "",
                activity.get("url") or "",
                meta.get("url") or "",
            )
            if x
        ).lower()

        reasons: List[str] = []

        # --- CRITICAL (81-100) ---
        if meta.get("lateral_movement_detected"):
            return ThreatAssessment(
                score=95,
                tier=AlertTier.CRITICAL,
                reasons=["Cross-service breadcrumb lateral movement detected"],
            )

        if (
            event_type in ("canary_triggered", "credential_reuse")
            or meta.get("canary_triggered")
            or meta.get("credential_reuse")
            or self._has_active_honeytoken_match(event)
        ):
            return ThreatAssessment(
                score=90,
                tier=AlertTier.CRITICAL,
                reasons=["Active honeytoken or canary credential triggered/reused"],
            )

        if command and (
            any(tok in command for tok in _PRIVESC_EXFIL_CMD_TOKENS)
            or command.split()[0] in _PRIVESC_EXFIL_CMD_PREFIXES
        ):
            return ThreatAssessment(
                score=85,
                tier=AlertTier.CRITICAL,
                reasons=["Privilege escalation or data exfiltration command detected"],
            )

        if query and any(tok in query for tok in _CRITICAL_SQL_TOKENS):
            return ThreatAssessment(
                score=85,
                tier=AlertTier.CRITICAL,
                reasons=["High-risk SQL injection or destructive/exfiltration query detected"],
            )

        # --- HIGH (51-80) ---
        if self._is_canary_file_read(event):
            return ThreatAssessment(
                score=75,
                tier=AlertTier.HIGH,
                reasons=["Canary bait file read on deceptive asset"],
            )

        if event_type == "bait_credential_trigger" or meta.get("bait_credential_triggered"):
            return ThreatAssessment(
                score=75,
                tier=AlertTier.HIGH,
                reasons=["Bait credential interaction detected"],
            )

        if event_type in ("file_download", "file_upload"):
            score = 65
            reasons.append(f"File transfer event ({event_type})")
            if any(tok in path_text for tok in _SENSITIVE_FILE_TOKENS):
                score = min(80, score + 10)
                reasons.append("Sensitive decoy file targeted")
            return ThreatAssessment(score=score, tier=AlertTier.HIGH, reasons=reasons)

        if event_type == "command_execution" or command:
            score = 65
            reasons.append("Post-login shell command executed")
            if any(p in command for p in _SENSITIVE_CMD_PATHS):
                score = min(80, score + 5)
                reasons.append("Command accessed sensitive configuration path")
            return ThreatAssessment(score=score, tier=AlertTier.HIGH, reasons=reasons)

        if event_type == "query_execution" or query:
            score = 60
            reasons.append("SQL query executed on database decoy")
            if any(tbl in query for tbl in _SENSITIVE_SQL_TABLES):
                score = min(80, score + 15)
                reasons.append("Query accessed sensitive decoy table")
            return ThreatAssessment(score=score, tier=AlertTier.HIGH, reasons=reasons)

        # --- SUSPICIOUS (21-50) vs NOISE (1-20) ---
        if event_type in ("login_failed", "login_attempt") and status == "failed":
            failure_count = self._count_recent_failed_logins(event)
            threshold = max(2, int(settings.BRUTE_FORCE_FAILURE_THRESHOLD))
            if failure_count >= threshold:
                score = min(50, 25 + 2 * (failure_count - threshold + 1))
                return ThreatAssessment(
                    score=score,
                    tier=AlertTier.SUSPICIOUS,
                    reasons=[f"Repeated failed login brute-force ({failure_count} attempts in window)"],
                )
            return ThreatAssessment(
                score=10,
                tier=AlertTier.NOISE,
                reasons=["Isolated failed login attempt"],
            )

        if event_type == "database_enumeration":
            return ThreatAssessment(
                score=40,
                tier=AlertTier.SUSPICIOUS,
                reasons=["Database schema/table enumeration"],
            )

        if event_type == "http_404" or str(meta.get("status_code") or activity.get("status_code") or "") == "404":
            return ThreatAssessment(
                score=8,
                tier=AlertTier.NOISE,
                reasons=["Generic HTTP 404 scanner probe"],
            )

        if event_type == "suspicious_request":
            return ThreatAssessment(
                score=35,
                tier=AlertTier.SUSPICIOUS,
                reasons=["Suspicious web reconnaissance or directory probing"],
            )

        if event_type == "login_success":
            return ThreatAssessment(
                score=30,
                tier=AlertTier.SUSPICIOUS,
                reasons=["Valid honeypot login without follow-up commands"],
            )

        if event_type == "file_access":
            return ThreatAssessment(
                score=25,
                tier=AlertTier.SUSPICIOUS,
                reasons=["Decoy file access"],
            )

        if event_type in ("session_connect", "session_disconnect", "session_closed"):
            return ThreatAssessment(
                score=5,
                tier=AlertTier.NOISE,
                reasons=["Routine connection/session telemetry"],
            )

        return ThreatAssessment(
            score=5,
            tier=AlertTier.NOISE,
            reasons=["Baseline low-signal telemetry"],
        )
