"""SSH Threat Detection Rules for Person 3."""

from datetime import timedelta
from typing import List, Optional
from backend.app.threat_intelligence.detection.rules.base import BaseDetectionRule
from backend.app.threat_intelligence.detection.schemas import DetectionResult
from backend.app.threat_intelligence.schemas import IntelligenceEvent, ThreatEventCategory


class SSHBruteForceRule(BaseDetectionRule):
    """Detects repeated SSH authentication failures from a single IP address."""

    def __init__(self):
        super().__init__(
            rule_id="RULE-SSH-001",
            name="SSH Authentication Brute Force",
            description="Repeated failed SSH login attempts detected from a single IP within the correlation window.",
            category="SSH",
            severity="high",
            confidence=0.90,
            threshold=3,
            time_window_seconds=300,
        )

    def evaluate(self, event: IntelligenceEvent, history: List[IntelligenceEvent]) -> Optional[DetectionResult]:
        if not self.enabled or event.source_service != "ssh":
            return None

        # Check if current event is a failed login
        if event.status != "failed" and "fail" not in event.event_type.lower():
            return None

        cutoff = event.timestamp - timedelta(seconds=self.time_window_seconds)
        matching_events = [
            e for e in history
            if e.source_service == "ssh"
            and e.source_ip == event.source_ip
            and (e.status == "failed" or "fail" in e.event_type.lower())
            and e.timestamp >= cutoff
        ]

        if len(matching_events) >= self.threshold:
            attempted_users = list({e.username for e in matching_events if e.username})
            return DetectionResult(
                tenant_id=event.tenant_id,
                rule_id=self.rule_id,
                detection_category=self.category,
                title=f"SSH Brute Force from {event.source_ip}",
                description=f"Observed {len(matching_events)} failed SSH logins from IP {event.source_ip} targeting asset {event.asset_id}",
                severity=self.severity,
                confidence=self.confidence,
                related_event_ids=[e.event_id for e in matching_events],
                evidence={
                    "failure_count": len(matching_events),
                    "source_ip": event.source_ip,
                    "target_asset": event.asset_id,
                    "attempted_usernames": attempted_users,
                    "time_window_seconds": self.time_window_seconds,
                },
                timestamp=event.timestamp,
                source_ip=event.source_ip,
                asset_id=event.asset_id,
                source_service=event.source_service,
                username=event.username,
                session_id=event.session_id,
            )
        return None


class SSHPrivilegedCommandRule(BaseDetectionRule):
    """Detects execution of reconnaissance, privilege escalation, or destructive commands in SSH shell."""

    PRIVILEGED_TOKENS = [
        "sudo", "/etc/shadow", "/etc/passwd", "whoami", "id",
        "chmod +x", "chmod 777", "rm -rf", "curl", "wget", "nc", "netcat",
        "uname -a", "uname", "cat /etc/issue", "cat /var/financial_data"
    ]

    def __init__(self):
        super().__init__(
            rule_id="RULE-SSH-002",
            name="SSH Suspicious / Privileged Command Execution",
            description="Attacker executed a privileged, discovery, or lateral movement shell command in the SSH honeypot.",
            category="SSH",
            severity="high",
            confidence=0.95,
        )

    def evaluate(self, event: IntelligenceEvent, history: List[IntelligenceEvent]) -> Optional[DetectionResult]:
        if not self.enabled or event.source_service != "ssh":
            return None

        command = str(event.activity.get("command") or event.metadata.get("command") or "").strip().lower()
        if not command:
            return None

        matched_token = next((tok for tok in self.PRIVILEGED_TOKENS if tok in command), None)
        if matched_token:
            return DetectionResult(
                tenant_id=event.tenant_id,
                rule_id=self.rule_id,
                detection_category=self.category,
                title=f"Suspicious SSH Command '{matched_token}' by {event.source_ip}",
                description=f"Attacker executed privileged/discovery command '{command}' on simulated Linux server {event.asset_id}",
                severity=self.severity,
                confidence=self.confidence,
                related_event_ids=[event.event_id],
                evidence={
                    "command": command,
                    "matched_pattern": matched_token,
                    "source_ip": event.source_ip,
                    "asset_id": event.asset_id,
                    "username": event.username,
                },
                timestamp=event.timestamp,
                source_ip=event.source_ip,
                asset_id=event.asset_id,
                source_service=event.source_service,
                username=event.username,
                session_id=event.session_id,
            )
        return None


class SSHUserSprayingRule(BaseDetectionRule):
    """Detects multi-account credential spraying across SSH logins."""

    def __init__(self):
        super().__init__(
            rule_id="RULE-SSH-003",
            name="SSH Multi-Account Spraying",
            description="Attacker IP attempted authentication against multiple distinct usernames.",
            category="SSH",
            severity="high",
            confidence=0.85,
            threshold=3,
            time_window_seconds=600,
        )

    def evaluate(self, event: IntelligenceEvent, history: List[IntelligenceEvent]) -> Optional[DetectionResult]:
        if not self.enabled or event.source_service != "ssh" or not event.username:
            return None

        cutoff = event.timestamp - timedelta(seconds=self.time_window_seconds)
        matching_events = [
            e for e in history
            if e.source_service == "ssh"
            and e.source_ip == event.source_ip
            and e.username
            and e.timestamp >= cutoff
        ]

        distinct_users = {e.username for e in matching_events}
        if len(distinct_users) >= self.threshold:
            return DetectionResult(
                tenant_id=event.tenant_id,
                rule_id=self.rule_id,
                detection_category=self.category,
                title=f"SSH Password Spraying from {event.source_ip}",
                description=f"IP {event.source_ip} attempted authentication against {len(distinct_users)} distinct users on {event.asset_id}",
                severity=self.severity,
                confidence=self.confidence,
                related_event_ids=[e.event_id for e in matching_events],
                evidence={
                    "distinct_user_count": len(distinct_users),
                    "attempted_usernames": sorted(list(distinct_users)),
                    "source_ip": event.source_ip,
                },
                timestamp=event.timestamp,
                source_ip=event.source_ip,
                asset_id=event.asset_id,
                source_service=event.source_service,
                username=event.username,
                session_id=event.session_id,
            )
        return None
