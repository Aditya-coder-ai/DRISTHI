"""FTP Threat Detection Rules for Person 3."""

from datetime import timedelta
from typing import List, Optional
from backend.app.threat_intelligence.detection.rules.base import BaseDetectionRule
from backend.app.threat_intelligence.detection.schemas import DetectionResult
from backend.app.threat_intelligence.schemas import IntelligenceEvent, ThreatEventCategory


class FTPBruteForceRule(BaseDetectionRule):
    """Detects repeated FTP authentication failures from a single IP."""

    def __init__(self):
        super().__init__(
            rule_id="RULE-FTP-001",
            name="FTP Authentication Brute Force",
            description="Repeated failed FTP login attempts detected within the correlation window.",
            category="FTP",
            severity="medium",
            confidence=0.85,
            threshold=3,
            time_window_seconds=300,
        )

    def evaluate(self, event: IntelligenceEvent, history: List[IntelligenceEvent]) -> Optional[DetectionResult]:
        if not self.enabled or event.source_service != "ftp":
            return None

        if event.status != "failed" and "fail" not in event.event_type.lower():
            return None

        cutoff = event.timestamp - timedelta(seconds=self.time_window_seconds)
        matching = [
            e for e in history
            if e.source_service == "ftp"
            and e.source_ip == event.source_ip
            and (e.status == "failed" or "fail" in e.event_type.lower())
            and e.timestamp >= cutoff
        ]

        if len(matching) >= self.threshold:
            return DetectionResult(
                tenant_id=event.tenant_id,
                rule_id=self.rule_id,
                detection_category=self.category,
                title=f"FTP Brute Force from {event.source_ip}",
                description=f"Observed {len(matching)} failed FTP logins from IP {event.source_ip}",
                severity=self.severity,
                confidence=self.confidence,
                related_event_ids=[e.event_id for e in matching],
                evidence={"failure_count": len(matching), "source_ip": event.source_ip},
                timestamp=event.timestamp,
                source_ip=event.source_ip,
                asset_id=event.asset_id,
                source_service=event.source_service,
                username=event.username,
                session_id=event.session_id,
            )
        return None


class FTPDirectoryTraversalRule(BaseDetectionRule):
    """Detects path traversal attempts in FTP honeypot commands."""

    def __init__(self):
        super().__init__(
            rule_id="RULE-FTP-002",
            name="FTP Directory Traversal Attempt",
            description="Attacker attempted directory traversal or escape from the isolated virtual filesystem.",
            category="FTP",
            severity="high",
            confidence=0.90,
        )

    def evaluate(self, event: IntelligenceEvent, history: List[IntelligenceEvent]) -> Optional[DetectionResult]:
        if not self.enabled or event.source_service != "ftp":
            return None

        path = str(
            event.activity.get("path")
            or event.activity.get("filename")
            or event.metadata.get("path")
            or ""
        )

        if ".." in path or "/etc" in path or "\\.." in path:
            return DetectionResult(
                tenant_id=event.tenant_id,
                rule_id=self.rule_id,
                detection_category=self.category,
                title=f"FTP Path Traversal Probe by {event.source_ip}",
                description=f"Path traversal sequence detected in FTP request: '{path}'",
                severity=self.severity,
                confidence=self.confidence,
                related_event_ids=[event.event_id],
                evidence={"requested_path": path, "source_ip": event.source_ip},
                timestamp=event.timestamp,
                source_ip=event.source_ip,
                asset_id=event.asset_id,
                source_service=event.source_service,
                username=event.username,
                session_id=event.session_id,
            )
        return None


class FTPDecoyFileDownloadRule(BaseDetectionRule):
    """Detects downloads of planted decoy files in the FTP honeypot."""

    DECOY_FILES = [
        "customer_database.sql", "payroll", "finance", "executive",
        "backup_passwords.txt", "credentials.json", "private_keys"
    ]

    def __init__(self):
        super().__init__(
            rule_id="RULE-FTP-003",
            name="Planted Decoy File Download",
            description="Attacker successfully downloaded a deceptive honeyfile from the FTP server.",
            category="FTP",
            severity="high",
            confidence=0.95,
        )

    def evaluate(self, event: IntelligenceEvent, history: List[IntelligenceEvent]) -> Optional[DetectionResult]:
        if not self.enabled or event.source_service != "ftp":
            return None

        if event.event_type not in ("file_download", "file_access") and event.event_category != ThreatEventCategory.FILE_TRANSFER:
            return None

        filename = str(
            event.activity.get("filename")
            or event.activity.get("path")
            or event.metadata.get("filename")
            or ""
        ).lower()

        matched_decoy = next((f for f in self.DECOY_FILES if f in filename), None)
        if matched_decoy:
            return DetectionResult(
                tenant_id=event.tenant_id,
                rule_id=self.rule_id,
                detection_category=self.category,
                title=f"Decoy Honeyfile Download: '{matched_decoy}'",
                description=f"Attacker {event.source_ip} exfiltrated planted decoy file '{filename}' from {event.asset_id}",
                severity=self.severity,
                confidence=self.confidence,
                related_event_ids=[event.event_id],
                evidence={"filename": filename, "source_ip": event.source_ip, "asset_id": event.asset_id},
                timestamp=event.timestamp,
                source_ip=event.source_ip,
                asset_id=event.asset_id,
                source_service=event.source_service,
                username=event.username,
                session_id=event.session_id,
            )
        return None
