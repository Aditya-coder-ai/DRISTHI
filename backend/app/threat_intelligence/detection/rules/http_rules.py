"""HTTP / Web Threat Detection Rules for Person 3."""

from datetime import timedelta
from typing import List, Optional
from backend.app.threat_intelligence.detection.rules.base import BaseDetectionRule
from backend.app.threat_intelligence.detection.schemas import DetectionResult
from backend.app.threat_intelligence.schemas import IntelligenceEvent, ThreatEventCategory


class WebPathReconnaissanceRule(BaseDetectionRule):
    """Detects scanner reconnaissance probing deceptive and sensitive paths."""

    SENSITIVE_PATHS = [
        "/.env", "/wp-admin", "/.git", "/actuator", "/phpmyadmin",
        "/api/config", "/configuration/aws", "/server-status",
        "/admin.php", "/console", "/web-console", "/solr"
    ]

    def __init__(self):
        super().__init__(
            rule_id="RULE-WEB-001",
            name="Web Sensitive Path Reconnaissance",
            description="Attacker attempted to probe known scanner and configuration endpoints.",
            category="HTTP",
            severity="high",
            confidence=0.90,
        )

    def evaluate(self, event: IntelligenceEvent, history: List[IntelligenceEvent]) -> Optional[DetectionResult]:
        if not self.enabled or event.source_service != "web":
            return None

        path = str(
            event.activity.get("path")
            or event.activity.get("url")
            or event.metadata.get("path")
            or event.metadata.get("endpoint")
            or ""
        ).lower()

        matched = next((sp for sp in self.SENSITIVE_PATHS if sp in path), None)
        if matched or event.event_type == "suspicious_request":
            return DetectionResult(
                tenant_id=event.tenant_id,
                rule_id=self.rule_id,
                detection_category=self.category,
                title=f"Web Scanner Probe targeting '{matched or path}'",
                description=f"Attacker {event.source_ip} probed sensitive/decoy path '{path}' on corporate web portal",
                severity=self.severity,
                confidence=self.confidence,
                related_event_ids=[event.event_id],
                evidence={"path": path, "source_ip": event.source_ip, "asset_id": event.asset_id},
                timestamp=event.timestamp,
                source_ip=event.source_ip,
                asset_id=event.asset_id,
                source_service=event.source_service,
                username=event.username,
                session_id=event.session_id,
            )
        return None


class WebInjectionRule(BaseDetectionRule):
    """Detects SQL injection and directory traversal patterns in HTTP request telemetry."""

    INJECTION_PATTERNS = [
        "' or '1'='1", "' or 1=1", "union select", "union all select",
        "--", "/*", "exec(", "<script>", "../", "..\\", "sleep(", "benchmark("
    ]

    def __init__(self):
        super().__init__(
            rule_id="RULE-WEB-002",
            name="Web Injection Attack Pattern",
            description="SQL injection, XSS, or path traversal syntax observed in web interaction payload.",
            category="HTTP",
            severity="high",
            confidence=0.88,
        )

    def evaluate(self, event: IntelligenceEvent, history: List[IntelligenceEvent]) -> Optional[DetectionResult]:
        if not self.enabled or event.source_service != "web":
            return None

        search_fields = [
            str(event.activity.get("path") or ""),
            str(event.activity.get("input") or ""),
            str(event.activity.get("payload") or ""),
            str(event.activity.get("query") or ""),
            str(event.metadata.get("path") or ""),
            str(event.metadata.get("query") or ""),
        ]
        combined = " ".join(search_fields).lower()

        matched = next((p for p in self.INJECTION_PATTERNS if p in combined), None)
        if matched:
            return DetectionResult(
                tenant_id=event.tenant_id,
                rule_id=self.rule_id,
                detection_category=self.category,
                title=f"Web Injection Pattern '{matched}' by {event.source_ip}",
                description=f"Observed injection sequence '{matched}' in HTTP interaction from IP {event.source_ip}",
                severity=self.severity,
                confidence=self.confidence,
                related_event_ids=[event.event_id],
                evidence={"matched_pattern": matched, "source_ip": event.source_ip},
                timestamp=event.timestamp,
                source_ip=event.source_ip,
                asset_id=event.asset_id,
                source_service=event.source_service,
                username=event.username,
                session_id=event.session_id,
            )
        return None


class WebBruteForceRule(BaseDetectionRule):
    """Detects repeated authentication failures against the corporate admin portal."""

    def __init__(self):
        super().__init__(
            rule_id="RULE-WEB-003",
            name="Web Admin Portal Brute Force",
            description="Repeated failed login attempts against the web portal within correlation window.",
            category="HTTP",
            severity="high",
            confidence=0.90,
            threshold=3,
            time_window_seconds=300,
        )

    def evaluate(self, event: IntelligenceEvent, history: List[IntelligenceEvent]) -> Optional[DetectionResult]:
        if not self.enabled or event.source_service != "web":
            return None

        if event.status != "failed" and "fail" not in event.event_type.lower():
            return None

        cutoff = event.timestamp - timedelta(seconds=self.time_window_seconds)
        matching = [
            e for e in history
            if e.source_service == "web"
            and e.source_ip == event.source_ip
            and (e.status == "failed" or "fail" in e.event_type.lower())
            and e.timestamp >= cutoff
        ]

        if len(matching) >= self.threshold:
            return DetectionResult(
                tenant_id=event.tenant_id,
                rule_id=self.rule_id,
                detection_category=self.category,
                title=f"Web Portal Brute Force from {event.source_ip}",
                description=f"Observed {len(matching)} failed web login attempts from {event.source_ip}",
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
