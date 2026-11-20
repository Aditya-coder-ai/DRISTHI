"""Honeytoken and Canary Threat Detection Rules for Person 3."""

from typing import List, Optional
from backend.app.threat_intelligence.detection.rules.base import BaseDetectionRule
from backend.app.threat_intelligence.detection.schemas import DetectionResult
from backend.app.threat_intelligence.schemas import IntelligenceEvent, ThreatEventCategory


class CanaryCredentialActivationRule(BaseDetectionRule):
    """Detects confirmed interaction with planted canary/decoy credentials."""

    def __init__(self):
        super().__init__(
            rule_id="RULE-HT-001",
            name="Canary Decoy Credential Triggered",
            description="High-confidence detection: an adversary authenticated using a monitored canary credential.",
            category="HONEYTOKEN",
            severity="critical",
            confidence=0.98,
        )

    def evaluate(self, event: IntelligenceEvent, history: List[IntelligenceEvent]) -> Optional[DetectionResult]:
        if not self.enabled:
            return None

        is_canary = (
            event.event_type in ("canary_triggered", "bait_credential_trigger")
            or event.trigger_type in ("credential_use", "canary_hit")
            or bool(event.metadata.get("canary_triggered"))
            or bool(event.metadata.get("bait_credential_triggered"))
        )

        if is_canary:
            return DetectionResult(
                tenant_id=event.tenant_id,
                rule_id=self.rule_id,
                detection_category=self.category,
                title=f"Canary Credential Triggered by {event.source_ip}",
                description=f"Adversary {event.source_ip} triggered monitored bait credential '{event.username or 'decoy'}' on {event.asset_id}",
                severity=self.severity,
                confidence=self.confidence,
                related_event_ids=[event.event_id],
                evidence={
                    "username": event.username,
                    "asset_id": event.asset_id,
                    "service": event.source_service,
                    "source_ip": event.source_ip,
                    "honeytoken_id": event.honeytoken_id,
                },
                timestamp=event.timestamp,
                source_ip=event.source_ip,
                asset_id=event.asset_id,
                source_service=event.source_service,
                username=event.username,
                session_id=event.session_id,
            )
        return None


class CredentialReuseLateralRule(BaseDetectionRule):
    """Detects bait credentials harvested on one asset being reused across other deception surfaces."""

    def __init__(self):
        super().__init__(
            rule_id="RULE-HT-002",
            name="Cross-Service Credential Reuse",
            description="Adversary attempted lateral movement by reusing bait credentials discovered on another decoy asset.",
            category="HONEYTOKEN",
            severity="critical",
            confidence=0.99,
        )

    def evaluate(self, event: IntelligenceEvent, history: List[IntelligenceEvent]) -> Optional[DetectionResult]:
        if not self.enabled:
            return None

        is_reuse = (
            event.event_type == "credential_reuse"
            or event.trigger_type == "credential_reuse"
            or bool(event.metadata.get("credential_reuse"))
        )

        if is_reuse:
            return DetectionResult(
                tenant_id=event.tenant_id,
                rule_id=self.rule_id,
                detection_category=self.category,
                title=f"Lateral Movement: Decoy Credential Reuse by {event.source_ip}",
                description=f"Bait credentials harvested from earlier honeypot interaction reused against {event.asset_id}",
                severity=self.severity,
                confidence=self.confidence,
                related_event_ids=[event.event_id],
                evidence={
                    "username": event.username,
                    "target_asset": event.asset_id,
                    "service": event.source_service,
                    "source_ip": event.source_ip,
                    "honeytoken_id": event.honeytoken_id,
                },
                timestamp=event.timestamp,
                source_ip=event.source_ip,
                asset_id=event.asset_id,
                source_service=event.source_service,
                username=event.username,
                session_id=event.session_id,
            )
        return None


class PlantedHoneytokenAccessRule(BaseDetectionRule):
    """Detects direct interaction with any registered honeytoken asset."""

    def __init__(self):
        super().__init__(
            rule_id="RULE-HT-003",
            name="Planted Honeytoken Access",
            description="Interaction detected against a registered honeytoken asset.",
            category="HONEYTOKEN",
            severity="critical",
            confidence=0.95,
        )

    def evaluate(self, event: IntelligenceEvent, history: List[IntelligenceEvent]) -> Optional[DetectionResult]:
        if not self.enabled:
            return None

        if event.honeytoken_id or event.event_type == "honeytoken_trigger":
            return DetectionResult(
                tenant_id=event.tenant_id,
                rule_id=self.rule_id,
                detection_category=self.category,
                title=f"Honeytoken '{event.honeytoken_id or 'token'}' Activated",
                description=f"Interaction detected with honeytoken asset {event.honeytoken_id} from IP {event.source_ip}",
                severity=self.severity,
                confidence=self.confidence,
                related_event_ids=[event.event_id],
                evidence={
                    "honeytoken_id": event.honeytoken_id,
                    "trigger_type": event.trigger_type,
                    "source_ip": event.source_ip,
                    "asset_id": event.asset_id,
                },
                timestamp=event.timestamp,
                source_ip=event.source_ip,
                asset_id=event.asset_id,
                source_service=event.source_service,
                username=event.username,
                session_id=event.session_id,
            )
        return None
