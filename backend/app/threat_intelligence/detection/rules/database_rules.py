"""Database Threat Detection Rules for Person 3."""

from datetime import timedelta
from typing import List, Optional
from backend.app.threat_intelligence.detection.rules.base import BaseDetectionRule
from backend.app.threat_intelligence.detection.schemas import DetectionResult
from backend.app.threat_intelligence.schemas import IntelligenceEvent, ThreatEventCategory


class DatabaseBruteForceRule(BaseDetectionRule):
    """Detects repeated database authentication failures."""

    def __init__(self):
        super().__init__(
            rule_id="RULE-DB-001",
            name="Database Authentication Brute Force",
            description="Repeated failed logins observed against PostgreSQL or MySQL decoy listener.",
            category="DATABASE",
            severity="medium",
            confidence=0.85,
            threshold=3,
            time_window_seconds=300,
        )

    def evaluate(self, event: IntelligenceEvent, history: List[IntelligenceEvent]) -> Optional[DetectionResult]:
        if not self.enabled or event.source_service != "database":
            return None

        if event.status != "failed" and "fail" not in event.event_type.lower():
            return None

        cutoff = event.timestamp - timedelta(seconds=self.time_window_seconds)
        matching = [
            e for e in history
            if e.source_service == "database"
            and e.source_ip == event.source_ip
            and (e.status == "failed" or "fail" in e.event_type.lower())
            and e.timestamp >= cutoff
        ]

        if len(matching) >= self.threshold:
            return DetectionResult(
                tenant_id=event.tenant_id,
                rule_id=self.rule_id,
                detection_category=self.category,
                title=f"Database Brute Force from {event.source_ip}",
                description=f"Observed {len(matching)} failed database authentication attempts from {event.source_ip}",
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


class DatabaseEnumerationRule(BaseDetectionRule):
    """Detects database schema and table enumeration queries."""

    ENUM_PATTERNS = ["show databases", "show tables", "information_schema", "pg_catalog", "select tablename from pg_tables"]

    def __init__(self):
        super().__init__(
            rule_id="RULE-DB-002",
            name="Database Schema Enumeration",
            description="Attacker queried metadata schemas to discover tables, structures, or databases.",
            category="DATABASE",
            severity="medium",
            confidence=0.85,
        )

    def evaluate(self, event: IntelligenceEvent, history: List[IntelligenceEvent]) -> Optional[DetectionResult]:
        if not self.enabled or event.source_service != "database":
            return None

        query = str(event.activity.get("query") or event.metadata.get("query") or "").lower()
        if not query:
            return None

        matched = next((p for p in self.ENUM_PATTERNS if p in query), None)
        if matched or event.event_type == "database_enumeration":
            return DetectionResult(
                tenant_id=event.tenant_id,
                rule_id=self.rule_id,
                detection_category=self.category,
                title=f"Database Enumeration Query by {event.source_ip}",
                description=f"Attacker executed database enumeration query: '{query}'",
                severity=self.severity,
                confidence=self.confidence,
                related_event_ids=[event.event_id],
                evidence={"query": query, "source_ip": event.source_ip},
                timestamp=event.timestamp,
                source_ip=event.source_ip,
                asset_id=event.asset_id,
                source_service=event.source_service,
                username=event.username,
                session_id=event.session_id,
            )
        return None


class DatabaseSensitiveSchemaRule(BaseDetectionRule):
    """Detects queries accessing sensitive decoy financial or credential schemas."""

    SENSITIVE_TARGETS = [
        "payroll_2026", "payroll", "corporate_finance", "executive_compensation",
        "customer_accounts", "shadow", "user_credentials", "passwords"
    ]

    def __init__(self):
        super().__init__(
            rule_id="RULE-DB-003",
            name="Decoy Sensitive Schema Access",
            description="Attacker queried sensitive decoy tables containing financial, payroll, or credential assets.",
            category="DATABASE",
            severity="high",
            confidence=0.92,
        )

    def evaluate(self, event: IntelligenceEvent, history: List[IntelligenceEvent]) -> Optional[DetectionResult]:
        if not self.enabled or event.source_service != "database":
            return None

        query = str(event.activity.get("query") or event.metadata.get("query") or "").lower()
        if not query:
            return None

        matched = next((st for st in self.SENSITIVE_TARGETS if st in query), None)
        if matched:
            return DetectionResult(
                tenant_id=event.tenant_id,
                rule_id=self.rule_id,
                detection_category=self.category,
                title=f"Decoy Sensitive Schema Query: '{matched}'",
                description=f"Attacker queried high-value deceptive schema '{matched}' on {event.asset_id}",
                severity=self.severity,
                confidence=self.confidence,
                related_event_ids=[event.event_id],
                evidence={"query": query, "matched_schema": matched, "source_ip": event.source_ip},
                timestamp=event.timestamp,
                source_ip=event.source_ip,
                asset_id=event.asset_id,
                source_service=event.source_service,
                username=event.username,
                session_id=event.session_id,
            )
        return None
