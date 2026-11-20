"""Rule-Based Threat Detection Engine for Person 3."""

from collections import deque
from datetime import datetime, timezone
import logging
from threading import RLock
from typing import Any, Callable, Dict, List, Optional

from backend.app.threat_intelligence.consumer import ThreatEventConsumer
from backend.app.threat_intelligence.detection.rules import (
    BaseDetectionRule,
    SSHBruteForceRule,
    SSHPrivilegedCommandRule,
    SSHUserSprayingRule,
    FTPBruteForceRule,
    FTPDirectoryTraversalRule,
    FTPDecoyFileDownloadRule,
    WebPathReconnaissanceRule,
    WebInjectionRule,
    WebBruteForceRule,
    DatabaseBruteForceRule,
    DatabaseEnumerationRule,
    DatabaseSensitiveSchemaRule,
    CanaryCredentialActivationRule,
    CredentialReuseLateralRule,
    PlantedHoneytokenAccessRule,
)
from backend.app.threat_intelligence.detection.schemas import DetectionResult, RuleConfig
from backend.app.threat_intelligence.schemas import IntelligenceEvent

logger = logging.getLogger("ThreatDetectionEngine")


class ThreatDetectionEngine:
    """Evaluates incoming events against detection rules with tenant isolation and cooldown deduplication."""

    def __init__(self, consumer: Optional[ThreatEventConsumer] = None, cooldown_seconds: int = 60):
        self._lock = RLock()
        self.cooldown_seconds = cooldown_seconds
        self.consumer = consumer

        # Rule registry: rule_id -> BaseDetectionRule
        self._rules: Dict[str, BaseDetectionRule] = {}
        self._register_default_rules()

        # Tenant-isolated detection results: tenant_id -> deque of DetectionResult
        self._tenant_detections: Dict[str, deque[DetectionResult]] = {}
        self._standalone_history: Dict[str, deque[IntelligenceEvent]] = {}

        # Cooldown cache: (tenant_id, rule_id, source_ip) -> timestamp
        self._cooldown_cache: Dict[str, float] = {}

        # Observers/listeners for detection results: List[Callable[[DetectionResult], None]]
        self._detection_listeners: List[Callable[[DetectionResult], None]] = []

        # Auto-subscribe to consumer if provided
        if self.consumer:
            self.consumer.subscribe(self.process_event)

    def _register_default_rules(self) -> None:
        """Loads all standard detection rules."""
        rules = [
            SSHBruteForceRule(),
            SSHPrivilegedCommandRule(),
            SSHUserSprayingRule(),
            FTPBruteForceRule(),
            FTPDirectoryTraversalRule(),
            FTPDecoyFileDownloadRule(),
            WebPathReconnaissanceRule(),
            WebInjectionRule(),
            WebBruteForceRule(),
            DatabaseBruteForceRule(),
            DatabaseEnumerationRule(),
            DatabaseSensitiveSchemaRule(),
            CanaryCredentialActivationRule(),
            CredentialReuseLateralRule(),
            PlantedHoneytokenAccessRule(),
        ]
        for r in rules:
            self._rules[r.rule_id] = r

    def add_rule(self, rule: BaseDetectionRule) -> None:
        with self._lock:
            self._rules[rule.rule_id] = rule

    def configure_rule(self, config: RuleConfig) -> bool:
        with self._lock:
            if config.rule_id in self._rules:
                self._rules[config.rule_id].configure(config)
                return True
            return False

    def get_rules(self) -> List[Dict[str, Any]]:
        with self._lock:
            return [
                {
                    "rule_id": r.rule_id,
                    "name": r.name,
                    "description": r.description,
                    "category": r.category,
                    "severity": r.severity,
                    "confidence": r.confidence,
                    "enabled": r.enabled,
                    "threshold": r.threshold,
                    "time_window_seconds": r.time_window_seconds,
                }
                for r in self._rules.values()
            ]

    def subscribe_detections(self, listener: Callable[[DetectionResult], None]) -> None:
        with self._lock:
            self._detection_listeners.append(listener)

    def _is_cooling_down(self, tenant_id: str, rule_id: str, source_ip: str, now_ts: float) -> bool:
        key = f"{tenant_id}:{rule_id}:{source_ip}"
        last_fired = self._cooldown_cache.get(key)
        if last_fired and (now_ts - last_fired) < self.cooldown_seconds:
            return True
        self._cooldown_cache[key] = now_ts
        return False

    def process_event(self, event: IntelligenceEvent) -> List[DetectionResult]:
        """Main event entrypoint: evaluates event against all active rules within tenant scope."""
        if not event:
            return []

        tenant_id = event.tenant_id
        with self._lock:
            if tenant_id not in self._standalone_history:
                self._standalone_history[tenant_id] = deque(maxlen=1000)
            if not any(e.event_id == event.event_id for e in self._standalone_history[tenant_id]):
                self._standalone_history[tenant_id].append(event)

            if self.consumer:
                consumer_events = self.consumer.get_tenant_events(tenant_id, limit=500)
                seen_ids = set()
                combined = []
                for e in list(consumer_events) + list(self._standalone_history[tenant_id]):
                    if e.event_id not in seen_ids:
                        seen_ids.add(e.event_id)
                        combined.append(e)
                history = combined
            else:
                history = list(self._standalone_history[tenant_id])

        detections: List[DetectionResult] = []
        now_ts = datetime.now(timezone.utc).timestamp()

        with self._lock:
            active_rules = [r for r in self._rules.values() if r.enabled]

        for rule in active_rules:
            try:
                result = rule.evaluate(event, history)
                if result:
                    # Cooldown check
                    if self._is_cooling_down(tenant_id, rule.rule_id, event.source_ip, now_ts):
                        continue

                    detections.append(result)

                    with self._lock:
                        if tenant_id not in self._tenant_detections:
                            self._tenant_detections[tenant_id] = deque(maxlen=5000)
                        self._tenant_detections[tenant_id].append(result)

                    # Notify detection listeners
                    for listener in self._detection_listeners:
                        try:
                            listener(result)
                        except Exception as l_exc:
                            logger.error("Detection listener failed: %s", l_exc)

            except Exception as r_exc:
                logger.error("Error evaluating rule %s on event %s: %s", rule.rule_id, event.event_id, r_exc, exc_info=True)

        return detections

    def get_tenant_detections(
        self,
        tenant_id: str,
        limit: int = 100,
        since: Optional[datetime] = None,
    ) -> List[DetectionResult]:
        """Retrieves detection results strictly scoped to the specified tenant."""
        with self._lock:
            deq = self._tenant_detections.get(tenant_id.strip())
            if not deq:
                return []

            results = []
            for d in reversed(deq):
                if since and d.timestamp <= since:
                    continue
                results.append(d)
                if len(results) >= limit:
                    break

            return list(reversed(results))

    def flush(self) -> None:
        with self._lock:
            self._tenant_detections.clear()
            self._cooldown_cache.clear()
