"""Base class for all Threat Detection Rules."""

from abc import ABC, abstractmethod
from typing import Any, Dict, List, Optional
from backend.app.threat_intelligence.detection.schemas import DetectionResult, RuleConfig
from backend.app.threat_intelligence.schemas import IntelligenceEvent


class BaseDetectionRule(ABC):
    """Abstract base class for all detection rules in DRISTHI."""

    def __init__(
        self,
        rule_id: str,
        name: str,
        description: str,
        category: str,
        severity: str = "medium",
        confidence: float = 0.85,
        enabled: bool = True,
        threshold: int = 3,
        time_window_seconds: int = 300,
    ):
        self.rule_id = rule_id
        self.name = name
        self.description = description
        self.category = category
        self.severity = severity
        self.confidence = confidence
        self.enabled = enabled
        self.threshold = threshold
        self.time_window_seconds = time_window_seconds

    def configure(self, config: RuleConfig) -> None:
        """Applies dynamic runtime configuration."""
        self.enabled = config.enabled
        self.threshold = config.threshold
        self.time_window_seconds = config.time_window_seconds

    @abstractmethod
    def evaluate(
        self,
        event: IntelligenceEvent,
        history: List[IntelligenceEvent],
    ) -> Optional[DetectionResult]:
        """Evaluates whether event and prior tenant history match this rule."""
        pass
