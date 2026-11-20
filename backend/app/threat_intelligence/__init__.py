"""DRISTHI Threat Detection & Intelligence Engine (Person 3 Module).

Provides event consumption, normalization, multi-asset correlation,
dynamic risk scoring, MITRE ATT&CK mapping, and attacker profiling.
"""

from backend.app.threat_intelligence.consumer import ThreatEventConsumer
from backend.app.threat_intelligence.normalizer import IntelligenceEventNormalizer
from backend.app.threat_intelligence.pipeline import EventPipelineManager
from backend.app.threat_intelligence.schemas import (
    ConsumerHealthStats,
    EventBatchResult,
    EventProcessingStatus,
    IntelligenceEvent,
    ThreatEventCategory,
)

__all__ = [
    "ThreatEventConsumer",
    "IntelligenceEventNormalizer",
    "EventPipelineManager",
    "IntelligenceEvent",
    "ThreatEventCategory",
    "EventProcessingStatus",
    "EventBatchResult",
    "ConsumerHealthStats",
]

