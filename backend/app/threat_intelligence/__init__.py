"""DRISTHI Threat Detection & Intelligence Engine (Person 3 Module).

Provides event consumption, normalization, multi-asset correlation,
dynamic risk scoring, MITRE ATT&CK mapping, attacker profiling, and alert generation.
"""

from backend.app.threat_intelligence.alerts.engine import AlertGenerationEngine
from backend.app.threat_intelligence.consumer import ThreatEventConsumer
from backend.app.threat_intelligence.correlation.engine import (
    CorrelatedAttackSequence,
    EventCorrelationEngine,
)
from backend.app.threat_intelligence.detection.engine import ThreatDetectionEngine
from backend.app.threat_intelligence.mitre.mapper import (
    MitreAttackMapper,
    MitreTechniqueMatch,
)
from backend.app.threat_intelligence.normalizer import IntelligenceEventNormalizer
from backend.app.threat_intelligence.orchestrator import ThreatIntelligenceOrchestrator
from backend.app.threat_intelligence.pipeline import EventPipelineManager
from backend.app.threat_intelligence.profiling.profiler import (
    AttackerProfiler,
    ComprehensiveAttackerProfile,
)
from backend.app.threat_intelligence.risk.scorer import (
    DynamicRiskScorer,
    ScoreBreakdown,
)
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
    "ThreatDetectionEngine",
    "EventCorrelationEngine",
    "CorrelatedAttackSequence",
    "DynamicRiskScorer",
    "ScoreBreakdown",
    "MitreAttackMapper",
    "MitreTechniqueMatch",
    "AttackerProfiler",
    "ComprehensiveAttackerProfile",
    "AlertGenerationEngine",
    "ThreatIntelligenceOrchestrator",
]
