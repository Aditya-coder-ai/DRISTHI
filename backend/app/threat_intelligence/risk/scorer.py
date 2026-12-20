"""Configurable, Explainable Dynamic Risk Scoring Engine for Person 3."""

from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field

from backend.app.threat_intelligence.correlation.engine import CorrelatedAttackSequence
from backend.app.threat_intelligence.schemas import IntelligenceEvent


class ScoreBreakdown(BaseModel):
    """Detailed explainable breakdown of the calculated risk score."""
    base_severity_score: float = 0.0
    frequency_bonus: float = 0.0
    asset_breadth_bonus: float = 0.0
    honeytoken_bonus: float = 0.0
    progression_bonus: float = 0.0
    confidence_factor: float = 1.0
    total_score: float = 0.0
    severity_level: str = "LOW"
    rationale: List[str] = Field(default_factory=list)


class DynamicRiskScorer:
    """Calculates explainable, bounded 0-100 risk scores based on multi-factor telemetry."""

    BASE_WEIGHTS = {
        "low": 10.0,
        "medium": 30.0,
        "high": 65.0,
        "critical": 90.0,
    }

    @classmethod
    def classify_severity(cls, score: float) -> str:
        """Maps a numeric score to standard severity tiers."""
        if score >= 85.0:
            return "CRITICAL"
        if score >= 60.0:
            return "HIGH"
        if score >= 30.0:
            return "MEDIUM"
        return "LOW"

    def calculate_score(
        self,
        event: Optional[IntelligenceEvent] = None,
        sequence: Optional[CorrelatedAttackSequence] = None,
        event_count: int = 1,
    ) -> ScoreBreakdown:
        """Computes multi-factor risk score bounded between 0.0 and 100.0 with full explainability."""
        rationale: List[str] = []

        # 1. Base Severity Points
        raw_sev = (getattr(event, "severity", "low") or "low").lower()
        base_score = self.BASE_WEIGHTS.get(raw_sev, 10.0)
        rationale.append(f"Base severity '{raw_sev.upper()}' contributed {base_score:.1f} pts")

        # 2. Attack Frequency Bonus (velocity multiplier)
        freq_bonus = 0.0
        effective_count = len(sequence.related_event_ids) if sequence else event_count
        if effective_count > 10:
            freq_bonus = 15.0
            rationale.append(f"High interaction frequency ({effective_count} events) added +15.0 pts")
        elif effective_count > 3:
            freq_bonus = 8.0
            rationale.append(f"Repeated interactions ({effective_count} events) added +8.0 pts")

        # 3. Breadth of Asset Compromise (number of distinct services/assets)
        breadth_bonus = 0.0
        if sequence:
            distinct_services = len(sequence.services_involved)
            if distinct_services >= 3:
                breadth_bonus = 15.0
                rationale.append(f"Broad lateral scope ({distinct_services} distinct decoy services) added +15.0 pts")
            elif distinct_services == 2:
                breadth_bonus = 8.0
                rationale.append("Cross-service exploration (2 services) added +8.0 pts")

        # 4. Honeytoken / Canary Interaction Bonus
        ht_bonus = 0.0
        has_ht = False
        if event and (event.honeytoken_id or event.event_type in ("canary_triggered", "bait_credential_trigger", "credential_reuse")):
            has_ht = True
        elif sequence and sequence.honeytokens_hit:
            has_ht = True

        if has_ht:
            ht_bonus = 30.0
            rationale.append("Direct canary or honeytoken trigger confirmed (+30.0 pts)")

        # 5. Kill Chain Progression Bonus
        prog_bonus = 0.0
        if sequence and sequence.stages:
            stage_count = len(sequence.stages)
            prog_bonus = min(stage_count * 4.0, 16.0)
            if prog_bonus > 0:
                rationale.append(f"Multi-stage kill chain progression ({stage_count} stages) added +{prog_bonus:.1f} pts")

        # Total Calculation
        raw_total = base_score + freq_bonus + breadth_bonus + ht_bonus + prog_bonus
        # Bound strictly between 0.0 and 100.0
        final_score = round(max(0.0, min(100.0, raw_total)), 1)
        severity = self.classify_severity(final_score)

        return ScoreBreakdown(
            base_severity_score=base_score,
            frequency_bonus=freq_bonus,
            asset_breadth_bonus=breadth_bonus,
            honeytoken_bonus=ht_bonus,
            progression_bonus=prog_bonus,
            total_score=final_score,
            severity_level=severity,
            rationale=rationale,
        )
