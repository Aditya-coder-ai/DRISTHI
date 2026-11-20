"""Pydantic schemas for Threat Intelligence API Outputs (Person 3)."""

from datetime import datetime
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, ConfigDict, Field


class ThreatOverviewResponse(BaseModel):
    tenant_id: str
    total_alerts: int
    active_threats: int
    average_risk_score: float
    severity_breakdown: Dict[str, int] = Field(default_factory=dict)
    top_techniques: List[Dict[str, Any]] = Field(default_factory=list)
    kill_chain_breakdown: Dict[str, int] = Field(default_factory=dict)
    active_attackers: int


class AttackerTimelineMilestone(BaseModel):
    timestamp: datetime
    event_id: str
    asset_id: str
    source_service: str
    event_type: str
    stage: str
    summary: str
    severity: str


class AttackerTimelineResponse(BaseModel):
    attacker_id: str
    tenant_id: str
    source_ip: str
    first_seen: datetime
    last_seen: datetime
    milestones: List[AttackerTimelineMilestone] = Field(default_factory=list)


class AttackerNarrativeResponse(BaseModel):
    attacker_id: str
    tenant_id: str
    source_ip: str
    sophistication: str
    risk_score: float
    severity: str
    story: str
    stages_observed: List[str] = Field(default_factory=list)
    targeted_assets: List[str] = Field(default_factory=list)
    recommendations: List[str] = Field(default_factory=list)


class MitreTechniqueCount(BaseModel):
    technique_id: str
    technique_name: str
    tactic: str
    count: int
    confidence_avg: float


class MitreMatrixResponse(BaseModel):
    tactics: Dict[str, List[MitreTechniqueCount]] = Field(default_factory=dict)
    total_techniques_detected: int


class CorrelatedSequenceItem(BaseModel):
    sequence_id: str
    tenant_id: str
    attacker_id: Optional[str] = None
    source_ip: str
    started_at: datetime
    last_updated: datetime
    stages: List[str] = Field(default_factory=list)
    assets_involved: List[str] = Field(default_factory=list)
    event_count: int
    narrative_summary: str
    risk_score: float


class CorrelatedSequenceResponse(BaseModel):
    total_sequences: int
    sequences: List[CorrelatedSequenceItem] = Field(default_factory=list)
