"""Threat Intelligence analytics and visualization endpoints for Person 3 & Person 4."""

from typing import List
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from backend.app.api.deps import (
    get_current_tenant,
    get_db,
    get_threat_orchestrator,
)
from backend.app.core.security import verify_service_api_key
from backend.app.schemas.intelligence import (
    AttackerNarrativeResponse,
    AttackerTimelineResponse,
    CorrelatedSequenceItem,
    CorrelatedSequenceResponse,
    MitreMatrixResponse,
    ThreatOverviewResponse,
)
from backend.app.threat_intelligence.orchestrator import ThreatIntelligenceOrchestrator

router = APIRouter(dependencies=[Depends(verify_service_api_key)])


@router.get("/intelligence/overview", response_model=ThreatOverviewResponse, summary="Get high-level threat intelligence overview")
def get_threat_overview(
    tenant_id: str = Depends(get_current_tenant),
    db: Session = Depends(get_db),
    orchestrator: ThreatIntelligenceOrchestrator = Depends(get_threat_orchestrator),
):
    overview = orchestrator.get_threat_overview(tenant_id=tenant_id, db=db)
    return ThreatOverviewResponse(**overview)


@router.get("/intelligence/attackers/{attacker_id}/timeline", response_model=AttackerTimelineResponse, summary="Get chronological activity timeline for an attacker")
def get_attacker_timeline(
    attacker_id: str,
    tenant_id: str = Depends(get_current_tenant),
    db: Session = Depends(get_db),
    orchestrator: ThreatIntelligenceOrchestrator = Depends(get_threat_orchestrator),
):
    timeline = orchestrator.get_attacker_timeline(tenant_id=tenant_id, attacker_id=attacker_id, db=db)
    return AttackerTimelineResponse(**timeline)


@router.get("/intelligence/attackers/{attacker_id}/narrative", response_model=AttackerNarrativeResponse, summary="Get synthesized attack narrative and recommendations")
def get_attacker_narrative(
    attacker_id: str,
    tenant_id: str = Depends(get_current_tenant),
    orchestrator: ThreatIntelligenceOrchestrator = Depends(get_threat_orchestrator),
):
    narrative = orchestrator.get_attacker_narrative(tenant_id=tenant_id, attacker_id=attacker_id)
    return AttackerNarrativeResponse(**narrative)


@router.get("/intelligence/mitre-matrix", response_model=MitreMatrixResponse, summary="Get MITRE ATT&CK tactics matrix breakdown")
def get_mitre_matrix(
    tenant_id: str = Depends(get_current_tenant),
    orchestrator: ThreatIntelligenceOrchestrator = Depends(get_threat_orchestrator),
):
    matrix = orchestrator.get_mitre_matrix(tenant_id=tenant_id)
    return MitreMatrixResponse(**matrix)


@router.get("/intelligence/correlation/sequences", response_model=CorrelatedSequenceResponse, summary="Get cross-asset correlated attack sequences")
def get_correlated_sequences(
    tenant_id: str = Depends(get_current_tenant),
    orchestrator: ThreatIntelligenceOrchestrator = Depends(get_threat_orchestrator),
):
    sequences = orchestrator.get_correlated_sequences(tenant_id=tenant_id)
    return CorrelatedSequenceResponse(
        total_sequences=len(sequences),
        sequences=[CorrelatedSequenceItem(**s) for s in sequences],
    )
