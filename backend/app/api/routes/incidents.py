"""Aggregated Incident Timeline & Alert Management API endpoints (mounted at /api/v1)."""

from math import ceil
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query, status

from backend.app.api.deps import get_tenant_data_access
from backend.app.core.exceptions import CrossTenantAccessDeniedException
from backend.app.core.logging import logger
from backend.app.core.security import sanitize_credentials, verify_service_api_key
from backend.app.schemas.incident import (
    AlertTier,
    IncidentDetailResponse,
    IncidentResponse,
    IncidentStatus,
    IncidentStatusUpdate,
    PaginatedIncidentsResponse,
)
from backend.app.services.tenant_data_access import TenantDataAccess
from backend.app.websocket.manager import ws_manager

router = APIRouter(dependencies=[Depends(verify_service_api_key)])


@router.get(
    "/incidents",
    response_model=PaginatedIncidentsResponse,
    summary="List tenant-scoped incidents sorted by last_seen_at descending",
)
def list_incidents(
    data_access: TenantDataAccess = Depends(get_tenant_data_access),
    page: int = Query(1, ge=1, description="Page number"),
    page_size: int = Query(20, ge=1, le=100, description="Items per page"),
    limit: Optional[int] = Query(None, ge=1, le=100, description="Alias for page_size"),
    severity: Optional[str] = Query(None, description="Filter by severity (SUSPICIOUS, HIGH, CRITICAL)"),
    status_filter: Optional[str] = Query(
        None,
        alias="status",
        description="Filter by status (open, investigating, resolved, false_positive)",
    ),
    attacker_ip: Optional[str] = Query(None, description="Filter by attacker source IP"),
):
    if severity:
        clean_sev = severity.strip().upper()
        valid_sevs = {AlertTier.SUSPICIOUS.value, AlertTier.HIGH.value, AlertTier.CRITICAL.value}
        if clean_sev not in valid_sevs:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Invalid severity '{severity}'. Must be one of {sorted(valid_sevs)}",
            )
    else:
        clean_sev = None

    if status_filter:
        clean_status = status_filter.strip().lower()
        valid_statuses = {s.value for s in IncidentStatus}
        if clean_status not in valid_statuses:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Invalid status '{status_filter}'. Must be one of {sorted(valid_statuses)}",
            )
    else:
        clean_status = None

    effective_page_size = limit if limit is not None else page_size
    items, total = data_access.list_incidents(
        page=page,
        page_size=effective_page_size,
        severity=clean_sev,
        status=clean_status,
        attacker_ip=attacker_ip,
    )
    total_pages = ceil(total / effective_page_size) if total > 0 else 1

    return PaginatedIncidentsResponse(
        total=total,
        page=page,
        page_size=effective_page_size,
        limit=effective_page_size,
        total_pages=total_pages,
        items=[it.to_dict() for it in items],
    )


@router.get(
    "/incidents/{incident_id}",
    response_model=IncidentDetailResponse,
    summary="Return full incident details and chronological timeline of linked events",
)
def get_incident_detail(
    incident_id: str,
    data_access: TenantDataAccess = Depends(get_tenant_data_access),
):
    try:
        incident, events = data_access.get_incident_timeline(incident_id)
    except CrossTenantAccessDeniedException as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc))

    if not incident:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Incident '{incident_id}' not found",
        )

    data = incident.to_dict()
    data["timeline"] = [
        {
            "event_id": ev.event_id,
            "session_id": ev.session_id,
            "source_ip": ev.source_ip,
            "source_port": ev.source_port,
            "source_service": ev.source_service,
            "asset_id": ev.asset_id,
            "event_type": ev.event_type,
            "username": ev.username,
            "severity": ev.severity,
            "threat_score": ev.threat_score,
            "alert_tier": ev.alert_tier,
            "status": ev.status,
            "timestamp": ev.timestamp.isoformat() if ev.timestamp else None,
            "activity": sanitize_credentials(ev.activity or {}),
            "metadata": sanitize_credentials(ev.metadata_ or {}),
            "mitre_techniques": [m.to_dict() for m in (ev.mitre_mappings or [])],
        }
        for ev in events
    ]
    return data


@router.patch(
    "/incidents/{incident_id}",
    response_model=IncidentResponse,
    summary="Update incident status (open, investigating, resolved, false_positive)",
)
def update_incident_status(
    incident_id: str,
    payload: IncidentStatusUpdate,
    data_access: TenantDataAccess = Depends(get_tenant_data_access),
):
    try:
        incident = data_access.update_incident_status(incident_id, payload.status)
    except CrossTenantAccessDeniedException as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc))

    if not incident:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Incident '{incident_id}' not found",
        )

    data = incident.to_dict()
    try:
        ws_manager.broadcast_sync({"type": "incident.updated", "data": data})
    except Exception as ws_exc:
        logger.debug("WebSocket broadcast failed safely for incident.updated: %s", ws_exc)

    return data
