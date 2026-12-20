"""Security Alerts query and update endpoints for Person 3."""

from math import ceil
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query, status

from backend.app.api.deps import get_tenant_data_access
from backend.app.core.exceptions import CrossTenantAccessDeniedException
from backend.app.core.security import verify_service_api_key
from backend.app.schemas.alert import (
    PaginatedAlertsResponse,
    SecurityAlertResponse,
    SecurityAlertUpdate,
)
from backend.app.services.tenant_data_access import TenantDataAccess

router = APIRouter(dependencies=[Depends(verify_service_api_key)])


@router.get("/alerts", response_model=PaginatedAlertsResponse, summary="Query and filter security alerts")
def list_alerts(
    data_access: TenantDataAccess = Depends(get_tenant_data_access),
    page: int = Query(1, ge=1, description="Page number"),
    page_size: int = Query(50, ge=1, le=200, description="Items per page"),
    limit: Optional[int] = Query(None, ge=1, le=200, description="Alias for page_size"),
    severity: Optional[str] = Query(None, description="Filter by severity: low, medium, high, critical"),
    threat_category: Optional[str] = Query(None, description="Filter by threat category: SSH, FTP, HTTP, DATABASE, HONEYTOKEN"),
    status_filter: Optional[str] = Query(None, alias="status", description="Filter by alert status: new, acknowledged, investigating, resolved"),
    source_ip: Optional[str] = Query(None, description="Filter by attacker source IP"),
    asset_id: Optional[str] = Query(None, description="Filter by targeted decoy asset ID"),
    attacker_id: Optional[str] = Query(None, description="Filter by attacker ID"),
):
    effective_page_size = limit if limit is not None else page_size
    items, total = data_access.list_alerts(
        page=page,
        page_size=effective_page_size,
        severity=severity,
        threat_category=threat_category,
        status=status_filter,
        source_ip=source_ip,
        asset_id=asset_id,
        attacker_id=attacker_id,
    )

    total_pages = ceil(total / effective_page_size) if total > 0 else 1

    return PaginatedAlertsResponse(
        total=total,
        page=page,
        page_size=effective_page_size,
        limit=effective_page_size,
        total_pages=total_pages,
        items=[it.to_dict() for it in items],
    )


@router.get("/alerts/{alert_id}", response_model=SecurityAlertResponse, summary="Retrieve a specific security alert by ID")
def get_alert_by_id(alert_id: str, data_access: TenantDataAccess = Depends(get_tenant_data_access)):
    try:
        alert = data_access.get_alert(alert_id)
    except CrossTenantAccessDeniedException:
        # Return 404 (not 403) so cross-tenant alert existence is not leaked.
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Security alert with ID '{alert_id}' not found",
        )

    if not alert:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Security alert with ID '{alert_id}' not found",
        )

    return alert.to_dict()


@router.patch("/alerts/{alert_id}", response_model=SecurityAlertResponse, summary="Update security alert status or summary")
def update_alert(
    alert_id: str,
    update_data: SecurityAlertUpdate,
    data_access: TenantDataAccess = Depends(get_tenant_data_access),
):
    try:
        updated = data_access.update_alert(alert_id, update_data)
    except CrossTenantAccessDeniedException:
        # Return 404 (not 403) so cross-tenant alert existence is not leaked.
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Security alert with ID '{alert_id}' not found",
        )

    if not updated:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Security alert with ID '{alert_id}' not found",
        )

    return updated.to_dict()
