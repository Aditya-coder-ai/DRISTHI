"""Cross-Service Breadcrumb Graph API endpoints (mounted at /api/v1)."""

from math import ceil
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query, status

from backend.app.api.deps import get_tenant_data_access
from backend.app.core.exceptions import (
    CrossTenantAccessDeniedException,
    InvalidPayloadException,
    ResourceNotFoundException,
)
from backend.app.core.security import verify_service_api_key
from backend.app.schemas.breadcrumb import (
    BreadcrumbCreate,
    BreadcrumbCreateResponse,
    BreadcrumbDeleteResponse,
    BreadcrumbGraphResponse,
    BreadcrumbStatus,
    PaginatedLateralMovementIncidentsResponse,
)
from backend.app.services.breadcrumb_service import BreadcrumbConflictError
from backend.app.services.tenant_data_access import TenantDataAccess

router = APIRouter(dependencies=[Depends(verify_service_api_key)])


@router.post(
    "/breadcrumbs",
    response_model=BreadcrumbCreateResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create a cross-service breadcrumb link and generate bait artifact",
)
def create_breadcrumb(
    payload: BreadcrumbCreate,
    data_access: TenantDataAccess = Depends(get_tenant_data_access),
):
    try:
        link, honeytoken, artifact = data_access.create_breadcrumb(payload)
        response_data = link.to_dict()
        response_data["honeytoken_type"] = honeytoken.token_type
        response_data["honeytoken_value_masked"] = honeytoken.token_value_masked
        response_data["artifact"] = artifact.model_dump()
        return response_data
    except CrossTenantAccessDeniedException as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc))
    except ResourceNotFoundException as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc))
    except BreadcrumbConflictError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc))
    except (InvalidPayloadException, ValueError) as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))


@router.get(
    "/breadcrumbs/graph",
    response_model=BreadcrumbGraphResponse,
    summary="Return tenant-scoped breadcrumb graph (nodes and edges) for visualization",
)
def get_breadcrumb_graph(
    data_access: TenantDataAccess = Depends(get_tenant_data_access),
    status_filter: Optional[str] = Query(
        None,
        alias="status",
        description="Optional edge status filter (active, triggered, revoked)",
    ),
    include_unlinked_assets: bool = Query(
        True,
        description="Include registered tenant assets that have no breadcrumb edges yet",
    ),
):
    if status_filter:
        clean_status = status_filter.strip().lower()
        valid_statuses = {s.value for s in BreadcrumbStatus}
        if clean_status not in valid_statuses:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Invalid status '{status_filter}'. Must be one of {sorted(valid_statuses)}",
            )
    else:
        clean_status = None

    return data_access.get_breadcrumb_graph(
        status_filter=clean_status,
        include_unlinked_assets=include_unlinked_assets,
    )


@router.get(
    "/breadcrumbs/incidents",
    response_model=PaginatedLateralMovementIncidentsResponse,
    summary="List correlated lateral movement incidents for the authenticated tenant",
)
def list_lateral_movement_incidents(
    data_access: TenantDataAccess = Depends(get_tenant_data_access),
    page: int = Query(1, ge=1, description="Page number"),
    page_size: int = Query(20, ge=1, le=100, description="Items per page"),
    limit: Optional[int] = Query(None, ge=1, le=100, description="Alias for page_size"),
    breadcrumb_link_id: Optional[str] = Query(None, description="Filter by breadcrumb link ID"),
    source_ip: Optional[str] = Query(None, description="Filter by attacker source IP"),
):
    effective_page_size = limit if limit is not None else page_size
    items, total = data_access.list_lateral_movement_incidents(
        page=page,
        page_size=effective_page_size,
        breadcrumb_link_id=breadcrumb_link_id,
        source_ip=source_ip,
    )
    total_pages = ceil(total / effective_page_size) if total > 0 else 1
    return PaginatedLateralMovementIncidentsResponse(
        total=total,
        page=page,
        page_size=effective_page_size,
        limit=effective_page_size,
        total_pages=total_pages,
        items=[it.to_dict() for it in items],
    )


@router.delete(
    "/breadcrumbs/{link_id}",
    response_model=BreadcrumbDeleteResponse,
    summary="Revoke or permanently delete a breadcrumb link",
)
def delete_breadcrumb(
    link_id: str,
    hard: bool = Query(False, description="If true, permanently delete; otherwise soft-revoke"),
    data_access: TenantDataAccess = Depends(get_tenant_data_access),
):
    try:
        success = data_access.delete_breadcrumb(link_id, hard_delete=hard)
    except CrossTenantAccessDeniedException as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc))

    if not success:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Breadcrumb link '{link_id}' not found",
        )

    return BreadcrumbDeleteResponse(
        status="success",
        id=link_id,
        action="deleted" if hard else "revoked",
    )
