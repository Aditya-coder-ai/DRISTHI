"""Workspace API key management and session authentication verification endpoints (/api/v1)."""

from typing import Any, Dict, List

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from backend.app.core.exceptions import (
    CrossTenantAccessDeniedException,
    ResourceNotFoundException,
)
from backend.app.core.security import (
    verify_admin_api_key,
    verify_workspace_or_admin_key,
)
from backend.app.database.connection import get_db
from backend.app.schemas.workspace_api_key import (
    AuthVerifyResponse,
    WorkspaceAPIKeyCreatedResponse,
    WorkspaceAPIKeyCreateRequest,
    WorkspaceAPIKeyResponse,
)
from backend.app.services.api_keys import (
    create_workspace_api_key,
    list_workspace_api_keys,
    revoke_workspace_api_key,
)

router = APIRouter()


@router.get(
    "/auth/verify",
    response_model=AuthVerifyResponse,
    summary="Verify X-API-KEY (and optional tenant_id) before persisting credentials client-side",
)
def verify_auth(
    auth_info: Dict[str, Any] = Depends(verify_workspace_or_admin_key),
):
    return AuthVerifyResponse(**auth_info)


@router.post(
    "/workspaces/{tenant_id}/api-keys",
    response_model=WorkspaceAPIKeyCreatedResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Mint a new tenant-scoped workspace API key (Admin BACKEND_API_KEY only; raw key shown once)",
)
def create_key(
    tenant_id: str,
    payload: WorkspaceAPIKeyCreateRequest = WorkspaceAPIKeyCreateRequest(),
    db: Session = Depends(get_db),
    _authorized: bool = Depends(verify_admin_api_key),
):
    try:
        record, raw_key = create_workspace_api_key(
            db,
            tenant_id=tenant_id,
            label=payload.label,
        )
    except ResourceNotFoundException as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))

    data = record.to_dict()
    data["api_key"] = raw_key
    return data


@router.get(
    "/workspaces/{tenant_id}/api-keys",
    response_model=List[WorkspaceAPIKeyResponse],
    summary="List active and revoked workspace API keys for a tenant (metadata only; Admin only)",
)
def list_keys(
    tenant_id: str,
    db: Session = Depends(get_db),
    _authorized: bool = Depends(verify_admin_api_key),
):
    try:
        records = list_workspace_api_keys(db, tenant_id=tenant_id)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
    return [r.to_dict() for r in records]


@router.post(
    "/workspaces/{tenant_id}/api-keys/{key_id}/revoke",
    response_model=WorkspaceAPIKeyResponse,
    summary="Immediately revoke a workspace API key (Admin only)",
)
def revoke_key(
    tenant_id: str,
    key_id: int,
    db: Session = Depends(get_db),
    _authorized: bool = Depends(verify_admin_api_key),
):
    try:
        record = revoke_workspace_api_key(db, tenant_id=tenant_id, key_id=key_id)
    except CrossTenantAccessDeniedException as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))

    if not record:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Workspace API key '{key_id}' not found",
        )
    return record.to_dict()
