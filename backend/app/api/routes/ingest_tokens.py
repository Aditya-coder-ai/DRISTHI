"""Write-Only Ingest Token, v1 Collector Ingest, and Persona Bundle API endpoints (/api/v1)."""

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy.orm import Session

from backend.app.api.deps import (
    get_current_tenant,
    get_db,
    get_ingestion_service,
    get_tenant_data_access,
)
from backend.app.api.routes.ingestion import ingestion_http_status
from backend.app.core.exceptions import CrossTenantAccessDeniedException, ResourceNotFoundException
from backend.app.core.ingest_auth import verify_ingest_or_service_api_key
from backend.app.core.security import verify_service_api_key
from backend.app.schemas.deployment import DeploymentRegisterRequest, DeploymentResponse
from backend.app.schemas.event import IngestionResponse
from backend.app.schemas.ingest_token import (
    GenerateBundleRequest,
    GenerateBundleResponse,
    IngestTokenCreatedResponse,
    IngestTokenCreateRequest,
    IngestTokenResponse,
    V1DeploymentHeartbeatRequest,
)
from backend.app.services.deployment_bundle_service import DeploymentBundleService
from backend.app.services.ingest_token_service import IngestTokenService
from backend.app.services.ingestion_service import IngestionService
from backend.app.services.tenant_data_access import TenantDataAccess

router = APIRouter()


@router.post(
    "/tokens/ingest",
    response_model=IngestTokenCreatedResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Mint a new write-only ingest token (Tenant Admin only; raw token returned once)",
)
def mint_ingest_token(
    payload: IngestTokenCreateRequest,
    db: Session = Depends(get_db),
    tenant_id: str = Depends(get_current_tenant),
    _authorized: bool = Depends(verify_service_api_key),
):
    try:
        record, raw_token = IngestTokenService(db, tenant_id).mint_token(payload)
        data = record.to_dict()
        data["token"] = raw_token
        return data
    except CrossTenantAccessDeniedException as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc))
    except ResourceNotFoundException as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))


@router.post(
    "/tokens/ingest/{token_id}/revoke",
    response_model=IngestTokenResponse,
    summary="Immediately revoke a write-only ingest token (Tenant Admin only)",
)
def revoke_ingest_token(
    token_id: str,
    db: Session = Depends(get_db),
    tenant_id: str = Depends(get_current_tenant),
    _authorized: bool = Depends(verify_service_api_key),
):
    try:
        record = IngestTokenService(db, tenant_id).revoke_token(token_id)
    except CrossTenantAccessDeniedException as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc))

    if not record:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Ingest token '{token_id}' not found",
        )
    return record.to_dict()


@router.post(
    "/events/ingest",
    response_model=IngestionResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Write-only telemetry ingestion endpoint for IngestToken or service API key",
)
async def ingest_events_v1(
    request: Request,
    response: Response,
    ingestion_service: IngestionService = Depends(get_ingestion_service),
    _authorized: bool = Depends(verify_ingest_or_service_api_key),
):
    payload = await request.json()
    ingest_ctx = getattr(request.state, "ingest_token", None)

    if ingest_ctx:
        token_tenant = ingest_ctx["tenant_id"]
        bound_asset_id = ingest_ctx.get("asset_id")
        is_persona_token = bool(ingest_ctx.get("persona"))

        items = payload if isinstance(payload, list) else [payload] if isinstance(payload, dict) else None
        if items is None:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Payload must be an event object or list of event objects",
            )

        sanitized_items = []
        for item in items:
            if not isinstance(item, dict):
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Each event item must be a JSON object",
                )
            item_copy = dict(item)
            meta = dict(item_copy.get("metadata") or {}) if isinstance(item_copy.get("metadata"), dict) else {}

            supplied_tenant = item_copy.get("tenant_id") or meta.get("tenant_id")
            if supplied_tenant and str(supplied_tenant).strip() != token_tenant:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail=f"Ingest token for tenant '{token_tenant}' cannot ingest events for tenant '{supplied_tenant}'",
                )
            item_copy["tenant_id"] = token_tenant
            if "tenant_id" in meta:
                meta["tenant_id"] = token_tenant
            item_copy["metadata"] = meta

            if bound_asset_id and not is_persona_token:
                supplied_asset = item_copy.get("asset_id")
                if supplied_asset and str(supplied_asset).strip() != bound_asset_id:
                    raise HTTPException(
                        status_code=status.HTTP_403_FORBIDDEN,
                        detail=f"Ingest token is bound to asset '{bound_asset_id}' and cannot ingest events for '{supplied_asset}'",
                    )
                item_copy.setdefault("asset_id", bound_asset_id)

            sanitized_items.append(item_copy)

        payload = sanitized_items if isinstance(payload, list) else sanitized_items[0]

    result = ingestion_service.ingest_payload(payload)
    response.status_code = ingestion_http_status(result)
    return result


@router.post(
    "/deployments/register",
    response_model=DeploymentResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Register or update a deceptive asset deployment (IngestToken or service API key)",
)
def register_deployment_v1(
    request: Request,
    payload: DeploymentRegisterRequest,
    db: Session = Depends(get_db),
    data_access: TenantDataAccess = Depends(get_tenant_data_access),
    _authorized: bool = Depends(verify_ingest_or_service_api_key),
):
    ingest_ctx = getattr(request.state, "ingest_token", None)
    try:
        if ingest_ctx:
            token_svc = IngestTokenService(db, ingest_ctx["tenant_id"])
            # Enforce single-asset binding BEFORE committing deployment changes
            if ingest_ctx.get("asset_id") and not ingest_ctx.get("persona"):
                if payload.asset_id.strip() != ingest_ctx["asset_id"]:
                    raise CrossTenantAccessDeniedException(
                        f"Ingest token '{ingest_ctx['id']}' is bound to asset '{ingest_ctx['asset_id']}'"
                    )

        deployment = data_access.register_deployment(payload)

        if ingest_ctx:
            IngestTokenService(db, ingest_ctx["tenant_id"]).bind_asset_on_register(
                ingest_ctx["id"], deployment.asset_id
            )

        return deployment.to_dict()
    except CrossTenantAccessDeniedException as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))


@router.post(
    "/deployments/heartbeat",
    response_model=DeploymentResponse,
    summary="Record deployment heartbeat and status update (IngestToken or service API key)",
)
def record_heartbeat_v1(
    request: Request,
    payload: V1DeploymentHeartbeatRequest,
    data_access: TenantDataAccess = Depends(get_tenant_data_access),
    _authorized: bool = Depends(verify_ingest_or_service_api_key),
):
    ingest_ctx = getattr(request.state, "ingest_token", None)
    try:
        if ingest_ctx and ingest_ctx.get("asset_id") and not ingest_ctx.get("persona"):
            existing = data_access.get_deployment(payload.deployment_id)
            if existing and existing.asset_id != ingest_ctx["asset_id"]:
                raise CrossTenantAccessDeniedException(
                    f"Ingest token is bound to asset '{ingest_ctx['asset_id']}' and cannot send heartbeats for '{existing.asset_id}'"
                )

        deployment = data_access.record_heartbeat(
            deployment_id=payload.deployment_id,
            status=payload.status,
            version=payload.version,
            metadata=payload.deploy_metadata,
        )
    except CrossTenantAccessDeniedException as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))

    if not deployment:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Deployment '{payload.deployment_id}' not found",
        )
    return deployment.to_dict()


@router.post(
    "/deployments/generate-bundle",
    response_model=GenerateBundleResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Generate a hardened 1-command decoy persona Docker Compose bundle with fresh ingest token",
)
def generate_deployment_bundle(
    payload: GenerateBundleRequest,
    db: Session = Depends(get_db),
    tenant_id: str = Depends(get_current_tenant),
    _authorized: bool = Depends(verify_service_api_key),
):
    try:
        return DeploymentBundleService(db, tenant_id).generate_bundle(payload)
    except CrossTenantAccessDeniedException as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
