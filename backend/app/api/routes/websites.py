"""SaaS Website Connector API: CRUD, Connector Templates, Public Origin-Locked Beacon & JS SDK."""

from __future__ import annotations

import json
from pathlib import Path
from typing import List

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from fastapi.responses import JSONResponse
from pydantic import ValidationError
from sqlalchemy.orm import Session

from backend.app.api.deps import get_current_tenant, get_db
from backend.app.core.beacon import (
    BEACON_MAX_BODY_BYTES,
    beacon_rate_limiter,
    extract_client_ip,
    extract_request_origin,
)
from backend.app.core.exceptions import CrossTenantAccessDeniedException
from backend.app.core.security import verify_service_api_key
from backend.app.schemas.website import (
    BeaconAcceptedResponse,
    BeaconEventPayload,
    WebsiteConnectorsResponse,
    WebsiteCreateRequest,
    WebsiteDeleteResponse,
    WebsiteResponse,
)
from backend.app.services.website_connector_service import WebsiteConnectorService

router = APIRouter()
sdk_router = APIRouter()

_SDK_FILE_PATH = Path(__file__).resolve().parents[2] / "static" / "drishti-trap.js"
_SDK_JS_CACHE: str = _SDK_FILE_PATH.read_text(encoding="utf-8")


def _resolve_backend_base_url(request: Request) -> str:
    base = str(request.base_url).rstrip("/")
    fwd_proto = (request.headers.get("x-forwarded-proto") or "").split(",", 1)[0].strip().lower()
    if fwd_proto == "https" and base.startswith("http://"):
        return "https://" + base[len("http://"):]
    return base


async def _read_bounded_body(request: Request, max_bytes: int) -> bytes:
    """Reads request body up to max_bytes, raising HTTP 413 before buffering oversized payloads."""
    raw_len = request.headers.get("content-length")
    if raw_len is not None:
        try:
            declared = int(raw_len.strip())
        except ValueError:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid Content-Length header",
            )
        if declared > max_bytes:
            raise HTTPException(
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                detail=f"Beacon payload exceeds {max_bytes} byte limit",
            )

    chunks: List[bytes] = []
    total = 0
    async for chunk in request.stream():
        if not chunk:
            continue
        total += len(chunk)
        if total > max_bytes:
            raise HTTPException(
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                detail=f"Beacon payload exceeds {max_bytes} byte limit",
            )
        chunks.append(chunk)
    return b"".join(chunks)


# ----------------------------------------------------------------------
# Public Hosted JS Tripwire SDK
# ----------------------------------------------------------------------


@sdk_router.get(
    "/sdk/v1/drishti-trap.js",
    summary="Serve lightweight zero-dependency CSP-friendly DRISTHI web tripwire SDK",
)
def serve_trap_sdk() -> Response:
    return Response(
        content=_SDK_JS_CACHE,
        media_type="application/javascript; charset=utf-8",
        headers={
            "Cache-Control": "public, max-age=3600",
            "X-Content-Type-Options": "nosniff",
        },
    )


# ----------------------------------------------------------------------
# Public Origin-Locked Beacon Endpoint (No Secret in Browser HTML)
# ----------------------------------------------------------------------


@router.post(
    "/beacon/{site_id}",
    response_model=BeaconAcceptedResponse,
    status_code=status.HTTP_202_ACCEPTED,
    summary="Public origin-locked tripwire beacon endpoint (no secret required)",
)
async def receive_website_beacon(
    site_id: str,
    request: Request,
    db: Session = Depends(get_db),
):
    svc = WebsiteConnectorService(db)
    site = svc.get_active_site_public(site_id)
    if not site:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Monitored website not found or inactive",
        )

    request_origin = extract_request_origin(
        request.headers.get("origin"),
        request.headers.get("referer"),
    )
    if not request_origin or request_origin != site.origin:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Origin is not authorized for this website",
        )

    client_ip = extract_client_ip(request)
    allowed, retry_after = beacon_rate_limiter.allow(site.site_id, client_ip)
    if not allowed:
        return JSONResponse(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            content={"detail": "Rate limit exceeded for beacon ingestion"},
            headers={"Retry-After": str(retry_after)},
        )

    content_type = (request.headers.get("content-type") or "").split(";", 1)[0].strip().lower()
    if content_type not in ("application/json", "text/plain"):
        raise HTTPException(
            status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
            detail="Beacon Content-Type must be application/json or text/plain",
        )

    raw_body = await _read_bounded_body(request, BEACON_MAX_BODY_BYTES)
    if not raw_body:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Beacon payload cannot be empty",
        )

    try:
        decoded = json.loads(raw_body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Beacon payload must be valid UTF-8 JSON",
        )

    if not isinstance(decoded, dict):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Beacon payload must be a JSON object",
        )

    try:
        payload = BeaconEventPayload.model_validate(decoded)
    except ValidationError as exc:
        safe_errors = [
            {"loc": list(err.get("loc", ())), "msg": str(err.get("msg", "Invalid value")), "type": str(err.get("type", "value_error"))}
            for err in exc.errors(include_url=False, include_input=False)
        ]
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=safe_errors,
        )

    event_id, persisted = svc.record_beacon_event(
        site=site,
        payload=payload,
        client_ip=client_ip,
        user_agent=request.headers.get("user-agent"),
    )
    return BeaconAcceptedResponse(
        status="accepted",
        site_id=site.site_id,
        trap_type=payload.trap_type,
        persisted=persisted,
        event_id=event_id if persisted > 0 else None,
    )


# ----------------------------------------------------------------------
# Authenticated Tenant-Scoped Website Management & Connector Generators
# ----------------------------------------------------------------------


@router.post(
    "/websites",
    response_model=WebsiteResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Register a new customer website for tripwire beacon and edge connectors",
)
def create_website(
    payload: WebsiteCreateRequest,
    db: Session = Depends(get_db),
    tenant_id: str = Depends(get_current_tenant),
    _authorized: bool = Depends(verify_service_api_key),
):
    site = WebsiteConnectorService(db, tenant_id).create_website(payload)
    return site.to_dict()


@router.get(
    "/websites",
    response_model=List[WebsiteResponse],
    summary="List active connected websites for the current tenant",
)
def list_websites(
    db: Session = Depends(get_db),
    tenant_id: str = Depends(get_current_tenant),
    _authorized: bool = Depends(verify_service_api_key),
):
    sites = WebsiteConnectorService(db, tenant_id).list_websites()
    return [site.to_dict() for site in sites]


@router.delete(
    "/websites/{site_id}",
    response_model=WebsiteDeleteResponse,
    summary="Deactivate a connected website for the current tenant",
)
def delete_website(
    site_id: str,
    db: Session = Depends(get_db),
    tenant_id: str = Depends(get_current_tenant),
    _authorized: bool = Depends(verify_service_api_key),
):
    try:
        deleted = WebsiteConnectorService(db, tenant_id).delete_website(site_id)
    except CrossTenantAccessDeniedException as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc))
    if not deleted:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Website '{site_id}' not found",
        )
    return WebsiteDeleteResponse(status="success", site_id=site_id, action="deleted")


@router.get(
    "/websites/{site_id}/connectors",
    response_model=WebsiteConnectorsResponse,
    summary="Generate copy-paste website connector snippets with safe placeholders",
)
def get_website_connectors(
    site_id: str,
    request: Request,
    db: Session = Depends(get_db),
    tenant_id: str = Depends(get_current_tenant),
    _authorized: bool = Depends(verify_service_api_key),
):
    svc = WebsiteConnectorService(db, tenant_id)
    try:
        site = svc.get_tenant_website(site_id)
    except CrossTenantAccessDeniedException as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc))
    if not site:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Website '{site_id}' not found",
        )
    return svc.build_connectors(site, backend_url=_resolve_backend_base_url(request))


@router.post(
    "/websites/{site_id}/test-event",
    response_model=BeaconAcceptedResponse,
    status_code=status.HTTP_202_ACCEPTED,
    summary="Send a verified tenant-scoped test trap event through the ingestion pipeline",
)
def send_test_trap_event(
    site_id: str,
    request: Request,
    db: Session = Depends(get_db),
    tenant_id: str = Depends(get_current_tenant),
    _authorized: bool = Depends(verify_service_api_key),
):
    svc = WebsiteConnectorService(db, tenant_id)
    try:
        site = svc.get_tenant_website(site_id)
    except CrossTenantAccessDeniedException as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc))
    if not site:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Website '{site_id}' not found",
        )

    payload = BeaconEventPayload(
        trap_type="test_trap",
        page_path="/drishti-connector-test",
        detail="Dashboard verification test event",
    )
    event_id, persisted = svc.record_beacon_event(
        site=site,
        payload=payload,
        client_ip=extract_client_ip(request),
        user_agent=request.headers.get("user-agent") or "drishti-dashboard-test",
    )
    return BeaconAcceptedResponse(
        status="accepted",
        site_id=site.site_id,
        trap_type=payload.trap_type,
        persisted=persisted,
        event_id=event_id if persisted > 0 else None,
    )
