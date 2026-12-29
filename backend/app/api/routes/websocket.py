"""WebSocket router for authenticated, tenant-scoped live event streaming."""

import asyncio
import hmac
import json
from typing import Optional

from fastapi import APIRouter, Depends, Query, WebSocket, WebSocketDisconnect

from backend.app.core.config import settings
from backend.app.core.logging import logger
from backend.app.core.security import _SCOPED_TOKEN_PREFIXES, verify_ws_api_key
from backend.app.database.connection import get_db
from backend.app.services.api_keys import (
    WORKSPACE_API_KEY_PREFIX,
    verify_raw_workspace_api_key,
)
from backend.app.websocket.manager import ws_manager

router = APIRouter(dependencies=[Depends(verify_ws_api_key)])

WS_AUTH_TIMEOUT_SECONDS = 5.0
WS_CLOSE_UNAUTHORIZED = 4401
WS_CLOSE_FORBIDDEN = 4403


def _resolve_ws_auth(
    websocket: WebSocket,
    raw_key: str,
    payload_tenant: str,
    query_tenant: str,
) -> tuple[Optional[str], Optional[int], str]:
    """Authenticates a WebSocket first-message credential without logging secrets.

    Returns (authenticated_tenant_id, close_code, close_reason).
    """
    if not raw_key:
        return None, WS_CLOSE_UNAUTHORIZED, "Missing API key"

    if raw_key.startswith(_SCOPED_TOKEN_PREFIXES):
        return None, WS_CLOSE_FORBIDDEN, "Scoped ingest or feed tokens cannot access WebSocket telemetry"

    if raw_key.startswith(WORKSPACE_API_KEY_PREFIX):
        db_dependency = websocket.app.dependency_overrides.get(get_db, get_db)
        db_gen = db_dependency()
        db = next(db_gen)
        try:
            record = verify_raw_workspace_api_key(db, raw_key)
        finally:
            try:
                next(db_gen)
            except StopIteration:
                pass
            except Exception:
                pass

        if not record:
            return None, WS_CLOSE_UNAUTHORIZED, "Invalid or revoked workspace API key"

        if payload_tenant and payload_tenant != record.tenant_id:
            return None, WS_CLOSE_FORBIDDEN, "Tenant mismatch"
        if query_tenant and query_tenant != record.tenant_id:
            return None, WS_CLOSE_FORBIDDEN, "Tenant mismatch"

        return record.tenant_id, None, ""

    configured_key = settings.BACKEND_API_KEY
    if configured_key and hmac.compare_digest(raw_key, configured_key):
        if not payload_tenant:
            return None, WS_CLOSE_FORBIDDEN, "tenant_id is required in WebSocket auth payload"
        if query_tenant and query_tenant != payload_tenant:
            return None, WS_CLOSE_FORBIDDEN, "Tenant mismatch"
        return payload_tenant, None, ""

    return None, WS_CLOSE_UNAUTHORIZED, "Invalid or missing API key"


@router.websocket("/ws/events")
async def websocket_events_endpoint(
    websocket: WebSocket,
    tenant_id: Optional[str] = Query(None, description="Optional tenant scope filter for streamed events"),
):
    """Establishes an authenticated, tenant-bound real-time push telemetry feed.

    Clients must send {"type": "auth", "api_key": "...", "tenant_id": "..."} within 5s
    of connecting. Server responds {"type": "auth_ok", "tenant_id": "..."} before
    registering the connection for tenant-scoped broadcasts.
    """
    await websocket.accept()
    query_tenant = (tenant_id or "").strip()

    try:
        raw_auth_text = await asyncio.wait_for(
            websocket.receive_text(),
            timeout=WS_AUTH_TIMEOUT_SECONDS,
        )
    except asyncio.TimeoutError:
        logger.info("WebSocket authentication timed out")
        await websocket.close(code=WS_CLOSE_UNAUTHORIZED, reason="Authentication timeout")
        return
    except WebSocketDisconnect:
        return
    except Exception:
        await websocket.close(code=WS_CLOSE_UNAUTHORIZED, reason="Authentication failed")
        return

    try:
        auth_payload = json.loads(raw_auth_text)
    except Exception:
        logger.info("WebSocket rejected malformed auth payload")
        await websocket.close(code=WS_CLOSE_UNAUTHORIZED, reason="Invalid auth payload")
        return

    if not isinstance(auth_payload, dict) or auth_payload.get("type") != "auth":
        await websocket.close(code=WS_CLOSE_UNAUTHORIZED, reason="Authentication message required")
        return

    raw_key = auth_payload.get("api_key")
    clean_key = raw_key.strip() if isinstance(raw_key, str) else ""
    raw_tenant = auth_payload.get("tenant_id")
    payload_tenant = raw_tenant.strip() if isinstance(raw_tenant, str) else ""

    auth_tenant, close_code, close_reason = _resolve_ws_auth(
        websocket=websocket,
        raw_key=clean_key,
        payload_tenant=payload_tenant,
        query_tenant=query_tenant,
    )
    if close_code is not None or not auth_tenant:
        logger.info("WebSocket auth rejected with code=%s", close_code)
        await websocket.close(code=close_code or WS_CLOSE_UNAUTHORIZED, reason=close_reason)
        return

    await websocket.send_json({"type": "auth_ok", "tenant_id": auth_tenant})
    await ws_manager.register(websocket, tenant_id=auth_tenant)

    try:
        while True:
            # Keep connection open, handle client heartbeats
            data = await websocket.receive_text()
            if data.strip().lower() == "ping":
                await websocket.send_text("pong")
    except WebSocketDisconnect:
        await ws_manager.disconnect(websocket)
    except Exception as exc:
        logger.debug("WebSocket client exception: %s", exc)
        await ws_manager.disconnect(websocket)
