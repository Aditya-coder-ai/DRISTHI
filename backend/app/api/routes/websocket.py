"""WebSocket router for live event streaming."""

from typing import Optional
from fastapi import APIRouter, Depends, Query, WebSocket, WebSocketDisconnect
from backend.app.core.logging import logger
from backend.app.core.security import verify_ws_api_key
from backend.app.websocket.manager import ws_manager

router = APIRouter(dependencies=[Depends(verify_ws_api_key)])


@router.websocket("/ws/events")
async def websocket_events_endpoint(
    websocket: WebSocket,
    tenant_id: Optional[str] = Query(None, description="Optional tenant scope filter for streamed events"),
):
    """Establishes real-time push telemetry feed for the frontend dashboard."""
    await ws_manager.connect(websocket, tenant_id=tenant_id)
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

