"""WebSocket Connection Manager for Real-Time Tenant-Scoped Threat Telemetry Streaming."""

import asyncio
from typing import Any, Dict, List, Optional
from fastapi import WebSocket
from backend.app.core.logging import logger


class WebSocketManager:
    """Maintains active tenant-bound WebSocket connections and broadcasts sanitized event frames."""

    def __init__(self):
        self.active_connections: List[WebSocket] = []
        self._connection_tenants: Dict[WebSocket, str] = {}
        self._lock = asyncio.Lock()
        self._loop: Optional[asyncio.AbstractEventLoop] = None

    async def register(self, websocket: WebSocket, tenant_id: str) -> None:
        """Registers an already-accepted, authenticated WebSocket strictly bound to tenant_id."""
        clean_tenant = tenant_id.strip() if isinstance(tenant_id, str) else ""
        if not clean_tenant:
            raise ValueError("Authenticated tenant_id is required to register a WebSocket client")
        try:
            self._loop = asyncio.get_running_loop()
        except RuntimeError:
            pass
        async with self._lock:
            self.active_connections.append(websocket)
            self._connection_tenants[websocket] = clean_tenant
        logger.info(
            "WebSocket client registered for tenant=%s. Active connections: %d",
            clean_tenant,
            len(self.active_connections),
        )

    async def connect(self, websocket: WebSocket, tenant_id: str) -> None:
        await websocket.accept()
        await self.register(websocket, tenant_id=tenant_id)

    async def disconnect(self, websocket: WebSocket) -> None:
        async with self._lock:
            if websocket in self.active_connections:
                self.active_connections.remove(websocket)
            self._connection_tenants.pop(websocket, None)
        logger.info("WebSocket client disconnected. Active connections: %d", len(self.active_connections))

    async def broadcast(self, message: Dict[str, Any]) -> None:
        """Broadcasts JSON payload strictly to active clients matching message tenant_id."""
        msg_tenant: Optional[str] = None
        if isinstance(message, dict):
            raw_t = message.get("tenant_id")
            if not raw_t and isinstance(message.get("data"), dict):
                raw_t = message["data"].get("tenant_id")
            if isinstance(raw_t, str) and raw_t.strip():
                msg_tenant = raw_t.strip()

        if not msg_tenant:
            logger.debug("Dropped WebSocket broadcast missing tenant_id")
            return

        async with self._lock:
            dead_connections = []
            for connection in list(self.active_connections):
                conn_tenant = self._connection_tenants.get(connection)
                if not conn_tenant or conn_tenant != msg_tenant:
                    continue
                try:
                    await connection.send_json(message)
                except Exception as exc:
                    logger.debug("Failed to deliver message to WebSocket client: %s", exc)
                    dead_connections.append(connection)

            for dead in dead_connections:
                if dead in self.active_connections:
                    self.active_connections.remove(dead)
                self._connection_tenants.pop(dead, None)

    def broadcast_sync(self, message: Dict[str, Any]) -> None:
        """Helper to schedule broadcast from synchronous request contexts."""
        if not self.active_connections:
            return
        if self._loop is not None and self._loop.is_running():
            asyncio.run_coroutine_threadsafe(self.broadcast(message), self._loop)
            return
        try:
            loop = asyncio.get_event_loop()
            if loop.is_running():
                asyncio.run_coroutine_threadsafe(self.broadcast(message), loop)
            else:
                loop.run_until_complete(self.broadcast(message))
        except RuntimeError:
            # No running event loop in current thread
            pass


ws_manager = WebSocketManager()
