"""API tests for authenticated WebSocket real-time event streaming."""

from backend.app.services.api_keys import create_workspace_api_key
from backend.tests.conftest import DEFAULT_TENANT_ID


def test_websocket_connection_and_heartbeat(client, test_db):
    _record, raw_key = create_workspace_api_key(
        test_db,
        tenant_id=DEFAULT_TENANT_ID,
        label="WS Heartbeat Test",
    )
    with client.websocket_connect("/ws/events") as websocket:
        websocket.send_json(
            {
                "type": "auth",
                "api_key": raw_key,
                "tenant_id": DEFAULT_TENANT_ID,
            }
        )
        ack = websocket.receive_json()
        assert ack == {"type": "auth_ok", "tenant_id": DEFAULT_TENANT_ID}
        websocket.send_text("ping")
        data = websocket.receive_text()
        assert data == "pong"
