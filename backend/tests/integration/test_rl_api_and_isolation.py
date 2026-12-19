"""Integration tests for /api/v1/rl/* endpoints, guardrails, WS broadcasts, and tenant isolation."""

from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from fastapi.testclient import TestClient

from backend.app.models.rl import RLDecisionLog, RLExperienceLog, RLTenantPolicy
from backend.app.models.session import AttackerSession
from backend.app.services.rl_service import RLService
from rl_engine.schemas import DeceptionAction


def _seed_two_tenants(client: TestClient):
    client.post("/api/tenants", json={"tenant_id": "tenant-alpha", "name": "Alpha Corp"})
    client.post("/api/tenants", json={"tenant_id": "tenant-beta", "name": "Beta Corp"})

    # Alpha assets (SSH + DB for cross-service bait)
    client.post(
        "/api/assets",
        json={"asset_id": "alpha-ssh-01", "name": "Alpha SSH", "asset_type": "ssh_honeypot"},
        headers={"X-Tenant-ID": "tenant-alpha"},
    )
    client.post(
        "/api/assets",
        json={"asset_id": "alpha-db-01", "name": "Alpha DB", "asset_type": "database_honeypot"},
        headers={"X-Tenant-ID": "tenant-alpha"},
    )

    # Beta asset
    client.post(
        "/api/assets",
        json={"asset_id": "beta-ssh-01", "name": "Beta SSH", "asset_type": "ssh_honeypot"},
        headers={"X-Tenant-ID": "tenant-beta"},
    )

    # Seed an interactive SSH session for Alpha via event ingestion
    base_ts = datetime.now(timezone.utc) - timedelta(seconds=60)
    client.post(
        "/api/events",
        json={
            "event_id": "evt-alpha-rl-1",
            "tenant_id": "tenant-alpha",
            "asset_id": "alpha-ssh-01",
            "session_id": "sess-alpha-rl-01",
            "event_type": "login_success",
            "source_ip": "203.0.113.10",
            "protocol": "SSH",
            "status": "success",
            "timestamp": base_ts.isoformat(),
            "metadata": {"session_id": "sess-alpha-rl-01"},
        },
    )
    client.post(
        "/api/events",
        json={
            "event_id": "evt-alpha-rl-2",
            "tenant_id": "tenant-alpha",
            "asset_id": "alpha-ssh-01",
            "session_id": "sess-alpha-rl-01",
            "event_type": "command_execution",
            "source_ip": "203.0.113.10",
            "protocol": "SSH",
            "status": "executed",
            "timestamp": (base_ts + timedelta(seconds=45)).isoformat(),
            "metadata": {"session_id": "sess-alpha-rl-01", "command": "uname -a; ls -la"},
        },
    )


def _assert_no_raw_secrets(obj):
    if isinstance(obj, dict):
        for k, v in obj.items():
            lk = k.lower()
            assert "secret_access_key" not in lk
            assert "password" not in lk
            assert "connection_string" not in lk
            assert "private_key" not in lk
            assert "generated_credentials" not in lk
            _assert_no_raw_secrets(v)
    elif isinstance(obj, list):
        for item in obj:
            _assert_no_raw_secrets(item)


def test_default_shadow_mode_and_policy_patch_validation(client: TestClient):
    _seed_two_tenants(client)
    headers = {"X-Tenant-ID": "tenant-alpha"}

    # Default policy is safe shadow mode
    pol = client.get("/api/v1/rl/policy", headers=headers)
    assert pol.status_code == 200
    assert pol.json()["execution_mode"] == "shadow"

    # Switch to rule_baseline (still shadow) and decide on Alpha session
    upd = client.patch(
        "/api/v1/rl/policy",
        json={"policy_type": "rule_baseline", "execution_mode": "shadow"},
        headers=headers,
    )
    assert upd.status_code == 200
    assert upd.json()["policy_type"] == "rule_baseline"

    dec = client.post(
        "/api/v1/rl/decide",
        json={
            "session_id": "sess-alpha-rl-01",
            "state_snapshot": {
                "asset_type": "ssh",
                "session_duration_sec": 45.0,
                "event_count": 4,
                "command_rate": 4.0,
                "auth_failure_ratio": 0.0,
                "unique_mitre_techniques_count": 1,
                "previous_action_id": 0,
            },
        },
        headers=headers,
    )
    assert dec.status_code == 200
    body = dec.json()
    assert body["execution_mode"] == "shadow"
    assert body["recommended_action"] == "INJECT_LURE_FILE"
    assert body["action"] == "OBSERVE_PASSIVE"
    assert body["guardrail_override"] is True
    assert body["guardrail_reason"] == "shadow_mode_observe_only"

    # Reject invalid execution_mode and inverted tarpit bounds (including merged with DB row)
    bad_mode = client.patch("/api/v1/rl/policy", json={"execution_mode": "yolo"}, headers=headers)
    assert bad_mode.status_code == 422

    bad_tarpit = client.patch("/api/v1/rl/policy", json={"tarpit_min_ms": 950}, headers=headers)
    assert bad_tarpit.status_code == 400


def test_active_mode_lure_rate_limit_and_secret_redaction(client: TestClient, test_db):
    _seed_two_tenants(client)
    headers = {"X-Tenant-ID": "tenant-alpha"}

    client.patch(
        "/api/v1/rl/policy",
        json={
            "policy_type": "rule_baseline",
            "execution_mode": "active",
            "max_lures_per_session": 2,
        },
        headers=headers,
    )

    lure_snapshot = {
        "asset_type": "ssh",
        "session_duration_sec": 45.0,
        "event_count": 4,
        "command_rate": 4.0,
        "auth_failure_ratio": 0.0,
        "unique_mitre_techniques_count": 1,
        "previous_action_id": 0,
    }

    with patch("backend.app.services.rl_service.ws_manager.broadcast_sync") as mock_ws:
        r1 = client.post(
            "/api/v1/rl/decide",
            json={"session_id": "sess-alpha-rl-01", "state_snapshot": lure_snapshot},
            headers=headers,
        )
        r2 = client.post(
            "/api/v1/rl/decide",
            json={"session_id": "sess-alpha-rl-01", "state_snapshot": lure_snapshot},
            headers=headers,
        )
        r3 = client.post(
            "/api/v1/rl/decide",
            json={"session_id": "sess-alpha-rl-01", "state_snapshot": lure_snapshot},
            headers=headers,
        )

    assert r1.status_code == 200 and r1.json()["action"] == "INJECT_LURE_FILE"
    assert r1.json()["directive_payload"]["honeytoken_id"].startswith("htk-")
    assert "token_value_masked" in r1.json()["directive_payload"]
    _assert_no_raw_secrets(r1.json())

    assert r2.status_code == 200 and r2.json()["action"] == "INJECT_LURE_FILE"
    _assert_no_raw_secrets(r2.json())

    # 3rd lure blocked by server-side rate limit
    assert r3.status_code == 200
    assert r3.json()["recommended_action"] == "INJECT_LURE_FILE"
    assert r3.json()["action"] == "OBSERVE_PASSIVE"
    assert r3.json()["guardrail_override"] is True
    assert "max_lures_per_session_reached" in (r3.json()["guardrail_reason"] or "")

    # Verify WS broadcast emitted rl.action_selected without secrets
    assert mock_ws.call_count == 3
    for call in mock_ws.call_args_list:
        frame = call.args[0]
        assert frame["type"] == "rl.action_selected"
        assert frame["tenant_id"] == "tenant-alpha"
        _assert_no_raw_secrets(frame)

    # Cross-service bait creates masked BreadcrumbLink; ESCALATE_CONTAINMENT escalates session + webhook
    bait_res = client.post(
        "/api/v1/rl/decide",
        json={
            "session_id": "sess-alpha-rl-01",
            "state_snapshot": {
                **lure_snapshot,
                "honeytoken_accessed": True,
                "cross_service_pivot_detected": False,
            },
        },
        headers=headers,
    )
    assert bait_res.status_code == 200
    assert bait_res.json()["action"] == "SURFACE_CROSS_SERVICE_BAIT"
    assert bait_res.json()["directive_payload"].get("provisioning_status") == "created"
    assert bait_res.json()["directive_payload"]["target_asset_id"] == "alpha-db-01"
    _assert_no_raw_secrets(bait_res.json())

    with patch("backend.app.services.rl_service.WebhookDeliveryService.dispatch_incident_async") as mock_wh:
        esc_res = client.post(
            "/api/v1/rl/decide",
            json={
                "session_id": "sess-alpha-rl-01",
                "state_snapshot": {
                    **lure_snapshot,
                    "honeytoken_accessed": True,
                    "cross_service_pivot_detected": True,
                    "current_risk_score": 95.0,
                },
            },
            headers=headers,
        )
    assert esc_res.status_code == 200
    assert esc_res.json()["action"] == "ESCALATE_CONTAINMENT"
    assert esc_res.json()["directive_payload"]["keep_observable"] is True
    assert mock_wh.call_count == 1
    sess = test_db.query(AttackerSession).filter_by(session_id="sess-alpha-rl-01").first()
    assert sess is not None and sess.status == "escalated"


def test_multi_tenant_isolation_across_rl_endpoints_and_models(client: TestClient, test_db):
    _seed_two_tenants(client)
    alpha = {"X-Tenant-ID": "tenant-alpha"}
    beta = {"X-Tenant-ID": "tenant-beta"}

    # Enable online learning ONLY for Alpha on LinUCB
    client.patch(
        "/api/v1/rl/policy",
        json={"policy_type": "linucb", "execution_mode": "active", "online_learning_enabled": True},
        headers=alpha,
    )
    dec_a = client.post("/api/v1/rl/decide", json={"session_id": "sess-alpha-rl-01"}, headers=alpha)
    assert dec_a.status_code == 200
    decision_id_a = dec_a.json()["decision_id"]

    # Beta CANNOT decide on Alpha's session or asset
    assert client.post("/api/v1/rl/decide", json={"session_id": "sess-alpha-rl-01"}, headers=beta).status_code == 403
    assert (
        client.post(
            "/api/v1/rl/decide",
            json={
                "session_id": "sess-beta-own",
                "asset_id": "alpha-ssh-01",
                "state_snapshot": {"asset_type": "ssh"},
            },
            headers=beta,
        ).status_code
        == 403
    )

    # Beta CANNOT submit feedback on Alpha's decision or session
    assert (
        client.post(
            "/api/v1/rl/feedback",
            json={"session_id": "sess-alpha-rl-01", "decision_id": decision_id_a, "done": True},
            headers=beta,
        ).status_code
        == 403
    )
    assert (
        client.post(
            "/api/v1/rl/feedback",
            json={"session_id": "sess-beta-own", "decision_id": decision_id_a, "done": True},
            headers=beta,
        ).status_code
        == 403
    )

    # Alpha submits feedback -> updates Alpha's isolated model_state ONLY
    fb_a = client.post(
        "/api/v1/rl/feedback",
        json={
            "session_id": "sess-alpha-rl-01",
            "decision_id": decision_id_a,
            "action_id": int(DeceptionAction.INJECT_LURE_FILE),
            "next_state_snapshot": {
                "asset_type": "ssh",
                "session_duration_sec": 90.0,
                "event_count": 7,
                "command_rate": 4.5,
                "unique_mitre_techniques_count": 3,
                "honeytoken_accessed": True,
            },
            "done": False,
        },
        headers=alpha,
    )
    assert fb_a.status_code == 201
    assert fb_a.json()["model_updated"] is True
    assert fb_a.json()["reward"] > 0.0

    # Verify Alpha has decision/experience logs and custom model_state; Beta sees ZERO Alpha data
    list_a = client.get("/api/v1/rl/decisions", headers=alpha)
    list_b = client.get("/api/v1/rl/decisions", headers=beta)
    assert list_a.json()["total"] == 1
    assert list_b.json()["total"] == 0

    assert test_db.query(RLExperienceLog).filter_by(tenant_id="tenant-alpha").count() == 1
    assert test_db.query(RLExperienceLog).filter_by(tenant_id="tenant-beta").count() == 0
    assert test_db.query(RLDecisionLog).filter_by(tenant_id="tenant-beta").count() == 0

    pol_a = client.get("/api/v1/rl/policy", headers=alpha).json()
    pol_b = client.get("/api/v1/rl/policy", headers=beta).json()
    assert pol_a["has_custom_model_state"] is True
    assert pol_b["has_custom_model_state"] is False
    assert test_db.query(RLTenantPolicy).filter_by(tenant_id="tenant-beta").first() is None


def test_websocket_manager_tenant_scoping():
    import asyncio
    from backend.app.websocket.manager import WebSocketManager

    class FakeWebSocket:
        def __init__(self):
            self.messages = []

        async def accept(self):
            pass

        async def send_json(self, msg):
            self.messages.append(msg)

    async def _run():
        mgr = WebSocketManager()
        ws_alpha = FakeWebSocket()
        ws_beta = FakeWebSocket()
        ws_global = FakeWebSocket()
        await mgr.connect(ws_alpha, tenant_id="tenant-alpha")
        await mgr.connect(ws_beta, tenant_id="tenant-beta")
        await mgr.connect(ws_global)

        frame = {
            "type": "rl.action_selected",
            "tenant_id": "tenant-alpha",
            "data": {"tenant_id": "tenant-alpha", "action": "OBSERVE_PASSIVE"},
        }
        await mgr.broadcast(frame)

        assert len(ws_alpha.messages) == 1
        assert len(ws_beta.messages) == 0
        assert len(ws_global.messages) == 1

    asyncio.run(_run())
