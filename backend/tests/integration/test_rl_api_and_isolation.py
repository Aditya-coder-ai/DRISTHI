"""Integration tests for /api/v1/rl/* endpoints, guardrails, WS broadcasts, and tenant isolation."""

from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from fastapi.testclient import TestClient
import pytest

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
    bait_masked = bait_res.json()["directive_payload"]["token_value_masked"]
    assert bait_masked.startswith("postgresql://db_canary_")
    assert "/rl_bait_" in bait_masked
    assert ":****@" in bait_masked
    assert len(bait_masked) <= 128
    assert not any(ch in bait_masked for ch in (" ", "(", ")", ">"))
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
        ws_unscoped = FakeWebSocket()
        await mgr.connect(ws_alpha, tenant_id="tenant-alpha")
        await mgr.connect(ws_beta, tenant_id="tenant-beta")
        with pytest.raises(ValueError):
            await mgr.connect(ws_unscoped, tenant_id="")

        frame = {
            "type": "rl.action_selected",
            "tenant_id": "tenant-alpha",
            "data": {"tenant_id": "tenant-alpha", "action": "OBSERVE_PASSIVE"},
        }
        await mgr.broadcast(frame)
        # Unscoped messages missing tenant_id must be dropped
        await mgr.broadcast({"type": "rl.action_selected", "data": {"action": "OBSERVE_PASSIVE"}})

        assert len(ws_alpha.messages) == 1
        assert len(ws_beta.messages) == 0
        assert len(ws_unscoped.messages) == 0

    asyncio.run(_run())


def test_serving_alpha_enforced_and_exploitation_when_online_learning_off(client: TestClient):
    _seed_two_tenants(client)
    headers = {"X-Tenant-ID": "tenant-alpha"}

    # Even though linucb_v1.json was trained with train_alpha=4.0, default tenant config uses 0.35
    cfg = client.get("/api/v1/rl/policy", headers=headers).json()
    assert cfg["exploration_alpha"] == 0.35
    assert cfg["online_learning_enabled"] is False
    if cfg.get("evaluation_metrics"):
        assert cfg["evaluation_metrics"].get("train_alpha") == 4.0
        assert cfg["evaluation_metrics"].get("eval_alpha") == 0.0

    # Active mode with online_learning_enabled=False forces pure exploitation (effective_alpha=0.00)
    client.patch(
        "/api/v1/rl/policy",
        json={"policy_type": "linucb", "execution_mode": "active", "online_learning_enabled": False},
        headers=headers,
    )
    dec_exploit = client.post(
        "/api/v1/rl/decide",
        json={"session_id": "sess-alpha-rl-01", "explore": True},
        headers=headers,
    )
    assert dec_exploit.status_code == 200
    assert "effective_alpha=0.00" in dec_exploit.json()["reasoning"]

    # Enabling online learning allows exploration bounded to tenant exploration_alpha=0.35 (never 4.0)
    client.patch(
        "/api/v1/rl/policy",
        json={"online_learning_enabled": True, "exploration_alpha": 0.35},
        headers=headers,
    )
    dec_explore = client.post(
        "/api/v1/rl/decide",
        json={"session_id": "sess-alpha-rl-01", "explore": True},
        headers=headers,
    )
    assert dec_explore.status_code == 200
    assert "effective_alpha=0.35" in dec_explore.json()["reasoning"]


def test_ingest_token_rl_scopes_lockout_isolation_and_idempotency(client: TestClient, test_db):
    from datetime import datetime, timedelta, timezone
    from backend.app.models.ingest_token import IngestToken

    _seed_two_tenants(client)
    alpha = {"X-Tenant-ID": "tenant-alpha"}

    # 1. Default ingest token (no RL scopes) -> 403 on /rl/decide and /rl/feedback
    default_tok_resp = client.post(
        "/api/v1/tokens/ingest",
        json={"name": "default-fwd", "asset_id": "alpha-ssh-01"},
        headers=alpha,
    )
    assert default_tok_resp.status_code == 201
    default_scopes = default_tok_resp.json()["scopes"]
    assert "rl:decide" not in default_scopes and "rl:feedback" not in default_scopes
    default_tok = default_tok_resp.json()["token"]

    assert (
        client.post(
            "/api/v1/rl/decide",
            json={"session_id": "sess-alpha-rl-01"},
            headers={"X-Drishti-Ingest-Token": default_tok},
        ).status_code
        == 403
    )
    assert (
        client.post(
            "/api/v1/rl/feedback",
            json={"session_id": "sess-alpha-rl-01", "done": False},
            headers={"X-Drishti-Ingest-Token": default_tok},
        ).status_code
        == 403
    )

    # 2. Opt-in ingest token with include_rl_scopes=True succeeds on /decide & /feedback (+ idempotency)
    rl_tok_resp = client.post(
        "/api/v1/tokens/ingest",
        json={"name": "rl-fwd", "asset_id": "alpha-ssh-01", "include_rl_scopes": True},
        headers=alpha,
    )
    assert rl_tok_resp.status_code == 201
    rl_tok_id = rl_tok_resp.json()["id"]
    rl_tok = rl_tok_resp.json()["token"]
    assert "rl:decide" in rl_tok_resp.json()["scopes"]
    assert "rl:feedback" in rl_tok_resp.json()["scopes"]
    rl_headers = {"X-Drishti-Ingest-Token": rl_tok}

    dec = client.post(
        "/api/v1/rl/decide",
        json={"session_id": "sess-alpha-rl-01"},
        headers=rl_headers,
    )
    assert dec.status_code == 200
    decision_id = dec.json()["decision_id"]

    # First feedback creates ExperienceLog (201); replay with same decision_id is idempotent (200)
    fb1 = client.post(
        "/api/v1/rl/feedback",
        json={"session_id": "sess-alpha-rl-01", "decision_id": decision_id, "done": False},
        headers=rl_headers,
    )
    fb2 = client.post(
        "/api/v1/rl/feedback",
        json={"session_id": "sess-alpha-rl-01", "decision_id": decision_id, "done": False},
        headers=rl_headers,
    )
    assert fb1.status_code == 201
    assert fb2.status_code == 200
    assert fb1.json()["experience_id"] == fb2.json()["experience_id"]
    assert fb2.json()["model_updated"] is False
    assert test_db.query(RLExperienceLog).filter_by(decision_id=decision_id).count() == 1

    # 3. Admin-only lockout: opt-in RL token MUST get 403 on policy GET/PATCH and decisions GET
    assert client.get("/api/v1/rl/policy", headers=rl_headers).status_code == 403
    assert client.patch("/api/v1/rl/policy", json={"execution_mode": "active"}, headers=rl_headers).status_code == 403
    assert client.get("/api/v1/rl/decisions", headers=rl_headers).status_code == 403

    # 4. Cross-tenant & cross-asset enforcement
    assert (
        client.post(
            "/api/v1/rl/decide",
            json={"session_id": "sess-alpha-rl-01"},
            headers={**rl_headers, "X-Tenant-ID": "tenant-beta"},
        ).status_code
        == 403
    )
    assert (
        client.post(
            "/api/v1/rl/decide",
            json={"session_id": "sess-alpha-rl-01", "asset_id": "alpha-db-01"},
            headers=rl_headers,
        ).status_code
        == 403
    )

    # Seed a Beta session and verify Alpha's RL token cannot query it
    client.post(
        "/api/events",
        json={
            "event_id": "evt-beta-rl-1",
            "tenant_id": "tenant-beta",
            "asset_id": "beta-ssh-01",
            "session_id": "sess-beta-rl-01",
            "event_type": "login_success",
            "source_ip": "203.0.113.99",
            "protocol": "SSH",
            "status": "success",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "metadata": {"session_id": "sess-beta-rl-01"},
        },
    )
    assert (
        client.post(
            "/api/v1/rl/decide",
            json={"session_id": "sess-beta-rl-01"},
            headers=rl_headers,
        ).status_code
        == 403
    )

    # 5. Revoked token -> 401
    assert client.post(f"/api/v1/tokens/ingest/{rl_tok_id}/revoke", headers=alpha).status_code == 200
    assert (
        client.post(
            "/api/v1/rl/decide",
            json={"session_id": "sess-alpha-rl-01"},
            headers=rl_headers,
        ).status_code
        == 401
    )

    # 6. Expired token -> 401
    exp_tok_resp = client.post(
        "/api/v1/tokens/ingest",
        json={"name": "exp-rl-fwd", "asset_id": "alpha-ssh-01", "include_rl_scopes": True},
        headers=alpha,
    )
    exp_tok_id = exp_tok_resp.json()["id"]
    exp_tok = exp_tok_resp.json()["token"]
    tok_row = test_db.query(IngestToken).filter_by(id=exp_tok_id).first()
    tok_row.expires_at = datetime.now(timezone.utc) - timedelta(minutes=5)
    test_db.commit()
    assert (
        client.post(
            "/api/v1/rl/decide",
            json={"session_id": "sess-alpha-rl-01"},
            headers={"X-Drishti-Ingest-Token": exp_tok},
        ).status_code
        == 401
    )


def test_bundle_generation_rl_scopes_opt_in(client: TestClient):
    _seed_two_tenants(client)
    alpha = {"X-Tenant-ID": "tenant-alpha"}

    b_default = client.post(
        "/api/v1/deployments/generate-bundle",
        json={"persona": "legacy-staging-server", "environment": "staging"},
        headers=alpha,
    )
    assert b_default.status_code == 201
    assert "rl:decide" not in b_default.json()["ingest_token"]["scopes"]

    b_opt_in = client.post(
        "/api/v1/deployments/generate-bundle",
        json={"persona": "legacy-staging-server", "environment": "staging", "include_rl_scopes": True},
        headers=alpha,
    )
    assert b_opt_in.status_code == 201
    scopes = b_opt_in.json()["ingest_token"]["scopes"]
    assert "rl:decide" in scopes and "rl:feedback" in scopes


def test_long_masked_postgres_honeytoken_and_bounded_masking(client: TestClient, test_db):
    from backend.app.models.honeytoken import Honeytoken
    from backend.app.schemas.honeytoken import HoneytokenGenerateRequest
    from backend.app.services.honeytoken_service import HoneytokenService

    _seed_two_tenants(client)

    # 1. Long RL bait name stays in metadata/name while DB username/db use short, SQL-safe identifiers
    svc = HoneytokenService(test_db, "tenant-alpha")
    long_name = "RL Bait alpha-ssh-01->alpha-db-01 " + ("seg-" * 10)
    token, raw_creds = svc.generate_honeytoken(
        HoneytokenGenerateRequest(
            asset_id="alpha-db-01",
            token_type="database_credential",
            name=long_name,
        )
    )
    persisted = test_db.query(Honeytoken).filter_by(token_id=token.token_id).first()
    assert persisted is not None
    assert persisted.name == long_name.strip()
    assert persisted.token_value_masked.startswith("postgresql://db_canary_")
    assert "/rl_bait_" in persisted.token_value_masked
    assert ":****@" in persisted.token_value_masked
    assert len(persisted.token_value_masked) <= 128
    assert not any(ch in persisted.token_value_masked for ch in (" ", "(", ")", ">"))
    assert raw_creds["password"] not in persisted.token_value_masked

    # 1b. Direct persistence of a >128-char masked value still succeeds on widened String(512) column
    wide_masked = "postgresql://db_canary_" + ("a" * 120) + ":****@db-cluster.corp.internal:5432/wide_db"
    assert 128 < len(wide_masked) <= HoneytokenService.MAX_MASKED_TOKEN_LENGTH
    wide_token = Honeytoken(
        token_id="htk-wide-mask-01",
        tenant_id="tenant-alpha",
        asset_id="alpha-db-01",
        token_type="database_credential",
        name="Wide Masked Column Regression",
        token_value_masked=wide_masked,
        token_hash="e" * 64,
        status="active",
        token_metadata={},
    )
    test_db.add(wide_token)
    test_db.commit()
    assert test_db.query(Honeytoken).filter_by(token_id="htk-wide-mask-01").first().token_value_masked == wide_masked

    # 2. Extreme >512-char URI is safely bounded and preserves masked marker without password leak
    synthetic_pw = "testpass000"
    huge_host = ("dbnode-" * 90) + "corp.internal"
    huge_uri = f"postgresql://dbuser:{synthetic_pw}@{huge_host}:5432/payroll_db"
    bounded = HoneytokenService.mask_connection_string(huge_uri)
    assert len(bounded) <= HoneytokenService.MAX_MASKED_TOKEN_LENGTH
    assert "****" in bounded
    assert synthetic_pw not in bounded

    # 3. Direct mask_token() handles postgresql:// URIs (including unescaped '#' in password) safely
    simple_uri = f"postgresql://appuser:{synthetic_pw}@db-host.internal:5432/appdb"
    assert HoneytokenService.mask_token(simple_uri) == "postgresql://appuser:****@db-host.internal:5432/appdb"
    hash_pw_uri = "postgresql://appuser:test#0000@db-host.internal:5432/appdb"
    hash_masked = HoneytokenService.mask_token(hash_pw_uri)
    assert hash_masked == "postgresql://appuser:****@db-host.internal:5432/appdb"
    assert "0000" not in hash_masked


def test_rl_active_side_effect_flush_error_uses_savepoint_no_pending_rollback(client: TestClient, test_db):
    from backend.app.models.honeytoken import Honeytoken
    from backend.app.models.tenant import Tenant
    from backend.app.services.breadcrumb_service import BreadcrumbService
    from backend.app.services.honeytoken_service import HoneytokenService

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

    def _boom_honeytoken(self_svc, _req, **_kwargs):
        # Trigger a real SQLAlchemy flush() IntegrityError (duplicate PK) inside the savepoint
        self_svc.db.add(Tenant(tenant_id="tenant-alpha", name="Duplicate Tenant"))
        self_svc.db.flush()

    def _boom_breadcrumb(self_svc, _req, **_kwargs):
        # Trigger a real SQLAlchemy flush() IntegrityError inside the savepoint
        self_svc.db.add(Tenant(tenant_id="tenant-alpha", name="Duplicate Tenant"))
        self_svc.db.flush()

    with patch.object(HoneytokenService, "generate_honeytoken", _boom_honeytoken):
        r_lure = client.post(
            "/api/v1/rl/decide",
            json={"session_id": "sess-alpha-rl-01", "state_snapshot": lure_snapshot},
            headers=headers,
        )
    assert r_lure.status_code == 200
    assert r_lure.json()["directive_payload"]["provisioning_status"] == "skipped"
    assert test_db.is_active is True

    with patch.object(BreadcrumbService, "create_breadcrumb", _boom_breadcrumb):
        r_bait = client.post(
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
    assert r_bait.status_code == 200
    assert r_bait.json()["directive_payload"]["provisioning_status"] == "skipped"
    assert test_db.is_active is True

    # Both RLDecisionLog records persisted cleanly with zero PendingRollbackError
    assert test_db.query(RLDecisionLog).filter_by(tenant_id="tenant-alpha").count() == 2
    assert test_db.query(Honeytoken).filter_by(tenant_id="tenant-alpha").count() == 0
