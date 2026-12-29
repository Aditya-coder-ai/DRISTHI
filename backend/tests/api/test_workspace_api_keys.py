"""Tests for tenant-scoped Workspace API Keys, /api/v1/auth/verify, REST guards, WS auth, and CLI."""

from __future__ import annotations

import logging
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import Session
from starlette.websockets import WebSocketDisconnect

from backend.app.api.routes import websocket as ws_route
from backend.app.core.config import settings
from backend.app.core.logging import CredentialRedactingFilter
from backend.app.models.workspace_api_key import WorkspaceAPIKey
from backend.app.schemas.ingest_token import IngestTokenCreateRequest
from backend.app.schemas.threat_intel import FeedTokenCreateRequest
from backend.app.services.api_keys import (
    WORKSPACE_API_KEY_PREFIX,
    create_workspace_api_key,
    generate_api_key,
    hash_api_key,
    verify_key_hash,
)
from backend.app.services.feed_token_service import FeedTokenService
from backend.app.services.ingest_token_service import IngestTokenService
from backend.app.websocket.manager import ws_manager
from backend.tests.conftest import DEFAULT_TENANT_ID, ensure_tenant

TENANT_A = "tenant-wskey-a"
TENANT_B = "tenant-wskey-b"
SYNTHETIC_ADMIN_KEY = "test-workspace-admin-secret"
KEY_FORMAT_RE = re.compile(r"^drishti_live_[0-9a-f]{64}$")


def test_key_generation_format_uniqueness_and_hashing():
    seen = set()
    for _ in range(20):
        raw_key, key_prefix, key_hash = generate_api_key()
        assert KEY_FORMAT_RE.match(raw_key)
        assert key_prefix == raw_key[:20]
        assert key_prefix.startswith(WORKSPACE_API_KEY_PREFIX)
        assert len(key_hash) == 64
        assert key_hash == hash_api_key(raw_key)
        assert raw_key not in key_hash
        assert verify_key_hash(raw_key, key_hash) is True
        assert verify_key_hash(raw_key + "0", key_hash) is False
        assert raw_key not in seen
        seen.add(raw_key)


def test_admin_key_management_lifecycle_and_hash_only_storage(
    client: TestClient,
    test_db: Session,
    monkeypatch,
):
    ensure_tenant(test_db, TENANT_A, name="Tenant A")
    ensure_tenant(test_db, TENANT_B, name="Tenant B")

    # 1. Fail closed when BACKEND_API_KEY is unset
    monkeypatch.setattr(settings, "BACKEND_API_KEY", "")
    assert client.post(f"/api/v1/workspaces/{TENANT_A}/api-keys", json={"label": "Unset"}).status_code == 401
    assert client.get(f"/api/v1/workspaces/{TENANT_A}/api-keys").status_code == 401

    # 2. Mint via admin BACKEND_API_KEY
    monkeypatch.setattr(settings, "BACKEND_API_KEY", SYNTHETIC_ADMIN_KEY)
    admin_headers = {"X-API-KEY": SYNTHETIC_ADMIN_KEY}

    r_missing_tenant = client.post(
        "/api/v1/workspaces/tenant-does-not-exist/api-keys",
        headers=admin_headers,
        json={"label": "Missing"},
    )
    assert r_missing_tenant.status_code == 404

    r_create = client.post(
        f"/api/v1/workspaces/{TENANT_A}/api-keys",
        headers=admin_headers,
        json={"label": "SOC Dashboard"},
    )
    assert r_create.status_code == 201
    created = r_create.json()
    raw_key = created["api_key"]
    key_id = created["id"]

    assert KEY_FORMAT_RE.match(raw_key)
    assert created["tenant_id"] == TENANT_A
    assert created["key_prefix"] == raw_key[:20]
    assert created["label"] == "SOC Dashboard"
    assert created["is_active"] is True
    assert created["created_at"] is not None
    assert created["last_used_at"] is None
    assert created["revoked_at"] is None
    assert "key_hash" not in created

    # 3. Verify DB row stores ONLY SHA-256 hash
    row = test_db.query(WorkspaceAPIKey).filter(WorkspaceAPIKey.id == key_id).first()
    assert row is not None
    assert row.key_hash == hash_api_key(raw_key)
    assert row.key_hash != raw_key
    assert raw_key not in repr(row.to_dict())
    assert "key_hash" not in row.to_dict()

    # 4. List endpoint never returns raw key or key_hash and is tenant-scoped
    r_list_a = client.get(f"/api/v1/workspaces/{TENANT_A}/api-keys", headers=admin_headers)
    assert r_list_a.status_code == 200
    items_a = r_list_a.json()
    assert len(items_a) == 1
    assert items_a[0]["id"] == key_id
    assert "api_key" not in items_a[0]
    assert "key_hash" not in items_a[0]
    assert raw_key not in r_list_a.text
    assert row.key_hash not in r_list_a.text

    r_list_b = client.get(f"/api/v1/workspaces/{TENANT_B}/api-keys", headers=admin_headers)
    assert r_list_b.status_code == 200
    assert r_list_b.json() == []

    # 5. Tenant drishti_live_* key MUST be rejected with 403 on key-management endpoints
    tenant_headers = {"X-API-KEY": raw_key}
    assert client.post(f"/api/v1/workspaces/{TENANT_A}/api-keys", headers=tenant_headers, json={}).status_code == 403
    assert client.get(f"/api/v1/workspaces/{TENANT_A}/api-keys", headers=tenant_headers).status_code == 403
    assert client.post(f"/api/v1/workspaces/{TENANT_A}/api-keys/{key_id}/revoke", headers=tenant_headers).status_code == 403

    # 6. Cross-tenant revoke rejected (403); unknown key returns 404
    assert client.post(f"/api/v1/workspaces/{TENANT_B}/api-keys/{key_id}/revoke", headers=admin_headers).status_code == 403
    assert client.post(f"/api/v1/workspaces/{TENANT_A}/api-keys/999999/revoke", headers=admin_headers).status_code == 404

    # 7. Valid admin revoke invalidates key immediately
    r_revoke = client.post(f"/api/v1/workspaces/{TENANT_A}/api-keys/{key_id}/revoke", headers=admin_headers)
    assert r_revoke.status_code == 200
    revoked = r_revoke.json()
    assert revoked["is_active"] is False
    assert revoked["revoked_at"] is not None
    assert "key_hash" not in revoked
    assert client.get("/api/v1/auth/verify", headers=tenant_headers).status_code == 401


def test_auth_verify_and_rest_routes_fail_closed_and_tenant_isolation(
    client: TestClient,
    test_db: Session,
    monkeypatch,
):
    ensure_tenant(test_db, TENANT_A, name="Tenant A")
    ensure_tenant(test_db, TENANT_B, name="Tenant B")

    rec_a, key_a = create_workspace_api_key(test_db, TENANT_A, label="Dashboard A")
    _rec_b, key_b = create_workspace_api_key(test_db, TENANT_B, label="Dashboard B")
    _fake_raw, _fake_prefix, _fake_hash = generate_api_key()
    _ing_rec, raw_ing = IngestTokenService(test_db, TENANT_A).mint_token(
        IngestTokenCreateRequest(name="Ingest Test Token")
    )
    _edl_rec, raw_edl = FeedTokenService(test_db, TENANT_A).mint_token(
        FeedTokenCreateRequest(name="Feed Test Token")
    )

    # Even with BACKEND_API_KEY unset, /api/v1/auth/verify MUST fail closed
    monkeypatch.setattr(settings, "BACKEND_API_KEY", "")
    assert client.get("/api/v1/auth/verify").status_code == 401
    assert client.get("/api/v1/auth/verify", headers={"X-API-KEY": _fake_raw}).status_code == 401
    assert client.get("/api/v1/auth/verify", headers={"X-API-KEY": "arbitrary-bogus-key"}).status_code == 401

    # Scoped tokens rejected with 403
    assert client.get("/api/v1/auth/verify", headers={"X-API-KEY": raw_ing}).status_code == 403
    assert client.get("/api/v1/auth/verify", headers={"X-API-KEY": raw_edl}).status_code == 403

    # Valid tenant key succeeds and sets last_used_at
    assert rec_a.last_used_at is None
    r_ok = client.get("/api/v1/auth/verify", headers={"X-API-KEY": key_a})
    assert r_ok.status_code == 200
    assert r_ok.json() == {
        "valid": True,
        "tenant_id": TENANT_A,
        "key_prefix": key_a[:20],
    }
    test_db.refresh(rec_a)
    assert rec_a.last_used_at is not None

    # Cross-tenant header or query mismatch returns 403
    assert client.get(
        "/api/v1/auth/verify",
        headers={"X-API-KEY": key_a, "X-Tenant-ID": TENANT_B},
    ).status_code == 403
    assert client.get(
        f"/api/v1/auth/verify?tenant_id={TENANT_B}",
        headers={"X-API-KEY": key_a},
    ).status_code == 403

    # Existing REST routes accept valid workspace key and bind tenant strictly
    for path in (
        "/api/dashboard/stats",
        "/api/alerts",
        "/api/v1/incidents",
        "/api/v1/rl/policy",
    ):
        assert client.get(path, headers={"X-API-KEY": key_a}).status_code == 200
        assert client.get(path, headers={"X-API-KEY": key_a, "X-Tenant-ID": TENANT_A}).status_code == 200
        assert client.get(path, headers={"X-API-KEY": key_a, "X-Tenant-ID": TENANT_B}).status_code == 403
        assert client.get(f"{path}?tenant_id={TENANT_B}", headers={"X-API-KEY": key_a}).status_code == 403
        # Explicit invalid key returns 401 even when BACKEND_API_KEY is unset
        assert client.get(path, headers={"X-API-KEY": _fake_raw}).status_code == 401
        assert client.get(path, headers={"X-API-KEY": "invalid-local-key"}).status_code == 401
        # Open-dev fallback still works when NO X-API-KEY header is supplied and BACKEND_API_KEY is unset
        assert client.get(path).status_code == 200

    # Revoking key_a immediately causes 401 across verify and REST routes even with BACKEND_API_KEY unset
    monkeypatch.setattr(settings, "BACKEND_API_KEY", SYNTHETIC_ADMIN_KEY)
    assert client.post(
        f"/api/v1/workspaces/{TENANT_A}/api-keys/{rec_a.id}/revoke",
        headers={"X-API-KEY": SYNTHETIC_ADMIN_KEY},
    ).status_code == 200

    # Admin key verifies cleanly without leaking secret value
    r_admin_verify = client.get(
        "/api/v1/auth/verify",
        headers={"X-API-KEY": SYNTHETIC_ADMIN_KEY, "X-Tenant-ID": TENANT_B},
    )
    assert r_admin_verify.status_code == 200
    assert r_admin_verify.json() == {
        "valid": True,
        "tenant_id": TENANT_B,
        "key_prefix": "service_admin",
    }
    assert SYNTHETIC_ADMIN_KEY not in r_admin_verify.text

    # Revoked key fails even when BACKEND_API_KEY is unset again
    monkeypatch.setattr(settings, "BACKEND_API_KEY", "")
    assert client.get("/api/v1/auth/verify", headers={"X-API-KEY": key_a}).status_code == 401
    assert client.get("/api/dashboard/stats", headers={"X-API-KEY": key_a}).status_code == 401
    # Key B remains unaffected
    assert client.get("/api/v1/auth/verify", headers={"X-API-KEY": key_b}).status_code == 200


def test_websocket_auth_close_codes_and_revocation(
    client: TestClient,
    test_db: Session,
    monkeypatch,
):
    ensure_tenant(test_db, TENANT_A, name="Tenant A")
    ensure_tenant(test_db, TENANT_B, name="Tenant B")

    rec_a, key_a = create_workspace_api_key(test_db, TENANT_A, label="WS A")
    _fake_raw, _fake_prefix, _fake_hash = generate_api_key()
    _ing_rec, raw_ing = IngestTokenService(test_db, TENANT_A).mint_token(
        IngestTokenCreateRequest(name="WS Ingest Blocked")
    )

    monkeypatch.setattr(settings, "BACKEND_API_KEY", "")

    # 1. Invalid key -> 4401 (even with BACKEND_API_KEY unset)
    with client.websocket_connect("/ws/events") as ws:
        ws.send_json({"type": "auth", "api_key": _fake_raw, "tenant_id": TENANT_A})
        with pytest.raises(WebSocketDisconnect) as exc_info:
            ws.receive_text()
        assert exc_info.value.code == 4401

    # 2. Malformed / wrong type -> 4401
    with client.websocket_connect("/ws/events") as ws:
        ws.send_text("ping")
        with pytest.raises(WebSocketDisconnect) as exc_info:
            ws.receive_text()
        assert exc_info.value.code == 4401

    # 3. Scoped ingest token in payload -> 4403
    with client.websocket_connect("/ws/events") as ws:
        ws.send_json({"type": "auth", "api_key": raw_ing, "tenant_id": TENANT_A})
        with pytest.raises(WebSocketDisconnect) as exc_info:
            ws.receive_text()
        assert exc_info.value.code == 4403

    # 4. Cross-tenant mismatch in payload or query -> 4403
    with client.websocket_connect("/ws/events") as ws:
        ws.send_json({"type": "auth", "api_key": key_a, "tenant_id": TENANT_B})
        with pytest.raises(WebSocketDisconnect) as exc_info:
            ws.receive_text()
        assert exc_info.value.code == 4403

    with client.websocket_connect(f"/ws/events?tenant_id={TENANT_B}") as ws:
        ws.send_json({"type": "auth", "api_key": key_a, "tenant_id": TENANT_A})
        with pytest.raises(WebSocketDisconnect) as exc_info:
            ws.receive_text()
        assert exc_info.value.code == 4403

    # 5. Auth timeout -> 4401
    monkeypatch.setattr(ws_route, "WS_AUTH_TIMEOUT_SECONDS", 0.05)
    with client.websocket_connect("/ws/events") as ws:
        with pytest.raises(WebSocketDisconnect) as exc_info:
            ws.receive_text()
        assert exc_info.value.code == 4401
    monkeypatch.setattr(ws_route, "WS_AUTH_TIMEOUT_SECONDS", 5.0)

    # 6. Admin BACKEND_API_KEY requires non-empty tenant_id in auth payload
    monkeypatch.setattr(settings, "BACKEND_API_KEY", SYNTHETIC_ADMIN_KEY)
    with client.websocket_connect("/ws/events") as ws:
        ws.send_json({"type": "auth", "api_key": SYNTHETIC_ADMIN_KEY})
        with pytest.raises(WebSocketDisconnect) as exc_info:
            ws.receive_text()
        assert exc_info.value.code == 4403

    with client.websocket_connect("/ws/events") as ws:
        ws.send_json({"type": "auth", "api_key": SYNTHETIC_ADMIN_KEY, "tenant_id": TENANT_A})
        assert ws.receive_json() == {"type": "auth_ok", "tenant_id": TENANT_A}

    # 7. Revoked key fails reconnect immediately with 4401
    assert client.post(
        f"/api/v1/workspaces/{TENANT_A}/api-keys/{rec_a.id}/revoke",
        headers={"X-API-KEY": SYNTHETIC_ADMIN_KEY},
    ).status_code == 200
    with client.websocket_connect("/ws/events") as ws:
        ws.send_json({"type": "auth", "api_key": key_a, "tenant_id": TENANT_A})
        with pytest.raises(WebSocketDisconnect) as exc_info:
            ws.receive_text()
        assert exc_info.value.code == 4401


def test_websocket_broadcast_strict_tenant_isolation(
    client: TestClient,
    test_db: Session,
):
    ensure_tenant(test_db, TENANT_A, name="Tenant A")
    ensure_tenant(test_db, TENANT_B, name="Tenant B")

    _rec_a, key_a = create_workspace_api_key(test_db, TENANT_A, label="WS Isolation A")
    _rec_b, key_b = create_workspace_api_key(test_db, TENANT_B, label="WS Isolation B")

    with client.websocket_connect("/ws/events") as ws_a, client.websocket_connect("/ws/events") as ws_b:
        ws_a.send_json({"type": "auth", "api_key": key_a, "tenant_id": TENANT_A})
        assert ws_a.receive_json() == {"type": "auth_ok", "tenant_id": TENANT_A}

        ws_b.send_json({"type": "auth", "api_key": key_b, "tenant_id": TENANT_B})
        assert ws_b.receive_json() == {"type": "auth_ok", "tenant_id": TENANT_B}

        # Unscoped broadcast lacking tenant_id must be dropped for both tenants
        ws_manager.broadcast_sync({"type": "NEW_ALERT", "data": {"alert_id": "alt-unscoped"}})
        # Tenant B alert must only reach ws_b
        ws_manager.broadcast_sync({
            "type": "NEW_ALERT",
            "data": {"alert_id": "alt-b-only", "tenant_id": TENANT_B},
        })
        # Tenant A alert must reach ws_a
        ws_manager.broadcast_sync({
            "type": "NEW_ALERT",
            "data": {"alert_id": "alt-a-only", "tenant_id": TENANT_A},
        })

        msg_a = ws_a.receive_json()
        msg_b = ws_b.receive_json()

        assert msg_a["data"]["alert_id"] == "alt-a-only"
        assert msg_b["data"]["alert_id"] == "alt-b-only"


def test_credential_redacting_filter_scrubs_drishti_live_keys():
    raw_key, _prefix, _hash = generate_api_key()
    flt = CredentialRedactingFilter()
    record = logging.LogRecord(
        name="drishti.test",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="Header X-API-KEY=%s raw=%s",
        args=(raw_key, raw_key),
        exc_info=None,
    )
    assert flt.filter(record) is True
    formatted = record.getMessage()
    assert raw_key not in formatted


def test_bootstrap_cli_creates_hashed_key_against_migrated_db():
    temp_dir = tempfile.mkdtemp()
    db_path = Path(temp_dir) / "cli_test.db"
    db_url = f"sqlite:///{db_path}"
    project_root = Path(__file__).resolve().parent.parent.parent.parent
    backend_dir = project_root / "backend"
    alembic_cfg = Config(str(project_root / "alembic.ini"))
    alembic_cfg.set_main_option("sqlalchemy.url", db_url)
    alembic_cfg.set_main_option("script_location", str(backend_dir / "alembic"))

    try:
        command.upgrade(alembic_cfg, "head")
        env = dict(os.environ)
        env["DATABASE_URL"] = db_url
        env["DISABLE_SQLALCHEMY_CEXT"] = "1"
        proc = subprocess.run(
            [
                sys.executable,
                str(project_root / "scripts" / "create_workspace_key.py"),
                "--tenant-id",
                DEFAULT_TENANT_ID,
                "--label",
                "Local Admin CLI",
            ],
            cwd=str(project_root),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, f"CLI failed: stdout={proc.stdout} stderr={proc.stderr}"
        match = re.search(r"drishti_live_[0-9a-f]{64}", proc.stdout)
        assert match is not None, f"Expected printed raw key, got: {proc.stdout}"
        minted_key = match.group(0)

        engine = create_engine(db_url)
        with engine.connect() as conn:
            row = conn.execute(
                text("SELECT tenant_id, key_prefix, key_hash, label, is_active FROM workspace_api_keys")
            ).fetchone()
            assert row is not None
            assert row[0] == DEFAULT_TENANT_ID
            assert row[1] == minted_key[:20]
            assert row[2] == hash_api_key(minted_key)
            assert row[2] != minted_key
            assert row[3] == "Local Admin CLI"
            assert bool(row[4]) is True
        engine.dispose()
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)
