"""Security integration tests for Write-Only, Asset-Scoped Ingest Tokens."""

from datetime import datetime, timedelta, timezone
from unittest.mock import patch
import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from backend.app.core.config import settings
from backend.app.models.asset import DeceptiveAsset
from backend.app.models.ingest_token import IngestToken
from backend.app.models.tenant import Tenant

TENANT_A = "tenant-apex-001"
TENANT_B = "tenant-cyber-002"
HEADER = "X-Drishti-Ingest-Token"


@pytest.fixture(autouse=True)
def seed_tenants_and_assets(test_db: Session):
    test_db.add_all([
        Tenant(tenant_id=TENANT_A, name="Apex Tenant", is_active=True),
        Tenant(tenant_id=TENANT_B, name="Cyber Tenant", is_active=True),
        DeceptiveAsset(
            asset_id="ssh-sec-a1", tenant_id=TENANT_A, name="Apex SSH 1", asset_type="ssh_honeypot", status="active"
        ),
        DeceptiveAsset(
            asset_id="ssh-sec-a2", tenant_id=TENANT_A, name="Apex SSH 2", asset_type="ssh_honeypot", status="active"
        ),
        DeceptiveAsset(
            asset_id="ssh-sec-b1", tenant_id=TENANT_B, name="Cyber SSH 1", asset_type="ssh_honeypot", status="active"
        ),
    ])
    test_db.commit()


def _mint(client: TestClient, tenant_id: str, **kwargs) -> dict:
    payload = {"name": "Security Test Token", **kwargs}
    res = client.post("/api/v1/tokens/ingest", headers={"X-Tenant-ID": tenant_id}, json=payload)
    assert res.status_code == 201
    return res.json()


def test_write_only_enforcement_blocks_reads_updates_deletes_and_admin_ops(client: TestClient, monkeypatch):
    # Even when BACKEND_API_KEY is configured, IngestToken works on its 3 allowlisted POST paths
    monkeypatch.setattr(settings, "BACKEND_API_KEY", "synthetic-admin-api-key-value")

    # Admin mints token using BACKEND_API_KEY
    res_mint = client.post(
        "/api/v1/tokens/ingest",
        headers={"X-Tenant-ID": TENANT_A, "X-API-Key": "synthetic-admin-api-key-value"},
        json={"name": "Hardened Honeypot Token"},
    )
    assert res_mint.status_code == 201
    token_data = res_mint.json()
    raw_token = token_data["token"]
    tok_headers = {HEADER: raw_token}

    # Allowed write #1: register deployment (binds asset_id on first registration!)
    r_reg = client.post(
        "/api/v1/deployments/register",
        headers=tok_headers,
        json={
            "deployment_id": "dep-sec-a1",
            "asset_id": "ssh-sec-a1",
            "asset_type": "ssh_honeypot",
            "environment": "production",
            "version": "1.0.0",
        },
    )
    assert r_reg.status_code == 201
    assert r_reg.json()["tenant_id"] == TENANT_A

    # Allowed write #2: heartbeat
    r_hb = client.post(
        "/api/v1/deployments/heartbeat",
        headers=tok_headers,
        json={"deployment_id": "dep-sec-a1", "status": "active", "version": "1.0.1"},
    )
    assert r_hb.status_code == 200
    assert r_hb.json()["version"] == "1.0.1"

    # Allowed write #3: event ingestion
    with patch("backend.app.services.ingestion_service.WebhookDeliveryService.dispatch_incident_async"):
        r_evt = client.post(
            "/api/v1/events/ingest",
            headers=tok_headers,
            json={
                "event_id": "evt-ing-tok-01",
                "asset_id": "ssh-sec-a1",
                "protocol": "SSH",
                "event_type": "login_failed",
                "source_ip": "198.51.100.12",
                "status": "failed",
            },
        )
    assert r_evt.status_code == 201
    assert r_evt.json()["persisted"] == 1

    # STRICT DENY (403) on every GET / PUT / PATCH / DELETE and admin route
    forbidden_calls = [
        ("GET", "/api/v1/assets"),
        ("GET", "/api/v1/incidents"),
        ("GET", "/api/v1/honeytokens"),
        ("GET", "/api/assets"),
        ("GET", "/api/honeytokens"),
        ("GET", "/api/v1/breadcrumbs/graph"),
        ("DELETE", "/api/v1/breadcrumbs/brd-nonexistent"),
        ("DELETE", "/api/assets/ssh-sec-a1"),
        ("PUT", "/api/assets/ssh-sec-a1"),
        ("PATCH", "/api/v1/incidents/inc-nonexistent"),
        ("POST", "/api/v1/tokens/ingest"),
        ("POST", f"/api/v1/tokens/ingest/{token_data['id']}/revoke"),
        ("POST", "/api/v1/deployments/generate-bundle"),
    ]
    for method, path in forbidden_calls:
        resp = client.request(method, path, headers=tok_headers)
        assert resp.status_code == 403, f"Expected 403 for {method} {path}, got {resp.status_code}"


def test_revoked_expired_and_invalid_tokens_return_401(client: TestClient, test_db: Session):
    tok = _mint(client, TENANT_A)
    raw = tok["token"]

    # Unknown / malformed tokens -> 401
    assert client.post("/api/v1/events/ingest", headers={HEADER: "not-a-valid-token"}, json={}).status_code == 401
    assert client.post("/api/v1/events/ingest", headers={HEADER: ""}, json={}).status_code == 401

    # Revoke token -> immediate 401
    client.post(f"/api/v1/tokens/ingest/{tok['id']}/revoke", headers={"X-Tenant-ID": TENANT_A})
    assert client.post("/api/v1/events/ingest", headers={HEADER: raw}, json={}).status_code == 401
    assert client.post("/api/v1/deployments/heartbeat", headers={HEADER: raw}, json={"deployment_id": "x"}).status_code == 401

    # Expired token -> immediate 401 and status updated to expired
    tok2 = _mint(client, TENANT_A)
    rec2 = test_db.query(IngestToken).filter(IngestToken.id == tok2["id"]).first()
    rec2.expires_at = datetime.now(timezone.utc) - timedelta(minutes=5)
    test_db.commit()

    assert client.post("/api/v1/events/ingest", headers={HEADER: tok2["token"]}, json={}).status_code == 401
    test_db.refresh(rec2)
    assert rec2.status == "expired"


def test_cross_tenant_and_single_asset_binding_and_scope_isolation(client: TestClient):
    tok_a = _mint(client, TENANT_A)
    raw_a = tok_a["token"]
    tok_headers = {HEADER: raw_a}

    # Tenant spoofing via header or query -> 403
    assert client.post(
        "/api/v1/events/ingest",
        headers={**tok_headers, "X-Tenant-ID": TENANT_B},
        json={"event_id": "e-spoof-hdr", "asset_id": "ssh-sec-a1", "protocol": "SSH", "event_type": "login_failed", "source_ip": "1.2.3.4", "status": "failed"},
    ).status_code == 403
    assert client.post(
        f"/api/v1/events/ingest?tenant_id={TENANT_B}",
        headers=tok_headers,
        json={"event_id": "e-spoof-qry", "asset_id": "ssh-sec-a1", "protocol": "SSH", "event_type": "login_failed", "source_ip": "1.2.3.4", "status": "failed"},
    ).status_code == 403

    # Tenant spoofing inside event body -> 403
    assert client.post(
        "/api/v1/events/ingest",
        headers=tok_headers,
        json={
            "event_id": "e-spoof-body",
            "tenant_id": TENANT_B,
            "asset_id": "ssh-sec-a1",
            "protocol": "SSH",
            "event_type": "login_failed",
            "source_ip": "1.2.3.4",
            "status": "failed",
        },
    ).status_code == 403

    # Registering Tenant B's asset using Tenant A's token -> 403
    assert client.post(
        "/api/v1/deployments/register",
        headers=tok_headers,
        json={
            "deployment_id": "dep-spoof-b",
            "asset_id": "ssh-sec-b1",
            "asset_type": "ssh_honeypot",
        },
    ).status_code == 403

    # First valid registration binds token to ssh-sec-a1
    assert client.post(
        "/api/v1/deployments/register",
        headers=tok_headers,
        json={"deployment_id": "dep-bind-a1", "asset_id": "ssh-sec-a1", "asset_type": "ssh_honeypot"},
    ).status_code == 201

    # Single-asset token cannot register or ingest events for ssh-sec-a2 -> 403
    assert client.post(
        "/api/v1/deployments/register",
        headers=tok_headers,
        json={"deployment_id": "dep-bind-a2", "asset_id": "ssh-sec-a2", "asset_type": "ssh_honeypot"},
    ).status_code == 403
    assert client.post(
        "/api/v1/events/ingest",
        headers=tok_headers,
        json={"event_id": "e-wrong-asset", "asset_id": "ssh-sec-a2", "protocol": "SSH", "event_type": "login_failed", "source_ip": "1.2.3.4", "status": "failed"},
    ).status_code == 403

    # Scope restriction: events-only token cannot register or heartbeat -> 403
    events_only = _mint(client, TENANT_A, scopes=["events:write"])
    assert client.post(
        "/api/v1/deployments/register",
        headers={HEADER: events_only["token"]},
        json={"deployment_id": "dep-denied", "asset_id": "ssh-sec-a1", "asset_type": "ssh_honeypot"},
    ).status_code == 403
    assert client.post(
        "/api/v1/deployments/heartbeat",
        headers={HEADER: events_only["token"]},
        json={"deployment_id": "dep-bind-a1", "status": "active"},
    ).status_code == 403
