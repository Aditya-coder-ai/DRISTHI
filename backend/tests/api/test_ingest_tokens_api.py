"""API tests for Write-Only Ingest Token Management and Persona Bundle Generation."""

import logging
import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from backend.app.models.asset import DeceptiveAsset
from backend.app.models.ingest_token import IngestToken
from backend.app.models.tenant import Tenant
from backend.app.services.ingest_token_service import IngestTokenService

TENANT_A = "tenant-apex-001"
TENANT_B = "tenant-cyber-002"


@pytest.fixture(autouse=True)
def seed_data(test_db: Session):
    test_db.add_all([
        Tenant(tenant_id=TENANT_A, name="Apex Tenant", is_active=True),
        Tenant(tenant_id=TENANT_B, name="Cyber Tenant", is_active=True),
        DeceptiveAsset(
            asset_id="ssh-a-001", tenant_id=TENANT_A, name="Apex SSH", asset_type="ssh_honeypot", status="active"
        ),
        DeceptiveAsset(
            asset_id="ssh-b-001", tenant_id=TENANT_B, name="Cyber SSH", asset_type="ssh_honeypot", status="active"
        ),
    ])
    test_db.commit()


def test_mint_and_revoke_ingest_token_with_redaction(client: TestClient, test_db: Session, caplog):
    with caplog.at_level(logging.DEBUG):
        res = client.post(
            "/api/v1/tokens/ingest",
            headers={"X-Tenant-ID": TENANT_A},
            json={"name": "Edge SSH Forwarder", "asset_id": "ssh-a-001", "expires_in_days": 30},
        )
    assert res.status_code == 201
    data = res.json()
    raw_token = data["token"]
    assert raw_token.startswith("drishti_ing_")
    assert data["tenant_id"] == TENANT_A
    assert data["asset_id"] == "ssh-a-001"
    assert data["status"] == "active"
    assert set(data["scopes"]) == {"events:write", "heartbeat:write", "deploy:register"}
    assert "token_hash" not in data
    assert raw_token not in caplog.text

    # DB stores SHA-256 hash only, never plaintext
    record = test_db.query(IngestToken).filter(IngestToken.id == data["id"]).first()
    assert record is not None
    assert record.token_hash == IngestTokenService.hash_token(raw_token)
    assert raw_token != record.token_hash

    # Cross-tenant revoke rejected (403)
    cross_rev = client.post(
        f"/api/v1/tokens/ingest/{data['id']}/revoke",
        headers={"X-Tenant-ID": TENANT_B},
    )
    assert cross_rev.status_code == 403

    # Tenant A revoke succeeds
    rev = client.post(
        f"/api/v1/tokens/ingest/{data['id']}/revoke",
        headers={"X-Tenant-ID": TENANT_A},
    )
    assert rev.status_code == 200
    assert rev.json()["status"] == "revoked"
    assert "token" not in rev.json()

    # Nonexistent revoke -> 404
    assert client.post("/api/v1/tokens/ingest/itk-missing/revoke", headers={"X-Tenant-ID": TENANT_A}).status_code == 404


def test_mint_ingest_token_rejects_read_scopes_and_foreign_resources(client: TestClient):
    bad_scope = client.post(
        "/api/v1/tokens/ingest",
        headers={"X-Tenant-ID": TENANT_A},
        json={"name": "Overprivileged", "scopes": ["events:write", "assets:read"]},
    )
    assert bad_scope.status_code == 422

    foreign_asset = client.post(
        "/api/v1/tokens/ingest",
        headers={"X-Tenant-ID": TENANT_A},
        json={"name": "Cross Asset", "asset_id": "ssh-b-001"},
    )
    assert foreign_asset.status_code == 403

    foreign_tenant = client.post(
        "/api/v1/tokens/ingest",
        headers={"X-Tenant-ID": TENANT_A},
        json={"name": "Cross Tenant", "tenant_id": TENANT_B},
    )
    assert foreign_tenant.status_code == 403


def test_generate_bundle_api_does_not_log_raw_token(client: TestClient, caplog):
    with caplog.at_level(logging.DEBUG):
        res = client.post(
            "/api/v1/deployments/generate-bundle",
            headers={"X-Tenant-ID": TENANT_A},
            json={
                "persona": "legacy-staging-server",
                "environment": "aws-vpc-prod",
                "backend_url": "https://drishti.example.test",
            },
        )
    assert res.status_code == 201
    body = res.json()
    assert body["persona"] == "legacy-staging-server"
    assert body["environment"] == "aws-vpc-prod"
    assert body["breadcrumb_link_id"] is not None
    assert "ssh-honeypot" in body["docker_compose_yaml"]
    assert "db-honeypot" in body["docker_compose_yaml"]
    assert "event-forwarder" in body["docker_compose_yaml"]

    tok_line = [ln.strip() for ln in body["docker_compose_yaml"].splitlines() if "DRISHTI_INGEST_TOKEN=" in ln][0]
    raw_token = tok_line.split("=", 1)[1]
    assert raw_token not in caplog.text
    assert "token" not in body["ingest_token"]
