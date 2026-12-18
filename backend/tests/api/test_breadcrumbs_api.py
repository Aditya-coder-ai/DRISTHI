"""API tests for Cross-Service Breadcrumb Graph endpoints (/api/v1/breadcrumbs*)."""

import logging
from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from backend.app.models.asset import DeceptiveAsset
from backend.app.models.breadcrumb import BreadcrumbLink, LateralMovementIncident
from backend.app.models.event import AttackEvent
from backend.app.models.honeytoken import Honeytoken
from backend.app.models.tenant import Tenant

TENANT_A = "tenant-apex-001"
TENANT_B = "tenant-cyber-002"


@pytest.fixture(autouse=True)
def seed_tenants_and_assets(test_db: Session):
    test_db.add_all([
        Tenant(tenant_id=TENANT_A, name="Apex Tenant", is_active=True),
        Tenant(tenant_id=TENANT_B, name="Cyber Tenant", is_active=True),
        DeceptiveAsset(
            asset_id="ssh-001",
            tenant_id=TENANT_A,
            name="Apex SSH Bastion",
            asset_type="ssh_honeypot",
            environment="production",
            status="active",
            config_metadata={"hostname": "finance-server.internal", "port": 2222, "service": "ssh"},
        ),
        DeceptiveAsset(
            asset_id="ftp-001",
            tenant_id=TENANT_A,
            name="Apex Backup FTP",
            asset_type="ftp_honeypot",
            environment="production",
            status="active",
            config_metadata={"hostname": "ftp.internal", "port": 2121, "service": "ftp"},
        ),
        DeceptiveAsset(
            asset_id="db-001",
            tenant_id=TENANT_A,
            name="Apex Finance DB",
            asset_type="database_honeypot",
            environment="production",
            status="active",
            config_metadata={"hostname": "db-cluster.internal", "port_pg": 5432, "service": "database"},
        ),
        DeceptiveAsset(
            asset_id="ssh-b-001",
            tenant_id=TENANT_B,
            name="Cyber SSH Bastion",
            asset_type="ssh_honeypot",
            environment="production",
            status="active",
            config_metadata={"hostname": "cyber-ssh.internal", "port": 2222, "service": "ssh"},
        ),
        DeceptiveAsset(
            asset_id="db-b-001",
            tenant_id=TENANT_B,
            name="Cyber DB",
            asset_type="database_honeypot",
            environment="production",
            status="active",
            config_metadata={"hostname": "cyber-db.internal", "port_pg": 5432, "service": "database"},
        ),
        Honeytoken(
            token_id="htk-existing-a-01",
            tenant_id=TENANT_A,
            asset_id="db-001",
            token_type="database_credential",
            name="Existing DB Decoy",
            token_value_masked="db_canary:****",
            token_hash="b" * 64,
            status="active",
            token_metadata={},
        ),
        Honeytoken(
            token_id="htk-revoked-a-01",
            tenant_id=TENANT_A,
            asset_id="db-001",
            token_type="database_credential",
            name="Revoked DB Decoy",
            token_value_masked="db_revoked:****",
            token_hash="c" * 64,
            status="revoked",
            token_metadata={},
        ),
        Honeytoken(
            token_id="htk-b-01",
            tenant_id=TENANT_B,
            asset_id="db-b-001",
            token_type="database_credential",
            name="Tenant B DB Decoy",
            token_value_masked="db_b:****",
            token_hash="d" * 64,
            status="active",
            token_metadata={},
        ),
    ])
    test_db.commit()


def test_create_breadcrumb_with_generated_token_and_fetch_graph(client: TestClient, caplog):
    with caplog.at_level(logging.DEBUG):
        res = client.post(
            "/api/v1/breadcrumbs",
            headers={"X-Tenant-ID": TENANT_A},
            json={
                "source_asset_id": "ssh-001",
                "target_asset_id": "db-001",
                "placement_path": "/home/admin/.env",
                "description": "SSH to Postgres lateral movement trap",
                "generate_honeytoken": {
                    "token_type": "database_credential",
                    "name": "Payroll Backup DB",
                    "expires_in_days": 30,
                },
                "metadata": {
                    "database": "payroll_2026",
                    "password": "ShouldNotBeStoredInMetadata",
                },
            },
        )
    assert res.status_code == 201
    created = res.json()
    assert created["tenant_id"] == TENANT_A
    assert created["source_asset_id"] == "ssh-001"
    assert created["target_asset_id"] == "db-001"
    assert created["status"] == "active"
    assert created["trigger_count"] == 0
    assert created["artifact"]["artifact_type"] == "env_file"
    assert created["artifact"]["contains_plaintext_secret"] is True
    assert "DB_HOST=db-cluster.internal" in created["artifact"]["content"]
    assert "ShouldNotBeStoredInMetadata" not in str(created["metadata"])
    assert created["metadata"]["password_redacted"] is True

    # Extract generated fake password so we verify it NEVER appears in logs or subsequent API reads
    db_pass_line = [ln for ln in created["artifact"]["content"].splitlines() if ln.startswith("DB_PASSWORD=")][0]
    generated_pass = db_pass_line.split("=", 1)[1]
    assert generated_pass not in caplog.text
    assert "ShouldNotBeStoredInMetadata" not in caplog.text

    # Confirm honeytoken GET API also never exposes the raw password
    tok_res = client.get(
        f"/api/honeytokens/{created['honeytoken_id']}",
        headers={"X-Tenant-ID": TENANT_A},
    )
    assert tok_res.status_code == 200
    assert generated_pass not in tok_res.text

    # Fetch graph for Tenant A
    with caplog.at_level(logging.DEBUG):
        graph_res = client.get("/api/v1/breadcrumbs/graph", headers={"X-Tenant-ID": TENANT_A})
    assert graph_res.status_code == 200
    graph = graph_res.json()
    assert graph["tenant_id"] == TENANT_A
    assert {n["asset_id"] for n in graph["nodes"]} == {"ssh-001", "ftp-001", "db-001"}
    assert len(graph["edges"]) == 1
    edge = graph["edges"][0]
    assert edge["id"] == created["id"]
    assert edge["source"] == "ssh-001"
    assert edge["target"] == "db-001"
    assert edge["status"] == "active"
    assert edge["trigger_count"] == 0
    assert "token_hash" not in edge
    assert generated_pass not in graph_res.text
    assert generated_pass not in caplog.text

    # Unlinked assets excluded when include_unlinked_assets=false
    slim_res = client.get(
        "/api/v1/breadcrumbs/graph?include_unlinked_assets=false",
        headers={"X-Tenant-ID": TENANT_A},
    )
    assert slim_res.status_code == 200
    assert {n["asset_id"] for n in slim_res.json()["nodes"]} == {"ssh-001", "db-001"}

    # Tenant B graph must NOT contain Tenant A's nodes or edges
    graph_b_res = client.get("/api/v1/breadcrumbs/graph", headers={"X-Tenant-ID": TENANT_B})
    assert graph_b_res.status_code == 200
    graph_b = graph_b_res.json()
    assert {n["asset_id"] for n in graph_b["nodes"]} == {"ssh-b-001", "db-b-001"}
    assert graph_b["edges"] == []
    assert graph_b["summary"]["edge_count"] == 0
    assert graph_b["summary"]["total_triggers"] == 0


def test_create_breadcrumb_existing_token_duplicate_and_validation(client: TestClient):
    payload = {
        "source_asset_id": "ftp-001",
        "target_asset_id": "db-001",
        "placement_path": "/ftp/db_backup.conf",
        "honeytoken_id": "htk-existing-a-01",
    }
    res = client.post("/api/v1/breadcrumbs", headers={"X-Tenant-ID": TENANT_A}, json=payload)
    assert res.status_code == 201
    data = res.json()
    assert data["artifact"]["artifact_type"] == "db_backup_conf"
    assert data["artifact"]["contains_plaintext_secret"] is False
    assert "<PLANTED_SECRET_FOR_htk-existing-a-01>" in data["artifact"]["content"]

    # Duplicate edge -> 409
    dup = client.post("/api/v1/breadcrumbs", headers={"X-Tenant-ID": TENANT_A}, json=payload)
    assert dup.status_code == 409

    # Revoked honeytoken -> 400
    rev_res = client.post(
        "/api/v1/breadcrumbs",
        headers={"X-Tenant-ID": TENANT_A},
        json={
            "source_asset_id": "ssh-001",
            "target_asset_id": "db-001",
            "placement_path": "/home/admin/revoked.env",
            "honeytoken_id": "htk-revoked-a-01",
        },
    )
    assert rev_res.status_code == 400

    # Self-loop -> 422
    self_res = client.post(
        "/api/v1/breadcrumbs",
        headers={"X-Tenant-ID": TENANT_A},
        json={
            "source_asset_id": "ssh-001",
            "target_asset_id": "ssh-001",
            "placement_path": "/home/admin/.env",
            "honeytoken_id": "htk-existing-a-01",
        },
    )
    assert self_res.status_code == 422

    # Neither token option -> 422
    missing_tok = client.post(
        "/api/v1/breadcrumbs",
        headers={"X-Tenant-ID": TENANT_A},
        json={
            "source_asset_id": "ssh-001",
            "target_asset_id": "db-001",
            "placement_path": "/home/admin/.env",
        },
    )
    assert missing_tok.status_code == 422

    # Invalid graph status filter -> 400
    bad_filter = client.get("/api/v1/breadcrumbs/graph?status=unknown", headers={"X-Tenant-ID": TENANT_A})
    assert bad_filter.status_code == 400


def test_cross_tenant_link_creation_and_deletion_blocked(client: TestClient):
    # Foreign source_asset_id
    r1 = client.post(
        "/api/v1/breadcrumbs",
        headers={"X-Tenant-ID": TENANT_A},
        json={
            "source_asset_id": "ssh-b-001",
            "target_asset_id": "db-001",
            "placement_path": "/home/admin/.env",
            "honeytoken_id": "htk-existing-a-01",
        },
    )
    assert r1.status_code == 403

    # Foreign target_asset_id
    r2 = client.post(
        "/api/v1/breadcrumbs",
        headers={"X-Tenant-ID": TENANT_A},
        json={
            "source_asset_id": "ssh-001",
            "target_asset_id": "db-b-001",
            "placement_path": "/home/admin/.env",
            "honeytoken_id": "htk-existing-a-01",
        },
    )
    assert r2.status_code == 403

    # Foreign honeytoken_id
    r3 = client.post(
        "/api/v1/breadcrumbs",
        headers={"X-Tenant-ID": TENANT_A},
        json={
            "source_asset_id": "ssh-001",
            "target_asset_id": "db-001",
            "placement_path": "/home/admin/.env",
            "honeytoken_id": "htk-b-01",
        },
    )
    assert r3.status_code == 403

    # Foreign tenant_id in request body
    r4 = client.post(
        "/api/v1/breadcrumbs",
        headers={"X-Tenant-ID": TENANT_A},
        json={
            "tenant_id": TENANT_B,
            "source_asset_id": "ssh-001",
            "target_asset_id": "db-001",
            "placement_path": "/home/admin/.env",
            "honeytoken_id": "htk-existing-a-01",
        },
    )
    assert r4.status_code == 403

    # Valid link in Tenant A cannot be deleted by Tenant B
    created = client.post(
        "/api/v1/breadcrumbs",
        headers={"X-Tenant-ID": TENANT_A},
        json={
            "source_asset_id": "ssh-001",
            "target_asset_id": "db-001",
            "placement_path": "/home/admin/.env",
            "honeytoken_id": "htk-existing-a-01",
        },
    )
    assert created.status_code == 201
    link_id = created.json()["id"]

    del_cross = client.delete(f"/api/v1/breadcrumbs/{link_id}", headers={"X-Tenant-ID": TENANT_B})
    assert del_cross.status_code == 403


def test_delete_breadcrumb_soft_revoke_and_hard_delete(client: TestClient):
    created = client.post(
        "/api/v1/breadcrumbs",
        headers={"X-Tenant-ID": TENANT_A},
        json={
            "source_asset_id": "ssh-001",
            "target_asset_id": "db-001",
            "placement_path": "/home/admin/.env",
            "honeytoken_id": "htk-existing-a-01",
        },
    )
    link_id = created.json()["id"]

    # Soft revoke
    soft_res = client.delete(f"/api/v1/breadcrumbs/{link_id}", headers={"X-Tenant-ID": TENANT_A})
    assert soft_res.status_code == 200
    assert soft_res.json() == {"status": "success", "id": link_id, "action": "revoked"}

    graph = client.get("/api/v1/breadcrumbs/graph", headers={"X-Tenant-ID": TENANT_A}).json()
    assert graph["summary"]["revoked_edges"] == 1
    assert graph["edges"][0]["status"] == "revoked"

    # Hard delete
    hard_res = client.delete(f"/api/v1/breadcrumbs/{link_id}?hard=true", headers={"X-Tenant-ID": TENANT_A})
    assert hard_res.status_code == 200
    assert hard_res.json() == {"status": "success", "id": link_id, "action": "deleted"}

    graph_after = client.get("/api/v1/breadcrumbs/graph", headers={"X-Tenant-ID": TENANT_A}).json()
    assert graph_after["summary"]["edge_count"] == 0

    # Deleting nonexistent -> 404
    missing = client.delete(f"/api/v1/breadcrumbs/{link_id}", headers={"X-Tenant-ID": TENANT_A})
    assert missing.status_code == 404


def test_cross_tenant_graph_trigger_counts_isolated(client: TestClient, test_db: Session):
    """Tenant A must never see Tenant B's nodes, edges, trigger counts, or incident counts."""
    now = datetime.now(timezone.utc)
    # Create & mark triggered breadcrumb + incident in Tenant B
    link_b = BreadcrumbLink(
        id="brd-tenant-b-trig-01",
        tenant_id=TENANT_B,
        source_asset_id="ssh-b-001",
        target_asset_id="db-b-001",
        honeytoken_id="htk-b-01",
        placement_path="/home/ops/.env",
        status="triggered",
        trigger_count=5,
        artifact_type="env_file",
        link_metadata={},
        created_at=now,
        updated_at=now,
        last_triggered_at=now,
    )
    src_b = AttackEvent(
        event_id="evt-b-src-01",
        tenant_id=TENANT_B,
        source_ip="198.51.100.90",
        source_service="ssh",
        asset_id="ssh-b-001",
        event_type="command_execution",
        severity="medium",
        status="executed",
        timestamp=now,
        activity={"command": "cat /home/ops/.env"},
        metadata_={},
    )
    tgt_b = AttackEvent(
        event_id="evt-b-tgt-01",
        tenant_id=TENANT_B,
        source_ip="198.51.100.90",
        source_service="database",
        asset_id="db-b-001",
        event_type="login_success",
        severity="critical",
        status="success",
        timestamp=now,
        activity={},
        metadata_={},
    )
    inc_b = LateralMovementIncident(
        incident_id="lmi-b-01",
        tenant_id=TENANT_B,
        breadcrumb_link_id="brd-tenant-b-trig-01",
        honeytoken_id="htk-b-01",
        source_asset_id="ssh-b-001",
        target_asset_id="db-b-001",
        source_event_id="evt-b-src-01",
        target_event_id="evt-b-tgt-01",
        source_ip="198.51.100.90",
        correlation_match_type="same_session_path",
        placement_path="/home/ops/.env",
        severity="critical",
        kill_chain_summary="Tenant B synthetic incident",
        mitre_techniques=["T1078", "T1552.001", "T1021"],
        detected_at=now,
        created_at=now,
    )
    test_db.add_all([link_b, src_b, tgt_b, inc_b])
    test_db.commit()

    graph_a = client.get("/api/v1/breadcrumbs/graph", headers={"X-Tenant-ID": TENANT_A}).json()
    assert {n["asset_id"] for n in graph_a["nodes"]} == {"ssh-001", "ftp-001", "db-001"}
    assert graph_a["edges"] == []
    assert graph_a["summary"]["triggered_edges"] == 0
    assert graph_a["summary"]["total_triggers"] == 0
    assert graph_a["summary"]["incident_count"] == 0

    graph_b = client.get("/api/v1/breadcrumbs/graph", headers={"X-Tenant-ID": TENANT_B}).json()
    assert graph_b["summary"]["triggered_edges"] == 1
    assert graph_b["summary"]["total_triggers"] == 5
    assert graph_b["summary"]["incident_count"] == 1
    assert graph_b["edges"][0]["trigger_count"] == 5
