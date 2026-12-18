"""API tests for Aggregated Incidents endpoints (/api/v1/incidents) and tenant threshold config."""

from datetime import datetime, timedelta, timezone
from unittest.mock import patch
import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from backend.app.models.tenant import Tenant
from backend.app.services.ingestion_service import IngestionService

TENANT_A = "tenant-apex-001"
TENANT_B = "tenant-cyber-002"


@pytest.fixture(autouse=True)
def seed_tenants(test_db: Session):
    test_db.add_all([
        Tenant(tenant_id=TENANT_A, name="Apex Tenant", is_active=True, webhook_alert_threshold="HIGH"),
        Tenant(tenant_id=TENANT_B, name="Cyber Tenant", is_active=True, webhook_alert_threshold="HIGH"),
    ])
    test_db.commit()


def test_incidents_list_filter_detail_timeline_and_status_patch(client: TestClient, test_db: Session):
    t0 = datetime.now(timezone.utc) - timedelta(minutes=10)
    with patch("backend.app.services.ingestion_service.WebhookDeliveryService.dispatch_incident_async"):
        IngestionService(test_db).ingest_payload([
            {
                "event_id": "evt-inc-api-1",
                "tenant_id": TENANT_A,
                "asset_id": "ftp-001",
                "protocol": "FTP",
                "event_type": "login_success",
                "source_ip": "203.0.113.10",
                "status": "success",
                "timestamp": t0.isoformat(),
            },
            {
                "event_id": "evt-inc-api-2",
                "tenant_id": TENANT_A,
                "asset_id": "ftp-001",
                "protocol": "FTP",
                "event_type": "file_download",
                "source_ip": "203.0.113.10",
                "status": "success",
                "timestamp": (t0 + timedelta(seconds=30)).isoformat(),
                "metadata": {"path": "/backups/q4_payroll.csv", "filename": "q4_payroll.csv", "password": "MustBeRedacted"},
            },
            {
                "event_id": "evt-inc-api-3",
                "tenant_id": TENANT_A,
                "asset_id": "ssh-001",
                "protocol": "SSH",
                "event_type": "command_execution",
                "source_ip": "198.51.100.22",
                "status": "executed",
                "timestamp": (t0 + timedelta(seconds=60)).isoformat(),
                "metadata": {"command": "sudo cat /etc/shadow"},
            },
        ])

    # Sorted by last_seen_at DESC -> CRITICAL incident from 198.51.100.22 first
    list_res = client.get("/api/v1/incidents", headers={"X-Tenant-ID": TENANT_A})
    assert list_res.status_code == 200
    data = list_res.json()
    assert data["total"] == 2
    assert data["items"][0]["attacker_ip"] == "198.51.100.22"
    assert data["items"][0]["severity"] == "CRITICAL"
    assert data["items"][1]["attacker_ip"] == "203.0.113.10"
    assert data["items"][1]["severity"] == "HIGH"

    high_inc_id = data["items"][1]["id"]

    # Filter by severity, attacker_ip, status
    filt_sev = client.get("/api/v1/incidents?severity=HIGH", headers={"X-Tenant-ID": TENANT_A}).json()
    assert filt_sev["total"] == 1 and filt_sev["items"][0]["id"] == high_inc_id

    filt_ip = client.get("/api/v1/incidents?attacker_ip=203.0.113.10", headers={"X-Tenant-ID": TENANT_A}).json()
    assert filt_ip["total"] == 1 and filt_ip["items"][0]["id"] == high_inc_id

    # Invalid filters -> 400
    assert client.get("/api/v1/incidents?severity=NOISE", headers={"X-Tenant-ID": TENANT_A}).status_code == 400
    assert client.get("/api/v1/incidents?status=bogus", headers={"X-Tenant-ID": TENANT_A}).status_code == 400

    # Detail returns chronological timeline (timestamp ASC) and redacted metadata
    det_res = client.get(f"/api/v1/incidents/{high_inc_id}", headers={"X-Tenant-ID": TENANT_A})
    assert det_res.status_code == 200
    det = det_res.json()
    assert [e["event_id"] for e in det["timeline"]] == ["evt-inc-api-1", "evt-inc-api-2"]
    assert "MustBeRedacted" not in det_res.text

    # Patch status -> investigating & verify WS frame emitted
    ws_frames = []
    with patch("backend.app.api.routes.incidents.ws_manager.broadcast_sync", side_effect=ws_frames.append):
        patch_res = client.patch(
            f"/api/v1/incidents/{high_inc_id}",
            headers={"X-Tenant-ID": TENANT_A},
            json={"status": "investigating"},
        )
    assert patch_res.status_code == 200
    assert patch_res.json()["status"] == "investigating"
    assert len(ws_frames) == 1
    assert ws_frames[0]["type"] == "incident.updated"
    assert ws_frames[0]["data"]["status"] == "investigating"

    # Invalid status -> 422
    bad_patch = client.patch(
        f"/api/v1/incidents/{high_inc_id}",
        headers={"X-Tenant-ID": TENANT_A},
        json={"status": "deleted"},
    )
    assert bad_patch.status_code == 422

    # Filter by status=investigating
    filt_st = client.get("/api/v1/incidents?status=investigating", headers={"X-Tenant-ID": TENANT_A}).json()
    assert filt_st["total"] == 1 and filt_st["items"][0]["id"] == high_inc_id


def test_incidents_strict_multi_tenant_isolation(client: TestClient, test_db: Session):
    t0 = datetime.now(timezone.utc) - timedelta(minutes=5)
    with patch("backend.app.services.ingestion_service.WebhookDeliveryService.dispatch_incident_async"):
        IngestionService(test_db).ingest_payload({
            "event_id": "evt-inc-iso-a",
            "tenant_id": TENANT_A,
            "asset_id": "ssh-001",
            "protocol": "SSH",
            "event_type": "command_execution",
            "source_ip": "192.0.2.55",
            "status": "executed",
            "timestamp": t0.isoformat(),
            "metadata": {"command": "uname -a"},
        })

    inc_a_id = client.get("/api/v1/incidents", headers={"X-Tenant-ID": TENANT_A}).json()["items"][0]["id"]

    # Tenant B cannot list, read, or patch Tenant A's incident
    list_b = client.get("/api/v1/incidents", headers={"X-Tenant-ID": TENANT_B})
    assert list_b.status_code == 200
    assert list_b.json()["total"] == 0

    get_b = client.get(f"/api/v1/incidents/{inc_a_id}", headers={"X-Tenant-ID": TENANT_B})
    assert get_b.status_code == 403

    patch_b = client.patch(
        f"/api/v1/incidents/{inc_a_id}",
        headers={"X-Tenant-ID": TENANT_B},
        json={"status": "resolved"},
    )
    assert patch_b.status_code == 403

    # Nonexistent ID -> 404
    assert client.get("/api/v1/incidents/inc-missing-999", headers={"X-Tenant-ID": TENANT_A}).status_code == 404
    assert client.patch(
        "/api/v1/incidents/inc-missing-999",
        headers={"X-Tenant-ID": TENANT_A},
        json={"status": "resolved"},
    ).status_code == 404


def test_tenant_webhook_alert_threshold_configuration(client: TestClient):
    res = client.patch(
        f"/api/tenants/{TENANT_A}",
        json={"webhook_alert_threshold": "CRITICAL"},
    )
    assert res.status_code == 200
    assert res.json()["webhook_alert_threshold"] == "CRITICAL"

    # Reject NOISE as a webhook threshold (NOISE must never trigger webhooks)
    bad = client.patch(
        f"/api/tenants/{TENANT_A}",
        json={"webhook_alert_threshold": "NOISE"},
    )
    assert bad.status_code == 422
