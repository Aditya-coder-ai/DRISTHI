"""Integration & E2E tests for Cross-Service Breadcrumb Lateral Movement Correlation."""

from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
import logging
from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session, sessionmaker

from backend.app.core.config import settings
from backend.app.models.asset import DeceptiveAsset
from backend.app.models.attacker import AttackerProfile
from backend.app.models.breadcrumb import BreadcrumbLink, LateralMovementIncident
from backend.app.models.event import AttackEvent
from backend.app.models.honeytoken import Honeytoken
from backend.app.models.integration import IntegrationConfig
from backend.app.models.mitre import MitreMapping
from backend.app.models.session import AttackerSession
from backend.app.models.webhook_delivery import WebhookDelivery
from backend.app.services.breadcrumb_service import BreadcrumbCorrelationService
from backend.app.services.ingestion_service import IngestionService
from backend.app.services.webhook_service import WebhookDeliveryService
from backend.tests.conftest import ORIG_DISPATCH_ASYNC, ORIG_DISPATCH_INCIDENT_ASYNC, ensure_tenant

TENANT_A = "tenant-apex-001"
TENANT_B = "tenant-cyber-002"
SYNTHETIC_WEBHOOK_SIGNING_KEY = "synthetic-local-test-signing-key-breadcrumb"


@pytest.fixture(autouse=True)
def seed_environment(test_db: Session):
    ensure_tenant(test_db, TENANT_A, name="Apex Tenant")
    ensure_tenant(test_db, TENANT_B, name="Cyber Tenant")
    test_db.add_all([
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
            asset_id="web-001",
            tenant_id=TENANT_A,
            name="Apex Admin Portal",
            asset_type="http_honeypot",
            environment="production",
            status="active",
            config_metadata={"hostname": "web-admin.internal", "port": 8080, "service": "web"},
        ),
        DeceptiveAsset(
            asset_id="db-001",
            tenant_id=TENANT_A,
            name="Apex Finance Postgres",
            asset_type="database_honeypot",
            environment="production",
            status="active",
            config_metadata={"hostname": "db-cluster.internal", "port_pg": 5432, "service": "database"},
        ),
        DeceptiveAsset(
            asset_id="ssh-b-001",
            tenant_id=TENANT_B,
            name="Cyber SSH",
            asset_type="ssh_honeypot",
            environment="production",
            status="active",
            config_metadata={"hostname": "cyber-ssh.internal", "port": 2222, "service": "ssh"},
        ),
        IntegrationConfig(
            integration_id="intg-hook-a-01",
            tenant_id=TENANT_A,
            name="SOC Critical Webhook",
            integration_type="webhook",
            enabled=True,
            status="configured",
            config_metadata={
                "url": "https://soc.example.test/hooks/alerts",
                "events": ["*"],
                "min_severity": "critical",
            },
            secret_storage=SYNTHETIC_WEBHOOK_SIGNING_KEY,
        ),
    ])
    test_db.commit()


def test_e2e_ssh_env_read_to_postgres_lateral_movement_and_webhook(client: TestClient, test_db: Session, caplog):
    """Attacker IP 203.0.113.50 reads .env on SSH -> reuses DB creds on Postgres -> CRITICAL incident & HMAC webhook."""
    # 1. Create SSH -> DB breadcrumb with newly generated honeytoken
    create_res = client.post(
        "/api/v1/breadcrumbs",
        headers={"X-Tenant-ID": TENANT_A},
        json={
            "source_asset_id": "ssh-001",
            "target_asset_id": "db-001",
            "placement_path": "/home/admin/.env",
            "generate_honeytoken": {
                "token_type": "database_credential",
                "name": "Payroll Postgres Breadcrumb",
            },
        },
    )
    assert create_res.status_code == 201
    created = create_res.json()
    link_id = created["id"]
    token_id = created["honeytoken_id"]

    # Extract raw password solely to verify zero leakage across events/incidents/logs/WS/webhooks
    pw_line = [ln for ln in created["artifact"]["content"].splitlines() if ln.startswith("DB_PASSWORD=")][0]
    raw_password = pw_line.split("=", 1)[1]

    base_time = datetime.now(timezone.utc) - timedelta(minutes=5)
    ws_frames = []
    captured_requests = []
    submitted_futures = []

    mock_resp = MagicMock()
    mock_resp.status = 200
    mock_resp.read.return_value = b'{"ok":true}'
    mock_resp.__enter__.return_value = mock_resp

    def fake_urlopen(req, timeout=5):
        captured_requests.append(req)
        return mock_resp

    WorkerSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=test_db.get_bind())
    real_executor = __import__(
        "backend.app.services.webhook_service", fromlist=["_delivery_executor"]
    )._delivery_executor
    real_submit = real_executor.submit

    def track_submit(fn, *args, **kwargs):
        fut = real_submit(fn, *args, **kwargs)
        submitted_futures.append(fut)
        return fut

    with caplog.at_level(logging.DEBUG), \
         patch("backend.app.services.ingestion_service.ws_manager.broadcast_sync", side_effect=ws_frames.append), \
         patch("backend.app.database.connection.SessionLocal", WorkerSessionLocal), \
         patch.object(WebhookDeliveryService, "dispatch_async", ORIG_DISPATCH_ASYNC), \
         patch.object(WebhookDeliveryService, "dispatch_incident_async", ORIG_DISPATCH_INCIDENT_ASYNC), \
         patch("backend.app.services.webhook_service._delivery_executor.submit", side_effect=track_submit), \
         patch("backend.app.services.webhook_service.is_ssrf_safe_url", return_value=(True, None)), \
         patch("backend.app.services.webhook_service.urllib.request.urlopen", side_effect=fake_urlopen):

        # 2. Attacker reads /home/admin/.env on SSH honeypot
        ssh_evt = {
            "event_id": "evt-lm-ssh-read-01",
            "tenant_id": TENANT_A,
            "asset_id": "ssh-001",
            "protocol": "SSH",
            "event_type": "command_execution",
            "source_ip": "203.0.113.50",
            "source_port": 51234,
            "username": "admin",
            "status": "executed",
            "timestamp": base_time.isoformat(),
            "metadata": {
                "command": "cat /home/admin/.env",
                "session_id": "sess-lm-01",
            },
        }
        r1 = client.post("/api/events", json=ssh_evt)
        assert r1.status_code == 201
        assert r1.json()["persisted"] == 1

        # No incident should exist yet
        assert test_db.query(LateralMovementIncident).count() == 0
        link_mid = test_db.query(BreadcrumbLink).filter(BreadcrumbLink.id == link_id).first()
        assert link_mid.status == "active"

        # 3. Attacker uses the stolen honeytoken on PostgreSQL honeypot (starts with medium severity)
        db_evt = {
            "event_id": "evt-lm-db-login-01",
            "tenant_id": TENANT_A,
            "asset_id": "db-001",
            "protocol": "DATABASE",
            "event_type": "login_success",
            "source_ip": "203.0.113.50",
            "source_port": 51235,
            "username": "db_canary_payroll_postgres_breadcrumb",
            "status": "success",
            "severity": "medium",
            "honeytoken_id": token_id,
            "timestamp": (base_time + timedelta(seconds=90)).isoformat(),
            "metadata": {
                "session_id": "sess-lm-01",
                "password": raw_password,  # Must be sanitized by adapter
            },
        }
        r2 = client.post("/api/events", json=db_evt)
        assert r2.status_code == 201
        assert r2.json()["persisted"] == 1

        # Wait deterministically for async webhook worker threads to complete
        for fut in submitted_futures:
            fut.result(timeout=10)

    # 4. Verify BreadcrumbLink updated
    test_db.expire_all()
    link = test_db.query(BreadcrumbLink).filter(BreadcrumbLink.id == link_id).first()
    assert link.status == "triggered"
    assert link.trigger_count == 1
    assert link.last_triggered_at is not None

    # 5. Verify LateralMovementIncident persisted cleanly
    incidents = test_db.query(LateralMovementIncident).filter(
        LateralMovementIncident.tenant_id == TENANT_A
    ).all()
    assert len(incidents) == 1
    inc = incidents[0]
    assert inc.breadcrumb_link_id == link_id
    assert inc.source_event_id == "evt-lm-ssh-read-01"
    assert inc.target_event_id == "evt-lm-db-login-01"
    assert inc.source_asset_id == "ssh-001"
    assert inc.target_asset_id == "db-001"
    assert inc.correlation_match_type == "same_session_path"
    assert inc.severity == "critical"
    assert "T1078" in inc.mitre_techniques
    assert "T1552.001" in inc.mitre_techniques
    assert "T1021" in inc.mitre_techniques
    assert raw_password not in inc.kill_chain_summary
    assert raw_password not in caplog.text

    # 6. Verify target event escalated, MITRE mapped, profile & session escalated
    target_event = test_db.query(AttackEvent).filter(AttackEvent.event_id == "evt-lm-db-login-01").first()
    assert target_event.severity == "critical"
    assert target_event.metadata_["lateral_movement_detected"] is True
    assert raw_password not in json.dumps(target_event.metadata_)

    mitre_rows = test_db.query(MitreMapping).filter(
        MitreMapping.event_id == "evt-lm-db-login-01",
        MitreMapping.mapping_source == "breadcrumb_correlator",
    ).all()
    assert {"T1078", "T1552.001", "T1021"}.issubset({m.technique_id for m in mitre_rows})

    profile = test_db.query(AttackerProfile).filter(
        AttackerProfile.tenant_id == TENANT_A,
        AttackerProfile.source_ip == "203.0.113.50",
    ).first()
    assert profile.highest_severity == "critical"

    sess = test_db.query(AttackerSession).filter(AttackerSession.session_id == "sess-lm-01").first()
    assert sess.status == "escalated"

    # 7. Verify WebSocket emitted CRITICAL NEW_EVENT + LATERAL_MOVEMENT_DETECTED
    lm_frames = [f for f in ws_frames if f.get("type") == "LATERAL_MOVEMENT_DETECTED"]
    assert len(lm_frames) == 1
    assert lm_frames[0]["data"]["incident_id"] == inc.incident_id
    assert lm_frames[0]["data"]["severity"] == "critical"
    assert raw_password not in json.dumps(lm_frames)

    critical_new_events = [
        f for f in ws_frames
        if f.get("type") == "NEW_EVENT" and f["data"]["event_id"] == "evt-lm-db-login-01"
    ]
    assert len(critical_new_events) == 1
    assert critical_new_events[0]["data"]["severity"] == "critical"

    # 8. Verify async webhook worker queued & delivered HMAC-signed CRITICAL payload
    assert len(captured_requests) == 1
    deliveries = test_db.query(WebhookDelivery).filter(
        WebhookDelivery.event_id == "evt-lm-db-login-01"
    ).all()
    assert len(deliveries) == 1
    assert deliveries[0].status == "delivered"
    assert deliveries[0].severity == "critical"
    assert raw_password not in json.dumps(deliveries[0].payload)
    assert deliveries[0].payload["metadata"]["lateral_movement"]["incident_id"] == inc.incident_id

    sent_req = captured_requests[0]
    sent_sig = sent_req.headers.get("X-drishti-signature") or sent_req.headers.get("X-Drishti-Signature")
    expected_sig = "sha256=" + hmac.new(
        SYNTHETIC_WEBHOOK_SIGNING_KEY.encode("utf-8"),
        sent_req.data,
        hashlib.sha256,
    ).hexdigest()
    assert sent_sig == expected_sig

    # 9. Verify graph and incidents APIs reflect state & enforce tenant isolation
    graph = client.get("/api/v1/breadcrumbs/graph", headers={"X-Tenant-ID": TENANT_A}).json()
    assert graph["summary"]["triggered_edges"] == 1
    assert graph["summary"]["total_triggers"] == 1
    assert graph["summary"]["incident_count"] == 1
    assert graph["edges"][0]["status"] == "triggered"
    assert graph["edges"][0]["trigger_count"] == 1

    inc_res_a = client.get("/api/v1/breadcrumbs/incidents", headers={"X-Tenant-ID": TENANT_A}).json()
    assert inc_res_a["total"] == 1
    assert inc_res_a["items"][0]["incident_id"] == inc.incident_id

    inc_res_b = client.get("/api/v1/breadcrumbs/incidents", headers={"X-Tenant-ID": TENANT_B}).json()
    assert inc_res_b["total"] == 0


def test_ftp_download_to_web_correlation_via_token_hash(client: TestClient, test_db: Session):
    """Correlates FTP file download -> Web credential reuse identified only by SHA-256 token_hash."""
    res = client.post(
        "/api/v1/breadcrumbs",
        headers={"X-Tenant-ID": TENANT_A},
        json={
            "source_asset_id": "ftp-001",
            "target_asset_id": "web-001",
            "placement_path": "/ftp/backup_notes.txt",
            "generate_honeytoken": {
                "token_type": "api_token",
                "name": "Web Portal API Canary",
            },
        },
    )
    assert res.status_code == 201
    token_id = res.json()["honeytoken_id"]
    token_obj = test_db.query(Honeytoken).filter(Honeytoken.token_id == token_id).first()

    t0 = datetime.now(timezone.utc) - timedelta(minutes=2)
    with patch("backend.app.services.ingestion_service.WebhookDeliveryService.dispatch_async"):
        r = IngestionService(test_db).ingest_payload([
            {
                "event_id": "evt-ftp-notes-01",
                "tenant_id": TENANT_A,
                "asset_id": "ftp-001",
                "protocol": "FTP",
                "event_type": "file_download",
                "source_ip": "198.51.100.77",
                "status": "success",
                "timestamp": t0.isoformat(),
                "metadata": {"path": "/ftp/backup_notes.txt", "filename": "backup_notes.txt", "session_id": "ftp-s1"},
            },
            {
                "event_id": "evt-web-use-01",
                "tenant_id": TENANT_A,
                "asset_id": "web-001",
                "protocol": "HTTP",
                "event_type": "login_success",
                "source_ip": "198.51.100.77",
                "status": "success",
                "timestamp": (t0 + timedelta(seconds=30)).isoformat(),
                "metadata": {"token_hash": token_obj.token_hash, "session_id": "web-s2"},
            },
        ])
    assert r.persisted == 2

    incidents = test_db.query(LateralMovementIncident).all()
    assert len(incidents) == 1
    # SessionService correlates same-IP events within the 30-min idle window into one AttackerSession
    assert incidents[0].correlation_match_type == "same_session_path"
    assert incidents[0].source_event_id == "evt-ftp-notes-01"
    assert incidents[0].target_event_id == "evt-web-use-01"

    test_db.refresh(token_obj)
    assert token_obj.status == "triggered"
    assert token_obj.trigger_count == 1

    # Also verify same_ip_path when events fall in separate AttackerSessions (>30 min idle timeout)
    t_later = t0 + timedelta(minutes=45)
    with patch("backend.app.services.ingestion_service.WebhookDeliveryService.dispatch_async"):
        r2 = IngestionService(test_db).ingest_payload({
            "event_id": "evt-web-use-02",
            "tenant_id": TENANT_A,
            "asset_id": "web-001",
            "protocol": "HTTP",
            "event_type": "login_success",
            "source_ip": "198.51.100.77",
            "status": "success",
            "timestamp": t_later.isoformat(),
            "metadata": {"token_hash": token_obj.token_hash, "session_id": "web-s3"},
        })
    assert r2.persisted == 1
    late_inc = test_db.query(LateralMovementIncident).filter(
        LateralMovementIncident.target_event_id == "evt-web-use-02"
    ).first()
    assert late_inc is not None
    assert late_inc.correlation_match_type == "same_ip_path"
    assert late_inc.source_session_id != late_inc.target_session_id


def test_zero_false_positives_and_tenant_and_revocation_guards(client: TestClient, test_db: Session, monkeypatch):
    """Ensure no false-positive incidents without prior source access, on revoked links, or across tenants."""
    res = client.post(
        "/api/v1/breadcrumbs",
        headers={"X-Tenant-ID": TENANT_A},
        json={
            "source_asset_id": "ssh-001",
            "target_asset_id": "db-001",
            "placement_path": "/home/admin/.env",
            "generate_honeytoken": {
                "token_type": "database_credential",
                "name": "Zero FP Test Token",
            },
        },
    )
    link_id = res.json()["id"]
    token_id = res.json()["honeytoken_id"]

    t0 = datetime.now(timezone.utc) - timedelta(minutes=10)
    with patch("backend.app.services.ingestion_service.WebhookDeliveryService.dispatch_async"):
        svc = IngestionService(test_db)

        # 1. Target hit with NO prior source access -> NO lateral movement incident
        svc.ingest_payload({
            "event_id": "evt-no-src-01",
            "tenant_id": TENANT_A,
            "asset_id": "db-001",
            "protocol": "DATABASE",
            "event_type": "login_success",
            "source_ip": "192.0.2.10",
            "status": "success",
            "honeytoken_id": token_id,
            "timestamp": t0.isoformat(),
        })
        assert test_db.query(LateralMovementIncident).count() == 0

        # 2. Foreign tenant accessing same path string must NOT correlate with Tenant A
        svc.ingest_payload({
            "event_id": "evt-foreign-src-01",
            "tenant_id": TENANT_B,
            "asset_id": "ssh-001",
            "protocol": "SSH",
            "event_type": "command_execution",
            "source_ip": "192.0.2.20",
            "status": "executed",
            "timestamp": (t0 + timedelta(seconds=10)).isoformat(),
            "metadata": {"command": "cat /home/admin/.env"},
        })
        svc.ingest_payload({
            "event_id": "evt-tenant-a-tgt-01",
            "tenant_id": TENANT_A,
            "asset_id": "db-001",
            "protocol": "DATABASE",
            "event_type": "login_success",
            "source_ip": "192.0.2.20",
            "status": "success",
            "honeytoken_id": token_id,
            "timestamp": (t0 + timedelta(seconds=20)).isoformat(),
        })
        assert test_db.query(LateralMovementIncident).count() == 0

        # 3. Source access outside correlation window -> NO incident
        monkeypatch.setattr(settings, "BREADCRUMB_CORRELATION_WINDOW_SECONDS", 60)
        svc.ingest_payload({
            "event_id": "evt-old-src-01",
            "tenant_id": TENANT_A,
            "asset_id": "ssh-001",
            "protocol": "SSH",
            "event_type": "command_execution",
            "source_ip": "192.0.2.30",
            "status": "executed",
            "timestamp": (t0 - timedelta(seconds=300)).isoformat(),
            "metadata": {"command": "cat /home/admin/.env"},
        })
        svc.ingest_payload({
            "event_id": "evt-late-tgt-01",
            "tenant_id": TENANT_A,
            "asset_id": "db-001",
            "protocol": "DATABASE",
            "event_type": "login_success",
            "source_ip": "192.0.2.30",
            "status": "success",
            "honeytoken_id": token_id,
            "timestamp": (t0 + timedelta(seconds=120)).isoformat(),
        })
        assert test_db.query(LateralMovementIncident).count() == 0

        # 4. Cross-IP correlation respects BREADCRUMB_ALLOW_CROSS_IP_CORRELATION setting
        monkeypatch.setattr(settings, "BREADCRUMB_CORRELATION_WINDOW_SECONDS", 3600)
        monkeypatch.setattr(settings, "BREADCRUMB_ALLOW_CROSS_IP_CORRELATION", False)
        svc.ingest_payload({
            "event_id": "evt-proxy-src-01",
            "tenant_id": TENANT_A,
            "asset_id": "ssh-001",
            "protocol": "SSH",
            "event_type": "command_execution",
            "source_ip": "192.0.2.40",
            "status": "executed",
            "timestamp": (t0 + timedelta(seconds=150)).isoformat(),
            "metadata": {"command": "cat /home/admin/.env"},
        })
        svc.ingest_payload({
            "event_id": "evt-proxy-tgt-disabled-01",
            "tenant_id": TENANT_A,
            "asset_id": "db-001",
            "protocol": "DATABASE",
            "event_type": "login_success",
            "source_ip": "192.0.2.41",
            "status": "success",
            "honeytoken_id": token_id,
            "timestamp": (t0 + timedelta(seconds=180)).isoformat(),
        })
        assert test_db.query(LateralMovementIncident).count() == 0

        # Enable cross-IP correlation on exact placement_path hit -> triggers with cross_ip_recent_path
        monkeypatch.setattr(settings, "BREADCRUMB_ALLOW_CROSS_IP_CORRELATION", True)
        svc.ingest_payload({
            "event_id": "evt-proxy-tgt-enabled-01",
            "tenant_id": TENANT_A,
            "asset_id": "db-001",
            "protocol": "DATABASE",
            "event_type": "login_success",
            "source_ip": "192.0.2.41",
            "status": "success",
            "honeytoken_id": token_id,
            "timestamp": (t0 + timedelta(seconds=190)).isoformat(),
        })
        incs = test_db.query(LateralMovementIncident).all()
        assert len(incs) == 1
        assert incs[0].correlation_match_type == "cross_ip_recent_path"
        assert "IP change detected" in incs[0].kill_chain_summary
        assert "192.0.2.40 -> 192.0.2.41" in incs[0].kill_chain_summary

        # 5. Revoked link must NOT trigger any further incidents
        del_res = client.delete(f"/api/v1/breadcrumbs/{link_id}", headers={"X-Tenant-ID": TENANT_A})
        assert del_res.status_code == 200
        svc.ingest_payload({
            "event_id": "evt-after-revoke-01",
            "tenant_id": TENANT_A,
            "asset_id": "db-001",
            "protocol": "DATABASE",
            "event_type": "login_success",
            "source_ip": "192.0.2.40",
            "status": "success",
            "honeytoken_id": token_id,
            "timestamp": (t0 + timedelta(seconds=210)).isoformat(),
        })
        assert test_db.query(LateralMovementIncident).count() == 1

        # 6. Normal failed brute-force login on target DB with random credentials -> NO trigger
        svc.ingest_payload({
            "event_id": "evt-bruteforce-db-01",
            "tenant_id": TENANT_A,
            "asset_id": "db-001",
            "protocol": "DATABASE",
            "event_type": "login_failed",
            "source_ip": "192.0.2.40",
            "username": "postgres_random_guess",
            "status": "failed",
            "timestamp": (t0 + timedelta(seconds=220)).isoformat(),
            "metadata": {"password": "RandomFailedGuessValue"},
        })
        assert test_db.query(LateralMovementIncident).count() == 1


def test_correlation_idempotency_and_multi_link_ws_frames(client: TestClient, test_db: Session):
    """Ensure duplicate correlation calls are idempotent and multi-link hits emit per-incident WS frames."""
    # Create two links sharing the same generated honeytoken across ssh-001 -> db-001 and ftp-001 -> db-001
    r_ssh = client.post(
        "/api/v1/breadcrumbs",
        headers={"X-Tenant-ID": TENANT_A},
        json={
            "source_asset_id": "ssh-001",
            "target_asset_id": "db-001",
            "placement_path": "/home/admin/.env",
            "generate_honeytoken": {"token_type": "database_credential", "name": "Shared DB Canary"},
        },
    )
    assert r_ssh.status_code == 201
    token_id = r_ssh.json()["honeytoken_id"]
    link_ssh_id = r_ssh.json()["id"]

    r_ftp = client.post(
        "/api/v1/breadcrumbs",
        headers={"X-Tenant-ID": TENANT_A},
        json={
            "source_asset_id": "ftp-001",
            "target_asset_id": "db-001",
            "placement_path": "/ftp/db_backup.conf",
            "honeytoken_id": token_id,
        },
    )
    assert r_ftp.status_code == 201
    link_ftp_id = r_ftp.json()["id"]

    t0 = datetime.now(timezone.utc) - timedelta(minutes=3)
    ws_frames = []
    with patch("backend.app.services.ingestion_service.ws_manager.broadcast_sync", side_effect=ws_frames.append), \
         patch("backend.app.services.ingestion_service.WebhookDeliveryService.dispatch_async"):
        IngestionService(test_db).ingest_payload([
            {
                "event_id": "evt-multi-ssh-01",
                "tenant_id": TENANT_A,
                "asset_id": "ssh-001",
                "protocol": "SSH",
                "event_type": "command_execution",
                "source_ip": "198.51.100.88",
                "status": "executed",
                "timestamp": t0.isoformat(),
                "metadata": {"command": "cat /home/admin/.env"},
            },
            {
                "event_id": "evt-multi-ftp-01",
                "tenant_id": TENANT_A,
                "asset_id": "ftp-001",
                "protocol": "FTP",
                "event_type": "file_download",
                "source_ip": "198.51.100.88",
                "status": "success",
                "timestamp": (t0 + timedelta(seconds=10)).isoformat(),
                "metadata": {"path": "/ftp/db_backup.conf"},
            },
            {
                "event_id": "evt-multi-db-01",
                "tenant_id": TENANT_A,
                "asset_id": "db-001",
                "protocol": "DATABASE",
                "event_type": "login_success",
                "source_ip": "198.51.100.88",
                "status": "success",
                "honeytoken_id": token_id,
                "timestamp": (t0 + timedelta(seconds=20)).isoformat(),
            },
        ])

    lm_frames = [f["data"] for f in ws_frames if f["type"] == "LATERAL_MOVEMENT_DETECTED"]
    assert len(lm_frames) == 2
    assert {f["breadcrumb_link_id"] for f in lm_frames} == {link_ssh_id, link_ftp_id}
    assert {f["incident_id"] for f in lm_frames}.__len__() == 2

    # Re-running correlate_event on the same target event must be idempotent
    target_evt = test_db.query(AttackEvent).filter(AttackEvent.event_id == "evt-multi-db-01").first()
    dup_incs = BreadcrumbCorrelationService(test_db).correlate_event(target_evt)
    assert dup_incs == []
    assert test_db.query(LateralMovementIncident).count() == 2


def test_cross_tenant_trigger_isolation(client: TestClient, test_db: Session):
    """An event ingested under Tenant B matching Tenant A's honeytoken_id or token_hash must NOT trigger Tenant A."""
    res = client.post(
        "/api/v1/breadcrumbs",
        headers={"X-Tenant-ID": TENANT_A},
        json={
            "source_asset_id": "ssh-001",
            "target_asset_id": "db-001",
            "placement_path": "/home/admin/.env",
            "generate_honeytoken": {
                "token_type": "database_credential",
                "name": "Tenant A Isolated Canary",
            },
        },
    )
    assert res.status_code == 201
    link_id = res.json()["id"]
    token_id = res.json()["honeytoken_id"]
    token_obj = test_db.query(Honeytoken).filter(Honeytoken.token_id == token_id).first()
    assert token_obj is not None
    orig_hash = token_obj.token_hash

    t0 = datetime.now(timezone.utc) - timedelta(minutes=2)
    with patch("backend.app.services.ingestion_service.WebhookDeliveryService.dispatch_async"):
        svc = IngestionService(test_db)
        # Tenant A attacker reads .env on ssh-001
        svc.ingest_payload({
            "event_id": "evt-iso-a-src",
            "tenant_id": TENANT_A,
            "asset_id": "ssh-001",
            "protocol": "SSH",
            "event_type": "command_execution",
            "source_ip": "198.51.100.60",
            "status": "executed",
            "timestamp": t0.isoformat(),
            "metadata": {"command": "cat /home/admin/.env"},
        })
        # Tenant B event supplies Tenant A's honeytoken_id
        svc.ingest_payload({
            "event_id": "evt-iso-b-id",
            "tenant_id": TENANT_B,
            "asset_id": "db-001",
            "protocol": "DATABASE",
            "event_type": "login_success",
            "source_ip": "198.51.100.60",
            "status": "success",
            "honeytoken_id": token_id,
            "timestamp": (t0 + timedelta(seconds=15)).isoformat(),
        })
        # Tenant B event supplies Tenant A's token_hash
        svc.ingest_payload({
            "event_id": "evt-iso-b-hash",
            "tenant_id": TENANT_B,
            "asset_id": "db-001",
            "protocol": "DATABASE",
            "event_type": "login_success",
            "source_ip": "198.51.100.60",
            "status": "success",
            "timestamp": (t0 + timedelta(seconds=25)).isoformat(),
            "metadata": {"token_hash": orig_hash},
        })

    assert test_db.query(LateralMovementIncident).count() == 0
    link = test_db.query(BreadcrumbLink).filter(BreadcrumbLink.id == link_id).first()
    assert link.status == "active"
    assert link.trigger_count == 0
    test_db.refresh(token_obj)
    assert token_obj.status == "active"
    assert token_obj.trigger_count == 0


def test_revoked_expired_tokens_and_hard_deleted_link_do_not_trigger(client: TestClient, test_db: Session):
    """Revoked/expired honeytokens and hard-deleted links must never fire CRITICAL lateral movement incidents."""
    # Create three links: one for revoked token, one for expired token, one for hard-deleted link
    r_rev = client.post(
        "/api/v1/breadcrumbs",
        headers={"X-Tenant-ID": TENANT_A},
        json={
            "source_asset_id": "ssh-001",
            "target_asset_id": "db-001",
            "placement_path": "/home/admin/revoked.env",
            "generate_honeytoken": {"token_type": "database_credential", "name": "Will Be Revoked"},
        },
    )
    r_exp = client.post(
        "/api/v1/breadcrumbs",
        headers={"X-Tenant-ID": TENANT_A},
        json={
            "source_asset_id": "ssh-001",
            "target_asset_id": "db-001",
            "placement_path": "/home/admin/expired.env",
            "generate_honeytoken": {"token_type": "database_credential", "name": "Will Be Expired"},
        },
    )
    r_del = client.post(
        "/api/v1/breadcrumbs",
        headers={"X-Tenant-ID": TENANT_A},
        json={
            "source_asset_id": "ftp-001",
            "target_asset_id": "db-001",
            "placement_path": "/ftp/deleted.conf",
            "generate_honeytoken": {"token_type": "database_credential", "name": "Will Be Hard Deleted"},
        },
    )
    assert r_rev.status_code == 201 and r_exp.status_code == 201 and r_del.status_code == 201

    tok_rev_id = r_rev.json()["honeytoken_id"]
    tok_exp_id = r_exp.json()["honeytoken_id"]
    tok_del_id = r_del.json()["honeytoken_id"]
    link_del_id = r_del.json()["id"]

    # Revoke first token, backdate expiration on second token (still marked active to test dynamic check)
    tok_rev = test_db.query(Honeytoken).filter(Honeytoken.token_id == tok_rev_id).first()
    tok_rev.status = "revoked"
    tok_exp = test_db.query(Honeytoken).filter(Honeytoken.token_id == tok_exp_id).first()
    tok_exp.expires_at = datetime.now(timezone.utc) - timedelta(hours=2)
    test_db.commit()

    # Hard-delete third link
    del_res = client.delete(f"/api/v1/breadcrumbs/{link_del_id}?hard=true", headers={"X-Tenant-ID": TENANT_A})
    assert del_res.status_code == 200

    t0 = datetime.now(timezone.utc) - timedelta(minutes=1)
    with patch("backend.app.services.ingestion_service.WebhookDeliveryService.dispatch_async"):
        svc = IngestionService(test_db)
        svc.ingest_payload([
            {
                "event_id": "evt-guard-src-ssh",
                "tenant_id": TENANT_A,
                "asset_id": "ssh-001",
                "protocol": "SSH",
                "event_type": "command_execution",
                "source_ip": "192.0.2.91",
                "status": "executed",
                "timestamp": t0.isoformat(),
                "metadata": {"command": "cat /home/admin/revoked.env /home/admin/expired.env"},
            },
            {
                "event_id": "evt-guard-src-ftp",
                "tenant_id": TENANT_A,
                "asset_id": "ftp-001",
                "protocol": "FTP",
                "event_type": "file_download",
                "source_ip": "192.0.2.91",
                "status": "success",
                "timestamp": t0.isoformat(),
                "metadata": {"path": "/ftp/deleted.conf"},
            },
            {
                "event_id": "evt-guard-tgt-rev",
                "tenant_id": TENANT_A,
                "asset_id": "db-001",
                "protocol": "DATABASE",
                "event_type": "login_success",
                "source_ip": "192.0.2.91",
                "status": "success",
                "honeytoken_id": tok_rev_id,
                "timestamp": (t0 + timedelta(seconds=10)).isoformat(),
            },
            {
                "event_id": "evt-guard-tgt-exp",
                "tenant_id": TENANT_A,
                "asset_id": "db-001",
                "protocol": "DATABASE",
                "event_type": "login_success",
                "source_ip": "192.0.2.91",
                "status": "success",
                "honeytoken_id": tok_exp_id,
                "timestamp": (t0 + timedelta(seconds=20)).isoformat(),
            },
            {
                "event_id": "evt-guard-tgt-del",
                "tenant_id": TENANT_A,
                "asset_id": "db-001",
                "protocol": "DATABASE",
                "event_type": "login_success",
                "source_ip": "192.0.2.91",
                "status": "success",
                "honeytoken_id": tok_del_id,
                "timestamp": (t0 + timedelta(seconds=30)).isoformat(),
            },
        ])

    assert test_db.query(LateralMovementIncident).count() == 0
    test_db.refresh(tok_exp)
    assert tok_exp.status == "expired"
    for eid in ("evt-guard-tgt-rev", "evt-guard-tgt-exp", "evt-guard-tgt-del"):
        ev = test_db.query(AttackEvent).filter(AttackEvent.event_id == eid).first()
        assert ev.severity != "critical"
        assert not (ev.metadata_ or {}).get("lateral_movement_detected")
