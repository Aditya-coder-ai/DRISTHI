"""Integration tests for Alert Tiering, Incident Aggregation, and Webhook Deduplication."""

from datetime import datetime, timedelta, timezone
import hashlib
import hmac
from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session, sessionmaker

from backend.app.models.asset import DeceptiveAsset
from backend.app.models.event import AttackEvent
from backend.app.models.honeytoken import Honeytoken
from backend.app.models.incident import Incident
from backend.app.models.integration import IntegrationConfig
from backend.app.models.webhook_delivery import WebhookDelivery
from backend.app.services.ingestion_service import IngestionService
from backend.app.services.webhook_service import WebhookDeliveryService
from backend.tests.conftest import ORIG_DISPATCH_INCIDENT_ASYNC, ensure_tenant

TENANT_A = "tenant-apex-001"
TENANT_B = "tenant-cyber-002"
SYNTHETIC_SIGNING_KEY = "synthetic-local-test-signing-key-incidents"


@pytest.fixture(autouse=True)
def seed_env(test_db: Session):
    ensure_tenant(test_db, TENANT_A, name="Apex Tenant", webhook_alert_threshold="HIGH")
    ensure_tenant(test_db, TENANT_B, name="Cyber Tenant", webhook_alert_threshold="CRITICAL")
    test_db.add_all([
        DeceptiveAsset(
            asset_id="db-001",
            tenant_id=TENANT_A,
            name="Apex Finance Postgres",
            asset_type="database_honeypot",
            environment="production",
            status="active",
            config_metadata={"hostname": "db-cluster.internal", "port_pg": 5432, "service": "database"},
        ),
        IntegrationConfig(
            integration_id="intg-inc-hook-a",
            tenant_id=TENANT_A,
            name="Apex SOC Webhook",
            integration_type="webhook",
            enabled=True,
            status="configured",
            config_metadata={"url": "https://soc.example.test/incidents", "events": ["*"]},
            secret_storage=SYNTHETIC_SIGNING_KEY,
        ),
        IntegrationConfig(
            integration_id="intg-inc-hook-b",
            tenant_id=TENANT_B,
            name="Cyber Critical-Only Webhook",
            integration_type="webhook",
            enabled=True,
            status="configured",
            config_metadata={"url": "https://cyber.example.test/incidents", "events": ["*"]},
            secret_storage=SYNTHETIC_SIGNING_KEY,
        ),
        Honeytoken(
            token_id="htk-inc-active-01",
            tenant_id=TENANT_A,
            asset_id="db-001",
            token_type="database_credential",
            name="Incident Test DB Canary",
            token_value_masked="db_canary:****",
            token_hash="f" * 64,
            status="active",
            token_metadata={},
        ),
    ])
    test_db.commit()


def test_fifty_failed_logins_do_not_fire_webhooks_or_spam_noise_ws(test_db: Session):
    """50 failed logins collapse into 1 SUSPICIOUS incident (<=50 risk score), suppress NOISE WS, and fire 0 webhooks."""
    t0 = datetime.now(timezone.utc) - timedelta(minutes=10)
    ws_frames = []
    dispatched = []

    with patch("backend.app.services.ingestion_service.ws_manager.broadcast_sync", side_effect=ws_frames.append), \
         patch("backend.app.services.ingestion_service.WebhookDeliveryService.dispatch_incident_async", side_effect=dispatched.append):
        svc = IngestionService(test_db)
        batch = [
            {
                "event_id": f"evt-bf-{i:03d}",
                "tenant_id": TENANT_A,
                "asset_id": "ssh-001",
                "protocol": "SSH",
                "event_type": "login_failed",
                "source_ip": "198.51.100.200",
                "username": f"user{i}",
                "status": "failed",
                "timestamp": (t0 + timedelta(seconds=i)).isoformat(),
            }
            for i in range(1, 51)
        ]
        res = svc.ingest_payload(batch)

    assert res.persisted == 50
    assert dispatched == []

    incidents = test_db.query(Incident).filter(Incident.tenant_id == TENANT_A).all()
    assert len(incidents) == 1
    inc = incidents[0]
    assert inc.severity == "SUSPICIOUS"
    assert 21 <= inc.risk_score <= 50
    assert inc.event_count == 50  # first 2 NOISE events were backfilled cleanly

    # First 2 events were NOISE and must NOT emit raw NEW_EVENT frames
    noise_new_events = [
        f for f in ws_frames
        if f["type"] == "NEW_EVENT" and f["data"]["event_id"] in ("evt-bf-001", "evt-bf-002")
    ]
    assert noise_new_events == []
    assert any(f["type"] == "incident.created" for f in ws_frames)
    assert any(f["type"] == "incident.updated" for f in ws_frames)


def test_multi_step_kill_chain_collapses_and_deduplicates_webhooks(client: TestClient, test_db: Session):
    """Webhook fires once on crossing HIGH and once on escalating to CRITICAL — never on repeat commands."""
    t0 = datetime.now(timezone.utc) - timedelta(minutes=8)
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

    with patch("backend.app.services.ingestion_service.ws_manager.broadcast_sync", side_effect=ws_frames.append), \
         patch("backend.app.database.connection.SessionLocal", WorkerSessionLocal), \
         patch.object(WebhookDeliveryService, "dispatch_incident_async", ORIG_DISPATCH_INCIDENT_ASYNC), \
         patch("backend.app.services.webhook_service._delivery_executor.submit", side_effect=track_submit), \
         patch("backend.app.services.webhook_service.is_ssrf_safe_url", return_value=(True, None)), \
         patch("backend.app.services.webhook_service.urllib.request.urlopen", side_effect=fake_urlopen):
        svc = IngestionService(test_db)

        # Drain worker between calls on SQLite in-memory StaticPool (single shared connection)
        def drain_workers():
            while submitted_futures:
                submitted_futures.pop(0).result(timeout=10)

        # 1. SUSPICIOUS login_success -> creates incident, NO webhook
        svc.ingest_payload({
            "event_id": "evt-kc-1",
            "tenant_id": TENANT_A,
            "asset_id": "ftp-001",
            "protocol": "FTP",
            "event_type": "login_success",
            "source_ip": "203.0.113.50",
            "status": "success",
            "timestamp": t0.isoformat(),
        })
        drain_workers()
        # 2. HIGH download of q4_payroll.csv -> escalates to HIGH, FIRES webhook #1
        svc.ingest_payload({
            "event_id": "evt-kc-2",
            "tenant_id": TENANT_A,
            "asset_id": "ftp-001",
            "protocol": "FTP",
            "event_type": "file_download",
            "source_ip": "203.0.113.50",
            "status": "success",
            "timestamp": (t0 + timedelta(seconds=20)).isoformat(),
            "metadata": {"path": "/exports/q4_payroll.csv", "filename": "q4_payroll.csv"},
        })
        drain_workers()
        # 3. Repeat HIGH shell command -> updates incident, NO new webhook
        svc.ingest_payload({
            "event_id": "evt-kc-3",
            "tenant_id": TENANT_A,
            "asset_id": "ssh-001",
            "protocol": "SSH",
            "event_type": "command_execution",
            "source_ip": "203.0.113.50",
            "status": "executed",
            "timestamp": (t0 + timedelta(seconds=40)).isoformat(),
            "metadata": {"command": "uname -a"},
        })
        drain_workers()
        # 4. CRITICAL honeytoken reuse on DB -> escalates to CRITICAL, FIRES webhook #2
        svc.ingest_payload({
            "event_id": "evt-kc-4",
            "tenant_id": TENANT_A,
            "asset_id": "db-001",
            "protocol": "DATABASE",
            "event_type": "login_success",
            "source_ip": "203.0.113.50",
            "status": "success",
            "honeytoken_id": "htk-inc-active-01",
            "timestamp": (t0 + timedelta(seconds=60)).isoformat(),
        })
        drain_workers()
        # 5. Another CRITICAL command -> NO new webhook
        svc.ingest_payload({
            "event_id": "evt-kc-5",
            "tenant_id": TENANT_A,
            "asset_id": "ssh-001",
            "protocol": "SSH",
            "event_type": "command_execution",
            "source_ip": "203.0.113.50",
            "status": "executed",
            "timestamp": (t0 + timedelta(seconds=80)).isoformat(),
            "metadata": {"command": "sudo cat /etc/shadow"},
        })
        drain_workers()

    test_db.expire_all()
    incidents = test_db.query(Incident).filter(Incident.tenant_id == TENANT_A).all()
    assert len(incidents) == 1
    inc = incidents[0]
    assert inc.severity == "CRITICAL"
    assert inc.event_count == 5
    assert set(inc.assets_touched) == {"ftp-001", "ssh-001", "db-001"}
    assert "T1078" in inc.mitre_techniques
    assert "T1048" in inc.mitre_techniques
    assert len(inc.mitre_techniques) == len(set(inc.mitre_techniques))
    assert "203.0.113.50" in inc.summary
    assert "q4_payroll.csv" in inc.summary
    assert inc.highest_webhook_tier == "CRITICAL"

    # Exactly 2 webhooks fired: once at HIGH, once at CRITICAL
    assert len(captured_requests) == 2
    deliveries = (
        test_db.query(WebhookDelivery)
        .filter(WebhookDelivery.incident_id == inc.id)
        .order_by(WebhookDelivery.created_at.asc())
        .all()
    )
    assert len(deliveries) == 2
    assert [d.escalated_tier for d in deliveries] == ["HIGH", "CRITICAL"]
    assert all(d.status == "delivered" for d in deliveries)

    # Confirm valid HMAC-SHA256 signatures on both
    for req in captured_requests:
        sig = req.headers.get("X-drishti-signature") or req.headers.get("X-Drishti-Signature")
        expected = "sha256=" + hmac.new(SYNTHETIC_SIGNING_KEY.encode("utf-8"), req.data, hashlib.sha256).hexdigest()
        assert sig == expected


def test_per_tenant_threshold_and_distributed_honeytoken_and_resolved_split(client: TestClient, test_db: Session):
    t0 = datetime.now(timezone.utc) - timedelta(minutes=6)
    dispatched = []

    with patch("backend.app.services.ingestion_service.WebhookDeliveryService.dispatch_incident_async", side_effect=dispatched.append):
        svc = IngestionService(test_db)

        # Tenant B has threshold=CRITICAL -> HIGH command fires 0 webhooks
        svc.ingest_payload({
            "event_id": "evt-tb-high",
            "tenant_id": TENANT_B,
            "asset_id": "ssh-b-001",
            "protocol": "SSH",
            "event_type": "command_execution",
            "source_ip": "192.0.2.70",
            "status": "executed",
            "timestamp": t0.isoformat(),
            "metadata": {"command": "uname -a"},
        })
        assert len(dispatched) == 0

        # Tenant A distributed honeytoken reuse groups IP B into IP A's active Incident
        svc.ingest_payload({
            "event_id": "evt-dist-1",
            "tenant_id": TENANT_A,
            "asset_id": "db-001",
            "protocol": "DATABASE",
            "event_type": "login_success",
            "source_ip": "192.0.2.80",
            "status": "success",
            "honeytoken_id": "htk-inc-active-01",
            "timestamp": t0.isoformat(),
        })
        svc.ingest_payload({
            "event_id": "evt-dist-2",
            "tenant_id": TENANT_A,
            "asset_id": "db-001",
            "protocol": "DATABASE",
            "event_type": "query_execution",
            "source_ip": "192.0.2.81",
            "status": "executed",
            "honeytoken_id": "htk-inc-active-01",
            "timestamp": (t0 + timedelta(seconds=30)).isoformat(),
            "metadata": {"query": "SELECT * FROM payroll_2026"},
        })

    incs_a = test_db.query(Incident).filter(Incident.tenant_id == TENANT_A).all()
    assert len(incs_a) == 1
    assert incs_a[0].event_count == 2

    # Resolving the incident causes a subsequent event from the same IP to open a NEW incident
    client.patch(
        f"/api/v1/incidents/{incs_a[0].id}",
        headers={"X-Tenant-ID": TENANT_A},
        json={"status": "resolved"},
    )
    with patch("backend.app.services.ingestion_service.WebhookDeliveryService.dispatch_incident_async"):
        IngestionService(test_db).ingest_payload({
            "event_id": "evt-dist-3",
            "tenant_id": TENANT_A,
            "asset_id": "ssh-001",
            "protocol": "SSH",
            "event_type": "command_execution",
            "source_ip": "192.0.2.80",
            "status": "executed",
            "timestamp": (t0 + timedelta(seconds=90)).isoformat(),
            "metadata": {"command": "id"},
        })
    assert test_db.query(Incident).filter(Incident.tenant_id == TENANT_A).count() == 2
