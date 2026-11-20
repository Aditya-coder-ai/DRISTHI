"""Comprehensive verification test suite for Person 3's Event Pipeline Integration.

Tests cover:
1. Successful event consumption.
2. Events from all supported honeypot sources (SSH, FTP, HTTP, Database).
3. Honeytoken and canary triggered events.
4. Correct event metadata and raw payload preservation.
5. Tenant ID preservation.
6. Strict cross-tenant isolation.
7. Duplicate event suppression.
8. Malformed event handling and dead-lettering without crash.
9. Backend disconnection recovery via database replay.
10. Subscriber listener dispatch and tenant filtering.
11. Batch processing and result accounting.
12. Graceful shutdown and flush lifecycle.
13. End-to-end integration from IngestionService to ThreatEventConsumer.
"""

from datetime import datetime, timezone, timedelta
import uuid
import pytest
from fastapi.testclient import TestClient

from backend.app.threat_intelligence.consumer import ThreatEventConsumer
from backend.app.threat_intelligence.normalizer import IntelligenceEventNormalizer
from backend.app.threat_intelligence.pipeline import EventPipelineManager
from backend.app.threat_intelligence.schemas import (
    EventProcessingStatus,
    IntelligenceEvent,
    ThreatEventCategory,
)
from backend.app.models.event import AttackEvent


@pytest.fixture(autouse=True)
def reset_pipeline():
    """Ensure clean pipeline and consumer state before each test."""
    manager = EventPipelineManager.get_instance()
    manager.flush()
    manager.consumer.unsubscribe_all()
    manager.start()
    yield
    manager.flush()
    manager.consumer.unsubscribe_all()


# ==============================================================================
# 1. Successful Event Consumption
# ==============================================================================

def test_successful_event_consumption():
    consumer = ThreatEventConsumer()
    normalizer = IntelligenceEventNormalizer()

    raw_event = {
        "event_id": str(uuid.uuid4()),
        "tenant_id": "tenant-apex-001",
        "asset_id": "ssh-001",
        "event_type": "login_failed",
        "source_ip": "198.51.100.42",
        "source_port": 54321,
        "username": "root",
        "protocol": "SSH",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "status": "failed",
        "metadata": {"reason": "invalid password"},
    }

    norm_event = normalizer.normalize(raw_event)
    assert norm_event is not None
    assert norm_event.event_id == raw_event["event_id"]
    assert norm_event.tenant_id == "tenant-apex-001"
    assert norm_event.source_service == "ssh"

    status = consumer.consume_event(norm_event)
    assert status == EventProcessingStatus.PROCESSED

    events = consumer.get_tenant_events("tenant-apex-001")
    assert len(events) == 1
    assert events[0].event_id == raw_event["event_id"]
    assert events[0].source_ip == "198.51.100.42"


# ==============================================================================
# 2. All Supported Honeypot Sources
# ==============================================================================

def test_all_supported_honeypot_sources():
    normalizer = IntelligenceEventNormalizer()

    # SSH Honeypot
    ssh_raw = {
        "event_id": "evt-ssh-01",
        "asset_id": "ssh-001",
        "protocol": "SSH",
        "event_type": "command_execution",
        "source_ip": "198.51.100.1",
        "status": "executed",
        "metadata": {"command": "cat /etc/passwd"},
    }
    ssh_evt = normalizer.normalize(ssh_raw)
    assert ssh_evt.source_service == "ssh"
    assert ssh_evt.event_category == ThreatEventCategory.COMMAND_EXECUTION
    assert ssh_evt.activity.get("command") == "cat /etc/passwd"

    # FTP Honeypot
    ftp_raw = {
        "event_id": "evt-ftp-01",
        "asset_id": "ftp-001",
        "protocol": "FTP",
        "event_type": "file_download",
        "source_ip": "198.51.100.2",
        "status": "success",
        "metadata": {"filename": "payroll_2026.csv"},
    }
    ftp_evt = normalizer.normalize(ftp_raw)
    assert ftp_evt.source_service == "ftp"
    assert ftp_evt.event_category == ThreatEventCategory.FILE_TRANSFER
    assert ftp_evt.activity.get("filename") == "payroll_2026.csv"

    # HTTP / Web Portal Honeypot
    web_raw = {
        "event_id": "evt-web-01",
        "asset_id": "web-001",
        "protocol": "HTTP",
        "event_type": "suspicious_request",
        "source_ip": "198.51.100.3",
        "status": "detected",
        "metadata": {"path": "/.env", "method": "GET"},
    }
    web_evt = normalizer.normalize(web_raw)
    assert web_evt.source_service == "web"
    assert web_evt.event_category == ThreatEventCategory.RECONNAISSANCE_PROBE
    assert web_evt.activity.get("path") == "/.env"

    # Database Honeypot (PostgreSQL / MySQL)
    db_raw = {
        "event_id": "evt-db-01",
        "asset_id": "db-001",
        "protocol": "DATABASE",
        "event_type": "query_execution",
        "source_ip": "198.51.100.4",
        "status": "executed",
        "metadata": {"query": "SELECT * FROM executive_salaries;"},
    }
    db_evt = normalizer.normalize(db_raw)
    assert db_evt.source_service == "database"
    assert db_evt.event_category == ThreatEventCategory.DATABASE_QUERY
    assert db_evt.activity.get("query") == "SELECT * FROM executive_salaries;"


# ==============================================================================
# 3. Honeytoken & Canary Triggered Events
# ==============================================================================

def test_honeytoken_and_canary_events():
    normalizer = IntelligenceEventNormalizer()
    consumer = ThreatEventConsumer()

    honeytoken_event = {
        "event_id": "evt-token-999",
        "tenant_id": "tenant-apex-001",
        "asset_id": "ssh-001",
        "event_type": "honeytoken_trigger",
        "source_ip": "203.0.113.50",
        "protocol": "SSH",
        "status": "detected",
        "honeytoken_id": "ht-aws-key-01",
        "trigger_type": "credential_reuse",
        "severity": "critical",
        "metadata": {
            "canary_triggered": True,
            "credential_reuse": True,
            "token_name": "Deploy AWS Key",
        },
    }

    evt = normalizer.normalize(honeytoken_event)
    assert evt is not None
    assert evt.event_category == ThreatEventCategory.HONEYTOKEN_ACTIVATION
    assert evt.honeytoken_id == "ht-aws-key-01"
    assert evt.trigger_type == "credential_reuse"
    assert evt.severity == "critical"

    status = consumer.consume_event(evt)
    assert status == EventProcessingStatus.PROCESSED


# ==============================================================================
# 4. Event Metadata & Raw Payload Preservation
# ==============================================================================

def test_metadata_and_raw_payload_preservation():
    normalizer = IntelligenceEventNormalizer()

    arbitrary_payload = {
        "event_id": "evt-preserve-01",
        "tenant_id": "tenant-apex-001",
        "asset_id": "web-001",
        "event_type": "login_attempt",
        "source_ip": "192.0.2.1",
        "protocol": "HTTP",
        "status": "attempt",
        "custom_waf_rule_id": 9942,
        "forensic_signature": "SHA256:abc123xyz",
        "metadata": {
            "user_agent": "Mozilla/5.0 TestScanner/1.0",
            "tls_cipher": "TLS_AES_256_GCM_SHA384",
            "threat_actor_tags": ["APT29_SIM", "RECON"],
        },
    }

    evt = normalizer.normalize(arbitrary_payload)
    assert evt is not None
    # 1. Custom unknown fields are retained in raw_payload
    assert evt.raw_payload.get("custom_waf_rule_id") == 9942
    assert evt.raw_payload.get("forensic_signature") == "SHA256:abc123xyz"
    # 2. Metadata dictionary is retained
    assert evt.metadata.get("user_agent") == "Mozilla/5.0 TestScanner/1.0"
    assert evt.metadata.get("tls_cipher") == "TLS_AES_256_GCM_SHA384"
    assert "APT29_SIM" in evt.metadata.get("threat_actor_tags")


# ==============================================================================
# 5. Tenant ID Preservation
# ==============================================================================

def test_tenant_id_preservation():
    normalizer = IntelligenceEventNormalizer()
    consumer = ThreatEventConsumer()

    custom_tenant = "tenant-enterprise-omega-99"
    payload = {
        "event_id": "evt-tenant-preserve-01",
        "tenant_id": custom_tenant,
        "asset_id": "db-001",
        "event_type": "query_execution",
        "source_ip": "10.0.0.5",
        "protocol": "DATABASE",
        "status": "executed",
    }

    evt = normalizer.normalize(payload)
    assert evt.tenant_id == custom_tenant

    consumer.consume_event(evt)
    events = consumer.get_tenant_events(custom_tenant)
    assert len(events) == 1
    assert events[0].tenant_id == custom_tenant


# ==============================================================================
# 6. Cross-Tenant Isolation
# ==============================================================================

def test_cross_tenant_isolation():
    consumer = ThreatEventConsumer()
    normalizer = IntelligenceEventNormalizer()

    tenant_a = "tenant-alpha"
    tenant_b = "tenant-bravo"

    event_a1 = normalizer.normalize({
        "event_id": "evt-a1",
        "tenant_id": tenant_a,
        "asset_id": "ssh-001",
        "event_type": "command_execution",
        "source_ip": "10.1.1.1",
        "protocol": "SSH",
        "status": "executed",
    })

    event_a2 = normalizer.normalize({
        "event_id": "evt-a2",
        "tenant_id": tenant_a,
        "asset_id": "ssh-001",
        "event_type": "command_execution",
        "source_ip": "10.1.1.1",
        "protocol": "SSH",
        "status": "executed",
    })

    event_b1 = normalizer.normalize({
        "event_id": "evt-b1",
        "tenant_id": tenant_b,
        "asset_id": "ftp-001",
        "event_type": "file_access",
        "source_ip": "10.2.2.2",
        "protocol": "FTP",
        "status": "attempt",
    })

    consumer.consume_event(event_a1)
    consumer.consume_event(event_a2)
    consumer.consume_event(event_b1)

    # Tenant Alpha should see 2 events, zero from Tenant Bravo
    events_a = consumer.get_tenant_events(tenant_a)
    assert len(events_a) == 2
    assert all(e.tenant_id == tenant_a for e in events_a)
    assert all(e.event_id in ("evt-a1", "evt-a2") for e in events_a)

    # Tenant Bravo should see 1 event, zero from Tenant Alpha
    events_b = consumer.get_tenant_events(tenant_b)
    assert len(events_b) == 1
    assert events_b[0].tenant_id == tenant_b
    assert events_b[0].event_id == "evt-b1"

    # Non-existent tenant gets empty list
    events_c = consumer.get_tenant_events("tenant-charlie")
    assert events_c == []


# ==============================================================================
# 7. Duplicate Event Handling
# ==============================================================================

def test_duplicate_event_handling():
    consumer = ThreatEventConsumer()
    normalizer = IntelligenceEventNormalizer()

    shared_id = "evt-duplicate-test-01"
    raw_payload = {
        "event_id": shared_id,
        "tenant_id": "tenant-apex-001",
        "asset_id": "web-001",
        "event_type": "login_attempt",
        "source_ip": "198.51.100.99",
        "protocol": "HTTP",
        "status": "failed",
    }

    evt = normalizer.normalize(raw_payload)

    # First consumption succeeds
    status1 = consumer.consume_event(evt)
    assert status1 == EventProcessingStatus.PROCESSED

    # Second consumption of identical event_id is recognized as duplicate
    status2 = consumer.consume_event(evt)
    assert status2 == EventProcessingStatus.DUPLICATE

    # Third consumption is also skipped
    status3 = consumer.consume_event(evt)
    assert status3 == EventProcessingStatus.DUPLICATE

    # Queue must only contain exactly 1 event
    events = consumer.get_tenant_events("tenant-apex-001")
    assert len(events) == 1

    stats = consumer.get_health_stats()
    assert stats.total_consumed == 1
    assert stats.total_duplicates_skipped == 2


# ==============================================================================
# 8. Malformed Event Handling
# ==============================================================================

def test_malformed_event_handling():
    manager = EventPipelineManager.get_instance()
    manager.flush()

    # 1. Null payload
    res1 = manager.ingest_raw_event(None)
    assert res1 == EventProcessingStatus.FAILED

    # 2. Completely invalid type
    res2 = manager.ingest_raw_event(12345)
    assert res2 == EventProcessingStatus.FAILED

    # 3. Dead letter count incremented without process crash
    assert manager.consumer.get_dead_letter_count() >= 2
    stats = manager.get_health_stats()
    assert stats.total_errors >= 2


# ==============================================================================
# 9. Backend Disconnection & Recovery Replay
# ==============================================================================

def test_backend_disconnection_and_recovery_replay(test_db):
    manager = EventPipelineManager.get_instance()
    manager.flush()

    tenant_id = "tenant-recovery-test"
    base_time = datetime.now(timezone.utc) - timedelta(minutes=10)

    # Seed 3 historical events in the DB (simulating stored events during offline period)
    for i in range(3):
        evt = AttackEvent(
            event_id=f"evt-rec-{i}",
            tenant_id=tenant_id,
            source_ip="198.51.100.77",
            source_service="ssh",
            asset_id="ssh-001",
            event_type="command_execution",
            severity="medium",
            status="executed",
            timestamp=base_time + timedelta(minutes=i),
            activity={"command": f"echo test-{i}"},
            metadata_={"index": i},
        )
        test_db.add(evt)
    test_db.commit()

    # Replay stored events from DB
    replay_result = manager.replay_from_database(test_db, tenant_id=tenant_id)
    assert replay_result.total_processed == 3
    assert replay_result.duplicates_skipped == 0
    assert replay_result.failed_count == 0

    recovered_events = manager.consumer.get_tenant_events(tenant_id)
    assert len(recovered_events) == 3
    assert [e.event_id for e in recovered_events] == ["evt-rec-0", "evt-rec-1", "evt-rec-2"]

    # Re-running replay should detect all as duplicates (idempotent recovery)
    replay_again = manager.replay_from_database(test_db, tenant_id=tenant_id)
    assert replay_again.duplicates_skipped == 3
    assert replay_again.total_processed == 0


# ==============================================================================
# 10. Subscriber Listener Dispatch & Filtering
# ==============================================================================

def test_subscriber_listener_dispatch():
    consumer = ThreatEventConsumer()
    normalizer = IntelligenceEventNormalizer()

    received_all = []
    received_tenant_a = []

    def on_any_event(evt: IntelligenceEvent):
        received_all.append(evt.event_id)

    def on_tenant_a_event(evt: IntelligenceEvent):
        received_tenant_a.append(evt.event_id)

    def crashing_listener(evt: IntelligenceEvent):
        raise RuntimeError("Simulated subscriber failure")

    consumer.subscribe(on_any_event)
    consumer.subscribe(on_tenant_a_event, tenant_id="tenant-filter-a")
    consumer.subscribe(crashing_listener)  # Must not crash consumer

    evt1 = normalizer.normalize({
        "event_id": "evt-filter-1",
        "tenant_id": "tenant-filter-a",
        "asset_id": "ssh-001",
        "event_type": "login_attempt",
        "source_ip": "1.1.1.1",
        "protocol": "SSH",
        "status": "failed",
    })

    evt2 = normalizer.normalize({
        "event_id": "evt-filter-2",
        "tenant_id": "tenant-filter-b",
        "asset_id": "ftp-001",
        "event_type": "login_attempt",
        "source_ip": "2.2.2.2",
        "protocol": "FTP",
        "status": "failed",
    })

    consumer.consume_event(evt1)
    consumer.consume_event(evt2)

    assert received_all == ["evt-filter-1", "evt-filter-2"]
    assert received_tenant_a == ["evt-filter-1"]


# ==============================================================================
# 11. Batch Processing Accounting
# ==============================================================================

def test_batch_processing_accounting():
    manager = EventPipelineManager.get_instance()
    manager.flush()

    batch = [
        {
            "event_id": "evt-batch-1",
            "tenant_id": "tenant-batch-001",
            "asset_id": "ssh-001",
            "event_type": "command_execution",
            "source_ip": "10.0.0.1",
            "protocol": "SSH",
            "status": "executed",
        },
        {
            "event_id": "evt-batch-2",
            "tenant_id": "tenant-batch-001",
            "asset_id": "ssh-001",
            "event_type": "command_execution",
            "source_ip": "10.0.0.1",
            "protocol": "SSH",
            "status": "executed",
        },
        # Duplicate of batch-1
        {
            "event_id": "evt-batch-1",
            "tenant_id": "tenant-batch-001",
            "asset_id": "ssh-001",
            "event_type": "command_execution",
            "source_ip": "10.0.0.1",
            "protocol": "SSH",
            "status": "executed",
        },
        # Malformed item
        None,
    ]

    res = manager.ingest_raw_batch(batch)
    assert res.total_received == 4
    assert res.total_processed == 2
    assert res.duplicates_skipped == 1
    assert res.failed_count == 1
    assert len(res.processed_event_ids) == 2


# ==============================================================================
# 12. Graceful Shutdown & Flush
# ==============================================================================

def test_graceful_shutdown_and_flush():
    consumer = ThreatEventConsumer()
    normalizer = IntelligenceEventNormalizer()

    evt = normalizer.normalize({
        "event_id": "evt-stop-1",
        "tenant_id": "tenant-stop",
        "asset_id": "ssh-001",
        "event_type": "command_execution",
        "source_ip": "10.0.0.1",
        "protocol": "SSH",
        "status": "executed",
    })

    assert consumer.consume_event(evt) == EventProcessingStatus.PROCESSED
    assert len(consumer.get_tenant_events("tenant-stop")) == 1

    # Stop consumer
    consumer.stop()
    assert consumer.consume_event(evt) == EventProcessingStatus.FAILED
    assert consumer.get_health_stats().status == "stopped"

    # Start consumer again
    consumer.start()
    assert consumer.get_health_stats().status == "healthy"

    # Flush
    consumer.flush()
    assert len(consumer.get_tenant_events("tenant-stop")) == 0
    assert consumer.get_health_stats().total_consumed == 0


# ==============================================================================
# 13. End-to-End IngestionService to ThreatEventConsumer
# ==============================================================================

def test_e2e_ingestion_service_to_threat_consumer(client: TestClient):
    pipeline = EventPipelineManager.get_instance()
    pipeline.flush()

    captured_events = []
    pipeline.consumer.subscribe(lambda evt: captured_events.append(evt))

    payload = [
        {
            "event_id": "evt-e2e-live-01",
            "asset_id": "ssh-001",
            "event_type": "command_execution",
            "source_ip": "198.51.100.88",
            "source_port": 51234,
            "username": "fin_admin",
            "protocol": "SSH",
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "status": "executed",
            "tenant_id": "tenant-apex-001",
            "metadata": {
                "command": "cat /etc/shadow",
                "session_id": "sess-live-e2e",
            },
        }
    ]

    response = client.post("/api/events", json=payload)
    assert response.status_code == 201
    resp_data = response.json()
    assert resp_data["status"] == "success"
    assert resp_data["persisted"] == 1

    # Verify event was captured live by Person 3's consumer
    buffered = pipeline.consumer.get_tenant_events("tenant-apex-001")
    assert len(buffered) == 1
    assert buffered[0].event_id == "evt-e2e-live-01"
    assert buffered[0].source_ip == "198.51.100.88"
    assert buffered[0].activity.get("command") == "cat /etc/shadow"
    assert buffered[0].event_category == ThreatEventCategory.COMMAND_EXECUTION

    # Verify subscriber was notified
    assert len(captured_events) == 1
    assert captured_events[0].event_id == "evt-e2e-live-01"

