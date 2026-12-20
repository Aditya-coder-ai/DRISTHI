"""End-to-End Ingestion Verification for Web Portal, Database, and Cross-Service Decoys.

Uses Person 1's real protocol adapters (WebEventAdapter, DatabaseEventAdapter, EventNormalizer)
and forwards normalized SecurityEvent payloads through the FastAPI ingestion route with API-key auth.
"""

import pytest

from backend.app.core.config import settings
from backend.app.models.attacker import AttackerProfile
from backend.app.models.event import AttackEvent
from backend.app.models.mitre import MitreMapping
from backend.app.models.session import AttackerSession
from collector.normalizer import EventNormalizer
from services.database.db_event_adapter import DatabaseEventAdapter
from services.web.web_event_adapter import WebEventAdapter
from shared.event_schema import ProtocolType


SYNTHETIC_SERVICE_KEY = "test-key-000"


def _auth_headers() -> dict:
    return {"X-API-Key": SYNTHETIC_SERVICE_KEY}


def _to_payload(security_event, event_id: str) -> dict:
    data = security_event.model_dump()
    data["event_id"] = event_id
    return data


def test_web_portal_decoy_e2e_redaction_mitre_and_dashboard(client, test_db, monkeypatch):
    """Web decoy login + bait config trigger persist redacted telemetry with MITRE mappings."""
    monkeypatch.setattr(settings, "BACKEND_API_KEY", SYNTHETIC_SERVICE_KEY)
    synthetic_password = "test-pass-000"

    login_evt = WebEventAdapter.normalize(
        {
            "eventid": "web.login.failed",
            "src_ip": "203.0.113.51",
            "src_port": 54010,
            "username": "portal_admin",
            "password": synthetic_password,
            "repeated_attempts": 4,
            "method": "POST",
            "path": "/login",
            "timestamp": "2026-12-19T12:00:00Z",
        },
        asset_id="web-001",
    )
    probe_evt = WebEventAdapter.normalize(
        {
            "eventid": "web.bait.trigger",
            "src_ip": "203.0.113.51",
            "src_port": 54012,
            "username": "portal_admin",
            "bait_file": "database_config.json",
            "bait_credential_targeted": "database_root",
            "path": "/configuration/view/database_config.json",
            "timestamp": "2026-12-19T12:01:00Z",
        },
        asset_id="web-001",
    )
    assert login_evt is not None and probe_evt is not None

    batch = [
        _to_payload(login_evt, "evt-e2e-web-001"),
        _to_payload(probe_evt, "evt-e2e-web-002"),
    ]

    # Unauthorized request must fail closed when BACKEND_API_KEY is configured
    unauth = client.post("/api/events", json=batch)
    assert unauth.status_code == 401

    resp = client.post("/api/events", json=batch, headers=_auth_headers())
    assert resp.status_code == 201
    assert resp.json()["persisted"] == 2

    # Check API listing and strict password redaction
    list_resp = client.get("/api/events?service=web", headers=_auth_headers())
    assert list_resp.status_code == 200
    items = list_resp.json()["items"]
    assert len(items) == 2
    assert synthetic_password not in list_resp.text
    failed_row = next(item for item in items if item["event_id"] == "evt-e2e-web-001")
    assert failed_row["metadata"]["password_length"] == len(synthetic_password)

    # Check attacker profile, session, and MITRE mappings
    profile = test_db.query(AttackerProfile).filter(AttackerProfile.source_ip == "203.0.113.51").one()
    assert profile.total_events == 2
    assert "web" in profile.services_targeted
    session = test_db.query(AttackerSession).filter(AttackerSession.source_ip == "203.0.113.51").one()
    assert session.event_count == 2
    mappings = test_db.query(MitreMapping).filter(MitreMapping.event_id.in_(["evt-e2e-web-001", "evt-e2e-web-002"])).all()
    assert len(mappings) >= 1

    # Check dashboard stats & recent_events
    stats = client.get("/api/dashboard/stats", headers=_auth_headers()).json()
    assert stats["total_events"] == 2
    assert stats["unique_attackers"] == 1
    assert any(s["service"] == "web" and s["count"] == 2 for s in stats["top_targeted_services"])
    assert len(stats["recent_events"]) == 2
    assert synthetic_password not in str(stats["recent_events"])


def test_database_decoy_postgres_and_mysql_e2e(client, test_db, monkeypatch):
    """PostgreSQL and MySQL decoy events ingest, classify, group, and update service analytics."""
    monkeypatch.setattr(settings, "BACKEND_API_KEY", SYNTHETIC_SERVICE_KEY)
    synthetic_db_pw = "test-db-000"

    pg_fail = DatabaseEventAdapter.normalize(
        {
            "eventid": "db.login.failed",
            "src_ip": "203.0.113.61",
            "src_port": 54321,
            "username": "db_probe",
            "password": synthetic_db_pw,
            "database": "corporate_finance",
            "sub_protocol": "PostgreSQL",
            "timestamp": "2026-12-19T12:10:00Z",
        },
        asset_id="db-001",
    )
    mysql_enum = DatabaseEventAdapter.normalize(
        {
            "eventid": "db.query.enumeration",
            "src_ip": "203.0.113.61",
            "src_port": 54322,
            "username": "database_root",
            "query": "SHOW TABLES;",
            "sub_protocol": "MySQL",
            "timestamp": "2026-12-19T12:11:00Z",
        },
        asset_id="db-001",
    )
    pg_dump = DatabaseEventAdapter.normalize(
        {
            "eventid": "db.query.execution",
            "src_ip": "203.0.113.61",
            "src_port": 54323,
            "username": "database_root",
            "query": "SELECT * FROM executive_compensation;",
            "database": "corporate_finance",
            "sub_protocol": "PostgreSQL",
            "timestamp": "2026-12-19T12:12:00Z",
        },
        asset_id="db-001",
    )
    assert pg_fail and mysql_enum and pg_dump

    batch = [
        _to_payload(pg_fail, "evt-e2e-db-001"),
        _to_payload(mysql_enum, "evt-e2e-db-002"),
        _to_payload(pg_dump, "evt-e2e-db-003"),
    ]
    resp = client.post("/api/events", json=batch, headers=_auth_headers())
    assert resp.status_code == 201
    assert resp.json()["persisted"] == 3

    persisted = test_db.query(AttackEvent).filter(AttackEvent.source_ip == "203.0.113.61").all()
    assert len(persisted) == 3
    assert all(e.source_service == "database" for e in persisted)
    assert all(synthetic_db_pw not in str(e.metadata_) for e in persisted)

    mitre_rows = test_db.query(MitreMapping).filter(
        MitreMapping.event_id.in_(["evt-e2e-db-001", "evt-e2e-db-002", "evt-e2e-db-003"])
    ).all()
    assert len(mitre_rows) >= 1

    session = test_db.query(AttackerSession).filter(AttackerSession.source_ip == "203.0.113.61").one()
    assert session.event_count == 3
    assert session.services_accessed == ["database"]

    svcs = client.get("/api/dashboard/services", headers=_auth_headers()).json()["services"]
    db_entry = next(s for s in svcs if s["service"] == "database")
    assert db_entry["total_events"] == 3


def test_cross_service_attacker_correlation_and_dedup_e2e(client, test_db, monkeypatch):
    """Single attacker IP across SSH, FTP, Web, and Database correlates cleanly and deduplicates replays."""
    monkeypatch.setattr(settings, "BACKEND_API_KEY", SYNTHETIC_SERVICE_KEY)
    attacker_ip = "203.0.113.42"

    ssh_evt = EventNormalizer.normalize(
        {
            "eventid": "cowrie.command.input",
            "src_ip": attacker_ip,
            "src_port": 40001,
            "input": "cat /home/finance_admin/.bash_history",
            "timestamp": "2026-12-19T12:20:00Z",
        },
        protocol=ProtocolType.SSH.value,
        asset_id="ssh-001",
    )
    ftp_evt = EventNormalizer.normalize(
        {
            "eventid": "ftp.file.download",
            "src_ip": attacker_ip,
            "src_port": 40002,
            "username": "backup_user",
            "file_path": "/backups/finance/customer_database.sql",
            "bytes_transferred": 4096,
            "timestamp": "2026-12-19T12:21:00Z",
        },
        protocol=ProtocolType.FTP.value,
        asset_id="ftp-001",
    )
    web_evt = WebEventAdapter.normalize(
        {
            "eventid": "web.login.success",
            "src_ip": attacker_ip,
            "src_port": 40003,
            "username": "finance_admin",
            "method": "POST",
            "path": "/login",
            "timestamp": "2026-12-19T12:22:00Z",
        },
        asset_id="web-001",
    )
    db_evt = DatabaseEventAdapter.normalize(
        {
            "eventid": "db.login.success",
            "src_ip": attacker_ip,
            "src_port": 40004,
            "username": "database_root",
            "database": "corporate_finance",
            "sub_protocol": "PostgreSQL",
            "timestamp": "2026-12-19T12:23:00Z",
        },
        asset_id="db-001",
    )
    assert ssh_evt and ftp_evt and web_evt and db_evt

    batch = [
        _to_payload(ssh_evt, "evt-e2e-xsvc-ssh"),
        _to_payload(ftp_evt, "evt-e2e-xsvc-ftp"),
        _to_payload(web_evt, "evt-e2e-xsvc-web"),
        _to_payload(db_evt, "evt-e2e-xsvc-db"),
    ]

    first = client.post("/api/events", json=batch, headers=_auth_headers())
    assert first.status_code == 201
    assert first.json()["persisted"] == 4
    assert first.json()["duplicates_skipped"] == 0

    # Replay exact same events -> zero double-counting
    replay = client.post("/api/events", json=batch, headers=_auth_headers())
    assert replay.status_code == 201
    assert replay.json()["persisted"] == 0
    assert replay.json()["duplicates_skipped"] == 4

    profile = test_db.query(AttackerProfile).filter(AttackerProfile.source_ip == attacker_ip).one()
    assert profile.total_events == 4
    assert set(profile.services_targeted) == {"ssh", "ftp", "web", "database"}

    stats = client.get("/api/dashboard/stats", headers=_auth_headers()).json()
    assert stats["total_events"] == 4
    assert stats["unique_attackers"] == 1
    assert {s["service"] for s in stats["top_targeted_services"]} == {"ssh", "ftp", "web", "database"}
