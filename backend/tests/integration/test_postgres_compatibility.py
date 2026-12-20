"""PostgreSQL-focused compatibility, JSONB, UTC timestamp, and analytics tests."""

from datetime import datetime, timedelta, timezone
import os
from pathlib import Path

from alembic import command
from alembic.config import Config
import pytest
from sqlalchemy import create_engine, inspect
from sqlalchemy.dialects import postgresql
from sqlalchemy.schema import CreateTable

from backend.app.database.base import Base
import backend.app.models  # ensure all models registered
from backend.app.models.event import AttackEvent
from backend.app.models.session import AttackerSession


def test_postgresql_ddl_compiles_with_jsonb_and_timestamptz():
    """Verify every registered ORM model compiles valid PostgreSQL DDL."""
    pg_dialect = postgresql.dialect()
    compiled_statements = {}
    for table in Base.metadata.sorted_tables:
        ddl = str(CreateTable(table).compile(dialect=pg_dialect))
        assert f"CREATE TABLE {table.name}" in ddl
        compiled_statements[table.name] = ddl

    events_ddl = compiled_statements["attack_events"]
    assert "JSONB" in events_ddl
    assert "TIMESTAMP WITH TIME ZONE" in events_ddl


def test_json_payload_persistence_and_querying(test_db, client):
    """Verify nested JSON/JSONB fields persist cleanly and support attribute queries."""
    now = datetime.now(timezone.utc)
    payload = {
        "event_id": "evt-pg-json-001",
        "asset_id": "web-001",
        "event_type": "bait_credential_trigger",
        "source_ip": "203.0.113.10",
        "protocol": "HTTP",
        "timestamp": now.isoformat(),
        "status": "detected",
        "metadata": {
            "path": "/configuration/view/database_config.json",
            "bait_file": "database_config.json",
            "nested": {"stage": "recon", "score": 88},
        },
    }
    resp = client.post("/api/events", json=[payload])
    assert resp.status_code == 201
    assert resp.json()["persisted"] == 1

    match = (
        test_db.query(AttackEvent)
        .filter(AttackEvent.metadata_["path"].as_string() == "/configuration/view/database_config.json")
        .first()
    )
    assert match is not None
    assert match.metadata_["nested"]["stage"] == "recon"
    assert match.metadata_["nested"]["score"] == 88


def test_utc_timestamp_storage_and_range_filtering(test_db, client):
    """Verify UTC timestamps persist accurately and filter cleanly across time bounds."""
    base = datetime.now(timezone.utc).replace(microsecond=0)
    older = base - timedelta(hours=10)
    recent = base - timedelta(minutes=15)

    events = [
        {
            "event_id": "evt-pg-ts-old",
            "asset_id": "ssh-001",
            "event_type": "login_attempt",
            "source_ip": "203.0.113.11",
            "protocol": "SSH",
            "timestamp": older.isoformat(),
            "status": "failed",
        },
        {
            "event_id": "evt-pg-ts-new",
            "asset_id": "ssh-001",
            "event_type": "command_execution",
            "source_ip": "203.0.113.11",
            "protocol": "SSH",
            "timestamp": recent.isoformat(),
            "status": "executed",
            "metadata": {"command": "uname -a"},
        },
    ]
    resp = client.post("/api/events", json=events)
    assert resp.status_code == 201
    assert resp.json()["persisted"] == 2

    window_start = base - timedelta(hours=1)
    rows = (
        test_db.query(AttackEvent)
        .filter(AttackEvent.timestamp >= window_start, AttackEvent.timestamp <= base + timedelta(minutes=1))
        .all()
    )
    assert [r.event_id for r in rows] == ["evt-pg-ts-new"]

    stored_ts = rows[0].timestamp
    if stored_ts.tzinfo is not None:
        assert stored_ts.utcoffset() == timedelta(0)


def test_deduplication_and_session_lifecycle(test_db, client):
    """Verify duplicate replay skipping and session event aggregation persistence."""
    now = datetime.now(timezone.utc)
    evt1 = {
        "event_id": "evt-pg-dedup-1",
        "asset_id": "ssh-001",
        "event_type": "login_attempt",
        "source_ip": "203.0.113.20",
        "protocol": "SSH",
        "timestamp": now.isoformat(),
        "status": "failed",
    }
    evt2 = {
        "event_id": "evt-pg-dedup-2",
        "asset_id": "db-001",
        "event_type": "database_enumeration",
        "source_ip": "203.0.113.20",
        "protocol": "DATABASE",
        "timestamp": (now + timedelta(seconds=30)).isoformat(),
        "status": "detected",
        "metadata": {"query": "SHOW TABLES;"},
    }

    r1 = client.post("/api/events", json=[evt1, evt2])
    assert r1.status_code == 201
    assert r1.json()["persisted"] == 2
    assert r1.json()["duplicates_skipped"] == 0

    r2 = client.post("/api/events", json=[evt1, evt2])
    assert r2.status_code == 201
    assert r2.json()["persisted"] == 0
    assert r2.json()["duplicates_skipped"] == 2

    sessions = test_db.query(AttackerSession).filter(AttackerSession.source_ip == "203.0.113.20").all()
    assert len(sessions) == 1
    assert sessions[0].event_count == 2
    assert set(sessions[0].services_accessed) == {"ssh", "database"}


def test_dashboard_aggregations_empty_and_populated(client):
    """Verify stats, timeline, services, and recent_events work on empty and populated DBs."""
    empty_stats = client.get("/api/dashboard/stats")
    assert empty_stats.status_code == 200
    body = empty_stats.json()
    assert body["total_events"] == 0
    assert body["unique_attackers"] == 0
    assert body["active_sessions"] == 0
    assert body["canary_triggers"] == 0
    assert body["recent_events"] == []

    empty_tl = client.get("/api/dashboard/timeline?hours=24")
    assert empty_tl.status_code == 200
    assert empty_tl.json()["buckets"] == []

    empty_svcs = client.get("/api/dashboard/services")
    assert empty_svcs.status_code == 200
    assert empty_svcs.json()["services"] == []

    now = datetime.now(timezone.utc)
    ingest = client.post(
        "/api/events",
        json=[
            {
                "event_id": "evt-pg-dash-1",
                "asset_id": "web-001",
                "event_type": "suspicious_request",
                "source_ip": "203.0.113.30",
                "protocol": "HTTP",
                "timestamp": now.isoformat(),
                "status": "detected",
                "metadata": {"path": "/.env"},
            },
            {
                "event_id": "evt-pg-dash-2",
                "asset_id": "db-001",
                "event_type": "canary_triggered",
                "source_ip": "203.0.113.30",
                "protocol": "DATABASE",
                "timestamp": (now + timedelta(seconds=10)).isoformat(),
                "status": "detected",
                "metadata": {"canary_triggered": True},
            },
        ],
    )
    assert ingest.status_code == 201

    stats = client.get("/api/dashboard/stats").json()
    assert stats["total_events"] == 2
    assert stats["unique_attackers"] == 1
    assert stats["canary_triggers"] == 1
    assert len(stats["recent_events"]) == 2

    timeline = client.get("/api/dashboard/timeline?hours=24").json()
    assert len(timeline["buckets"]) >= 1

    services = client.get("/api/dashboard/services").json()["services"]
    assert {s["service"] for s in services} == {"web", "database"}


@pytest.mark.skipif(
    not (os.environ.get("TEST_DATABASE_URL") or "").startswith(("postgresql", "postgres://")),
    reason="Requires live PostgreSQL TEST_DATABASE_URL",
)
def test_postgres_alembic_full_roundtrip_on_isolated_schema(monkeypatch):
    """Verify Alembic upgrade head -> downgrade base -> upgrade head against live PostgreSQL."""
    base_url = os.environ["TEST_DATABASE_URL"]
    engine = create_engine(base_url, pool_pre_ping=True)
    # Use a fresh disposable schema so main test_db tables are untouched.
    schema_name = "drishti_alembic_roundtrip_ci"
    with engine.begin() as conn:
        conn.exec_driver_sql(f'DROP SCHEMA IF EXISTS "{schema_name}" CASCADE')
        conn.exec_driver_sql(f'CREATE SCHEMA "{schema_name}"')

    sep = "&" if "?" in base_url else "?"
    scoped_url = f"{base_url}{sep}options=-csearch_path%3D{schema_name}"

    backend_dir = Path(__file__).resolve().parent.parent.parent
    project_root = backend_dir.parent
    cfg = Config(str(project_root / "alembic.ini"))
    cfg.set_main_option("sqlalchemy.url", "")
    cfg.set_main_option("script_location", str(backend_dir / "alembic"))
    monkeypatch.setenv("DATABASE_URL", scoped_url)

    try:
        command.upgrade(cfg, "head")
        scoped_engine = create_engine(scoped_url)
        with scoped_engine.connect() as conn:
            tables = set(inspect(conn).get_table_names(schema=schema_name))
            assert "attack_events" in tables
            assert "tenants" in tables
            assert "threat_feed_tokens" in tables
            assert "rl_decision_logs" in tables
        scoped_engine.dispose()

        command.downgrade(cfg, "base")
        scoped_engine = create_engine(scoped_url)
        with scoped_engine.connect() as conn:
            tables = set(inspect(conn).get_table_names(schema=schema_name))
            assert "attack_events" not in tables
            assert "tenants" not in tables
        scoped_engine.dispose()

        command.upgrade(cfg, "head")
        scoped_engine = create_engine(scoped_url)
        with scoped_engine.connect() as conn:
            tables = set(inspect(conn).get_table_names(schema=schema_name))
            assert "attack_events" in tables
            assert "rl_decision_logs" in tables
        scoped_engine.dispose()
    finally:
        with engine.begin() as conn:
            conn.exec_driver_sql(f'DROP SCHEMA IF EXISTS "{schema_name}" CASCADE')
        engine.dispose()
