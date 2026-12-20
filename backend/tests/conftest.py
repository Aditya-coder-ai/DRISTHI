"""Global Pytest Fixtures for DRISTHI Central Backend."""

from datetime import datetime, timezone
import os

os.environ.setdefault("DISABLE_SQLALCHEMY_CEXT", "1")

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from backend.app.database.base import Base
from backend.app.database.connection import get_db
from backend.app.main import app
import backend.app.models  # ensure all models are registered


def _get_test_database_url() -> str:
    return (os.environ.get("TEST_DATABASE_URL") or "").strip()


def _is_postgres_url(url: str) -> bool:
    return url.startswith("postgresql") or url.startswith("postgres://")


@pytest.fixture(scope="session")
def pg_engine():
    """Session-scoped PostgreSQL engine when TEST_DATABASE_URL points to PostgreSQL."""
    db_url = _get_test_database_url()
    if not _is_postgres_url(db_url):
        yield None
        return

    engine = create_engine(db_url, pool_pre_ping=True)
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    try:
        yield engine
    finally:
        Base.metadata.drop_all(bind=engine)
        engine.dispose()


@pytest.fixture(scope="function")
def test_db(pg_engine):
    """Provides an isolated database session per test.

    Uses PostgreSQL (with fast TRUNCATE isolation) when TEST_DATABASE_URL is set,
    otherwise falls back to an isolated in-memory SQLite database.
    """
    if pg_engine is not None:
        TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=pg_engine)
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.rollback()
            db.close()
            preparer = pg_engine.dialect.identifier_preparer
            table_names = [preparer.quote(t.name) for t in reversed(Base.metadata.sorted_tables)]
            if table_names:
                with pg_engine.begin() as conn:
                    conn.execute(text(f"TRUNCATE TABLE {', '.join(table_names)} RESTART IDENTITY CASCADE"))
        return

    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=engine)
    TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    db = TestingSessionLocal()
    try:
        yield db
    finally:
        db.close()
        Base.metadata.drop_all(bind=engine)
        engine.dispose()


@pytest.fixture(scope="function")
def client(test_db):
    """Provides a FastAPI TestClient bound to the isolated test database."""
    def override_get_db():
        try:
            yield test_db
        finally:
            pass

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()


@pytest.fixture
def sample_ssh_event():
    return {
        "event_id": "evt-ssh-001",
        "asset_id": "ssh-001",
        "event_type": "command_execution",
        "source_ip": "198.51.100.25",
        "source_port": 52140,
        "username": "finance_admin",
        "protocol": "SSH",
        "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "status": "executed",
        "metadata": {
            "command": "cat /etc/passwd",
            "session_id": "cowrie-sess-1001",
            "hostname": "finance-server",
        },
    }


@pytest.fixture
def sample_ftp_event():
    return {
        "event_id": "evt-ftp-001",
        "asset_id": "ftp-001",
        "event_type": "file_download",
        "source_ip": "198.51.100.25",
        "source_port": 52142,
        "username": "backup_user",
        "protocol": "FTP",
        "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "status": "success",
        "metadata": {
            "path": "/backups/finance/customer_database.sql",
            "filename": "customer_database.sql",
            "bytes_transferred": 8192,
            "session_id": "ftp-sess-2002",
        },
    }


@pytest.fixture
def sample_canary_event():
    return {
        "event_id": "evt-canary-001",
        "asset_id": "db-001",
        "event_type": "canary_triggered",
        "source_ip": "198.51.100.25",
        "source_port": 52144,
        "username": "database_root",
        "protocol": "DATABASE",
        "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "status": "detected",
        "metadata": {
            "canary_triggered": True,
            "alert_priority": "HIGH",
            "target_asset": "db-001",
        },
    }
