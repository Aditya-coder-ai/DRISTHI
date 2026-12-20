"""Global Pytest Fixtures for DRISTHI Central Backend."""

from datetime import datetime, timezone
import os
from typing import Optional

os.environ.setdefault("DISABLE_SQLALCHEMY_CEXT", "1")

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event, text
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

import backend.app.main as main_module
from backend.app.core.config import settings
from backend.app.database.base import Base
from backend.app.database.connection import get_db
from backend.app.main import app
import backend.app.models  # ensure all models are registered
from backend.app.models.tenant import Tenant
from backend.app.services import webhook_service


DEFAULT_TENANT_ID = settings.DEFAULT_TENANT_ID or "tenant-apex-001"

# Capture real classmethods before autouse isolation patches them so dedicated
# async-delivery tests (which mock SessionLocal & drain futures) can opt back in.
ORIG_DISPATCH_ASYNC = webhook_service.WebhookDeliveryService.__dict__["dispatch_async"]
ORIG_DISPATCH_INCIDENT_ASYNC = webhook_service.WebhookDeliveryService.__dict__["dispatch_incident_async"]


def ensure_tenant(
    db: Session,
    tenant_id: str,
    name: Optional[str] = None,
    description: Optional[str] = None,
    is_active: bool = True,
    webhook_alert_threshold: Optional[str] = None,
) -> Tenant:
    """Idempotently ensure a parent Tenant row exists before creating dependent records."""
    existing = db.query(Tenant).filter(Tenant.tenant_id == tenant_id).first()
    if existing is not None:
        if webhook_alert_threshold is not None and existing.webhook_alert_threshold != webhook_alert_threshold:
            existing.webhook_alert_threshold = webhook_alert_threshold
            db.commit()
            db.refresh(existing)
        return existing
    kwargs = dict(
        tenant_id=tenant_id,
        name=name or ("Apex Financial Group" if tenant_id == DEFAULT_TENANT_ID else f"Test Tenant {tenant_id}"),
        description=description or ("Default enterprise tenant" if tenant_id == DEFAULT_TENANT_ID else "Test tenant"),
        is_active=is_active,
    )
    if webhook_alert_threshold is not None:
        kwargs["webhook_alert_threshold"] = webhook_alert_threshold
    tenant = Tenant(**kwargs)
    db.add(tenant)
    db.commit()
    db.refresh(tenant)
    return tenant


def _enable_sqlite_foreign_keys(engine) -> None:
    """Enforce SQLite foreign keys so local runs match PostgreSQL FK constraints."""

    @event.listens_for(engine, "connect")
    def _set_sqlite_pragma(dbapi_connection, _connection_record):
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()


def _get_test_database_url() -> str:
    return (os.environ.get("TEST_DATABASE_URL") or "").strip()


def _is_postgres_url(url: str) -> bool:
    return url.startswith("postgresql") or url.startswith("postgres://")


def _truncate_postgres_tables(engine) -> None:
    """Atomically truncate all application tables (excluding alembic_version) in sorted order."""
    preparer = engine.dialect.identifier_preparer
    table_names = sorted(
        {
            t.name
            for t in Base.metadata.sorted_tables
            if t.name != "alembic_version"
        }
    )
    if not table_names:
        return
    quoted = ", ".join(preparer.quote(name) for name in table_names)
    with engine.begin() as conn:
        conn.execute(text(f"TRUNCATE TABLE {quoted} RESTART IDENTITY CASCADE"))


@pytest.fixture(autouse=True)
def isolate_background_workers(monkeypatch):
    """Prevent async webhook worker threads from holding detached DB locks during teardown."""
    pending_futures = []
    orig_submit = webhook_service._delivery_executor.submit

    def _tracked_submit(fn, *args, **kwargs):
        future = orig_submit(fn, *args, **kwargs)
        pending_futures.append(future)
        return future

    # Tests override get_db with test_db; prevent background threads from opening separate
    # SessionLocal() connections to the shared PostgreSQL DB concurrently with TRUNCATE.
    monkeypatch.setattr(
        webhook_service.WebhookDeliveryService,
        "dispatch_async",
        classmethod(lambda cls, event_dict: None),
    )
    monkeypatch.setattr(
        webhook_service.WebhookDeliveryService,
        "dispatch_incident_async",
        classmethod(lambda cls, dispatch_dict: None),
    )
    monkeypatch.setattr(webhook_service._delivery_executor, "submit", _tracked_submit)
    try:
        yield
    finally:
        for future in pending_futures:
            try:
                future.result(timeout=5)
            except Exception:
                pass


@pytest.fixture(scope="session")
def pg_engine():
    """Session-scoped PostgreSQL engine when TEST_DATABASE_URL points to PostgreSQL."""
    db_url = _get_test_database_url()
    if not _is_postgres_url(db_url):
        yield None
        return

    engine = create_engine(db_url, pool_pre_ping=True)
    Base.metadata.create_all(bind=engine)
    _truncate_postgres_tables(engine)
    try:
        yield engine
    finally:
        _truncate_postgres_tables(engine)
        engine.dispose()


@pytest.fixture(scope="function")
def test_db(pg_engine):
    """Provides an isolated database session per test with strict FK enforcement.

    Uses PostgreSQL (atomic deterministic TRUNCATE after session close) when
    TEST_DATABASE_URL is set, otherwise in-memory SQLite with PRAGMA foreign_keys=ON.
    """
    if pg_engine is not None:
        _truncate_postgres_tables(pg_engine)
        TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=pg_engine)
        db = TestingSessionLocal()
        ensure_tenant(db, DEFAULT_TENANT_ID)
        try:
            yield db
        finally:
            try:
                db.rollback()
            finally:
                db.close()
            _truncate_postgres_tables(pg_engine)
        return

    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    _enable_sqlite_foreign_keys(engine)
    Base.metadata.create_all(bind=engine)
    TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    db = TestingSessionLocal()
    ensure_tenant(db, DEFAULT_TENANT_ID)
    try:
        yield db
    finally:
        try:
            db.rollback()
        finally:
            db.close()
        Base.metadata.drop_all(bind=engine)
        engine.dispose()


@pytest.fixture(scope="function")
def client(test_db, monkeypatch):
    """Provides a FastAPI TestClient bound to test_db without running global init_db DDL."""
    monkeypatch.setattr(main_module, "init_db", lambda: None)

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
