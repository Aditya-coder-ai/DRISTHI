"""Tests for the fail-fast production BACKEND_API_KEY startup guard."""

from fastapi.testclient import TestClient
import pytest

import backend.app.main as main_module
from backend.app.core.config import settings
from backend.app.database.connection import get_db
from backend.app.main import app


@pytest.fixture
def _no_init_db(test_db, monkeypatch):
    monkeypatch.setattr(main_module, "init_db", lambda: None)

    def override_get_db():
        try:
            yield test_db
        finally:
            pass

    app.dependency_overrides[get_db] = override_get_db
    try:
        yield
    finally:
        app.dependency_overrides.clear()


@pytest.mark.parametrize("env_var,env_val", [
    ("DRISHTI_ENV", "production"),
    ("DRISHTI_ENV", "PRODUCTION"),
    ("ENV", "production"),
    ("ENV", "Production"),
])
@pytest.mark.parametrize("bad_key", ["", "   ", "your_backend_api_key"])
def test_production_startup_refuses_missing_or_placeholder_api_key(
    _no_init_db,
    monkeypatch,
    env_var,
    env_val,
    bad_key,
):
    monkeypatch.delenv("DRISHTI_ENV", raising=False)
    monkeypatch.delenv("ENV", raising=False)
    monkeypatch.setattr(settings, "DRISHTI_ENV", "")
    monkeypatch.setattr(settings, "ENV", "")
    monkeypatch.setenv(env_var, env_val)
    monkeypatch.setattr(settings, "BACKEND_API_KEY", bad_key)

    with pytest.raises(RuntimeError, match="BACKEND_API_KEY"):
        with TestClient(app):
            pass


@pytest.mark.parametrize("env_var", ["DRISHTI_ENV", "ENV"])
def test_production_startup_succeeds_with_configured_api_key(
    _no_init_db,
    monkeypatch,
    env_var,
):
    monkeypatch.delenv("DRISHTI_ENV", raising=False)
    monkeypatch.delenv("ENV", raising=False)
    monkeypatch.setattr(settings, "DRISHTI_ENV", "")
    monkeypatch.setattr(settings, "ENV", "")
    monkeypatch.setenv(env_var, "production")
    monkeypatch.setattr(settings, "BACKEND_API_KEY", "prod-key-0001")

    with TestClient(app) as client:
        res = client.get("/api/health")
        assert res.status_code == 200
        assert res.json()["status"] == "healthy"


def test_dev_startup_allows_unset_api_key(_no_init_db, monkeypatch):
    monkeypatch.delenv("DRISHTI_ENV", raising=False)
    monkeypatch.delenv("ENV", raising=False)
    monkeypatch.setattr(settings, "DRISHTI_ENV", "")
    monkeypatch.setattr(settings, "ENV", "")
    monkeypatch.setattr(settings, "BACKEND_API_KEY", "")

    with TestClient(app) as client:
        res = client.get("/api/health")
        assert res.status_code == 200
        assert res.json()["status"] == "healthy"
