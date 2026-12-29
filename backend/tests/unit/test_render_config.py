"""Unit tests for Render deployment URL normalization and CORS configuration."""

from pathlib import Path
import yaml

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.testclient import TestClient

from backend.app.core.config import (
    BackendSettings,
    normalize_database_url,
    normalize_origin,
    resolve_cors_origins,
)
from backend.app.main import app


def test_normalize_database_url_for_render_postgres():
    assert (
        normalize_database_url("postgres://user:pass@dpg-123.oregon-postgres.render.com/drishti")
        == "postgresql+psycopg://user:pass@dpg-123.oregon-postgres.render.com/drishti"
    )
    assert (
        normalize_database_url("postgresql://user:pass@host:5432/drishti")
        == "postgresql+psycopg://user:pass@host:5432/drishti"
    )
    assert (
        normalize_database_url("postgresql+psycopg://user:pass@host:5432/drishti")
        == "postgresql+psycopg://user:pass@host:5432/drishti"
    )
    assert (
        normalize_database_url("postgresql+asyncpg://user:pass@host:5432/drishti")
        == "postgresql+asyncpg://user:pass@host:5432/drishti"
    )
    assert (
        normalize_database_url("sqlite:///var/data/drishti_central.db")
        == "sqlite:///var/data/drishti_central.db"
    )


def test_normalize_origin_and_frontend_host_cors(monkeypatch):
    assert normalize_origin("drishti-web.onrender.com") == "https://drishti-web.onrender.com"
    assert normalize_origin("drishti-web.onrender.com/") == "https://drishti-web.onrender.com"
    assert normalize_origin("https://custom.example.com/") == "https://custom.example.com"
    assert normalize_origin("http://localhost:5173/") == "http://localhost:5173"
    assert normalize_origin("ftp://bad.example.com") is None
    assert normalize_origin("") is None

    monkeypatch.setenv("FRONTEND_HOST", "drishti-web.onrender.com")
    monkeypatch.delenv("FRONTEND_ORIGINS", raising=False)
    monkeypatch.delenv("CORS_ORIGINS", raising=False)
    origins = resolve_cors_origins()
    assert "https://drishti-web.onrender.com" in origins
    assert "http://localhost:5173" in origins

    fresh = BackendSettings(FRONTEND_HOST="app-preview.onrender.com", DATABASE_URL="postgres://u:p@h/db")
    assert "https://app-preview.onrender.com" in fresh.CORS_ORIGINS
    assert fresh.DATABASE_URL == "postgresql+psycopg://u:p@h/db"


def test_cors_preflight_allows_required_auth_headers():
    with TestClient(app) as client:
        resp = client.options(
            "/api/dashboard/stats",
            headers={
                "Origin": "http://localhost:5173",
                "Access-Control-Request-Method": "GET",
                "Access-Control-Request-Headers": "X-API-Key, X-Tenant-ID, Authorization",
            },
        )
        assert resp.status_code == 200
        allowed = {h.strip().lower() for h in resp.headers.get("access-control-allow-headers", "").split(",")}
        assert {"x-api-key", "x-tenant-id", "authorization"}.issubset(allowed)


def test_cors_origin_regex_allows_drishti_web_and_rejects_others(monkeypatch):
    render_doc = yaml.safe_load(Path("render.yaml").read_text(encoding="utf-8"))
    api_svc = next(s for s in render_doc["services"] if s["name"] == "drishti-api")
    pattern = next(ev["value"] for ev in api_svc["envVars"] if ev["key"] == "CORS_ORIGIN_REGEX")
    assert pattern == r"^https://drishti-web(?:-[a-z0-9]+)?\.onrender\.com$"

    # Confirm BackendSettings parses CORS_ORIGIN_REGEX from environment
    monkeypatch.setenv("CORS_ORIGIN_REGEX", pattern)
    fresh_settings = BackendSettings()
    assert fresh_settings.CORS_ORIGIN_REGEX == pattern

    # Confirm main.py registers CORSMiddleware with allow_origin_regex key wired
    cors_mw = next(m for m in app.user_middleware if m.cls is CORSMiddleware)
    assert "allow_origin_regex" in cors_mw.kwargs

    # Verify actual preflight behavior with the exact middleware kwargs and Render regex
    cors_app = FastAPI()
    cors_kwargs = dict(cors_mw.kwargs)
    cors_kwargs["allow_origin_regex"] = fresh_settings.CORS_ORIGIN_REGEX
    cors_app.add_middleware(CORSMiddleware, **cors_kwargs)

    @cors_app.get("/api/dashboard/stats")
    def _stats():
        return {"ok": True}

    with TestClient(cors_app) as client:
        for allowed_origin in (
            "https://drishti-web.onrender.com",
            "https://drishti-web-a1b2.onrender.com",
        ):
            resp = client.options(
                "/api/dashboard/stats",
                headers={
                    "Origin": allowed_origin,
                    "Access-Control-Request-Method": "GET",
                    "Access-Control-Request-Headers": "X-API-Key, X-Tenant-ID, Authorization",
                },
            )
            assert resp.status_code == 200, f"Expected 200 for {allowed_origin}"
            assert resp.headers.get("access-control-allow-origin") == allowed_origin

        for rejected_origin in (
            "https://other-app.onrender.com",
            "https://drishti-web-evil-suffix.onrender.com",
            "https://drishti-web.onrender.com.evil.example",
            "http://drishti-web.onrender.com",
        ):
            resp = client.options(
                "/api/dashboard/stats",
                headers={
                    "Origin": rejected_origin,
                    "Access-Control-Request-Method": "GET",
                    "Access-Control-Request-Headers": "X-API-Key",
                },
            )
            assert resp.headers.get("access-control-allow-origin") is None, (
                f"Origin must be rejected: {rejected_origin}"
            )
