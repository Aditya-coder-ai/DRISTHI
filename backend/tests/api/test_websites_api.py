"""Tests for SaaS Website Connector: CRUD, Tenant Isolation, Origin-Locked Beacon, Rate Limit & SDK."""

from __future__ import annotations

import json
import re

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from backend.app.core.beacon import BEACON_RATE_LIMIT_REQUESTS, beacon_rate_limiter
from backend.app.core.config import settings
from backend.app.models.event import AttackEvent
from backend.app.models.mitre import MitreMapping
from backend.app.models.monitored_website import DEFAULT_TRAP_PATHS, MonitoredWebsite
from backend.app.schemas.ingest_token import IngestTokenCreateRequest
from backend.app.services.ingest_token_service import IngestTokenService
from backend.tests.conftest import ensure_tenant

SYNTHETIC_API_KEY = "test-website-connector-key"
TENANT_A = "tenant-web-a"
TENANT_B = "tenant-web-b"
ORIGIN_A = "https://shop.example.com"


@pytest.fixture(autouse=True)
def _reset_beacon_state(monkeypatch):
    beacon_rate_limiter.reset()
    monkeypatch.setattr(settings, "BACKEND_API_KEY", SYNTHETIC_API_KEY)
    yield
    beacon_rate_limiter.reset()


def _hdrs(tenant_id: str) -> dict:
    return {"X-API-Key": SYNTHETIC_API_KEY, "X-Tenant-ID": tenant_id}


def _create_site(client: TestClient, test_db: Session, tenant_id: str = TENANT_A, origin: str = ORIGIN_A, name: str = "Main Storefront"):
    ensure_tenant(test_db, tenant_id, name=f"Tenant {tenant_id}")
    resp = client.post(
        "/api/v1/websites",
        headers=_hdrs(tenant_id),
        json={"name": name, "origin": origin},
    )
    assert resp.status_code == 201, resp.text
    return resp.json()


@pytest.mark.parametrize(
    "raw_origin,expected",
    [
        ("https://shop.example.com", "https://shop.example.com"),
        ("HTTPS://Shop.Example.COM:443", "https://shop.example.com"),
        ("HTTP://localhost:3000", "http://localhost:3000"),
        ("http://example.com:80", "http://example.com"),
        ("http://[::1]:8080", "http://[::1]:8080"),
    ],
)
def test_origin_normalization_accepts_valid_origins(client: TestClient, test_db: Session, raw_origin: str, expected: str):
    site = _create_site(client, test_db, origin=raw_origin)
    assert site["origin"] == expected
    assert re.fullmatch(r"drishti_site_[0-9a-f]{24}", site["site_id"])
    assert site["trap_paths"] == list(DEFAULT_TRAP_PATHS)
    assert site["connection_status"] == "waiting"
    assert site["last_event_at"] is None


@pytest.mark.parametrize(
    "bad_origin",
    [
        "*",
        "https://*.example.com",
        "null",
        "ftp://shop.example.com",
        "javascript:alert(1)",
        "https://shop.example.com/",
        "https://shop.example.com/path",
        "https://shop.example.com?foo=bar",
        "https://user:pass@shop.example.com",
        "   ",
    ],
)
def test_origin_validation_rejects_invalid_origins(client: TestClient, test_db: Session, bad_origin: str):
    ensure_tenant(test_db, TENANT_A, name="Tenant A")
    resp = client.post(
        "/api/v1/websites",
        headers=_hdrs(TENANT_A),
        json={"name": "Bad Site", "origin": bad_origin},
    )
    assert resp.status_code == 422, f"Expected 422 for {bad_origin!r}, got {resp.status_code}: {resp.text}"


def test_website_crud_and_cross_tenant_isolation(client: TestClient, test_db: Session):
    ensure_tenant(test_db, TENANT_A, name="Tenant A")
    ensure_tenant(test_db, TENANT_B, name="Tenant B")

    site_a = _create_site(client, test_db, tenant_id=TENANT_A, origin=ORIGIN_A, name="Storefront A")
    site_b = _create_site(client, test_db, tenant_id=TENANT_B, origin="https://beta.example.org", name="Portal B")

    # List strictly scoped
    list_a = client.get("/api/v1/websites", headers=_hdrs(TENANT_A))
    assert list_a.status_code == 200
    assert [s["site_id"] for s in list_a.json()] == [site_a["site_id"]]

    # Cross-tenant access denied (403)
    assert client.get(f"/api/v1/websites/{site_b['site_id']}/connectors", headers=_hdrs(TENANT_A)).status_code == 403
    assert client.post(f"/api/v1/websites/{site_b['site_id']}/test-event", headers=_hdrs(TENANT_A)).status_code == 403
    assert client.delete(f"/api/v1/websites/{site_b['site_id']}", headers=_hdrs(TENANT_A)).status_code == 403

    # Scoped ingest token rejected with 403 on management routes
    _rec, raw_ing = IngestTokenService(test_db, TENANT_A).mint_token(
        IngestTokenCreateRequest(name="Ingest Only")
    )
    assert client.get("/api/v1/websites", headers={"X-Drishti-Ingest-Token": raw_ing}).status_code == 403

    # Delete deactivates site; list omits it and beacon rejects with 404
    del_resp = client.delete(f"/api/v1/websites/{site_a['site_id']}", headers=_hdrs(TENANT_A))
    assert del_resp.status_code == 200
    assert client.get("/api/v1/websites", headers=_hdrs(TENANT_A)).json() == []

    beacon_after_del = client.post(
        f"/api/v1/beacon/{site_a['site_id']}",
        headers={"Origin": ORIGIN_A, "Content-Type": "application/json"},
        json={"trap_type": "honeypot_link_click", "page_path": "/"},
    )
    assert beacon_after_del.status_code == 404


def test_beacon_accepts_json_and_text_plain_ingests_mitre_and_updates_last_event_at(
    client: TestClient,
    test_db: Session,
):
    site = _create_site(client, test_db, tenant_id=TENANT_A, origin=ORIGIN_A)
    site_id = site["site_id"]

    # 1. application/json with X-Forwarded-For proxy chain
    r1 = client.post(
        f"/api/v1/beacon/{site_id}",
        headers={
            "Origin": ORIGIN_A,
            "Content-Type": "application/json",
            "X-Forwarded-For": "203.0.113.42, 10.0.0.5",
            "User-Agent": "ScrapyBot/2.11",
        },
        json={"trap_type": "honeypot_link_click", "page_path": "/pricing", "detail": "/admin-backup-export"},
    )
    assert r1.status_code == 202, r1.text
    assert r1.headers.get("access-control-allow-origin") == ORIGIN_A
    assert "access-control-allow-credentials" not in {k.lower() for k in r1.headers.keys()}
    evt_id_1 = r1.json()["event_id"]
    assert evt_id_1

    evt_row = test_db.query(AttackEvent).filter(AttackEvent.event_id == evt_id_1).first()
    assert evt_row is not None
    assert evt_row.tenant_id == TENANT_A
    assert evt_row.source_service == "web"
    assert evt_row.asset_id == site_id
    assert evt_row.source_ip == "203.0.113.42"
    assert evt_row.event_type == "suspicious_request"
    assert evt_row.severity == "high"
    assert evt_row.alert_tier != "NOISE"
    assert evt_row.metadata_["trap_type"] == "honeypot_link_click"

    mitre_rows = test_db.query(MitreMapping).filter(MitreMapping.event_id == evt_id_1).all()
    assert any(m.technique_id == "T1046" for m in mitre_rows)

    db_site = test_db.query(MonitoredWebsite).filter(MonitoredWebsite.site_id == site_id).first()
    assert db_site is not None and db_site.last_event_at is not None

    listed = client.get("/api/v1/websites", headers=_hdrs(TENANT_A)).json()
    assert listed[0]["connection_status"] == "connected"
    assert listed[0]["last_event_at"] is not None

    # 2. text/plain (navigator.sendBeacon default) with Referer origin fallback
    body_text = json.dumps({"trap_type": "honeypot_form_fill", "page_path": "/contact", "detail": "website_url_confirm"})
    r2 = client.post(
        f"/api/v1/beacon/{site_id}",
        headers={
            "Referer": f"{ORIGIN_A}/contact",
            "Content-Type": "text/plain;charset=UTF-8",
            "X-Forwarded-For": "198.51.100.77",
        },
        content=body_text,
    )
    assert r2.status_code == 202, r2.text
    assert r2.headers.get("access-control-allow-origin") == ORIGIN_A
    assert "access-control-allow-credentials" not in {k.lower() for k in r2.headers.keys()}
    evt_2 = test_db.query(AttackEvent).filter(AttackEvent.event_id == r2.json()["event_id"]).first()
    assert evt_2 is not None and evt_2.source_ip == "198.51.100.77"
    assert evt_2.metadata_["trap_type"] == "honeypot_form_fill"


def test_beacon_cors_disables_credentials_even_for_global_cors_origin(client: TestClient, test_db: Session):
    # http://localhost:3000 is inside settings.CORS_ORIGINS where global CORSMiddleware sets allow_credentials=True
    site = _create_site(client, test_db, tenant_id=TENANT_A, origin="http://localhost:3000")
    site_id = site["site_id"]

    pre = client.options(
        f"/api/v1/beacon/{site_id}",
        headers={"Origin": "http://localhost:3000", "Access-Control-Request-Method": "POST"},
    )
    assert pre.status_code == 204
    assert pre.headers.get("access-control-allow-origin") == "http://localhost:3000"
    assert "access-control-allow-credentials" not in {k.lower() for k in pre.headers.keys()}

    post = client.post(
        f"/api/v1/beacon/{site_id}",
        headers={"Origin": "http://localhost:3000", "Content-Type": "application/json"},
        json={"trap_type": "robots_bait_hit", "page_path": "/.env"},
    )
    assert post.status_code == 202
    assert post.headers.get("access-control-allow-origin") == "http://localhost:3000"
    assert "access-control-allow-credentials" not in {k.lower() for k in post.headers.keys()}


def test_beacon_rejects_mismatched_origin_unknown_site_oversized_and_bursts(
    client: TestClient,
    test_db: Session,
):
    site = _create_site(client, test_db, tenant_id=TENANT_A, origin=ORIGIN_A)
    site_id = site["site_id"]

    # Unknown site -> 404
    assert client.post(
        "/api/v1/beacon/drishti_site_deadbeefdeadbeefdeadbeef",
        headers={"Origin": ORIGIN_A, "Content-Type": "application/json"},
        json={"trap_type": "honeypot_link_click"},
    ).status_code == 404
    assert client.options(
        "/api/v1/beacon/drishti_site_deadbeefdeadbeefdeadbeef",
        headers={"Origin": ORIGIN_A, "Access-Control-Request-Method": "POST"},
    ).status_code == 404

    # Mismatched origin -> 403 without ACAO
    bad_pre = client.options(
        f"/api/v1/beacon/{site_id}",
        headers={"Origin": "https://evil.example.net", "Access-Control-Request-Method": "POST"},
    )
    assert bad_pre.status_code == 403
    assert "access-control-allow-origin" not in {k.lower() for k in bad_pre.headers.keys()}

    bad_post = client.post(
        f"/api/v1/beacon/{site_id}",
        headers={"Origin": "https://evil.example.net", "Content-Type": "application/json"},
        json={"trap_type": "honeypot_link_click"},
    )
    assert bad_post.status_code == 403
    assert "access-control-allow-origin" not in {k.lower() for k in bad_post.headers.keys()}

    # Global CORS on unrelated routes does not echo unregistered customer origin
    health = client.get("/api/health", headers={"Origin": ORIGIN_A})
    assert health.headers.get("access-control-allow-origin") != ORIGIN_A

    # Oversized body (> 4 KB) -> 413
    oversized = json.dumps({"trap_type": "custom_trap", "detail": "x" * 5000})
    r_big = client.post(
        f"/api/v1/beacon/{site_id}",
        headers={"Origin": ORIGIN_A, "Content-Type": "text/plain"},
        content=oversized,
    )
    assert r_big.status_code == 413

    # Unsupported Content-Type -> 415
    r_ct = client.post(
        f"/api/v1/beacon/{site_id}",
        headers={"Origin": ORIGIN_A, "Content-Type": "application/x-www-form-urlencoded"},
        content="trap_type=honeypot_link_click",
    )
    assert r_ct.status_code == 415

    # Invalid JSON -> 400; invalid trap_type -> 422
    assert client.post(
        f"/api/v1/beacon/{site_id}",
        headers={"Origin": ORIGIN_A, "Content-Type": "application/json"},
        content="{not-json",
    ).status_code == 400
    assert client.post(
        f"/api/v1/beacon/{site_id}",
        headers={"Origin": ORIGIN_A, "Content-Type": "application/json"},
        json={"trap_type": "not_a_real_trap"},
    ).status_code == 422

    # Rate limit: 30 allowed per (site_id, client_ip), 31st -> 429; distinct IP still allowed
    for _ in range(BEACON_RATE_LIMIT_REQUESTS):
        ok = client.post(
            f"/api/v1/beacon/{site_id}",
            headers={"Origin": ORIGIN_A, "Content-Type": "application/json", "X-Forwarded-For": "203.0.113.9"},
            json={"trap_type": "hidden_admin_probe", "page_path": "/admin"},
        )
        assert ok.status_code == 202

    throttled = client.post(
        f"/api/v1/beacon/{site_id}",
        headers={"Origin": ORIGIN_A, "Content-Type": "application/json", "X-Forwarded-For": "203.0.113.9"},
        json={"trap_type": "hidden_admin_probe", "page_path": "/admin"},
    )
    assert throttled.status_code == 429
    assert int(throttled.headers.get("retry-after", "0")) >= 1

    other_ip = client.post(
        f"/api/v1/beacon/{site_id}",
        headers={"Origin": ORIGIN_A, "Content-Type": "application/json", "X-Forwarded-For": "203.0.113.10"},
        json={"trap_type": "hidden_admin_probe", "page_path": "/admin"},
    )
    assert other_ip.status_code == 202


def test_test_event_endpoint_sdk_and_connector_snippets(client: TestClient, test_db: Session):
    site = _create_site(client, test_db, tenant_id=TENANT_A, origin=ORIGIN_A)
    site_id = site["site_id"]

    # 1. JS SDK endpoint (public, zero auth)
    sdk = client.get("/sdk/v1/drishti-trap.js")
    assert sdk.status_code == 200
    assert "application/javascript" in sdk.headers.get("content-type", "")
    assert sdk.headers.get("x-content-type-options") == "nosniff"
    assert "max-age=" in sdk.headers.get("cache-control", "")
    assert "data-site" in sdk.text
    assert "data-api" in sdk.text
    assert "drishtiReportTrap" in sdk.text
    assert "sendBeacon" in sdk.text
    assert "honeypot_link_click" in sdk.text
    assert "honeypot_form_fill" in sdk.text
    assert len(sdk.content) < 4096

    # 2. Connectors endpoint returns all templates with zero secret leakage
    conn = client.get(f"/api/v1/websites/{site_id}/connectors", headers=_hdrs(TENANT_A))
    assert conn.status_code == 200, conn.text
    data = conn.json()
    assert data["token_placeholder"] == "<DRISHTI_INGEST_TOKEN>"
    snippets = data["snippets"]
    for key in ("html_script", "cloudflare_worker", "express_middleware", "fastapi_middleware", "robots_txt"):
        assert key in snippets and snippets[key].strip()
    assert site_id in snippets["html_script"]
    assert "/sdk/v1/drishti-trap.js" in snippets["html_script"]
    assert "ctx.waitUntil" in snippets["cloudflare_worker"]
    assert "<DRISHTI_INGEST_TOKEN>" in snippets["cloudflare_worker"]
    assert "Disallow: /.env" in snippets["robots_txt"]

    blob = json.dumps(data)
    assert SYNTHETIC_API_KEY not in blob
    assert "drishti_ing_" not in blob
    assert "drishti_live_" not in blob
    assert "drishti_edl_" not in blob

    # 3. Authenticated dashboard test-event works without Origin header
    test_evt = client.post(f"/api/v1/websites/{site_id}/test-event", headers=_hdrs(TENANT_A))
    assert test_evt.status_code == 202, test_evt.text
    assert test_evt.json()["trap_type"] == "test_trap"
    assert test_evt.json()["persisted"] == 1
    assert client.get("/api/v1/websites", headers=_hdrs(TENANT_A)).json()[0]["connection_status"] == "connected"
