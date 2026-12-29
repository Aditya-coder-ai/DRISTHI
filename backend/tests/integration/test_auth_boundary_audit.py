"""Automated OpenAPI Route Auth-Boundary & Least-Privilege Token Audit Suite."""

from datetime import datetime, timezone
from fastapi import FastAPI
from fastapi.routing import APIRoute, APIWebSocketRoute
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from backend.app.core.config import settings
from backend.app.main import app
from backend.app.models.alert import SecurityAlert
from backend.app.models.asset import DeceptiveAsset
from backend.app.models.event import AttackEvent
from backend.app.schemas.ingest_token import IngestTokenCreateRequest
from backend.app.schemas.threat_intel import FeedTokenCreateRequest
from backend.app.services.feed_token_service import FeedTokenService
from backend.app.services.ingest_token_service import IngestTokenService
from backend.app.threat_intelligence.orchestrator import ThreatIntelligenceOrchestrator
from backend.app.threat_intelligence.pipeline import EventPipelineManager
from backend.tests.conftest import ensure_tenant

SYNTHETIC_ADMIN_KEY = "test-admin-key"
TENANT_A = "tenant-audit-a"
TENANT_B = "tenant-audit-b"

PUBLIC_ROUTE_ALLOWLIST = {
    ("GET", "/api/health"),
    ("GET", "/openapi.json"),
    ("GET", "/docs"),
    ("GET", "/redoc"),
    ("GET", "/docs/oauth2-redirect"),
    ("POST", "/api/v1/beacon/{site_id}"),
    ("GET", "/sdk/v1/drishti-trap.js"),
}

AUTH_DEPENDENCIES = {
    "verify_service_api_key",
    "verify_admin_api_key",
    "verify_workspace_or_admin_key",
    "verify_workspace_api_key",
    "get_authenticated_workspace",
    "verify_ingest_or_service_api_key",
    "verify_feed_or_service_api_key",
    "verify_ws_api_key",
}


def _collect_dep_names(dependant, seen=None):
    if seen is None:
        seen = set()
    for dep in getattr(dependant, "dependencies", None) or []:
        call = dep.call
        name = getattr(call, "__name__", "")
        if name:
            seen.add(name)
        _collect_dep_names(dep, seen)
    return seen


def _iter_routes(routes, prefix=""):
    """Yields (method, full_path, dependency_names) across HTTP and APIWebSocketRoute entries."""
    for route in routes:
        if isinstance(route, APIRoute):
            deps = _collect_dep_names(route.dependant)
            for method in sorted(m for m in route.methods if m not in ("HEAD", "OPTIONS")):
                yield method, prefix + route.path, deps
        elif isinstance(route, APIWebSocketRoute):
            deps = _collect_dep_names(route.dependant)
            yield "WS", prefix + route.path, deps
        elif hasattr(route, "original_router") and hasattr(route, "include_context"):
            ctx = route.include_context
            sub_prefix = prefix + (getattr(ctx, "prefix", "") or "")
            ctx_deps = set()
            for dep in getattr(ctx, "dependencies", None) or []:
                call = getattr(dep, "dependency", None)
                name = getattr(call, "__name__", "")
                if name:
                    ctx_deps.add(name)
            for method, full_path, sub_deps in _iter_routes(route.original_router.routes, sub_prefix):
                yield method, full_path, sub_deps | ctx_deps


def _find_unprotected_routes(target_app: FastAPI):
    unprotected = []
    discovered = 0
    for method, path, deps in _iter_routes(target_app.routes):
        discovered += 1
        if (method, path) in PUBLIC_ROUTE_ALLOWLIST:
            continue
        if not (deps & AUTH_DEPENDENCIES):
            unprotected.append((method, path))
    return discovered, sorted(unprotected)


def _intelligence_get_paths(attacker_id: str = "atk-audit-01"):
    paths = []
    for method, path, _ in _iter_routes(app.routes):
        if method == "GET" and path.startswith("/api/intelligence/"):
            paths.append(path.replace("{attacker_id}", attacker_id))
    return sorted(set(paths))


def _seed_tenant_with_asset(db: Session, tenant_id: str, asset_id: str) -> None:
    ensure_tenant(db, tenant_id, name=f"Audit {tenant_id}")
    if db.query(DeceptiveAsset).filter_by(asset_id=asset_id).first() is None:
        db.add(
            DeceptiveAsset(
                asset_id=asset_id,
                tenant_id=tenant_id,
                name=f"Audit Asset {asset_id}",
                asset_type="ssh_honeypot",
                status="active",
            )
        )
        db.commit()


def test_route_gate_self_test_flags_unprotected_route():
    """Self-test proves the OpenAPI/WS route gate catches deliberately unprotected routes."""
    throwaway = FastAPI()

    @throwaway.get("/api/unprotected-sample")
    def _sample():
        return {"ok": True}

    _count, offenders = _find_unprotected_routes(throwaway)
    assert ("GET", "/api/unprotected-sample") in offenders


def test_all_http_and_ws_routes_declare_explicit_auth_dependency():
    """Programmatic route gate: every non-allowlisted HTTP and WS route declares auth."""
    discovered_count, unprotected = _find_unprotected_routes(app)

    assert discovered_count >= 80, f"Expected full HTTP+WS route introspection, got {discovered_count}"
    assert unprotected == [], f"Unprotected routes detected: {unprotected}"


def test_unauthenticated_and_invalid_key_return_401(client: TestClient, monkeypatch):
    """All legacy read, dashboard, alert, and intelligence routes require admin auth when configured."""
    monkeypatch.setattr(settings, "BACKEND_API_KEY", SYNTHETIC_ADMIN_KEY)

    intel_paths = _intelligence_get_paths()
    assert len(intel_paths) >= 5

    protected_calls = [
        ("GET", "/api/dashboard/stats"),
        ("GET", "/api/dashboard/timeline"),
        ("GET", "/api/dashboard/services"),
        ("GET", "/api/events"),
        ("GET", "/api/attackers"),
        ("GET", "/api/sessions"),
        ("GET", "/api/alerts"),
        ("GET", "/api/alerts/alt-missing-01"),
        ("PATCH", "/api/alerts/alt-missing-01"),
        *[("GET", p) for p in intel_paths],
    ]

    for method, path in protected_calls:
        kwargs = {"json": {"status": "acknowledged"}} if method == "PATCH" else {}
        r_missing = client.request(method, path, **kwargs)
        assert r_missing.status_code == 401, f"Expected 401 (missing key) for {method} {path}, got {r_missing.status_code}"

        r_wrong = client.request(method, path, headers={"X-API-Key": "wrong-key-000"}, **kwargs)
        assert r_wrong.status_code == 401, f"Expected 401 (invalid key) for {method} {path}, got {r_wrong.status_code}"

    # Auth runs BEFORE body validation: unauthenticated PATCH with invalid body returns 401 (not 422)
    r_bad_body = client.patch("/api/alerts/alt-missing-01", json={"status": "not-a-real-status"})
    assert r_bad_body.status_code == 401

    # Explicitly public health endpoint remains accessible without auth
    assert client.get("/api/health").status_code == 200


def test_ingest_token_lockout_and_api_key_prefix_rejection(
    client: TestClient,
    test_db: Session,
    monkeypatch,
):
    """Default and RL-scoped IngestTokens get 403 on all read/alert/intel/admin routes and succeed on ingest."""
    monkeypatch.setattr(settings, "BACKEND_API_KEY", SYNTHETIC_ADMIN_KEY)
    _seed_tenant_with_asset(test_db, TENANT_A, "ssh-audit-a1")

    _rec_def, raw_default_tok = IngestTokenService(test_db, TENANT_A).mint_token(
        IngestTokenCreateRequest(
            name="Audit Ingest Default Token",
            asset_id="ssh-audit-a1",
            include_rl_scopes=False,
        )
    )
    _rec_rl, raw_rl_tok = IngestTokenService(test_db, TENANT_A).mint_token(
        IngestTokenCreateRequest(
            name="Audit Ingest RL Token",
            asset_id="ssh-audit-a1",
            include_rl_scopes=True,
        )
    )

    forbidden_calls = [
        ("GET", "/api/dashboard/stats"),
        ("GET", "/api/events"),
        ("GET", "/api/alerts"),
        ("PATCH", "/api/alerts/alt-missing-01"),
        *[("GET", p) for p in _intelligence_get_paths()],
        ("GET", "/api/v1/incidents"),
        ("GET", "/api/v1/threat-intel/blocklist"),
    ]

    for label, tok in (("default", raw_default_tok), ("rl", raw_rl_tok)):
        ingest_headers = {"X-Drishti-Ingest-Token": tok, "X-Tenant-ID": TENANT_A}
        for method, path in forbidden_calls:
            kwargs = {"json": {"status": "acknowledged"}} if method == "PATCH" else {}
            resp = client.request(method, path, headers=ingest_headers, **kwargs)
            assert resp.status_code == 403, f"Expected 403 for {label} IngestToken on {method} {path}, got {resp.status_code}"

        # Positive control: token succeeds on allowed ingest write route
        pos = client.post(
            "/api/v1/events/ingest",
            headers=ingest_headers,
            json={
                "event_id": f"evt-audit-pos-{label}",
                "tenant_id": TENANT_A,
                "asset_id": "ssh-audit-a1",
                "source_service": "ssh",
                "source_ip": "203.0.113.5",
                "event_type": "login_failed",
                "severity": "low",
                "status": "failed",
                "timestamp": datetime.now(timezone.utc).isoformat(),
            },
        )
        assert pos.status_code == 201, f"Expected 201 positive control for {label} IngestToken, got {pos.status_code}"

    # Scoped drishti_ing_* token MUST be rejected with 403 if passed via X-API-Key or Bearer (never echoed)
    for configured in (SYNTHETIC_ADMIN_KEY, ""):
        monkeypatch.setattr(settings, "BACKEND_API_KEY", configured)
        r_api_key = client.get("/api/dashboard/stats", headers={"X-API-Key": raw_rl_tok})
        assert r_api_key.status_code == 403, f"Expected 403 for drishti_ing_ in X-API-Key (key={configured!r})"
        assert raw_rl_tok not in r_api_key.text
        r_bearer = client.get(
            "/api/dashboard/stats",
            headers={"Authorization": f"Bearer {raw_rl_tok}"},
        )
        assert r_bearer.status_code == 403, f"Expected 403 for drishti_ing_ in Bearer (key={configured!r})"
        assert raw_rl_tok not in r_bearer.text


def test_feed_token_blocklist_allowed_and_all_other_routes_forbidden(
    client: TestClient,
    test_db: Session,
    monkeypatch,
):
    """FeedToken works only on GET /api/v1/threat-intel/blocklist and returns 403 everywhere else."""
    monkeypatch.setattr(settings, "BACKEND_API_KEY", SYNTHETIC_ADMIN_KEY)
    ensure_tenant(test_db, TENANT_A, name="Audit Tenant A")

    _rec, raw_feed_tok = FeedTokenService(test_db, TENANT_A).mint_token(
        FeedTokenCreateRequest(name="Audit EDL Reader")
    )

    header_sets = [
        {"X-Drishti-Feed-Token": raw_feed_tok, "X-Tenant-ID": TENANT_A},
        {"Authorization": f"Bearer {raw_feed_tok}", "X-Tenant-ID": TENANT_A},
    ]

    for hdrs in header_sets:
        allowed = client.get("/api/v1/threat-intel/blocklist", headers=hdrs)
        assert allowed.status_code == 200

        forbidden_calls = [
            ("GET", "/api/dashboard/stats"),
            ("GET", "/api/events"),
            ("GET", "/api/alerts"),
            ("PATCH", "/api/alerts/alt-missing-01"),
            *[("GET", p) for p in _intelligence_get_paths()],
            ("GET", "/api/v1/incidents"),
            ("GET", "/api/v1/threat-intel/snippets"),
            ("POST", "/api/v1/events/ingest"),
        ]
        for method, path in forbidden_calls:
            kwargs = (
                {"json": {"status": "acknowledged"}}
                if method == "PATCH"
                else {"json": {"event_id": "evt-feed-blocked"}}
                if method == "POST"
                else {}
            )
            resp = client.request(method, path, headers=hdrs, **kwargs)
            assert resp.status_code == 403, f"Expected 403 for FeedToken on {method} {path}, got {resp.status_code}"

    # Passing drishti_edl_* in X-API-Key or Bearer must NEVER satisfy verify_service_api_key (even when key unset)
    for configured in (SYNTHETIC_ADMIN_KEY, ""):
        monkeypatch.setattr(settings, "BACKEND_API_KEY", configured)
        r_key = client.get("/api/dashboard/stats", headers={"X-API-Key": raw_feed_tok})
        assert r_key.status_code == 403, f"Expected 403 for drishti_edl_ in X-API-Key (key={configured!r})"
        assert raw_feed_tok not in r_key.text
        r_blk_via_key = client.get("/api/v1/threat-intel/blocklist", headers={"X-API-Key": raw_feed_tok})
        assert r_blk_via_key.status_code == 403, (
            f"Expected 403 for drishti_edl_ in X-API-Key on blocklist (key={configured!r})"
        )
        assert raw_feed_tok not in r_blk_via_key.text


def test_alerts_and_intelligence_cross_tenant_isolation(
    client: TestClient,
    test_db: Session,
    monkeypatch,
):
    """Tenant A cannot read, aggregate, or PATCH Tenant B's alerts or intelligence records (404 on cross-tenant)."""
    monkeypatch.setattr(settings, "BACKEND_API_KEY", SYNTHETIC_ADMIN_KEY)
    ensure_tenant(test_db, TENANT_A, name="Audit Tenant A")
    ensure_tenant(test_db, TENANT_B, name="Audit Tenant B")

    now = datetime.now(timezone.utc)
    orig_orch = ThreatIntelligenceOrchestrator.get_instance()
    isolated_mgr = EventPipelineManager()
    isolated_orch = ThreatIntelligenceOrchestrator(pipeline_manager=isolated_mgr)
    ThreatIntelligenceOrchestrator.set_instance(isolated_orch)

    try:
        test_db.add_all([
            SecurityAlert(
                alert_id="alt-audit-a1",
                tenant_id=TENANT_A,
                title="Tenant A SSH Alert",
                threat_category="SSH",
                severity="high",
                risk_score=72.0,
                confidence=0.9,
                description="Synthetic Tenant A alert",
                source_ip="203.0.113.10",
                asset_id="ssh-a1",
                attacker_id="atk-audit-a1",
                related_event_ids=["evt-audit-a1"],
                mitre_techniques=[{"technique_id": "T1110.001", "technique_name": "Password Guessing"}],
                evidence={},
                recommended_actions=[],
                status="new",
                created_at=now,
                updated_at=now,
            ),
            SecurityAlert(
                alert_id="alt-audit-b1",
                tenant_id=TENANT_B,
                title="Tenant B DB Alert",
                threat_category="DATABASE",
                severity="critical",
                risk_score=91.0,
                confidence=0.95,
                description="Synthetic Tenant B alert",
                source_ip="198.51.100.77",
                asset_id="db-b1",
                attacker_id="atk-audit-b1",
                related_event_ids=["evt-audit-b1"],
                mitre_techniques=[{"technique_id": "T1078", "technique_name": "Valid Accounts"}],
                evidence={},
                recommended_actions=[],
                status="new",
                created_at=now,
                updated_at=now,
            ),
            AttackEvent(
                event_id="evt-audit-b1",
                tenant_id=TENANT_B,
                source_ip="198.51.100.77",
                source_service="database",
                asset_id="db-b1",
                event_type="query_execution",
                severity="critical",
                status="executed",
                timestamp=now,
                activity={},
                metadata_={},
            ),
        ])
        test_db.commit()

        hdr_a = {"X-API-Key": SYNTHETIC_ADMIN_KEY, "X-Tenant-ID": TENANT_A}
        hdr_b = {"X-API-Key": SYNTHETIC_ADMIN_KEY, "X-Tenant-ID": TENANT_B}

        # Alert list scoped strictly to Tenant A
        list_a = client.get("/api/alerts", headers=hdr_a)
        assert list_a.status_code == 200
        ids_a = [a["alert_id"] for a in list_a.json()["items"]]
        assert ids_a == ["alt-audit-a1"]

        # Direct GET and PATCH against Tenant B's alert return 404 (not 403) so existence is not leaked
        get_cross = client.get("/api/alerts/alt-audit-b1", headers=hdr_a)
        assert get_cross.status_code == 404
        patch_cross = client.patch(
            "/api/alerts/alt-audit-b1",
            headers=hdr_a,
            json={"status": "resolved"},
        )
        assert patch_cross.status_code == 404
        assert client.get("/api/alerts/alt-audit-b1", headers=hdr_b).json()["status"] == "new"

        # Same-tenant PATCH succeeds
        patch_ok = client.patch(
            "/api/alerts/alt-audit-a1",
            headers=hdr_a,
            json={"status": "acknowledged"},
        )
        assert patch_ok.status_code == 200
        assert patch_ok.json()["status"] == "acknowledged"

        # Intelligence overview/narrative/timeline/sequences/mitre never leak Tenant B
        ov_a = client.get("/api/intelligence/overview", headers=hdr_a)
        assert ov_a.status_code == 200
        assert ov_a.json()["tenant_id"] == TENANT_A
        assert ov_a.json()["total_alerts"] == 1

        nar_a = client.get("/api/intelligence/attackers/atk-audit-b1/narrative", headers=hdr_a)
        assert nar_a.status_code == 200
        assert "198.51.100.77" not in nar_a.text

        tl_a = client.get("/api/intelligence/attackers/atk-audit-b1/timeline", headers=hdr_a)
        assert tl_a.status_code == 200
        assert tl_a.json()["milestones"] == []

        seq_a = client.get("/api/intelligence/correlation/sequences", headers=hdr_a)
        assert seq_a.status_code == 200
        assert "198.51.100.77" not in seq_a.text

        mat_a = client.get("/api/intelligence/mitre-matrix", headers=hdr_a)
        assert mat_a.status_code == 200
        assert mat_a.json()["total_techniques_detected"] == 0
    finally:
        ThreatIntelligenceOrchestrator.set_instance(orig_orch)
