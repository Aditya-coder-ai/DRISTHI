"""Integration tests for Threat Intelligence & Security Alerts APIs (Person 3 & Person 4)."""

from datetime import datetime, timezone
import uuid
import pytest
from fastapi.testclient import TestClient

from backend.app.core.config import settings
from backend.app.models.alert import SecurityAlert
from backend.app.threat_intelligence.orchestrator import ThreatIntelligenceOrchestrator
from backend.app.threat_intelligence.schemas import IntelligenceEvent, ThreatEventCategory
from backend.tests.conftest import ensure_tenant

TEST_ADMIN_KEY = "test-admin-key"


def _auth_headers(tenant_id: str) -> dict:
    return {"X-API-Key": TEST_ADMIN_KEY, "X-Tenant-ID": tenant_id}


@pytest.fixture(autouse=True)
def _set_admin_key(monkeypatch):
    monkeypatch.setattr(settings, "BACKEND_API_KEY", TEST_ADMIN_KEY)


@pytest.fixture
def orchestrator():
    return ThreatIntelligenceOrchestrator.get_instance()


def make_intel_event(
    tenant_id: str = "tenant-apex-001",
    source_ip: str = "198.51.100.101",
    source_service: str = "ssh",
    event_type: str = "command_execution",
    activity: dict = None,
    honeytoken_id: str = None,
) -> IntelligenceEvent:
    return IntelligenceEvent(
        event_id=str(uuid.uuid4()),
        tenant_id=tenant_id,
        timestamp=datetime.now(timezone.utc),
        source_ip=source_ip,
        source_service=source_service,
        asset_id=f"{source_service}-decoy-01",
        event_type=event_type,
        event_category=ThreatEventCategory.COMMAND_EXECUTION,
        activity=activity or {"command": "sudo cat /etc/shadow"},
        honeytoken_id=honeytoken_id,
    )


def test_orchestrator_end_to_end_flow(test_db, orchestrator):
    ensure_tenant(test_db, "tenant-apex-001", name="Apex Tenant")
    evt = make_intel_event(
        tenant_id="tenant-apex-001",
        source_ip="198.51.100.105",
        source_service="ssh",
        event_type="command_execution",
        activity={"command": "sudo cat /etc/shadow"},
    )
    result = orchestrator.process_incoming_event(evt, db=test_db)
    assert result["tenant_id"] == "tenant-apex-001"
    assert result["detections_count"] >= 1
    assert result["risk_score"] > 0
    assert result["mitre_count"] >= 1
    assert len(result["alerts"]) >= 1

    # Verify alert committed to test_db
    saved_alert = test_db.query(SecurityAlert).filter(SecurityAlert.alert_id == result["alerts"][0]["alert_id"]).first()
    assert saved_alert is not None
    assert saved_alert.tenant_id == "tenant-apex-001"
    assert saved_alert.severity == "high"


def test_list_alerts_endpoint(client, test_db):
    ensure_tenant(test_db, "tenant-apex-001", name="Apex Tenant")
    # Seed 2 alerts for tenant-apex-001
    a1 = SecurityAlert(
        alert_id="alt-001",
        tenant_id="tenant-apex-001",
        title="SSH Brute Force",
        threat_category="SSH",
        severity="high",
        risk_score=75.0,
        confidence=1.0,
        description="SSH Brute Force from 198.51.100.1",
        source_ip="198.51.100.1",
        status="new",
    )
    a2 = SecurityAlert(
        alert_id="alt-002",
        tenant_id="tenant-apex-001",
        title="Canary Token Triggered",
        threat_category="HONEYTOKEN",
        severity="critical",
        risk_score=95.0,
        confidence=1.0,
        description="Canary token triggered",
        source_ip="198.51.100.2",
        status="new",
    )
    test_db.add_all([a1, a2])
    test_db.commit()

    # Query all alerts
    resp = client.get("/api/alerts", headers=_auth_headers("tenant-apex-001"))
    assert resp.status_code == 200
    data = resp.json()
    assert data["total"] == 2
    assert len(data["items"]) == 2

    # Query with severity filter
    resp_crit = client.get("/api/alerts?severity=critical", headers=_auth_headers("tenant-apex-001"))
    assert resp_crit.status_code == 200
    assert resp_crit.json()["total"] == 1
    assert resp_crit.json()["items"][0]["alert_id"] == "alt-002"

    # Query with limit parameter
    resp_lim = client.get("/api/alerts?limit=1", headers=_auth_headers("tenant-apex-001"))
    assert resp_lim.status_code == 200
    assert len(resp_lim.json()["items"]) == 1
    assert resp_lim.json()["limit"] == 1


def test_get_alert_by_id_and_cross_tenant_isolation(client, test_db):
    ensure_tenant(test_db, "tenant-alpha", name="Tenant Alpha")
    ensure_tenant(test_db, "tenant-beta", name="Tenant Beta")
    a = SecurityAlert(
        alert_id="alt-isolated-001",
        tenant_id="tenant-alpha",
        title="Web Injection Attempt",
        threat_category="HTTP",
        severity="medium",
        risk_score=50.0,
        confidence=1.0,
        description="SQLi detected",
        source_ip="198.51.100.80",
        status="new",
    )
    test_db.add(a)
    test_db.commit()

    # Alpha tenant can read it
    resp = client.get("/api/alerts/alt-isolated-001", headers=_auth_headers("tenant-alpha"))
    assert resp.status_code == 200
    assert resp.json()["alert_id"] == "alt-isolated-001"

    # Beta tenant receives 404 (not 403) so cross-tenant existence is not leaked
    resp_not_found = client.get("/api/alerts/alt-isolated-001", headers=_auth_headers("tenant-beta"))
    assert resp_not_found.status_code == 404


def test_patch_alert_status(client, test_db):
    ensure_tenant(test_db, "tenant-apex-001", name="Apex Tenant")
    ensure_tenant(test_db, "tenant-other", name="Other Tenant")
    a = SecurityAlert(
        alert_id="alt-patch-001",
        tenant_id="tenant-apex-001",
        title="FTP Traversal",
        threat_category="FTP",
        severity="high",
        risk_score=70.0,
        confidence=1.0,
        description="Directory traversal",
        source_ip="198.51.100.90",
        status="new",
    )
    test_db.add(a)
    test_db.commit()

    patch_resp = client.patch(
        "/api/alerts/alt-patch-001",
        json={"status": "investigating", "summary": "Analyst assigned to isolate IP"},
        headers=_auth_headers("tenant-apex-001"),
    )
    assert patch_resp.status_code == 200
    data = patch_resp.json()
    assert data["status"] == "investigating"
    assert data["summary"] == "Analyst assigned to isolate IP"

    # Cross-tenant patch attempt returns 404 (not 403) and leaves record unchanged
    cross_resp = client.patch(
        "/api/alerts/alt-patch-001",
        json={"status": "resolved"},
        headers=_auth_headers("tenant-other"),
    )
    assert cross_resp.status_code == 404
    assert client.get("/api/alerts/alt-patch-001", headers=_auth_headers("tenant-apex-001")).json()["status"] == "investigating"


def test_threat_intelligence_overview_endpoint(client, test_db, orchestrator):
    ensure_tenant(test_db, "tenant-overview-001", name="Overview Tenant")
    evt = make_intel_event(tenant_id="tenant-overview-001", source_ip="198.51.100.111")
    orchestrator.process_incoming_event(evt, db=test_db)

    resp = client.get("/api/intelligence/overview", headers=_auth_headers("tenant-overview-001"))
    assert resp.status_code == 200
    data = resp.json()
    assert data["tenant_id"] == "tenant-overview-001"
    assert data["total_alerts"] >= 1
    assert "severity_breakdown" in data
    assert "kill_chain_breakdown" in data


def test_threat_intelligence_narrative_and_timeline(client, test_db, orchestrator):
    ensure_tenant(test_db, "tenant-narrative-001", name="Narrative Tenant")
    evt = make_intel_event(tenant_id="tenant-narrative-001", source_ip="198.51.100.122")
    res = orchestrator.process_incoming_event(evt, db=test_db)
    attacker_id = res["attacker_id"]

    # Narrative endpoint
    resp_narrative = client.get(
        f"/api/intelligence/attackers/{attacker_id}/narrative",
        headers=_auth_headers("tenant-narrative-001"),
    )
    assert resp_narrative.status_code == 200
    data = resp_narrative.json()
    assert data["attacker_id"] == attacker_id
    assert "story" in data
    assert len(data["recommendations"]) >= 1

    # Timeline endpoint
    resp_timeline = client.get(
        f"/api/intelligence/attackers/{attacker_id}/timeline",
        headers=_auth_headers("tenant-narrative-001"),
    )
    assert resp_timeline.status_code == 200
    t_data = resp_timeline.json()
    assert t_data["attacker_id"] == attacker_id


def test_threat_intelligence_mitre_and_correlation(client, test_db, orchestrator):
    ensure_tenant(test_db, "tenant-mitre-001", name="MITRE Tenant")
    evt = make_intel_event(tenant_id="tenant-mitre-001", source_ip="198.51.100.133")
    orchestrator.process_incoming_event(evt, db=test_db)

    # MITRE matrix endpoint
    resp_mitre = client.get("/api/intelligence/mitre-matrix", headers=_auth_headers("tenant-mitre-001"))
    assert resp_mitre.status_code == 200
    m_data = resp_mitre.json()
    assert "tactics" in m_data

    # Correlated sequences endpoint
    resp_seq = client.get("/api/intelligence/correlation/sequences", headers=_auth_headers("tenant-mitre-001"))
    assert resp_seq.status_code == 200
    s_data = resp_seq.json()
    assert s_data["total_sequences"] >= 1
    assert len(s_data["sequences"]) >= 1


def test_patch_alert_status_enum_validation(client, test_db):
    ensure_tenant(test_db, "tenant-apex-001", name="Apex Tenant")
    test_db.add(
        SecurityAlert(
            alert_id="alt-enum-001",
            tenant_id="tenant-apex-001",
            title="Status Enum Test",
            threat_category="SSH",
            severity="medium",
            risk_score=45.0,
            confidence=1.0,
            description="Validation check",
            source_ip="198.51.100.91",
            status="new",
        )
    )
    test_db.commit()
    headers = _auth_headers("tenant-apex-001")

    for valid_status in ("new", "acknowledged", "investigating", "resolved"):
        r = client.patch("/api/alerts/alt-enum-001", json={"status": valid_status}, headers=headers)
        assert r.status_code == 200
        assert r.json()["status"] == valid_status

    # Explicit null and omitted status leave existing status unchanged
    r_null = client.patch("/api/alerts/alt-enum-001", json={"status": None, "summary": "Keep status"}, headers=headers)
    assert r_null.status_code == 200
    assert r_null.json()["status"] == "resolved"
    assert r_null.json()["summary"] == "Keep status"

    r_omit = client.patch("/api/alerts/alt-enum-001", json={"summary": "Still kept"}, headers=headers)
    assert r_omit.status_code == 200
    assert r_omit.json()["status"] == "resolved"

    # Invalid status returns 422 and persists nothing
    r_bad = client.patch(
        "/api/alerts/alt-enum-001",
        json={"status": "not_valid_state", "summary": "Must not save"},
        headers=headers,
    )
    assert r_bad.status_code == 422
    refreshed = client.get("/api/alerts/alt-enum-001", headers=headers).json()
    assert refreshed["status"] == "resolved"
    assert refreshed["summary"] == "Still kept"
