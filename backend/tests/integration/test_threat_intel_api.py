"""Integration tests for /api/v1/threat-intel/*, FeedToken boundary, ETag, and tenant isolation."""

from datetime import datetime, timedelta, timezone
import json

from fastapi.testclient import TestClient

from backend.app.models.incident import Incident
from backend.app.models.threat_intel import ThreatFeedToken


def _seed_tenants_and_incidents(client: TestClient, test_db):
    client.post("/api/tenants", json={"tenant_id": "tenant-a", "name": "Alpha Corp"})
    client.post("/api/tenants", json={"tenant_id": "tenant-b", "name": "Beta Corp"})
    now = datetime.now(timezone.utc)
    test_db.add_all(
        [
            Incident(
                id="inc-a-1",
                tenant_id="tenant-a",
                attacker_ip="203.0.113.11",
                status="open",
                severity="CRITICAL",
                risk_score=94,
                mitre_techniques=["T1078", "T1021"],
                summary="Alpha attacker",
                first_seen_at=now - timedelta(minutes=20),
                last_seen_at=now - timedelta(minutes=5),
            ),
            Incident(
                id="inc-b-1",
                tenant_id="tenant-b",
                attacker_ip="198.51.100.77",
                status="open",
                severity="CRITICAL",
                risk_score=91,
                mitre_techniques=["T1110"],
                summary="Beta attacker",
                first_seen_at=now - timedelta(minutes=20),
                last_seen_at=now - timedelta(minutes=5),
            ),
        ]
    )
    test_db.commit()


def test_feed_formats_accept_negotiation_etag_304_and_snippets(client: TestClient, test_db):
    _seed_tenants_and_incidents(client, test_db)
    alpha = {"X-Tenant-ID": "tenant-a"}

    # Mint a read-only feed token for Tenant A
    tok_resp = client.post(
        "/api/v1/threat-intel/feed-tokens",
        json={"name": "palo-alto-edl"},
        headers=alpha,
    )
    assert tok_resp.status_code == 201
    raw_token = tok_resp.json()["token"]
    assert raw_token.startswith("drishti_edl_")
    # Listing never exposes raw token or token_hash
    listed = client.get("/api/v1/threat-intel/feed-tokens", headers=alpha)
    assert listed.status_code == 200
    assert raw_token not in listed.text
    assert "token_hash" not in listed.json()[0]

    # Text EDL via X-Drishti-Feed-Token
    r_text = client.get(
        "/api/v1/threat-intel/blocklist?format=text",
        headers={"X-Drishti-Feed-Token": raw_token},
    )
    assert r_text.status_code == 200
    assert r_text.headers["content-type"].startswith("text/plain")
    assert r_text.text == "203.0.113.11\n"
    assert "ETag" in r_text.headers
    assert "private, max-age=60" in r_text.headers["cache-control"]

    # Conditional GET -> 304 Not Modified with empty body
    r_304 = client.get(
        "/api/v1/threat-intel/blocklist?format=text",
        headers={"X-Drishti-Feed-Token": raw_token, "If-None-Match": r_text.headers["ETag"]},
    )
    assert r_304.status_code == 304
    assert r_304.content == b""

    # JSON via Authorization: Bearer <feed_token> + Accept header negotiation
    r_json = client.get(
        "/api/v1/threat-intel/blocklist",
        headers={"Authorization": f"Bearer {raw_token}", "Accept": "application/json"},
    )
    assert r_json.status_code == 200
    j_body = r_json.json()
    assert j_body["tenant_id"] == "tenant-a"
    assert j_body["count"] == 1
    assert j_body["entries"][0]["indicator"] == "203.0.113.11"
    r_json_304 = client.get(
        "/api/v1/threat-intel/blocklist",
        headers={
            "Authorization": f"Bearer {raw_token}",
            "Accept": "application/json",
            "If-None-Match": r_json.headers["ETag"],
        },
    )
    assert r_json_304.status_code == 304

    # STIX 2.1 via Accept header
    r_stix = client.get(
        "/api/v1/threat-intel/blocklist",
        headers={"X-Drishti-Feed-Token": raw_token, "Accept": "application/stix+json"},
    )
    assert r_stix.status_code == 200
    assert "application/stix+json" in r_stix.headers["content-type"]
    bundle = json.loads(r_stix.text)
    assert bundle["type"] == "bundle"
    assert bundle["objects"][0]["pattern"] == "[ipv4-addr:value = '203.0.113.11']"

    # Snippets contain safe placeholder only (never raw token)
    snip_resp = client.get("/api/v1/threat-intel/snippets", headers=alpha)
    assert snip_resp.status_code == 200
    snip_data = snip_resp.json()
    assert set(snip_data["snippets"].keys()) == {
        "palo_alto_edl",
        "cloudflare_ip_list",
        "aws_waf_ip_set",
        "nginx_deny_sync",
    }
    assert "<DRISHTI_FEED_TOKEN>" in snip_data["snippets"]["palo_alto_edl"]
    assert raw_token not in snip_resp.text


def test_feed_token_and_ingest_token_strict_isolation_and_lockout(client: TestClient, test_db):
    _seed_tenants_and_incidents(client, test_db)
    alpha = {"X-Tenant-ID": "tenant-a"}
    beta = {"X-Tenant-ID": "tenant-b"}

    # Mint Alpha feed token and Alpha ingest token
    ft_resp = client.post(
        "/api/v1/threat-intel/feed-tokens",
        json={"name": "fw-a"},
        headers=alpha,
    )
    ft_id = ft_resp.json()["token_id"]
    ft_raw = ft_resp.json()["token"]

    it_resp = client.post(
        "/api/v1/tokens/ingest",
        json={"name": "fwd-a", "include_rl_scopes": True},
        headers=alpha,
    )
    it_raw = it_resp.json()["token"]

    # Feed token cannot impersonate Tenant B
    assert (
        client.get(
            "/api/v1/threat-intel/blocklist",
            headers={"X-Drishti-Feed-Token": ft_raw, "X-Tenant-ID": "tenant-b"},
        ).status_code
        == 403
    )

    # Feed token lockout across every non-blocklist endpoint (both header and Bearer)
    for headers in ({"X-Drishti-Feed-Token": ft_raw}, {"Authorization": f"Bearer {ft_raw}"}):
        assert client.get("/api/v1/incidents", headers=headers).status_code == 403
        assert client.get("/api/v1/rl/policy", headers=headers).status_code == 403
        assert client.post("/api/v1/events/ingest", json={}, headers=headers).status_code == 403
        assert client.get("/api/v1/threat-intel/rules", headers=headers).status_code == 403
        assert client.get("/api/v1/threat-intel/config", headers=headers).status_code == 403
        assert client.get("/api/v1/threat-intel/feed-tokens", headers=headers).status_code == 403
        assert client.get("/api/v1/threat-intel/snippets", headers=headers).status_code == 403
        assert client.get("/api/assets", headers=headers).status_code == 403

    # IngestToken MUST get 403 on ALL /api/v1/threat-intel/* endpoints
    ing_headers = {"X-Drishti-Ingest-Token": it_raw}
    assert client.get("/api/v1/threat-intel/blocklist", headers=ing_headers).status_code == 403
    assert client.get("/api/v1/threat-intel/config", headers=ing_headers).status_code == 403
    assert client.get("/api/v1/threat-intel/rules", headers=ing_headers).status_code == 403
    assert client.get("/api/v1/threat-intel/feed-tokens", headers=ing_headers).status_code == 403
    assert client.get("/api/v1/threat-intel/snippets", headers=ing_headers).status_code == 403

    # Combining both tokens fails closed (403)
    assert (
        client.get(
            "/api/v1/threat-intel/blocklist",
            headers={"X-Drishti-Feed-Token": ft_raw, "X-Drishti-Ingest-Token": it_raw},
        ).status_code
        == 403
    )

    # Tenant A rule & token management isolated from Tenant B
    rule_resp = client.post(
        "/api/v1/threat-intel/rules",
        json={"rule_type": "allow", "cidr_or_ip": "203.0.113.0/24", "reason": "vpn"},
        headers=alpha,
    )
    assert rule_resp.status_code == 201
    rule_id = rule_resp.json()["rule_id"]
    assert client.delete(f"/api/v1/threat-intel/rules/{rule_id}", headers=beta).status_code == 403
    assert client.post(f"/api/v1/threat-intel/feed-tokens/{ft_id}/revoke", headers=beta).status_code == 403

    # Invalid CIDR rejected cleanly (422)
    assert (
        client.post(
            "/api/v1/threat-intel/rules",
            json={"rule_type": "block", "cidr_or_ip": "999.999.1.1"},
            headers=alpha,
        ).status_code
        == 422
    )

    # Revoked feed token -> 401
    assert client.post(f"/api/v1/threat-intel/feed-tokens/{ft_id}/revoke", headers=alpha).status_code == 200
    assert (
        client.get(
            "/api/v1/threat-intel/blocklist",
            headers={"X-Drishti-Feed-Token": ft_raw},
        ).status_code
        == 401
    )

    # Expired feed token -> 401
    exp_resp = client.post(
        "/api/v1/threat-intel/feed-tokens",
        json={"name": "fw-exp"},
        headers=alpha,
    )
    exp_id = exp_resp.json()["token_id"]
    exp_raw = exp_resp.json()["token"]
    tok_row = test_db.query(ThreatFeedToken).filter_by(token_id=exp_id).first()
    tok_row.expires_at = datetime.now(timezone.utc) - timedelta(minutes=2)
    test_db.commit()
    assert (
        client.get(
            "/api/v1/threat-intel/blocklist",
            headers={"Authorization": f"Bearer {exp_raw}"},
        ).status_code
        == 401
    )
