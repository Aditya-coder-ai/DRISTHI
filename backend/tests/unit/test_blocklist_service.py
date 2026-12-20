"""Unit tests for BlocklistService aggregation, anti-self-DoS hygiene, allowlists, and STIX 2.1."""

from datetime import datetime, timedelta, timezone
import json

from backend.app.models.incident import Incident
from backend.app.models.tenant import Tenant
from backend.app.schemas.threat_intel import BlocklistRuleCreate, BlocklistRuleType, ThreatFeedConfigUpdate
from backend.app.services.blocklist_service import BlocklistService, compute_etag


def _seed_tenant_and_incidents(db):
    now = datetime(2026, 12, 19, 12, 0, 0, tzinfo=timezone.utc)
    db.add(Tenant(tenant_id="tenant-a", name="Alpha Corp"))
    db.add(
        Incident(
            id="inc-crit-1",
            tenant_id="tenant-a",
            attacker_ip="203.0.113.10",
            status="open",
            severity="CRITICAL",
            risk_score=95,
            mitre_techniques=["T1078", "T1552.001"],
            summary="Critical pivot",
            first_seen_at=now - timedelta(hours=3),
            last_seen_at=now - timedelta(hours=1),
        )
    )
    db.add(
        Incident(
            id="inc-high-dup",
            tenant_id="tenant-a",
            attacker_ip="203.0.113.10",
            status="investigating",
            severity="HIGH",
            risk_score=72,
            mitre_techniques=["T1110.001", "T1078"],
            summary="Earlier brute force",
            first_seen_at=now - timedelta(hours=6),
            last_seen_at=now - timedelta(hours=2),
        )
    )
    db.add(
        Incident(
            id="inc-high-v6",
            tenant_id="tenant-a",
            attacker_ip="2001:db8::42",
            status="open",
            severity="HIGH",
            risk_score=78,
            mitre_techniques=["T1059"],
            summary="IPv6 attacker",
            first_seen_at=now - timedelta(hours=2),
            last_seen_at=now - timedelta(minutes=30),
        )
    )
    # Excluded by default severity / status / TTL
    db.add_all(
        [
            Incident(
                id="inc-susp",
                tenant_id="tenant-a",
                attacker_ip="192.0.2.20",
                status="open",
                severity="SUSPICIOUS",
                risk_score=35,
                summary="Suspicious",
                first_seen_at=now - timedelta(hours=1),
                last_seen_at=now - timedelta(hours=1),
            ),
            Incident(
                id="inc-noise",
                tenant_id="tenant-a",
                attacker_ip="192.0.2.21",
                status="open",
                severity="NOISE",
                risk_score=10,
                summary="Noise",
                first_seen_at=now - timedelta(hours=1),
                last_seen_at=now - timedelta(hours=1),
            ),
            Incident(
                id="inc-fp",
                tenant_id="tenant-a",
                attacker_ip="192.0.2.22",
                status="false_positive",
                severity="CRITICAL",
                risk_score=99,
                summary="False positive",
                first_seen_at=now - timedelta(hours=1),
                last_seen_at=now - timedelta(hours=1),
            ),
            Incident(
                id="inc-res",
                tenant_id="tenant-a",
                attacker_ip="192.0.2.23",
                status="resolved",
                severity="HIGH",
                risk_score=75,
                summary="Resolved",
                first_seen_at=now - timedelta(hours=1),
                last_seen_at=now - timedelta(hours=1),
            ),
            Incident(
                id="inc-old",
                tenant_id="tenant-a",
                attacker_ip="192.0.2.24",
                status="open",
                severity="CRITICAL",
                risk_score=90,
                summary="Expired",
                first_seen_at=now - timedelta(hours=300),
                last_seen_at=now - timedelta(hours=200),
            ),
            Incident(
                id="inc-bad-ip",
                tenant_id="tenant-a",
                attacker_ip="not-an-ip",
                status="open",
                severity="CRITICAL",
                risk_score=90,
                summary="Malformed",
                first_seen_at=now - timedelta(hours=1),
                last_seen_at=now - timedelta(hours=1),
            ),
        ]
    )
    db.commit()
    return now


def test_severity_status_ttl_filtering_and_deduplication(test_db):
    now = _seed_tenant_and_incidents(test_db)
    svc = BlocklistService(test_db, "tenant-a")

    entries, meta = svc.build_blocklist(now=now)
    indicators = [e["indicator"] for e in entries]
    assert indicators == ["203.0.113.10", "2001:db8::42"]
    assert meta["count"] == 2

    # Verify merged duplicate incidents for 203.0.113.10
    v4 = entries[0]
    assert v4["highest_severity"] == "CRITICAL"
    assert v4["max_risk_score"] == 95
    assert v4["incident_count"] == 2
    assert v4["mitre_techniques"] == ["T1078", "T1110.001", "T1552.001"]
    assert v4["first_seen_at"] == now - timedelta(hours=6)
    assert v4["last_seen_at"] == now - timedelta(hours=1)

    # include_resolved=True adds 192.0.2.23
    svc.update_config(ThreatFeedConfigUpdate(include_resolved=True))
    res_entries, _ = svc.build_blocklist(now=now)
    assert "192.0.2.23" in [e["indicator"] for e in res_entries]
    assert "192.0.2.22" not in [e["indicator"] for e in res_entries]  # false_positive ALWAYS excluded

    # min_severity override to SUSPICIOUS adds 192.0.2.20, still drops NOISE
    susp_entries, _ = svc.build_blocklist(min_severity_override="SUSPICIOUS", now=now)
    susp_ips = {e["indicator"] for e in susp_entries}
    assert "192.0.2.20" in susp_ips
    assert "192.0.2.21" not in susp_ips


def test_anti_self_dos_hygiene_and_private_ip_opt_in(test_db):
    now = datetime(2026, 12, 19, 12, 0, 0, tzinfo=timezone.utc)
    test_db.add(Tenant(tenant_id="tenant-a", name="Alpha Corp"))

    dangerous_and_private = [
        "127.0.0.1",
        "::1",
        "169.254.169.254",
        "fe80::1",
        "0.0.0.0",
        "::",
        "224.0.0.1",
        "255.255.255.255",
        "10.0.0.5",
        "192.168.1.10",
        "172.16.0.9",
        "100.64.0.1",
        "fc00::1",
    ]
    for idx, ip in enumerate(dangerous_and_private):
        test_db.add(
            Incident(
                id=f"inc-hyg-{idx}",
                tenant_id="tenant-a",
                attacker_ip=ip,
                status="open",
                severity="CRITICAL",
                risk_score=95,
                summary="Hygiene check",
                first_seen_at=now - timedelta(minutes=10),
                last_seen_at=now - timedelta(minutes=5),
            )
        )
    test_db.commit()

    svc = BlocklistService(test_db, "tenant-a")
    # Also add unsafe supernet manual block rules
    svc.create_rule(BlocklistRuleCreate(rule_type=BlocklistRuleType.BLOCK, cidr_or_ip="0.0.0.0/0", reason="bad"))
    svc.create_rule(BlocklistRuleCreate(rule_type=BlocklistRuleType.BLOCK, cidr_or_ip="127.0.0.1", reason="bad"))
    svc.create_rule(BlocklistRuleCreate(rule_type=BlocklistRuleType.BLOCK, cidr_or_ip="10.1.2.3", reason="priv"))

    # Default include_private_ips=False -> ALL dropped
    default_entries, _ = svc.build_blocklist(now=now)
    assert default_entries == []

    # Opt in include_private_ips=True -> RFC1918/CGNAT/ULA allowed, loopback/link-local/unspecified/multicast/reserved/supernet STILL dropped
    svc.update_config(ThreatFeedConfigUpdate(include_private_ips=True))
    priv_entries, _ = svc.build_blocklist(now=now)
    priv_ips = {e["indicator"] for e in priv_entries}
    assert priv_ips == {"10.0.0.5", "10.1.2.3", "192.168.1.10", "172.16.0.9", "100.64.0.1", "fc00::1"}


def test_allowlist_precedence_and_cidr_subtraction(test_db):
    now = datetime(2026, 12, 19, 12, 0, 0, tzinfo=timezone.utc)
    test_db.add(Tenant(tenant_id="tenant-a", name="Alpha Corp"))
    test_db.add(
        Incident(
            id="inc-alw-1",
            tenant_id="tenant-a",
            attacker_ip="198.51.100.25",
            status="open",
            severity="CRITICAL",
            risk_score=92,
            summary="Corporate VPN test",
            first_seen_at=now - timedelta(minutes=10),
            last_seen_at=now - timedelta(minutes=5),
        )
    )
    test_db.commit()

    svc = BlocklistService(test_db, "tenant-a")
    svc.create_rule(BlocklistRuleCreate(rule_type=BlocklistRuleType.BLOCK, cidr_or_ip="198.51.100.25"))
    svc.create_rule(BlocklistRuleCreate(rule_type=BlocklistRuleType.BLOCK, cidr_or_ip="203.0.113.0/24"))
    svc.create_rule(BlocklistRuleCreate(rule_type=BlocklistRuleType.ALLOW, cidr_or_ip="198.51.100.0/24", reason="corp-vpn"))
    svc.create_rule(BlocklistRuleCreate(rule_type=BlocklistRuleType.ALLOW, cidr_or_ip="203.0.113.0/25", reason="scanner"))

    entries, _ = svc.build_blocklist(now=now, sort_for_text=True)
    ips = [e["indicator"] for e in entries]
    assert "198.51.100.25" not in ips
    assert ips == ["203.0.113.128/25"]


def test_renderers_stix_2_1_and_deterministic_etag(test_db):
    now = _seed_tenant_and_incidents(test_db)
    svc = BlocklistService(test_db, "tenant-a")

    text_entries, meta = svc.build_blocklist(now=now, sort_for_text=True)
    raw_text_1 = svc.render_text(text_entries, meta, include_comments=False)
    raw_text_2 = svc.render_text(text_entries, meta, include_comments=False)
    assert raw_text_1 == raw_text_2
    assert raw_text_1.decode("utf-8") == "203.0.113.10\n2001:db8::42\n"
    assert compute_etag(raw_text_1) == compute_etag(raw_text_2)

    commented = svc.render_text(text_entries, meta, include_comments=True).decode("utf-8")
    assert commented.startswith("# DRISHTI EDL Blocklist Feed")

    json_entries, json_meta = svc.build_blocklist(now=now, sort_for_text=False)
    raw_json = svc.render_json(json_entries, json_meta)
    parsed_json = json.loads(raw_json)
    assert parsed_json["count"] == 2
    assert parsed_json["entries"][0]["indicator"] == "203.0.113.10"

    raw_stix_1 = svc.render_stix_bundle(json_entries, json_meta)
    raw_stix_2 = svc.render_stix_bundle(json_entries, json_meta)
    assert compute_etag(raw_stix_1) == compute_etag(raw_stix_2)
    bundle = json.loads(raw_stix_1)
    assert bundle["type"] == "bundle"
    assert bundle["id"].startswith("bundle--")
    assert len(bundle["objects"]) == 2
    v4_obj = next(o for o in bundle["objects"] if "ipv4-addr" in o["pattern"])
    v6_obj = next(o for o in bundle["objects"] if "ipv6-addr" in o["pattern"])
    assert v4_obj["spec_version"] == "2.1"
    assert v4_obj["pattern"] == "[ipv4-addr:value = '203.0.113.10']"
    assert v4_obj["indicator_types"] == ["malicious-activity"]
    assert v4_obj["confidence"] == 95
    assert any(r["external_id"] == "T1078" for r in v4_obj["external_references"])
    assert v6_obj["pattern"] == "[ipv6-addr:value = '2001:db8::42']"
