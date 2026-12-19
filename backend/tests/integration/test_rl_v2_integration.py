"""Integration tests for AttackEvent + MitreMapping -> LinUCB v2, isolation, and v1/v2 replay."""

from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient

from backend.app.models.asset import DeceptiveAsset
from backend.app.models.event import AttackEvent
from backend.app.models.mitre import MitreMapping
from backend.app.models.rl import RLDecisionLog, RLExperienceLog, RLTenantPolicy
from backend.app.models.session import AttackerSession
from backend.app.models.tenant import Tenant
from backend.app.schemas.rl import RLDecideResponse, RLDecisionLogItem
from backend.app.services.rl_service import RLService
from backend.app.websocket.manager import ws_manager
from rl_engine.attack_features import STATE_DIM_V2
from rl_engine.policies import AdaptiveRLPolicy, load_policy_artifact
from rl_engine.policies_v2 import AdaptiveRLPolicyV2, load_policy_v2_artifact
from rl_engine.schemas import STATE_DIM, DeceptionAction


def _seed_attack_sessions_with_mitre(db):
    now = datetime.now(timezone.utc)
    start = now - timedelta(seconds=90)
    db.add_all(
        [
            Tenant(tenant_id="tenant-v2-a", name="Tenant V2 A"),
            Tenant(tenant_id="tenant-v2-b", name="Tenant V2 B"),
            DeceptiveAsset(
                asset_id="v2-ssh-a",
                tenant_id="tenant-v2-a",
                name="SSH A",
                asset_type="ssh_honeypot",
                status="active",
            ),
            DeceptiveAsset(
                asset_id="v2-db-a",
                tenant_id="tenant-v2-a",
                name="DB A",
                asset_type="database_honeypot",
                status="active",
            ),
            DeceptiveAsset(
                asset_id="v2-ssh-b",
                tenant_id="tenant-v2-b",
                name="SSH B",
                asset_type="ssh_honeypot",
                status="active",
            ),
        ]
    )
    sess_a = AttackerSession(
        session_id="sess-v2-a",
        tenant_id="tenant-v2-a",
        source_ip="203.0.113.15",
        first_seen=start,
        last_seen=now,
        services_accessed=["ssh", "database"],
        event_count=3,
        status="active",
    )
    sess_b = AttackerSession(
        session_id="sess-v2-b",
        tenant_id="tenant-v2-b",
        source_ip="198.51.100.40",
        first_seen=start,
        last_seen=now,
        services_accessed=["ssh"],
        event_count=1,
        status="active",
    )
    db.add_all([sess_a, sess_b])

    ev_a1 = AttackEvent(
        event_id="evt-v2-a1",
        tenant_id="tenant-v2-a",
        session_id=sess_a.session_id,
        source_ip="203.0.113.15",
        source_service="ssh",
        asset_id="v2-ssh-a",
        event_type="login_success",
        status="success",
        severity="medium",
        threat_score=35,
        timestamp=start,
        activity={},
        metadata_={},
    )
    ev_a2 = AttackEvent(
        event_id="evt-v2-a2",
        tenant_id="tenant-v2-a",
        session_id=sess_a.session_id,
        source_ip="203.0.113.15",
        source_service="database",
        asset_id="v2-db-a",
        event_type="credential_reuse",
        status="executed",
        severity="critical",
        threat_score=95,
        timestamp=now - timedelta(seconds=30),
        activity={"query": "SELECT * FROM payroll"},
        metadata_={"canary_triggered": True, "lateral_movement_detected": True},
    )
    ev_a3 = AttackEvent(
        event_id="evt-v2-a3",
        tenant_id="tenant-v2-a",
        session_id=sess_a.session_id,
        source_ip="203.0.113.15",
        source_service="database",
        asset_id="v2-db-a",
        event_type="session_heartbeat",  # intentionally has NO MitreMapping
        status="attempt",
        severity="low",
        threat_score=5,
        timestamp=now,
        activity={},
        metadata_={},
    )
    ev_b1 = AttackEvent(
        event_id="evt-v2-b1",
        tenant_id="tenant-v2-b",
        session_id=sess_b.session_id,
        source_ip="198.51.100.40",
        source_service="ssh",
        asset_id="v2-ssh-b",
        event_type="login_failed",
        status="failed",
        severity="low",
        threat_score=10,
        timestamp=now,
        activity={},
        metadata_={},
    )
    db.add_all([ev_a1, ev_a2, ev_a3, ev_b1])
    db.flush()

    # Actual DRISHTI MITRE mappings: multiple mappings on ev_a2 & multi-tactic T1078
    db.add_all(
        [
            MitreMapping(
                event_id=ev_a1.event_id,
                technique_id="T1078",
                technique_name="Valid Accounts",
                tactic="Initial Access / Defense Evasion",
                confidence=0.95,
                evidence="bait login",
            ),
            MitreMapping(
                event_id=ev_a2.event_id,
                technique_id="T1078",
                technique_name="Valid Accounts",
                tactic="Initial Access / Defense Evasion / Lateral Movement",
                confidence=0.97,
                evidence="reused bait token",
            ),
            MitreMapping(
                event_id=ev_a2.event_id,
                technique_id="T1552.001",
                technique_name="Unsecured Credentials: Credentials In Files",
                tactic="Credential Access",
                confidence=0.95,
                evidence="read .env",
            ),
            MitreMapping(
                event_id=ev_a2.event_id,
                technique_id="T1021",
                technique_name="Remote Services",
                tactic="Lateral Movement",
                confidence=0.90,
                evidence="db pivot",
            ),
            MitreMapping(
                event_id=ev_b1.event_id,
                technique_id="T1110.001",
                technique_name="Brute Force: Password Guessing",
                tactic="Credential Access",
                confidence=0.90,
                evidence="tenant B failed ssh",
            ),
        ]
    )
    db.commit()
    return sess_a, sess_b


def test_mitre_extraction_tenant_isolation_and_v2_api_lifecycle(client: TestClient, test_db):
    sess_a, sess_b = _seed_attack_sessions_with_mitre(test_db)
    alpha = {"X-Tenant-ID": "tenant-v2-a"}
    beta = {"X-Tenant-ID": "tenant-v2-b"}

    # Verify tenant-scoped extraction populates exact multi-tactic & frequency stats
    svc_a = RLService(test_db, "tenant-v2-a")
    state_a, _, _ = svc_a.extract_session_state(sess_a)
    assert state_a.observed_techniques == ["T1078", "T1552.001", "T1021"]
    assert state_a.technique_counts == {"T1078": 2, "T1552.001": 1, "T1021": 1}
    assert state_a.tactic_counts["Initial Access"] == 2
    assert state_a.tactic_counts["Defense Evasion"] == 2
    assert state_a.tactic_counts["Lateral Movement"] == 2
    assert state_a.tactic_counts["Credential Access"] == 1
    assert "T1110.001" not in state_a.observed_techniques  # Tenant B isolated

    svc_b = RLService(test_db, "tenant-v2-b")
    state_b, _, _ = svc_b.extract_session_state(sess_b)
    assert state_b.observed_techniques == ["T1110.001"]
    assert "T1552.001" not in state_b.observed_techniques

    # Switch Tenant A to linucb_v2 (shadow mode) and capture WebSocket broadcast
    broadcasts = []
    orig_broadcast = ws_manager.broadcast_sync
    ws_manager.broadcast_sync = lambda frame: broadcasts.append(frame)
    try:
        patch_v2 = client.patch(
            "/api/v1/rl/policy",
            json={"policy_type": "linucb_v2", "execution_mode": "shadow", "online_learning_enabled": True},
            headers=alpha,
        )
        assert patch_v2.status_code == 200
        assert patch_v2.json()["policy_type"] == "linucb_v2"

        dec = client.post("/api/v1/rl/decide", json={"session_id": sess_a.session_id}, headers=alpha)
    finally:
        ws_manager.broadcast_sync = orig_broadcast
    assert dec.status_code == 200
    body = dec.json()
    assert body["policy_type"] == "linucb_v2"
    assert body["execution_mode"] == "shadow"
    assert body["action"] == "OBSERVE_PASSIVE"
    assert body["state_snapshot"]["observed_techniques"] == ["T1078", "T1552.001", "T1021"]
    assert "schema=2.0" in body["reasoning"]
    assert body["ineligible_reasons"]["ESCALATE_CONTAINMENT"] == "requires_active_mode"

    # Stored decision vector has 51 dims (v2 schema) and persists ineligible_reasons
    log_row = test_db.query(RLDecisionLog).filter_by(decision_id=body["decision_id"]).first()
    assert len(log_row.state_vector) == STATE_DIM_V2
    assert log_row.ineligible_reasons == body["ineligible_reasons"]

    # GET /api/v1/rl/decisions exposes ineligible_reasons cleanly
    listed = client.get("/api/v1/rl/decisions", headers=alpha)
    assert listed.status_code == 200
    listed_item = next(it for it in listed.json()["items"] if it["decision_id"] == body["decision_id"])
    assert listed_item["ineligible_reasons"] == body["ineligible_reasons"]

    # WebSocket rl.action_selected includes secret-free ineligible_reasons with no cross-tenant asset IDs
    rl_frames = [f for f in broadcasts if f.get("type") == "rl.action_selected"]
    assert len(rl_frames) == 1
    ws_reasons = rl_frames[0]["data"]["ineligible_reasons"]
    assert ws_reasons == body["ineligible_reasons"]
    ws_serialized = str(ws_reasons).lower()
    assert "v2-ssh-b" not in ws_serialized
    assert "password" not in ws_serialized
    assert "secret" not in ws_serialized
    assert "token" not in ws_serialized

    # Feedback updates Tenant A's v2 model_state only (51-dim)
    fb = client.post(
        "/api/v1/rl/feedback",
        json={"session_id": sess_a.session_id, "decision_id": body["decision_id"], "done": False},
        headers=alpha,
    )
    assert fb.status_code == 201
    assert fb.json()["model_updated"] is True
    exp_row = test_db.query(RLExperienceLog).filter_by(decision_id=body["decision_id"]).first()
    assert len(exp_row.state_vector) == STATE_DIM_V2

    pol_a_row = test_db.query(RLTenantPolicy).filter_by(tenant_id="tenant-v2-a").first()
    assert pol_a_row.model_state["policy_type"] == "linucb_v2"
    assert pol_a_row.model_state["state_dim"] == STATE_DIM_V2

    # Switching Tenant A back to v1 clears incompatible v2 model_state cleanly (never mixes weights)
    patch_v1 = client.patch(
        "/api/v1/rl/policy",
        json={"policy_type": "linucb"},
        headers=alpha,
    )
    assert patch_v1.status_code == 200
    assert patch_v1.json()["has_custom_model_state"] is False
    dec_v1 = client.post("/api/v1/rl/decide", json={"session_id": sess_a.session_id}, headers=alpha)
    assert dec_v1.status_code == 200
    assert dec_v1.json()["ineligible_reasons"] == {}
    log_v1 = test_db.query(RLDecisionLog).filter_by(decision_id=dec_v1.json()["decision_id"]).first()
    assert len(log_v1.state_vector) == STATE_DIM
    assert log_v1.ineligible_reasons == {}
    assert dec_v1.json()["policy_type"] == "linucb"

    # Tenant B remains untouched before making its own request
    assert test_db.query(RLDecisionLog).filter_by(tenant_id="tenant-v2-b").count() == 0

    # Tenant B (single asset only) in v2 shadow mode masks both containment & cross-service bait
    client.patch(
        "/api/v1/rl/policy",
        json={"policy_type": "linucb_v2", "execution_mode": "shadow"},
        headers=beta,
    )
    dec_b = client.post("/api/v1/rl/decide", json={"session_id": sess_b.session_id}, headers=beta)
    assert dec_b.status_code == 200
    reasons_b = dec_b.json()["ineligible_reasons"]
    assert reasons_b["ESCALATE_CONTAINMENT"] == "requires_active_mode"
    assert reasons_b["SURFACE_CROSS_SERVICE_BAIT"] == "no_secondary_asset"
    assert "v2-ssh-a" not in str(reasons_b)
    assert "v2-db-a" not in str(reasons_b)

    # Tenant B cannot request decisions for Tenant A's session
    assert client.post("/api/v1/rl/decide", json={"session_id": sess_a.session_id}, headers=beta).status_code == 403

    # Legacy DB row with ineligible_reasons=None coerces cleanly to {} in API schemas
    log_v1_dict = log_v1.to_dict()
    log_v1_dict["ineligible_reasons"] = None
    assert RLDecisionLogItem.model_validate(log_v1_dict).ineligible_reasons == {}
    assert (
        RLDecideResponse(
            decision_id=log_v1.decision_id,
            tenant_id=log_v1.tenant_id,
            session_id=log_v1.session_id,
            action=log_v1.executed_action,
            action_id=log_v1.executed_action_id,
            recommended_action=log_v1.recommended_action,
            recommended_action_id=log_v1.recommended_action_id,
            confidence=log_v1.confidence,
            execution_mode=log_v1.execution_mode,
            guardrail_override=log_v1.guardrail_override,
            ineligible_reasons=None,
            policy_version=log_v1.policy_version,
            policy_type=log_v1.policy_type,
            reasoning=log_v1.reasoning,
            created_at=log_v1.created_at,
        ).ineligible_reasons
        == {}
    )


def test_historical_event_replay_v1_vs_v2(test_db):
    sess_a, _ = _seed_attack_sessions_with_mitre(test_db)
    svc = RLService(test_db, "tenant-v2-a")
    state, _, _ = svc.extract_session_state(sess_a)

    v1 = load_policy_artifact("rl_engine/artifacts/linucb_v1.json")
    v2 = load_policy_v2_artifact("rl_engine/artifacts/linucb_v2.json")

    assert state.to_vector().shape == (STATE_DIM,)
    assert state.to_vector_v2().shape == (STATE_DIM_V2,)

    d1 = v1.select_action(state, explore=False)
    d2 = v2.select_action(
        state,
        explore=False,
        eligible_actions=[DeceptionAction.OBSERVE_PASSIVE, DeceptionAction.INCREASE_DECEPTION_DEPTH],
    )
    assert d1.policy_type == "linucb"
    assert d2.policy_type == "linucb_v2"
    assert d2.action in {DeceptionAction.OBSERVE_PASSIVE, DeceptionAction.INCREASE_DECEPTION_DEPTH}
