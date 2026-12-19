"""Unit tests for RL feature extraction and reward computation."""

from datetime import datetime, timedelta, timezone
import numpy as np

from backend.app.models.attacker import AttackerProfile
from backend.app.models.breadcrumb import BreadcrumbLink, LateralMovementIncident
from backend.app.models.event import AttackEvent
from backend.app.models.honeytoken import Honeytoken
from backend.app.models.incident import Incident
from backend.app.models.mitre import MitreMapping
from backend.app.models.session import AttackerSession
from backend.app.models.tenant import Tenant
from backend.app.services.rl_service import RLService
from rl_engine.features import is_automated_scanner, normalize_asset_type
from rl_engine.reward import (
    ABRUPT_DISCONNECT_PENALTY,
    BOT_WASTE_CROSS_SERVICE_PENALTY,
    BOT_WASTE_LURE_OR_DEPTH_PENALTY,
    CROSS_SERVICE_PIVOT_BONUS,
    DWELL_STEP_CAP_SEC,
    DWELL_WEIGHT_PER_SEC,
    HONEYTOKEN_INTERACTION_BONUS,
    MITRE_STEP_CAP,
    MITRE_TECHNIQUE_BONUS,
    compute_reward,
)
from rl_engine.schemas import STATE_DIM, DeceptionAction, SessionState


def test_normalize_asset_type_variants():
    assert normalize_asset_type("ssh") == "ssh"
    assert normalize_asset_type("SSH_HONEYPOT") == "ssh"
    assert normalize_asset_type("cowrie") == "ssh"
    assert normalize_asset_type("ftp_honeypot") == "ftp"
    assert normalize_asset_type("http") == "web"
    assert normalize_asset_type("http_honeypot") == "web"
    assert normalize_asset_type("postgresql") == "database"
    assert normalize_asset_type("mysql") == "database"
    assert normalize_asset_type("database_honeypot") == "database"
    assert normalize_asset_type("weird-sensor") == "unknown"


def test_session_state_vector_shape_and_bounds():
    state = SessionState(
        asset_type="database",
        session_duration_sec=5000.0,
        event_count=999,
        command_rate=250.0,
        auth_failure_ratio=0.75,
        unique_mitre_techniques_count=20,
        honeytoken_accessed=True,
        cross_service_pivot_detected=True,
        current_risk_score=92.5,
        previous_action_id=int(DeceptionAction.SURFACE_CROSS_SERVICE_BAIT),
    )
    vec = state.to_vector()
    assert vec.shape == (STATE_DIM,)
    assert np.all(np.isfinite(vec))
    assert np.all(vec >= 0.0) and np.all(vec <= 1.0)
    # Asset one-hot = database (index 3)
    assert vec[:4].tolist() == [0.0, 0.0, 0.0, 1.0]
    # Flags and capped normalized metrics
    assert vec[4] == 1.0
    assert vec[5] == 1.0
    assert vec[6] == 1.0
    assert vec[7] == 0.75
    assert vec[8] == 1.0
    assert vec[9] == 1.0
    assert vec[10] == 1.0
    assert np.isclose(vec[11], 0.925)
    # Previous action one-hot = SURFACE_CROSS_SERVICE_BAIT (index 4 -> vec[16])
    assert vec[12 + 4] == 1.0
    assert np.isclose(vec[12:].sum(), 1.0)


def test_feature_extraction_from_real_db_models(test_db):
    now = datetime.now(timezone.utc)
    start = now - timedelta(seconds=120)

    test_db.add(Tenant(tenant_id="tenant-rl-feat", name="Feature Test Tenant"))
    test_db.add(
        AttackerProfile(
            attacker_id="atk-feat-01",
            tenant_id="tenant-rl-feat",
            source_ip="198.51.100.42",
            first_seen=start,
            last_seen=now,
            risk_score=40.0,
        )
    )
    sess = AttackerSession(
        session_id="sess-feat-01",
        tenant_id="tenant-rl-feat",
        attacker_id="atk-feat-01",
        source_ip="198.51.100.42",
        first_seen=start,
        last_seen=now,
        services_accessed=["ssh", "database"],
        event_count=4,
        status="active",
    )
    test_db.add(sess)
    inc = Incident(
        id="inc-feat-01",
        tenant_id="tenant-rl-feat",
        attacker_ip="198.51.100.42",
        status="open",
        severity="HIGH",
        risk_score=78,
        summary="Test kill chain",
        first_seen_at=start,
        last_seen_at=now,
    )
    test_db.add(inc)

    ev1 = AttackEvent(
        event_id="evt-feat-1",
        tenant_id="tenant-rl-feat",
        session_id=sess.session_id,
        incident_id=inc.id,
        source_ip="198.51.100.42",
        source_service="ssh",
        asset_id="ssh-feat-01",
        event_type="login_failed",
        status="failed",
        severity="low",
        threat_score=10,
        timestamp=start,
        activity={},
        metadata_={},
    )
    ev2 = AttackEvent(
        event_id="evt-feat-2",
        tenant_id="tenant-rl-feat",
        session_id=sess.session_id,
        incident_id=inc.id,
        source_ip="198.51.100.42",
        source_service="ssh",
        asset_id="ssh-feat-01",
        event_type="login_success",
        status="success",
        severity="medium",
        threat_score=30,
        timestamp=start + timedelta(seconds=20),
        activity={},
        metadata_={},
    )
    ev3 = AttackEvent(
        event_id="evt-feat-3",
        tenant_id="tenant-rl-feat",
        session_id=sess.session_id,
        incident_id=inc.id,
        source_ip="198.51.100.42",
        source_service="ssh",
        asset_id="ssh-feat-01",
        event_type="command_execution",
        status="executed",
        severity="high",
        threat_score=65,
        timestamp=start + timedelta(seconds=60),
        activity={"command": "cat /opt/app/.env"},
        metadata_={"canary_file_read": True},
    )
    ev4 = AttackEvent(
        event_id="evt-feat-4",
        tenant_id="tenant-rl-feat",
        session_id=sess.session_id,
        incident_id=inc.id,
        source_ip="198.51.100.42",
        source_service="database",
        asset_id="db-feat-01",
        event_type="query_execution",
        status="executed",
        severity="critical",
        threat_score=95,
        timestamp=now,
        activity={"query": "SELECT * FROM payroll"},
        metadata_={"lateral_movement_detected": True},
    )
    test_db.add_all([ev1, ev2, ev3, ev4])
    test_db.flush()

    test_db.add_all(
        [
            MitreMapping(
                event_id="evt-feat-1",
                technique_id="T1110.001",
                technique_name="Password Guessing",
                tactic="Credential Access",
                evidence="failed ssh login",
            ),
            MitreMapping(
                event_id="evt-feat-3",
                technique_id="T1552.001",
                technique_name="Credentials In Files",
                tactic="Credential Access",
                evidence="read .env",
            ),
            MitreMapping(
                event_id="evt-feat-4",
                technique_id="T1552.001",  # duplicate should be deduplicated
                technique_name="Credentials In Files",
                tactic="Credential Access",
                evidence="reused creds",
            ),
            MitreMapping(
                event_id="evt-feat-4",
                technique_id="T1078",
                technique_name="Valid Accounts",
                tactic="Lateral Movement",
                evidence="db pivot",
            ),
        ]
    )
    test_db.commit()

    svc = RLService(test_db, tenant_id="tenant-rl-feat")
    state, latest_event, asset_id = svc.extract_session_state(sess)

    assert latest_event is not None and latest_event.event_id == "evt-feat-4"
    assert asset_id == "db-feat-01"
    assert state.asset_type == "database"
    assert np.isclose(state.session_duration_sec, 120.0, atol=1.0)
    assert state.event_count == 4
    assert np.isclose(state.auth_failure_ratio, 0.5)
    assert state.unique_mitre_techniques_count == 3  # deduplicated
    assert state.honeytoken_accessed is True
    assert state.cross_service_pivot_detected is True
    assert state.current_risk_score == 95.0
    assert not is_automated_scanner(state)


def test_reward_positive_intel_and_capped_dwell():
    prev_state = SessionState(
        asset_type="ssh",
        session_duration_sec=20.0,
        event_count=3,
        command_rate=4.0,
        auth_failure_ratio=0.1,
        unique_mitre_techniques_count=1,
        honeytoken_accessed=False,
        cross_service_pivot_detected=False,
        current_risk_score=40.0,
    )
    next_state = SessionState(
        asset_type="ssh",
        session_duration_sec=200.0,  # delta=180s -> capped at 60s
        event_count=8,
        command_rate=5.0,
        auth_failure_ratio=0.1,
        unique_mitre_techniques_count=7,  # +6 new TTPs -> capped at MITRE_STEP_CAP
        honeytoken_accessed=True,
        cross_service_pivot_detected=True,
        current_risk_score=95.0,
        previous_action_id=int(DeceptionAction.SURFACE_CROSS_SERVICE_BAIT),
    )

    bd = compute_reward(prev_state, DeceptionAction.SURFACE_CROSS_SERVICE_BAIT, next_state, done=False)
    assert np.isclose(bd.dwell_time_bonus, DWELL_STEP_CAP_SEC * DWELL_WEIGHT_PER_SEC)
    assert np.isclose(bd.mitre_technique_bonus, min(MITRE_STEP_CAP, 6 * MITRE_TECHNIQUE_BONUS))
    assert np.isclose(bd.honeytoken_bonus, HONEYTOKEN_INTERACTION_BONUS)
    assert np.isclose(bd.cross_service_pivot_bonus, CROSS_SERVICE_PIVOT_BONUS)
    assert bd.abrupt_disconnect_penalty == 0.0
    assert bd.bot_waste_penalty == 0.0
    assert bd.total > 0.0


def test_reward_penalizes_abrupt_disconnect_and_bot_waste():
    bot_state = SessionState(
        asset_type="ssh",
        session_duration_sec=5.0,
        event_count=18,
        command_rate=40.0,
        auth_failure_ratio=0.95,
        unique_mitre_techniques_count=0,
        honeytoken_accessed=False,
        cross_service_pivot_detected=False,
        current_risk_score=20.0,
    )
    bot_next = bot_state.model_copy(update={"session_duration_sec": 12.0, "event_count": 26})

    bd_lure = compute_reward(bot_state, DeceptionAction.INJECT_LURE_FILE, bot_next, done=False)
    assert bd_lure.dwell_time_bonus == 0.0
    assert bd_lure.bot_waste_penalty == BOT_WASTE_LURE_OR_DEPTH_PENALTY
    assert bd_lure.total < 0.0

    bd_depth = compute_reward(bot_state, DeceptionAction.INCREASE_DECEPTION_DEPTH, bot_next, done=False)
    assert bd_depth.bot_waste_penalty == BOT_WASTE_LURE_OR_DEPTH_PENALTY

    bd_bait = compute_reward(bot_state, DeceptionAction.SURFACE_CROSS_SERVICE_BAIT, bot_next, done=False)
    assert bd_bait.bot_waste_penalty == BOT_WASTE_CROSS_SERVICE_PENALTY

    human_state = SessionState(
        asset_type="ssh",
        session_duration_sec=30.0,
        event_count=3,
        command_rate=3.0,
        auth_failure_ratio=0.0,
        unique_mitre_techniques_count=1,
    )
    bd_tarpit_spook = compute_reward(
        human_state,
        DeceptionAction.APPLY_LIGHT_TARPIT,
        human_state.model_copy(update={"session_duration_sec": 31.0}),
        done=True,
        abrupt_disconnect=True,
    )
    assert bd_tarpit_spook.abrupt_disconnect_penalty == ABRUPT_DISCONNECT_PENALTY

    bd_passive_end = compute_reward(
        human_state,
        DeceptionAction.OBSERVE_PASSIVE,
        human_state.model_copy(update={"session_duration_sec": 31.0}),
        done=True,
        abrupt_disconnect=True,
    )
    assert bd_passive_end.abrupt_disconnect_penalty == 0.0
