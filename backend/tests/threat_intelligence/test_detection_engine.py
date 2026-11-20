"""Comprehensive tests for Rule-Based Detection Engine (Person 3, Module A) and MITRE Mapping."""

from datetime import datetime, timezone, timedelta
import uuid
import pytest

from backend.app.threat_intelligence.consumer import ThreatEventConsumer
from backend.app.threat_intelligence.detection.engine import ThreatDetectionEngine
from backend.app.threat_intelligence.detection.schemas import RuleConfig
from backend.app.threat_intelligence.mitre.mapper import MitreAttackMapper
from backend.app.threat_intelligence.schemas import IntelligenceEvent, ThreatEventCategory


@pytest.fixture
def consumer():
    return ThreatEventConsumer()


@pytest.fixture
def engine(consumer):
    return ThreatDetectionEngine(consumer=consumer)


@pytest.fixture
def mitre_mapper():
    return MitreAttackMapper()


def make_event(
    tenant_id: str = "tenant-apex-001",
    source_ip: str = "198.51.100.50",
    source_service: str = "ssh",
    event_type: str = "login_failed",
    event_category: ThreatEventCategory = ThreatEventCategory.AUTHENTICATION,
    activity: dict = None,
    honeytoken_id: str = None,
    trigger_type: str = None,
    timestamp: datetime = None,
    status: str = "failed",
    username: str = None,
) -> IntelligenceEvent:
    act = activity or {}
    user = username or act.get("username")
    return IntelligenceEvent(
        event_id=str(uuid.uuid4()),
        tenant_id=tenant_id,
        timestamp=timestamp or datetime.now(timezone.utc),
        source_ip=source_ip,
        source_service=source_service,
        asset_id=f"{source_service}-decoy-01",
        event_type=event_type,
        event_category=event_category,
        activity=act,
        username=user,
        status=status,
        honeytoken_id=honeytoken_id,
        trigger_type=trigger_type,
    )


# ------------------------------------------------------------------------------
# SSH Detection Rules
# ------------------------------------------------------------------------------

def test_ssh_brute_force_detection(engine, mitre_mapper):
    ip = "198.51.100.11"
    for _ in range(2):
        evt = make_event(source_ip=ip, source_service="ssh", event_type="login_failed", activity={"username": "root"})
        detections = engine.process_event(evt)
        assert len(detections) == 0

    evt3 = make_event(source_ip=ip, source_service="ssh", event_type="login_failed", activity={"username": "root"})
    detections = engine.process_event(evt3)
    assert len(detections) >= 1
    assert any(d.rule_id == "RULE-SSH-001" for d in detections)
    d = next(d for d in detections if d.rule_id == "RULE-SSH-001")
    assert d.severity == "high"
    assert d.detection_category == "SSH"

    # Verify MITRE mapping for SSH brute force
    mitre_matches = mitre_mapper.map_event(evt3)
    assert any(m.technique_id == "T1110.001" for m in mitre_matches)


def test_ssh_privileged_command_detection(engine, mitre_mapper):
    evt = make_event(
        source_ip="198.51.100.12",
        source_service="ssh",
        event_type="command_execution",
        event_category=ThreatEventCategory.COMMAND_EXECUTION,
        status="executed",
        activity={"command": "sudo cat /etc/shadow"},
    )
    detections = engine.process_event(evt)
    assert len(detections) >= 1
    d = next(d for d in detections if d.rule_id == "RULE-SSH-002")
    assert d.severity == "high"

    # Verify MITRE mapping
    mitre_matches = mitre_mapper.map_event(evt)
    assert any(m.technique_id == "T1059.004" for m in mitre_matches)


def test_ssh_user_spraying_detection(engine):
    ip = "198.51.100.13"
    users = ["admin", "root", "oracle"]
    detections = []
    for u in users:
        evt = make_event(source_ip=ip, source_service="ssh", event_type="login_failed", username=u, activity={"username": u})
        detections = engine.process_event(evt)

    assert any(d.rule_id == "RULE-SSH-003" for d in detections)
    d = next(d for d in detections if d.rule_id == "RULE-SSH-003")
    assert d.severity == "high"


# ------------------------------------------------------------------------------
# FTP Detection Rules
# ------------------------------------------------------------------------------

def test_ftp_brute_force_detection(engine):
    ip = "198.51.100.21"
    for _ in range(2):
        evt = make_event(source_ip=ip, source_service="ftp", event_type="login_failed", activity={"username": "ftpuser"})
        assert len(engine.process_event(evt)) == 0

    evt3 = make_event(source_ip=ip, source_service="ftp", event_type="login_failed", activity={"username": "ftpuser"})
    detections = engine.process_event(evt3)
    assert any(d.rule_id == "RULE-FTP-001" for d in detections)


def test_ftp_directory_traversal_detection(engine):
    evt = make_event(
        source_ip="198.51.100.22",
        source_service="ftp",
        event_type="directory_access",
        event_category=ThreatEventCategory.FILE_TRANSFER,
        activity={"path": "/public/../../etc/passwd"},
    )
    detections = engine.process_event(evt)
    assert any(d.rule_id == "RULE-FTP-002" for d in detections)
    d = next(d for d in detections if d.rule_id == "RULE-FTP-002")
    assert d.severity == "high"


def test_ftp_decoy_file_download_detection(engine, mitre_mapper):
    evt = make_event(
        source_ip="198.51.100.23",
        source_service="ftp",
        event_type="file_download",
        event_category=ThreatEventCategory.FILE_TRANSFER,
        status="success",
        activity={"filename": "payroll_2026.csv"},
    )
    detections = engine.process_event(evt)
    assert any(d.rule_id == "RULE-FTP-003" for d in detections)
    d = next(d for d in detections if d.rule_id == "RULE-FTP-003")
    assert d.severity == "high"

    # Verify MITRE exfiltration mapping
    mitre_matches = mitre_mapper.map_event(evt)
    assert any(m.technique_id == "T1048" for m in mitre_matches)


# ------------------------------------------------------------------------------
# HTTP Detection Rules
# ------------------------------------------------------------------------------

def test_web_path_reconnaissance_detection(engine):
    evt = make_event(
        source_ip="198.51.100.31",
        source_service="web",
        event_type="http_request",
        activity={"path": "/admin.php", "status_code": 404},
    )
    detections = engine.process_event(evt)
    assert any(d.rule_id == "RULE-WEB-001" for d in detections)


def test_web_injection_detection(engine, mitre_mapper):
    evt = make_event(
        source_ip="198.51.100.32",
        source_service="web",
        event_type="http_request",
        activity={"path": "/login?username=admin' OR '1'='1", "method": "POST"},
    )
    detections = engine.process_event(evt)
    assert any(d.rule_id == "RULE-WEB-002" for d in detections)
    d = next(d for d in detections if d.rule_id == "RULE-WEB-002")
    assert d.severity == "high"

    # Verify MITRE exploit public-facing app mapping
    mitre_matches = mitre_mapper.map_event(evt)
    assert any(m.technique_id == "T1190" for m in mitre_matches)


def test_web_brute_force_detection(engine):
    ip = "198.51.100.33"
    for _ in range(2):
        evt = make_event(source_ip=ip, source_service="web", event_type="login_failed", activity={"path": "/api/login", "status_code": 401})
        engine.process_event(evt)

    evt3 = make_event(source_ip=ip, source_service="web", event_type="login_failed", activity={"path": "/api/login", "status_code": 401})
    detections = engine.process_event(evt3)
    assert any(d.rule_id == "RULE-WEB-003" for d in detections)


# ------------------------------------------------------------------------------
# Database Detection Rules
# ------------------------------------------------------------------------------

def test_db_brute_force_detection(engine):
    ip = "198.51.100.41"
    for _ in range(2):
        evt = make_event(source_ip=ip, source_service="database", event_type="login_failed", activity={"username": "postgres"})
        assert len(engine.process_event(evt)) == 0

    evt3 = make_event(source_ip=ip, source_service="database", event_type="login_failed", activity={"username": "postgres"})
    detections = engine.process_event(evt3)
    assert any(d.rule_id == "RULE-DB-001" for d in detections)


def test_db_enumeration_detection(engine):
    evt = make_event(
        source_ip="198.51.100.42",
        source_service="database",
        event_type="query_execution",
        activity={"query": "SELECT table_name FROM information_schema.tables"},
    )
    detections = engine.process_event(evt)
    assert any(d.rule_id == "RULE-DB-002" for d in detections)


def test_db_sensitive_schema_access_detection(engine):
    evt = make_event(
        source_ip="198.51.100.43",
        source_service="database",
        event_type="query_execution",
        activity={"query": "SELECT username, password_hash FROM user_credentials"},
    )
    detections = engine.process_event(evt)
    assert any(d.rule_id == "RULE-DB-003" for d in detections)
    d = next(d for d in detections if d.rule_id == "RULE-DB-003")
    assert d.severity == "high"


# ------------------------------------------------------------------------------
# Honeytoken Detection Rules
# ------------------------------------------------------------------------------

def test_canary_credential_activation_detection(engine, mitre_mapper):
    evt = make_event(
        source_ip="198.51.100.51",
        source_service="ssh",
        event_type="canary_triggered",
        event_category=ThreatEventCategory.HONEYTOKEN_ACTIVATION,
        honeytoken_id="ht-aws-canary-001",
        activity={"token_name": "prod_deployer_key"},
    )
    detections = engine.process_event(evt)
    assert any(d.rule_id == "RULE-HT-001" for d in detections)
    d = next(d for d in detections if d.rule_id == "RULE-HT-001")
    assert d.severity == "critical"

    # Verify MITRE valid accounts mapping
    mitre_matches = mitre_mapper.map_event(evt)
    assert any(m.technique_id == "T1078" for m in mitre_matches)


def test_credential_reuse_lateral_movement_detection(engine):
    ip = "198.51.100.52"
    # Step 1: Login on SSH with admin
    evt1 = make_event(source_ip=ip, source_service="ssh", event_type="login_success", activity={"username": "svc_backup"})
    engine.process_event(evt1)

    # Step 2: Same IP reuses svc_backup on FTP decoy
    evt2 = make_event(source_ip=ip, source_service="ftp", event_type="credential_reuse", trigger_type="credential_reuse", activity={"username": "svc_backup"})
    detections = engine.process_event(evt2)
    assert any(d.rule_id == "RULE-HT-002" for d in detections)
    d = next(d for d in detections if d.rule_id == "RULE-HT-002")
    assert d.severity == "critical"


# ------------------------------------------------------------------------------
# Tenant Isolation & Deduplication Cooldown
# ------------------------------------------------------------------------------

def test_multi_tenant_isolation_in_detection(engine):
    # Tenant A fails twice (threshold is 3)
    for _ in range(2):
        evt_a = make_event(tenant_id="tenant-A", source_ip="198.51.100.99", source_service="ssh", event_type="login_failed", activity={"username": "root"})
        engine.process_event(evt_a)

    # Tenant B fails once with same IP
    evt_b = make_event(tenant_id="tenant-B", source_ip="198.51.100.99", source_service="ssh", event_type="login_failed", activity={"username": "root"})
    detections_b = engine.process_event(evt_b)
    # Tenant B has only 1 attempt, must NOT trigger rule RULE-SSH-001
    assert not any(d.rule_id == "RULE-SSH-001" for d in detections_b)


def test_rule_cooldown_deduplication(engine):
    ip = "198.51.100.88"
    # Trigger RULE-SSH-002
    evt1 = make_event(source_ip=ip, source_service="ssh", event_type="command_execution", activity={"command": "sudo whoami"})
    det1 = engine.process_event(evt1)
    assert any(d.rule_id == "RULE-SSH-002" for d in det1)

    # Immediate second identical command within cooldown window (60s) must be suppressed
    evt2 = make_event(source_ip=ip, source_service="ssh", event_type="command_execution", activity={"command": "sudo id"})
    det2 = engine.process_event(evt2)
    assert not any(d.rule_id == "RULE-SSH-002" for d in det2)


def test_disabled_rule_does_not_fire(engine):
    engine.configure_rule(RuleConfig(rule_id="RULE-SSH-002", enabled=False))
    evt = make_event(source_ip="198.51.100.77", source_service="ssh", event_type="command_execution", activity={"command": "sudo su"})
    detections = engine.process_event(evt)
    assert not any(d.rule_id == "RULE-SSH-002" for d in detections)
