"""Unit tests for the Breadcrumb Bait Artifact Generator and metadata redaction."""

from backend.app.models.asset import DeceptiveAsset
from backend.app.models.honeytoken import Honeytoken
from backend.app.schemas.breadcrumb import ArtifactFormat, sanitize_breadcrumb_metadata
from backend.app.services.breadcrumb_artifact_generator import generate_breadcrumb_artifact


def _make_asset(asset_id: str, asset_type: str, name: str, metadata: dict) -> DeceptiveAsset:
    return DeceptiveAsset(
        asset_id=asset_id,
        tenant_id="tenant-apex-001",
        name=name,
        asset_type=asset_type,
        environment="production",
        status="active",
        config_metadata=metadata,
    )


def _make_token(token_id: str, token_type: str, masked: str = "masked****value") -> Honeytoken:
    return Honeytoken(
        token_id=token_id,
        tenant_id="tenant-apex-001",
        asset_id="db-001",
        token_type=token_type,
        name="Synthetic Decoy",
        token_value_masked=masked,
        token_hash="a" * 64,
        status="active",
        token_metadata={},
    )


def test_ssh_to_db_generates_env_file():
    ssh = _make_asset("ssh-001", "ssh_honeypot", "SSH Bastion", {"hostname": "finance-server.internal", "port": 2222})
    db = _make_asset("db-001", "database_honeypot", "Finance DB", {"hostname": "pg-fin.internal", "port_pg": 5432})
    tok = _make_token("htk-db-01", "database_credential")
    raw_creds = {
        "username": "fin_backup_ro",
        "password": "SyntheticTestPassValue!",
        "database": "payroll_2026",
        "connection_string": "postgresql://fin_backup_ro:SyntheticTestPassValue!@old-host:5432/payroll_2026",
    }

    art = generate_breadcrumb_artifact(ssh, db, tok, "/home/admin/.env", raw_credentials=raw_creds)

    assert art.artifact_type == ArtifactFormat.ENV_FILE.value
    assert art.filename == ".env"
    assert art.target_host == "pg-fin.internal"
    assert art.target_port == 5432
    assert art.contains_plaintext_secret is True
    assert "DB_HOST=pg-fin.internal" in art.content
    assert "DB_PORT=5432" in art.content
    assert "DB_NAME=payroll_2026" in art.content
    assert "DB_USER=fin_backup_ro" in art.content
    assert "DB_PASSWORD=SyntheticTestPassValue!" in art.content
    assert "pg-fin.internal:5432/payroll_2026" in art.content
    # Ensure bait file does not tip off an attacker with deception labels
    lowered = art.content.lower()
    assert "canary" not in lowered
    assert "honeytoken" not in lowered
    assert "drishti" not in lowered


def test_ftp_to_db_generates_db_backup_conf():
    ftp = _make_asset("ftp-001", "ftp_honeypot", "Backup FTP", {"hostname": "ftp.internal", "port": 2121})
    db = _make_asset("db-001", "database_honeypot", "Finance DB", {"hostname": "db-cluster.internal", "port_pg": 5432})
    tok = _make_token("htk-db-02", "database_credential")
    raw_creds = {"username": "backup_svc", "password": "SyntheticDbBackupValue", "database": "ledger_db"}

    art = generate_breadcrumb_artifact(ftp, db, tok, "/ftp/db_backup.conf", raw_credentials=raw_creds)

    assert art.artifact_type == ArtifactFormat.DB_BACKUP_CONF.value
    assert art.filename == "db_backup.conf"
    assert "[database]" in art.content
    assert "host = db-cluster.internal" in art.content
    assert "port = 5432" in art.content
    assert "user = backup_svc" in art.content
    assert "password = SyntheticDbBackupValue" in art.content
    assert "[backup]" in art.content


def test_web_to_ftp_and_ssh_generates_web_config_notes():
    web = _make_asset("web-001", "http_honeypot", "Admin Portal", {"hostname": "web.internal", "port": 8080})
    ftp = _make_asset("ftp-001", "ftp_honeypot", "Corp FTP", {"hostname": "ftp-corp.internal", "port": 2121, "service": "ftp"})
    ssh = _make_asset("ssh-001", "ssh_honeypot", "Corp SSH", {"hostname": "ssh-corp.internal", "port": 2222, "service": "ssh"})

    ftp_art = generate_breadcrumb_artifact(
        web,
        ftp,
        _make_token("htk-ftp-01", "custom"),
        "/admin/config",
        raw_credentials={"username": "ftp_ops", "password": "SyntheticFtpPassValue"},
    )
    assert ftp_art.artifact_type == ArtifactFormat.WEB_CONFIG_NOTE.value
    assert "service: FTP" in ftp_art.content
    assert "endpoint: ftp://ftp-corp.internal:2121" in ftp_art.content
    assert "username: ftp_ops" in ftp_art.content
    assert "password: SyntheticFtpPassValue" in ftp_art.content

    ssh_art = generate_breadcrumb_artifact(
        web,
        ssh,
        _make_token("htk-ssh-01", "ssh_credential"),
        "/admin/notes",
        raw_credentials={"username": "ssh_ops", "password": "SyntheticSshPassValue", "public_key": "ssh-rsa SYNTHETICKEY"},
    )
    assert ssh_art.artifact_type == ArtifactFormat.WEB_CONFIG_NOTE.value
    assert "service: SSH" in ssh_art.content
    assert "endpoint: ssh://ssh-corp.internal:2222" in ssh_art.content
    assert "public_key: ssh-rsa SYNTHETICKEY" in ssh_art.content


def test_existing_token_without_raw_creds_returns_placeholder_template():
    ssh = _make_asset("ssh-001", "ssh_honeypot", "SSH Bastion", {"port": 2222})
    db = _make_asset("db-001", "database_honeypot", "Finance DB", {"hostname": "pg.internal", "port_pg": 5432})
    tok = _make_token("htk-existing-99", "database_credential", masked="db_usr:****")

    art = generate_breadcrumb_artifact(ssh, db, tok, "/home/admin/.env", raw_credentials=None)

    assert art.contains_plaintext_secret is False
    assert "<PLANTED_USER_FOR_htk-existing-99>" in art.content
    assert "<PLANTED_SECRET_FOR_htk-existing-99>" in art.content
    assert "db_usr:****" in (art.note or "")


def test_aws_and_api_token_env_templates():
    ssh = _make_asset("ssh-001", "ssh_honeypot", "SSH Bastion", {"port": 2222})
    db = _make_asset("cloud-001", "database_honeypot", "Cloud Target", {"hostname": "api.internal", "port": 443})

    aws_art = generate_breadcrumb_artifact(
        ssh,
        db,
        _make_token("htk-aws-01", "aws_iam"),
        "/home/admin/.env",
        raw_credentials={"access_key_id": "SYNTHETIC-KEY-001", "secret_access_key": "SyntheticSecretVal", "region": "eu-west-1"},
    )
    assert "AWS_ACCESS_KEY_ID=SYNTHETIC-KEY-001" in aws_art.content
    assert "AWS_SECRET_ACCESS_KEY=SyntheticSecretVal" in aws_art.content
    assert "AWS_DEFAULT_REGION=eu-west-1" in aws_art.content

    api_art = generate_breadcrumb_artifact(
        ssh,
        db,
        _make_token("htk-api-01", "api_token"),
        "/home/admin/.env",
        raw_credentials={"token": "synthetic_bearer_val"},
    )
    assert "API_BEARER_TOKEN=synthetic_bearer_val" in api_art.content


def test_sanitize_breadcrumb_metadata_redacts_nested_secrets():
    dirty = {
        "host": "db.internal",
        "port": 5432,
        "db_password": "ShouldBeRedactedValue",
        "api_key": "ShouldAlsoBeRedacted",
        "connection_string": "postgresql://user:pass@db/main",
        "nested": {"private_key": "synthetic-key-data", "safe_note": "ok"},
    }

    clean = sanitize_breadcrumb_metadata(dirty)

    assert clean["host"] == "db.internal"
    assert clean["port"] == 5432
    assert "db_password" not in clean
    assert clean["db_password_redacted"] is True
    assert clean["db_password_length"] == len("ShouldBeRedactedValue")
    assert "api_key" not in clean
    assert clean["api_key_redacted"] is True
    assert "connection_string" not in clean
    assert clean["connection_string_redacted"] is True
    assert "private_key" not in clean["nested"]
    assert clean["nested"]["private_key_redacted"] is True
    assert clean["nested"]["safe_note"] == "ok"
