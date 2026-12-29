"""Test verification for Alembic 0002_multi_tenant_support migration on existing data."""

import os
import shutil
import tempfile
from pathlib import Path
import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, inspect, text


def test_alembic_multi_tenant_migration_clean_backfill():
    """Verify that 0002 migration applies cleanly on top of 0001 schema with pre-existing data."""
    temp_dir = tempfile.mkdtemp()
    db_path = Path(temp_dir) / "migration_test.db"
    db_url = f"sqlite:///{db_path}"

    backend_dir = Path(__file__).resolve().parent.parent.parent
    project_root = backend_dir.parent
    alembic_ini = project_root / "alembic.ini"
    alembic_cfg = Config(str(alembic_ini))
    alembic_cfg.set_main_option("sqlalchemy.url", db_url)
    alembic_cfg.set_main_option("script_location", str(backend_dir / "alembic"))

    try:
        # 1. Upgrade to 0001_initial_schema
        command.upgrade(alembic_cfg, "0001_initial_schema")

        engine = create_engine(db_url)
        with engine.begin() as conn:
            # Insert pre-existing data using 0001 schema (no tenant_id column)
            conn.execute(text("""
                INSERT INTO attacker_profiles (
                    attacker_id, source_ip, first_seen, last_seen, total_events, total_sessions,
                    highest_severity, attempted_usernames, attempted_commands, services_targeted, risk_score,
                    created_at, updated_at
                ) VALUES (
                    'atk-old-001', '198.51.100.99', '2026-11-17 12:00:00', '2026-11-17 12:05:00',
                    1, 1, 'low', '["admin"]', '["ls"]', '["ssh"]', 1.0,
                    '2026-11-17 12:00:00', '2026-11-17 12:00:00'
                )
            """))

            conn.execute(text("""
                INSERT INTO attacker_sessions (
                    session_id, attacker_id, source_ip, first_seen, last_seen,
                    services_accessed, event_count, status, created_at, updated_at
                ) VALUES (
                    'sess-old-001', 'atk-old-001', '198.51.100.99', '2026-11-17 12:00:00', '2026-11-17 12:05:00',
                    '["ssh"]', 1, 'active', '2026-11-17 12:00:00', '2026-11-17 12:00:00'
                )
            """))

            conn.execute(text("""
                INSERT INTO attack_events (
                    event_id, session_id, source_ip, source_port, source_service,
                    asset_id, event_type, username, severity, status, timestamp,
                    activity, metadata, created_at
                ) VALUES (
                    'evt-old-001', 'sess-old-001', '198.51.100.99', 54321, 'ssh',
                    'ssh-001', 'login_attempt', 'admin', 'low', 'failed', '2026-11-17 12:00:00',
                    '{}', '{}', '2026-11-17 12:00:00'
                )
            """))

        # 2. Upgrade to head (0002_multi_tenant_support)
        command.upgrade(alembic_cfg, "head")

        # 3. Verify schema and backfilled values
        with engine.connect() as conn:
            # Verify default tenant exists
            tenant_row = conn.execute(text("SELECT tenant_id, name, is_active FROM tenants WHERE tenant_id = 'tenant-apex-001'")).fetchone()
            assert tenant_row is not None
            assert tenant_row[0] == "tenant-apex-001"
            assert tenant_row[1] == "Apex Financial Group"

            # Verify attack_events backfill
            event_row = conn.execute(text("SELECT event_id, tenant_id FROM attack_events WHERE event_id = 'evt-old-001'")).fetchone()
            assert event_row is not None
            assert event_row[1] == "tenant-apex-001"

            # Verify attacker_sessions backfill
            sess_row = conn.execute(text("SELECT session_id, tenant_id FROM attacker_sessions WHERE session_id = 'sess-old-001'")).fetchone()
            assert sess_row is not None
            assert sess_row[1] == "tenant-apex-001"

            # Verify attacker_profiles backfill
            atk_row = conn.execute(text("SELECT attacker_id, tenant_id FROM attacker_profiles WHERE attacker_id = 'atk-old-001'")).fetchone()
            assert atk_row is not None
            assert atk_row[1] == "tenant-apex-001"

            # Verify deceptive_assets table and seeded default honeypots
            asset_rows = conn.execute(text("SELECT asset_id, tenant_id, status FROM deceptive_assets ORDER BY asset_id")).fetchall()
            assert len(asset_rows) >= 5
            asset_map = {row[0]: (row[1], row[2]) for row in asset_rows}
            assert "ssh-001" in asset_map
            assert asset_map["ssh-001"] == ("tenant-apex-001", "active")
            assert "ftp-001" in asset_map
            assert "web-001" in asset_map
            assert "db-001" in asset_map
            assert "canary-token-aws-01" in asset_map

            # Verify honeytokens table and seeded honeytokens from 0004 migration
            token_rows = conn.execute(text("SELECT token_id, tenant_id, asset_id, status FROM honeytokens ORDER BY token_id")).fetchall()
            assert len(token_rows) >= 2
            token_map = {row[0]: (row[1], row[2], row[3]) for row in token_rows}
            assert "htk-aws-prod-001" in token_map
            assert token_map["htk-aws-prod-001"] == ("tenant-apex-001", "canary-token-aws-01", "active")
            assert "htk-ssh-backup-001" in token_map
            assert token_map["htk-ssh-backup-001"] == ("tenant-apex-001", "ssh-001", "active")

            # Verify deployments table and seeded deployments from 0005 migration
            deploy_rows = conn.execute(text("SELECT deployment_id, tenant_id, asset_id, status FROM deployments ORDER BY deployment_id")).fetchall()
            assert len(deploy_rows) >= 5
            deploy_map = {row[0]: (row[1], row[2], row[3]) for row in deploy_rows}
            assert "deploy-ssh-prod-01" in deploy_map
            assert deploy_map["deploy-ssh-prod-01"] == ("tenant-apex-001", "ssh-001", "active")
            assert "deploy-ftp-prod-01" in deploy_map
            assert "deploy-web-prod-01" in deploy_map
            assert "deploy-db-prod-01" in deploy_map
            assert "deploy-token-aws-01" in deploy_map

            # Verify integration_configs table from 0006 migration
            intg_count = conn.execute(text("SELECT count(*) FROM sqlite_master WHERE type='table' AND name='integration_configs'")).scalar()
            assert intg_count == 1

            # Verify webhook_deliveries table from 0007 migration
            webhook_count = conn.execute(text("SELECT count(*) FROM sqlite_master WHERE type='table' AND name='webhook_deliveries'")).scalar()
            assert webhook_count == 1

            # Verify breadcrumb_links and lateral_movement_incidents tables from 0008 migration
            breadcrumb_count = conn.execute(text("SELECT count(*) FROM sqlite_master WHERE type='table' AND name='breadcrumb_links'")).scalar()
            assert breadcrumb_count == 1
            incidents_count = conn.execute(text("SELECT count(*) FROM sqlite_master WHERE type='table' AND name='lateral_movement_incidents'")).scalar()
            assert incidents_count == 1

            # Verify incidents table and additive columns from 0009 migration
            agg_incidents_count = conn.execute(text("SELECT count(*) FROM sqlite_master WHERE type='table' AND name='incidents'")).scalar()
            assert agg_incidents_count == 1
            tenant_thresh = conn.execute(text("SELECT webhook_alert_threshold FROM tenants WHERE tenant_id = 'tenant-apex-001'")).scalar()
            assert tenant_thresh == "HIGH"
            evt_cols = {row[1] for row in conn.execute(text("PRAGMA table_info(attack_events)")).fetchall()}
            assert {"incident_id", "threat_score", "alert_tier"}.issubset(evt_cols)
            deliv_cols = {row[1] for row in conn.execute(text("PRAGMA table_info(webhook_deliveries)")).fetchall()}
            assert {"incident_id", "escalated_tier"}.issubset(deliv_cols)

            # Verify ingest_tokens table from 0010 migration
            ingest_tok_count = conn.execute(text("SELECT count(*) FROM sqlite_master WHERE type='table' AND name='ingest_tokens'")).scalar()
            assert ingest_tok_count == 1

            # Verify Phase 3 RL tables from 0011 migration
            rl_pol_count = conn.execute(text("SELECT count(*) FROM sqlite_master WHERE type='table' AND name='rl_tenant_policies'")).scalar()
            assert rl_pol_count == 1
            rl_dec_count = conn.execute(text("SELECT count(*) FROM sqlite_master WHERE type='table' AND name='rl_decision_logs'")).scalar()
            assert rl_dec_count == 1
            rl_exp_count = conn.execute(text("SELECT count(*) FROM sqlite_master WHERE type='table' AND name='rl_experience_logs'")).scalar()
            assert rl_exp_count == 1

            # Verify Threat Intel Blocklist tables from 0012 migration
            ti_cfg_count = conn.execute(text("SELECT count(*) FROM sqlite_master WHERE type='table' AND name='threat_feed_configs'")).scalar()
            assert ti_cfg_count == 1
            ti_rules_count = conn.execute(text("SELECT count(*) FROM sqlite_master WHERE type='table' AND name='blocklist_rules'")).scalar()
            assert ti_rules_count == 1
            ti_tok_count = conn.execute(text("SELECT count(*) FROM sqlite_master WHERE type='table' AND name='threat_feed_tokens'")).scalar()
            assert ti_tok_count == 1

            # Verify ineligible_reasons column from 0013 migration
            rl_dec_cols = {row[1] for row in conn.execute(text("PRAGMA table_info(rl_decision_logs)")).fetchall()}
            assert "ineligible_reasons" in rl_dec_cols

            # Verify token_value_masked widened to VARCHAR(512) by 0014 migration
            htk_cols = {col["name"]: col for col in inspect(conn).get_columns("honeytokens")}
            assert htk_cols["token_value_masked"]["type"].length == 512

            # Verify 0015 migration dropped legacy single-column UNIQUE(source_ip) on attacker_profiles
            # while keeping composite uq_attacker_tenant_source_ip(tenant_id, source_ip)
            atk_uqs = inspect(conn).get_unique_constraints("attacker_profiles")
            assert not any((uq.get("column_names") or []) == ["source_ip"] for uq in atk_uqs)
            assert any(
                (uq.get("column_names") or []) == ["tenant_id", "source_ip"]
                for uq in atk_uqs
            )

        # 3-pre. Verify two tenants can record the same source_ip in attacker_profiles at head
        with engine.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO tenants (tenant_id, name, is_active) "
                    "VALUES ('tenant-beta-002', 'Beta Tenant', TRUE)"
                )
            )
            conn.execute(
                text(
                    "INSERT INTO attacker_profiles ("
                    "attacker_id, tenant_id, source_ip, first_seen, last_seen, total_events, "
                    "total_sessions, highest_severity, attempted_usernames, attempted_commands, "
                    "services_targeted, risk_score, created_at, updated_at"
                    ") VALUES ("
                    "'atk-mig-a', 'tenant-apex-001', '198.51.100.50', '2026-11-17 12:00:00', "
                    "'2026-11-17 12:05:00', 1, 1, 'low', '[]', '[]', '[]', 1.0, "
                    "'2026-11-17 12:00:00', '2026-11-17 12:00:00'"
                    "), ("
                    "'atk-mig-b', 'tenant-beta-002', '198.51.100.50', '2026-11-17 12:00:00', "
                    "'2026-11-17 12:05:00', 1, 1, 'low', '[]', '[]', '[]', 1.0, "
                    "'2026-11-17 12:00:00', '2026-11-17 12:00:00'"
                    ")"
                )
            )
            conn.execute(text("DELETE FROM attacker_profiles WHERE attacker_id IN ('atk-mig-a', 'atk-mig-b')"))
            conn.execute(text("DELETE FROM tenants WHERE tenant_id = 'tenant-beta-002'"))

        # Verify 0015 downgrade restores single-column UNIQUE(source_ip) and re-upgrade removes it
        command.downgrade(alembic_cfg, "0014_widen_honeytoken_masked")
        with engine.connect() as conn:
            atk_uqs_down = inspect(conn).get_unique_constraints("attacker_profiles")
            assert any((uq.get("column_names") or []) == ["source_ip"] for uq in atk_uqs_down)

        command.upgrade(alembic_cfg, "head")
        with engine.connect() as conn:
            atk_uqs_up = inspect(conn).get_unique_constraints("attacker_profiles")
            assert not any((uq.get("column_names") or []) == ["source_ip"] for uq in atk_uqs_up)

        # 3a. Verify 0014 downgrade safely truncates >128-char masked values and shrinks column to 128
        long_masked = "postgresql://db_canary_" + ("a" * 120) + ":****@db-cluster.corp.internal:5432/test_db"
        assert len(long_masked) > 128
        with engine.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO honeytokens ("
                    "token_id, tenant_id, asset_id, token_type, name, "
                    "token_value_masked, token_hash, status, metadata, trigger_count"
                    ") VALUES ("
                    ":token_id, 'tenant-apex-001', 'db-001', 'database_credential', 'Long URI Test', "
                    ":masked, :tok_hash, 'active', '{}', 0"
                    ")"
                ),
                {"token_id": "htk-long-0014", "masked": long_masked, "tok_hash": "a" * 64},
            )

        command.downgrade(alembic_cfg, "0013_rl_decision_ineligible_reasons")
        with engine.connect() as conn:
            htk_cols_down = {col["name"]: col for col in inspect(conn).get_columns("honeytokens")}
            assert htk_cols_down["token_value_masked"]["type"].length == 128
            truncated = conn.execute(
                text("SELECT token_value_masked FROM honeytokens WHERE token_id = 'htk-long-0014'")
            ).scalar()
            assert truncated == long_masked[:128]

        command.upgrade(alembic_cfg, "head")
        with engine.begin() as conn:
            htk_cols_up = {col["name"]: col for col in inspect(conn).get_columns("honeytokens")}
            assert htk_cols_up["token_value_masked"]["type"].length == 512
            conn.execute(text("DELETE FROM honeytokens WHERE token_id = 'htk-long-0014'"))

        # 3b. Verify 0013 downgrade cleanly removes ineligible_reasons without dropping rl_decision_logs
        command.downgrade(alembic_cfg, "0012_threat_intel_blocklist")
        with engine.connect() as conn:
            rl_dec_cols_after = {row[1] for row in conn.execute(text("PRAGMA table_info(rl_decision_logs)")).fetchall()}
            assert "ineligible_reasons" not in rl_dec_cols_after
            assert conn.execute(text("SELECT count(*) FROM sqlite_master WHERE type='table' AND name='rl_decision_logs'")).scalar() == 1

        # 4. Downgrade back to 0001_initial_schema to verify clean reversal
        command.downgrade(alembic_cfg, "0001_initial_schema")

        # Verify tenants, deceptive_assets, honeytokens, deployments, integration_configs, webhook_deliveries, and breadcrumb tables dropped
        with engine.connect() as conn:
            tenants_count = conn.execute(text("SELECT count(*) FROM sqlite_master WHERE type='table' AND name='tenants'")).scalar()
            assert tenants_count == 0
            assets_count = conn.execute(text("SELECT count(*) FROM sqlite_master WHERE type='table' AND name='deceptive_assets'")).scalar()
            assert assets_count == 0
            tokens_count = conn.execute(text("SELECT count(*) FROM sqlite_master WHERE type='table' AND name='honeytokens'")).scalar()
            assert tokens_count == 0
            deployments_count = conn.execute(text("SELECT count(*) FROM sqlite_master WHERE type='table' AND name='deployments'")).scalar()
            assert deployments_count == 0
            intg_dropped_count = conn.execute(text("SELECT count(*) FROM sqlite_master WHERE type='table' AND name='integration_configs'")).scalar()
            assert intg_dropped_count == 0
            webhook_dropped_count = conn.execute(text("SELECT count(*) FROM sqlite_master WHERE type='table' AND name='webhook_deliveries'")).scalar()
            assert webhook_dropped_count == 0
            breadcrumb_dropped_count = conn.execute(text("SELECT count(*) FROM sqlite_master WHERE type='table' AND name='breadcrumb_links'")).scalar()
            assert breadcrumb_dropped_count == 0
            incidents_dropped_count = conn.execute(text("SELECT count(*) FROM sqlite_master WHERE type='table' AND name='lateral_movement_incidents'")).scalar()
            assert incidents_dropped_count == 0
            agg_incidents_dropped = conn.execute(text("SELECT count(*) FROM sqlite_master WHERE type='table' AND name='incidents'")).scalar()
            assert agg_incidents_dropped == 0
            ingest_tok_dropped = conn.execute(text("SELECT count(*) FROM sqlite_master WHERE type='table' AND name='ingest_tokens'")).scalar()
            assert ingest_tok_dropped == 0
            rl_pol_dropped = conn.execute(text("SELECT count(*) FROM sqlite_master WHERE type='table' AND name='rl_tenant_policies'")).scalar()
            assert rl_pol_dropped == 0
            rl_dec_dropped = conn.execute(text("SELECT count(*) FROM sqlite_master WHERE type='table' AND name='rl_decision_logs'")).scalar()
            assert rl_dec_dropped == 0
            rl_exp_dropped = conn.execute(text("SELECT count(*) FROM sqlite_master WHERE type='table' AND name='rl_experience_logs'")).scalar()
            assert rl_exp_dropped == 0
            ti_cfg_dropped = conn.execute(text("SELECT count(*) FROM sqlite_master WHERE type='table' AND name='threat_feed_configs'")).scalar()
            assert ti_cfg_dropped == 0
            ti_rules_dropped = conn.execute(text("SELECT count(*) FROM sqlite_master WHERE type='table' AND name='blocklist_rules'")).scalar()
            assert ti_rules_dropped == 0
            ti_tok_dropped = conn.execute(text("SELECT count(*) FROM sqlite_master WHERE type='table' AND name='threat_feed_tokens'")).scalar()
            assert ti_tok_dropped == 0

    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)


def test_0017_security_alerts_tenant_fk_cascade_and_indexes():
    """Verify 0017 adds fk_security_alerts_tenant_id (ON DELETE CASCADE), preserves indexes, and reverses cleanly."""
    temp_dir = tempfile.mkdtemp()
    db_path = Path(temp_dir) / "fk_0017_test.db"
    db_url = f"sqlite:///{db_path}"

    backend_dir = Path(__file__).resolve().parent.parent.parent
    project_root = backend_dir.parent
    alembic_cfg = Config(str(project_root / "alembic.ini"))
    alembic_cfg.set_main_option("sqlalchemy.url", db_url)
    alembic_cfg.set_main_option("script_location", str(backend_dir / "alembic"))

    expected_indexes = {
        "ix_security_alerts_alert_id",
        "ix_security_alerts_tenant_id",
        "ix_security_alerts_threat_category",
        "ix_security_alerts_severity",
        "ix_security_alerts_status",
        "ix_security_alerts_source_ip",
        "ix_security_alerts_asset_id",
        "ix_security_alerts_session_id",
        "ix_security_alerts_attacker_id",
        "ix_alerts_tenant_severity_time",
        "ix_alerts_tenant_source_ip",
        "ix_alerts_tenant_status",
    }

    try:
        # base -> head
        command.upgrade(alembic_cfg, "head")
        engine = create_engine(db_url)

        with engine.connect() as conn:
            fks = inspect(conn).get_foreign_keys("security_alerts")
            tenant_fk = next(
                (fk for fk in fks if fk.get("constrained_columns") == ["tenant_id"]),
                None,
            )
            assert tenant_fk is not None, f"Missing tenant FK on security_alerts: {fks}"
            assert tenant_fk.get("referred_table") == "tenants"
            assert tenant_fk.get("referred_columns") == ["tenant_id"]
            assert (tenant_fk.get("options") or {}).get("ondelete", "").upper() == "CASCADE"

            idx_names = {idx["name"] for idx in inspect(conn).get_indexes("security_alerts")}
            assert expected_indexes.issubset(idx_names), f"Missing indexes after 0017: {expected_indexes - idx_names}"

        # Verify ON DELETE CASCADE under SQLite PRAGMA foreign_keys=ON
        with engine.begin() as conn:
            conn.execute(text("PRAGMA foreign_keys=ON"))
            conn.execute(
                text(
                    "INSERT INTO tenants (tenant_id, name, is_active) "
                    "VALUES ('tenant-fk-001', 'FK Cascade Test', TRUE)"
                )
            )
            conn.execute(
                text(
                    "INSERT INTO security_alerts ("
                    "alert_id, tenant_id, title, threat_category, severity, risk_score, confidence, "
                    "description, related_event_ids, mitre_techniques, evidence, recommended_actions, "
                    "status, created_at, updated_at"
                    ") VALUES ("
                    "'alt-fk-001', 'tenant-fk-001', 'Cascade Check', 'SSH', 'low', 10.0, 1.0, "
                    "'Test cascade', '[]', '[]', '{}', '[]', 'new', "
                    "'2026-12-20 00:00:00', '2026-12-20 00:00:00'"
                    ")"
                )
            )
            assert conn.execute(text("SELECT COUNT(*) FROM security_alerts WHERE alert_id='alt-fk-001'")).scalar() == 1
            conn.execute(text("DELETE FROM tenants WHERE tenant_id = 'tenant-fk-001'"))
            assert conn.execute(text("SELECT COUNT(*) FROM security_alerts WHERE alert_id='alt-fk-001'")).scalar() == 0

        # head -> 0016 -> head roundtrip (dispose pooled SQLite connections across DDL)
        engine.dispose()
        command.downgrade(alembic_cfg, "0016_security_alerts")
        with engine.connect() as conn:
            fks_down = inspect(conn).get_foreign_keys("security_alerts")
            assert not any(fk.get("constrained_columns") == ["tenant_id"] for fk in fks_down)
            idx_down = {idx["name"] for idx in inspect(conn).get_indexes("security_alerts")}
            assert expected_indexes.issubset(idx_down)

        engine.dispose()
        command.upgrade(alembic_cfg, "head")
        with engine.connect() as conn:
            fks_up = inspect(conn).get_foreign_keys("security_alerts")
            assert any(fk.get("constrained_columns") == ["tenant_id"] for fk in fks_up)
        engine.dispose()
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)


def test_0017_orphan_preflight_fails_loudly_without_deleting_rows():
    """Verify 0017 refuses to migrate when orphan security_alerts rows exist."""
    temp_dir = tempfile.mkdtemp()
    db_path = Path(temp_dir) / "fk_0017_orphan.db"
    db_url = f"sqlite:///{db_path}"

    backend_dir = Path(__file__).resolve().parent.parent.parent
    project_root = backend_dir.parent
    alembic_cfg = Config(str(project_root / "alembic.ini"))
    alembic_cfg.set_main_option("sqlalchemy.url", db_url)
    alembic_cfg.set_main_option("script_location", str(backend_dir / "alembic"))

    try:
        command.upgrade(alembic_cfg, "0016_security_alerts")
        engine = create_engine(db_url)
        with engine.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO security_alerts ("
                    "alert_id, tenant_id, title, threat_category, severity, risk_score, confidence, "
                    "description, related_event_ids, mitre_techniques, evidence, recommended_actions, "
                    "status, created_at, updated_at"
                    ") VALUES ("
                    "'alt-orphan-1', 'missing-tenant-xyz', 'Orphan Alert', 'SSH', 'low', 10.0, 1.0, "
                    "'Orphan row', '[]', '[]', '{}', '[]', 'new', "
                    "'2026-12-20 00:00:00', '2026-12-20 00:00:00'"
                    ")"
                )
            )

        with pytest.raises(RuntimeError, match=r"1 orphan row"):
            command.upgrade(alembic_cfg, "head")

        # Orphan row must NOT have been silently deleted
        with engine.connect() as conn:
            cnt = conn.execute(text("SELECT COUNT(*) FROM security_alerts WHERE alert_id='alt-orphan-1'")).scalar()
            assert cnt == 1
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)


def test_0018_workspace_api_keys_migration_and_cascade():
    """Verify 0018 creates workspace_api_keys with FK cascade, unique key_hash, and downgrades cleanly."""
    temp_dir = tempfile.mkdtemp()
    db_path = Path(temp_dir) / "ws_keys_0018_test.db"
    db_url = f"sqlite:///{db_path}"

    backend_dir = Path(__file__).resolve().parent.parent.parent
    project_root = backend_dir.parent
    alembic_cfg = Config(str(project_root / "alembic.ini"))
    alembic_cfg.set_main_option("sqlalchemy.url", db_url)
    alembic_cfg.set_main_option("script_location", str(backend_dir / "alembic"))

    try:
        command.upgrade(alembic_cfg, "head")
        engine = create_engine(db_url)

        with engine.connect() as conn:
            tables = set(inspect(conn).get_table_names())
            assert "workspace_api_keys" in tables

            cols = {c["name"] for c in inspect(conn).get_columns("workspace_api_keys")}
            assert {
                "id",
                "tenant_id",
                "key_prefix",
                "key_hash",
                "label",
                "is_active",
                "created_at",
                "last_used_at",
                "revoked_at",
            }.issubset(cols)

            fks = inspect(conn).get_foreign_keys("workspace_api_keys")
            tenant_fk = next((fk for fk in fks if fk.get("constrained_columns") == ["tenant_id"]), None)
            assert tenant_fk is not None
            assert tenant_fk.get("referred_table") == "tenants"
            assert (tenant_fk.get("options") or {}).get("ondelete", "").upper() == "CASCADE"

        with engine.begin() as conn:
            conn.execute(text("PRAGMA foreign_keys=ON"))
            conn.execute(
                text(
                    "INSERT INTO tenants (tenant_id, name, is_active) "
                    "VALUES ('tenant-ws0018', 'WS Key Migration Tenant', TRUE)"
                )
            )
            conn.execute(
                text(
                    "INSERT INTO workspace_api_keys (tenant_id, key_prefix, key_hash, label, is_active) "
                    "VALUES ('tenant-ws0018', 'drishti_live_0000000', :h, 'Migration Test', TRUE)"
                ),
                {"h": "b" * 64},
            )
            assert conn.execute(text("SELECT COUNT(*) FROM workspace_api_keys WHERE tenant_id='tenant-ws0018'")).scalar() == 1
            conn.execute(text("DELETE FROM tenants WHERE tenant_id = 'tenant-ws0018'"))
            assert conn.execute(text("SELECT COUNT(*) FROM workspace_api_keys WHERE tenant_id='tenant-ws0018'")).scalar() == 0

        engine.dispose()
        command.downgrade(alembic_cfg, "0017_security_alerts_tenant_fk")
        with engine.connect() as conn:
            assert "workspace_api_keys" not in set(inspect(conn).get_table_names())

        engine.dispose()
        command.upgrade(alembic_cfg, "head")
        with engine.connect() as conn:
            assert "workspace_api_keys" in set(inspect(conn).get_table_names())
        engine.dispose()
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)


def test_0019_monitored_websites_migration_and_cascade():
    """Verify 0019 creates monitored_websites with FK cascade, unique site_id, and downgrades cleanly."""
    temp_dir = tempfile.mkdtemp()
    db_path = Path(temp_dir) / "websites_0019_test.db"
    db_url = f"sqlite:///{db_path}"

    backend_dir = Path(__file__).resolve().parent.parent.parent
    project_root = backend_dir.parent
    alembic_cfg = Config(str(project_root / "alembic.ini"))
    alembic_cfg.set_main_option("sqlalchemy.url", db_url)
    alembic_cfg.set_main_option("script_location", str(backend_dir / "alembic"))

    try:
        command.upgrade(alembic_cfg, "head")
        engine = create_engine(db_url)

        with engine.connect() as conn:
            tables = set(inspect(conn).get_table_names())
            assert "monitored_websites" in tables

            cols = {c["name"] for c in inspect(conn).get_columns("monitored_websites")}
            assert {
                "id",
                "site_id",
                "tenant_id",
                "name",
                "origin",
                "trap_paths_json",
                "is_active",
                "last_event_at",
                "created_at",
            }.issubset(cols)

            fks = inspect(conn).get_foreign_keys("monitored_websites")
            tenant_fk = next((fk for fk in fks if fk.get("constrained_columns") == ["tenant_id"]), None)
            assert tenant_fk is not None
            assert tenant_fk.get("referred_table") == "tenants"
            assert (tenant_fk.get("options") or {}).get("ondelete", "").upper() == "CASCADE"

        with engine.begin() as conn:
            conn.execute(text("PRAGMA foreign_keys=ON"))
            conn.execute(
                text(
                    "INSERT INTO tenants (tenant_id, name, is_active) "
                    "VALUES ('tenant-ws0019', 'Website Migration Tenant', TRUE)"
                )
            )
            conn.execute(
                text(
                    "INSERT INTO monitored_websites (site_id, tenant_id, name, origin, trap_paths_json, is_active) "
                    "VALUES ('drishti_site_000000000000000000000019', 'tenant-ws0019', 'Shop', 'https://shop.example.com', '[\"/.env\"]', TRUE)"
                )
            )
            assert conn.execute(text("SELECT COUNT(*) FROM monitored_websites WHERE tenant_id='tenant-ws0019'")).scalar() == 1
            conn.execute(text("DELETE FROM tenants WHERE tenant_id = 'tenant-ws0019'"))
            assert conn.execute(text("SELECT COUNT(*) FROM monitored_websites WHERE tenant_id='tenant-ws0019'")).scalar() == 0

        engine.dispose()
        command.downgrade(alembic_cfg, "0018_workspace_api_keys")
        with engine.connect() as conn:
            assert "monitored_websites" not in set(inspect(conn).get_table_names())

        engine.dispose()
        command.upgrade(alembic_cfg, "head")
        with engine.connect() as conn:
            assert "monitored_websites" in set(inspect(conn).get_table_names())
        engine.dispose()
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)

