"""Unit tests for the 1-Command Persona Deployment Bundle Generator and Forwarder token auth."""

import logging
from unittest.mock import MagicMock, patch
import pytest
from sqlalchemy.orm import Session

from backend.app.models.breadcrumb import BreadcrumbLink
from backend.app.models.ingest_token import IngestToken
from backend.app.models.tenant import Tenant
from backend.app.schemas.ingest_token import DecoyPersona, GenerateBundleRequest
from backend.app.services.deployment_bundle_service import DeploymentBundleService
from backend.app.services.ingest_token_service import IngestTokenService
from collector.forwarder import EventForwarder

TENANT_A = "tenant-apex-001"
TENANT_B = "tenant-cyber-002"


@pytest.fixture(autouse=True)
def seed_tenants(test_db: Session):
    test_db.add_all([
        Tenant(tenant_id=TENANT_A, name="Apex Tenant", is_active=True),
        Tenant(tenant_id=TENANT_B, name="Cyber Tenant", is_active=True),
    ])
    test_db.commit()


@pytest.mark.parametrize(
    "persona,expected_services,expects_breadcrumb",
    [
        (DecoyPersona.LEGACY_STAGING_SERVER, {"ssh-honeypot", "db-honeypot", "event-forwarder"}, True),
        (DecoyPersona.CORPORATE_FILE_DROP, {"ftp-honeypot", "web-honeypot", "event-forwarder"}, False),
        (DecoyPersona.FULL_DECOY_STACK, {"ssh-honeypot", "ftp-honeypot", "web-honeypot", "db-honeypot", "event-forwarder"}, False),
    ],
)
def test_generate_bundle_personas_hardening_and_network_isolation(
    test_db: Session,
    caplog,
    persona: DecoyPersona,
    expected_services: set,
    expects_breadcrumb: bool,
):
    with caplog.at_level(logging.DEBUG):
        bundle = DeploymentBundleService(test_db, TENANT_A).generate_bundle(
            GenerateBundleRequest(
                persona=persona,
                environment="aws-vpc-prod",
                backend_url="https://drishti.example.test",
            )
        )

    assert set(bundle["services"]) == expected_services
    assert bundle["cli_command"].startswith("docker compose -f docker-compose.")
    yaml_text = bundle["docker_compose_yaml"]

    # Required env vars pre-filled
    assert "DRISHTI_BACKEND_URL=https://drishti.example.test" in yaml_text
    assert "DRISHTI_INGEST_TOKEN=" in yaml_text
    assert f"DRISHTI_PERSONA={persona.value}" in yaml_text

    # Extract raw token to verify hashing & zero log leakage
    tok_line = [ln.strip() for ln in yaml_text.splitlines() if "DRISHTI_INGEST_TOKEN=" in ln][0]
    raw_token = tok_line.split("=", 1)[1]
    assert raw_token not in caplog.text
    assert "token" not in bundle["ingest_token"]
    assert "token_hash" not in bundle["ingest_token"]

    db_tok = test_db.query(IngestToken).filter(IngestToken.id == bundle["ingest_token"]["id"]).first()
    assert db_tok is not None
    assert db_tok.token_hash == IngestTokenService.hash_token(raw_token)
    assert raw_token != db_tok.token_hash

    # Hardening & egress isolation controls
    assert 'user: "10001:10001"' in yaml_text
    assert "read_only: true" in yaml_text
    assert "cap_drop:" in yaml_text
    assert "- ALL" in yaml_text
    assert "no-new-privileges:true" in yaml_text
    assert "internal: true" in yaml_text
    assert "honeypot_internal:" in yaml_text
    assert "egress_forwarder:" in yaml_text
    # Ensure egress_forwarder is referenced once under networks: and once only under event-forwarder
    assert yaml_text.count("- egress_forwarder") == 1

    # Verify legacy-staging-server pre-seeded SSH -> DB .env breadcrumb
    if expects_breadcrumb:
        assert bundle["breadcrumb_link_id"] is not None
        brd = test_db.query(BreadcrumbLink).filter(BreadcrumbLink.id == bundle["breadcrumb_link_id"]).first()
        assert brd is not None and brd.placement_path == "/home/admin/.env"
    else:
        assert bundle["breadcrumb_link_id"] is None


def test_multi_tenant_bundle_generation_has_no_asset_id_collisions(test_db: Session):
    b_a = DeploymentBundleService(test_db, TENANT_A).generate_bundle(
        GenerateBundleRequest(persona=DecoyPersona.LEGACY_STAGING_SERVER, environment="on-prem-lan")
    )
    b_b = DeploymentBundleService(test_db, TENANT_B).generate_bundle(
        GenerateBundleRequest(persona=DecoyPersona.LEGACY_STAGING_SERVER, environment="on-prem-lan")
    )
    assert set(b_a["asset_ids"]).isdisjoint(set(b_b["asset_ids"]))


def test_event_forwarder_uses_ingest_token_header_and_auto_registers():
    synthetic_tok = "synthetic_forwarder_token_value"
    mock_resp = MagicMock(status_code=201, text="{}")
    captured = []

    def fake_post(url, json=None, headers=None):
        captured.append((url, json, headers))
        return mock_resp

    fwd = EventForwarder(
        ingest_token=synthetic_tok,
        backend_base_url="https://drishti.example.test",
        persona="legacy-staging-server",
        version="2.0.0",
        environment="aws-vpc-prod",
        asset_id="ssh-12345678",
        deployment_id="dep-12345678",
    )
    assert fwd.api_url == "https://drishti.example.test/api/v1/events/ingest"
    headers = fwd._get_headers()
    assert headers["X-Drishti-Ingest-Token"] == synthetic_tok
    assert "Authorization" not in headers
    assert "X-API-Key" not in headers

    with patch("collector.forwarder.httpx.Client") as mock_client_cls:
        mock_client = mock_client_cls.return_value.__enter__.return_value
        mock_client.post.side_effect = fake_post
        assert fwd.register_deployment() is True
        assert fwd.send_heartbeat(status="active") is True

    assert captured[0][0] == "https://drishti.example.test/api/v1/deployments/register"
    assert captured[0][1]["deploy_metadata"]["persona"] == "legacy-staging-server"
    assert captured[0][1]["version"] == "2.0.0"
    assert captured[0][2]["X-Drishti-Ingest-Token"] == synthetic_tok
    assert captured[1][0] == "https://drishti.example.test/api/v1/deployments/heartbeat"
