"""1-Command Decoy Persona Deployment Bundle Generator."""

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
import uuid

from sqlalchemy.orm import Session

from backend.app.core.logging import logger
from backend.app.models.asset import DeceptiveAsset
from backend.app.schemas.asset import AssetStatus
from backend.app.schemas.breadcrumb import BreadcrumbCreate, BreadcrumbHoneytokenGenerateSpec
from backend.app.schemas.ingest_token import (
    DecoyPersona,
    GenerateBundleRequest,
    IngestTokenCreateRequest,
)
from backend.app.services.breadcrumb_service import BreadcrumbService
from backend.app.services.ingest_token_service import IngestTokenService

PERSONA_ASSET_TEMPLATES: Dict[str, Dict[str, Any]] = {
    DecoyPersona.LEGACY_STAGING_SERVER.value: {
        "description": "SSH + PostgreSQL decoy persona pre-seeded with a linked .env breadcrumb.",
        "seed_env_breadcrumb": True,
        "assets": [
            {
                "role": "ssh",
                "name": "Legacy Staging SSH",
                "asset_type": "ssh_honeypot",
                "config_metadata": {"port": 2222, "hostname": "legacy-staging.internal", "service": "ssh"},
            },
            {
                "role": "db",
                "name": "Legacy Staging PostgreSQL",
                "asset_type": "database_honeypot",
                "config_metadata": {"port_pg": 5432, "port_my": 3306, "hostname": "staging-db.internal", "service": "database"},
            },
        ],
    },
    DecoyPersona.CORPORATE_FILE_DROP.value: {
        "description": "FTP + Web Admin Portal decoy persona.",
        "seed_env_breadcrumb": False,
        "assets": [
            {
                "role": "ftp",
                "name": "Corporate File Drop FTP",
                "asset_type": "ftp_honeypot",
                "config_metadata": {"port": 2121, "hostname": "filedrop.internal", "service": "ftp"},
            },
            {
                "role": "web",
                "name": "Corporate Admin Web Portal",
                "asset_type": "http_honeypot",
                "config_metadata": {"port": 8080, "hostname": "portal.internal", "service": "web"},
            },
        ],
    },
    DecoyPersona.FULL_DECOY_STACK.value: {
        "description": "Full 4-honeypot deception stack (SSH, FTP, Web, Database) with isolated Event Forwarder.",
        "seed_env_breadcrumb": False,
        "assets": [
            {
                "role": "ssh",
                "name": "Core SSH Honeypot",
                "asset_type": "ssh_honeypot",
                "config_metadata": {"port": 2222, "hostname": "finance-server.internal", "service": "ssh"},
            },
            {
                "role": "ftp",
                "name": "Corporate FTP Honeypot",
                "asset_type": "ftp_honeypot",
                "config_metadata": {"port": 2121, "hostname": "storage-node.internal", "service": "ftp"},
            },
            {
                "role": "web",
                "name": "Web Admin Portal Honeypot",
                "asset_type": "http_honeypot",
                "config_metadata": {"port": 8080, "hostname": "web-admin.internal", "service": "web"},
            },
            {
                "role": "db",
                "name": "Relational DB Cluster Honeypot",
                "asset_type": "database_honeypot",
                "config_metadata": {"port_pg": 5432, "port_my": 3306, "hostname": "db-cluster.internal", "service": "database"},
            },
        ],
    },
}


def _render_service_block(
    role: str,
    asset_id: str,
    bundle_id: str,
    environment: str,
    persona: str,
) -> str:
    common_hardening = [
        '    user: "10001:10001"',
        "    read_only: true",
        "    cap_drop:",
        "      - ALL",
        "    security_opt:",
        "      - no-new-privileges:true",
        "    tmpfs:",
        "      - /tmp:rw,noexec,nosuid,size=64m",
        "      - /app/var/run:rw,noexec,nosuid,size=16m",
        "    networks:",
        "      - honeypot_internal",
        "    restart: unless-stopped",
    ]
    if role == "ssh":
        lines = [
            "  ssh-honeypot:",
            "    image: drishti/platform:latest",
            f"    container_name: drishti-ssh-{bundle_id}",
            '    command: ["python", "services/ssh/runner.py", "run", "--host", "0.0.0.0", "--port", "2222"]',
            "    ports:",
            '      - "2222:2222"',
            "    volumes:",
            "      - drishti_logs:/app/var/log",
            "    environment:",
            f"      - DECEPTION_ENV={environment}",
            f"      - SSH_ASSET_ID={asset_id}",
            f"      - DRISHTI_PERSONA={persona}",
            "      - LOG_LEVEL=INFO",
            *common_hardening,
        ]
        return "\n".join(lines)

    if role == "ftp":
        lines = [
            "  ftp-honeypot:",
            "    image: drishti/platform:latest",
            f"    container_name: drishti-ftp-{bundle_id}",
            '    command: ["python", "services/ftp/runner.py", "run", "--host", "0.0.0.0", "--port", "2121"]',
            "    ports:",
            '      - "2121:2121"',
            "    volumes:",
            "      - drishti_logs:/app/var/log",
            "      - drishti_ftp_uploads:/app/services/ftp/uploads",
            "    environment:",
            f"      - DECEPTION_ENV={environment}",
            f"      - FTP_ASSET_ID={asset_id}",
            f"      - DRISHTI_PERSONA={persona}",
            "      - LOG_LEVEL=INFO",
            *common_hardening,
        ]
        return "\n".join(lines)

    if role == "web":
        lines = [
            "  web-honeypot:",
            "    image: drishti/platform:latest",
            f"    container_name: drishti-web-{bundle_id}",
            '    command: ["python", "services/web/runner.py", "run", "--host", "0.0.0.0", "--port", "8080"]',
            "    ports:",
            '      - "8080:8080"',
            "    volumes:",
            "      - drishti_logs:/app/var/log",
            "    environment:",
            f"      - DECEPTION_ENV={environment}",
            f"      - WEB_ASSET_ID={asset_id}",
            f"      - DRISHTI_PERSONA={persona}",
            "      - LOG_LEVEL=INFO",
            *common_hardening,
        ]
        return "\n".join(lines)

    # role == "db"
    lines = [
        "  db-honeypot:",
        "    image: drishti/platform:latest",
        f"    container_name: drishti-db-{bundle_id}",
        '    command: ["python", "services/database/runner.py", "run", "--host", "0.0.0.0", "--pg-port", "5432", "--mysql-port", "3306"]',
        "    ports:",
        '      - "5432:5432"',
        '      - "3306:3306"',
        "    volumes:",
        "      - drishti_logs:/app/var/log",
        "    environment:",
        f"      - DECEPTION_ENV={environment}",
        f"      - DB_ASSET_ID={asset_id}",
        f"      - DRISHTI_PERSONA={persona}",
        "      - LOG_LEVEL=INFO",
        *common_hardening,
    ]
    return "\n".join(lines)


def _render_compose_yaml(
    persona: str,
    environment: str,
    version: str,
    bundle_id: str,
    backend_url: str,
    raw_ingest_token: str,
    roles_and_assets: List[tuple[str, str]],
) -> str:
    """Renders a hardened docker-compose.yml with strict internal honeypot network isolation."""
    blocks = [
        "services:",
    ]
    for role, asset_id in roles_and_assets:
        blocks.append(_render_service_block(role, asset_id, bundle_id, environment, persona))

    primary_asset_id = roles_and_assets[0][1] if roles_and_assets else f"fwd-{bundle_id}"
    forwarder_lines = [
        "  event-forwarder:",
        "    image: drishti/platform:latest",
        f"    container_name: drishti-forwarder-{bundle_id}",
        '    command: ["python", "collector/daemon.py", "run", "--interval", "2.0"]',
        '    user: "10001:10001"',
        "    read_only: true",
        "    cap_drop:",
        "      - ALL",
        "    security_opt:",
        "      - no-new-privileges:true",
        "    tmpfs:",
        "      - /tmp:rw,noexec,nosuid,size=32m",
        "      - /app/var/run:rw,noexec,nosuid,size=16m",
        "    volumes:",
        "      - drishti_logs:/app/var/log:ro",
        "      - drishti_forwarder_data:/app/var/data",
        "    environment:",
        f"      - DECEPTION_ENV={environment}",
        f"      - DRISHTI_BACKEND_URL={backend_url}",
        f"      - DRISHTI_INGEST_TOKEN={raw_ingest_token}",
        f"      - DRISHTI_PERSONA={persona}",
        f"      - DRISHTI_ENVIRONMENT={environment}",
        f"      - DRISHTI_VERSION={version}",
        f"      - DRISHTI_ASSET_ID={primary_asset_id}",
        f"      - DRISHTI_DEPLOYMENT_ID=dep-{bundle_id}",
        "      - EVENT_BATCH_SIZE=50",
        "      - RETRY_LIMIT=5",
        "    networks:",
        "      - honeypot_internal",
        "      - egress_forwarder",
        "    restart: unless-stopped",
    ]
    blocks.append("\n".join(forwarder_lines))

    volumes_lines = [
        "volumes:",
        "  drishti_logs:",
        "  drishti_forwarder_data:",
    ]
    if any(role == "ftp" for role, _ in roles_and_assets):
        volumes_lines.append("  drishti_ftp_uploads:")
    blocks.append("\n".join(volumes_lines))

    networks_lines = [
        "networks:",
        "  honeypot_internal:",
        "    driver: bridge",
        "    internal: true",
        "  egress_forwarder:",
        "    driver: bridge",
    ]
    blocks.append("\n".join(networks_lines))
    return "\n\n".join(blocks) + "\n"


class DeploymentBundleService:
    """Generates hardened 1-command decoy persona bundles with fresh write-only ingest tokens."""

    def __init__(self, db: Session, tenant_id: str):
        self.db = db
        self.tenant_id = tenant_id.strip()

    def generate_bundle(self, request: GenerateBundleRequest) -> Dict[str, Any]:
        persona_key = request.persona.value
        template = PERSONA_ASSET_TEMPLATES[persona_key]
        bundle_id = uuid.uuid4().hex[:8]
        now = datetime.now(timezone.utc)
        backend_url = (request.backend_url or "https://drishti.example.com").rstrip("/")

        # 1. Seed unique, tenant-scoped deceptive assets for this persona bundle
        roles_and_assets: List[tuple[str, str]] = []
        created_assets: Dict[str, DeceptiveAsset] = {}
        for item in template["assets"]:
            role = item["role"]
            asset_id = f"{role}-{bundle_id}"
            asset = DeceptiveAsset(
                asset_id=asset_id,
                tenant_id=self.tenant_id,
                name=f"{item['name']} ({request.environment})",
                asset_type=item["asset_type"],
                description=f"Auto-provisioned for persona '{persona_key}' bundle '{bundle_id}'",
                deployment_id=f"dep-{role}-{bundle_id}",
                environment=request.environment,
                status=AssetStatus.ACTIVE.value,
                config_metadata={
                    **(item.get("config_metadata") or {}),
                    "persona": persona_key,
                    "bundle_id": bundle_id,
                },
                created_at=now,
                updated_at=now,
            )
            self.db.add(asset)
            roles_and_assets.append((role, asset_id))
            created_assets[role] = asset
        self.db.commit()

        # 2. Pre-seed linked .env breadcrumb for legacy-staging-server (SSH -> DB)
        breadcrumb_link_id: Optional[str] = None
        if template.get("seed_env_breadcrumb") and "ssh" in created_assets and "db" in created_assets:
            brd_svc = BreadcrumbService(self.db, self.tenant_id)
            link, _htk, _artifact = brd_svc.create_breadcrumb(
                BreadcrumbCreate(
                    source_asset_id=created_assets["ssh"].asset_id,
                    target_asset_id=created_assets["db"].asset_id,
                    placement_path="/home/admin/.env",
                    description=f"Pre-seeded breadcrumb for persona '{persona_key}' ({bundle_id})",
                    generate_honeytoken=BreadcrumbHoneytokenGenerateSpec(
                        token_type="database_credential",
                        name=f"Staging DB Canary ({bundle_id})",
                    ),
                )
            )
            breadcrumb_link_id = link.id

        # 3. Mint a fresh write-only ingest token bound to this persona
        token_svc = IngestTokenService(self.db, self.tenant_id)
        token_record, raw_token = token_svc.mint_token(
            IngestTokenCreateRequest(
                name=f"{persona_key} ({request.environment})",
                persona=persona_key,
                expires_in_days=request.expires_in_days,
                include_rl_scopes=request.include_rl_scopes,
            )
        )

        # 4. Render hardened docker-compose.yml (raw token included ONCE in response; never logged)
        filename = f"docker-compose.{persona_key}.{bundle_id}.yml"
        compose_yaml = _render_compose_yaml(
            persona=persona_key,
            environment=request.environment,
            version=request.version,
            bundle_id=bundle_id,
            backend_url=backend_url,
            raw_ingest_token=raw_token,
            roles_and_assets=roles_and_assets,
        )

        service_names = [f"{role}-honeypot" for role, _ in roles_and_assets] + ["event-forwarder"]
        cli_command = f"docker compose -f {filename} up -d"

        logger.info(
            "Generated deployment bundle_id=%s persona=%s env=%s tenant=%s ingest_token_id=%s prefix=%s",
            bundle_id,
            persona_key,
            request.environment,
            self.tenant_id,
            token_record.id,
            token_record.token_prefix,
        )

        security_notes = [
            "Honeypot containers run on 'honeypot_internal' (internal: true) with zero outbound egress.",
            "Only 'event-forwarder' attaches to 'egress_forwarder' for outbound HTTPS (443) delivery.",
            "All containers run non-root (10001:10001) with read_only: true, cap_drop: [ALL], and no-new-privileges.",
            "The ingest token in docker_compose_yaml is write-only and shown once; store securely and never commit it.",
        ]
        if breadcrumb_link_id:
            security_notes.append(
                f"Pre-seeded SSH->DB .env breadcrumb link '{breadcrumb_link_id}' at '/home/admin/.env'."
            )

        return {
            "persona": persona_key,
            "environment": request.environment,
            "tenant_id": self.tenant_id,
            "bundle_id": bundle_id,
            "services": service_names,
            "asset_ids": [aid for _, aid in roles_and_assets],
            "breadcrumb_link_id": breadcrumb_link_id,
            "ingest_token": token_record.to_dict(),
            "cli_command": cli_command,
            "docker_compose_filename": filename,
            "docker_compose_yaml": compose_yaml,
            "security_notes": security_notes,
        }
