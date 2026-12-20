"""Honeypot Bait Artifact Provisioning Helper for Cross-Service Breadcrumbs.

Generates realistic configuration snippets and decoy files to plant on source
honeypots (SSH, FTP, Web) referencing target assets (Database, FTP, SSH, Web).

Security rule: Generated plaintext decoy secrets are returned strictly in memory
to the caller once and are never persisted or logged.
"""

from pathlib import PurePosixPath
from typing import Any, Dict, Optional, Tuple

from backend.app.models.asset import DeceptiveAsset
from backend.app.models.honeytoken import Honeytoken
from backend.app.schemas.breadcrumb import ArtifactFormat, BreadcrumbArtifact

_DEFAULT_TARGETS = {
    "database_honeypot": ("db-cluster.corp.internal", 5432),
    "ftp_honeypot": ("Corp-Storage-Node-02", 2121),
    "ssh_honeypot": ("finance-server.corp.internal", 2222),
    "http_honeypot": ("web-admin.corp.internal", 8080),
}


def _resolve_target_endpoint(
    target_asset: DeceptiveAsset,
    metadata: Optional[Dict[str, Any]] = None,
) -> Tuple[str, Optional[int]]:
    """Determines host and port from caller overrides, asset metadata, or defaults."""
    meta = metadata or {}
    cfg = target_asset.config_metadata or {}
    default_host, default_port = _DEFAULT_TARGETS.get(
        (target_asset.asset_type or "").lower(),
        (f"{target_asset.asset_id}.corp.internal", None),
    )

    host = str(meta.get("host") or meta.get("hostname") or cfg.get("hostname") or default_host).strip()
    raw_port = meta.get("port") or cfg.get("port") or cfg.get("port_pg") or cfg.get("port_my") or default_port
    port: Optional[int] = None
    if raw_port is not None:
        try:
            port = int(raw_port)
        except (TypeError, ValueError):
            port = default_port
    return host, port


def _resolve_artifact_format(
    source_asset: DeceptiveAsset,
    target_asset: DeceptiveAsset,
    placement_path: str,
    requested_format: str,
) -> str:
    """Selects the most realistic bait artifact format for the source -> target edge."""
    fmt = (requested_format or ArtifactFormat.AUTO.value).strip().lower()
    if fmt != ArtifactFormat.AUTO.value:
        return fmt

    source_type = (source_asset.asset_type or "").lower()
    target_type = (target_asset.asset_type or "").lower()
    path_lower = placement_path.lower()

    if target_type == "database_honeypot" and source_type in ("ssh_honeypot", "ftp_honeypot"):
        if path_lower.endswith(".conf") or path_lower.endswith(".cfg") or path_lower.endswith(".ini"):
            return ArtifactFormat.DB_BACKUP_CONF.value
        return ArtifactFormat.ENV_FILE.value

    if source_type == "http_honeypot" and target_type in ("ftp_honeypot", "ssh_honeypot"):
        return ArtifactFormat.WEB_CONFIG_NOTE.value

    if target_type == "database_honeypot":
        return ArtifactFormat.ENV_FILE.value

    if target_type in ("ftp_honeypot", "ssh_honeypot"):
        return ArtifactFormat.WEB_CONFIG_NOTE.value

    if path_lower.endswith(".env"):
        return ArtifactFormat.ENV_FILE.value

    return ArtifactFormat.GENERIC_NOTE.value


def _safe_filename(placement_path: str, artifact_type: str) -> str:
    """Extracts a filename from placement_path, falling back to format default."""
    name = PurePosixPath(placement_path.replace("\\", "/")).name
    if name and name not in (".", ".."):
        return name
    defaults = {
        ArtifactFormat.ENV_FILE.value: ".env",
        ArtifactFormat.DB_BACKUP_CONF.value: "db_backup.conf",
        ArtifactFormat.WEB_CONFIG_NOTE.value: "ops_access_notes.txt",
        ArtifactFormat.GENERIC_NOTE.value: "credentials_note.txt",
    }
    return defaults.get(artifact_type, "bait_artifact.txt")


def generate_breadcrumb_artifact(
    source_asset: DeceptiveAsset,
    target_asset: DeceptiveAsset,
    honeytoken: Honeytoken,
    placement_path: str,
    artifact_format: str = ArtifactFormat.AUTO.value,
    raw_credentials: Optional[Dict[str, Any]] = None,
    metadata: Optional[Dict[str, Any]] = None,
) -> BreadcrumbArtifact:
    """Builds a realistic bait artifact to plant on source_asset pointing to target_asset."""
    host, port = _resolve_target_endpoint(target_asset, metadata=metadata)
    resolved_fmt = _resolve_artifact_format(source_asset, target_asset, placement_path, artifact_format)
    filename = _safe_filename(placement_path, resolved_fmt)
    meta = metadata or {}

    has_secret = bool(raw_credentials)
    creds = raw_credentials or {}

    username = (
        creds.get("username")
        or creds.get("access_key_id")
        or f"<PLANTED_USER_FOR_{honeytoken.token_id}>"
    )
    password = (
        creds.get("password")
        or creds.get("secret_access_key")
        or creds.get("token")
        or creds.get("token_value")
        or f"<PLANTED_SECRET_FOR_{honeytoken.token_id}>"
    )
    db_name = str(
        meta.get("database")
        or creds.get("database")
        or "corporate_finance"
    )
    port_str = str(port) if port is not None else ""

    if resolved_fmt == ArtifactFormat.ENV_FILE.value:
        if (honeytoken.token_type or "").lower() == "aws_iam":
            lines = [
                f"# Internal environment configuration for {target_asset.name}",
                f"AWS_ACCESS_KEY_ID={creds.get('access_key_id') or f'<PLANTED_ACCESS_KEY_FOR_{honeytoken.token_id}>'}",
                f"AWS_SECRET_ACCESS_KEY={creds.get('secret_access_key') or f'<PLANTED_SECRET_FOR_{honeytoken.token_id}>'}",
                f"AWS_DEFAULT_REGION={creds.get('region', 'us-east-1')}",
                f"TARGET_ENDPOINT={host}" + (f":{port_str}" if port_str else ""),
            ]
        elif (honeytoken.token_type or "").lower() == "api_token":
            token_val = creds.get("token") or creds.get("token_value") or f"<PLANTED_TOKEN_FOR_{honeytoken.token_id}>"
            lines = [
                f"# Service API integration settings for {target_asset.name}",
                f"SERVICE_HOST={host}",
                f"SERVICE_PORT={port_str or '443'}",
                f"API_BEARER_TOKEN={token_val}",
            ]
        else:
            effective_port = port_str or "5432"
            db_url = creds.get("connection_string")
            if db_url and host not in db_url:
                db_url = f"postgresql://{username}:{password}@{host}:{effective_port}/{db_name}"
            elif not db_url:
                db_url = f"postgresql://{username}:{password}@{host}:{effective_port}/{db_name}"
            lines = [
                f"# Automated database configuration for {target_asset.name} — do not commit",
                f"DB_HOST={host}",
                f"DB_PORT={effective_port}",
                f"DB_NAME={db_name}",
                f"DB_USER={username}",
                f"DB_PASSWORD={password}",
                f"DATABASE_URL={db_url}",
            ]
        content = "\n".join(lines) + "\n"

    elif resolved_fmt == ArtifactFormat.DB_BACKUP_CONF.value:
        effective_port = port_str or "5432"
        lines = [
            f"# Nightly backup configuration for {target_asset.name}",
            "[database]",
            f"host = {host}",
            f"port = {effective_port}",
            f"name = {db_name}",
            f"user = {username}",
            f"password = {password}",
            "sslmode = prefer",
            "",
            "[backup]",
            "schedule = 02:00 UTC",
            "retention_days = 14",
        ]
        content = "\n".join(lines) + "\n"

    elif resolved_fmt == ArtifactFormat.WEB_CONFIG_NOTE.value:
        service_label = (target_asset.config_metadata or {}).get("service") or target_asset.asset_type
        effective_port = port_str or ("2121" if "ftp" in str(service_label).lower() else "2222")
        protocol_prefix = "ftp" if "ftp" in str(service_label).lower() else "ssh"
        lines = [
            f"# Internal Operations Access Notes — {target_asset.name}",
            f"service: {protocol_prefix.upper()}",
            f"host: {host}",
            f"port: {effective_port}",
            f"endpoint: {protocol_prefix}://{host}:{effective_port}",
            f"username: {username}",
            f"password: {password}",
        ]
        if creds.get("public_key"):
            lines.append(f"public_key: {creds['public_key']}")
        lines.append("notes: Service account for scheduled export verification. Rotate quarterly.")
        content = "\n".join(lines) + "\n"

    else:
        lines = [
            f"# Access Configuration Reference — {target_asset.name}",
            f"target_host={host}",
            f"target_port={port_str}" if port_str else "target_port=",
            f"username={username}",
            f"credential={password}",
        ]
        content = "\n".join(lines) + "\n"

    note = (
        "Generated decoy credentials are returned once in this response and are not persisted or logged."
        if has_secret
        else (
            f"Existing honeytoken '{honeytoken.token_id}' ({honeytoken.token_value_masked}) does not store "
            "recoverable plaintext credentials. Replace placeholders with the secret captured at token creation."
        )
    )

    return BreadcrumbArtifact(
        artifact_type=resolved_fmt,
        filename=filename,
        placement_path=placement_path,
        target_host=host,
        target_port=port,
        content=content,
        contains_plaintext_secret=has_secret,
        note=note,
    )
