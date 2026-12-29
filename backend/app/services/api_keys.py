"""Cryptographic service for Tenant-Scoped Workspace API Keys."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import hmac
import secrets
from typing import List, Optional, Tuple

from sqlalchemy import desc, update
from sqlalchemy.orm import Session

from backend.app.core.exceptions import (
    CrossTenantAccessDeniedException,
    ResourceNotFoundException,
)
from backend.app.core.logging import logger
from backend.app.models.tenant import Tenant
from backend.app.models.workspace_api_key import WorkspaceAPIKey
from backend.app.utils.timestamps import ensure_utc

WORKSPACE_API_KEY_PREFIX = "drishti_live_"
KEY_PREFIX_LENGTH = 20
LAST_USED_UPDATE_INTERVAL_SECONDS = 60


def hash_api_key(raw_key: str) -> str:
    """Computes the SHA-256 hex digest of a raw workspace API key."""
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


def verify_key_hash(raw_key: str, expected_hash: str) -> bool:
    """Performs constant-time comparison between a raw key's SHA-256 digest and stored hash."""
    if not raw_key or not expected_hash:
        return False
    candidate_hash = hash_api_key(raw_key)
    return hmac.compare_digest(candidate_hash, expected_hash)


def generate_api_key() -> Tuple[str, str, str]:
    """Generates a new workspace API key.

    Returns:
        (raw_key, key_prefix, key_hash)
    """
    raw_key = f"{WORKSPACE_API_KEY_PREFIX}{secrets.token_hex(32)}"
    key_prefix = raw_key[:KEY_PREFIX_LENGTH]
    return raw_key, key_prefix, hash_api_key(raw_key)


def _normalize_tenant_id(tenant_id: str) -> str:
    cleaned = (tenant_id or "").strip()
    if not cleaned:
        raise ValueError("tenant_id is required")
    return cleaned


def create_workspace_api_key(
    db: Session,
    tenant_id: str,
    label: Optional[str] = None,
) -> Tuple[WorkspaceAPIKey, str]:
    """Mints a new workspace API key for an existing tenant, persisting only its SHA-256 hash.

    Returns (record, raw_key). Callers MUST only return raw_key once at creation time.
    """
    clean_tenant = _normalize_tenant_id(tenant_id)
    tenant = db.query(Tenant).filter(Tenant.tenant_id == clean_tenant).first()
    if not tenant:
        raise ResourceNotFoundException(f"Tenant '{clean_tenant}' not found")

    clean_label = label.strip()[:128] if isinstance(label, str) and label.strip() else None
    raw_key, key_prefix, key_hash = generate_api_key()
    now = datetime.now(timezone.utc)

    record = WorkspaceAPIKey(
        tenant_id=clean_tenant,
        key_prefix=key_prefix,
        key_hash=key_hash,
        label=clean_label,
        is_active=True,
        created_at=now,
    )
    db.add(record)
    db.commit()
    db.refresh(record)

    logger.info(
        "Minted workspace_api_key id=%s prefix=%s tenant=%s",
        record.id,
        record.key_prefix,
        clean_tenant,
    )
    return record, raw_key


def list_workspace_api_keys(db: Session, tenant_id: str) -> List[WorkspaceAPIKey]:
    """Lists all active and revoked workspace API keys for a tenant (metadata only)."""
    clean_tenant = _normalize_tenant_id(tenant_id)
    return (
        db.query(WorkspaceAPIKey)
        .filter(WorkspaceAPIKey.tenant_id == clean_tenant)
        .order_by(desc(WorkspaceAPIKey.created_at), desc(WorkspaceAPIKey.id))
        .all()
    )


def revoke_workspace_api_key(
    db: Session,
    tenant_id: str,
    key_id: int,
) -> Optional[WorkspaceAPIKey]:
    """Immediately revokes a workspace API key scoped to tenant_id."""
    clean_tenant = _normalize_tenant_id(tenant_id)
    record = db.query(WorkspaceAPIKey).filter(WorkspaceAPIKey.id == key_id).first()
    if not record:
        return None
    if record.tenant_id != clean_tenant:
        raise CrossTenantAccessDeniedException(
            f"Access denied: workspace API key '{key_id}' belongs to another tenant"
        )

    now = datetime.now(timezone.utc)
    if record.is_active:
        record.is_active = False
        record.revoked_at = now
        db.commit()
        db.refresh(record)
        logger.info(
            "Revoked workspace_api_key id=%s prefix=%s tenant=%s",
            record.id,
            record.key_prefix,
            clean_tenant,
        )
    elif record.revoked_at is None:
        record.revoked_at = now
        db.commit()
        db.refresh(record)
    return record


def verify_raw_workspace_api_key(
    db: Session,
    raw_key: Optional[str],
    *,
    touch_last_used: bool = True,
) -> Optional[WorkspaceAPIKey]:
    """Verifies a raw workspace API key via SHA-256 lookup and constant-time digest check.

    Never logs raw_key or key_hash.
    """
    if not raw_key or not isinstance(raw_key, str):
        return None
    cleaned = raw_key.strip()
    if not cleaned.startswith(WORKSPACE_API_KEY_PREFIX):
        return None

    candidate_hash = hash_api_key(cleaned)
    record = (
        db.query(WorkspaceAPIKey)
        .filter(
            WorkspaceAPIKey.key_hash == candidate_hash,
            WorkspaceAPIKey.is_active.is_(True),
        )
        .first()
    )
    if not record:
        return None
    if not hmac.compare_digest(candidate_hash, record.key_hash):
        return None

    if touch_last_used:
        _touch_last_used_safely(db, record)

    return record


def _touch_last_used_safely(db: Session, record: WorkspaceAPIKey) -> None:
    """Throttled, failure-safe update of last_used_at without disrupting auth flow."""
    now = datetime.now(timezone.utc)
    should_update = record.last_used_at is None
    if not should_update and record.last_used_at is not None:
        elapsed = (now - ensure_utc(record.last_used_at)).total_seconds()
        should_update = elapsed >= LAST_USED_UPDATE_INTERVAL_SECONDS
    if not should_update:
        return

    try:
        db.execute(
            update(WorkspaceAPIKey)
            .where(WorkspaceAPIKey.id == record.id)
            .values(last_used_at=now)
        )
        db.commit()
        record.last_used_at = now
    except Exception:
        try:
            db.rollback()
        except Exception:
            pass
        logger.debug("Skipped workspace_api_key last_used_at update for id=%s", record.id)
