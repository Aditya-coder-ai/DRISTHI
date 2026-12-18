"""Service for Write-Only, Asset-Scoped Ingest Token Lifecycle & Verification."""

from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import secrets
from typing import Optional, Tuple
import uuid

from sqlalchemy.orm import Session

from backend.app.core.exceptions import (
    CrossTenantAccessDeniedException,
    ResourceNotFoundException,
)
from backend.app.core.logging import logger
from backend.app.models.asset import DeceptiveAsset
from backend.app.models.ingest_token import IngestToken
from backend.app.schemas.ingest_token import IngestTokenCreateRequest, IngestTokenStatus
from backend.app.utils.timestamps import ensure_utc


class IngestTokenService:
    """Manages minting, constant-time verification, asset binding, and revocation of ingest tokens."""

    def __init__(self, db: Session, tenant_id: Optional[str] = None):
        self.db = db
        self.tenant_id = tenant_id.strip() if tenant_id else None

    @staticmethod
    def hash_token(raw_token: str) -> str:
        """Computes deterministic SHA-256 hex digest for constant-time token verification."""
        return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()

    @classmethod
    def generate_raw_token(cls) -> Tuple[str, str, str]:
        """Generates a high-entropy ingest token.

        Returns:
            (raw_token, display_prefix, sha256_hex_hash)
        """
        short_id = secrets.token_hex(4)
        secret_part = secrets.token_urlsafe(32)
        raw_token = f"drishti_ing_{short_id}_{secret_part}"
        prefix = f"drishti_ing_{short_id[:4]}"
        return raw_token, prefix, cls.hash_token(raw_token)

    def mint_token(
        self,
        payload: IngestTokenCreateRequest,
        *,
        commit: bool = True,
    ) -> Tuple[IngestToken, str]:
        """Mints a new write-only ingest token scoped to self.tenant_id."""
        if not self.tenant_id:
            raise ValueError("tenant_id is required to mint an ingest token")

        if payload.tenant_id and payload.tenant_id.strip() != self.tenant_id:
            raise CrossTenantAccessDeniedException(
                f"Unauthorized: cannot mint ingest token under foreign tenant '{payload.tenant_id}'"
            )

        bound_asset_id: Optional[str] = None
        if payload.asset_id:
            clean_asset_id = payload.asset_id.strip()
            asset = self.db.query(DeceptiveAsset).filter(
                DeceptiveAsset.asset_id == clean_asset_id
            ).first()
            if not asset:
                raise ResourceNotFoundException(
                    f"Asset '{clean_asset_id}' not found in asset registry"
                )
            if asset.tenant_id != self.tenant_id:
                raise CrossTenantAccessDeniedException(
                    f"Access denied: asset '{clean_asset_id}' belongs to another tenant"
                )
            bound_asset_id = asset.asset_id

        raw_token, prefix, token_digest = self.generate_raw_token()
        now = datetime.now(timezone.utc)
        expires_at = now + timedelta(days=payload.expires_in_days) if payload.expires_in_days else None

        record = IngestToken(
            id=f"itk-{uuid.uuid4().hex[:12]}",
            tenant_id=self.tenant_id,
            asset_id=bound_asset_id,
            name=payload.name.strip(),
            token_prefix=prefix,
            token_hash=token_digest,
            scopes=list(payload.scopes),
            persona=payload.persona.strip() if payload.persona else None,
            status=IngestTokenStatus.ACTIVE.value,
            expires_at=expires_at,
            created_at=now,
            updated_at=now,
        )
        self.db.add(record)
        if commit:
            self.db.commit()
            self.db.refresh(record)
        else:
            self.db.flush()

        logger.info(
            "Minted ingest_token_id=%s prefix=%s tenant=%s persona=%s",
            record.id,
            record.token_prefix,
            self.tenant_id,
            record.persona,
        )
        return record, raw_token

    def verify_raw_token(self, raw_token: str) -> Optional[IngestToken]:
        """Validates a raw ingest token using SHA-256 + constant-time hmac.compare_digest."""
        if not raw_token or not isinstance(raw_token, str):
            return None
        cleaned = raw_token.strip()
        if not cleaned.startswith("drishti_ing_"):
            return None

        candidate_hash = self.hash_token(cleaned)
        record = self.db.query(IngestToken).filter(
            IngestToken.token_hash == candidate_hash
        ).first()
        if not record:
            return None

        if not hmac.compare_digest(candidate_hash, record.token_hash):
            return None

        if record.status != IngestTokenStatus.ACTIVE.value:
            return None

        now = datetime.now(timezone.utc)
        if record.expires_at and ensure_utc(record.expires_at) <= now:
            record.status = IngestTokenStatus.EXPIRED.value
            record.updated_at = now
            self.db.commit()
            return None

        return record

    def revoke_token(self, token_id: str) -> Optional[IngestToken]:
        """Immediately revokes an ingest token strictly within self.tenant_id."""
        if not self.tenant_id:
            raise ValueError("tenant_id is required to revoke an ingest token")

        clean_id = token_id.strip()
        record = self.db.query(IngestToken).filter(IngestToken.id == clean_id).first()
        if not record:
            return None
        if record.tenant_id != self.tenant_id:
            raise CrossTenantAccessDeniedException(
                f"Access denied: ingest token '{clean_id}' belongs to another tenant"
            )

        now = datetime.now(timezone.utc)
        record.status = IngestTokenStatus.REVOKED.value
        record.updated_at = now
        self.db.commit()
        self.db.refresh(record)

        logger.info(
            "Revoked ingest_token_id=%s prefix=%s tenant=%s",
            record.id,
            record.token_prefix,
            self.tenant_id,
        )
        return record

    def bind_asset_on_register(self, token_id: str, asset_id: str) -> Optional[IngestToken]:
        """Binds asset_id on first registration and enforces binding for single-asset tokens."""
        clean_asset = asset_id.strip()
        record = self.db.query(IngestToken).filter(IngestToken.id == token_id).first()
        if not record:
            return None

        if record.asset_id is None:
            record.asset_id = clean_asset
            record.updated_at = datetime.now(timezone.utc)
            self.db.commit()
            self.db.refresh(record)
            return record

        # Persona bundle tokens may register multiple assets belonging to the same tenant
        if record.persona:
            return record

        if record.asset_id != clean_asset:
            raise CrossTenantAccessDeniedException(
                f"Ingest token '{record.id}' is bound to asset '{record.asset_id}' and cannot register '{clean_asset}'"
            )
        return record
