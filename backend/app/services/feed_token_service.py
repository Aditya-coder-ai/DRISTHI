"""Service for dedicated read-only Threat Feed Tokens (EDL / STIX polling)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import secrets
from typing import List, Optional, Tuple
import uuid

from sqlalchemy import desc
from sqlalchemy.orm import Session

from backend.app.core.exceptions import CrossTenantAccessDeniedException
from backend.app.core.logging import logger
from backend.app.models.threat_intel import ThreatFeedToken
from backend.app.schemas.threat_intel import (
    DEFAULT_FEED_SCOPES,
    FeedTokenCreateRequest,
    FeedTokenStatus,
)
from backend.app.utils.timestamps import ensure_utc

FEED_TOKEN_PREFIX = "drishti_edl_"


class FeedTokenService:
    """Manages minting, SHA-256 constant-time verification, listing, and revocation of feed tokens."""

    def __init__(self, db: Session, tenant_id: Optional[str] = None):
        self.db = db
        self.tenant_id = tenant_id.strip() if tenant_id else None

    @staticmethod
    def hash_token(raw_token: str) -> str:
        """Computes SHA-256 hex digest for constant-time verification."""
        return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()

    @classmethod
    def generate_raw_token(cls) -> Tuple[str, str, str]:
        """Generates a high-entropy read-only feed token.

        Returns:
            (raw_token, masked_prefix, sha256_hex_digest)
        """
        short_id = secrets.token_hex(4)
        secret_part = secrets.token_urlsafe(32)
        raw_token = f"{FEED_TOKEN_PREFIX}{short_id}_{secret_part}"
        display_prefix = f"{FEED_TOKEN_PREFIX}{short_id[:4]}"
        return raw_token, display_prefix, cls.hash_token(raw_token)

    def mint_token(self, payload: FeedTokenCreateRequest) -> Tuple[ThreatFeedToken, str]:
        """Mints a new read-only feed token strictly scoped to self.tenant_id."""
        if not self.tenant_id:
            raise ValueError("tenant_id is required to mint a feed token")

        raw_token, display_prefix, token_digest = self.generate_raw_token()
        now = datetime.now(timezone.utc)
        expires_at = now + timedelta(days=payload.expires_in_days) if payload.expires_in_days else None

        record = ThreatFeedToken(
            token_id=f"eft-{uuid.uuid4().hex[:12]}",
            tenant_id=self.tenant_id,
            name=payload.name.strip(),
            token_prefix=display_prefix,
            token_hash=token_digest,
            scopes=list(DEFAULT_FEED_SCOPES),
            status=FeedTokenStatus.ACTIVE.value,
            expires_at=expires_at,
            created_at=now,
        )
        self.db.add(record)
        self.db.commit()
        self.db.refresh(record)

        logger.info(
            "Minted threat_feed_token token_id=%s prefix=%s tenant=%s",
            record.token_id,
            record.token_prefix,
            self.tenant_id,
        )
        return record, raw_token

    def verify_raw_token(self, raw_token: str) -> Optional[ThreatFeedToken]:
        """Validates a raw feed token via SHA-256 + constant-time hmac.compare_digest."""
        if not raw_token or not isinstance(raw_token, str):
            return None
        cleaned = raw_token.strip()
        if not cleaned.startswith(FEED_TOKEN_PREFIX):
            return None

        candidate_hash = self.hash_token(cleaned)
        record = (
            self.db.query(ThreatFeedToken)
            .filter(ThreatFeedToken.token_hash == candidate_hash)
            .first()
        )
        if not record:
            return None
        if not hmac.compare_digest(candidate_hash, record.token_hash):
            return None
        if record.status != FeedTokenStatus.ACTIVE.value:
            return None

        now = datetime.now(timezone.utc)
        if record.expires_at and ensure_utc(record.expires_at) <= now:
            record.status = FeedTokenStatus.EXPIRED.value
            self.db.commit()
            return None

        return record

    def list_tokens(self) -> List[ThreatFeedToken]:
        """Lists feed tokens strictly scoped to self.tenant_id."""
        if not self.tenant_id:
            raise ValueError("tenant_id is required to list feed tokens")
        return (
            self.db.query(ThreatFeedToken)
            .filter(ThreatFeedToken.tenant_id == self.tenant_id)
            .order_by(desc(ThreatFeedToken.created_at))
            .all()
        )

    def revoke_token(self, token_id: str) -> Optional[ThreatFeedToken]:
        """Immediately revokes a feed token strictly within self.tenant_id."""
        if not self.tenant_id:
            raise ValueError("tenant_id is required to revoke a feed token")

        clean_id = token_id.strip()
        record = (
            self.db.query(ThreatFeedToken)
            .filter(ThreatFeedToken.token_id == clean_id)
            .first()
        )
        if not record:
            return None
        if record.tenant_id != self.tenant_id:
            raise CrossTenantAccessDeniedException(
                f"Access denied: feed token '{clean_id}' belongs to another tenant"
            )

        record.status = FeedTokenStatus.REVOKED.value
        self.db.commit()
        self.db.refresh(record)

        logger.info(
            "Revoked threat_feed_token token_id=%s prefix=%s tenant=%s",
            record.token_id,
            record.token_prefix,
            self.tenant_id,
        )
        return record
