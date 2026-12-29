"""Strict Read-Only Feed Token Boundary Middleware (EDL / STIX polling)."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Dict, Optional, Tuple

from fastapi import Depends, Request, Security, status
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials
from sqlalchemy.orm import Session
from starlette.middleware.base import BaseHTTPMiddleware

from backend.app.core.security import api_key_header, bearer_scheme, verify_service_api_key
from backend.app.database.connection import get_db
from backend.app.services.feed_token_service import FEED_TOKEN_PREFIX, FeedTokenService

FEED_TOKEN_HEADER = "X-Drishti-Feed-Token"

# Strict allowlist: FeedToken may ONLY poll the live blocklist feed endpoint.
FEED_ALLOWLIST: Dict[Tuple[str, str], str] = {
    ("GET", "/api/v1/threat-intel/blocklist"): "threat_intel:blocklist:read",
}


def _extract_feed_token(request: Request) -> Optional[str]:
    """Extracts a feed token from X-Drishti-Feed-Token or Bearer drishti_edl_*."""
    if FEED_TOKEN_HEADER.lower() in request.headers:
        return request.headers.get(FEED_TOKEN_HEADER, "")

    auth_header = request.headers.get("authorization", "")
    if auth_header:
        parts = auth_header.strip().split(" ", 1)
        if len(parts) == 2 and parts[0].lower() == "bearer":
            candidate = parts[1].strip()
            if candidate.startswith(FEED_TOKEN_PREFIX):
                return candidate
    return None


class FeedTokenBoundaryMiddleware(BaseHTTPMiddleware):
    """Enforces read-only, single-endpoint, tenant-bound access for Threat Feed Tokens."""

    async def dispatch(self, request: Request, call_next):
        raw_token = _extract_feed_token(request)
        if raw_token is None:
            return await call_next(request)

        db_dependency = request.app.dependency_overrides.get(get_db, get_db)
        db_gen = db_dependency()
        db = next(db_gen)
        try:
            svc = FeedTokenService(db)
            token_record = svc.verify_raw_token(raw_token)
            if not token_record:
                return JSONResponse(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    content={"detail": "Invalid, revoked, or expired feed token"},
                )

            normalized_path = request.url.path.rstrip("/") or "/"
            required_scope = FEED_ALLOWLIST.get((request.method.upper(), normalized_path))
            if required_scope is None:
                return JSONResponse(
                    status_code=status.HTTP_403_FORBIDDEN,
                    content={
                        "detail": (
                            "Feed tokens are strictly read-only for the blocklist feed and cannot access "
                            f"{request.method.upper()} {normalized_path}"
                        )
                    },
                )

            granted_scopes = set(token_record.scopes or [])
            if required_scope not in granted_scopes:
                return JSONResponse(
                    status_code=status.HTTP_403_FORBIDDEN,
                    content={"detail": f"Feed token missing required scope '{required_scope}'"},
                )

            # Reject mismatched tenant headers / query parameters
            header_tenant = (request.headers.get("X-Tenant-ID") or "").strip()
            query_tenant = (request.query_params.get("tenant_id") or "").strip()
            if header_tenant and header_tenant != token_record.tenant_id:
                return JSONResponse(
                    status_code=status.HTTP_403_FORBIDDEN,
                    content={"detail": "Feed token cannot act on behalf of a different tenant"},
                )
            if query_tenant and query_tenant != token_record.tenant_id:
                return JSONResponse(
                    status_code=status.HTTP_403_FORBIDDEN,
                    content={"detail": "Feed token cannot act on behalf of a different tenant"},
                )

            token_record.last_used_at = datetime.now(timezone.utc)
            db.commit()

            request.state.feed_token = {
                "token_id": token_record.token_id,
                "tenant_id": token_record.tenant_id,
                "scopes": list(granted_scopes),
            }
        finally:
            try:
                next(db_gen)
            except StopIteration:
                pass
            except Exception:
                pass

        return await call_next(request)


def verify_feed_or_service_api_key(
    request: Request,
    db: Session = Depends(get_db),
    header_key: Optional[str] = Security(api_key_header),
    bearer_token: Optional[HTTPAuthorizationCredentials] = Security(bearer_scheme),
) -> bool:
    """Permits requests already authenticated by FeedTokenBoundaryMiddleware or valid BACKEND_API_KEY/workspace key."""
    if getattr(request.state, "feed_token", None):
        return True
    return verify_service_api_key(
        request=request,
        db=db,
        header_key=header_key,
        bearer_token=bearer_token,
    )
