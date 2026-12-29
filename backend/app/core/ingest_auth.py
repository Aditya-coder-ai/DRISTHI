"""Strict Write-Only Ingest Token Boundary Middleware."""

from datetime import datetime, timezone
from typing import Dict, Optional, Tuple
from fastapi import Depends, Request, Security, status
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials
from sqlalchemy.orm import Session
from starlette.middleware.base import BaseHTTPMiddleware

from backend.app.core.security import api_key_header, bearer_scheme, verify_service_api_key
from backend.app.database.connection import get_db
from backend.app.services.ingest_token_service import IngestTokenService

INGEST_TOKEN_HEADER = "X-Drishti-Ingest-Token"

# Strict allowlist: IngestToken may ONLY perform these write-only operations.
INGEST_ALLOWLIST: Dict[Tuple[str, str], str] = {
    ("POST", "/api/v1/events/ingest"): "events:write",
    ("POST", "/api/v1/deployments/register"): "deploy:register",
    ("POST", "/api/v1/deployments/heartbeat"): "heartbeat:write",
    ("POST", "/api/v1/rl/decide"): "rl:decide",
    ("POST", "/api/v1/rl/feedback"): "rl:feedback",
}


class IngestTokenBoundaryMiddleware(BaseHTTPMiddleware):
    """Enforces write-only, tenant-bound, scope-checked access for X-Drishti-Ingest-Token."""

    async def dispatch(self, request: Request, call_next):
        if INGEST_TOKEN_HEADER.lower() not in request.headers:
            return await call_next(request)

        raw_token = request.headers.get(INGEST_TOKEN_HEADER, "")
        db_dependency = request.app.dependency_overrides.get(get_db, get_db)
        db_gen = db_dependency()
        db = next(db_gen)
        try:
            svc = IngestTokenService(db)
            token_record = svc.verify_raw_token(raw_token)
            if not token_record:
                return JSONResponse(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    content={"detail": "Invalid, revoked, or expired ingest token"},
                )

            normalized_path = request.url.path.rstrip("/") or "/"
            required_scope = INGEST_ALLOWLIST.get((request.method.upper(), normalized_path))
            if required_scope is None:
                return JSONResponse(
                    status_code=status.HTTP_403_FORBIDDEN,
                    content={
                        "detail": (
                            "Ingest tokens are strictly write-only and cannot access "
                            f"{request.method.upper()} {normalized_path}"
                        )
                    },
                )

            granted_scopes = set(token_record.scopes or [])
            if required_scope not in granted_scopes:
                return JSONResponse(
                    status_code=status.HTTP_403_FORBIDDEN,
                    content={
                        "detail": f"Ingest token missing required scope '{required_scope}'"
                    },
                )

            # Reject explicit tenant spoofing via header or query parameter
            header_tenant = (request.headers.get("X-Tenant-ID") or "").strip()
            query_tenant = (request.query_params.get("tenant_id") or "").strip()
            if header_tenant and header_tenant != token_record.tenant_id:
                return JSONResponse(
                    status_code=status.HTTP_403_FORBIDDEN,
                    content={
                        "detail": "Ingest token cannot act on behalf of a different tenant"
                    },
                )
            if query_tenant and query_tenant != token_record.tenant_id:
                return JSONResponse(
                    status_code=status.HTTP_403_FORBIDDEN,
                    content={
                        "detail": "Ingest token cannot act on behalf of a different tenant"
                    },
                )

            # Record usage timestamp and bind immutable state context
            token_record.last_used_at = datetime.now(timezone.utc)
            db.commit()

            request.state.ingest_token = {
                "id": token_record.id,
                "tenant_id": token_record.tenant_id,
                "asset_id": token_record.asset_id,
                "scopes": list(granted_scopes),
                "persona": token_record.persona,
            }
        finally:
            try:
                next(db_gen)
            except StopIteration:
                pass
            except Exception:
                pass

        return await call_next(request)


def verify_ingest_or_service_api_key(
    request: Request,
    db: Session = Depends(get_db),
    header_key: Optional[str] = Security(api_key_header),
    bearer_token: Optional[HTTPAuthorizationCredentials] = Security(bearer_scheme),
) -> bool:
    """Permits requests already authenticated by IngestTokenBoundaryMiddleware or valid BACKEND_API_KEY/workspace key."""
    if getattr(request.state, "ingest_token", None):
        return True
    return verify_service_api_key(
        request=request,
        db=db,
        header_key=header_key,
        bearer_token=bearer_token,
    )
