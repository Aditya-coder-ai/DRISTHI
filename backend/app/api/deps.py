"""FastAPI Dependency Injection helpers."""

from typing import Generator, Optional
from fastapi import Depends, Header, HTTPException, Query, Request, status
from sqlalchemy.orm import Session
from backend.app.core.config import settings
from backend.app.database.connection import get_db
from backend.app.services.analytics_service import AnalyticsService
from backend.app.services.asset_service import AssetService
from backend.app.services.attacker_service import AttackerService
from backend.app.services.blocklist_service import BlocklistService
from backend.app.services.breadcrumb_service import BreadcrumbService
from backend.app.services.honeytoken_service import HoneytokenService
from backend.app.services.ingestion_service import IngestionService
from backend.app.services.rl_service import RLService
from backend.app.services.session_service import SessionService
from backend.app.services.tenant_data_access import TenantDataAccess
from backend.app.services.tenant_service import TenantService


def get_current_tenant(
    request: Request,
    x_tenant_id: Optional[str] = Header(None, alias="X-Tenant-ID"),
    tenant_id: Optional[str] = Query(None),
) -> str:
    """Extracts tenant context from WorkspaceAPIKey/IngestToken/FeedToken (if present), X-Tenant-ID header, query parameter, or default tenant."""
    workspace_ctx = getattr(request.state, "workspace_api_key", None)
    if workspace_ctx:
        key_tenant = workspace_ctx["tenant_id"]
        if x_tenant_id and x_tenant_id.strip() and x_tenant_id.strip() != key_tenant:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Workspace API key cannot act on behalf of a different tenant",
            )
        if tenant_id and tenant_id.strip() and tenant_id.strip() != key_tenant:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Workspace API key cannot act on behalf of a different tenant",
            )
        return key_tenant

    ingest_ctx = getattr(request.state, "ingest_token", None)
    if ingest_ctx:
        token_tenant = ingest_ctx["tenant_id"]
        if x_tenant_id and x_tenant_id.strip() and x_tenant_id.strip() != token_tenant:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Ingest token cannot act on behalf of a different tenant",
            )
        if tenant_id and tenant_id.strip() and tenant_id.strip() != token_tenant:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Ingest token cannot act on behalf of a different tenant",
            )
        return token_tenant

    feed_ctx = getattr(request.state, "feed_token", None)
    if feed_ctx:
        token_tenant = feed_ctx["tenant_id"]
        if x_tenant_id and x_tenant_id.strip() and x_tenant_id.strip() != token_tenant:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Feed token cannot act on behalf of a different tenant",
            )
        if tenant_id and tenant_id.strip() and tenant_id.strip() != token_tenant:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Feed token cannot act on behalf of a different tenant",
            )
        return token_tenant

    if x_tenant_id and x_tenant_id.strip():
        return x_tenant_id.strip()
    if tenant_id and tenant_id.strip():
        return tenant_id.strip()
    return settings.DEFAULT_TENANT_ID


def get_tenant_data_access(
    db: Session = Depends(get_db),
    tenant_id: str = Depends(get_current_tenant),
) -> TenantDataAccess:
    return TenantDataAccess(db=db, tenant_id=tenant_id)


def get_tenant_service(db: Session = Depends(get_db)) -> TenantService:
    return TenantService(db)


def get_ingestion_service(db: Session = Depends(get_db)) -> IngestionService:
    return IngestionService(db)


def get_analytics_service(
    db: Session = Depends(get_db),
    tenant_id: str = Depends(get_current_tenant),
) -> AnalyticsService:
    return AnalyticsService(db, tenant_id=tenant_id)


def get_session_service(db: Session = Depends(get_db)) -> SessionService:
    return SessionService(db)


def get_attacker_service(db: Session = Depends(get_db)) -> AttackerService:
    return AttackerService(db)


def get_asset_service(db: Session = Depends(get_db)) -> AssetService:
    return AssetService(db)


def get_honeytoken_service(
    db: Session = Depends(get_db),
    tenant_id: str = Depends(get_current_tenant),
) -> HoneytokenService:
    return HoneytokenService(db, tenant_id=tenant_id)


def get_event_pipeline():
    from backend.app.threat_intelligence.pipeline import EventPipelineManager
    return EventPipelineManager.get_instance()


def get_threat_consumer():
    from backend.app.threat_intelligence.pipeline import EventPipelineManager
    return EventPipelineManager.get_instance().consumer


def get_threat_orchestrator():
    from backend.app.threat_intelligence.orchestrator import ThreatIntelligenceOrchestrator
    return ThreatIntelligenceOrchestrator.get_instance()


def get_breadcrumb_service(
    db: Session = Depends(get_db),
    tenant_id: str = Depends(get_current_tenant),
) -> BreadcrumbService:
    return BreadcrumbService(db, tenant_id=tenant_id)


def get_rl_service(
    db: Session = Depends(get_db),
    tenant_id: str = Depends(get_current_tenant),
) -> RLService:
    return RLService(db, tenant_id=tenant_id)


def get_blocklist_service(
    db: Session = Depends(get_db),
    tenant_id: str = Depends(get_current_tenant),
) -> BlocklistService:
    return BlocklistService(db, tenant_id=tenant_id)

