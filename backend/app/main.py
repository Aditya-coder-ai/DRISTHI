"""Main FastAPI Application Entrypoint for DRISTHI Central Backend."""

import os
os.environ.setdefault("DISABLE_SQLALCHEMY_CEXT", "1")

from contextlib import asynccontextmanager
from fastapi import FastAPI, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from backend.app.api.routes import (
    health,
    ingestion,
    events,
    attackers,
    sessions,
    dashboard,
    websocket,
    tenants,
    assets,
    honeytokens,
    deployments,
    integrations,
    webhooks,
    alerts,
    intelligence,
    breadcrumbs,
    incidents,
    ingest_tokens,
    rl,
    threat_intel,
    auth,
    websites,
)
from backend.app.core.beacon import BeaconCORSMiddleware
from backend.app.core.config import resolve_cors_origin_regex, settings, validate_production_security
from backend.app.core.exceptions import DrishtiException
from backend.app.core.feed_auth import FeedTokenBoundaryMiddleware
from backend.app.core.ingest_auth import IngestTokenBoundaryMiddleware
from backend.app.core.logging import logger
from backend.app.database.connection import init_db


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Fail closed in production if BACKEND_API_KEY is missing, blank, or a placeholder
    validate_production_security()

    # Startup: Initialize tables if not already created
    logger.info("Starting up %s v%s...", settings.PROJECT_NAME, settings.VERSION)
    try:
        init_db()
    except Exception as exc:
        logger.warning("Auto schema init deferred (using existing migrations/tables): %s", exc)
    yield
    logger.info("Shutting down %s...", settings.PROJECT_NAME)


app = FastAPI(
    title=settings.PROJECT_NAME,
    version=settings.VERSION,
    description="Central Backend, Relational Persistence, Session Management, and Threat Intelligence for DRISTHI.",
    lifespan=lifespan,
    docs_url="/docs",
    redoc_url="/redoc",
    openapi_url="/openapi.json",
)

# Write-only, asset-scoped IngestToken enforcement boundary
app.add_middleware(IngestTokenBoundaryMiddleware)

# Read-only, blocklist-scoped FeedToken enforcement boundary
app.add_middleware(FeedTokenBoundaryMiddleware)

# CORS Configuration
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.CORS_ORIGINS,
    allow_origin_regex=resolve_cors_origin_regex(),
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=[
        "Authorization",
        "Content-Type",
        "X-API-Key",
        "X-Tenant-ID",
        "X-Drishti-Ingest-Token",
        "X-Drishti-Feed-Token",
        "If-None-Match",
        "Accept",
    ],
)

# Outermost dynamic per-site origin-locked CORS strictly for /api/v1/beacon/*
# (Registered after CORSMiddleware so it executes first in Starlette's LIFO stack)
app.add_middleware(BeaconCORSMiddleware)


# Global Exception Handler: Never expose raw database stack traces
@app.exception_handler(DrishtiException)
async def drishti_exception_handler(request: Request, exc: DrishtiException):
    logger.warning("Domain exception on %s: %s", request.url.path, exc.message)
    return JSONResponse(
        status_code=status.HTTP_400_BAD_REQUEST,
        content={"error": exc.message, "details": exc.details},
    )


@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, exc: Exception):
    logger.error("Unhandled server error on %s: %s", request.url.path, exc, exc_info=True)
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={"error": "An internal server error occurred. Telemetry processing failed safely."},
    )


# Include API Routers
app.include_router(health.router, prefix=settings.API_V1_PREFIX, tags=["Health"])
app.include_router(ingestion.router, prefix=settings.API_V1_PREFIX, tags=["Ingestion"])
app.include_router(events.router, prefix=settings.API_V1_PREFIX, tags=["Attack Events"])
app.include_router(attackers.router, prefix=settings.API_V1_PREFIX, tags=["Attacker Profiles"])
app.include_router(sessions.router, prefix=settings.API_V1_PREFIX, tags=["Attacker Sessions"])
app.include_router(dashboard.router, prefix=settings.API_V1_PREFIX, tags=["Dashboard Analytics"])
app.include_router(tenants.router, prefix=settings.API_V1_PREFIX, tags=["Tenants"])
app.include_router(assets.router, prefix=settings.API_V1_PREFIX, tags=["Deceptive Assets"])
app.include_router(honeytokens.router, prefix=settings.API_V1_PREFIX, tags=["Honeytokens"])
app.include_router(deployments.router, prefix=settings.API_V1_PREFIX, tags=["Deployments"])
app.include_router(integrations.router, prefix=settings.API_V1_PREFIX, tags=["Integrations"])
app.include_router(webhooks.router, prefix=settings.API_V1_PREFIX, tags=["Webhooks"])
app.include_router(alerts.router, prefix=settings.API_V1_PREFIX, tags=["Security Alerts"])
app.include_router(intelligence.router, prefix=settings.API_V1_PREFIX, tags=["Threat Intelligence"])
app.include_router(breadcrumbs.router, prefix="/api/v1", tags=["Breadcrumb Graph"])
app.include_router(incidents.router, prefix="/api/v1", tags=["Incidents"])
app.include_router(ingest_tokens.router, prefix="/api/v1", tags=["Ingest Tokens & Bundles"])
app.include_router(rl.router, prefix="/api/v1", tags=["RL Adaptive Deception"])
app.include_router(threat_intel.router, prefix="/api/v1", tags=["Threat Intel Blocklist Feed"])
app.include_router(auth.router, prefix="/api/v1", tags=["Workspace Auth & API Keys"])
app.include_router(websites.router, prefix="/api/v1", tags=["Website Connector"])
app.include_router(websites.sdk_router, tags=["Website Tripwire SDK"])
app.include_router(websocket.router, tags=["WebSockets"])


if __name__ == "__main__":
    import uvicorn
    # Threat Intel correlation sequences, attacker profiles, and 5-minute alert grouping caches
    # are in-process state; keep Uvicorn pinned to a single worker.
    uvicorn.run("backend.app.main:app", host="0.0.0.0", port=8000, reload=False, workers=1)

