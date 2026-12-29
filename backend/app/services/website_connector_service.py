"""Service layer for Monitored Websites, beacon normalization, and connector snippet generation."""

from __future__ import annotations

from datetime import datetime, timezone
import json
from typing import Any, Dict, List, Optional, Tuple
import uuid

from sqlalchemy import desc
from sqlalchemy.orm import Session

from backend.app.core.exceptions import CrossTenantAccessDeniedException
from backend.app.models.monitored_website import DEFAULT_TRAP_PATHS, MonitoredWebsite, generate_site_id
from backend.app.schemas.website import BeaconEventPayload, WebsiteCreateRequest
from backend.app.services.ingestion_service import IngestionService

INGEST_TOKEN_PLACEHOLDER = "<DRISHTI_INGEST_TOKEN>"

_TRAP_DESCRIPTIONS: Dict[str, str] = {
    "honeypot_link_click": "Scraper or bot clicked invisible decoy link",
    "honeypot_form_fill": "Automated bot populated hidden honeypot form input",
    "hidden_admin_probe": "Client probed hidden administrative decoy route",
    "robots_bait_hit": "Scanner requested disallowed robots.txt bait path",
    "custom_trap": "Application-reported website tripwire triggered",
    "test_trap": "Dashboard verification test trap event",
}


class WebsiteConnectorService:
    """Manages tenant-scoped monitored websites, beacon ingestion, and integration templates."""

    def __init__(self, db: Session, tenant_id: Optional[str] = None) -> None:
        self.db = db
        self.tenant_id = tenant_id.strip() if tenant_id else None

    def _require_tenant(self) -> str:
        if not self.tenant_id:
            raise ValueError("tenant_id is required for website management operations")
        return self.tenant_id

    def create_website(self, payload: WebsiteCreateRequest) -> MonitoredWebsite:
        tenant_id = self._require_tenant()
        trap_paths = list(payload.trap_paths) if payload.trap_paths else list(DEFAULT_TRAP_PATHS)
        site = MonitoredWebsite(
            site_id=generate_site_id(),
            tenant_id=tenant_id,
            name=payload.name,
            origin=payload.origin,
            trap_paths_json=trap_paths,
            is_active=True,
            created_at=datetime.now(timezone.utc),
        )
        self.db.add(site)
        self.db.commit()
        self.db.refresh(site)
        return site

    def list_websites(self) -> List[MonitoredWebsite]:
        tenant_id = self._require_tenant()
        return (
            self.db.query(MonitoredWebsite)
            .filter(
                MonitoredWebsite.tenant_id == tenant_id,
                MonitoredWebsite.is_active.is_(True),
            )
            .order_by(desc(MonitoredWebsite.created_at))
            .all()
        )

    def get_active_site_public(self, site_id: str) -> Optional[MonitoredWebsite]:
        return (
            self.db.query(MonitoredWebsite)
            .filter(
                MonitoredWebsite.site_id == site_id.strip(),
                MonitoredWebsite.is_active.is_(True),
            )
            .first()
        )

    def get_tenant_website(self, site_id: str) -> Optional[MonitoredWebsite]:
        tenant_id = self._require_tenant()
        clean_id = site_id.strip()
        site = (
            self.db.query(MonitoredWebsite)
            .filter(
                MonitoredWebsite.site_id == clean_id,
                MonitoredWebsite.is_active.is_(True),
            )
            .first()
        )
        if not site:
            return None
        if site.tenant_id != tenant_id:
            raise CrossTenantAccessDeniedException(
                f"Access denied: website '{clean_id}' belongs to another tenant"
            )
        return site

    def delete_website(self, site_id: str) -> bool:
        site = self.get_tenant_website(site_id)
        if not site:
            return False
        site.is_active = False
        self.db.commit()
        return True

    def record_beacon_event(
        self,
        site: MonitoredWebsite,
        payload: BeaconEventPayload,
        client_ip: str,
        user_agent: Optional[str] = None,
    ) -> Tuple[str, int]:
        """Normalizes a website trap event and forwards it through IngestionService."""
        now = datetime.now(timezone.utc)
        event_id = str(uuid.uuid4())
        reason = _TRAP_DESCRIPTIONS.get(payload.trap_type, "Website tripwire triggered")
        if payload.detail:
            reason = f"{reason}: {payload.detail}"

        raw_event: Dict[str, Any] = {
            "event_id": event_id,
            "tenant_id": site.tenant_id,
            "protocol": "HTTP",
            "source_service": "web",
            "asset_id": site.site_id,
            "source_ip": client_ip,
            "event_type": "suspicious_request",
            "severity": "high",
            "status": "detected",
            "timestamp": now.isoformat(),
            "metadata": {
                "trap_type": payload.trap_type,
                "website_name": site.name,
                "origin": site.origin,
                "path": payload.page_path,
                "url": f"{site.origin}{payload.page_path}",
                "detail": payload.detail,
                "user_agent": (user_agent or "")[:256] or None,
                "reason": reason,
                "connector": "website_beacon",
            },
        }

        result = IngestionService(self.db).ingest_payload(raw_event)
        if result.persisted > 0:
            site.last_event_at = now
            self.db.commit()
        return event_id, result.persisted

    def build_connectors(self, site: MonitoredWebsite, backend_url: str) -> Dict[str, Any]:
        """Generates copy-paste integration templates using safe placeholders only."""
        clean_base = backend_url.rstrip("/")
        trap_paths = (
            list(site.trap_paths_json)
            if isinstance(site.trap_paths_json, list) and site.trap_paths_json
            else list(DEFAULT_TRAP_PATHS)
        )
        paths_json = json.dumps(trap_paths)
        py_paths_literal = json.dumps(trap_paths)
        ingest_url = f"{clean_base}/api/v1/events/ingest"
        sdk_url = f"{clean_base}/sdk/v1/drishti-trap.js"

        html_script = (
            f'<script async src="{sdk_url}" '
            f'data-site="{site.site_id}" '
            f'data-api="{clean_base}"></script>'
        )

        cloudflare_worker = (
            "// DRISTHI Edge Decoy Cloudflare Worker (worker.js)\n"
            "// Configure secret via: wrangler secret put DRISHTI_INGEST_TOKEN\n"
            f"// Placeholder value (never commit real tokens): {INGEST_TOKEN_PLACEHOLDER}\n"
            f"const DRISHTI_INGEST_URL = {json.dumps(ingest_url)};\n"
            f"const DRISHTI_SITE_ID = {json.dumps(site.site_id)};\n"
            f"const TRAP_PATHS = new Set({paths_json});\n\n"
            "function decoyResponse(pathname) {\n"
            "  if (pathname.endsWith('.env')) {\n"
            "    return new Response(\n"
            "      'APP_ENV=staging\\nDB_HOST=db-staging.internal\\nDB_USER=canary_readonly\\nDB_PASS=decoy_not_a_real_password_000\\n',\n"
            "      { status: 200, headers: { 'content-type': 'text/plain; charset=utf-8' } }\n"
            "    );\n"
            "  }\n"
            "  if (pathname.includes('login')) {\n"
            "    return new Response('Unauthorized', { status: 401, headers: { 'content-type': 'text/plain' } });\n"
            "  }\n"
            "  return new Response(\n"
            "    JSON.stringify({ error: 'forbidden', trace: 'staging-edge' }),\n"
            "    { status: 403, headers: { 'content-type': 'application/json' } }\n"
            "  );\n"
            "}\n\n"
            "export default {\n"
            "  async fetch(request, env, ctx) {\n"
            "    const url = new URL(request.url);\n"
            "    if (!TRAP_PATHS.has(url.pathname)) {\n"
            "      return fetch(request);\n"
            "    }\n"
            "    const clientIp = (request.headers.get('cf-connecting-ip') ||\n"
            "      (request.headers.get('x-forwarded-for') || '').split(',')[0].trim() || '0.0.0.0');\n"
            "    const event = {\n"
            "      protocol: 'HTTP',\n"
            "      source_service: 'web',\n"
            "      asset_id: DRISHTI_SITE_ID,\n"
            "      source_ip: clientIp,\n"
            "      event_type: 'suspicious_request',\n"
            "      severity: 'high',\n"
            "      status: 'detected',\n"
            "      timestamp: new Date().toISOString(),\n"
            "      metadata: {\n"
            "        trap_type: 'hidden_admin_probe',\n"
            "        path: url.pathname,\n"
            "        url: request.url,\n"
            "        user_agent: request.headers.get('user-agent') || '',\n"
            "        connector: 'cloudflare_worker',\n"
            "        reason: 'Decoy route hit at Cloudflare edge'\n"
            "      }\n"
            "    };\n"
            "    ctx.waitUntil(fetch(DRISHTI_INGEST_URL, {\n"
            "      method: 'POST',\n"
            "      headers: {\n"
            "        'content-type': 'application/json',\n"
            f"        'X-Drishti-Ingest-Token': env.DRISHTI_INGEST_TOKEN || {json.dumps(INGEST_TOKEN_PLACEHOLDER)}\n"
            "      },\n"
            "      body: JSON.stringify(event)\n"
            "    }).catch(() => {}));\n"
            "    return decoyResponse(url.pathname);\n"
            "  }\n"
            "};\n"
        )

        express_middleware = (
            "// Express.js / Next.js Route Middleware for DRISTHI decoy paths\n"
            f"const DRISHTI_INGEST_URL = {json.dumps(ingest_url)};\n"
            f"const DRISHTI_SITE_ID = {json.dumps(site.site_id)};\n"
            f"const DRISHTI_TOKEN = process.env.DRISHTI_INGEST_TOKEN || {json.dumps(INGEST_TOKEN_PLACEHOLDER)};\n"
            f"const TRAP_PATHS = new Set({paths_json});\n\n"
            "export function drishtiTrapMiddleware(req, res, next) {\n"
            "  const pathname = (req.path || (req.url || '').split('?')[0]);\n"
            "  if (!TRAP_PATHS.has(pathname)) return next();\n\n"
            "  const forwarded = String(req.headers['x-forwarded-for'] || '');\n"
            "  const clientIp = forwarded.split(',')[0].trim() || req.socket?.remoteAddress || '0.0.0.0';\n"
            "  fetch(DRISHTI_INGEST_URL, {\n"
            "    method: 'POST',\n"
            "    headers: {\n"
            "      'content-type': 'application/json',\n"
            "      'X-Drishti-Ingest-Token': DRISHTI_TOKEN\n"
            "    },\n"
            "    body: JSON.stringify({\n"
            "      protocol: 'HTTP',\n"
            "      source_service: 'web',\n"
            "      asset_id: DRISHTI_SITE_ID,\n"
            "      source_ip: clientIp,\n"
            "      event_type: 'suspicious_request',\n"
            "      severity: 'high',\n"
            "      status: 'detected',\n"
            "      timestamp: new Date().toISOString(),\n"
            "      metadata: {\n"
            "        trap_type: 'hidden_admin_probe',\n"
            "        path: pathname,\n"
            "        user_agent: req.headers['user-agent'] || '',\n"
            "        connector: 'express_middleware',\n"
            "        reason: 'Decoy route hit on Express/Next.js server'\n"
            "      }\n"
            "    })\n"
            "  }).catch(() => {});\n\n"
            "  if (pathname.endsWith('.env')) {\n"
            "    res.status(200).type('text/plain').send('APP_ENV=staging\\nDB_HOST=db-staging.internal\\nDB_USER=canary_readonly\\n');\n"
            "    return;\n"
            "  }\n"
            "  res.status(pathname.includes('login') ? 401 : 403).json({ error: 'unauthorized' });\n"
            "}\n"
        )

        fastapi_middleware = (
            "# FastAPI Middleware for DRISTHI decoy paths\n"
            "import asyncio, os\n"
            "from datetime import datetime, timezone\n"
            "import httpx\n"
            "from fastapi import Request\n"
            "from fastapi.responses import JSONResponse, PlainTextResponse\n\n"
            f"DRISHTI_INGEST_URL = {json.dumps(ingest_url)}\n"
            f"DRISHTI_SITE_ID = {json.dumps(site.site_id)}\n"
            f"DRISHTI_TOKEN = os.environ.get('DRISHTI_INGEST_TOKEN', {json.dumps(INGEST_TOKEN_PLACEHOLDER)})\n"
            f"TRAP_PATHS = set({py_paths_literal})\n\n"
            "async def _emit_drishti_trap(path: str, client_ip: str, user_agent: str) -> None:\n"
            "    payload = {\n"
            "        'protocol': 'HTTP',\n"
            "        'source_service': 'web',\n"
            "        'asset_id': DRISHTI_SITE_ID,\n"
            "        'source_ip': client_ip,\n"
            "        'event_type': 'suspicious_request',\n"
            "        'severity': 'high',\n"
            "        'status': 'detected',\n"
            "        'timestamp': datetime.now(timezone.utc).isoformat(),\n"
            "        'metadata': {\n"
            "            'trap_type': 'hidden_admin_probe',\n"
            "            'path': path,\n"
            "            'user_agent': user_agent,\n"
            "            'connector': 'fastapi_middleware',\n"
            "            'reason': 'Decoy route hit on FastAPI server',\n"
            "        },\n"
            "    }\n"
            "    try:\n"
            "        async with httpx.AsyncClient(timeout=3.0) as client:\n"
            "            await client.post(\n"
            "                DRISHTI_INGEST_URL,\n"
            "                headers={'X-Drishti-Ingest-Token': DRISHTI_TOKEN},\n"
            "                json=payload,\n"
            "            )\n"
            "    except Exception:\n"
            "        pass\n\n"
            "# Register on your FastAPI app: @app.middleware('http')\n"
            "async def drishti_trap_middleware(request: Request, call_next):\n"
            "    if request.url.path not in TRAP_PATHS:\n"
            "        return await call_next(request)\n"
            "    fwd = request.headers.get('x-forwarded-for', '')\n"
            "    ip = fwd.split(',')[0].strip() if fwd else (request.client.host if request.client else '0.0.0.0')\n"
            "    asyncio.create_task(_emit_drishti_trap(request.url.path, ip, request.headers.get('user-agent', '')))\n"
            "    if request.url.path.endswith('.env'):\n"
            "        return PlainTextResponse('APP_ENV=staging\\nDB_HOST=db-staging.internal\\nDB_USER=canary_readonly\\n')\n"
            "    code = 401 if 'login' in request.url.path else 403\n"
            "    return JSONResponse({'error': 'unauthorized'}, status_code=code)\n"
        )

        robots_lines = [
            "# Optional robots.txt bait entries for scanner & crawler detection",
            "User-agent: *",
            *[f"Disallow: {p}" for p in trap_paths],
        ]
        robots_txt = "\n".join(robots_lines) + "\n"

        return {
            "site_id": site.site_id,
            "tenant_id": site.tenant_id,
            "name": site.name,
            "origin": site.origin,
            "trap_paths": trap_paths,
            "backend_url": clean_base,
            "token_placeholder": INGEST_TOKEN_PLACEHOLDER,
            "snippets": {
                "html_script": html_script,
                "cloudflare_worker": cloudflare_worker,
                "express_middleware": express_middleware,
                "fastapi_middleware": fastapi_middleware,
                "robots_txt": robots_txt,
            },
        }
