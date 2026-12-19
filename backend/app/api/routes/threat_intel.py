"""Multi-tenant Threat Intel Blocklist Feed (EDL & STIX 2.1) REST APIs (mounted at /api/v1)."""

from __future__ import annotations

from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from sqlalchemy.orm import Session

from backend.app.api.deps import get_blocklist_service, get_current_tenant, get_db
from backend.app.core.exceptions import CrossTenantAccessDeniedException
from backend.app.core.feed_auth import verify_feed_or_service_api_key
from backend.app.core.security import verify_service_api_key
from backend.app.schemas.threat_intel import (
    BlocklistRuleCreate,
    BlocklistRuleDeleteResponse,
    BlocklistRuleResponse,
    ContainmentSnippetsResponse,
    FeedFormat,
    FeedTokenCreatedResponse,
    FeedTokenCreateRequest,
    FeedTokenResponse,
    ThreatFeedConfigResponse,
    ThreatFeedConfigUpdate,
)
from backend.app.services.blocklist_service import BlocklistService, compute_etag
from backend.app.services.feed_token_service import FeedTokenService

router = APIRouter()


def _resolve_feed_format(explicit_format: Optional[str], accept_header: str) -> FeedFormat:
    if explicit_format is not None and explicit_format.strip():
        clean = explicit_format.strip().lower()
        try:
            return FeedFormat(clean)
        except ValueError:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Invalid format '{explicit_format}'. Must be one of ['text', 'json', 'stix']",
            )
    accept = (accept_header or "").lower()
    if "application/stix+json" in accept:
        return FeedFormat.STIX
    if "application/json" in accept:
        return FeedFormat.JSON
    return FeedFormat.TEXT


def _etag_matches(if_none_match: str, etag: str) -> bool:
    if not if_none_match:
        return False
    target = etag.strip()
    if target.startswith("W/"):
        target = target[2:].strip()
    for candidate in if_none_match.split(","):
        cleaned = candidate.strip()
        if cleaned == "*":
            return True
        if cleaned.startswith("W/"):
            cleaned = cleaned[2:].strip()
        if cleaned == target:
            return True
    return False


@router.get(
    "/threat-intel/blocklist",
    summary="Live tenant-scoped attacker blocklist feed (EDL text, JSON, or STIX 2.1)",
)
def get_blocklist_feed(
    request: Request,
    blocklist_service: BlocklistService = Depends(get_blocklist_service),
    _authorized: bool = Depends(verify_feed_or_service_api_key),
    format_: Optional[str] = Query(None, alias="format", description="Output format: text, json, or stix"),
    min_severity: Optional[str] = Query(None, description="Optional override (SUSPICIOUS, HIGH, CRITICAL)"),
    ttl_hours: Optional[int] = Query(None, ge=1, le=8760, description="Optional bounded TTL override in hours"),
    include_comments: bool = Query(False, description="Include '#' header comments in text EDL output"),
):
    feed_format = _resolve_feed_format(format_, request.headers.get("accept", ""))
    try:
        entries, meta = blocklist_service.build_blocklist(
            min_severity_override=min_severity,
            ttl_hours_override=ttl_hours,
            sort_for_text=(feed_format == FeedFormat.TEXT),
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))

    if feed_format == FeedFormat.TEXT:
        body = blocklist_service.render_text(entries, meta, include_comments=include_comments)
        media_type = "text/plain; charset=utf-8"
    elif feed_format == FeedFormat.STIX:
        body = blocklist_service.render_stix_bundle(entries, meta)
        media_type = "application/stix+json; version=2.1"
    else:
        body = blocklist_service.render_json(entries, meta)
        media_type = "application/json"

    etag = compute_etag(body)
    cache_headers = {
        "ETag": etag,
        "Cache-Control": "private, max-age=60",
    }

    if _etag_matches(request.headers.get("if-none-match", ""), etag):
        return Response(status_code=status.HTTP_304_NOT_MODIFIED, headers=cache_headers)

    return Response(content=body, media_type=media_type, headers=cache_headers)


# ----------------------------------------------------------------------
# Admin-Only Feed Config, Rules, Tokens & Snippets
# ----------------------------------------------------------------------


@router.get(
    "/threat-intel/config",
    response_model=ThreatFeedConfigResponse,
    summary="View tenant threat feed configuration (Admin only)",
)
def get_threat_feed_config(
    blocklist_service: BlocklistService = Depends(get_blocklist_service),
    _authorized: bool = Depends(verify_service_api_key),
):
    return blocklist_service.get_config()


@router.patch(
    "/threat-intel/config",
    response_model=ThreatFeedConfigResponse,
    summary="Update tenant threat feed configuration (Admin only)",
)
def update_threat_feed_config(
    payload: ThreatFeedConfigUpdate,
    blocklist_service: BlocklistService = Depends(get_blocklist_service),
    _authorized: bool = Depends(verify_service_api_key),
):
    try:
        return blocklist_service.update_config(payload)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))


@router.get(
    "/threat-intel/rules",
    response_model=List[BlocklistRuleResponse],
    summary="List tenant allowlist and manual block rules (Admin only)",
)
def list_blocklist_rules(
    rule_type: Optional[str] = Query(None, description="Optional filter: allow or block"),
    blocklist_service: BlocklistService = Depends(get_blocklist_service),
    _authorized: bool = Depends(verify_service_api_key),
):
    try:
        return [r.to_dict() for r in blocklist_service.list_rules(rule_type=rule_type)]
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))


@router.post(
    "/threat-intel/rules",
    response_model=BlocklistRuleResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Add a tenant allowlist or manual block IP/CIDR rule (Admin only)",
)
def create_blocklist_rule(
    payload: BlocklistRuleCreate,
    blocklist_service: BlocklistService = Depends(get_blocklist_service),
    _authorized: bool = Depends(verify_service_api_key),
):
    try:
        rule = blocklist_service.create_rule(payload)
        return rule.to_dict()
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))


@router.delete(
    "/threat-intel/rules/{rule_id}",
    response_model=BlocklistRuleDeleteResponse,
    summary="Delete a tenant allowlist or manual block rule (Admin only)",
)
def delete_blocklist_rule(
    rule_id: str,
    blocklist_service: BlocklistService = Depends(get_blocklist_service),
    _authorized: bool = Depends(verify_service_api_key),
):
    try:
        deleted = blocklist_service.delete_rule(rule_id)
    except CrossTenantAccessDeniedException as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc))
    if not deleted:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Blocklist rule '{rule_id}' not found",
        )
    return BlocklistRuleDeleteResponse(status="success", rule_id=rule_id, action="deleted")


@router.post(
    "/threat-intel/feed-tokens",
    response_model=FeedTokenCreatedResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Mint a read-only feed token for firewall/WAF/SOAR polling (Admin only; shown once)",
)
def mint_feed_token(
    payload: FeedTokenCreateRequest,
    db: Session = Depends(get_db),
    tenant_id: str = Depends(get_current_tenant),
    _authorized: bool = Depends(verify_service_api_key),
):
    record, raw_token = FeedTokenService(db, tenant_id).mint_token(payload)
    data = record.to_dict()
    data["token"] = raw_token
    return data


@router.get(
    "/threat-intel/feed-tokens",
    response_model=List[FeedTokenResponse],
    summary="List tenant read-only feed tokens (masked prefix only; Admin only)",
)
def list_feed_tokens(
    db: Session = Depends(get_db),
    tenant_id: str = Depends(get_current_tenant),
    _authorized: bool = Depends(verify_service_api_key),
):
    return [t.to_dict() for t in FeedTokenService(db, tenant_id).list_tokens()]


@router.post(
    "/threat-intel/feed-tokens/{token_id}/revoke",
    response_model=FeedTokenResponse,
    summary="Immediately revoke a read-only feed token (Admin only)",
)
def revoke_feed_token(
    token_id: str,
    db: Session = Depends(get_db),
    tenant_id: str = Depends(get_current_tenant),
    _authorized: bool = Depends(verify_service_api_key),
):
    try:
        record = FeedTokenService(db, tenant_id).revoke_token(token_id)
    except CrossTenantAccessDeniedException as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc))
    if not record:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Feed token '{token_id}' not found",
        )
    return record.to_dict()


@router.get(
    "/threat-intel/snippets",
    response_model=ContainmentSnippetsResponse,
    summary="Return firewall/WAF/Nginx containment integration snippets with safe placeholders (Admin only)",
)
def get_containment_snippets(
    request: Request,
    blocklist_service: BlocklistService = Depends(get_blocklist_service),
    _authorized: bool = Depends(verify_service_api_key),
):
    base_url = str(request.base_url).rstrip("/")
    return blocklist_service.build_snippets(base_url=base_url)
