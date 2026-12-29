"""Security and authentication utilities for DRISTHI Backend."""

import hashlib
import hmac
import json
import os
import time
from typing import Any, Dict, Optional, Tuple
from fastapi import Depends, HTTPException, Request, Security, WebSocket, WebSocketException, status
from fastapi.security import APIKeyHeader, HTTPBearer, HTTPAuthorizationCredentials
from sqlalchemy.orm import Session
from backend.app.core.config import settings
from backend.app.core.exceptions import (
    WebhookConfigurationError,
    WebhookPayloadError,
    WebhookSignatureVerificationError,
)
from backend.app.core.logging import logger
from backend.app.database.connection import get_db
from backend.app.models.workspace_api_key import WorkspaceAPIKey

api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)
bearer_scheme = HTTPBearer(auto_error=False)

WORKSPACE_API_KEY_PREFIX = "drishti_live_"
_SCOPED_TOKEN_PREFIXES = ("drishti_ing_", "drishti_edl_")

_STRIPE_SECRET_PLACEHOLDERS = {
    "your_stripe_webhook_secret",
    "changeme",
    "replace_me",
    "placeholder",
}


def _extract_provided_api_key(
    header_key: Optional[str],
    bearer_token: Optional[HTTPAuthorizationCredentials],
) -> Tuple[Optional[str], bool]:
    """Returns (stripped_key_or_none, credential_was_explicitly_supplied)."""
    if header_key is not None:
        cleaned = header_key.strip()
        return (cleaned or None), True
    if bearer_token is not None:
        cleaned = (bearer_token.credentials or "").strip()
        return (cleaned or None), True
    return None, False


def _enforce_workspace_tenant_binding(request: Request, authenticated_tenant_id: str) -> None:
    """Rejects requests specifying a tenant_id via path, query, or X-Tenant-ID that differs from key tenant."""
    candidates = (
        request.path_params.get("tenant_id"),
        request.query_params.get("tenant_id"),
        request.headers.get("X-Tenant-ID"),
    )
    for raw_tenant in candidates:
        if isinstance(raw_tenant, str) and raw_tenant.strip() and raw_tenant.strip() != authenticated_tenant_id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Workspace API key cannot act on behalf of a different tenant",
            )


def get_authenticated_workspace(
    request: Request,
    db: Session = Depends(get_db),
    header_key: Optional[str] = Security(api_key_header),
) -> WorkspaceAPIKey:
    """Fail-closed dependency requiring a valid, active tenant workspace API key in X-API-KEY."""
    provided_key = header_key.strip() if isinstance(header_key, str) else ""
    if not provided_key:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing workspace API key",
            headers={"WWW-Authenticate": "ApiKey"},
        )
    if provided_key.startswith(_SCOPED_TOKEN_PREFIXES):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Scoped ingest or feed tokens cannot be used as a workspace API key",
        )

    from backend.app.services.api_keys import verify_raw_workspace_api_key

    record = verify_raw_workspace_api_key(db, provided_key)
    if not record:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or revoked workspace API key",
            headers={"WWW-Authenticate": "ApiKey"},
        )

    _enforce_workspace_tenant_binding(request, record.tenant_id)
    request.state.workspace_api_key = {
        "id": record.id,
        "tenant_id": record.tenant_id,
        "key_prefix": record.key_prefix,
    }
    return record


verify_workspace_api_key = get_authenticated_workspace


def verify_admin_api_key(
    header_key: Optional[str] = Security(api_key_header),
    bearer_token: Optional[HTTPAuthorizationCredentials] = Security(bearer_scheme),
) -> bool:
    """Fail-closed admin-only dependency accepting only configured BACKEND_API_KEY.

    Always rejects tenant workspace keys (drishti_live_*) and scoped ingest/feed tokens with 403.
    """
    provided_key, _supplied = _extract_provided_api_key(header_key, bearer_token)

    if provided_key and (
        provided_key.startswith(_SCOPED_TOKEN_PREFIXES)
        or provided_key.startswith(WORKSPACE_API_KEY_PREFIX)
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Tenant workspace keys and scoped tokens cannot access admin key-management endpoints",
        )

    configured_key = settings.BACKEND_API_KEY
    if not configured_key or not provided_key or not hmac.compare_digest(provided_key, configured_key):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing admin API key",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return True


def verify_workspace_or_admin_key(
    request: Request,
    db: Session = Depends(get_db),
    header_key: Optional[str] = Security(api_key_header),
) -> Dict[str, Any]:
    """Fail-closed auth verification dependency for GET /api/v1/auth/verify.

    Never permits unauthenticated access even when BACKEND_API_KEY is unset.
    """
    provided_key = header_key.strip() if isinstance(header_key, str) else ""
    if not provided_key:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing API key",
            headers={"WWW-Authenticate": "ApiKey"},
        )

    if provided_key.startswith(_SCOPED_TOKEN_PREFIXES):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Scoped ingest or feed tokens cannot verify a workspace session",
        )

    if provided_key.startswith(WORKSPACE_API_KEY_PREFIX):
        from backend.app.services.api_keys import verify_raw_workspace_api_key

        record = verify_raw_workspace_api_key(db, provided_key)
        if not record:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or revoked workspace API key",
                headers={"WWW-Authenticate": "ApiKey"},
            )
        _enforce_workspace_tenant_binding(request, record.tenant_id)
        request.state.workspace_api_key = {
            "id": record.id,
            "tenant_id": record.tenant_id,
            "key_prefix": record.key_prefix,
        }
        return {
            "valid": True,
            "tenant_id": record.tenant_id,
            "key_prefix": record.key_prefix,
        }

    configured_key = settings.BACKEND_API_KEY
    if configured_key and hmac.compare_digest(provided_key, configured_key):
        requested_tenant = (
            request.headers.get("X-Tenant-ID")
            or request.query_params.get("tenant_id")
            or settings.DEFAULT_TENANT_ID
        ).strip()
        return {
            "valid": True,
            "tenant_id": requested_tenant or settings.DEFAULT_TENANT_ID,
            "key_prefix": "service_admin",
        }

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid or revoked API key",
        headers={"WWW-Authenticate": "ApiKey"},
    )


def verify_service_api_key(
    request: Request,
    db: Session = Depends(get_db),
    header_key: Optional[str] = Security(api_key_header),
    bearer_token: Optional[HTTPAuthorizationCredentials] = Security(bearer_scheme),
) -> bool:
    """Verifies incoming requests using BACKEND_API_KEY or an active tenant workspace API key.

    - Scoped ingest/feed tokens (drishti_ing_*, drishti_edl_*) are always rejected with 403.
    - Workspace keys (drishti_live_*) are verified against workspace_api_keys and strictly
      tenant-bound (403 on tenant mismatch, 401 when invalid/revoked).
    - When BACKEND_API_KEY is unset, open-dev fallback applies ONLY when no X-API-Key/Bearer
      credential is supplied; any explicitly supplied invalid or revoked key returns 401.
    """
    provided_key, key_supplied = _extract_provided_api_key(header_key, bearer_token)

    if provided_key and provided_key.startswith(_SCOPED_TOKEN_PREFIXES):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Scoped ingest or feed tokens cannot be used as a service API key",
        )

    if provided_key and provided_key.startswith(WORKSPACE_API_KEY_PREFIX):
        from backend.app.services.api_keys import verify_raw_workspace_api_key

        record = verify_raw_workspace_api_key(db, provided_key)
        if not record:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or revoked workspace API key",
                headers={"WWW-Authenticate": "ApiKey"},
            )
        _enforce_workspace_tenant_binding(request, record.tenant_id)
        request.state.workspace_api_key = {
            "id": record.id,
            "tenant_id": record.tenant_id,
            "key_prefix": record.key_prefix,
        }
        return True

    configured_key = settings.BACKEND_API_KEY
    if not configured_key:
        if key_supplied:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or revoked API key",
                headers={"WWW-Authenticate": "Bearer"},
            )
        return True

    if not provided_key or not hmac.compare_digest(provided_key, configured_key):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing service API key",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return True


def verify_ws_api_key(websocket: WebSocket) -> bool:
    """Marker/pre-check dependency for WebSocket route auth audit compliance.

    Actual fail-closed authentication runs via first-message JSON auth inside
    websocket_events_endpoint before any telemetry frame is streamed.
    Any scoped ingest/feed token supplied in headers/query is rejected immediately.
    """
    header_key = (websocket.headers.get("x-api-key") or "").strip()
    auth_header = (websocket.headers.get("authorization") or "").strip()
    query_key = (websocket.query_params.get("api_key") or "").strip()
    bearer_val = auth_header.split(" ", 1)[1].strip() if auth_header.lower().startswith("bearer ") else ""
    for candidate in (header_key, bearer_val, query_key):
        if candidate and candidate.startswith(_SCOPED_TOKEN_PREFIXES):
            raise WebSocketException(
                code=4403,
                reason="Scoped ingest or feed tokens cannot access WebSocket telemetry",
            )
    return True


def get_stripe_webhook_secret() -> str:
    """Loads STRIPE_WEBHOOK_SECRET from environment/settings and fails closed if missing or placeholder.

    Never logs or returns the secret in error messages.
    """
    env_secret = os.getenv("STRIPE_WEBHOOK_SECRET")
    configured = env_secret if env_secret is not None else settings.STRIPE_WEBHOOK_SECRET
    cleaned = configured.strip() if isinstance(configured, str) else ""

    if not cleaned or cleaned.lower() in _STRIPE_SECRET_PLACEHOLDERS:
        logger.error("Stripe webhook signature verification aborted: signing secret is not configured.")
        raise WebhookConfigurationError(
            "Webhook signing secret is not configured.",
            details={"reason": "missing_or_placeholder_secret"},
        )
    return cleaned


def verify_stripe_webhook_signature(
    payload: bytes,
    sig_header: Optional[str],
    webhook_secret: Optional[str] = None,
    tolerance: Optional[int] = None,
) -> Dict[str, Any]:
    """Verifies an incoming Stripe webhook payload using official Stripe signature verification rules.

    - Uses ``stripe.Webhook.construct_event`` when the official Stripe SDK is installed.
    - Otherwise enforces the identical official Stripe HMAC-SHA256 ``t=<ts>,v1=<hex>`` scheme
      with constant-time comparison and timestamp replay tolerance.
    - Fails closed if ``STRIPE_WEBHOOK_SECRET`` is missing, header is absent/invalid,
      signature does not match, timestamp is outside tolerance, or JSON is malformed.
    - Never logs or embeds secret values in exceptions.
    """
    secret = webhook_secret.strip() if isinstance(webhook_secret, str) and webhook_secret.strip() else get_stripe_webhook_secret()
    if secret.lower() in _STRIPE_SECRET_PLACEHOLDERS:
        logger.error("Stripe webhook signature verification aborted: placeholder secret rejected.")
        raise WebhookConfigurationError(
            "Webhook signing secret is not configured.",
            details={"reason": "placeholder_secret"},
        )

    if not isinstance(payload, (bytes, bytearray)) or len(payload) == 0:
        logger.warning("Rejected empty or non-bytes webhook payload.")
        raise WebhookPayloadError("Webhook payload must be a non-empty JSON document.")

    if not sig_header or not isinstance(sig_header, str):
        logger.warning("Rejected webhook request missing Stripe-Signature header.")
        raise WebhookSignatureVerificationError("Missing webhook signature header.")

    effective_tolerance = (
        settings.STRIPE_WEBHOOK_TOLERANCE_SECONDS if tolerance is None else tolerance
    )

    # Prefer official Stripe SDK when installed
    try:
        import stripe  # type: ignore
    except ImportError:
        stripe = None

    if stripe is not None:
        try:
            event = stripe.Webhook.construct_event(
                payload=bytes(payload),
                sig_header=sig_header,
                secret=secret,
                tolerance=effective_tolerance,
            )
            return dict(event)
        except ValueError:
            logger.warning("Rejected malformed JSON webhook payload during Stripe SDK verification.")
            raise WebhookPayloadError("Malformed JSON webhook payload.")
        except Exception:
            logger.warning("Rejected webhook request failing Stripe SDK signature verification.")
            raise WebhookSignatureVerificationError("Invalid webhook signature.")

    # Official Stripe v1 HMAC-SHA256 verification specification (zero extra runtime dependency)
    timestamp_str: Optional[str] = None
    v1_signatures = []
    for part in sig_header.split(","):
        item = part.strip()
        if "=" not in item:
            continue
        k, v = item.split("=", 1)
        k = k.strip()
        v = v.strip()
        if k == "t" and timestamp_str is None:
            timestamp_str = v
        elif k == "v1" and v:
            v1_signatures.append(v)

    if not timestamp_str or not v1_signatures:
        logger.warning("Rejected webhook request with malformed signature header format.")
        raise WebhookSignatureVerificationError("Malformed webhook signature header.")

    try:
        sig_timestamp = int(timestamp_str)
    except ValueError:
        logger.warning("Rejected webhook request with non-integer signature timestamp.")
        raise WebhookSignatureVerificationError("Invalid webhook signature timestamp.")

    if effective_tolerance > 0 and abs(int(time.time()) - sig_timestamp) > effective_tolerance:
        logger.warning("Rejected webhook request with timestamp outside replay tolerance window.")
        raise WebhookSignatureVerificationError("Webhook signature timestamp outside tolerance.")

    try:
        payload_text = bytes(payload).decode("utf-8")
    except UnicodeDecodeError:
        logger.warning("Rejected webhook payload with invalid UTF-8 encoding.")
        raise WebhookPayloadError("Webhook payload is not valid UTF-8.")

    signed_payload = f"{timestamp_str}.{payload_text}".encode("utf-8")
    expected_sig = hmac.new(secret.encode("utf-8"), signed_payload, hashlib.sha256).hexdigest()

    if not any(hmac.compare_digest(expected_sig, candidate) for candidate in v1_signatures):
        logger.warning("Rejected webhook request failing HMAC-SHA256 signature verification.")
        raise WebhookSignatureVerificationError("Invalid webhook signature.")

    try:
        parsed = json.loads(payload_text)
    except json.JSONDecodeError:
        logger.warning("Rejected webhook request with malformed JSON payload.")
        raise WebhookPayloadError("Malformed JSON webhook payload.")

    if not isinstance(parsed, dict):
        logger.warning("Rejected webhook payload that is not a JSON object.")
        raise WebhookPayloadError("Webhook payload must be a JSON object.")

    return parsed


def sanitize_credentials(data: Dict[str, Any]) -> Dict[str, Any]:
    """Recursively redacts plaintext passwords, substituting with length or safe flag."""
    sanitized = {}
    for key, value in data.items():
        if isinstance(value, dict):
            sanitized[key] = sanitize_credentials(value)
        elif isinstance(key, str) and (
            any(term in key.lower() for term in ("password", "passwd", "secret", "user_password", "attempted_pass", "creds", "private_key"))
            and not key.lower().endswith(("_length", "_len", "_hash", "_hint"))
        ):
            if isinstance(value, str):
                sanitized["password_length"] = len(value)
            else:
                sanitized["password_provided"] = bool(value)
        else:
            sanitized[key] = value
    return sanitized

