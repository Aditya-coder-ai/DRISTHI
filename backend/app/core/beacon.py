"""Origin-locking, client IP extraction, rate limiting, and dynamic CORS for public beacons."""

from __future__ import annotations

from collections import deque
import ipaddress
import json
import re
import threading
import time
from typing import Deque, Dict, Optional, Tuple
from urllib.parse import urlsplit

from fastapi import Request
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from backend.app.database.connection import get_db
from backend.app.models.monitored_website import MonitoredWebsite

BEACON_PATH_RE = re.compile(r"^/api/v1/beacon/([^/]+)/?$")
BEACON_MAX_BODY_BYTES = 4096
BEACON_RATE_LIMIT_REQUESTS = 30
BEACON_RATE_LIMIT_WINDOW_SECONDS = 60.0
_MAX_RATE_LIMIT_KEYS = 10000

_CORS_HEADERS_TO_STRIP = {
    b"access-control-allow-origin",
    b"access-control-allow-credentials",
    b"access-control-allow-methods",
    b"access-control-allow-headers",
    b"access-control-expose-headers",
    b"access-control-max-age",
}


def normalize_website_origin(raw_origin: Optional[str]) -> str:
    """Strictly validates and normalizes an HTTP(S) origin to lowercase scheme://host[:port].

    Rejects wildcards ('*'), 'null', non-http(s) schemes, paths, queries, fragments,
    trailing slashes, and embedded credentials.
    """
    if not isinstance(raw_origin, str):
        raise ValueError("Origin must be a non-empty string")
    cleaned = raw_origin.strip()
    if not cleaned:
        raise ValueError("Origin cannot be blank")
    if cleaned == "*" or "*" in cleaned:
        raise ValueError("Wildcard origins are not allowed")
    if cleaned.lower() == "null":
        raise ValueError("'null' origin is not allowed")
    if any(ch.isspace() for ch in cleaned):
        raise ValueError("Origin must not contain whitespace")
    if cleaned.endswith("/"):
        raise ValueError("Origin must not include a trailing slash")

    parsed = urlsplit(cleaned)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise ValueError("Origin scheme must be http or https")
    if parsed.username or parsed.password:
        raise ValueError("Origin must not contain credentials")
    if parsed.path not in ("",):
        raise ValueError("Origin must not contain a path")
    if parsed.query or parsed.fragment:
        raise ValueError("Origin must not contain query parameters or fragments")
    if not parsed.hostname:
        raise ValueError("Origin must include a valid hostname")

    hostname = parsed.hostname.lower()
    if "*" in hostname:
        raise ValueError("Wildcard hostnames are not allowed")

    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Origin contains an invalid port") from exc

    is_default_port = (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
    formatted_host = f"[{hostname}]" if ":" in hostname else hostname
    if port is not None and not is_default_port:
        return f"{scheme}://{formatted_host}:{port}"
    return f"{scheme}://{formatted_host}"


def extract_origin_from_referer(referer: Optional[str]) -> Optional[str]:
    """Extracts and normalizes scheme://host[:port] from a Referer URL header."""
    if not referer or not isinstance(referer, str):
        return None
    cleaned = referer.strip()
    if not cleaned:
        return None
    try:
        parsed = urlsplit(cleaned)
        if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
            return None
        port = parsed.port
        scheme = parsed.scheme.lower()
        hostname = parsed.hostname.lower()
        is_default_port = (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
        formatted_host = f"[{hostname}]" if ":" in hostname else hostname
        if port is not None and not is_default_port:
            return f"{scheme}://{formatted_host}:{port}"
        return f"{scheme}://{formatted_host}"
    except ValueError:
        return None


def extract_request_origin(origin_header: Optional[str], referer_header: Optional[str]) -> Optional[str]:
    """Returns normalized request origin from Origin header, falling back to Referer origin."""
    if origin_header and origin_header.strip():
        try:
            return normalize_website_origin(origin_header)
        except ValueError:
            return None
    return extract_origin_from_referer(referer_header)


def extract_client_ip(request: Request) -> str:
    """Extracts the leftmost valid IP from X-Forwarded-For, falling back to client host."""
    forwarded = request.headers.get("x-forwarded-for", "")
    if forwarded:
        for candidate in forwarded.split(","):
            raw = candidate.strip()
            if not raw:
                continue
            try:
                return str(ipaddress.ip_address(raw))
            except ValueError:
                continue

    if request.client and request.client.host:
        raw_host = request.client.host.strip()
        try:
            return str(ipaddress.ip_address(raw_host))
        except ValueError:
            if raw_host == "testclient":
                return "127.0.0.1"
    return "0.0.0.0"


class SlidingWindowRateLimiter:
    """Thread-safe in-process sliding-window rate limiter keyed by (site_id, client_ip)."""

    def __init__(
        self,
        max_requests: int = BEACON_RATE_LIMIT_REQUESTS,
        window_seconds: float = BEACON_RATE_LIMIT_WINDOW_SECONDS,
        max_keys: int = _MAX_RATE_LIMIT_KEYS,
    ) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self.max_keys = max_keys
        self._lock = threading.Lock()
        self._buckets: Dict[Tuple[str, str], Deque[float]] = {}

    def allow(self, site_id: str, client_ip: str) -> Tuple[bool, int]:
        """Records a request if under the limit; returns (allowed, retry_after_seconds)."""
        now = time.monotonic()
        cutoff = now - self.window_seconds
        key = (site_id, client_ip)

        with self._lock:
            if len(self._buckets) >= self.max_keys and key not in self._buckets:
                stale_keys = [
                    k for k, dq in self._buckets.items()
                    if not dq or dq[-1] <= cutoff
                ]
                for stale in stale_keys:
                    self._buckets.pop(stale, None)
                if len(self._buckets) >= self.max_keys:
                    # Evict oldest bucket entry to keep memory strictly bounded
                    oldest_key = min(self._buckets, key=lambda k: self._buckets[k][-1] if self._buckets[k] else 0.0)
                    self._buckets.pop(oldest_key, None)

            bucket = self._buckets.get(key)
            if bucket is None:
                bucket = deque()
                self._buckets[key] = bucket

            while bucket and bucket[0] <= cutoff:
                bucket.popleft()

            if len(bucket) >= self.max_requests:
                retry_after = max(1, int(self.window_seconds - (now - bucket[0])) + 1)
                return False, retry_after

            bucket.append(now)
            return True, 0

    def reset(self) -> None:
        """Clears all recorded buckets (primarily for deterministic automated tests)."""
        with self._lock:
            self._buckets.clear()


beacon_rate_limiter = SlidingWindowRateLimiter()


def _lookup_active_website_origin(scope: Scope, site_id: str) -> Optional[str]:
    """Looks up the registered origin of an active MonitoredWebsite via the app's get_db dependency."""
    app = scope.get("app")
    dep_overrides = getattr(app, "dependency_overrides", {}) if app is not None else {}
    db_dependency = dep_overrides.get(get_db, get_db)
    db_gen = db_dependency()
    db = next(db_gen)
    try:
        site = (
            db.query(MonitoredWebsite)
            .filter(
                MonitoredWebsite.site_id == site_id,
                MonitoredWebsite.is_active.is_(True),
            )
            .first()
        )
        return site.origin if site else None
    finally:
        try:
            next(db_gen)
        except StopIteration:
            pass
        except Exception:
            pass


async def _send_json(send: Send, status_code: int, payload: Dict[str, str], extra_headers=None) -> None:
    body = json.dumps(payload).encode("utf-8")
    headers = [
        (b"content-type", b"application/json"),
        (b"content-length", str(len(body)).encode("ascii")),
    ]
    if extra_headers:
        headers.extend(extra_headers)
    await send({"type": "http.response.start", "status": status_code, "headers": headers})
    await send({"type": "http.response.body", "body": body})


class BeaconCORSMiddleware:
    """Outermost ASGI middleware applying strict per-site origin CORS ONLY on /api/v1/beacon/*.

    Always strips Access-Control-Allow-Credentials and inner global CORSMiddleware headers
    for beacon paths so customer origins never inherit credentials or bypass per-site origin checks.
    """

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        path = scope.get("path", "")
        match = BEACON_PATH_RE.match(path)
        if not match:
            await self.app(scope, receive, send)
            return

        site_id = match.group(1)
        method = (scope.get("method") or "").upper()
        headers_map = {
            k.decode("latin-1").lower(): v.decode("latin-1")
            for k, v in (scope.get("headers") or [])
        }
        request_origin = extract_request_origin(headers_map.get("origin"), headers_map.get("referer"))
        allowed_origin = _lookup_active_website_origin(scope, site_id)

        if method == "OPTIONS":
            if allowed_origin is None:
                await _send_json(send, 404, {"detail": "Monitored website not found or inactive"})
                return
            if not request_origin or request_origin != allowed_origin:
                await _send_json(send, 403, {"detail": "Origin is not authorized for this website"})
                return

            preflight_headers = [
                (b"access-control-allow-origin", allowed_origin.encode("latin-1")),
                (b"access-control-allow-methods", b"POST, OPTIONS"),
                (b"access-control-allow-headers", b"Content-Type"),
                (b"access-control-max-age", b"600"),
                (b"vary", b"Origin"),
            ]
            await send({"type": "http.response.start", "status": 204, "headers": preflight_headers})
            await send({"type": "http.response.body", "body": b""})
            return

        origin_matched = bool(allowed_origin and request_origin and request_origin == allowed_origin)

        async def send_wrapper(message: Message) -> None:
            if message.get("type") == "http.response.start":
                raw_headers = list(message.get("headers") or [])
                filtered = [
                    (k, v)
                    for k, v in raw_headers
                    if k.lower() not in _CORS_HEADERS_TO_STRIP
                ]
                has_vary_origin = any(
                    k.lower() == b"vary" and b"origin" in v.lower()
                    for k, v in filtered
                )
                if not has_vary_origin:
                    filtered.append((b"vary", b"Origin"))
                if origin_matched and allowed_origin:
                    filtered.append((b"access-control-allow-origin", allowed_origin.encode("latin-1")))
                message = {**message, "headers": filtered}
            await send(message)

        await self.app(scope, receive, send_wrapper)
