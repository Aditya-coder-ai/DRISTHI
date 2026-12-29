#!/usr/bin/env python3
"""Automated production smoke test for DRISHTI Central Backend.

Modes:
    Local self-contained (ephemeral SQLite DB migrated with Alembic + production startup guard):
        python scripts/smoke_live.py --local

    Deployed target:
        python scripts/smoke_live.py --base-url https://drishti-api.onrender.com --admin-key <KEY>

Checks executed:
    1. GET /api/health returns 200 (status=healthy, database=connected).
    2. POST /api/v1/workspaces/{tenant_id}/api-keys mints a drishti_live_* key.
    3. GET /api/v1/auth/verify and GET /api/dashboard/stats succeed with the minted key.
    4. WS /ws/events?tenant_id={tenant_id} completes first-message JSON auth and returns auth_ok.
    5. Unless --keep-key is passed, revokes the minted key and verifies /api/v1/auth/verify
       returns 401 and /ws/events closes with 4401.

Raw admin keys and minted keys are never printed unless --keep-key is explicitly passed
for operator provisioning.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from typing import Optional
from urllib.parse import urlparse

import httpx
from websockets.asyncio.client import connect as ws_connect
from websockets.exceptions import ConnectionClosed

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_TENANT_ID = "tenant-apex-001"


def _mask_key(key_prefix: str) -> str:
    prefix = (key_prefix or "drishti_live_").strip()
    return f"{prefix}***"


def _pick_ephemeral_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _derive_ws_base(http_base: str) -> str:
    parsed = urlparse(http_base)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError(f"Invalid --base-url scheme or host: {http_base}")
    ws_scheme = "wss" if parsed.scheme == "https" else "ws"
    base_path = parsed.path.rstrip("/")
    return f"{ws_scheme}://{parsed.netloc}{base_path}"


def _normalize_http_base(raw_url: str) -> str:
    cleaned = (raw_url or "").strip().rstrip("/")
    if not cleaned:
        raise ValueError("--base-url cannot be empty")
    if "://" not in cleaned:
        cleaned = f"https://{cleaned}"
    parsed = urlparse(cleaned)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError(f"Invalid --base-url: {raw_url}")
    return f"{parsed.scheme}://{parsed.netloc}{parsed.path.rstrip('/')}"


def _wait_for_health(base_url: str, proc: subprocess.Popen, timeout_s: float = 25.0) -> None:
    deadline = time.monotonic() + timeout_s
    last_err = ""
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"Local uvicorn exited early with code {proc.returncode}")
        try:
            resp = httpx.get(f"{base_url}/api/health", timeout=2.0)
            if resp.status_code == 200:
                return
            last_err = f"HTTP {resp.status_code}"
        except Exception as exc:
            last_err = type(exc).__name__
        time.sleep(0.25)
    raise RuntimeError(f"Timed out waiting for {base_url}/api/health ({last_err})")


async def _ws_auth_check(ws_url: str, api_key: str, tenant_id: str, expect_ok: bool) -> None:
    try:
        async with ws_connect(ws_url, open_timeout=10, close_timeout=5) as ws:
            await ws.send(json.dumps({"type": "auth", "api_key": api_key, "tenant_id": tenant_id}))
            raw_msg = await asyncio.wait_for(ws.recv(), timeout=6.0)
            if not expect_ok:
                raise AssertionError(f"Expected WS close 4401 for revoked key, but received frame: {raw_msg!r}")
            payload = json.loads(raw_msg)
            if payload.get("type") != "auth_ok" or payload.get("tenant_id") != tenant_id:
                raise AssertionError(f"Unexpected WS auth response: {payload}")
    except ConnectionClosed as exc:
        code = exc.rcvd.code if exc.rcvd is not None else None
        if expect_ok:
            raise AssertionError(f"Expected WS auth_ok, but socket closed with code {code}") from exc
        if code != 4401:
            raise AssertionError(f"Expected WS close code 4401 for revoked key, got {code}") from exc


def run_smoke_checks(
    base_url: str,
    admin_key: str,
    tenant_id: str,
    keep_key: bool,
) -> int:
    http_base = _normalize_http_base(base_url)
    ws_base = _derive_ws_base(http_base)
    ws_url = f"{ws_base}/ws/events?tenant_id={tenant_id}"

    minted_id: Optional[int] = None
    minted_prefix = ""
    minted_key = ""
    revoked = False

    with httpx.Client(base_url=http_base, timeout=15.0) as client:
        # 1. Health check
        health = client.get("/api/health")
        assert health.status_code == 200, f"GET /api/health failed with HTTP {health.status_code}"
        health_json = health.json()
        assert health_json.get("status") == "healthy", f"Unexpected health status: {health_json.get('status')}"
        assert health_json.get("database") == "connected", f"Unexpected database status: {health_json.get('database')}"
        print(f"PASS 1/5: GET /api/health -> 200 (database=connected, total_events={health_json.get('total_events')})")

        try:
            # 2. Mint workspace key using admin BACKEND_API_KEY
            label = f"smoke-live-{int(time.time())}"
            mint_resp = client.post(
                f"/api/v1/workspaces/{tenant_id}/api-keys",
                headers={"X-API-Key": admin_key},
                json={"label": label},
            )
            assert mint_resp.status_code == 201, f"Mint workspace key failed with HTTP {mint_resp.status_code}"
            mint_data = mint_resp.json()
            minted_id = mint_data["id"]
            minted_prefix = str(mint_data.get("key_prefix") or "drishti_live_")
            minted_key = str(mint_data["api_key"])
            assert minted_key.startswith("drishti_live_"), "Minted key did not start with drishti_live_"
            print(f"PASS 2/5: Minted workspace key id={minted_id} prefix={_mask_key(minted_prefix)}")

            ws_headers = {"X-API-Key": minted_key, "X-Tenant-ID": tenant_id}

            # 3. Verify /api/v1/auth/verify and /api/dashboard/stats
            verify_resp = client.get(f"/api/v1/auth/verify?tenant_id={tenant_id}", headers=ws_headers)
            assert verify_resp.status_code == 200, f"GET /api/v1/auth/verify failed with HTTP {verify_resp.status_code}"
            verify_json = verify_resp.json()
            assert verify_json.get("valid") is True, "Expected valid=true from /api/v1/auth/verify"
            assert verify_json.get("tenant_id") == tenant_id, "Tenant mismatch from /api/v1/auth/verify"

            stats_resp = client.get("/api/dashboard/stats", headers=ws_headers)
            assert stats_resp.status_code == 200, f"GET /api/dashboard/stats failed with HTTP {stats_resp.status_code}"
            stats_json = stats_resp.json()
            assert isinstance(stats_json.get("total_events"), (int, float)), "Missing numeric total_events in stats"
            print(f"PASS 3/5: /api/v1/auth/verify (200) and /api/dashboard/stats (200, total_events={stats_json['total_events']})")

            # 4. WebSocket first-message JSON auth -> auth_ok
            asyncio.run(_ws_auth_check(ws_url, minted_key, tenant_id, expect_ok=True))
            print(f"PASS 4/5: WS /ws/events?tenant_id={tenant_id} returned auth_ok")

            # 5. Revoke and verify 401 + WS 4401 (unless --keep-key)
            if keep_key:
                print(f"PASS 5/5: --keep-key set; skipping revocation for key id={minted_id} ({_mask_key(minted_prefix)})")
                print("PROVISIONED_WORKSPACE_API_KEY (shown once — store securely):")
                print(minted_key)
                revoked = True
            else:
                rev_resp = client.post(
                    f"/api/v1/workspaces/{tenant_id}/api-keys/{minted_id}/revoke",
                    headers={"X-API-Key": admin_key},
                )
                assert rev_resp.status_code == 200, f"Key revoke failed with HTTP {rev_resp.status_code}"
                revoked = True

                reverify = client.get(f"/api/v1/auth/verify?tenant_id={tenant_id}", headers=ws_headers)
                assert reverify.status_code == 401, f"Expected 401 after revocation, got HTTP {reverify.status_code}"
                asyncio.run(_ws_auth_check(ws_url, minted_key, tenant_id, expect_ok=False))
                print(f"PASS 5/5: Revoked {_mask_key(minted_prefix)} -> HTTP 401 and WS close 4401 verified")
        finally:
            if minted_id is not None and not revoked and not keep_key:
                try:
                    client.post(
                        f"/api/v1/workspaces/{tenant_id}/api-keys/{minted_id}/revoke",
                        headers={"X-API-Key": admin_key},
                    )
                except Exception:
                    pass

    return 0


def run_local(tenant_id: str, keep_key: bool) -> int:
    if keep_key:
        raise ValueError("--keep-key cannot be used with --local because the ephemeral database is deleted on exit")

    tmp_dir = Path(tempfile.mkdtemp(prefix="drishti-smoke-"))
    db_file = tmp_dir / "smoke.db"
    port = _pick_ephemeral_port()
    base_url = f"http://127.0.0.1:{port}"
    ephemeral_admin_key = secrets.token_urlsafe(32)

    env = os.environ.copy()
    env["PYTHONPATH"] = str(PROJECT_ROOT)
    env["DISABLE_SQLALCHEMY_CEXT"] = "1"
    env["DRISHTI_ENV"] = "production"
    env["BACKEND_API_KEY"] = ephemeral_admin_key
    env["DATABASE_URL"] = f"sqlite:///{db_file.as_posix()}"

    proc: Optional[subprocess.Popen] = None
    try:
        # Run full Alembic migration chain against the ephemeral DB (seeds tenant-apex-001 via 0002).
        mig = subprocess.run(
            [sys.executable, "-m", "alembic", "upgrade", "head"],
            cwd=str(PROJECT_ROOT),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        if mig.returncode != 0:
            raise RuntimeError(f"Alembic migration failed (exit {mig.returncode}): {mig.stderr.strip()}")

        proc = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "uvicorn",
                "backend.app.main:app",
                "--host",
                "127.0.0.1",
                "--port",
                str(port),
                "--workers",
                "1",
                "--log-level",
                "warning",
            ],
            cwd=str(PROJECT_ROOT),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        _wait_for_health(base_url, proc)
        return run_smoke_checks(
            base_url=base_url,
            admin_key=ephemeral_admin_key,
            tenant_id=tenant_id,
            keep_key=False,
        )
    finally:
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
        shutil.rmtree(tmp_dir, ignore_errors=True)


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="DRISHTI automated live/local production smoke test.")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--local", action="store_true", help="Boot local uvicorn in production mode on an ephemeral port.")
    mode.add_argument("--base-url", help="Target deployed backend URL (e.g. https://drishti-api.onrender.com).")
    parser.add_argument("--admin-key", default=None, help="Admin BACKEND_API_KEY (or set BACKEND_API_KEY env var).")
    parser.add_argument("--tenant-id", default=DEFAULT_TENANT_ID, help=f"Tenant ID (default: {DEFAULT_TENANT_ID}).")
    parser.add_argument("--keep-key", action="store_true", help="Keep minted workspace key instead of revoking (prints key once).")
    args = parser.parse_args(argv)

    try:
        if args.local:
            return run_local(tenant_id=args.tenant_id.strip(), keep_key=args.keep_key)

        admin_key = (args.admin_key or os.getenv("BACKEND_API_KEY") or "").strip()
        if not admin_key:
            print("Error: --admin-key (or BACKEND_API_KEY env var) is required with --base-url", file=sys.stderr)
            return 2
        return run_smoke_checks(
            base_url=args.base_url,
            admin_key=admin_key,
            tenant_id=args.tenant_id.strip(),
            keep_key=args.keep_key,
        )
    except Exception as exc:
        # Never dump raw credentials on error
        print(f"SMOKE TEST FAILED: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
