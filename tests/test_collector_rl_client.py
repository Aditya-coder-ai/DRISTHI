"""Unit tests for the opt-in, fail-open RL shadow loop in collector/."""

from __future__ import annotations

import logging
from typing import Any, Dict, List
import httpx

from collector.forwarder import EventForwarder
from collector.retry_queue import RetryQueue
from collector.rl_client import RLShadowClient
from shared.event_schema import SecurityEvent


class _FakeResponse:
    def __init__(self, status_code: int, json_body: Dict[str, Any] | None = None, text: str = ""):
        self.status_code = status_code
        self._json = json_body or {}
        self.text = text

    def json(self) -> Dict[str, Any]:
        return self._json


class _FakeHTTPClient:
    def __init__(self, handler, timeout: float = 1.5):
        self._handler = handler
        self.timeout = timeout

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    def post(self, url: str, json: Any = None, headers: Dict[str, str] | None = None):
        return self._handler(url, json, headers or {}, self.timeout)


def _make_event(session_id: str, event_type: str = "command_execution", ts: str = "2026-12-19T08:00:00Z") -> SecurityEvent:
    return SecurityEvent(
        asset_id="ssh-001",
        event_type=event_type,
        source_ip="203.0.113.55",
        protocol="SSH",
        source_service="ssh",
        status="executed",
        timestamp=ts,
        metadata={"session_id": session_id, "command": "ls -la"},
    )


def test_rl_disabled_by_default_makes_zero_rl_calls(tmp_path):
    calls: List[str] = []

    def handler(url, body, headers, timeout):
        calls.append(url)
        return _FakeResponse(201, {"status": "success"})

    queue = RetryQueue(db_path=tmp_path / "rq.db")
    rl_client = RLShadowClient(
        enabled=False,
        backend_base_url="http://backend.local",
        ingest_token="tok-a-01",
        http_client_factory=lambda timeout=1.5: _FakeHTTPClient(handler, timeout=timeout),
    )
    fwd = EventForwarder(
        backend_base_url="http://backend.local",
        ingest_token="tok-a-01",
        retry_queue=queue,
        rl_client=rl_client,
    )

    # Patch httpx.Client for normal ingest call only
    orig_client = httpx.Client
    httpx.Client = lambda timeout=5.0: _FakeHTTPClient(handler, timeout=timeout)  # type: ignore[assignment]
    try:
        assert fwd.send_event(_make_event("sess-1")) is True
    finally:
        httpx.Client = orig_client  # type: ignore[assignment]

    assert calls == ["http://backend.local/api/v1/events/ingest"]
    assert rl_client.sweep_expired_sessions() == 0


def test_rl_shadow_decide_feedback_and_ttl_sweep(tmp_path, caplog):
    rl_calls: List[Dict[str, Any]] = []
    decision_counter = {"n": 0}
    now_clock = {"t": 100.0}
    synthetic_tok = "tok-a-01"

    def rl_handler(url, body, headers, timeout):
        rl_calls.append({"url": url, "body": body, "headers": headers, "timeout": timeout})
        if url.endswith("/api/v1/rl/decide"):
            decision_counter["n"] += 1
            return _FakeResponse(
                200,
                {
                    "decision_id": f"rld-{decision_counter['n']}",
                    "execution_mode": "shadow",
                    "recommended_action": "INJECT_LURE_FILE",
                    "action": "OBSERVE_PASSIVE",
                    "confidence": 0.77,
                },
            )
        return _FakeResponse(201, {"experience_id": "rle-1", "reward": 2.5})

    def ingest_handler(url, body, headers, timeout):
        return _FakeResponse(201, {"status": "success"})

    queue = RetryQueue(db_path=tmp_path / "rq.db")
    rl_client = RLShadowClient(
        enabled=True,
        mode="shadow",
        backend_base_url="http://backend.local",
        ingest_token=synthetic_tok,
        timeout_seconds=1.5,
        session_ttl_seconds=1800,
        http_client_factory=lambda timeout=1.5: _FakeHTTPClient(rl_handler, timeout=timeout),
        clock=lambda: now_clock["t"],
    )
    fwd = EventForwarder(
        backend_base_url="http://backend.local",
        ingest_token=synthetic_tok,
        retry_queue=queue,
        rl_client=rl_client,
    )

    orig_client = httpx.Client
    httpx.Client = lambda timeout=5.0: _FakeHTTPClient(ingest_handler, timeout=timeout)  # type: ignore[assignment]
    try:
        with caplog.at_level(logging.INFO):
            assert fwd.send_event(_make_event("sess-shadow-1", ts="2026-12-19T08:00:00Z")) is True
            now_clock["t"] = 130.0
            assert fwd.send_event(_make_event("sess-shadow-1", ts="2026-12-19T08:00:30Z")) is True
    finally:
        httpx.Client = orig_client  # type: ignore[assignment]

    # Sequence: decide(1) -> feedback(rld-1, done=False) -> decide(2)
    assert [c["url"] for c in rl_calls] == [
        "http://backend.local/api/v1/rl/decide",
        "http://backend.local/api/v1/rl/feedback",
        "http://backend.local/api/v1/rl/decide",
    ]
    assert rl_calls[0]["headers"]["X-Drishti-Ingest-Token"] == synthetic_tok
    assert rl_calls[0]["timeout"] == 1.5
    assert rl_calls[1]["body"]["decision_id"] == "rld-1"
    assert rl_calls[1]["body"]["done"] is False
    # Never leak raw token into logs
    assert synthetic_tok not in caplog.text

    # Before TTL -> zero evicted
    now_clock["t"] = 1000.0
    assert rl_client.sweep_expired_sessions() == 0

    # After TTL -> sends terminal feedback(rld-2, done=True) and evicts
    now_clock["t"] = 2000.0
    assert rl_client.sweep_expired_sessions() == 1
    assert rl_calls[-1]["url"] == "http://backend.local/api/v1/rl/feedback"
    assert rl_calls[-1]["body"]["decision_id"] == "rld-2"
    assert rl_calls[-1]["body"]["done"] is True
    assert rl_client.sweep_expired_sessions() == 0


def test_rl_fail_open_on_timeout_500_and_403(tmp_path):
    scenarios = [
        lambda *a: (_ for _ in ()).throw(httpx.ReadTimeout("timed out")),
        lambda *a: _FakeResponse(500, text="server error"),
        lambda *a: _FakeResponse(403, text="forbidden"),
    ]

    for idx, rl_handler in enumerate(scenarios):
        queue = RetryQueue(db_path=tmp_path / f"rq-{idx}.db")
        rl_client = RLShadowClient(
            enabled=True,
            mode="shadow",
            backend_base_url="http://backend.local",
            ingest_token="tok-a-01",
            timeout_seconds=1.5,
            http_client_factory=lambda timeout=1.5, h=rl_handler: _FakeHTTPClient(h, timeout=timeout),
        )
        fwd = EventForwarder(
            backend_base_url="http://backend.local",
            ingest_token="tok-a-01",
            retry_queue=queue,
            rl_client=rl_client,
        )

        orig_client = httpx.Client
        httpx.Client = lambda timeout=5.0: _FakeHTTPClient(
            lambda *a: _FakeResponse(201, {"status": "success"}), timeout=timeout
        )  # type: ignore[assignment]
        try:
            ok = fwd.send_event(_make_event(f"sess-fail-{idx}"))
        finally:
            httpx.Client = orig_client  # type: ignore[assignment]

        assert ok is True
        assert queue.count() == 0
