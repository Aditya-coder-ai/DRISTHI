"""API tests for event ingestion endpoints."""

from backend.app.core.config import settings


def test_ingest_single_event_success(client, sample_ssh_event):
    response = client.post("/api/events", json=sample_ssh_event)
    assert response.status_code == 201
    data = response.json()
    assert data["status"] == "success"
    assert data["processed"] == 1
    assert data["persisted"] == 1
    assert data["duplicates_skipped"] == 0


def test_ingest_batch_events_success(client, sample_ssh_event, sample_ftp_event, sample_canary_event):
    batch = [sample_ssh_event, sample_ftp_event, sample_canary_event]
    response = client.post("/api/events", json=batch)
    assert response.status_code == 201
    data = response.json()
    assert data["status"] == "success"
    assert data["processed"] == 3
    assert data["persisted"] == 3


def test_ingestion_endpoint_alias(client, sample_ftp_event):
    response = client.post("/api/ingestion/events", json=[sample_ftp_event])
    assert response.status_code == 201
    data = response.json()
    assert data["processed"] == 1
    assert data["persisted"] == 1


def test_ingest_duplicate_suppression(client, sample_ssh_event):
    # First post
    res1 = client.post("/api/events", json=sample_ssh_event)
    assert res1.status_code == 201
    assert res1.json()["persisted"] == 1

    # Second post of identical event_id
    res2 = client.post("/api/events", json=sample_ssh_event)
    assert res2.status_code == 201
    assert res2.json()["persisted"] == 0
    assert res2.json()["duplicates_skipped"] == 1


def test_ingest_api_key_authentication(client, sample_ssh_event, monkeypatch):
    monkeypatch.setattr(settings, "BACKEND_API_KEY", "secret-token-xyz")

    # 1. Missing auth header -> 401 Unauthorized
    res_unauth = client.post("/api/events", json=sample_ssh_event)
    assert res_unauth.status_code == 401

    # 2. Invalid auth header -> 401 Unauthorized
    res_wrong = client.post("/api/events", json=sample_ssh_event, headers={"X-API-Key": "wrong"})
    assert res_wrong.status_code == 401

    # 3. Valid X-API-Key header -> 201 Created
    sample_ssh_event["event_id"] = "auth-evt-1"
    res_valid = client.post("/api/events", json=sample_ssh_event, headers={"X-API-Key": "secret-token-xyz"})
    assert res_valid.status_code == 201

    # 4. Valid Authorization Bearer header -> 201 Created
    sample_ssh_event["event_id"] = "auth-evt-2"
    res_bearer = client.post("/api/events", json=sample_ssh_event, headers={"Authorization": "Bearer secret-token-xyz"})
    assert res_bearer.status_code == 201


def test_ingest_empty_batch_preserves_201(client):
    res = client.post("/api/events", json=[])
    assert res.status_code == 201
    data = res.json()
    assert data["status"] == "success"
    assert data["processed"] == 0
    assert data["persisted"] == 0
    assert data["duplicates_skipped"] == 0
    assert data["errors"] == []


def test_ingest_mixed_batch_returns_207_and_persists_valid_items(
    client,
    test_db,
    sample_ssh_event,
    sample_ftp_event,
):
    from backend.app.models.event import AttackEvent

    ev1 = {**sample_ssh_event, "event_id": "mix-valid-1"}
    bad = {"event_id": "mix-bad-mid", "source_port": "not-a-port"}
    ev2 = {**sample_ftp_event, "event_id": "mix-valid-2"}

    res = client.post("/api/events", json=[ev1, bad, ev2])
    assert res.status_code == 207
    data = res.json()
    assert data["status"] == "partial_success"
    assert data["processed"] == 3
    assert data["persisted"] == 2
    assert len(data["errors"]) == 1

    persisted_ids = {row[0] for row in test_db.query(AttackEvent.event_id).all()}
    assert persisted_ids == {"mix-valid-1", "mix-valid-2"}


def test_ingest_total_failure_returns_422_and_persists_nothing(client, test_db):
    from backend.app.models.event import AttackEvent

    res = client.post("/api/events", json=["not-an-object", {"source_port": "not-a-port"}])
    assert res.status_code == 422
    data = res.json()
    assert data["status"] == "failed"
    assert data["persisted"] == 0
    assert len(data["errors"]) == 2
    assert test_db.query(AttackEvent).count() == 0


def test_ingest_mid_batch_db_error_rolls_back_savepoint_only(
    client,
    test_db,
    sample_ssh_event,
    sample_ftp_event,
    sample_canary_event,
    monkeypatch,
):
    from backend.app.models.event import AttackEvent
    from backend.app.services.mitre_service import MitreService

    orig_classify = MitreService.classify_event

    def flaky_classify(event_create):
        if event_create.event_id == "sp-fail-mid":
            raise RuntimeError("SELECT secret_internal_sql_marker FROM hidden_table")
        return orig_classify(event_create)

    monkeypatch.setattr(MitreService, "classify_event", staticmethod(flaky_classify))

    ev1 = {**sample_ssh_event, "event_id": "sp-ok-1"}
    ev2 = {**sample_ftp_event, "event_id": "sp-fail-mid"}
    ev3 = {**sample_canary_event, "event_id": "sp-ok-3"}

    res = client.post("/api/events", json=[ev1, ev2, ev3])
    assert res.status_code == 207
    data = res.json()
    assert data["status"] == "partial_success"
    assert data["persisted"] == 2
    assert len(data["errors"]) == 1
    assert "secret_internal_sql_marker" not in data["errors"][0]
    assert "hidden_table" not in data["errors"][0]

    persisted_ids = {row[0] for row in test_db.query(AttackEvent.event_id).all()}
    assert persisted_ids == {"sp-ok-1", "sp-ok-3"}

