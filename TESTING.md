# DRISTHI Central Backend & Database — Testing & Verification Strategy

## 1. Testing Philosophy
- **Zero Fabrication**: Tests must interact with real database connections (SQLite in-memory / file or PostgreSQL), real models, and real HTTP clients.
- **Continuous Validation**: Run automated tests after every small architectural addition.
- **Backward Compatibility**: Person 1's full test suite (61 tests) must remain 100% passing at all times.

---

## 2. Test Suites & Categorization

### A. Unit Tests (`backend/tests/unit/`)
- `test_schemas.py`: Pydantic schema validation, timestamps, duplicate keys, serialization.
- `test_adapters.py`: Normalization from Person 1 `SecurityEvent` to internal `AttackEventPayload`.
- `test_mitre_classifier.py`: Rule-based ATT&CK classification logic, evidence string validation, confidence scores.
- `test_sanitization.py`: Password redaction, sensitive token stripping.

### B. Integration Tests (`backend/tests/integration/`)
- `test_database_persistence.py`: SQLAlchemy session lifecycle, CRUD operations, transactions, rollbacks on error.
- `test_deduplication.py`: Submitting the exact same `event_id` multiple times must not create duplicate records.
- `test_session_lifecycle.py`: Active session grouping by IP/asset, timeout transitions, service tracking.
- `test_attacker_aggregation.py`: Aggregating commands, attempted usernames, and risk scores.

### C. API & Route Tests (`backend/tests/api/`)
- `test_health_api.py`: Verify `GET /api/health` reports status, database connectivity, and counts.
- `test_ingestion_api.py`: Verify `POST /api/events` and `POST /api/ingestion/events` with valid payloads, malformed JSON, and authorization checks.
- `test_events_query_api.py`: Verify filtering by service, severity, event type, date range, pagination boundaries.
- `test_attackers_api.py`: Verify attacker list and detail views.
- `test_sessions_api.py`: Verify session list and detail views.
- `test_dashboard_api.py`: Verify `GET /api/dashboard/stats`, `/timeline`, `/services` compute real aggregated values.
- `test_websocket_stream.py`: Verify `/ws/events` handshake, real-time broadcasts on ingestion, client disconnect resilience.

### D. Live End-to-End Inter-Service Tests (`backend/tests/e2e/`)
- `test_collector_to_backend_e2e.py`: Person 1's `CollectorDaemon` and `EventForwarder` transmitting live batches to the FastAPI backend, verifying end-to-end database persistence and status updates.

### E. Person 3 Threat Intelligence Pipeline Tests (`backend/tests/threat_intelligence/`)
- `test_event_pipeline.py`: Comprehensive test suite verifying:
  - Event consumption from all deception sources (SSH, FTP, Web, Database).
  - Honeytoken and canary triggers with credential reuse tracking.
  - Full metadata and untouched raw payload preservation.
  - Multi-tenant isolation (zero leakage between distinct tenant queues).
  - Bounded LRU deduplication.
  - Malformed payload handling and dead-letter queueing.
  - Database replay from checkpoints for disconnection recovery.
  - Subscriber listener registration and tenant-filtered dispatch.
  - Batch accounting and graceful consumer shutdown/flush.
  - End-to-end live ingestion from `/api/events` to `ThreatEventConsumer`.
- `test_detection_engine.py`: Comprehensive test suite verifying:
  - SSH brute-force, privileged command, and user spraying detection.
  - FTP brute-force, path traversal, and decoy download detection.
  - HTTP sensitive path scanning, SQL injection, and web brute-force detection.
  - Database brute-force, table enumeration, and sensitive schema detection.
  - Honeytoken canary trigger and cross-service credential reuse lateral movement.
  - Multi-tenant isolation and rule cooldown deduplication.
  - Rule enable/disable configuration.
- `test_threat_intelligence_api.py`: Verification of REST APIs and Orchestrator:
  - End-to-end processing: Ingestion $\to$ Detection $\to$ Correlation $\to$ Risk Scoring $\to$ MITRE Mapping $\to$ Attacker Profiling $\to$ Alert Generation.
  - `GET /api/alerts`: pagination, severity/category/status filters, `limit` parameter.
  - `GET /api/alerts/{id}` and `PATCH /api/alerts/{id}` with cross-tenant 403 enforcement.
  - `GET /api/intelligence/overview`: posture KPI metrics, severity and kill-chain breakdowns.
  - `GET /api/intelligence/attackers/{id}/narrative` & `timeline`.
  - `GET /api/intelligence/mitre-matrix` & `/api/intelligence/correlation/sequences`.

---

## 3. Test Verification Baseline
- **Total Tests**: 213
- **Passing**: 213 (100%)
- **Failing**: 0
- **Deception Infrastructure (Person 1)**: 61 passed
- **Central Backend & Persistence (Person 2)**: 115 passed
- **Threat Intelligence & Detection (Person 3)**: 37 passed

---

## 4. Running Tests
Run the entire suite with:
```powershell
.\.venv\Scripts\python.exe -m pytest tests/ backend/tests/ -v
```


