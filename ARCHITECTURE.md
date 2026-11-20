# DRISTHI Central Backend & Database Architecture

## 1. System Architecture Diagram

```text
+-----------------------------------------------------------------------------------+
|                        DECEPTION ASSETS LAYER (Person 1)                          |
|                                                                                   |
|  [SSH Honeypot]     [FTP Honeypot]     [Web Admin Portal]   [Fake DB Honeypot]    |
|   (Port 2222)        (Port 2121)          (Port 8080)       (PG 5432 / MySQL 3306)|
|        |                  |                    |                     |            |
|  [CowrieAdapter]    [FTPAdapter]         [WebAdapter]          [DBAdapter]        |
|        +------------------+--------------------+---------------------+            |
|                                     |                                             |
|                              SecurityEvent                                        |
|                                     v                                             |
|                     [Collector Daemon & Retry Queue]                              |
|                          (SQLite backoff buffer)                                  |
+-------------------------------------+---------------------------------------------+
                                      | HTTP POST (JSON batch)
                                      | Auth: Bearer / X-API-Key
                                      v
+-----------------------------------------------------------------------------------+
|                     CENTRAL BACKEND LAYER (Person 2 - This Module)                |
|                                                                                   |
|  FastAPI Application (Port 8000)                                                  |
|  ├── Ingestion Engine (POST /api/events, POST /api/ingestion/events)              |
|  │   ├── Token Authentication & Secret Verification                               |
|  │   ├── Schema Validation & Normalization Pipeline                               |
|  │   ├── Deduplication Layer (event_id cache & DB unique constraint)              |
|  │   ├── Ingestion Adapters (Person 1 SecurityEvent & Generic Event Schemas)      |
|  │   └── MITRE ATT&CK Mapping Engine (Evidence-based classification)              |
|  │                                                                                |
|  ├── Attacker Session & Profile Manager                                           |
|  │   ├── Session State Machine (active, idle, closed, escalated)                  |
|  │   ├── IP & Asset Heuristic Clustering                                          |
|  │   └── Attacker Behavioral Profile Aggregator                                   |
|  │                                                                                |
|  ├── Persistence & Storage (SQLAlchemy 2.0 + Alembic)                             |
|  │   ├── attack_events (normalized telemetry with JSONB metadata)                 |
|  │   ├── attacker_sessions (stateful lifecycle tracking)                          |
|  │   ├── attacker_profiles (threat actors, commands, usernames, MITRE tags)       |
|  │   └── mitre_mappings (evidence-linked ATT&CK matrix mappings)                  |
|  │                                                                                |
|  ├── REST API Endpoints                                                           |
|  │   ├── GET /api/health (Database & WebSocket readiness)                        |
|  │   ├── GET /api/events, /api/events/{id} (Pagination, filtering, sorting)       |
|  │   ├── GET /api/attackers, /api/attackers/{id}                                  |
|  │   ├── GET /api/sessions, /api/sessions/{id}                                    |
|  │   └── GET /api/dashboard/stats, /timeline, /services                           |
|  │                                                                                |
|  └── Real-Time Telemetry Layer                                                    |
|      └── WebSocket Manager (/ws/events) broadcast channel                         |
+-------------------------------------+---------------------------------------------+
                                      | WebSocket / REST
                                      v
+-----------------------------------------------------------------------------------+
|                        FRONTEND DASHBOARD (Person 4)                              |
|                     React + TypeScript + Tailwind UI                              |
+-----------------------------------------------------------------------------------+
```

## 2. Ingestion Pipeline Data Flow

1. **Ingest**: Collector daemon or individual decoys POST batches of `SecurityEvent` JSON payloads.
2. **Authenticate**: Ingestion route checks `X-API-Key` or `Authorization: Bearer <token>`.
3. **Validate & Deduplicate**: Events are parsed into Pydantic models. Any event whose `event_id` is already stored is skipped without error.
4. **Normalize**: Map protocol-specific telemetry to database schema, computing severity (`low`, `medium`, `high`, `critical`) based on canary hits, bait credentials, brute force, or suspicious commands.
5. **MITRE ATT&CK Tagging**: Rule-based detection attaches evidence-supported MITRE technique IDs (e.g., `T1110.001` Password Guessing, `T1059` Command Shell, `T1083` File Discovery, `T1078` Valid Accounts).
6. **Session & Attacker Update**:
   - Locate active session for `(source_ip, asset_id)` or create new session.
   - Increment event count, append accessed services, update `last_seen`.
   - Update `attacker_profiles` aggregate (observed commands, attempted usernames, highest severity).
7. **Persist**: Atomically commit event, session, profile, and MITRE records in a single database transaction.
8. **Broadcast**: Push sanitized real-time JSON payload to active WebSocket clients on `/ws/events`.
9. **Threat Intelligence Consumption (Person 3)**: Dispatches persisted event batches to `EventPipelineManager` for normalization into `IntelligenceEvent`, tenant-isolated buffering, LRU deduplication, and subscriber dispatch.

## 3. Threat Intelligence Pipeline (Person 3)

```text
+-----------------------------------------------------------------------------------+
|               THREAT DETECTION & INTELLIGENCE PIPELINE (Person 3)                 |
|                                                                                   |
|  [Ingestion Hook] / [Database Replay Engine]                                      |
|         │                                                                         |
|         ▼                                                                         |
|  [IntelligenceEventNormalizer]                                                    |
|         │ (Strict schema normalization, categorical classification, raw payload)  |
|         ▼                                                                         |
|  [LRU Deduplication Filter] (50,000 capacity UUID cache)                          |
|         │                                                                         |
|         ▼                                                                         |
|  [ThreatEventConsumer]                                                            |
|  ├── Tenant-Isolated Queues (tenant_id partition: alpha, bravo, apex)             |
|  ├── High-Water Mark Checkpoints (monotonic timestamp recovery tracking)          |
|  ├── Dead-Letter Quarantine Buffer (malformed payload auditing)                   |
|  └── Subscriber & EventListener Registry                                          |
|         │                                                                         |
|         ▼                                                                         |
|  [ThreatIntelligenceOrchestrator]                                                 |
|  ├── Module A: Rule-Based Threat Detection (SSH, FTP, HTTP, DB, Honeytokens)      |
|  ├── Module B: Cross-Asset Event Correlation (7 Kill-Chain stages & narratives)   |
|  ├── Module C: Dynamic Risk Scorer (0.0 - 100.0 multi-factor explainable score)   |
|  ├── Module D: Deep MITRE ATT&CK Mapping (Enterprise matrix techniques & tokens)  |
|  ├── Module E: Attacker Profiling Engine (Sophistication classifier & timelines)  |
|  └── Module F: Alert Generation & Deduplication (Sliding window & WS broadcast)   |
+-----------------------------------------------------------------------------------+
```

## 4. Threat Intelligence Engine Modules (Person 3)

### Module A — Rule-Based Detection Engine
- Operates on normalized `IntelligenceEvent` stream with configurable per-rule thresholds and time windows.
- Covers:
  - **SSH**: Brute-force (`RULE-SSH-001`), Privileged commands (`RULE-SSH-002`), Multi-account spraying (`RULE-SSH-003`).
  - **FTP**: Brute-force (`RULE-FTP-001`), Path traversal (`RULE-FTP-002`), Planted decoy download (`RULE-FTP-003`).
  - **HTTP**: Sensitive path probing (`RULE-WEB-001`), Injection syntax (`RULE-WEB-002`), Admin brute-force (`RULE-WEB-003`).
  - **Database**: Auth brute-force (`RULE-DB-001`), Table enumeration (`RULE-DB-002`), Decoy schema access (`RULE-DB-003`).
  - **Honeytokens**: Monitored canary trigger (`RULE-HT-001`), Cross-service credential reuse (`RULE-HT-002`).
- Per-rule cooldown deduplication prevents alert floods while preserving multi-tenant isolation.

### Module B — Cross-Asset Event Correlation Engine
- Aggregates events per adversary IP across assets and services over a sliding 60-minute window.
- Maps adversary actions to cyber kill-chain stages:
  1. `RECONNAISSANCE` (web scanner, directory listing)
  2. `INITIAL_ACCESS` (honeypot authentication)
  3. `EXECUTION` (shell or query execution)
  4. `DISCOVERY` (enumeration commands, table metadata)
  5. `CREDENTIAL_ACCESS` (honeytoken triggers, password files)
  6. `LATERAL_MOVEMENT` (cross-asset credential reuse)
  7. `EXFILTRATION` (decoy file downloads)
- Automatically synthesizes plain-English attack narratives summarizing stages, assets, and tactics.

### Module C — Dynamic Risk Scoring Engine
- Computes bounded `0.0 - 100.0` risk scores with explainable component breakdowns:
  - Base Severity: Low (10 pts), Medium (30 pts), High (65 pts), Critical (90 pts)
  - Velocity Multiplier: Bonus for repeated interactions (>3 events: +8, >10 events: +15)
  - Cross-Asset Breadth: Bonus for touching multiple decoy services (2 services: +8, >=3 services: +15)
  - Canary Activation: Direct honeytoken activation (+30 pts)
  - Kill-Chain Progression: Lateral movement or exfiltration (+15 pts)

### Module D — Deep MITRE ATT&CK Mapping
- Classifies events against official Enterprise ATT&CK matrix techniques:
  - `T1110.001`: Password Guessing
  - `T1110.003`: Password Spraying
  - `T1078`: Valid Accounts
  - `T1059.004`: Unix Shell Execution
  - `T1082`: System Information Discovery
  - `T1083`: File and Directory Discovery
  - `T1048`: Exfiltration Over Alternative Protocol
  - `T1190`: Exploit Public-Facing Application
  - `T1046`: Network Service Discovery
  - `T1552.001`: Credentials in Files

### Module E — Attacker Profiling Engine
- Classifies threat actor sophistication into 4 empirical tiers:
  - `Script Kiddie`: Basic single-asset failed attempts.
  - `Opportunistic Scanner`: Multi-service or high-volume automated probing.
  - `Targeted Intruder`: Reaches execution or exfiltration stages.
  - `Advanced Persistent Threat (APT)`: Achieves lateral movement combined with execution or exfiltration.
- Tracks chronological milestones and activity trajectories (`escalating`, `stable`, `declining`).

### Module F — Alert Generation & Deduplication Engine
- Groups related detection signals within a 5-minute sliding window `(tenant_id, source_ip, category)`.
- Updates event counts and upgrades severity without generating duplicate alert noise.
- Atomically persists to `security_alerts` table and dispatches `NEW_ALERT` events over `/ws/events`.


