# DRISTHI SaaS Website Connector — Workflow & User Flow Report

> [!NOTE]
> This report reflects the live implementation committed on `main` as `c7be105` (`feat(websites): add SaaS Website Connector with origin-locked beacon, JS tripwire SDK, and dashboard tab`). All endpoints, payloads, UI labels, security gates, and diagrams match the code in this repository.

---

## 1. Executive Summary

The **Website Connector** lets any external customer website (static site, Shopify/custom storefront, Next.js/Express app, FastAPI service, or Cloudflare-fronted domain) connect to DRISTHI's multi-tenant deception backend in **under 2 minutes** without exposing any API key or ingest token in browser HTML.

It supports two complementary detection paths:
1. **Zero-Secret Browser Tripwire (Client-Side):** A 1-line `<script>` loads [drishti-trap.js](backend/app/static/drishti-trap.js) (3,799 bytes raw), plants invisible `aria-hidden` traps for scrapers/bots/AI crawlers, and sends events to the **origin-locked public beacon** (`POST /api/v1/beacon/{site_id}`).
2. **Server / Edge Decoy Middleware (Server-Side):** Copy-paste templates for **Cloudflare Worker**, **Express.js / Next.js**, **FastAPI**, and **`robots.txt`** intercept configured `trap_paths` (`/.env`, `/wp-login.php`, `/admin/backup`, `/api/internal/debug`), return convincing decoy responses, and forward telemetry asynchronously to `POST /api/v1/events/ingest` with a server-side `X-Drishti-Ingest-Token` (`<DRISHTI_INGEST_TOKEN>` placeholder in generated snippets).

Both paths converge into the same `IngestionService.ingest_payload()` pipeline — producing `AttackEvent` records, MITRE ATT&CK `T1046` mappings, non-NOISE `SUSPICIOUS` alert tiering, incident aggregation, live tenant-scoped WebSocket updates, webhooks, and threat-intelligence pipeline events.

---

## 2. Personas & Entry Points

| Actor | Goal | Credentials Used | Primary Surface |
| --- | --- | --- | --- |
| **Customer / SOC Operator** | Register domain, verify connection, copy snippet, monitor live hits | Workspace API key (`drishti_live_*`) or `BACKEND_API_KEY` (stored in `sessionStorage` only) | SOC Dashboard (`dashboard.html#assets` → **`Websites`** tab) |
| **Normal Human Visitor** | Browse customer website normally | None | Never sees or triggers traps (`aria-hidden="true"`, `tabIndex=-1`, off-screen) |
| **Scraper / Bot / AI Agent** | Crawl hidden links, autofill hidden form inputs, or probe decoy routes | None | Customer website DOM (`drishti-trap.js`) or decoy URL routes (`trap_paths`) |
| **Edge / App Server** | Serve fake decoy responses & forward trap telemetry | Write-only `X-Drishti-Ingest-Token` (`drishti_ing_*`) | Cloudflare Worker / Express / FastAPI middleware → `POST /api/v1/events/ingest` |

---

## 3. End-to-End User Flow (Dashboard Onboarding in < 2 Minutes)

This diagram shows every screen, modal, and click a user takes inside `dashboard.html` from first login to seeing a live website event arrive.

```mermaid
flowchart TD
    A["Open dashboard.html"] --> B{"Workspace Mode"}
    B -- "DEMO MODE" --> C["Click Tenant pill -> Connect DRISHTI Workspace"]
    C --> D["Enter Tenant ID + X-API-Key (verified via /api/v1/auth/verify)"]
    D --> E["LIVE mode active + WS /ws/events connected"]
    B -- "LIVE" --> E
    B -- "Stay in DEMO" --> F["In-memory demo state (1 seeded site)"]
    E --> G["Click nav 06 Assets & Tripwires (#assets)"]
    F --> G
    G --> H["Select 4th tab: Websites"]
    H --> I["Click + Connect Site"]
    I --> J["Fill Website Name, Allowed Origin, optional Trap Paths"]
    J --> K["Click Register Website (POST /api/v1/websites)"]
    K --> L["Row added with badge: Waiting for first event"]
    K --> M["Snippets modal auto-opens (GET /api/v1/websites/{site_id}/connectors)"]
    M --> N["Choose template: HTML Script / Cloudflare / Express / FastAPI / robots.txt"]
    N --> O["Click Copy Snippet and paste into customer site"]
    O --> P["Click Send Test Trap Event (POST /api/v1/websites/{site_id}/test-event)"]
    P --> Q["Event hits IngestionService + WS /ws/events broadcast"]
    Q --> R["Badge flips to Connected + Last Event timestamp updates"]
```

### Step-by-Step Operator Experience

1. **Connect Workspace (Optional for Demo):**
   - If unauthenticated, the dashboard starts cleanly in `DEMO MODE` with a pre-seeded demo site (`Main Storefront (Demo)` at `https://shop.example.com`) so users can explore the entire flow offline with zero network calls.
   - To connect live, the operator clicks the **`Tenant`** pill in the top bar, enters their `Tenant ID` and `X-API-Key`, and switches to `LIVE` mode (credentials remain in `sessionStorage` only; rejected keys are never persisted).
2. **Open the `Websites` Tab:**
   - Navigate to **`06 Assets & Tripwires`** (`#assets`) in the left rail ([dashboard.html](frontend/dashboard.html#L121-L125)).
   - Click the 4th WAI-ARIA tab **`Websites`** ([assets.ts](frontend/src/dashboard/views/assets.ts)).
   - Existing connected sites appear in a table with columns: **Website** (`name` + `site_id`), **Origin**, **Status** (`Waiting for first event` or `Connected`), **Last Event** (relative age + UTC tooltip), and **Actions**.
3. **Register a Website (`+ Connect Site`):**
   - Click **`+ Connect Site`** to open the **Connect External Website** modal.
   - Enter:
     - **Website Name** (e.g., `Main Storefront`, min 2 chars)
     - **Allowed Origin** (e.g., `https://shop.example.com` — scheme + host + optional port; trailing slashes are trimmed in the UI and strictly rejected by the API if sent directly)
     - **Decoy Trap Paths** (pre-filled with `/.env, /wp-login.php, /admin/backup, /api/internal/debug`)
   - Submit **`Register Website`**. Backend generates a unique public `site_id` (`drishti_site_<24-hex-chars>`), saves the row under the authenticated tenant, and shows **`Waiting for first event`**.
4. **Copy Integration Snippet (Auto-Opened Modal):**
   - Immediately after registration, the **`<Site Name> Snippets`** modal opens (and can be reopened anytime via the row's **`Snippets`** button).
   - Pick any of the 5 ready-to-paste templates from the dropdown and click **`Copy Snippet`**:
     - **HTML Script Tag** — zero-secret 1-line drop-in tag for `<head>` or `<body>`
     - **Cloudflare Worker (`worker.js`)** — edge interceptor using `wrangler secret put DRISHTI_INGEST_TOKEN`
     - **Express / Next.js Middleware** — server-side route trap middleware
     - **FastAPI Middleware** — async Python middleware
     - **`robots.txt` Bait** — `Disallow:` entries pointing scanners to trap routes
   - All server-side templates embed `<DRISHTI_INGEST_TOKEN>` placeholders so raw secrets are never re-exposed.
5. **Verify End-to-End (`Send Test Trap Event`):**
   - Click **`Send Test Trap Event`** either inside the Snippets modal or directly in the table row.
   - Because the dashboard runs on a different origin than the customer's registered site, this button calls the authenticated, tenant-scoped `POST /api/v1/websites/{site_id}/test-event` endpoint instead of weakening beacon origin enforcement.
   - The event passes through the real ingestion pipeline, flips the badge to **`Connected`**, updates **Last Event**, and broadcasts over `/ws/events` to `#overview` and the live toast/telemetry feed.
6. **Disconnect a Website (`Remove`):**
   - Click **`Remove`** → two-step inline **`Confirm`** / **`Cancel`** calls `DELETE /api/v1/websites/{site_id}`.
   - The site is soft-deactivated (`is_active = False`): it disappears from `GET /api/v1/websites`, and any future beacon/preflight requests for that `site_id` immediately return `404`.

---

## 4. Runtime Visitor / Bot Interaction Flow (Browser SDK + Public Beacon)

This sequence shows what happens after the customer pastes the 1-line `<script>` tag into their website.

```mermaid
sequenceDiagram
    participant U as Visitor / Bot / Scraper
    participant Site as Customer Website (https://shop.example.com)
    participant SDK as DRISTHI Backend (/sdk/v1/drishti-trap.js)
    participant CORS as BeaconCORSMiddleware
    participant Beacon as POST /api/v1/beacon/{site_id}
    participant Pipe as IngestionService + DB + WS
    participant SOC as SOC Dashboard (/ws/events)

    U->>Site: Load webpage
    Site->>SDK: GET /sdk/v1/drishti-trap.js
    SDK-->>Site: 200 OK (application/javascript, cached 1h, nosniff)
    Note over Site: Reads data-site & data-api from script tag.<br/>Plants off-screen aria-hidden decoy link<br/>and hidden website_url_confirm input.<br/>Exposes window.drishtiReportTrap().

    Note over U,Site: Normal human never clicks/fills hidden elements.

    alt Bot clicks decoy link (/admin-backup-export)
        U->>Site: click decoy link
        Site->>Site: preventDefault() -> trap_type = honeypot_link_click
    else Bot fills or submits hidden honeypot field
        U->>Site: input / submit website_url_confirm
        Site->>Site: Drops input value (never reads PII) -> trap_type = honeypot_form_fill
    else App calls custom trap helper
        Site->>Site: window.drishtiReportTrap("hidden_admin_probe", "/secret")
    end

    Site->>CORS: navigator.sendBeacon (text/plain) or fetch keepalive
    CORS->>Beacon: Lookup active site_id, strip inner CORS + credentials headers
    Beacon->>Beacon: 1. Active site? (404)<br/>2. Origin/Referer == site.origin? (403)<br/>3. Rate limit <= 30/min per (site_id, ip)? (429)<br/>4. Content-Type json or text/plain? (415)<br/>5. Body <= 4 KB stream cap? (413)<br/>6. Valid JSON & trap_type? (400/422)
    Beacon->>Pipe: record_beacon_event() -> ingest_payload()
    Pipe->>Pipe: Save AttackEvent (web / suspicious_request / high)<br/>MITRE T1046 + AlertTier SUSPICIOUS (score 35)<br/>Aggregate Incident + update last_event_at
    Pipe-->>SOC: Broadcast NEW_EVENT & incident.created/updated
    Beacon-->>CORS: 202 Accepted (event_id, persisted=1)
    CORS-->>Site: 202 + Access-Control-Allow-Origin: site.origin (no credentials)
```

### Privacy & CSP Guarantees in [drishti-trap.js](backend/app/static/drishti-trap.js)
- **Zero secrets in HTML:** Only the public `site_id` (`drishti_site_*`) and backend URL appear in `<script data-site="..." data-api="...">`.
- **Zero PII / password / cookie collection:**
  - `safePath()` sends only `window.location.pathname` (strips query strings and hashes so URL tokens never leak).
  - The honeypot input listener checks only `hp.value.length > 0` and sends the constant string `"website_url_confirm"` — the typed value is never read or transmitted.
- **Deduplicated per page load:** `reportOnce()` prevents accidental spam from repeated clicks/keystrokes on the same trap.
- **Preflight-free transport:** Uses `navigator.sendBeacon()` with a `text/plain` Blob (falling back to `fetch(..., { mode: "cors", credentials: "omit", keepalive: true, headers: { "Content-Type": "text/plain" } })`) so browsers deliver telemetry even during page unload without blocking navigation.
- **Accessibility safe:** Traps sit inside an off-screen `div[data-drishti-trap-root="1"]` with `aria-hidden="true"` and `tabIndex = -1`, so screen readers and keyboard-only users skip them completely.

---

## 5. Server / Edge Decoy Flow (Cloudflare Worker, Express, FastAPI, `robots.txt`)

When a scanner or attacker requests a path such as `/.env` or `/wp-login.php`, the customer's edge or server middleware handles it without touching normal traffic:

```mermaid
flowchart LR
    Scanner["Attacker / Scanner"] --> Edge["Customer Edge or App Middleware"]
    Edge --> Check{"Path in TRAP_PATHS?"}
    Check -- "No (legitimate traffic)" --> Origin["Pass straight to real website / next()"]
    Check -- "Yes (decoy path hit)" --> Fake["Return fake response<br/>(.env decoy / 401 login / 403 JSON)"]
    Check -- "Yes (async background)" --> Ingest["POST /api/v1/events/ingest<br/>Header: X-Drishti-Ingest-Token<br/>asset_id = site_id"]
    Ingest --> Pipeline["IngestionService -> AttackEvent -> MITRE T1046 -> Incident -> WS"]
    Pipeline --> Dash["SOC Dashboard (#overview & #assets)"]
```

| Connector Template | Where It Runs | Auth Used | Best For |
| --- | --- | --- | --- |
| **HTML Script Tag** | Browser DOM | None (origin-locked) | Static sites, marketing pages, storefronts, DOM scraper/AI-agent traps |
| **Cloudflare Worker (`worker.js`)** | Cloudflare edge | `env.DRISHTI_INGEST_TOKEN` (via `wrangler secret put`) | Any domain behind Cloudflare; zero origin server load, uses `ctx.waitUntil()` |
| **Express / Next.js Middleware** | Node.js server | `process.env.DRISHTI_INGEST_TOKEN` | Express APIs, Next.js custom servers / route handlers |
| **FastAPI Middleware** | Python ASGI server | `os.environ["DRISHTI_INGEST_TOKEN"]` | Python SaaS APIs, internal portals |
| **`robots.txt` Bait** | Public `/robots.txt` | None | Luring automated crawlers toward configured `trap_paths` |

---

## 6. Beacon Security Gate & Website State Lifecycle

### Ordered Enforcement Pipeline on `POST /api/v1/beacon/{site_id}`

Every inbound beacon request executes strict fail-closed checks in [beacon.py](backend/app/core/beacon.py) and [websites.py](backend/app/api/routes/websites.py):

| Step | Check | Failure Status | Why |
| --- | --- | --- | --- |
| 0 | `BeaconCORSMiddleware` (outermost, `/api/v1/beacon/*` only) | `404` / `403` on `OPTIONS` | Per-site dynamic CORS without loosening global `CORSMiddleware`; always strips `Access-Control-Allow-Credentials` |
| 1 | Lookup active `MonitoredWebsite` by `site_id` | `404 Not Found` | Rejects unknown or soft-deleted sites immediately |
| 2 | Exact normalized `Origin` (or `Referer` origin fallback) == `site.origin` | `403 Forbidden` | Blocks unauthorized third-party sites without leaking ACAO header |
| 3 | Sliding-window rate limit per `(site_id, leftmost valid X-Forwarded-For IP)` | `429 Too Many Requests` + `Retry-After` | Caps bursts at 30 req/min per site+IP behind reverse proxies like Render |
| 4 | `Content-Type` is `application/json` or `text/plain` | `415 Unsupported Media Type` | Supports `sendBeacon()` and JSON APIs while rejecting form/multipart uploads |
| 5 | Streaming body size cap (`<= 4,096` bytes) before JSON parsing | `413 Content Too Large` | Defends memory against oversized declared or chunked payloads |
| 6 | Non-empty UTF-8 JSON object | `400 Bad Request` / `422` | Rejects malformed payloads cleanly |
| 7 | `BeaconEventPayload` schema (`trap_type` in allowlist, sanitized `page_path`) | `422 Unprocessable Content` | Returns JSON-safe `{loc, msg, type}` errors only |

### Allowed `trap_type` Values
`honeypot_link_click`, `honeypot_form_fill`, `hidden_admin_probe`, `robots_bait_hit`, `custom_trap`, `test_trap`

### Website Connection State Machine

```mermaid
stateDiagram-v2
    [*] --> Waiting: POST /api/v1/websites (is_active=true, last_event_at=null)
    Waiting --> Connected: First beacon hit or Send Test Trap Event (updates last_event_at)
    Connected --> Connected: Subsequent trap events refresh last_event_at
    Waiting --> Deactivated: DELETE /api/v1/websites/{site_id} (is_active=false)
    Connected --> Deactivated: DELETE /api/v1/websites/{site_id} (is_active=false)
    Deactivated --> [*]: Omitted from list; beacon returns 404
```

---

## 7. Backend Ingestion Mapping & Live Dashboard Behavior

When `WebsiteConnectorService.record_beacon_event()` forwards a trap hit into `IngestionService.ingest_payload()` ([website_connector_service.py](backend/app/services/website_connector_service.py)):

* **Normalized event payload:**
  * `protocol`: `"HTTP"` → `source_service`: `"web"`
  * `asset_id`: `site.site_id` (auto-registered in `deceptive_assets` under `site.tenant_id` if absent)
  * `source_ip`: leftmost valid IP from `X-Forwarded-For` (fallback `request.client.host`)
  * `event_type`: `"suspicious_request"`
  * `severity`: `"high"`
  * `status`: `"detected"`
  * `metadata`: `trap_type`, `website_name`, `origin`, `path`, `url`, `detail`, `user_agent` (max 256 chars), `reason`, `connector: "website_beacon"`
* **Downstream pipeline effects:**
  1. **MITRE ATT&CK:** Classified as **`T1046`** (*Network Service Discovery*).
  2. **Alert Tiering:** Scored as **`35` / `SUSPICIOUS`** (not `NOISE`), so WebSocket broadcasts are never suppressed.
  3. **Incident Aggregation:** Correlated into evolving tenant incidents (`incident.created` / `incident.updated`).
  4. **Real-Time UI:** Broadcast strictly to authenticated `/ws/events` clients bound to `site.tenant_id`.
  5. **Website Status:** Updates `MonitoredWebsite.last_event_at`, flipping the UI badge to **`Connected`**.

---

## 8. File Map & API Quick Reference

| Component | File |
| --- | --- |
| SQLAlchemy 2.0 Model | [monitored_website.py](backend/app/models/monitored_website.py) |
| Alembic Migration (`0019_monitored_websites`) | [0019_monitored_websites.py](backend/alembic/versions/0019_monitored_websites.py) |
| Origin Lock, IP Extraction, Rate Limiter, CORS Middleware | [beacon.py](backend/app/core/beacon.py) |
| Pydantic Schemas | [website.py](backend/app/schemas/website.py) |
| Service & Snippet Templates | [website_connector_service.py](backend/app/services/website_connector_service.py) |
| FastAPI Routes (`websites` & `sdk_router`) | [websites.py](backend/app/api/routes/websites.py) |
| Hosted JS Tripwire SDK | [drishti-trap.js](backend/app/static/drishti-trap.js) |
| App Wiring & Middleware Stack | [main.py](backend/app/main.py) |
| Dashboard Types / API / Demo Data / UI Tab | [types.ts](frontend/src/dashboard/types.ts), [api.ts](frontend/src/dashboard/api.ts), [demoData.ts](frontend/src/dashboard/demoData.ts), [assets.ts](frontend/src/dashboard/views/assets.ts) |
| Backend Tests & Auth Audit | [test_websites_api.py](backend/tests/api/test_websites_api.py), [test_auth_boundary_audit.py](backend/tests/integration/test_auth_boundary_audit.py), [test_migration_verification.py](backend/tests/integration/test_migration_verification.py) |

### Endpoints

| Method | Path | Auth | Purpose |
| --- | --- | --- | --- |
| `GET` | `/sdk/v1/drishti-trap.js` | Public | Serve zero-dependency CSP-friendly JS tripwire SDK |
| `POST` | `/api/v1/beacon/{site_id}` | Public (origin-locked) | Accept browser trap beacon (`application/json` or `text/plain`, ≤ 4 KB, 30 req/min per site+IP) |
| `OPTIONS` | `/api/v1/beacon/{site_id}` | Public (origin-locked) | Dynamic per-site CORS preflight (`204` exact origin match, `403` mismatch, `404` unknown) |
| `POST` | `/api/v1/websites` | `verify_service_api_key` | Register website for current tenant |
| `GET` | `/api/v1/websites` | `verify_service_api_key` | List active websites + `connection_status` for current tenant |
| `DELETE` | `/api/v1/websites/{site_id}` | `verify_service_api_key` | Soft-deactivate website (403 cross-tenant, 404 missing) |
| `GET` | `/api/v1/websites/{site_id}/connectors` | `verify_service_api_key` | Return 5 copy-paste snippets with `<DRISHTI_INGEST_TOKEN>` placeholders |
| `POST` | `/api/v1/websites/{site_id}/test-event` | `verify_service_api_key` | Trigger verified `test_trap` hit through ingestion pipeline |

---

## 9. Verification Snapshot (`c7be105`)

| Verification | Result |
| --- | --- |
| `alembic heads` | `0019_monitored_websites (head)` |
| `pytest backend/tests -q` | **286 passed, 1 skipped** (0 failures, 56.24s) |
| `scripts/smoke_live.py --local` | **5/5 PASS** |
| `npm --prefix frontend run build` | **PASS** (1.36s, zero TS errors) |
| `npm --prefix frontend run verify` | **ALL FRONTEND CHECKS PASSED** (zero raw hex/rgb/hsl, zero `localStorage`) |
| `node frontend/scripts/test-integration.mjs` | **33/33 PASS** |
| Secret & hygiene scan | **Clean** (no `.db`/`.log`/`.env` or hardcoded secret literals) |

---

## 10. Operational Considerations & Next Enhancements

> [!TIP]
> Because `SlidingWindowRateLimiter` stores buckets in process memory, keep Uvicorn pinned to `workers=1` (matching existing Threat Intel in-process state in [main.py](backend/app/main.py#L140-L141)). If scaling horizontally later, back the limiter with Redis.

* **Optional future enhancements (not yet implemented):**
  * Editable website settings (`PATCH /api/v1/websites/{site_id}`) to update `trap_paths` or `name` without re-registering a new `site_id`.
  * Per-site event counters (`events_24h` / `total_events`) shown directly in the `Websites` table.
  * Direct 1-click **"Mint Ingest Token for Site"** link from the Snippets modal when deploying Cloudflare/Express/FastAPI middleware so operators don't need to jump to `#containment`.
