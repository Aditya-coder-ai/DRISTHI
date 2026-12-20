export interface NavLink {
  label: string;
  href: string;
}

export interface TelemetryItem {
  k: string;
  v: string;
  live?: boolean;
}

export interface LogEntry {
  t: string;
  s: 'probed' | 'canary' | 'alert' | 'pivot' | 'blocked' | 'adapted' | 'mitre' | 'webhook';
  m: string;
}

export interface PillarItem {
  key: 'breadcrumbs' | 'tiering' | 'logs';
  label: string;
  title: string;
  body: string;
  stat: {
    count: number;
    decimals: number;
    suffix: string;
    caption: string;
  };
  checks?: string[];
  lanes?: Array<{ label: string; value: string; pct: number }>;
  laneNote?: string;
  log?: LogEntry[];
}

export interface BandStat {
  count: number;
  decimals: number;
  prefix?: string;
  unit: string;
  label: string;
}

export interface PlanTier {
  id: string;
  name: string;
  upTo: number;
  targetFootprint: number;
  rangeLabel: string;
  blurb: string;
  features: string[];
  basePrice: number | null;
}

export interface CodeSnippet {
  id: string;
  label: string;
  code: string;
}

export interface TimelineStep {
  key: string;
  label: string;
  time: string;
  at: number;
}

export interface FooterColumn {
  title: string;
  links: Array<{ label: string; action: 'scroll' | 'modal'; target: string }>;
}

export interface DocsEndpoint {
  method: 'GET' | 'POST' | 'PATCH' | 'DELETE' | 'WS';
  path: string;
  auth: string;
  purpose: string;
}

export interface DocsCategory {
  id: 'core' | 'incidents' | 'rl' | 'containment';
  label: string;
  summary: string;
  endpoints: DocsEndpoint[];
}

export interface AuthBoundaryRow {
  role: string;
  header: string;
  scope: string;
}

export type DecoyPersonaId = 'legacy-staging-server' | 'corporate-file-drop' | 'full-decoy-stack' | 'custom';

export interface PersonaPreset {
  id: DecoyPersonaId;
  label: string;
  shortDesc: string;
  services: Array<'ssh-honeypot' | 'ftp-honeypot' | 'web-honeypot' | 'db-honeypot'>;
  recommendedTier: 'canary' | 'perimeter' | 'fabric' | 'enterprise';
  badge?: string;
}

export const MEDIA_BASE = 'https://www.draftly.space/preset-sites/wingspan/media';

export const MEDIA = {
  heroVideo: `${MEDIA_BASE}/pixel-bird.mp4`,
  heroPoster: `${MEDIA_BASE}/pixel-bird.jpg`,
  bandVideo: `${MEDIA_BASE}/binary-swallow.mp4`,
  bandPoster: `${MEDIA_BASE}/binary-swallow.jpg`,
  docsVideo: `${MEDIA_BASE}/pixel-bird-b.mp4`,
  docsPoster: `${MEDIA_BASE}/pixel-bird-b.jpg`,
} as const;

export const SITE = {
  brand: 'DRISHTI',
  title: 'DRISHTI — Multi-Tenant Deception & Adaptive Threat Intelligence',
  description:
    'DRISHTI deploys lightweight multi-tenant decoy services (SSH, FTP, Web Admin, PostgreSQL/MySQL) linked by honeytokens into a Cross-Service Breadcrumb Graph, mapped to MITRE ATT&CK and adapted with Disjoint LinUCB v2.',

  nav: {
    links: [
      { label: 'Why DRISHTI', href: '#reasons' },
      { label: 'Deception', href: '#deception' },
      { label: 'Plans', href: '#plans' },
      { label: 'Docs', href: '#docs' },
      { label: 'Console', href: './dashboard.html' },
    ] satisfies NavLink[],
    signin: 'Sign in',
    cta: 'Deploy a decoy',
  },

  hero: {
    eyebrow: 'Multi-tenant deception platform for security teams',
    headline: 'Threats that *surface*.',
    sub: 'DRISHTI is the deception-based security platform for teams who want to catch lateral movement before data leaves the network. One Docker command. Zero hardware appliances.',
    cta1: 'Deploy your first decoy in 60 seconds',
    cta2: 'Read the docs',
    proof: '4 decoy services · MITRE ATT&CK mapped · Strict multi-tenant isolation',
    live: 'decoy events logged today',
    telemetry: [
      { k: 'FIG. 01', v: '1 lens, 2,048 dots' },
      { k: 'DWELL TIME', v: '287.0 s', live: true },
      { k: 'VECTOR', v: '51-DIM, 1:1' },
      { k: 'SIGNAL', v: '0% NOISE' },
    ] satisfies TelemetryItem[],
  },

  reasons: {
    kicker: 'Why DRISHTI',
    title: 'Three things you will *catch* by Tuesday.',
    items: [
      {
        key: 'breadcrumbs',
        label: 'Breadcrumbs',
        title: 'Lands in a trap, not production.',
        body: 'Plant fake .env files, AWS keys, and DB creds across SSH, FTP, Web, and Database decoys. The second a stolen credential crosses services, you get mathematical proof of lateral movement.',
        stat: {
          count: 61.7,
          decimals: 1,
          suffix: '%',
          caption: 'honeytoken capture in RL benchmarks (61.7%)',
        },
        checks: ['SSH / FTP', 'Web / DB', 'MITRE'],
      },
      {
        key: 'tiering',
        label: 'Alert Tiering',
        title: 'Quieter than your SIEM.',
        body: 'Automated internet scans stay buried as NOISE. Post-login commands, canary reads, and credential pivots collapse into one kill-chain narrative with a single HMAC webhook.',
        stat: {
          count: 1,
          decimals: 0,
          suffix: ' incident',
          caption: 'raw scanner noise vs. actionable incidents',
        },
        lanes: [
          { label: 'Raw scanner logs', value: '3,400 events', pct: 100 },
          { label: 'DRISHTI', value: '1 incident', pct: 6 },
        ],
        laneNote: 'raw scanner noise vs. actionable incidents',
      },
      {
        key: 'logs',
        label: 'Kill-Chain Logs',
        title: 'Every intruder gets a flight log.',
        body: 'Probed, logged in, read canary, pivoted to Postgres, blocked at the edge: one timeline per campaign, mapped to MITRE ATT&CK and streamed live over WebSockets.',
        stat: {
          count: 400,
          decimals: 0,
          suffix: ' days',
          caption: 'of tenant-isolated telemetry on Fabric',
        },
        log: [
          { t: '14:02:07.118', s: 'probed', m: 'inc_8fK2 ssh-decoy-01' },
          { t: '14:02:07.290', s: 'canary', m: 'inc_8fK2 read /home/admin/.env' },
          { t: '14:02:07.412', s: 'alert', m: 'inc_8fK2 T1552.001 · HIGH' },
          { t: '14:02:08.055', s: 'pivot', m: 'inc_8fK2 pivot → pg-decoy-02' },
          { t: '14:02:14.210', s: 'blocked', m: 'inc_8fK3 203.0.113.50 → EDL' },
          { t: '14:02:14.289', s: 'adapted', m: 'inc_8fK3 LinUCB v2 · LURE' },
          { t: '14:02:14.340', s: 'mitre', m: 'inc_8fK3 T1021 · CRITICAL' },
          { t: '14:02:14.402', s: 'webhook', m: 'inc_8fK3 POST /hooks 200' },
        ],
      },
    ] satisfies PillarItem[],
  },

  band: {
    kicker: 'Deception',
    title: 'Deception, at the speed of *sight*.',
    sub: 'Static honeypots get fingerprinted in under a minute. DRISHTI reads 51 ATT&CK session signals with Disjoint LinUCB v2, adapts lures mid-session, and syncs confirmed attacker IPs straight to your firewall blocklist.',
    giant: 'CONTAINED',
    stats: [
      { count: 287, decimals: 0, unit: 's', label: 'avg. human dwell time (LinUCB v2 — 287 s)' },
      { count: 6.15, decimals: 2, unit: 'TTPs', label: 'unique MITRE TTPs captured per session (6.15)' },
      { count: 61.7, decimals: 1, unit: '%', label: 'honeytoken capture rate in evals (61.7%)' },
      { count: 60, decimals: 0, prefix: '< ', unit: 's', label: 'live EDL & STIX 2.1 blocklist sync (< 60 s)' },
    ] satisfies BandStat[],
  },

  plans: {
    kicker: 'Plans',
    title: 'Deploy the traps you actually *need*.',
    sub: 'Slide to your active decoy and honeytoken footprint. Zero hardware boxes, write-only ingest tokens, and no noisy per-event surprises at the end of the month.',
    volumeLabel: 'Active decoys & tokens',
    min: 10,
    max: 10000,
    freeUpTo: 25,
    presets: [25, 150, 500, 2500, 5000],
    tiers: [
      {
        id: 'canary',
        name: 'Canary',
        upTo: 25,
        targetFootprint: 25,
        rangeLabel: 'up to 25',
        blurb: 'Plant tripwires fast. Free, no card, zero hardware.',
        features: [
          '25 software honeytokens',
          '1 DNS CNAME or proxy decoy',
          '7 days of incident timelines',
        ],
        basePrice: 0,
      },
      {
        id: 'perimeter',
        name: 'Perimeter',
        upTo: 150,
        targetFootprint: 150,
        rangeLabel: 'up to 150',
        blurb: 'For live websites and apps catching real probes.',
        features: [
          'SSH, FTP, Web & DB personas',
          'Signed HMAC webhooks & WebSockets',
          '30 days of MITRE timelines',
        ],
        basePrice: 49,
      },
      {
        id: 'fabric',
        name: 'Fabric',
        upTo: 1000,
        targetFootprint: 500,
        rangeLabel: 'up to 1,000',
        blurb: 'Internal VPCs catching cross-service movement.',
        features: [
          'Cross-service Breadcrumb Graph',
          'Live Firewall EDL & STIX 2.1 feed',
          'Shadow-mode LinUCB v2 RL engine',
        ],
        basePrice: 199,
      },
      {
        id: 'enterprise',
        name: 'Enterprise',
        upTo: Number.POSITIVE_INFINITY,
        targetFootprint: 2500,
        rangeLabel: 'above 1,000',
        blurb: 'Multi-region orgs, active RL, and a real SLA.',
        features: [
          'Active LinUCB v2 RL policy engine',
          'Multi-region tenant isolation',
          '99.99% uptime SLA & engineers',
        ],
        basePrice: null,
      },
    ] satisfies PlanTier[],
    includes: [
      'Zero hardware appliances',
      'Write-only ingest tokens',
      'Strict multi-tenant isolation',
      'SSH, FTP, Web, PostgreSQL & MySQL decoys',
    ],
    cta: 'Deploy free',
    foot: 'Over 10,000 active tokens? Talk to us for dedicated RL policy tuning.',
  },

  send: {
    kicker: 'Quickstart',
    title: 'Deploy your first decoy in *60 seconds*.',
    sub: 'Boot the Compose stack, wire a canary path, and watch lateral movement collapse into one MITRE timeline. Drop a work email below to replay a simulated kill-chain alert webhook. (Demo is simulated locally; real ingestion uses write-only environment tokens.)',
    steps: [
      { n: '01', t: 'Boot the stack', d: 'One Compose command. Four isolated decoy protocols.' },
      { n: '02', t: 'Plant a canary', d: 'Drop fake .env files and DB creds into any HoneyFS path.' },
      { n: '03', t: 'Watch it pivot', d: 'Stream correlated MITRE alerts live over WebSockets.' },
    ],
    label: 'Where should the canary alert webhook land?',
    placeholder: 'soc@yourcompany.com',
    button: 'Simulate alert',
    invalid: 'That does not look like a work email address. Decoys are sharp, not psychic.',
    toastTitle: 'Kill-chain timeline',
    toastDone: 'Contained. EDL blocklist synced and webhook delivered (local simulation).',
    timeline: [
      { key: 'probed', label: 'Probed · ssh-decoy-01', time: '0 ms', at: 0 },
      { key: 'canary', label: 'Canary read · .env', time: '410 ms', at: 580 },
      { key: 'pivot', label: 'Pivot → pg-decoy-02 · T1021', time: '1.2 s', at: 1350 },
      { key: 'blocked', label: 'EDL sync · POST /hooks 200', time: '2.8 s', at: 2650 },
    ] satisfies TimelineStep[],
  },

  code: {
    defaultEmail: 'soc@yourcompany.com',
    status: '200 OK  ·  4 decoys online  ·  0% noise',
    snippets: [
      {
        id: 'docker',
        label: 'Docker',
        code: `# Boot backend, collector, and all 4 decoy services
docker compose up -d --build

# Check collector queue and decoy health
python collector/daemon.py health

# Replay a multi-stage kill-chain (isolated lab; preview: {{email}})
python scripts/simulate_full_killchain.py`,
      },
      {
        id: 'curl',
        label: 'cURL',
        code: `# Ingest batch event (simulation recipient: {{email}})
# Scoped write-only alternative: POST /api/v1/events/ingest
# with header X-Drishti-Ingest-Token: <YOUR_INGEST_TOKEN>
curl -X POST http://localhost:8000/api/events \\
  -H "X-API-Key: <YOUR_API_KEY>" \\
  -H "Content-Type: application/json" \\
  -d '[{
    "tenant_id": "tenant-apex-001",
    "source_ip": "203.0.113.50",
    "source_service": "ssh",
    "asset_id": "ssh-001",
    "event_type": "canary_triggered",
    "severity": "critical",
    "status": "attempt",
    "timestamp": "2026-12-19T12:00:00Z",
    "metadata": { "password_length": 14, "path": "/home/admin/.env" }
  }]'`,
      },
      {
        id: 'python',
        label: 'Python',
        code: `# Ingest batch event (simulation recipient: {{email}})
import os
import httpx

headers = {"X-API-Key": os.environ.get("DRISHTI_API_KEY", "<YOUR_API_KEY>")}
events = [{
    "tenant_id": "tenant-apex-001",
    "source_ip": "203.0.113.50",
    "source_service": "database",
    "asset_id": "db-001",
    "event_type": "credential_reuse",
    "severity": "critical",
    "status": "attempt",
    "timestamp": "2026-12-19T12:00:00Z",
    "metadata": {"honeytoken_id": "demo-canary-01"},
}]
resp = httpx.post(
    "http://localhost:8000/api/events",
    headers=headers,
    json=events,
)
resp.raise_for_status()`,
      },
    ] satisfies CodeSnippet[],
  },

  docs: {
    kicker: 'Docs',
    title: 'Docs written for *defenders*.',
    sub: 'Quickstarts for Docker, FastAPI, Python, and WebSockets. Every REST endpoint, MITRE mapping rule, and LinUCB v2 state signal documented with real payloads.',
    cta1: 'Open the docs',
    cta2: 'Deploy a decoy',
    chips: ['SSH', 'FTP', 'Web', 'PostgreSQL', 'MySQL', 'OpenAPI'],
  },

  docsReference: {
    categories: [
      {
        id: 'core',
        label: 'Core & Stream',
        summary: 'Readiness checks, dashboard counters, live WebSocket stream, and write-only telemetry ingest.',
        endpoints: [
          { method: 'GET', path: '/api/health', auth: 'Public', purpose: 'Backend and database readiness' },
          { method: 'GET', path: '/api/dashboard/stats', auth: 'X-API-Key / Tenant', purpose: 'Counters, severity breakdown, top TTPs' },
          { method: 'WS', path: '/ws/events?tenant_id=<tenant>', auth: 'Tenant query', purpose: 'Live WebSocket kill-chain event stream' },
          { method: 'POST', path: '/api/v1/events/ingest', auth: 'Ingest / Admin', purpose: 'Write-only normalized SecurityEvent ingestion' },
        ],
      },
      {
        id: 'incidents',
        label: 'Incidents & Graph',
        summary: 'Correlated incident timelines and cross-service breadcrumb lures with tenant isolation.',
        endpoints: [
          { method: 'GET', path: '/api/v1/incidents', auth: 'X-API-Key / Tenant', purpose: 'List tenant-scoped aggregated incidents' },
          { method: 'GET', path: '/api/v1/incidents/{incident_id}', auth: 'X-API-Key / Tenant', purpose: 'Incident detail and chronological event timeline' },
          { method: 'PATCH', path: '/api/v1/incidents/{incident_id}', auth: 'X-API-Key / Tenant', purpose: 'Update status (open, investigating, resolved, false_positive)' },
          { method: 'GET', path: '/api/v1/breadcrumbs/graph', auth: 'X-API-Key / Tenant', purpose: 'Cross-service nodes and breadcrumb lure edges' },
          { method: 'POST', path: '/api/v1/breadcrumbs', auth: 'X-API-Key / Tenant', purpose: 'Create breadcrumb link and bait artifact' },
          { method: 'DELETE', path: '/api/v1/breadcrumbs/{link_id}', auth: 'X-API-Key / Tenant', purpose: 'Soft-revoke (or ?hard=true delete) breadcrumb' },
        ],
      },
      {
        id: 'rl',
        label: 'Adaptive RL',
        summary: 'MITRE-aware Disjoint LinUCB v2 policy control, decision audit log, and shadow feedback.',
        endpoints: [
          { method: 'GET', path: '/api/v1/rl/policy', auth: 'X-API-Key (Admin)', purpose: 'View active policy version, mode, and guardrails' },
          { method: 'PATCH', path: '/api/v1/rl/policy', auth: 'X-API-Key (Admin)', purpose: 'Update mode (disabled, shadow, active) and guardrails' },
          { method: 'GET', path: '/api/v1/rl/decisions', auth: 'X-API-Key (Admin)', purpose: 'List tenant RL decisions and ineligible_reasons' },
          { method: 'POST', path: '/api/v1/rl/decide', auth: 'Ingest (rl:decide) / Admin', purpose: 'Request adaptive deception action for a session' },
          { method: 'POST', path: '/api/v1/rl/feedback', auth: 'Ingest (rl:feedback) / Admin', purpose: 'Record step outcome reward transition' },
        ],
      },
      {
        id: 'containment',
        label: 'EDL & Deploy',
        summary: 'Live firewall/WAF blocklists, read-only feed tokens, ingest tokens, and 1-command persona bundles.',
        endpoints: [
          { method: 'GET', path: '/api/v1/threat-intel/blocklist?format=text|json|stix', auth: 'Feed / Admin', purpose: 'ETag-cached EDL text, JSON, or STIX 2.1 feed' },
          { method: 'GET', path: '/api/v1/threat-intel/rules', auth: 'X-API-Key (Admin)', purpose: 'List tenant allowlist and manual block CIDR rules' },
          { method: 'POST', path: '/api/v1/threat-intel/feed-tokens', auth: 'X-API-Key (Admin)', purpose: 'Mint read-only EDL/STIX feed token (shown once)' },
          { method: 'GET', path: '/api/v1/threat-intel/snippets', auth: 'X-API-Key (Admin)', purpose: 'Get Palo Alto, Cloudflare, WAF & Nginx snippets' },
          { method: 'POST', path: '/api/v1/deployments/generate-bundle', auth: 'X-API-Key (Admin)', purpose: 'Mint hardened persona Compose bundle + ingest token' },
          { method: 'POST', path: '/api/v1/tokens/ingest', auth: 'X-API-Key (Admin)', purpose: 'Mint write-only ingest token (shown once)' },
        ],
      },
    ] satisfies DocsCategory[],
    authMatrix: [
      {
        role: 'Tenant Admin',
        header: 'X-API-Key + X-Tenant-ID',
        scope: 'Full dashboard, RL policy, breadcrumbs, and token management',
      },
      {
        role: 'Write-Only Ingest',
        header: 'X-Drishti-Ingest-Token',
        scope: 'events:write, deploy:register, heartbeat:write, opt-in rl:decide/rl:feedback (403 on reads)',
      },
      {
        role: 'Read-Only EDL Feed',
        header: 'X-Drishti-Feed-Token / Bearer',
        scope: 'Strictly GET /api/v1/threat-intel/blocklist only (403 elsewhere)',
      },
    ] satisfies AuthBoundaryRow[],
    ports: [
      { service: 'SSH (Cowrie + HoneyFS)', port: '2222' },
      { service: 'FTP (RFC 959 VFS)', port: '2121' },
      { service: 'Web Admin Portal', port: '8080' },
      { service: 'PostgreSQL Decoy', port: '5432' },
      { service: 'MySQL Decoy', port: '3306' },
      { service: 'Central FastAPI Backend', port: '8000' },
    ],
    edlSnippet: [
      '# DRISHTI EDL Blocklist -> Nginx deny sync (read-only Feed Token)',
      '# Example confirmed indicators follow RFC 5737 (203.0.113.50, 198.51.100.10)',
      'TMP=$(mktemp)',
      "curl -sfS -H 'X-Drishti-Feed-Token: <DRISHTI_FEED_TOKEN>' \\",
      "  'http://localhost:8000/api/v1/threat-intel/blocklist?format=text' \\",
      '  | awk \'NF{print "deny " $0 ";"}\' > "$TMP"',
      'mv "$TMP" /etc/nginx/conf.d/drishti_blocklist.conf',
      'nginx -t && systemctl reload nginx',
      '',
      '# Cloudflare IP List (JSON feed):',
      "# curl -sfS -H 'Authorization: Bearer <DRISHTI_FEED_TOKEN>' \\",
      "#   'http://localhost:8000/api/v1/threat-intel/blocklist?format=json'",
    ].join('\n'),
    personas: [
      {
        id: 'legacy-staging-server',
        label: 'legacy-staging-server',
        shortDesc: 'SSH + PostgreSQL/MySQL with pre-seeded .env breadcrumb lure',
        services: ['ssh-honeypot', 'db-honeypot'],
        recommendedTier: 'fabric',
        badge: 'Breadcrumb lure',
      },
      {
        id: 'corporate-file-drop',
        label: 'corporate-file-drop',
        shortDesc: 'FTP file drop + Web Admin portal decoys',
        services: ['ftp-honeypot', 'web-honeypot'],
        recommendedTier: 'perimeter',
      },
      {
        id: 'full-decoy-stack',
        label: 'full-decoy-stack',
        shortDesc: 'All 4 decoys (SSH, FTP, Web Admin, PG/MySQL)',
        services: ['ssh-honeypot', 'ftp-honeypot', 'web-honeypot', 'db-honeypot'],
        recommendedTier: 'enterprise',
        badge: 'All 4',
      },
      {
        id: 'custom',
        label: 'custom',
        shortDesc: 'Manual Docker Compose service selection (local command)',
        services: ['ssh-honeypot', 'ftp-honeypot', 'web-honeypot', 'db-honeypot'],
        recommendedTier: 'canary',
      },
    ] satisfies PersonaPreset[],
  },

  footer: {
    blurb: 'Multi-tenant cyber deception and adaptive threat intelligence for teams that catch movement early.',
    cols: [
      {
        title: 'Platform',
        links: [
          { label: 'Breadcrumb Graph', action: 'scroll', target: '#reasons' },
          { label: 'Alert Tiering', action: 'scroll', target: '#reasons' },
          { label: 'Kill-Chain Logs', action: 'scroll', target: '#reasons' },
          { label: 'LinUCB v2 RL', action: 'scroll', target: '#deception' },
          { label: 'Plans & Footprint', action: 'scroll', target: '#plans' },
        ],
      },
      {
        title: 'Developers',
        links: [
          { label: 'Quickstart', action: 'scroll', target: '#quickstart' },
          { label: 'API Reference', action: 'modal', target: 'docs' },
          { label: 'WebSocket Stream', action: 'modal', target: 'docs' },
          { label: 'Service Ports', action: 'modal', target: 'docs' },
          { label: 'Deploy a decoy', action: 'modal', target: 'deploy' },
        ],
      },
      {
        title: 'Security',
        links: [
          { label: 'Tenant Isolation', action: 'modal', target: 'docs' },
          { label: 'Data Redaction', action: 'modal', target: 'docs' },
          { label: 'Sign in', action: 'modal', target: 'signin' },
          { label: 'Canary Setup', action: 'modal', target: 'deploy' },
          { label: 'Status', action: 'scroll', target: '#deception' },
        ],
      },
    ] satisfies FooterColumn[],
    legal: '© 2026 DRISHTI Security. Zero hardware appliances.',
  },
} as const;
