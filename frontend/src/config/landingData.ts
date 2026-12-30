import type { CodeSnippet, LogEntry, PlanTier, TimelineStep } from './content';

export const LANDING_MEDIA_BASE = 'https://www.draftly.space/preset-sites/wingspan/media';

export const LANDING_MEDIA = {
  heroVideo: `${LANDING_MEDIA_BASE}/pixel-bird.mp4`,
  heroPoster: `${LANDING_MEDIA_BASE}/pixel-bird.jpg`,
  bandVideo: `${LANDING_MEDIA_BASE}/binary-swallow.mp4`,
  bandPoster: `${LANDING_MEDIA_BASE}/binary-swallow.jpg`,
  docsVideo: `${LANDING_MEDIA_BASE}/pixel-bird-b.mp4`,
  docsPoster: `${LANDING_MEDIA_BASE}/pixel-bird-b.jpg`,
} as const;

export const CODE_CONFIG = {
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
} as const;

export const KILL_CHAIN_LOG_ROWS: readonly LogEntry[] = [
  { t: '14:02:07.118', s: 'probed', m: 'inc_8fK2 ssh-decoy-01' },
  { t: '14:02:07.290', s: 'canary', m: 'inc_8fK2 read /home/admin/.env' },
  { t: '14:02:07.412', s: 'alert', m: 'inc_8fK2 T1552.001 · HIGH' },
  { t: '14:02:08.055', s: 'pivot', m: 'inc_8fK2 pivot → pg-decoy-02' },
  { t: '14:02:14.210', s: 'blocked', m: 'inc_8fK3 203.0.113.50 → EDL' },
  { t: '14:02:14.289', s: 'adapted', m: 'inc_8fK3 LinUCB v2 · LURE' },
  { t: '14:02:14.340', s: 'mitre', m: 'inc_8fK3 T1021 · CRITICAL' },
  { t: '14:02:14.402', s: 'webhook', m: 'inc_8fK3 POST /hooks 200' },
];

export const PLAN_TIERS: readonly PlanTier[] = [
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
];

export const PLAN_LIMITS = {
  min: 10,
  max: 10000,
  freeUpTo: 25,
  presets: [25, 150, 500, 2500, 5000] as readonly number[],
  tiers: PLAN_TIERS,
} as const;

export const SEND_DEMO_CONFIG = {
  placeholder: 'soc@yourcompany.com',
  invalid: 'That does not look like a work email address. Decoys are sharp, not psychic.',
  toastTitle: 'Kill-chain timeline',
  toastDone: 'Contained. EDL blocklist synced and webhook delivered (local simulation).',
  timeline: [
    { key: 'probed', label: 'Probed · ssh-decoy-01', time: '0 ms', at: 0 },
    { key: 'canary', label: 'Canary read · .env', time: '410 ms', at: 580 },
    { key: 'pivot', label: 'Pivot → pg-decoy-02 · T1021', time: '1.2 s', at: 1350 },
    { key: 'blocked', label: 'EDL sync · POST /hooks 200', time: '2.8 s', at: 2650 },
  ] satisfies TimelineStep[],
} as const;
