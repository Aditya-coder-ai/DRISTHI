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

import { DOCS_REFERENCE } from './docsReference';
import {
  CODE_CONFIG,
  KILL_CHAIN_LOG_ROWS,
  LANDING_MEDIA,
  LANDING_MEDIA_BASE,
  PLAN_LIMITS,
  SEND_DEMO_CONFIG,
} from './landingData';

export const MEDIA_BASE = LANDING_MEDIA_BASE;

export const MEDIA = LANDING_MEDIA;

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
        log: [...KILL_CHAIN_LOG_ROWS],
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
    min: PLAN_LIMITS.min,
    max: PLAN_LIMITS.max,
    freeUpTo: PLAN_LIMITS.freeUpTo,
    presets: [...PLAN_LIMITS.presets],
    tiers: [...PLAN_LIMITS.tiers],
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
    placeholder: SEND_DEMO_CONFIG.placeholder,
    button: 'Simulate alert',
    invalid: SEND_DEMO_CONFIG.invalid,
    toastTitle: SEND_DEMO_CONFIG.toastTitle,
    toastDone: SEND_DEMO_CONFIG.toastDone,
    timeline: [...SEND_DEMO_CONFIG.timeline],
  },

  code: CODE_CONFIG,

  docs: {
    kicker: 'Docs',
    title: 'Docs written for *defenders*.',
    sub: 'Quickstarts for Docker, FastAPI, Python, and WebSockets. Every REST endpoint, MITRE mapping rule, and LinUCB v2 state signal documented with real payloads.',
    cta1: 'Open the docs',
    cta2: 'Deploy a decoy',
    chips: ['SSH', 'FTP', 'Web', 'PostgreSQL', 'MySQL', 'OpenAPI'],
  },

  docsReference: DOCS_REFERENCE,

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
