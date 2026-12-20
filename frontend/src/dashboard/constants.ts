/**
 * Lightweight shared runtime constants and safe preview helpers used by both
 * live dashboard views and offline DEMO MODE without pulling demoData.ts into
 * the initial live bundle.
 */

export const LINUCB_V2_OFFLINE_BENCHMARKS = {
  source: 'rl_engine/artifacts/linucb_v2_metrics.json',
  episodes: 300,
  metrics: [
    {
      label: 'Avg. Human Dwell Time',
      unit: 's',
      max: 320,
      values: { linucbV2: 287.0, ruleBaseline: 151.7, random: 179.7 },
      note: 'Higher is better',
    },
    {
      label: 'Unique MITRE TTPs',
      unit: 'TTPs',
      max: 7,
      values: { linucbV2: 6.15, ruleBaseline: 3.02, random: 3.53 },
      note: 'Higher is better',
    },
    {
      label: 'Honeytoken Capture',
      unit: '%',
      max: 100,
      values: { linucbV2: 61.7, ruleBaseline: 38.0, random: 39.0 },
      note: 'Higher is better',
    },
    {
      label: 'Premature Disconnect Rate',
      unit: '%',
      max: 50,
      values: { linucbV2: 5.0, ruleBaseline: 40.0, random: 42.7 },
      note: 'Lower is better (-35.0 pp vs rule baseline)',
    },
  ],
} as const;

export const STATIC_DNS_CNAME_SNIPPET = [
  '# DNS CNAME Onboarding (Zero-Hardware Decoy Routing)',
  '# Point an unused internal or edge subdomain at your DRISHTI decoy ingress.',
  'legacy-admin.internal.example.  300  IN  CNAME  decoy-ingress.drishti.example.',
  '',
  '# Verify resolution before enabling alerts:',
  'dig +short legacy-admin.internal.example',
  '',
  '# Never expose production credentials in DNS TXT records.',
].join('\n');

export function buildLureArtifactPreview(
  artifactType: string | null | undefined,
  placementPath: string,
  maskedPrefix: string,
  targetHost = 'pg-decoy-02.internal',
): string {
  const safeMask = maskedPrefix || 'demo_ht_••••';
  if ((artifactType || '').includes('db') || placementPath.includes('db_backup')) {
    return [
      `# Lure Artifact: ${placementPath} (masked preview)`,
      '[postgresql_backup]',
      `host = ${targetHost}`,
      'port = 5432',
      'database = finance_staging',
      'user = svc_readonly',
      `password = ${safeMask}`,
    ].join('\n');
  }
  return [
    `# Lure Artifact: ${placementPath} (masked preview)`,
    `DRISHTI_TARGET_HOST=${targetHost}`,
    'DATABASE_PORT=5432',
    'SERVICE_ACCOUNT=svc_deploy',
    `CANARY_CREDENTIAL=${safeMask}`,
    '# Real plaintext bait is generated once on creation and never re-served.',
  ].join('\n');
}
