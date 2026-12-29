/**
 * Realistic RFC 5737 demo dataset & in-memory mutation helpers for DEMO MODE.
 * Zero real secrets or high-entropy literals; demo minted tokens are generated
 * at runtime from an obvious placeholder pattern.
 */

import type {
  AttackerNarrative,
  AttackerTimeline,
  BlocklistEntry,
  BlocklistRule,
  BreadcrumbGraph,
  BuiltinPersona,
  ContainmentSnippets,
  CorrelatedSequence,
  DashboardStats,
  DecoyAssetView,
  FeedToken,
  Honeytoken,
  Incident,
  IngestTokenMeta,
  IntegrationEndpoint,
  LiveTelemetryItem,
  MitreMatrix,
  MonitoredWebsite,
  RLDecision,
  RLPolicy,
  SecurityAlert,
  ThreatOverview,
  WebhookDelivery,
  WebsiteConnectors,
} from './types';

import {
  LINUCB_V2_OFFLINE_BENCHMARKS,
  STATIC_DNS_CNAME_SNIPPET,
  buildLureArtifactPreview,
} from './constants';
export {
  LINUCB_V2_OFFLINE_BENCHMARKS,
  STATIC_DNS_CNAME_SNIPPET,
  buildLureArtifactPreview,
};

let demoSeq = 100;
function nextDemoToken(prefix: 'drishti_edl_demo_' | 'drishti_ing_demo_' | 'demo_ht_'): string {
  demoSeq += 1;
  return `${prefix}${demoSeq.toString(16)}`;
}

export function buildDemoSnippets(tenantId: string): ContainmentSnippets {
  const base = 'https://drishti.example.com';
  const textUrl = `${base}/api/v1/threat-intel/blocklist?format=text`;
  const jsonUrl = `${base}/api/v1/threat-intel/blocklist?format=json`;
  const stixUrl = `${base}/api/v1/threat-intel/blocklist?format=stix`;
  return {
    tenant_id: tenantId,
    feed_url_text: textUrl,
    feed_url_json: jsonUrl,
    feed_url_stix: stixUrl,
    token_placeholder: '<DRISHTI_FEED_TOKEN>',
    snippets: {
      palo_alto_edl: [
        '# Palo Alto PAN-OS External Dynamic List (IP List)',
        `# Source URL: ${textUrl}`,
        '# Auth Header: X-Drishti-Feed-Token: <DRISHTI_FEED_TOKEN>',
        '# Refresh Rate: Hourly (supports ETag / 304)',
      ].join('\n'),
      cloudflare_ip_list: [
        '# Sync DRISHTI JSON feed into Cloudflare IP List',
        `curl -sfS -H 'Authorization: Bearer <DRISHTI_FEED_TOKEN>' '${jsonUrl}' \\`,
        "  | jq -c '[.entries[] | {ip: .indicator, comment: (\"DRISHTI \" + .highest_severity)}]' \\",
        "  | curl -sfS -X PUT 'https://api.cloudflare.com/client/v4/accounts/<ACCOUNT_ID>/rules/lists/<LIST_ID>/items' \\",
        "      -H 'Authorization: Bearer <CLOUDFLARE_API_TOKEN>' \\",
        "      -H 'Content-Type: application/json' --data-binary @-",
      ].join('\n'),
      aws_waf_ip_set: [
        '# Update AWS WAFv2 IP Set from DRISHTI EDL',
        `IPS=$(curl -sfS -H 'X-Drishti-Feed-Token: <DRISHTI_FEED_TOKEN>' '${textUrl}' \\`,
        '  | awk \'NF{print ($0 ~ /\\// ? $0 : $0"/32")}\' | jq -R . | jq -s .)',
        'LOCK=$(aws wafv2 get-ip-set --name drishti-blocklist --scope REGIONAL --id <IP_SET_ID> --query LockToken --output text)',
        'aws wafv2 update-ip-set --name drishti-blocklist --scope REGIONAL --id <IP_SET_ID> --lock-token "$LOCK" --addresses "$IPS"',
      ].join('\n'),
      nginx_deny_sync: [
        '#!/usr/bin/env bash',
        'set -euo pipefail',
        'TMP=$(mktemp)',
        `curl -sfS -H 'X-Drishti-Feed-Token: <DRISHTI_FEED_TOKEN>' '${textUrl}' \\`,
        '  | awk \'NF{print "deny " $0 ";"}\' > "$TMP"',
        'mv "$TMP" /etc/nginx/conf.d/drishti_blocklist.conf',
        'nginx -t && systemctl reload nginx',
      ].join('\n'),
      dns_cname: STATIC_DNS_CNAME_SNIPPET,
    },
  };
}

export interface DemoState {
  tenantId: string;
  stats: DashboardStats;
  incidents: Incident[];
  alerts: SecurityAlert[];
  mitreMatrix: MitreMatrix;
  correlationSequences: CorrelatedSequence[];
  attackerNarratives: Record<string, AttackerNarrative>;
  attackerTimelines: Record<string, AttackerTimeline>;
  graph: BreadcrumbGraph;
  rlPolicy: RLPolicy;
  rlDecisions: RLDecision[];
  blocklistRules: BlocklistRule[];
  feedTokens: FeedToken[];
  ingestTokens: IngestTokenMeta[];
  assets: DecoyAssetView[];
  honeytokens: Honeytoken[];
  integrations: IntegrationEndpoint[];
  deliveries: WebhookDelivery[];
  websites: MonitoredWebsite[];
  telemetry: LiveTelemetryItem[];
}

export function createDemoState(tenantId: string): DemoState {
  const t = tenantId || 'tenant-apex-001';
  const now = Date.now();
  const isoAgo = (mins: number) => new Date(now - mins * 60_000).toISOString();

  const assets: DecoyAssetView[] = [
    {
      asset_id: 'ssh-decoy-01',
      tenant_id: t,
      name: 'Legacy Bastion SSH',
      asset_type: 'ssh_honeypot',
      service: 'ssh',
      environment: 'aws-vpc-staging',
      status: 'active',
      heartbeat_status: 'active',
      last_heartbeat_at: isoAgo(1),
      hostname: 'ssh-decoy-01.internal',
      port: 2222,
      deployment_id: 'dep-ssh-01',
    },
    {
      asset_id: 'ftp-decoy-01',
      tenant_id: t,
      name: 'Corporate File Drop FTP',
      asset_type: 'ftp_honeypot',
      service: 'ftp',
      environment: 'on-prem-dmz',
      status: 'active',
      heartbeat_status: 'active',
      last_heartbeat_at: isoAgo(2),
      hostname: 'ftp-decoy-01.internal',
      port: 2121,
      deployment_id: 'dep-ftp-01',
    },
    {
      asset_id: 'web-decoy-01',
      tenant_id: t,
      name: 'Admin Console Portal',
      asset_type: 'http_honeypot',
      service: 'web',
      environment: 'aws-vpc-staging',
      status: 'active',
      heartbeat_status: 'active',
      last_heartbeat_at: isoAgo(1),
      hostname: 'web-decoy-01.internal',
      port: 8080,
      deployment_id: 'dep-web-01',
    },
    {
      asset_id: 'pg-decoy-02',
      tenant_id: t,
      name: 'Staging Finance Postgres',
      asset_type: 'database_honeypot',
      service: 'database',
      environment: 'aws-vpc-staging',
      status: 'active',
      heartbeat_status: 'active',
      last_heartbeat_at: isoAgo(3),
      hostname: 'pg-decoy-02.internal',
      port: 5432,
      deployment_id: 'dep-pg-02',
    },
  ];

  const honeytokens: Honeytoken[] = [
    {
      token_id: 'ht-db-001',
      tenant_id: t,
      name: 'Staging Postgres Read Cred',
      token_type: 'database_credential',
      asset_id: 'pg-decoy-02',
      description: 'Planted inside /home/admin/.env on ssh-decoy-01',
      status: 'triggered',
      token_value_masked: 'db_ht_••••4a9c',
      trigger_count: 3,
      last_triggered_at: isoAgo(6),
      expires_at: isoAgo(-60 * 24 * 60),
      created_at: isoAgo(60 * 24 * 14),
      updated_at: isoAgo(6),
    },
    {
      token_id: 'ht-aws-002',
      tenant_id: t,
      name: 'Sandbox IAM ReadOnly Bait',
      token_type: 'aws_iam',
      asset_id: 'ftp-decoy-01',
      description: 'Placed in /exports/aws_notes.txt',
      status: 'active',
      token_value_masked: 'aws_ht_••••7d1e',
      trigger_count: 0,
      last_triggered_at: null,
      expires_at: isoAgo(-60 * 24 * 45),
      created_at: isoAgo(60 * 24 * 10),
      updated_at: isoAgo(60 * 24 * 10),
    },
    {
      token_id: 'ht-ssh-003',
      tenant_id: t,
      name: 'Jumpbox Deploy Key Bait',
      token_type: 'ssh_credential',
      asset_id: 'ssh-decoy-01',
      description: 'Cross-service lure from web-decoy-01',
      status: 'active',
      token_value_masked: 'ssh_ht_••••2f8b',
      trigger_count: 1,
      last_triggered_at: isoAgo(180),
      expires_at: isoAgo(-60 * 24 * 30),
      created_at: isoAgo(60 * 24 * 20),
      updated_at: isoAgo(180),
    },
    {
      token_id: 'ht-api-004',
      tenant_id: t,
      name: 'Legacy Admin API Token',
      token_type: 'api_token',
      asset_id: 'web-decoy-01',
      description: 'Retired quarterly rotation token',
      status: 'revoked',
      token_value_masked: 'api_ht_••••9c01',
      trigger_count: 0,
      last_triggered_at: null,
      expires_at: isoAgo(60 * 24 * 2),
      created_at: isoAgo(60 * 24 * 90),
      updated_at: isoAgo(60 * 24 * 3),
    },
  ];

  const incidents: Incident[] = [
    {
      id: 'inc-8fK2-001',
      tenant_id: t,
      attacker_ip: '203.0.113.50',
      status: 'open',
      severity: 'CRITICAL',
      risk_score: 94,
      mitre_techniques: ['T1110', 'T1552.001', 'T1021.004', 'T1078'],
      assets_touched: ['ssh-decoy-01', 'pg-decoy-02'],
      honeytokens_used: ['ht-db-001'],
      event_count: 14,
      highest_webhook_tier: 'CRITICAL',
      summary: 'SSH login → read /home/admin/.env canary → pivoted to pg-decoy-02 with stolen DB lure',
      first_seen_at: isoAgo(24),
      last_seen_at: isoAgo(6),
      created_at: isoAgo(24),
      updated_at: isoAgo(6),
      timeline: [
        {
          event_id: 'evt-ssh-101',
          session_id: 'sess-demo-8fK2',
          source_ip: '203.0.113.50',
          source_port: 51422,
          source_service: 'ssh',
          asset_id: 'ssh-decoy-01',
          event_type: 'login_success',
          username: 'admin',
          severity: 'medium',
          threat_score: 48,
          alert_tier: 'SUSPICIOUS',
          status: 'observed',
          timestamp: isoAgo(24),
          activity: { command: 'ssh admin@ssh-decoy-01' },
          metadata: { password_length: 12 },
          mitre_techniques: [{ technique_id: 'T1110', technique_name: 'Brute Force', tactic: 'Credential Access' }],
        },
        {
          event_id: 'evt-ssh-102',
          session_id: 'sess-demo-8fK2',
          source_ip: '203.0.113.50',
          source_port: 51422,
          source_service: 'ssh',
          asset_id: 'ssh-decoy-01',
          event_type: 'canary_triggered',
          username: 'admin',
          severity: 'high',
          threat_score: 76,
          alert_tier: 'HIGH',
          status: 'detected',
          timestamp: isoAgo(16),
          activity: { command: 'cat /home/admin/.env' },
          metadata: { path: '/home/admin/.env', honeytoken_id: 'ht-db-001' },
          mitre_techniques: [{ technique_id: 'T1552.001', technique_name: 'Credentials in Files', tactic: 'Credential Access' }],
        },
        {
          event_id: 'evt-db-103',
          session_id: 'sess-demo-8fK2-db',
          source_ip: '203.0.113.50',
          source_port: 52108,
          source_service: 'database',
          asset_id: 'pg-decoy-02',
          event_type: 'credential_reuse',
          username: 'svc_readonly',
          severity: 'critical',
          threat_score: 94,
          alert_tier: 'CRITICAL',
          status: 'contained',
          timestamp: isoAgo(6),
          activity: { command: 'SELECT table_name FROM information_schema.tables;' },
          metadata: { lateral_movement_detected: true, password_length: 16 },
          mitre_techniques: [{ technique_id: 'T1021.004', technique_name: 'Remote Services', tactic: 'Lateral Movement' }],
        },
      ],
    },
    {
      id: 'inc-9cM4-002',
      tenant_id: t,
      attacker_ip: '198.51.100.24',
      status: 'investigating',
      severity: 'HIGH',
      risk_score: 78,
      mitre_techniques: ['T1083', 'T1005'],
      assets_touched: ['ftp-decoy-01'],
      honeytokens_used: [],
      event_count: 9,
      highest_webhook_tier: 'HIGH',
      summary: 'Repeated FTP directory enumeration targeting /exports/finance and backup archives',
      first_seen_at: isoAgo(95),
      last_seen_at: isoAgo(28),
      created_at: isoAgo(95),
      updated_at: isoAgo(28),
      timeline: [
        {
          event_id: 'evt-ftp-201',
          session_id: 'sess-demo-9cM4',
          source_ip: '198.51.100.24',
          source_port: 49210,
          source_service: 'ftp',
          asset_id: 'ftp-decoy-01',
          event_type: 'file_list',
          username: 'backup_ops',
          severity: 'high',
          threat_score: 74,
          alert_tier: 'HIGH',
          status: 'observed',
          timestamp: isoAgo(28),
          activity: { command: 'LIST /exports/finance' },
          metadata: { password_length: 10 },
          mitre_techniques: [{ technique_id: 'T1083', technique_name: 'File and Directory Discovery', tactic: 'Discovery' }],
        },
      ],
    },
    {
      id: 'inc-4aR7-003',
      tenant_id: t,
      attacker_ip: '192.0.2.15',
      status: 'open',
      severity: 'SUSPICIOUS',
      risk_score: 46,
      mitre_techniques: ['T1595.002'],
      assets_touched: ['web-decoy-01'],
      honeytokens_used: [],
      event_count: 6,
      highest_webhook_tier: null,
      summary: 'Targeted admin portal probes requesting /api/config and /debug endpoints',
      first_seen_at: isoAgo(210),
      last_seen_at: isoAgo(140),
      created_at: isoAgo(210),
      updated_at: isoAgo(140),
      timeline: [
        {
          event_id: 'evt-web-301',
          session_id: 'sess-demo-4aR7',
          source_ip: '192.0.2.15',
          source_port: 41008,
          source_service: 'web',
          asset_id: 'web-decoy-01',
          event_type: 'http_probe',
          username: null,
          severity: 'medium',
          threat_score: 46,
          alert_tier: 'SUSPICIOUS',
          status: 'observed',
          timestamp: isoAgo(140),
          activity: { command: 'GET /api/config HTTP/1.1' },
          metadata: {},
          mitre_techniques: [{ technique_id: 'T1595.002', technique_name: 'Vulnerability Scanning', tactic: 'Reconnaissance' }],
        },
      ],
    },
    {
      id: 'inc-2pX9-004',
      tenant_id: t,
      attacker_ip: '203.0.113.77',
      status: 'resolved',
      severity: 'HIGH',
      risk_score: 71,
      mitre_techniques: ['T1110.001'],
      assets_touched: ['ssh-decoy-01'],
      honeytokens_used: [],
      event_count: 22,
      highest_webhook_tier: 'HIGH',
      summary: 'Sustained SSH password spray blocked via manual EDL containment rule',
      first_seen_at: isoAgo(640),
      last_seen_at: isoAgo(420),
      created_at: isoAgo(640),
      updated_at: isoAgo(390),
      timeline: [],
    },
  ];

  const graph: BreadcrumbGraph = {
    tenant_id: t,
    nodes: assets.map((a) => ({
      id: a.asset_id,
      asset_id: a.asset_id,
      name: a.name,
      asset_type: a.asset_type,
      environment: a.environment,
      status: a.heartbeat_status,
      service: a.service,
      hostname: a.hostname,
      port: a.port,
    })),
    edges: [
      {
        id: 'bc-link-01',
        source: 'ssh-decoy-01',
        target: 'pg-decoy-02',
        source_asset_id: 'ssh-decoy-01',
        target_asset_id: 'pg-decoy-02',
        honeytoken_id: 'ht-db-001',
        honeytoken_type: 'database_credential',
        token_value_masked: 'db_ht_••••4a9c',
        placement_path: '/home/admin/.env',
        description: 'Legacy staging DB lure planted on SSH bastion',
        status: 'triggered',
        trigger_count: 3,
        artifact_type: 'env_file',
        created_at: isoAgo(60 * 24 * 12),
        last_triggered_at: isoAgo(6),
        artifact_preview: buildLureArtifactPreview('env_file', '/home/admin/.env', 'db_ht_••••4a9c', 'pg-decoy-02.internal'),
      },
      {
        id: 'bc-link-02',
        source: 'ftp-decoy-01',
        target: 'web-decoy-01',
        source_asset_id: 'ftp-decoy-01',
        target_asset_id: 'web-decoy-01',
        honeytoken_id: 'ht-aws-002',
        honeytoken_type: 'aws_iam',
        token_value_masked: 'aws_ht_••••7d1e',
        placement_path: '/exports/db_backup.conf',
        description: 'Cross-service backup note pointing to admin portal',
        status: 'active',
        trigger_count: 0,
        artifact_type: 'db_backup_conf',
        created_at: isoAgo(60 * 24 * 8),
        last_triggered_at: null,
        artifact_preview: buildLureArtifactPreview('db_backup_conf', '/exports/db_backup.conf', 'aws_ht_••••7d1e', 'web-decoy-01.internal'),
      },
      {
        id: 'bc-link-03',
        source: 'web-decoy-01',
        target: 'ssh-decoy-01',
        source_asset_id: 'web-decoy-01',
        target_asset_id: 'ssh-decoy-01',
        honeytoken_id: 'ht-ssh-003',
        honeytoken_type: 'ssh_credential',
        token_value_masked: 'ssh_ht_••••2f8b',
        placement_path: '/var/www/config/deploy_note.env',
        description: 'Retired portal-to-bastion breadcrumb lure',
        status: 'revoked',
        trigger_count: 1,
        artifact_type: 'env_file',
        created_at: isoAgo(60 * 24 * 20),
        last_triggered_at: isoAgo(180),
        artifact_preview: buildLureArtifactPreview('env_file', '/var/www/config/deploy_note.env', 'ssh_ht_••••2f8b', 'ssh-decoy-01.internal'),
      },
    ],
    summary: {
      node_count: 4,
      edge_count: 3,
      active_edges: 1,
      triggered_edges: 1,
      revoked_edges: 1,
      total_triggers: 4,
      incident_count: 1,
    },
  };

  const rlPolicy: RLPolicy = {
    tenant_id: t,
    execution_mode: 'shadow',
    policy_type: 'linucb_v2',
    policy_version: 'linucb-v2',
    max_lures_per_session: 2,
    max_depth_increases_per_session: 2,
    max_cross_service_baits_per_session: 1,
    tarpit_min_ms: 300,
    tarpit_max_ms: 800,
    exploration_alpha: 0.35,
    online_learning_enabled: false,
    has_custom_model_state: false,
    artifact_loaded: true,
    evaluation_metrics: {
      avg_human_dwell_sec: 287.04,
      avg_unique_ttps: 6.147,
      honeytoken_capture_rate: 0.6167,
      premature_disconnect_rate: 0.05,
    },
    updated_at: isoAgo(120),
    exploration_alpha_min: 0.0,
    exploration_alpha_max: 5.0,
  };

  const rlDecisions: RLDecision[] = [
    {
      decision_id: 'dec-demo-901',
      tenant_id: t,
      session_id: 'sess-demo-8fK2',
      asset_id: 'ssh-decoy-01',
      service: 'ssh',
      policy_version: 'linucb-v2',
      policy_type: 'linucb_v2',
      execution_mode: 'shadow',
      recommended_action_id: 4,
      recommended_action: 'SURFACE_CROSS_SERVICE_BAIT',
      executed_action_id: 0,
      executed_action: 'OBSERVE_PASSIVE',
      guardrail_override: false,
      guardrail_reason: null,
      ineligible_reasons: {
        ESCALATE_CONTAINMENT: 'cooldown_or_low_exfil_signal',
        APPLY_LIGHT_TARPIT: 'bot_confidence_below_threshold',
      },
      action_scores: {
        OBSERVE_PASSIVE: 1.42,
        INJECT_LURE_FILE: 2.38,
        INCREASE_DECEPTION_DEPTH: 2.65,
        SURFACE_CROSS_SERVICE_BAIT: 3.19,
        APPLY_LIGHT_TARPIT: 0.44,
        ESCALATE_CONTAINMENT: 0.91,
      },
      confidence: 0.87,
      reasoning: 'High human dwell probability with T1552.001 signal; shadow mode logged recommendation without mutating SSH shell.',
      created_at: isoAgo(7),
    },
    {
      decision_id: 'dec-demo-902',
      tenant_id: t,
      session_id: 'sess-demo-9cM4',
      asset_id: 'ftp-decoy-01',
      service: 'ftp',
      policy_version: 'linucb-v2',
      policy_type: 'linucb_v2',
      execution_mode: 'shadow',
      recommended_action_id: 2,
      recommended_action: 'INJECT_LURE_FILE',
      executed_action_id: 0,
      executed_action: 'OBSERVE_PASSIVE',
      guardrail_override: true,
      guardrail_reason: 'max_lures_per_session reached (2/2)',
      ineligible_reasons: {
        INJECT_LURE_FILE: 'max_lures_per_session_reached',
      },
      action_scores: {
        OBSERVE_PASSIVE: 1.78,
        INJECT_LURE_FILE: 2.91,
        INCREASE_DECEPTION_DEPTH: 1.94,
        SURFACE_CROSS_SERVICE_BAIT: 1.52,
        APPLY_LIGHT_TARPIT: 0.88,
        ESCALATE_CONTAINMENT: 1.15,
      },
      confidence: 0.79,
      reasoning: 'Guardrail enforced per-session lure budget cap; pass-through to OBSERVE_PASSIVE.',
      created_at: isoAgo(29),
    },
    {
      decision_id: 'dec-demo-903',
      tenant_id: t,
      session_id: 'sess-demo-4aR7',
      asset_id: 'web-decoy-01',
      service: 'web',
      policy_version: 'linucb-v2',
      policy_type: 'linucb_v2',
      execution_mode: 'active',
      recommended_action_id: 3,
      recommended_action: 'INCREASE_DECEPTION_DEPTH',
      executed_action_id: 3,
      executed_action: 'INCREASE_DECEPTION_DEPTH',
      guardrail_override: false,
      guardrail_reason: null,
      ineligible_reasons: {},
      action_scores: {
        OBSERVE_PASSIVE: 1.10,
        INJECT_LURE_FILE: 1.68,
        INCREASE_DECEPTION_DEPTH: 2.44,
        SURFACE_CROSS_SERVICE_BAIT: 1.95,
        APPLY_LIGHT_TARPIT: 0.72,
        ESCALATE_CONTAINMENT: 0.61,
      },
      confidence: 0.73,
      reasoning: 'Active policy expanded decoy API schema routes after sequential reconnaissance.',
      created_at: isoAgo(141),
    },
  ];

  const blocklistRules: BlocklistRule[] = [
    {
      rule_id: 'rule-demo-01',
      tenant_id: t,
      rule_type: 'block',
      cidr_or_ip: '203.0.113.50',
      reason: 'Confirmed cross-service pivot (inc-8fK2-001)',
      expires_at: isoAgo(-60 * 24 * 7),
      created_at: isoAgo(5),
    },
    {
      rule_id: 'rule-demo-02',
      tenant_id: t,
      rule_type: 'block',
      cidr_or_ip: '198.51.100.0/24',
      reason: 'Manual containment range (RFC 5737 TEST-NET-2)',
      expires_at: isoAgo(-60 * 24 * 3),
      created_at: isoAgo(90),
    },
    {
      rule_id: 'rule-demo-03',
      tenant_id: t,
      rule_type: 'allow',
      cidr_or_ip: '192.0.2.15',
      reason: 'Authorized purple-team verification scanner',
      expires_at: null,
      created_at: isoAgo(60 * 24 * 4),
    },
  ];

  const feedTokens: FeedToken[] = [
    {
      token_id: 'ftok-demo-01',
      tenant_id: t,
      name: 'Edge Palo Alto EDL Poller',
      token_prefix: 'drishti_edl_••••',
      scopes: ['threat_intel:blocklist:read'],
      status: 'active',
      expires_at: isoAgo(-60 * 24 * 60),
      last_used_at: isoAgo(12),
      created_at: isoAgo(60 * 24 * 15),
    },
    {
      token_id: 'ftok-demo-02',
      tenant_id: t,
      name: 'Old Staging Nginx Sync',
      token_prefix: 'drishti_edl_••••',
      scopes: ['threat_intel:blocklist:read'],
      status: 'revoked',
      expires_at: isoAgo(60 * 24 * 2),
      last_used_at: isoAgo(60 * 24 * 5),
      created_at: isoAgo(60 * 24 * 40),
    },
  ];

  const ingestTokens: IngestTokenMeta[] = [
    {
      id: 'itok-demo-01',
      tenant_id: t,
      asset_id: 'ssh-decoy-01',
      name: 'legacy-staging-server forwarder',
      token_prefix: 'drishti_ing_••••',
      scopes: ['events:write', 'heartbeat:write', 'deploy:register'],
      persona: 'legacy-staging-server',
      status: 'active',
      expires_at: isoAgo(-60 * 24 * 75),
      last_used_at: isoAgo(1),
      created_at: isoAgo(60 * 24 * 10),
    },
    {
      id: 'itok-demo-02',
      tenant_id: t,
      asset_id: null,
      name: 'full-decoy-stack collector',
      token_prefix: 'drishti_ing_••••',
      scopes: ['events:write', 'heartbeat:write', 'deploy:register', 'rl:decide', 'rl:feedback'],
      persona: 'full-decoy-stack',
      status: 'active',
      expires_at: isoAgo(-60 * 24 * 80),
      last_used_at: isoAgo(2),
      created_at: isoAgo(60 * 24 * 5),
    },
  ];

  const integrations: IntegrationEndpoint[] = [
    {
      integration_id: 'int-webhook-01',
      tenant_id: t,
      name: 'SOC Pager Webhook',
      integration_type: 'webhook',
      enabled: true,
      status: 'verified',
      endpoint_url: 'https://hooks.soc.example.com/drishti/alerts',
      event_filters: ['incident.created', 'incident.escalated', 'LATERAL_MOVEMENT_DETECTED'],
      has_secret: true,
      secret_masked: 'hmac_••••_f401',
      hmac_scheme: 'HMAC-SHA256',
      last_validated_at: isoAgo(45),
      config_metadata: { url: 'https://hooks.soc.example.com/drishti/alerts', min_tier: 'HIGH' },
    },
    {
      integration_id: 'int-siem-02',
      tenant_id: t,
      name: 'SIEM Forwarder Endpoint',
      integration_type: 'siem',
      enabled: true,
      status: 'configured',
      endpoint_url: 'https://siem.example.com/ingest/drishti',
      event_filters: ['incident.created', 'incident.updated'],
      has_secret: true,
      secret_masked: 'hmac_••••_b12a',
      hmac_scheme: 'HMAC-SHA256',
      last_validated_at: isoAgo(180),
      config_metadata: { url: 'https://siem.example.com/ingest/drishti', format: 'json' },
    },
  ];

  const deliveries: WebhookDelivery[] = [
    {
      delivery_id: 'dlv-demo-01',
      tenant_id: t,
      integration_id: 'int-webhook-01',
      event_id: 'evt-db-103',
      destination_url: 'https://hooks.soc.example.com/drishti/alerts',
      event_type: 'incident.created',
      severity: 'CRITICAL',
      payload: {
        incident_id: 'inc-8fK2-001',
        tenant_id: t,
        source_ip: '203.0.113.50',
        source_service: 'database',
        severity: 'CRITICAL',
        mitre_techniques: ['T1552.001', 'T1021.004'],
        metadata: { password_length: 16, secret_redacted: true },
      },
      status: 'delivered',
      status_code: 200,
      latency_ms: 142,
      attempts: 1,
      max_attempts: 3,
      last_attempt_at: isoAgo(6),
      delivered_at: isoAgo(6),
      error_message: null,
      created_at: isoAgo(6),
    },
    {
      delivery_id: 'dlv-demo-02',
      tenant_id: t,
      integration_id: 'int-siem-02',
      event_id: 'evt-ftp-201',
      destination_url: 'https://siem.example.com/ingest/drishti',
      event_type: 'incident.updated',
      severity: 'HIGH',
      payload: {
        incident_id: 'inc-9cM4-002',
        tenant_id: t,
        source_ip: '198.51.100.24',
        source_service: 'ftp',
        severity: 'HIGH',
        metadata: { password_length: 10 },
      },
      status: 'failed',
      status_code: 502,
      latency_ms: 4820,
      attempts: 2,
      max_attempts: 3,
      last_attempt_at: isoAgo(24),
      delivered_at: null,
      error_message: 'Upstream gateway timeout (502)',
      created_at: isoAgo(28),
    },
  ];

  const stats: DashboardStats = {
    total_events: 3428,
    unique_attackers: 47,
    active_sessions: 3,
    canary_triggers: 14,
    severity_breakdown: { low: 2980, medium: 286, high: 124, critical: 38 },
    top_targeted_services: [
      { service: 'ssh', count: 1640 },
      { service: 'web', count: 892 },
      { service: 'ftp', count: 540 },
      { service: 'database', count: 356 },
    ],
    noise_filtered_ratio: 0.869,
    alert_tier_breakdown: { CRITICAL: 1, HIGH: 2, SUSPICIOUS: 1, NOISE: 2980 },
  };

  const telemetry: LiveTelemetryItem[] = [
    {
      id: 'tel-1',
      timestamp: isoAgo(6),
      type: 'LATERAL_MOVEMENT_DETECTED',
      severity: 'CRITICAL',
      service: 'DB',
      message: '203.0.113.50 ssh-decoy-01 → pg-decoy-02 · T1021.004',
    },
    {
      id: 'tel-2',
      timestamp: isoAgo(7),
      type: 'rl.action_selected',
      severity: 'HIGH',
      service: 'SSH',
      message: 'LinUCB v2 shadow · SURFACE_CROSS_SERVICE_BAIT (pass-through)',
    },
    {
      id: 'tel-3',
      timestamp: isoAgo(16),
      type: 'NEW_EVENT',
      severity: 'HIGH',
      service: 'SSH',
      message: '203.0.113.50 canary_triggered · /home/admin/.env',
    },
    {
      id: 'tel-4',
      timestamp: isoAgo(28),
      type: 'NEW_EVENT',
      severity: 'HIGH',
      service: 'FTP',
      message: '198.51.100.24 file_list · /exports/finance',
    },
    {
      id: 'tel-5',
      timestamp: isoAgo(140),
      type: 'NEW_EVENT',
      severity: 'SUSPICIOUS',
      service: 'Web',
      message: '192.0.2.15 http_probe · /api/config',
    },
  ];

  const atk1 = `atk-${t}-203-0-113-50`;
  const atk2 = `atk-${t}-198-51-100-24`;
  const atk3 = `atk-${t}-192-0-2-15`;

  const alerts: SecurityAlert[] = [
    {
      alert_id: 'alt-demo-001',
      tenant_id: t,
      title: 'Canary Credential Triggered Across Services',
      threat_category: 'HONEYTOKEN',
      severity: 'critical',
      risk_score: 96,
      confidence: 0.98,
      description: 'Honeytoken ht-db-001 planted on ssh-decoy-01 was replayed against pg-decoy-02.',
      summary: 'CRITICAL canary reuse detected on pg-decoy-02 from 203.0.113.50',
      source_ip: '203.0.113.50',
      asset_id: 'pg-decoy-02',
      session_id: 'sess-demo-8fK2-db',
      attacker_id: atk1,
      related_event_ids: ['evt-ssh-102', 'evt-db-103'],
      mitre_techniques: [
        { technique_id: 'T1552.001', name: 'Credentials in Files', tactic: 'Credential Access', confidence: 0.96 },
        { technique_id: 'T1021.004', name: 'SSH / Remote Services', tactic: 'Lateral Movement', confidence: 0.94 },
      ],
      evidence: {
        rule_id: 'RULE-HT-001',
        honeytoken_id: 'ht-db-001',
        origin_asset: 'ssh-decoy-01',
        target_asset: 'pg-decoy-02',
        matched_signals: 4,
      },
      recommended_actions: [
        'Revoke triggered canary credentials across IAM and Active Directory.',
        'Trace initial honeypot breach point where credentials were planted.',
        'Block source IP 203.0.113.50 at edge firewall.',
      ],
      status: 'new',
      created_at: isoAgo(6),
      updated_at: isoAgo(6),
      event_count: 2,
    },
    {
      alert_id: 'alt-demo-002',
      tenant_id: t,
      title: 'Database Schema Enumeration Attempt',
      threat_category: 'DATABASE',
      severity: 'critical',
      risk_score: 91,
      confidence: 0.95,
      description: 'Repeated information_schema inspection against staging finance Postgres decoy.',
      summary: 'CRITICAL database enumeration on pg-decoy-02 from 203.0.113.50',
      source_ip: '203.0.113.50',
      asset_id: 'pg-decoy-02',
      session_id: 'sess-demo-8fK2-db',
      attacker_id: atk1,
      related_event_ids: ['evt-db-103'],
      mitre_techniques: [
        { technique_id: 'T1078', name: 'Valid Accounts', tactic: 'Initial Access', confidence: 0.93 },
      ],
      evidence: {
        rule_id: 'RULE-DB-004',
        query_count: 8,
        tables_probed: ['information_schema.tables', 'finance_ledger'],
      },
      recommended_actions: [
        'Block IP access to database listeners (5432 / 3306).',
        'Verify production database isolation from deception subnet.',
      ],
      status: 'investigating',
      created_at: isoAgo(8),
      updated_at: isoAgo(5),
      event_count: 1,
    },
    {
      alert_id: 'alt-demo-003',
      tenant_id: t,
      title: 'SSH Credential File Access',
      threat_category: 'SSH',
      severity: 'high',
      risk_score: 79,
      confidence: 0.92,
      description: 'Post-login shell read /home/admin/.env containing planted database bait.',
      summary: 'HIGH credential harvesting activity on ssh-decoy-01 from 203.0.113.50',
      source_ip: '203.0.113.50',
      asset_id: 'ssh-decoy-01',
      session_id: 'sess-demo-8fK2',
      attacker_id: atk1,
      related_event_ids: ['evt-ssh-102'],
      mitre_techniques: [
        { technique_id: 'T1552.001', name: 'Credentials in Files', tactic: 'Credential Access', confidence: 0.92 },
      ],
      evidence: {
        rule_id: 'RULE-SSH-011',
        path: '/home/admin/.env',
        command_count: 5,
      },
      recommended_actions: [
        'Inspect Cowrie HoneyFS command audit logs for harvested credentials.',
        'Verify real SSH bastion host key rotation.',
      ],
      status: 'acknowledged',
      created_at: isoAgo(16),
      updated_at: isoAgo(12),
      event_count: 1,
    },
    {
      alert_id: 'alt-demo-004',
      tenant_id: t,
      title: 'FTP Finance Archive Enumeration',
      threat_category: 'FTP',
      severity: 'high',
      risk_score: 74,
      confidence: 0.89,
      description: 'Authenticated FTP client recursively listed /exports/finance directory.',
      summary: 'HIGH FTP directory discovery on ftp-decoy-01 from 198.51.100.24',
      source_ip: '198.51.100.24',
      asset_id: 'ftp-decoy-01',
      session_id: 'sess-demo-9cM4',
      attacker_id: atk2,
      related_event_ids: ['evt-ftp-201'],
      mitre_techniques: [
        { technique_id: 'T1083', name: 'File and Directory Discovery', tactic: 'Discovery', confidence: 0.9 },
      ],
      evidence: {
        rule_id: 'RULE-FTP-003',
        directory: '/exports/finance',
        listing_count: 12,
      },
      recommended_actions: [
        'Quarantine IP from perimeter FTP ingress.',
        'Audit download attempts against corporate canary file inventory.',
      ],
      status: 'investigating',
      created_at: isoAgo(28),
      updated_at: isoAgo(21),
      event_count: 1,
    },
    {
      alert_id: 'alt-demo-005',
      tenant_id: t,
      title: 'Backup Archive Exfiltration Attempt',
      threat_category: 'FTP',
      severity: 'high',
      risk_score: 72,
      confidence: 0.86,
      description: 'Transfer initiated for decoy backup file inside /exports/finance.',
      summary: 'HIGH exfiltration signal on ftp-decoy-01 from 198.51.100.24',
      source_ip: '198.51.100.24',
      asset_id: 'ftp-decoy-01',
      session_id: 'sess-demo-9cM4',
      attacker_id: atk2,
      related_event_ids: ['evt-ftp-202'],
      mitre_techniques: [
        { technique_id: 'T1005', name: 'Data from Local System', tactic: 'Exfiltration', confidence: 0.86 },
      ],
      evidence: {
        rule_id: 'RULE-FTP-007',
        artifact: 'q3_backup.tar.gz',
      },
      recommended_actions: [
        'Verify file permissions on real internal file servers.',
        'Block source IP 198.51.100.24 at perimeter gateway.',
      ],
      status: 'new',
      created_at: isoAgo(25),
      updated_at: isoAgo(25),
      event_count: 1,
    },
    {
      alert_id: 'alt-demo-006',
      tenant_id: t,
      title: 'Honeytoken Reference Probe',
      threat_category: 'HONEYTOKEN',
      severity: 'high',
      risk_score: 76,
      confidence: 0.88,
      description: 'Secondary canary file reference inspected during FTP traversal.',
      summary: 'HIGH decoy token read attempt on ftp-decoy-01 from 198.51.100.24',
      source_ip: '198.51.100.24',
      asset_id: 'ftp-decoy-01',
      session_id: 'sess-demo-9cM4',
      attacker_id: atk2,
      related_event_ids: ['evt-ftp-203'],
      mitre_techniques: [
        { technique_id: 'T1552.001', name: 'Credentials in Files', tactic: 'Credential Access', confidence: 0.88 },
      ],
      evidence: {
        honeytoken_id: 'ht-aws-002',
        path: '/exports/aws_notes.txt',
      },
      recommended_actions: [
        'Monitor IAM audit logs for any usage of ht-aws-002.',
      ],
      status: 'acknowledged',
      created_at: isoAgo(34),
      updated_at: isoAgo(30),
      event_count: 1,
    },
    {
      alert_id: 'alt-demo-007',
      tenant_id: t,
      title: 'SSH Post-Login Shell Execution',
      threat_category: 'SSH',
      severity: 'medium',
      risk_score: 54,
      confidence: 0.84,
      description: 'Interactive commands executed immediately after successful decoy SSH authentication.',
      summary: 'MEDIUM shell activity on ssh-decoy-01 from 203.0.113.50',
      source_ip: '203.0.113.50',
      asset_id: 'ssh-decoy-01',
      session_id: 'sess-demo-8fK2',
      attacker_id: atk1,
      related_event_ids: ['evt-ssh-101'],
      mitre_techniques: [
        { technique_id: 'T1059.004', name: 'Unix Shell', tactic: 'Execution', confidence: 0.85 },
      ],
      evidence: {
        commands_observed: ['whoami', 'uname -a', 'ls -la /home/admin'],
      },
      recommended_actions: [
        'Correlate session transcript with subsequent lateral movement alerts.',
      ],
      status: 'resolved',
      created_at: isoAgo(24),
      updated_at: isoAgo(18),
      event_count: 1,
    },
    {
      alert_id: 'alt-demo-008',
      tenant_id: t,
      title: 'Admin Console Configuration Probe',
      threat_category: 'HTTP',
      severity: 'medium',
      risk_score: 48,
      confidence: 0.81,
      description: 'Sequential GET requests probing /api/config and /debug routes.',
      summary: 'MEDIUM web probe detected on web-decoy-01 from 192.0.2.15',
      source_ip: '192.0.2.15',
      asset_id: 'web-decoy-01',
      session_id: 'sess-demo-4aR7',
      attacker_id: atk3,
      related_event_ids: ['evt-web-301'],
      mitre_techniques: [
        { technique_id: 'T1595.002', name: 'Vulnerability Scanning', tactic: 'Reconnaissance', confidence: 0.81 },
      ],
      evidence: {
        rule_id: 'RULE-HTTP-002',
        paths: ['/api/config', '/debug'],
        request_count: 6,
      },
      recommended_actions: [
        'Add source IP to Web Application Firewall (WAF) blocklist.',
        'Inspect probe paths for targeted scanner patterns.',
      ],
      status: 'new',
      created_at: isoAgo(140),
      updated_at: isoAgo(140),
      event_count: 1,
    },
    {
      alert_id: 'alt-demo-009',
      tenant_id: t,
      title: 'Repeated Database Auth Failure',
      threat_category: 'DATABASE',
      severity: 'high',
      risk_score: 70,
      confidence: 0.87,
      description: 'Multiple failed Postgres authentication attempts prior to canary replay.',
      summary: 'HIGH database auth burst on pg-decoy-02 from 203.0.113.50',
      source_ip: '203.0.113.50',
      asset_id: 'pg-decoy-02',
      session_id: 'sess-demo-8fK2-db',
      attacker_id: atk1,
      related_event_ids: ['evt-db-100'],
      mitre_techniques: [
        { technique_id: 'T1110.001', name: 'Password Guessing', tactic: 'Credential Access', confidence: 0.9 },
      ],
      evidence: {
        failed_attempts: 9,
      },
      recommended_actions: [
        'Confirm database port isolation outside authorized subnets.',
      ],
      status: 'acknowledged',
      created_at: isoAgo(11),
      updated_at: isoAgo(9),
      event_count: 1,
    },
    {
      alert_id: 'alt-demo-010',
      tenant_id: t,
      title: 'HTTP Login Endpoint Enumeration',
      threat_category: 'HTTP',
      severity: 'medium',
      risk_score: 44,
      confidence: 0.78,
      description: 'Automated probing of /admin/login and /api/v1/health from secondary source.',
      summary: 'MEDIUM HTTP probing on web-decoy-01 from 198.51.100.24',
      source_ip: '198.51.100.24',
      asset_id: 'web-decoy-01',
      session_id: 'sess-demo-9cM4-web',
      attacker_id: atk2,
      related_event_ids: ['evt-web-204'],
      mitre_techniques: [
        { technique_id: 'T1595.002', name: 'Vulnerability Scanning', tactic: 'Reconnaissance', confidence: 0.78 },
      ],
      evidence: {
        paths: ['/admin/login', '/api/v1/health'],
      },
      recommended_actions: [
        'Check ingress reverse proxy logs for concurrent traffic.',
      ],
      status: 'new',
      created_at: isoAgo(52),
      updated_at: isoAgo(52),
      event_count: 1,
    },
    {
      alert_id: 'alt-demo-011',
      tenant_id: t,
      title: 'FTP Anonymous Auth Attempt',
      threat_category: 'FTP',
      severity: 'medium',
      risk_score: 41,
      confidence: 0.76,
      description: 'Anonymous FTP session attempted prior to backup_ops login.',
      summary: 'MEDIUM FTP auth probe on ftp-decoy-01 from 198.51.100.24',
      source_ip: '198.51.100.24',
      asset_id: 'ftp-decoy-01',
      session_id: 'sess-demo-9cM4',
      attacker_id: atk2,
      related_event_ids: ['evt-ftp-200'],
      mitre_techniques: [
        { technique_id: 'T1078', name: 'Valid Accounts', tactic: 'Initial Access', confidence: 0.75 },
      ],
      evidence: {
        attempted_user: 'anonymous',
      },
      recommended_actions: [
        'Ensure anonymous FTP remains disabled on production servers.',
      ],
      status: 'resolved',
      created_at: isoAgo(95),
      updated_at: isoAgo(60),
      event_count: 1,
    },
    {
      alert_id: 'alt-demo-012',
      tenant_id: t,
      title: 'Low-Rate Web Robots Discovery',
      threat_category: 'HTTP',
      severity: 'low',
      risk_score: 22,
      confidence: 0.72,
      description: 'Crawler requested /robots.txt and /.well-known endpoints.',
      summary: 'LOW recon request on web-decoy-01 from 192.0.2.15',
      source_ip: '192.0.2.15',
      asset_id: 'web-decoy-01',
      session_id: 'sess-demo-4aR7',
      attacker_id: atk3,
      related_event_ids: ['evt-web-302'],
      mitre_techniques: [
        { technique_id: 'T1595.002', name: 'Vulnerability Scanning', tactic: 'Reconnaissance', confidence: 0.7 },
      ],
      evidence: {
        paths: ['/robots.txt'],
      },
      recommended_actions: [
        'Continue passive monitoring unless escalation occurs.',
      ],
      status: 'resolved',
      created_at: isoAgo(210),
      updated_at: isoAgo(195),
      event_count: 1,
    },
    {
      alert_id: 'alt-demo-013',
      tenant_id: t,
      title: 'SSH Banner Inspection',
      threat_category: 'SSH',
      severity: 'low',
      risk_score: 18,
      confidence: 0.68,
      description: 'Single TCP connect and SSH banner grab without auth attempt.',
      summary: 'LOW banner probe on ssh-decoy-01 from 192.0.2.15',
      source_ip: '192.0.2.15',
      asset_id: 'ssh-decoy-01',
      session_id: 'sess-demo-4aR7-ssh',
      attacker_id: atk3,
      related_event_ids: ['evt-ssh-303'],
      mitre_techniques: [
        { technique_id: 'T1595.002', name: 'Vulnerability Scanning', tactic: 'Reconnaissance', confidence: 0.65 },
      ],
      evidence: {
        banner_only: true,
      },
      recommended_actions: [
        'No immediate containment required; monitor for repeated probes.',
      ],
      status: 'acknowledged',
      created_at: isoAgo(240),
      updated_at: isoAgo(220),
      event_count: 1,
    },
    {
      alert_id: 'alt-demo-014',
      tenant_id: t,
      title: 'Database Port Handshake Scan',
      threat_category: 'DATABASE',
      severity: 'low',
      risk_score: 26,
      confidence: 0.74,
      description: 'Unauthenticated Postgres startup packet sent and dropped.',
      summary: 'LOW port probe on pg-decoy-02 from 192.0.2.15',
      source_ip: '192.0.2.15',
      asset_id: 'pg-decoy-02',
      session_id: 'sess-demo-4aR7-db',
      attacker_id: atk3,
      related_event_ids: ['evt-db-304'],
      mitre_techniques: [
        { technique_id: 'T1046', name: 'Network Service Discovery', tactic: 'Discovery', confidence: 0.74 },
      ],
      evidence: {
        port: 5432,
      },
      recommended_actions: [
        'Confirm perimeter firewall drops unexpected ingress to 5432.',
      ],
      status: 'resolved',
      created_at: isoAgo(260),
      updated_at: isoAgo(250),
      event_count: 1,
    },
  ];

  const mitreMatrix: MitreMatrix = {
    total_techniques_detected: 8,
    tactics: {
      Reconnaissance: [
        { technique_id: 'T1595.002', technique_name: 'Vulnerability Scanning', tactic: 'Reconnaissance', count: 4, confidence_avg: 0.74 },
      ],
      'Initial Access': [
        { technique_id: 'T1078', technique_name: 'Valid Accounts', tactic: 'Initial Access', count: 2, confidence_avg: 0.84 },
      ],
      Execution: [
        { technique_id: 'T1059.004', technique_name: 'Unix Shell', tactic: 'Execution', count: 1, confidence_avg: 0.85 },
      ],
      Discovery: [
        { technique_id: 'T1083', technique_name: 'File and Directory Discovery', tactic: 'Discovery', count: 1, confidence_avg: 0.9 },
        { technique_id: 'T1046', technique_name: 'Network Service Discovery', tactic: 'Discovery', count: 1, confidence_avg: 0.74 },
      ],
      'Credential Access': [
        { technique_id: 'T1552.001', technique_name: 'Credentials in Files', tactic: 'Credential Access', count: 3, confidence_avg: 0.92 },
        { technique_id: 'T1110.001', technique_name: 'Password Guessing', tactic: 'Credential Access', count: 1, confidence_avg: 0.9 },
      ],
      'Lateral Movement': [
        { technique_id: 'T1021.004', technique_name: 'SSH / Remote Services', tactic: 'Lateral Movement', count: 1, confidence_avg: 0.94 },
      ],
      Exfiltration: [
        { technique_id: 'T1005', technique_name: 'Data from Local System', tactic: 'Exfiltration', count: 1, confidence_avg: 0.86 },
      ],
    },
  };

  const correlationSequences: CorrelatedSequence[] = [
    {
      sequence_id: 'seq-demo-8fK2',
      tenant_id: t,
      attacker_id: atk1,
      source_ip: '203.0.113.50',
      started_at: isoAgo(24),
      last_updated: isoAgo(6),
      stages: ['INITIAL_ACCESS', 'EXECUTION', 'CREDENTIAL_ACCESS', 'LATERAL_MOVEMENT'],
      assets_involved: ['ssh-decoy-01', 'pg-decoy-02'],
      event_count: 5,
      narrative_summary: 'Actor 203.0.113.50 progressed across SSH and DATABASE (ssh-decoy-01, pg-decoy-02): INITIAL_ACCESS -> EXECUTION -> CREDENTIAL_ACCESS -> LATERAL_MOVEMENT using canary ht-db-001.',
      risk_score: 96,
    },
    {
      sequence_id: 'seq-demo-9cM4',
      tenant_id: t,
      attacker_id: atk2,
      source_ip: '198.51.100.24',
      started_at: isoAgo(95),
      last_updated: isoAgo(25),
      stages: ['RECONNAISSANCE', 'INITIAL_ACCESS', 'DISCOVERY', 'CREDENTIAL_ACCESS', 'EXFILTRATION'],
      assets_involved: ['web-decoy-01', 'ftp-decoy-01'],
      event_count: 5,
      narrative_summary: 'Actor 198.51.100.24 probed web-decoy-01, authenticated to ftp-decoy-01, enumerated /exports/finance, and initiated transfer of q3_backup.tar.gz.',
      risk_score: 76,
    },
    {
      sequence_id: 'seq-demo-4aR7',
      tenant_id: t,
      attacker_id: atk3,
      source_ip: '192.0.2.15',
      started_at: isoAgo(260),
      last_updated: isoAgo(140),
      stages: ['RECONNAISSANCE', 'DISCOVERY'],
      assets_involved: ['web-decoy-01', 'ssh-decoy-01', 'pg-decoy-02'],
      event_count: 4,
      narrative_summary: 'Low-rate multi-port reconnaissance from 192.0.2.15 inspecting HTTP config endpoints, SSH banners, and Postgres port 5432.',
      risk_score: 48,
    },
  ];

  const attackerNarratives: Record<string, AttackerNarrative> = {
    [atk1]: {
      attacker_id: atk1,
      tenant_id: t,
      source_ip: '203.0.113.50',
      sophistication: 'Advanced Persistent Threat (APT)',
      risk_score: 96,
      severity: 'critical',
      story: 'Actor 203.0.113.50 authenticated on ssh-decoy-01, harvested /home/admin/.env canary ht-db-001, executed interactive discovery commands, and pivoted directly to pg-decoy-02 to enumerate financial schema tables.',
      stages_observed: ['INITIAL_ACCESS', 'EXECUTION', 'CREDENTIAL_ACCESS', 'LATERAL_MOVEMENT'],
      targeted_assets: ['ssh-decoy-01', 'pg-decoy-02'],
      recommendations: [
        'Block IP 203.0.113.50 at network edge.',
        'Review credentials targeted: admin, svc_readonly.',
        'CRITICAL: Revoke triggered canary credentials immediately.',
      ],
    },
    [atk2]: {
      attacker_id: atk2,
      tenant_id: t,
      source_ip: '198.51.100.24',
      sophistication: 'Targeted Intruder',
      risk_score: 76,
      severity: 'high',
      story: 'Actor 198.51.100.24 probed web-decoy-01 login paths before authenticating to ftp-decoy-01, enumerating /exports/finance, inspecting aws_notes.txt, and attempting archive download.',
      stages_observed: ['RECONNAISSANCE', 'INITIAL_ACCESS', 'DISCOVERY', 'CREDENTIAL_ACCESS', 'EXFILTRATION'],
      targeted_assets: ['web-decoy-01', 'ftp-decoy-01'],
      recommendations: [
        'Block IP 198.51.100.24 at network edge.',
        'Review credentials targeted: anonymous, backup_ops.',
        'Audit IAM logs for canary ht-aws-002.',
      ],
    },
    [atk3]: {
      attacker_id: atk3,
      tenant_id: t,
      source_ip: '192.0.2.15',
      sophistication: 'Opportunistic Scanner',
      risk_score: 48,
      severity: 'medium',
      story: 'Automated discovery sweep from 192.0.2.15 probed web-decoy-01 config routes, grabbed ssh-decoy-01 banner, and sent an unauthenticated startup packet to pg-decoy-02.',
      stages_observed: ['RECONNAISSANCE', 'DISCOVERY'],
      targeted_assets: ['web-decoy-01', 'ssh-decoy-01', 'pg-decoy-02'],
      recommendations: [
        'Maintain passive monitoring on 192.0.2.15.',
        'Verify WAF blocks repeated /api/config enumeration.',
      ],
    },
  };

  const attackerTimelines: Record<string, AttackerTimeline> = {
    [atk1]: {
      attacker_id: atk1,
      tenant_id: t,
      source_ip: '203.0.113.50',
      first_seen: isoAgo(24),
      last_seen: isoAgo(6),
      milestones: [
        {
          timestamp: isoAgo(24),
          event_id: 'evt-ssh-101',
          asset_id: 'ssh-decoy-01',
          source_service: 'ssh',
          event_type: 'login_success',
          stage: 'INITIAL_ACCESS',
          summary: 'Authenticated to ssh-decoy-01 as admin and inspected shell environment.',
          severity: 'medium',
        },
        {
          timestamp: isoAgo(16),
          event_id: 'evt-ssh-102',
          asset_id: 'ssh-decoy-01',
          source_service: 'ssh',
          event_type: 'canary_triggered',
          stage: 'CREDENTIAL_ACCESS',
          summary: 'Read /home/admin/.env exposing decoy credential ht-db-001.',
          severity: 'high',
        },
        {
          timestamp: isoAgo(11),
          event_id: 'evt-db-100',
          asset_id: 'pg-decoy-02',
          source_service: 'database',
          event_type: 'login_failed',
          stage: 'CREDENTIAL_ACCESS',
          summary: '9 failed Postgres auth probes preceding replay attempt.',
          severity: 'high',
        },
        {
          timestamp: isoAgo(6),
          event_id: 'evt-db-103',
          asset_id: 'pg-decoy-02',
          source_service: 'database',
          event_type: 'credential_reuse',
          stage: 'LATERAL_MOVEMENT',
          summary: 'Reused ht-db-001 against pg-decoy-02 and queried information_schema.tables.',
          severity: 'critical',
        },
      ],
    },
    [atk2]: {
      attacker_id: atk2,
      tenant_id: t,
      source_ip: '198.51.100.24',
      first_seen: isoAgo(95),
      last_seen: isoAgo(25),
      milestones: [
        {
          timestamp: isoAgo(95),
          event_id: 'evt-ftp-200',
          asset_id: 'ftp-decoy-01',
          source_service: 'ftp',
          event_type: 'login_failed',
          stage: 'INITIAL_ACCESS',
          summary: 'Anonymous FTP login probe rejected on ftp-decoy-01.',
          severity: 'medium',
        },
        {
          timestamp: isoAgo(52),
          event_id: 'evt-web-204',
          asset_id: 'web-decoy-01',
          source_service: 'web',
          event_type: 'suspicious_request',
          stage: 'RECONNAISSANCE',
          summary: 'Enumerated /admin/login and /api/v1/health endpoints.',
          severity: 'medium',
        },
        {
          timestamp: isoAgo(28),
          event_id: 'evt-ftp-201',
          asset_id: 'ftp-decoy-01',
          source_service: 'ftp',
          event_type: 'file_list',
          stage: 'DISCOVERY',
          summary: 'Recursive listing executed on /exports/finance.',
          severity: 'high',
        },
        {
          timestamp: isoAgo(25),
          event_id: 'evt-ftp-202',
          asset_id: 'ftp-decoy-01',
          source_service: 'ftp',
          event_type: 'file_download',
          stage: 'EXFILTRATION',
          summary: 'Attempted download of decoy archive q3_backup.tar.gz.',
          severity: 'high',
        },
      ],
    },
    [atk3]: {
      attacker_id: atk3,
      tenant_id: t,
      source_ip: '192.0.2.15',
      first_seen: isoAgo(260),
      last_seen: isoAgo(140),
      milestones: [
        {
          timestamp: isoAgo(260),
          event_id: 'evt-db-304',
          asset_id: 'pg-decoy-02',
          source_service: 'database',
          event_type: 'port_scan',
          stage: 'DISCOVERY',
          summary: 'Unauthenticated Postgres startup packet sent to port 5432.',
          severity: 'low',
        },
        {
          timestamp: isoAgo(140),
          event_id: 'evt-web-301',
          asset_id: 'web-decoy-01',
          source_service: 'web',
          event_type: 'suspicious_request',
          stage: 'RECONNAISSANCE',
          summary: 'Probed /api/config and /debug routes on web-decoy-01.',
          severity: 'medium',
        },
      ],
    },
  };

  const websites: MonitoredWebsite[] = [
    {
      id: 1,
      site_id: 'drishti_site_000000000000000000000001',
      tenant_id: t,
      name: 'Main Storefront (Demo)',
      origin: 'https://shop.example.com',
      trap_paths: ['/.env', '/wp-login.php', '/admin/backup', '/api/internal/debug'],
      is_active: true,
      connection_status: 'connected',
      last_event_at: isoAgo(12),
      created_at: isoAgo(60 * 24 * 3),
    },
  ];

  return {
    tenantId: t,
    stats,
    incidents,
    alerts,
    mitreMatrix,
    correlationSequences,
    attackerNarratives,
    attackerTimelines,
    graph,
    rlPolicy,
    rlDecisions,
    blocklistRules,
    feedTokens,
    ingestTokens,
    assets,
    honeytokens,
    integrations,
    deliveries,
    websites,
    telemetry,
  };
}

export function computeDemoThreatOverview(state: DemoState): ThreatOverview {
  const sev: Record<string, number> = { low: 0, medium: 0, high: 0, critical: 0 };
  const techCounts = new Map<string, number>();
  let scoreSum = 0;
  let activeThreats = 0;
  for (const a of state.alerts) {
    const s = a.severity.toLowerCase();
    sev[s] = (sev[s] ?? 0) + 1;
    scoreSum += a.risk_score;
    if (a.status !== 'resolved') activeThreats += 1;
    for (const m of a.mitre_techniques) {
      if (m.technique_id) techCounts.set(m.technique_id, (techCounts.get(m.technique_id) ?? 0) + 1);
    }
  }
  const killChain: Record<string, number> = {};
  for (const seq of state.correlationSequences) {
    for (const st of seq.stages) {
      killChain[st] = (killChain[st] ?? 0) + 1;
    }
  }
  return {
    tenant_id: state.tenantId,
    total_alerts: state.alerts.length,
    active_threats: activeThreats,
    average_risk_score: state.alerts.length ? Math.round((scoreSum / state.alerts.length) * 10) / 10 : 0,
    severity_breakdown: sev,
    top_techniques: [...techCounts.entries()]
      .sort((a, b) => b[1] - a[1])
      .slice(0, 6)
      .map(([technique_id, count]) => ({ technique_id, count })),
    kill_chain_breakdown: killChain,
    active_attackers: Object.keys(state.attackerNarratives).length,
  };
}

export function buildDemoCoalescedFrames(tenantId: string, sourceIp = '203.0.113.50'): {
  alertFrame: string;
  incidentFrame: string;
} {
  const nowIso = new Date().toISOString();
  const suffix = `${Date.now().toString(36)}`;
  const alertFrame = JSON.stringify({
    type: 'NEW_ALERT',
    data: {
      alert_id: `alt-demo-ws-${suffix}`,
      tenant_id: tenantId,
      title: 'Cross-Service Honeytoken Replay',
      threat_category: 'HONEYTOKEN',
      severity: 'critical',
      risk_score: 97,
      confidence: 0.99,
      description: 'Live canary trigger correlated on pg-decoy-02.',
      summary: `CRITICAL canary replay detected on pg-decoy-02 from ${sourceIp}`,
      source_ip: sourceIp,
      asset_id: 'pg-decoy-02',
      session_id: `sess-ws-${suffix}`,
      attacker_id: `atk-${tenantId}-${sourceIp.replace(/\./g, '-')}`,
      related_event_ids: [`evt-ws-${suffix}`],
      mitre_techniques: [{ technique_id: 'T1552.001', name: 'Credentials in Files', tactic: 'Credential Access', confidence: 0.96 }],
      evidence: { rule_id: 'RULE-HT-001' },
      recommended_actions: ['Revoke triggered canary credentials immediately.'],
      status: 'new',
      created_at: nowIso,
      updated_at: nowIso,
      event_count: 1,
    },
  });
  const incidentFrame = JSON.stringify({
    type: 'incident.updated',
    data: {
      id: 'inc-8fK2-001',
      tenant_id: tenantId,
      attacker_ip: sourceIp,
      status: 'open',
      severity: 'CRITICAL',
      risk_score: 97,
      mitre_techniques: ['T1552.001', 'T1021.004'],
      assets_touched: ['ssh-decoy-01', 'pg-decoy-02'],
      honeytokens_used: ['ht-db-001'],
      event_count: 15,
      summary: `Live incident escalation for ${sourceIp} after cross-service canary replay`,
      first_seen_at: nowIso,
      last_seen_at: nowIso,
      created_at: nowIso,
      updated_at: nowIso,
    },
  });
  return { alertFrame, incidentFrame };
}

export function computeDemoBlocklistEntries(state: DemoState): BlocklistEntry[] {
  const nowIso = new Date().toISOString();
  const expIso = new Date(Date.now() + 24 * 3600_000).toISOString();
  const allowed = new Set(
    state.blocklistRules.filter((r) => r.rule_type === 'allow').map((r) => r.cidr_or_ip),
  );
  const byIndicator = new Map<string, BlocklistEntry>();

  for (const inc of state.incidents) {
    if (inc.status === 'resolved' || inc.status === 'false_positive') continue;
    if (allowed.has(inc.attacker_ip)) continue;
    byIndicator.set(inc.attacker_ip, {
      indicator: inc.attacker_ip,
      ip_version: 4,
      is_cidr: false,
      source: 'incident',
      highest_severity: inc.severity,
      max_risk_score: inc.risk_score,
      incident_count: 1,
      mitre_techniques: [...inc.mitre_techniques],
      reason: inc.summary,
      first_seen_at: inc.first_seen_at,
      last_seen_at: inc.last_seen_at,
      expires_at: expIso,
    });
  }

  for (const rule of state.blocklistRules) {
    if (rule.rule_type !== 'block' || allowed.has(rule.cidr_or_ip)) continue;
    const existing = byIndicator.get(rule.cidr_or_ip);
    if (existing) {
      existing.source = 'incident+manual_block';
      continue;
    }
    byIndicator.set(rule.cidr_or_ip, {
      indicator: rule.cidr_or_ip,
      ip_version: 4,
      is_cidr: rule.cidr_or_ip.includes('/'),
      source: 'manual_block',
      highest_severity: 'HIGH',
      max_risk_score: 80,
      incident_count: 0,
      mitre_techniques: [],
      reason: rule.reason || 'Manual blocklist rule',
      first_seen_at: rule.created_at,
      last_seen_at: nowIso,
      expires_at: rule.expires_at || expIso,
    });
  }
  return [...byIndicator.values()];
}

export function renderDemoBlocklist(state: DemoState, format: 'text' | 'json' | 'stix'): {
  format: 'text' | 'json' | 'stix';
  raw: string;
  count: number;
  entries: BlocklistEntry[];
} {
  const entries = computeDemoBlocklistEntries(state);
  if (format === 'text') {
    return {
      format,
      count: entries.length,
      entries,
      raw: entries.map((e) => e.indicator).join('\n'),
    };
  }
  if (format === 'stix') {
    const bundle = {
      type: 'bundle',
      id: `bundle--demo-${state.tenantId}`,
      objects: entries.map((e, i) => ({
        type: 'indicator',
        spec_version: '2.1',
        id: `indicator--demo-${i + 1}`,
        name: `DRISHTI Attacker ${e.indicator}`,
        pattern: `[ipv4-addr:value = '${e.indicator}']`,
        pattern_type: 'stix',
        confidence: e.max_risk_score,
        labels: [e.highest_severity.toLowerCase(), e.source],
      })),
    };
    return { format, count: entries.length, entries, raw: JSON.stringify(bundle, null, 2) };
  }
  return {
    format,
    count: entries.length,
    entries,
    raw: JSON.stringify(
      {
        tenant_id: state.tenantId,
        generated_at: new Date().toISOString(),
        count: entries.length,
        min_severity: 'SUSPICIOUS',
        ttl_hours: 24,
        entries,
      },
      null,
      2,
    ),
  };
}

export function mintDemoFeedToken(name: string, tenantId: string): { meta: FeedToken; rawSecret: string } {
  const raw = nextDemoToken('drishti_edl_demo_');
  const nowIso = new Date().toISOString();
  return {
    rawSecret: raw,
    meta: {
      token_id: `ftok-demo-${demoSeq}`,
      tenant_id: tenantId,
      name,
      token_prefix: 'drishti_edl_••••',
      scopes: ['threat_intel:blocklist:read'],
      status: 'active',
      expires_at: new Date(Date.now() + 90 * 86_400_000).toISOString(),
      last_used_at: null,
      created_at: nowIso,
    },
  };
}

export function mintDemoIngestToken(name: string, tenantId: string, includeRlScopes = false): { meta: IngestTokenMeta; rawSecret: string } {
  const raw = nextDemoToken('drishti_ing_demo_');
  const nowIso = new Date().toISOString();
  const scopes = ['events:write', 'heartbeat:write', 'deploy:register'];
  if (includeRlScopes) scopes.push('rl:decide', 'rl:feedback');
  return {
    rawSecret: raw,
    meta: {
      id: `itok-demo-${demoSeq}`,
      tenant_id: tenantId,
      name,
      token_prefix: 'drishti_ing_••••',
      scopes,
      status: 'active',
      expires_at: new Date(Date.now() + 90 * 86_400_000).toISOString(),
      last_used_at: null,
      created_at: nowIso,
    },
  };
}

export function mintDemoHoneytoken(
  tenantId: string,
  assetId: string,
  tokenType: Honeytoken['token_type'],
  name: string,
): { meta: Honeytoken; rawSecret: string } {
  const raw = nextDemoToken('demo_ht_');
  const nowIso = new Date().toISOString();
  return {
    rawSecret: raw,
    meta: {
      token_id: `ht-demo-${demoSeq}`,
      tenant_id: tenantId,
      name,
      token_type: tokenType,
      asset_id: assetId,
      description: 'Created in DEMO MODE session',
      status: 'active',
      token_value_masked: `${tokenType.slice(0, 3)}_ht_••••${demoSeq.toString(16).slice(-4)}`,
      trigger_count: 0,
      last_triggered_at: null,
      expires_at: new Date(Date.now() + 90 * 86_400_000).toISOString(),
      created_at: nowIso,
      updated_at: nowIso,
    },
  };
}

export function buildDemoBundle(
  persona: BuiltinPersona,
  environment: string,
  tenantId: string,
  includeRlScopes: boolean,
) {
  const { meta, rawSecret } = mintDemoIngestToken(`${persona} (${environment})`, tenantId, includeRlScopes);
  const serviceMap: Record<BuiltinPersona, string[]> = {
    'legacy-staging-server': ['ssh-honeypot', 'db-honeypot', 'collector-daemon'],
    'corporate-file-drop': ['ftp-honeypot', 'web-honeypot', 'collector-daemon'],
    'full-decoy-stack': ['ssh-honeypot', 'ftp-honeypot', 'web-honeypot', 'db-honeypot', 'collector-daemon'],
  };
  const services = serviceMap[persona];
  const bundleId = `demo-${demoSeq}`;
  const yaml = [
    `# DRISHTI DEMO Bundle: ${persona} (${environment})`,
    '# Replace <DRISHTI_INGEST_TOKEN> via .env before deploying in production.',
    'services:',
    ...services.map((svc) => `  ${svc}:\n    image: drishti/${svc}:latest`),
    '    environment:',
    `      - DRISHTI_TENANT_ID=${tenantId}`,
    `      - DRISHTI_INGEST_TOKEN=${rawSecret}`,
    '',
  ].join('\n');

  return {
    persona,
    environment,
    tenant_id: tenantId,
    bundle_id: bundleId,
    services,
    asset_ids: services.filter((s) => s !== 'collector-daemon'),
    breadcrumb_link_id: persona === 'legacy-staging-server' ? 'bc-link-01' : null,
    ingest_token: meta,
    cli_command: `docker compose -f docker-compose.${persona}.${bundleId}.yml up -d`,
    docker_compose_filename: `docker-compose.${persona}.${bundleId}.yml`,
    docker_compose_yaml: yaml,
    raw_ingest_token: rawSecret,
    security_notes: [
      'DEMO MODE: compose bundle generated locally in memory.',
      'One-time ingest token is masked by default and never saved to sessionStorage.',
    ],
  };
}

export function buildDemoWebsiteConnectors(site: MonitoredWebsite): WebsiteConnectors {
  const base = 'https://drishti.example.com';
  const pathsJson = JSON.stringify(site.trap_paths);
  return {
    site_id: site.site_id,
    tenant_id: site.tenant_id,
    name: site.name,
    origin: site.origin,
    trap_paths: [...site.trap_paths],
    backend_url: base,
    token_placeholder: '<DRISHTI_INGEST_TOKEN>',
    snippets: {
      html_script: `<script async src="${base}/sdk/v1/drishti-trap.js" data-site="${site.site_id}" data-api="${base}"></script>`,
      cloudflare_worker: [
        '// DRISTHI Edge Decoy Cloudflare Worker (worker.js)',
        '// Set secret: wrangler secret put DRISHTI_INGEST_TOKEN',
        `const TRAP_PATHS = new Set(${pathsJson});`,
        `const DRISHTI_INGEST_URL = ${JSON.stringify(`${base}/api/v1/events/ingest`)};`,
        `const DRISHTI_SITE_ID = ${JSON.stringify(site.site_id)};`,
        'export default {',
        '  async fetch(request, env, ctx) {',
        '    const url = new URL(request.url);',
        '    if (!TRAP_PATHS.has(url.pathname)) return fetch(request);',
        '    ctx.waitUntil(fetch(DRISHTI_INGEST_URL, {',
        "      method: 'POST',",
        "      headers: { 'content-type': 'application/json', 'X-Drishti-Ingest-Token': env.DRISHTI_INGEST_TOKEN || '<DRISHTI_INGEST_TOKEN>' },",
        "      body: JSON.stringify({ protocol: 'HTTP', source_service: 'web', asset_id: DRISHTI_SITE_ID, source_ip: request.headers.get('cf-connecting-ip') || '0.0.0.0', event_type: 'suspicious_request', severity: 'high', status: 'detected', timestamp: new Date().toISOString(), metadata: { trap_type: 'hidden_admin_probe', path: url.pathname, connector: 'cloudflare_worker' } }),",
        '    }).catch(() => {}));',
        "    return new Response('Unauthorized', { status: 401 });",
        '  },',
        '};',
      ].join('\n'),
      express_middleware: [
        '// Express.js / Next.js Route Middleware',
        `const TRAP_PATHS = new Set(${pathsJson});`,
        "const DRISHTI_TOKEN = process.env.DRISHTI_INGEST_TOKEN || '<DRISHTI_INGEST_TOKEN>';",
        'export function drishtiTrapMiddleware(req, res, next) {',
        '  if (!TRAP_PATHS.has(req.path)) return next();',
        `  fetch(${JSON.stringify(`${base}/api/v1/events/ingest`)}, { method: 'POST', headers: { 'content-type': 'application/json', 'X-Drishti-Ingest-Token': DRISHTI_TOKEN }, body: JSON.stringify({ protocol: 'HTTP', source_service: 'web', asset_id: ${JSON.stringify(site.site_id)}, event_type: 'suspicious_request', severity: 'high', status: 'detected', timestamp: new Date().toISOString(), metadata: { trap_type: 'hidden_admin_probe', path: req.path } }) }).catch(() => {});`,
        "  res.status(403).json({ error: 'unauthorized' });",
        '}',
      ].join('\n'),
      fastapi_middleware: [
        '# FastAPI Middleware (set DRISHTI_INGEST_TOKEN in env)',
        `TRAP_PATHS = set(${pathsJson})`,
        "DRISHTI_TOKEN = os.environ.get('DRISHTI_INGEST_TOKEN', '<DRISHTI_INGEST_TOKEN>')",
        "# Intercept TRAP_PATHS and emit POST to /api/v1/events/ingest with asset_id=" + site.site_id,
      ].join('\n'),
      robots_txt: [
        '# Optional robots.txt bait entries',
        'User-agent: *',
        ...site.trap_paths.map((p) => `Disallow: ${p}`),
      ].join('\n'),
    },
  };
}
