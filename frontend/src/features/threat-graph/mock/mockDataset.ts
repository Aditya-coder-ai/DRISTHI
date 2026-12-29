/**
 * Realistic multi-stage RFC 5737 DRISHTI dataset for standalone Threat Graph mode
 * and incremental live-stream simulation templates.
 */

import type { EdgeType, RawEntityHint, RawSecurityEvent, SeverityLevel } from '../types/graph';

const minutesAgo = (nowMs: number, mins: number): string =>
  new Date(nowMs - mins * 60_000).toISOString();

const ENTITIES = {
  attackerPrimary: {
    id: '203.0.113.42',
    label: '203.0.113.42',
    type: 'attacker_ip',
    status: 'compromised',
    severity: 'critical',
    riskScore: 96,
    mitreTags: ['T1110', 'T1078', 'T1021', 'T1041'],
    metadata: { asn: 'AS64512', geo: 'RFC 5737 External', campaign: 'APT-Sim Cobalt' },
  },
  attackerRelay: {
    id: '198.51.100.18',
    label: '198.51.100.18',
    type: 'attacker_ip',
    status: 'warning',
    severity: 'high',
    riskScore: 78,
    mitreTags: ['T1595', 'T1190'],
    metadata: { asn: 'AS64513', geo: 'RFC 5737 External', campaign: 'Web-Enum Wave' },
  },
  attackerPartner: {
    id: '198.51.100.24',
    label: '198.51.100.24',
    type: 'attacker_ip',
    status: 'warning',
    severity: 'high',
    riskScore: 72,
    mitreTags: ['T1046', 'T1190'],
    metadata: { asn: 'AS64513', geo: 'RFC 5737 External', campaign: 'Web-Enum Wave' },
  },
  sshDecoy: {
    id: 'ssh-decoy-01',
    label: 'ssh-decoy-01',
    type: 'honeypot_service',
    status: 'compromised',
    severity: 'critical',
    riskScore: 89,
    mitreTags: ['T1110.001', 'T1059.004'],
    metadata: { service: 'SSH', port: 2222, environment: 'aws-vpc-staging', persona: 'legacy-bastion' },
  },
  ftpDecoy: {
    id: 'ftp-decoy-01',
    label: 'ftp-decoy-01',
    type: 'honeypot_service',
    status: 'warning',
    severity: 'high',
    riskScore: 74,
    mitreTags: ['T1083', 'T1048'],
    metadata: { service: 'FTP', port: 2121, environment: 'on-prem-dmz', persona: 'corp-file-drop' },
  },
  webDecoy: {
    id: 'web-decoy-01',
    label: 'web-decoy-01',
    type: 'honeypot_service',
    status: 'warning',
    severity: 'high',
    riskScore: 79,
    mitreTags: ['T1190', 'T1078'],
    metadata: { service: 'HTTP', port: 8443, environment: 'aws-vpc-staging', persona: 'admin-portal' },
  },
  dbDecoy: {
    id: 'db-decoy-01',
    label: 'db-decoy-01',
    type: 'honeypot_service',
    status: 'compromised',
    severity: 'critical',
    riskScore: 95,
    mitreTags: ['T1505', 'T1005', 'T1041'],
    metadata: { service: 'DB', port: 5432, engine: 'PostgreSQL', environment: 'aws-vpc-staging' },
  },
  tokenDbCanary: {
    id: 'ht-db-prod-canary',
    label: 'ht-db-canary',
    type: 'honeytoken',
    status: 'compromised',
    severity: 'critical',
    riskScore: 98,
    mitreTags: ['T1552.001', 'T1078'],
    metadata: { tokenPrefix: 'demo_ht_9f4a', placement: '/home/admin/.env', triggers: 4 },
  },
  tokenAwsKey: {
    id: 'ht-aws-ci-canary',
    label: 'ht-aws-canary',
    type: 'honeytoken',
    status: 'warning',
    severity: 'high',
    riskScore: 81,
    mitreTags: ['T1552.004'],
    metadata: { tokenPrefix: 'demo_ht_3c11', placement: '/srv/ftp/backup.conf', triggers: 1 },
  },
  credSvcDeploy: {
    id: 'cred-svc-deploy',
    label: 'svc_deploy',
    type: 'credential',
    status: 'compromised',
    severity: 'high',
    riskScore: 86,
    mitreTags: ['T1078.003', 'T1552'],
    metadata: { scope: 'staging-readwrite', passwordLength: 24, rotated: false },
  },
  credBackupRo: {
    id: 'cred-backup-ro',
    label: 'svc_readonly',
    type: 'credential',
    status: 'warning',
    severity: 'medium',
    riskScore: 54,
    mitreTags: ['T1078'],
    metadata: { scope: 'db-finance-ro', passwordLength: 20, rotated: false },
  },
  srvApiGw: {
    id: 'srv-api-gw-02',
    label: 'api-gw-02',
    type: 'server',
    status: 'warning',
    severity: 'medium',
    riskScore: 62,
    mitreTags: ['T1190'],
    metadata: { role: 'Edge Reverse Proxy', subnet: '10.20.4.0/24', os: 'Linux 6.1' },
  },
  srvFinanceMirror: {
    id: 'srv-finance-mirror',
    label: 'finance-mirror',
    type: 'server',
    status: 'quarantined',
    severity: 'critical',
    riskScore: 91,
    mitreTags: ['T1021', 'T1041'],
    metadata: { role: 'Decoy Shadow Replica', subnet: '10.20.8.0/24', quarantined: true },
  },
  srvCiRunner: {
    id: 'srv-ci-runner',
    label: 'ci-runner-01',
    type: 'server',
    status: 'healthy',
    severity: 'low',
    riskScore: 18,
    metadata: { role: 'Build Runner', subnet: '10.20.2.0/24' },
  },
  srvAuditLog: {
    id: 'srv-audit-log',
    label: 'audit-sink-01',
    type: 'server',
    status: 'healthy',
    severity: 'low',
    riskScore: 11,
    metadata: { role: 'Central Log Collector', subnet: '10.20.1.0/24' },
  },
  usrOpsAdmin: {
    id: 'usr-ops-admin',
    label: 'ops.admin',
    type: 'user',
    status: 'warning',
    severity: 'medium',
    riskScore: 48,
    metadata: { department: 'Platform Ops', mfa: true },
  },
  usrSre01: {
    id: 'usr-sre-01',
    label: 'sre.oncall',
    type: 'user',
    status: 'healthy',
    severity: 'low',
    riskScore: 14,
    metadata: { department: 'SRE', mfa: true },
  },
  devWorkstation: {
    id: 'dev-jumpbox-04',
    label: 'jumpbox-04',
    type: 'device',
    status: 'warning',
    severity: 'medium',
    riskScore: 52,
    metadata: { kind: 'Bastion Terminal', owner: 'ops.admin' },
  },
  devLaptop: {
    id: 'dev-laptop-11',
    label: 'sre-laptop-11',
    type: 'device',
    status: 'healthy',
    severity: 'low',
    riskScore: 12,
    metadata: { kind: 'Managed Endpoint', owner: 'sre.oncall' },
  },
} satisfies Record<string, RawEntityHint>;

export function buildMockThreatEvents(nowMs = Date.now()): RawSecurityEvent[] {
  const events: RawSecurityEvent[] = [];
  let seq = 1;

  const push = (
    source: RawEntityHint,
    target: RawEntityHint,
    edgeType: EdgeType,
    severity: SeverityLevel,
    mins: number,
    summary: string,
    opts: {
      weight?: number;
      protocol?: string;
      isActive?: boolean;
      isInferred?: boolean;
      mitreTechnique?: string;
      metadata?: Record<string, unknown>;
    } = {},
  ) => {
    events.push({
      eventId: `evt-mock-${String(seq++).padStart(4, '0')}`,
      timestamp: minutesAgo(nowMs, mins),
      source,
      target,
      edgeType,
      severity,
      summary,
      weight: opts.weight ?? 1,
      protocol: opts.protocol,
      isActive: opts.isActive ?? severity === 'critical',
      isInferred: opts.isInferred ?? false,
      mitreTechnique: opts.mitreTechnique,
      metadata: opts.metadata,
    });
  };

  // --- Cluster A: Primary multi-hop lateral-movement kill chain ---
  push(ENTITIES.attackerPrimary, ENTITIES.sshDecoy, 'login_attempt', 'high', 52, 'SSH brute-force burst (user root, password_length=12)', {
    weight: 18,
    protocol: 'SSH',
    isActive: true,
    mitreTechnique: 'T1110.001',
  });
  push(ENTITIES.attackerPrimary, ENTITIES.sshDecoy, 'login_attempt', 'high', 49, 'Repeated credential stuffing on port 2222', {
    weight: 14,
    protocol: 'SSH',
    isActive: true,
    mitreTechnique: 'T1110.001',
  });
  push(ENTITIES.attackerPrimary, ENTITIES.sshDecoy, 'login_attempt', 'critical', 46, 'Interactive session established via tarpit shell', {
    weight: 10,
    protocol: 'SSH',
    isActive: true,
    mitreTechnique: 'T1078',
  });
  push(ENTITIES.sshDecoy, ENTITIES.credSvcDeploy, 'lateral_pivot', 'high', 42, 'Planted credential file /home/admin/.env accessed', {
    weight: 8,
    protocol: 'SSH',
    isActive: true,
    mitreTechnique: 'T1552.001',
  });
  push(ENTITIES.credSvcDeploy, ENTITIES.tokenDbCanary, 'token_triggered', 'critical', 39, 'Canary DB secret read and validated externally', {
    weight: 12,
    protocol: 'POSTGRES',
    isActive: true,
    mitreTechnique: 'T1552.001',
  });
  push(ENTITIES.credSvcDeploy, ENTITIES.tokenDbCanary, 'token_triggered', 'critical', 35, 'Second canary replay from decoy shell session', {
    weight: 9,
    protocol: 'POSTGRES',
    isActive: true,
    mitreTechnique: 'T1078',
  });
  push(ENTITIES.sshDecoy, ENTITIES.ftpDecoy, 'lateral_pivot', 'high', 33, 'Cross-service hop SSH -> FTP drop using decoy creds', {
    weight: 7,
    protocol: 'FTP',
    isActive: true,
    mitreTechnique: 'T1021',
  });
  push(ENTITIES.ftpDecoy, ENTITIES.tokenAwsKey, 'token_triggered', 'high', 30, 'Staged cloud key lure fetched from /srv/ftp/backup.conf', {
    weight: 6,
    protocol: 'FTP',
    isActive: false,
    mitreTechnique: 'T1552.004',
  });
  push(ENTITIES.tokenDbCanary, ENTITIES.dbDecoy, 'lateral_pivot', 'critical', 26, 'Honeytoken authenticated directly against PostgreSQL decoy', {
    weight: 16,
    protocol: 'POSTGRES',
    isActive: true,
    mitreTechnique: 'T1021',
  });
  push(ENTITIES.dbDecoy, ENTITIES.srvFinanceMirror, 'data_transfer', 'critical', 21, 'Bulk SELECT against decoy finance_staging schema (42k rows)', {
    weight: 22,
    protocol: 'POSTGRES',
    isActive: true,
    mitreTechnique: 'T1041',
  });
  push(ENTITIES.dbDecoy, ENTITIES.srvFinanceMirror, 'data_transfer', 'critical', 17, 'Attempted pg_dump stream throttled by adaptive tarpit', {
    weight: 15,
    protocol: 'POSTGRES',
    isActive: true,
    mitreTechnique: 'T1041',
  });
  push(ENTITIES.ftpDecoy, ENTITIES.credBackupRo, 'lateral_pivot', 'medium', 24, 'Read-only backup credential referenced in directory listing', {
    weight: 4,
    protocol: 'FTP',
    isInferred: true,
    mitreTechnique: 'T1083',
  });
  push(ENTITIES.credBackupRo, ENTITIES.dbDecoy, 'login_attempt', 'high', 19, 'Inferred replay correlation from backup config file', {
    weight: 5,
    protocol: 'POSTGRES',
    isInferred: true,
    mitreTechnique: 'T1078',
  });
  push(ENTITIES.attackerPrimary, ENTITIES.ftpDecoy, 'network_traffic', 'medium', 44, 'Banner grab and passive PASV port probe', {
    weight: 5,
    protocol: 'FTP',
    isActive: false,
    mitreTechnique: 'T1046',
  });

  // --- Cluster B: Coordinated Web Enumeration & Admin Pivot ---
  push(ENTITIES.attackerRelay, ENTITIES.webDecoy, 'network_traffic', 'high', 38, 'Automated /admin and /.git path fuzzing (412 requests)', {
    weight: 14,
    protocol: 'HTTPS',
    isActive: true,
    mitreTechnique: 'T1595',
  });
  push(ENTITIES.attackerRelay, ENTITIES.webDecoy, 'login_attempt', 'high', 29, 'SQLi tautology payload against decoy login endpoint', {
    weight: 11,
    protocol: 'HTTPS',
    isActive: true,
    mitreTechnique: 'T1190',
  });
  push(ENTITIES.attackerPartner, ENTITIES.webDecoy, 'network_traffic', 'medium', 36, 'Synchronized TLS fingerprint scanning admin console', {
    weight: 7,
    protocol: 'HTTPS',
    isActive: false,
    mitreTechnique: 'T1046',
  });
  push(ENTITIES.attackerPartner, ENTITIES.srvApiGw, 'network_traffic', 'medium', 28, 'Rate-limited API schema probing on gateway', {
    weight: 6,
    protocol: 'HTTPS',
    isActive: false,
    mitreTechnique: 'T1595',
  });
  push(ENTITIES.webDecoy, ENTITIES.srvApiGw, 'lateral_pivot', 'medium', 25, 'Decoy webhook redirect correlated with proxy logs', {
    weight: 5,
    protocol: 'HTTPS',
    isInferred: true,
    mitreTechnique: 'T1090',
  });
  push(ENTITIES.usrOpsAdmin, ENTITIES.devWorkstation, 'login_attempt', 'medium', 55, 'Operator accessed staging jumpbox to review alert', {
    weight: 4,
    protocol: 'SSH',
    isActive: false,
  });
  push(ENTITIES.devWorkstation, ENTITIES.webDecoy, 'network_traffic', 'medium', 41, 'Containment health check against web decoy', {
    weight: 3,
    protocol: 'HTTPS',
    isActive: false,
  });
  push(ENTITIES.devWorkstation, ENTITIES.srvApiGw, 'network_traffic', 'low', 62, 'Routine proxy config verification', {
    weight: 3,
    protocol: 'HTTPS',
    isActive: false,
  });

  // --- Cluster C: Healthy Baseline Infrastructure ---
  push(ENTITIES.usrSre01, ENTITIES.devLaptop, 'login_attempt', 'low', 95, 'Managed endpoint SSO login (MFA verified)', {
    weight: 2,
    protocol: 'HTTPS',
    isActive: false,
  });
  push(ENTITIES.devLaptop, ENTITIES.srvCiRunner, 'network_traffic', 'low', 88, 'CI pipeline artifact check', {
    weight: 3,
    protocol: 'HTTPS',
    isActive: false,
  });
  push(ENTITIES.srvCiRunner, ENTITIES.srvAuditLog, 'data_transfer', 'low', 84, 'Signed telemetry log export', {
    weight: 4,
    protocol: 'TLS',
    isActive: false,
  });
  push(ENTITIES.srvAuditLog, ENTITIES.srvFinanceMirror, 'network_traffic', 'low', 120, 'Heartbeat compliance ping prior to quarantine', {
    weight: 2,
    protocol: 'TLS',
    isActive: false,
  });
  push(ENTITIES.srvApiGw, ENTITIES.srvAuditLog, 'data_transfer', 'low', 70, 'Structured access log forwarding', {
    weight: 5,
    protocol: 'TLS',
    isActive: false,
  });

  // --- Background Single-Hit Scanner Noise (14 low-severity RFC 5737 IPs) ---
  const noiseTargets = [ENTITIES.sshDecoy, ENTITIES.ftpDecoy, ENTITIES.webDecoy];
  for (let i = 1; i <= 14; i++) {
    const ip = `192.0.2.${10 + i}`;
    const target = noiseTargets[i % noiseTargets.length];
    const proto = target.id.startsWith('ssh') ? 'SSH' : target.id.startsWith('ftp') ? 'FTP' : 'HTTPS';
    push(
      {
        id: ip,
        label: ip,
        type: 'attacker_ip',
        status: 'healthy',
        severity: 'low',
        riskScore: 8 + (i % 9),
        mitreTags: ['T1595'],
        metadata: { scanner: true, asn: 'AS64555', hits: 1 },
      },
      target,
      'network_traffic',
      'low',
      15 + i * 3,
      `Single-hit ${proto} banner scan from ${ip}`,
      { weight: 1, protocol: proto, isActive: false, mitreTechnique: 'T1595', metadata: { scannerNoise: true } },
    );
  }

  return events;
}

let liveSeq = 500;

export function createMockLiveEvent(nowMs = Date.now()): RawSecurityEvent {
  liveSeq += 1;
  const pick = liveSeq % 6;
  const ts = new Date(nowMs).toISOString();
  const id = `evt-live-${liveSeq}`;

  if (pick === 0) {
    return {
      eventId: id,
      timestamp: ts,
      source: ENTITIES.attackerPrimary,
      target: ENTITIES.dbDecoy,
      edgeType: 'data_transfer',
      severity: 'critical',
      weight: 8,
      protocol: 'POSTGRES',
      isActive: true,
      mitreTechnique: 'T1041',
      summary: 'Live decoy query exfiltration probe throttled by tarpit',
    };
  }
  if (pick === 1) {
    return {
      eventId: id,
      timestamp: ts,
      source: ENTITIES.attackerRelay,
      target: ENTITIES.webDecoy,
      edgeType: 'login_attempt',
      severity: 'high',
      weight: 5,
      protocol: 'HTTPS',
      isActive: true,
      mitreTechnique: 'T1190',
      summary: 'Admin token replay attempt against decoy session API',
    };
  }
  if (pick === 2) {
    return {
      eventId: id,
      timestamp: ts,
      source: ENTITIES.sshDecoy,
      target: ENTITIES.credSvcDeploy,
      edgeType: 'lateral_pivot',
      severity: 'high',
      weight: 4,
      protocol: 'SSH',
      isActive: true,
      mitreTechnique: 'T1552.001',
      summary: 'Secondary session enumerated /home/admin/.env lure',
    };
  }
  if (pick === 3) {
    const ip = `192.0.2.${(100 + (liveSeq % 140))}`;
    return {
      eventId: id,
      timestamp: ts,
      source: {
        id: ip,
        label: ip,
        type: 'attacker_ip',
        status: 'healthy',
        severity: 'low',
        riskScore: 10,
        mitreTags: ['T1595'],
        metadata: { scanner: true, hits: 1 },
      },
      target: ENTITIES.sshDecoy,
      edgeType: 'network_traffic',
      severity: 'low',
      weight: 1,
      protocol: 'SSH',
      isActive: false,
      mitreTechnique: 'T1595',
      summary: `Transient port-2222 SYN scan from ${ip}`,
      metadata: { scannerNoise: true },
    };
  }
  if (pick === 4) {
    return {
      eventId: id,
      timestamp: ts,
      source: ENTITIES.tokenAwsKey,
      target: ENTITIES.srvApiGw,
      edgeType: 'token_triggered',
      severity: 'critical',
      weight: 9,
      protocol: 'HTTPS',
      isActive: true,
      mitreTechnique: 'T1552.004',
      summary: 'Cloud canary key used against edge gateway API route',
    };
  }
  return {
    eventId: id,
    timestamp: ts,
    source: ENTITIES.attackerPartner,
    target: ENTITIES.ftpDecoy,
    edgeType: 'network_traffic',
    severity: 'medium',
    weight: 3,
    protocol: 'FTP',
    isActive: false,
    mitreTechnique: 'T1046',
    summary: 'Passive FTP directory enumeration retry',
  };
}
