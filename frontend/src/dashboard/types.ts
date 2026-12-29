/**
 * Strict TypeScript contracts for the DRISHTI Operator SOC Dashboard.
 * Aligned directly with FastAPI schemas under backend/app/schemas/.
 */

export type Mode = 'demo' | 'live';

export type IncidentSeverity = 'CRITICAL' | 'HIGH' | 'SUSPICIOUS' | 'NOISE';
export type IncidentStatus = 'open' | 'investigating' | 'resolved' | 'false_positive';

export interface MitreMapping {
  technique_id?: string;
  technique_name?: string;
  tactic?: string;
}

export interface IncidentTimelineEvent {
  event_id: string;
  session_id?: string | null;
  source_ip: string;
  source_port?: number | null;
  source_service: string;
  asset_id: string;
  event_type: string;
  username?: string | null;
  severity: string;
  threat_score?: number | null;
  alert_tier?: string | null;
  status: string;
  timestamp: string;
  activity: Record<string, unknown>;
  metadata: Record<string, unknown>;
  mitre_techniques: MitreMapping[];
}

export interface Incident {
  id: string;
  tenant_id: string;
  attacker_ip: string;
  attacker_id?: string | null;
  status: IncidentStatus;
  severity: IncidentSeverity;
  risk_score: number;
  mitre_techniques: string[];
  assets_touched: string[];
  honeytokens_used: string[];
  event_count: number;
  highest_webhook_tier?: string | null;
  summary: string;
  first_seen_at: string;
  last_seen_at: string;
  created_at: string;
  updated_at: string;
  timeline?: IncidentTimelineEvent[];
}

export interface DashboardStats {
  total_events: number;
  unique_attackers: number;
  active_sessions: number;
  canary_triggers: number;
  severity_breakdown: Record<string, number>;
  top_targeted_services: Array<{ service: string; count: number }>;
  noise_filtered_ratio?: number;
  alert_tier_breakdown?: Record<IncidentSeverity, number>;
}

export type BreadcrumbEdgeStatus = 'active' | 'triggered' | 'revoked';

export interface BreadcrumbNode {
  id: string;
  asset_id: string;
  name: string;
  asset_type: string;
  environment: string;
  status: string;
  service?: string | null;
  hostname?: string | null;
  port?: number | null;
}

export interface BreadcrumbEdge {
  id: string;
  source: string;
  target: string;
  source_asset_id: string;
  target_asset_id: string;
  honeytoken_id: string;
  honeytoken_type?: string | null;
  token_value_masked?: string | null;
  placement_path: string;
  description?: string | null;
  status: BreadcrumbEdgeStatus;
  trigger_count: number;
  artifact_type?: string | null;
  created_at?: string | null;
  last_triggered_at?: string | null;
  artifact_preview?: string;
}

export interface BreadcrumbGraphSummary {
  node_count: number;
  edge_count: number;
  active_edges: number;
  triggered_edges: number;
  revoked_edges: number;
  total_triggers: number;
  incident_count: number;
}

export interface BreadcrumbGraph {
  tenant_id: string;
  nodes: BreadcrumbNode[];
  edges: BreadcrumbEdge[];
  summary: BreadcrumbGraphSummary;
}

export interface BreadcrumbCreateInput {
  source_asset_id: string;
  target_asset_id: string;
  honeytoken_id?: string;
  generate_honeytoken?: {
    token_type: HoneytokenType;
    name: string;
    description?: string;
  };
  placement_path: string;
  description?: string;
  artifact_format?: 'auto' | 'env_file' | 'db_backup_conf' | 'web_config_note' | 'generic_note';
}

export type RLExecutionMode = 'disabled' | 'shadow' | 'active';
export type RLPolicyType = 'linucb' | 'linucb_v2' | 'rule_baseline';

export interface RLPolicy {
  tenant_id: string;
  execution_mode: RLExecutionMode;
  policy_type: RLPolicyType;
  policy_version: string;
  max_lures_per_session: number;
  max_depth_increases_per_session: number;
  max_cross_service_baits_per_session: number;
  tarpit_min_ms: number;
  tarpit_max_ms: number;
  exploration_alpha: number;
  online_learning_enabled: boolean;
  has_custom_model_state: boolean;
  artifact_loaded: boolean;
  evaluation_metrics: Record<string, unknown>;
  updated_at?: string | null;
  /** Schema constraint from backend RLPolicyConfigUpdate (not returned by GET /policy). */
  exploration_alpha_min: number;
  exploration_alpha_max: number;
}

export interface RLPolicyPatch {
  execution_mode?: RLExecutionMode;
  exploration_alpha?: number;
  online_learning_enabled?: boolean;
}

export interface RLDecision {
  decision_id: string;
  tenant_id: string;
  session_id: string;
  asset_id?: string | null;
  service: string;
  policy_version: string;
  policy_type: string;
  execution_mode: RLExecutionMode;
  recommended_action_id: number;
  recommended_action: string;
  executed_action_id: number;
  executed_action: string;
  guardrail_override: boolean;
  guardrail_reason?: string | null;
  ineligible_reasons: Record<string, string>;
  action_scores: Record<string, number>;
  confidence: number;
  reasoning: string;
  created_at: string;
}

export type BlocklistFormat = 'text' | 'json' | 'stix';
export type BlocklistRuleType = 'allow' | 'block';

export interface BlocklistEntry {
  indicator: string;
  ip_version: number;
  is_cidr: boolean;
  source: string;
  highest_severity: string;
  max_risk_score: number;
  incident_count: number;
  mitre_techniques: string[];
  reason?: string | null;
  first_seen_at: string;
  last_seen_at: string;
  expires_at: string;
}

export interface BlocklistFeedPayload {
  format: BlocklistFormat;
  raw: string;
  count: number;
  entries?: BlocklistEntry[];
}

export interface BlocklistRule {
  rule_id: string;
  tenant_id: string;
  rule_type: BlocklistRuleType;
  cidr_or_ip: string;
  reason?: string | null;
  expires_at?: string | null;
  created_at: string;
}

export interface BlocklistRuleCreateInput {
  rule_type: BlocklistRuleType;
  cidr_or_ip: string;
  reason?: string;
  ttl_hours?: number;
}

export interface FeedToken {
  token_id: string;
  tenant_id: string;
  name: string;
  token_prefix: string;
  scopes: string[];
  status: 'active' | 'revoked' | 'expired';
  expires_at?: string | null;
  last_used_at?: string | null;
  created_at: string;
}

export interface MintedTokenResult<TMeta> {
  meta: TMeta;
  rawSecret: string;
}

export interface ContainmentSnippets {
  tenant_id: string;
  feed_url_text: string;
  feed_url_json: string;
  feed_url_stix: string;
  token_placeholder: string;
  snippets: Record<string, string>;
}

export type BuiltinPersona = 'legacy-staging-server' | 'corporate-file-drop' | 'full-decoy-stack';

export interface IngestTokenMeta {
  id: string;
  tenant_id: string;
  asset_id?: string | null;
  name: string;
  token_prefix: string;
  scopes: string[];
  persona?: string | null;
  status: 'active' | 'revoked' | 'expired';
  expires_at?: string | null;
  last_used_at?: string | null;
  created_at: string;
  updated_at?: string;
}

export interface PersonaBundleResult {
  persona: BuiltinPersona;
  environment: string;
  tenant_id: string;
  bundle_id: string;
  services: string[];
  asset_ids: string[];
  breadcrumb_link_id?: string | null;
  ingest_token: IngestTokenMeta;
  cli_command: string;
  docker_compose_filename: string;
  docker_compose_yaml: string;
  raw_ingest_token: string;
  security_notes: string[];
}

export interface DecoyAssetView {
  asset_id: string;
  tenant_id: string;
  name: string;
  asset_type: string;
  service: string;
  environment: string;
  status: string;
  heartbeat_status: string;
  last_heartbeat_at?: string | null;
  hostname?: string | null;
  port?: number | null;
  deployment_id?: string | null;
}

export type HoneytokenType = 'aws_iam' | 'ssh_credential' | 'database_credential' | 'api_token' | 'custom';
export type HoneytokenStatus = 'active' | 'triggered' | 'rotated' | 'expired' | 'revoked';

export interface Honeytoken {
  token_id: string;
  tenant_id: string;
  name: string;
  token_type: HoneytokenType;
  asset_id: string;
  description?: string | null;
  status: HoneytokenStatus;
  token_value_masked: string;
  trigger_count: number;
  last_triggered_at?: string | null;
  expires_at?: string | null;
  created_at: string;
  updated_at: string;
}

export interface HoneytokenCreateInput {
  asset_id: string;
  token_type: HoneytokenType;
  name: string;
  description?: string;
  expires_in_days?: number;
}

export interface IntegrationEndpoint {
  integration_id: string;
  tenant_id: string;
  name: string;
  integration_type: string;
  enabled: boolean;
  status: string;
  endpoint_url?: string;
  event_filters: string[];
  has_secret: boolean;
  secret_masked?: string | null;
  hmac_scheme: string;
  last_validated_at?: string | null;
  config_metadata: Record<string, unknown>;
}

export interface WebhookDelivery {
  delivery_id: string;
  tenant_id: string;
  integration_id: string;
  event_id: string;
  destination_url: string;
  event_type: string;
  severity: string;
  payload: Record<string, unknown>;
  status: 'pending' | 'delivered' | 'failed' | 'retrying';
  status_code?: number | null;
  latency_ms?: number | null;
  attempts: number;
  max_attempts: number;
  last_attempt_at?: string | null;
  delivered_at?: string | null;
  error_message?: string | null;
  created_at: string;
}

export type AlertSeverity = 'low' | 'medium' | 'high' | 'critical';
export type AlertCategory = 'SSH' | 'FTP' | 'HTTP' | 'DATABASE' | 'HONEYTOKEN';
export type AlertStatus = 'new' | 'acknowledged' | 'investigating' | 'resolved';

export type KillChainStage =
  | 'RECONNAISSANCE'
  | 'INITIAL_ACCESS'
  | 'EXECUTION'
  | 'DISCOVERY'
  | 'CREDENTIAL_ACCESS'
  | 'LATERAL_MOVEMENT'
  | 'EXFILTRATION';

export type IntelligenceSubTab = 'detections' | 'mitre' | 'chains';

export interface AlertMitreTechnique {
  technique_id?: string;
  name?: string;
  technique_name?: string;
  tactic?: string;
  confidence?: number;
}

export interface SecurityAlert {
  alert_id: string;
  tenant_id: string;
  title: string;
  threat_category: string;
  severity: string;
  risk_score: number;
  confidence: number;
  description: string;
  summary?: string | null;
  source_ip?: string | null;
  asset_id?: string | null;
  session_id?: string | null;
  attacker_id?: string | null;
  related_event_ids: string[];
  mitre_techniques: AlertMitreTechnique[];
  evidence: Record<string, unknown>;
  recommended_actions: string[];
  status: string;
  created_at?: string | null;
  updated_at?: string | null;
  event_count?: number;
}

export interface PaginatedAlerts {
  total: number;
  page: number;
  page_size: number;
  total_pages: number;
  limit?: number | null;
  items: SecurityAlert[];
}

export interface AlertListParams {
  page?: number;
  page_size?: number;
  severity?: string;
  threat_category?: string;
  status?: string;
  source_ip?: string;
  asset_id?: string;
  attacker_id?: string;
}

export interface AlertUpdatePatch {
  status?: string;
  summary?: string;
  recommended_actions?: string[];
}

export interface ThreatOverview {
  tenant_id: string;
  total_alerts: number;
  active_threats: number;
  average_risk_score: number;
  severity_breakdown: Record<string, number>;
  top_techniques: Array<{ technique_id?: string; count?: number }>;
  kill_chain_breakdown: Record<string, number>;
  active_attackers: number;
}

export interface MitreTechniqueCount {
  technique_id: string;
  technique_name: string;
  tactic: string;
  count: number;
  confidence_avg: number;
}

export interface MitreMatrix {
  tactics: Record<string, MitreTechniqueCount[]>;
  total_techniques_detected: number;
}

export interface CorrelatedSequence {
  sequence_id: string;
  tenant_id: string;
  attacker_id?: string | null;
  source_ip: string;
  started_at: string;
  last_updated: string;
  stages: string[];
  assets_involved: string[];
  event_count: number;
  narrative_summary: string;
  risk_score: number;
}

export interface CorrelatedSequencesResponse {
  total_sequences: number;
  sequences: CorrelatedSequence[];
}

export interface AttackerNarrative {
  attacker_id: string;
  tenant_id: string;
  source_ip: string;
  sophistication: string;
  risk_score: number;
  severity: string;
  story: string;
  stages_observed: string[];
  targeted_assets: string[];
  recommendations: string[];
  risk_trajectory?: string | null;
}

export interface AttackerTimelineMilestone {
  timestamp: string;
  event_id: string;
  asset_id: string;
  source_service: string;
  event_type: string;
  stage: string;
  summary: string;
  severity: string;
  mitre_id?: string | null;
}

export interface AttackerTimeline {
  attacker_id: string;
  tenant_id: string;
  source_ip: string;
  first_seen: string;
  last_seen: string;
  milestones: AttackerTimelineMilestone[];
}

export interface LiveTelemetryItem {
  id: string;
  timestamp: string;
  type: 'NEW_EVENT' | 'NEW_ALERT' | 'LATERAL_MOVEMENT_DETECTED' | 'incident.created' | 'incident.updated' | 'rl.action_selected';
  severity: IncidentSeverity;
  message: string;
  service: string;
}

export type WsEvent =
  | { type: 'NEW_EVENT'; data: Record<string, unknown>; item: LiveTelemetryItem }
  | { type: 'NEW_ALERT'; data: SecurityAlert; item: LiveTelemetryItem }
  | { type: 'LATERAL_MOVEMENT_DETECTED'; data: Record<string, unknown>; item: LiveTelemetryItem }
  | { type: 'incident.created'; data: Incident; item: LiveTelemetryItem }
  | { type: 'incident.updated'; data: Incident; item: LiveTelemetryItem }
  | { type: 'rl.action_selected'; data: RLDecision; item: LiveTelemetryItem };

export type ApiOutcome<T> =
  | { ok: true; data: T }
  | { ok: false; status: number | null; kind: 'auth' | 'validation' | 'conflict' | 'not_found' | 'network' | 'aborted' | 'stale'; message: string; fieldErrors?: Record<string, string> };

export interface ToastMessage {
  id: string;
  severity: IncidentSeverity;
  title: string;
  message: string;
  route?: 'overview' | 'intelligence' | 'breadcrumbs' | 'rl' | 'containment' | 'assets';
}

export interface MonitoredWebsite {
  id: number;
  site_id: string;
  tenant_id: string;
  name: string;
  origin: string;
  trap_paths: string[];
  is_active: boolean;
  connection_status: 'connected' | 'waiting';
  last_event_at?: string | null;
  created_at?: string | null;
}

export interface WebsiteCreateInput {
  name: string;
  origin: string;
  trap_paths?: string[];
}

export interface WebsiteConnectors {
  site_id: string;
  tenant_id: string;
  name: string;
  origin: string;
  trap_paths: string[];
  backend_url: string;
  token_placeholder: string;
  snippets: Record<string, string>;
}

export interface BeaconAccepted {
  status: string;
  site_id: string;
  trap_type: string;
  persisted: number;
  event_id?: string | null;
}
