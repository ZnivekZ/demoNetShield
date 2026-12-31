/* ── API Response Types ──────────────────────────────────────── */

export interface APIResponse<T = unknown> {
  success: boolean;
  data: T | null;
  error: string | null;
}

export interface ProxySource {
  id: string;
  agent_id: string;
  agent_name: string;
  agent_status: string;
  location: string | null;
  kind: string;
  fields: Record<string, string>;
  events_7d: number;
  last_at: string | null;
  status: 'receiving' | 'stale' | 'unparsed' | 'no_access_logs' | 'disconnected';
}

export interface ProxySite {
  domain: string;
  requests: number;
  percent: number;
  s2: number;
  s3: number;
  s4: number;
  s5: number;
  last_at: string | null;
  raw_hosts: string[];
  alerts_security: number;
  alerts_warning: number;
  alerts_error: number;
}

export interface ProxySiteByAgent {
  domain: string;
  requests: number;
  percent: number;
  s2: number;
  s3: number;
  s4: number;
  s5: number;
  last_at: string | null;
  in_period?: boolean;
}

export interface ProxyAgentSummary {
  agent_id: string;
  agent_name: string;
  kind: string;
  requests: number;
  sites_count: number;
  sites: ProxySiteByAgent[];
}

export interface ProxySiteCatalog {
  proxies: {
    agent_id: string;
    agent_name: string;
    kind: string;
    domains: { domain: string; last_at: string | null }[];
  }[];
  manager_error: string | null;
  archives_error: string | null;
}

export interface ProxyOverview {
  minutes: number;
  period_start: string;
  period_end: string;
  total_requests: number;
  unidentified_requests: number;
  sites: ProxySite[];
  proxies: ProxyAgentSummary[];
  timeline: { at: string; requests: number; s4: number; s5: number }[];
  sources: ProxySource[];
  manager_error: string | null;
  archives_error: string | null;
  alerts_error: string | null;
}

export interface ProxySiteDetail {
  domain: string;
  found: boolean;
  codes?: { code: string; count: number }[];
  routes?: { path: string; count: number }[];
  routes_partial?: boolean;
  clients?: { ip: string; count: number }[];
  proxies?: { agent_id: string; location: string; count: number }[];
  recent?: { at: string; ip: string | null; status: string | null; path: string | null; agent_id: string | null }[];
  alerts_recent?: { at: string; agent_id: string | null; rule_id: string; description: string; level: number | null; ip: string | null }[];
  alerts_recent_partial?: boolean;
}

export interface ProxyMultiSiteIp {
  ip: string;
  requests: number;
  s4: number;
  s5: number;
  domain_count: number;
  failed_domain_count: number;
  proxies: { agent_id: string; agent_name: string; requests: number }[];
  domains: { domain: string; requests: number; s4: number; s5: number;
    proxies: { agent_id: string; agent_name: string; requests: number }[] }[];
}

export interface ProxyMultiSiteResult {
  minutes: number;
  total: number;
  page: number;
  page_size: number;
  items: ProxyMultiSiteIp[];
}

export interface ActivityIdentity {
  label: string;
  source: 'glpi_ip' | 'glpi_mac' | 'dhcp' | 'ip';
  mac: string;
  mac_kind: 'global' | 'local_o_aleatoria' | 'desconocida';
  asset_id: number | null;
  asset_type: string | null;
}

export interface ActivityParticipant {
  ip: string;
  bytes: number;
  connections: number;
  percent: number;
  identity: ActivityIdentity;
}

export type ActivityDirection = 'outbound' | 'inbound' | 'internal';

export interface ActivityAccess {
  direction: ActivityDirection;
  source_ip: string;
  destination_ip: string;
  destination_port: string;
  protocol: string;
  target_ip: string;
  target_port: string;
  target_source: 'direct' | 'conntrack_nat' | 'nat_rule_inferred';
  connections: number;
  bytes: number;
  responded: number;
  without_reply: number;
  source_identity: ActivityIdentity | null;
  target_identity: ActivityIdentity | null;
}

export interface ActivityPage<T> {
  items: T[];
  total: number;
  offset: number;
  limit: number;
  observed_at: string;
  cidr: string;
  connection_count?: number;
  total_attributed_bytes?: number;
  glpi_ip_available?: boolean;
  sources?: { arp: boolean; dhcp: boolean; nat: boolean; glpi_assets: boolean; glpi_ip: boolean; glpi_legacy_configured: boolean };
}

export type DiagnosisStatus = 'attention_high' | 'review' | 'no_indications' | 'unassessed';
export type CveUsageStatus = 'kernel_running' | 'kernel_other_version' | 'process_match' | 'unknown';

export interface CurrentCveFinding {
  cve_id: string;
  severity: string;
  package: string;
  version: string;
  detected_at: string | null;
  published_at?: string | null;
  wazuh_status?: string | null;
  status?: string | null;
  description?: string;
  scanner_condition?: string;
  is_kev?: boolean | null;
  usage_status?: CveUsageStatus;
  usage_evidence?: string;
  usage_checked_at?: string | null;
}

export type FollowUpStatus = 'pending' | 'in_review' | 'awaiting_check';
export type FindingObservation = 'first' | 'observed' | 'reappeared' | 'not_reported' | 'unknown';

export interface FindingEvent {
  at: string;
  event: FindingObservation | 'follow_up';
  run_id: number | null;
  versions: string[];
  follow_up: FollowUpStatus | null;
  intervention_at: string | null;
}

export type VerificationStatus = 'corrected' | 'partial' | 'persists' | 'waiting' | 'insufficient';
export type RestartCheck = 'unknown' | 'not_required' | 'confirmed';
export interface FindingVerification {
  id: number;
  run_id: number;
  current: boolean;
  reused?: boolean;
  status: VerificationStatus;
  summary: string;
  checked_at: string;
  intervention_at: string | null;
  reference_at: string;
  observed_at: string;
  scanned_at?: string | null;
  kernel_scanned_at?: string | null;
  contact_at?: string | null;
  source_url?: string;
  rule: string;
  before: string[];
  after: string[];
  pending: string[];
}

export interface DiagnosisFinding {
  id: number;
  kind: 'cve' | 'alert' | 'nat' | 'coverage' | 'port';
  verification_status?: VerificationStatus | null;
  component: string | string[];
  first_seen: string;
  last_seen: string;
  follow_up: FollowUpStatus;
  intervention_at: string | null;
  reappearances: number;
  event: FindingObservation;
  details: {
    title?: string;
    priority?: 'high' | 'review';
    cve_id?: string;
    evidence?: string[];
    explanation?: string;
    interpretation?: string;
    citation?: string;
    observed_at?: string;
    steps?: string[];
    checks?: string[];
    links?: { kind: string; url: string }[];
  };
}

export interface DiagnosisRun {
  target_agent_id?: string | null;
  id: number;
  status: 'running' | 'completed' | 'failed';
  started_at: string;
  finished_at: string | null;
  total_agents: number;
  processed_agents: number;
  reports: AgentDiagnosis[];
  error: string | null;
}

export interface DiagnosisRunHistoryItem {
  target_agent_id?: string | null;
  id: number;
  status: 'running' | 'completed' | 'failed';
  started_at: string;
  total_agents: number;
  processed_agents: number;
}

export interface AgentDiagnosis {
  finding_summary?: { count: number; reason: string; next: string };
  agent_id: string;
  name: string;
  status: DiagnosisStatus;
  model: string | null;
  tokens_used: number | null;
  ai: {
    assessment: string;
    cve_situation?: string;
    alerts_situation?: string;
    interesting?: string;
    actions: { title: string; detail: string; source_url: string | null }[];
    uncertainties: string[];
  } | null;
  ai_error: string | null;
  payload_prepared: Record<string, unknown> | null;
  snapshot: {
    observed_at?: string;
    contact_current?: boolean;
    ip: string | null;
    os: string;
    wazuh_status: string;
    last_seen: string | null;
    ports: { local_port: number; local_ip: string; protocol: string; process: string; scan_time: string }[];
    ports_scanned_at: string | null;
    ports_truncated: boolean;
    fim_last_scan: string | null;
    rootcheck_last_scan: string | null;
    cves: CurrentCveFinding[];
    cves_available: boolean;
    cves_checked_at?: string | null;
    alerts: { observed_count: number; truncated: boolean; max_level: number; top_rules: {
      rule_id: string; description: string; level: number; count: number; latest: string; source_ips: string[];
    }[]; highlights: { rule_id: string; description: string; level: number; timestamp: string;
      source_ip: string | null }[] } | null;
    alerts_window: { from: string; to: string };
    router: { observed_at: string; connection_count_snapshot: number;
      top_outbound: { destination_ip: string; port: string; protocol: string; count: number }[];
      top_inbound: { source_ip: string; port: string; protocol: string; count: number }[];
      configured_dstnat: { protocol: string; dst_port: string; to_ports: string; comment: string }[];
      note: string;
    } | null;
    gaps: string[];
  };
  sources: { cve_id: string; links: { kind: string; url: string }[] }[];
}

export interface GroqUsageStatus {
  estimated: true;
  configured: boolean;
  window: string;
  note: string;
  models: { model: string; limit_24h_configured: number; used_24h_local: number;
    remaining_24h_estimated: number | null; limit_tpm_configured?: number;
    used_1m_local?: number; remaining_1m_estimated?: number | null }[];
}

export interface MitreReportRun {
  id: number;
  status: 'running' | 'completed' | 'failed';
  format: 'technical' | 'executive' | 'legacy';
  period_hours: number;
  started_at: string;
  finished_at: string | null;
  report: {
    format?: 'technical' | 'executive';
    markdown?: string;
    period_start: string;
    period_end: string;
    total_alerts: number;
    mapped_alerts: number;
    attributed_alerts: number;
    unmapped_alerts: number;
    mapped_without_agent: number;
    count_note: string;
    tactics: { name: string; count_associations: number; technique_ids: string[];
      agent_count: number; max_level: number }[];
    techniques: {
      technique_id: string; technique_name: string; tactics: string[];
      count: number; max_level: number; first: string | null; last: string | null;
      sample: { event_id: string; rule_id: string; description: string; timestamp: string | null; source_ip: string | null };
      agents: { agent_id: string; agent_name: string; count: number; max_level: number;
        first: string | null; last: string | null; sample: { rule_id: string; description: string; source_ip: string | null } }[];
    }[];
    agents: { agent_id: string; agent_name: string; count_associations: number; max_level: number;
      techniques: { technique_id: string; technique_name: string; count: number; max_level: number;
        last: string | null; sample: { rule_id: string; description: string; source_ip: string | null } }[] }[];
  };
  ai: { summary: string; findings: { technique_id: string; interpretation: string; action: string }[];
    limitations: string[] } | null;
  ai_model: string | null;
  tokens_used: number | null;
  ai_error: string | null;
  error: string | null;
}

export interface MitreReportHistoryItem {
  id: number; status: 'running' | 'completed' | 'failed'; period_hours: number; started_at: string;
  format: 'technical' | 'executive' | 'legacy';
}

/* ── MikroTik Types ─────────────────────────────────────────── */

export interface InterfaceInfo {
  name: string;
  type: string;
  running: boolean;
  disabled: boolean;
  rx_byte: number;
  tx_byte: number;
  rx_packet: number;
  tx_packet: number;
  mtu: number;
  mac_address: string;
  comment: string;
}

export interface ConnectionInfo {
  src_address: string;
  dst_address: string;
  protocol: string;
  connection_state: string;
  timeout: string;
  src_port: string;
  dst_port: string;
  orig_bytes: number;
  repl_bytes: number;
}

export interface ARPEntry {
  ip_address: string;
  mac_address: string;
  interface: string;
  dynamic: boolean;
  complete: boolean;
}

export interface TrafficData {
  interface: string;
  rx_bytes_per_sec: number;
  tx_bytes_per_sec: number;
  rx_packets_per_sec: number;
  tx_packets_per_sec: number;
  timestamp: string;
}

export interface FirewallRule {
  id: string;
  chain: string;
  action: string;
  src_address: string;
  dst_address: string;
  protocol: string;
  disabled: boolean;
  comment: string;
  bytes: number;
  packets: number;
}

export interface LogEntry {
  id: string;
  time: string;
  topics: string;
  message: string;
}

/* ── Wazuh Types ────────────────────────────────────────────── */

export interface WazuhAgent {
  id: string;
  name: string;
  ip: string;
  status: string;
  os_name: string;
  os_version: string;
  manager: string;
  node_name: string;
  group: string[];
  last_keep_alive: string;
  date_add: string;
}

export interface WazuhAlert {
  id: string;
  timestamp: string;
  agent_id: string;
  agent_name: string;
  agent_ip: string;
  rule_id: string;
  rule_level: number;
  rule_description: string;
  rule_groups: string[];
  full_log: string;
  src_ip: string;
  dst_ip: string;
  location: string;
}

/* ── Network Types ──────────────────────────────────────────── */

export interface IPLabel {
  id: number;
  ip_address: string;
  label: string;
  description: string | null;
  color: string;
  criteria: string | null;
  created_by: string;
  created_at: string;
  updated_at: string;
}

export interface IPGroupMember {
  id: number;
  ip_address: string;
  added_reason: string;
  added_at: string;
}

export interface IPGroup {
  id: number;
  name: string;
  description: string | null;
  color: string;
  criteria: string | null;
  created_by: string;
  created_at: string;
  updated_at: string;
  members: IPGroupMember[];
}


/* ── Report Types ───────────────────────────────────────────── */

export interface ReportScope {
  kind: 'agent' | 'finding' | 'inventory' | 'investigation' | 'digest' | 'trend';
  agent_id?: string;
  cve_id?: string;
  run_id?: number;
  finding_id?: number;
  at?: string;
  status?: string;
  search?: string;
}

export interface ReportDraft {
  html_content: string;
  title: string;
  summary: string;
  data_sources_used: string[];
  tokens_used: number;
  model_used?: string;
  saved_report_id?: number | null;
}

export interface ReportSource {
  id: string;
  label: string;
  group: string;
  historical: boolean;
}

export interface PreparedReportSource extends ReportSource {
  status: 'ok' | 'unavailable';
  observed_at: string;
  truncated: boolean;
  error?: string;
  rows: { id: string; data: Record<string, unknown> }[];
  selected_rows: number[];
}

export interface PreparedReport {
  preparation_id: string;
  created_at: string;
  model: string;
  configured: boolean;
  configuration: { scope?: ReportScope | null; prompt: string; audience: string; data_sources: string[];
    date_range?: { from_date: string; to_date: string } | null; attached_documents?: string[];
    schedule_id?: number; schedule_name?: string };
  request: {
    model: string;
    messages: { role: string; content: string }[];
    response_format: { type: string };
    max_completion_tokens: number;
    temperature: number;
    reasoning_effort: string;
  };
  sources: PreparedReportSource[];
}

export interface PreparedMitreReport {
  preparation_id: string;
  created_at: string;
  period_hours: number;
  format: 'technical' | 'executive';
  configured: boolean;
  has_mitre_evidence: boolean;
  request: PreparedReport['request'];
}

export interface SavedReport {
  id: number;
  title: string;
  prompt: string;
  audience: string;
  model_used: string;
  data_sources: string[];
  tokens_used: number;
  created_by: string;
  created_at: string;
  updated_at: string;
  html_content?: string; // Only in GET /saved/{id}
}

export interface SavedReportPagination {
  items: SavedReport[];
  pagination: {
    page: number;
    page_size: number;
    total: number;
    total_pages: number;
    has_next: boolean;
    has_prev: boolean;
  };
}

export interface ReportSchedule {
  id: number;
  name: string;
  enabled: boolean;
  cron_expression: string;
  template_id: string | null;
  prompt: string;
  audience: string;
  data_sources: string[];
  last_run_at: string | null;
  created_at: string;
}

export interface ReportTemplate {
  id: string;
  name: string;
  description: string;
  icon: string;
  audience: string;
  data_sources: string[];
  prompt: string;
}

export interface AIModel {
  id: string;
  name: string;
  description: string;
}

/* ── Action Log Types ───────────────────────────────────────── */

export type ActionSeverity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export interface ActionLogEntry {
  id: number;
  action_type: string;
  target_ip: string | null;
  details: Record<string, unknown> | null;
  performed_by: string;
  comment: string | null;
  created_at: string;
  severity: ActionSeverity;
}

export interface AuditPaginationMeta {
  page: number;
  page_size: number;
  total: number;
  total_pages: number;
  has_next: boolean;
  has_prev: boolean;
}

export interface AuditHistoryResponse {
  items: ActionLogEntry[];
  pagination: AuditPaginationMeta;
  filters_applied: Record<string, unknown>;
}

/* ── WebSocket Types ────────────────────────────────────────── */

export interface TrafficWSMessage {
  type: 'traffic';
  data: {
    traffic: TrafficData[];
    active_connections: number;
    timestamp: string;
  };
}

export interface AlertWSMessage {
  type: 'alerts';
  data: {
    alerts: WazuhAlert[];
  };
}

export interface ErrorWSMessage {
  type: 'error';
  data: {
    message: string;
  };
}

/* ── VLAN Types ──────────────────────────────────────────────── */

export interface VlanInfo {
  id: string;
  vlan_id: number;
  name: string;
  interface: string;
  running: boolean;
  disabled: boolean;
  mtu: number;
  mac_address: string;
  comment: string;
}

export interface VlanTrafficData {
  vlan_id: number;
  name: string;
  rx_bps: number;
  tx_bps: number;
  status: 'ok' | 'alert';
}

export interface VlanTrafficWSMessage {
  type: 'vlan_traffic';
  data: {
    timestamp: string;
    vlans: VlanTrafficData[];
  };
}

/* ── Security / Wazuh Extended Types ────────────────────────── */


export interface CriticalAlert {
  id: string;
  agent_name: string;
  agent_id: string;
  agent_ip: string;
  rule_description: string;
  rule_level: number;
  src_ip: string;
  timestamp: string;
  mitre_technique: string;
  mitre_id: string;
  rule_groups: string[];
  rule_id?: string;
  full_log?: string;
}

export interface AlertTimelinePoint {
  minute: string;
  count: number;
}

export interface TopAgent {
  agent_id: string;
  agent_name: string;
  alert_count: number;
  last_alert_timestamp: string;
  top_mitre_technique: string;
}

export interface AgentsSummary {
  active: number;
  disconnected: number;
  never_connected: number;
  pending: number;
  total: number;
}

export interface MitreSummaryItem {
  technique_id: string;
  technique_name: string;
  count: number;
  last_seen: string;
  /** Real MITRE tactic name from the Indexer aggregation (e.g. "Defense Evasion"). */
  tactic?: string;
}

export interface WazuhHealthItem {
  service_name: string;
  status: string;
}

export interface WazuhHealthResponse {
  services: WazuhHealthItem[];
  version: string;
  cluster_enabled: boolean;
}

/** Recursos reales del nodo del Indexer de Wazuh. */
export interface WazuhNodeResources {
  node_name?: string;
  /** CPU del proceso del Indexer (JVM). */
  cpu_percent?: number | null;
  /** CPU del host (SO del nodo). */
  host_cpu_percent?: number | null;
  ram_used_percent?: number | null;
  ram_used_bytes?: number | null;
  ram_total_bytes?: number | null;
  heap_used_percent?: number | null;
  uptime_ms?: number | null;
  disk_total_bytes?: number | null;
  disk_used_bytes?: number | null;
  disk_free_bytes?: number | null;
  disk_used_percent?: number | null;
  disk_mount?: string;
}

/** Agente activo ordenado por cantidad de vulnerabilidades. */
export interface AgentVulnRanking {
  agent_id: string | null;
  agent_name: string;
  status: string | null;
  ip: string;
  total: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  unknown: number;
}

/* ── Wazuh Extended Types (Pagination, Vulnerabilities, MITRE, Agent Detail) ─ */

export interface WazuhAlertsPagination {
  items: WazuhAlert[];
  pagination: {
    page: number;
    page_size: number;
    total: number;
    total_pages: number;
    has_next: boolean;
    has_prev: boolean;
  };
}

export interface WazuhAlertsFilters {
  page?: number;
  page_size?: number;
  level_min?: number;
  agent_id?: string;
  rule_id?: string;
  from_date?: string;
  to_date?: string;
  search?: string;
}

export interface WazuhAgentsPagination {
  items: WazuhAgent[];
  pagination: {
    page: number;
    page_size: number;
    total: number;
    total_pages: number;
    has_next: boolean;
    has_prev: boolean;
  };
}

export interface WazuhAgentsFilters {
  page?: number;
  page_size?: number;
  status?: 'active' | 'disconnected' | 'never_connected' | 'pending';
  search?: string;
}

export interface WazuhAgentDetail extends WazuhAgent {
  registration_ip?: string;
  not_available?: boolean;
}

/** Syscheck row as returned by the backend syscheck normalizer. */
export interface WazuhSyscheckEvent {
  timestamp: string;
  file: string;
  event: string;
  sha256: string;
  size: number;
  agent_id?: string;
}

/** Syscollector inventory (hardware / OS / packages) as the UI renders it. */
export interface WazuhSyscollectorInfo {
  hardware?: {
    cpu_name?: string;
    cpu_cores?: number;
    cpu_mhz?: number;
    ram_total_mb?: number;
    ram_free_mb?: number;
  };
  os?: {
    sysname?: string;
    version?: string;
    architecture?: string;
  };
  packages_count?: number | null;
  packages_received: number;
  packages_expected: number | null;
  packages_checked_at: string;
  packages_scanned_at: string | null;
  packages_max_age_seconds: number;
  packages_status: 'current' | 'partial' | 'unavailable' | 'stale' | 'unknown';
  packages_error: string | null;
  packages?: Array<{ name: string; version: string; vendor: string }>;
}

export interface WazuhVulnerability {
  cve_id: string;
  title: string;
  description: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'unknown';
  cvss_score: number;
  package_name: string;
  package_version: string;
  package_arch: string;
  agent_id: string;
  agent_name: string;
  agent_ip: string;
  detected_at: string;
  references: string[];
  not_available?: boolean;
}

export interface WazuhVulnerabilitiesPagination {
  items: WazuhVulnerability[];
  summary?: { critical: number; high: number; medium: number; low: number; unknown?: number };
  pagination: {
    page: number;
    page_size: number;
    total: number;
    total_pages: number;
    has_next: boolean;
    has_prev: boolean;
  };
}

export interface WazuhVulnerabilitiesFilters {
  page?: number;
  page_size?: number;
  severity?: 'critical' | 'high' | 'medium' | 'low';
  agent_id?: string;
  search?: string;
}

export type CveSeverity = 'critical' | 'high' | 'medium' | 'low' | 'unknown';

export interface ActiveCveAgentEvidence {
  agent_id: string;
  agent_name: string;
  package_name: string;
  package_version: string;
  detected_at: string | null;
  severity: CveSeverity;
  cvss_score: number | null;
  status: string | null;
  published_at?: string | null;
  usage_status?: CveUsageStatus;
  usage_evidence?: string;
  usage_checked_at?: string | null;
}

export interface ActiveCve {
  cve_id: string;
  description: string;
  severity: CveSeverity;
  cvss_score: number | null;
  is_kev: boolean | null;
  kev_product: string | null;
  agent_count: number;
  agents: ActiveCveAgentEvidence[];
}

export interface ActiveCveInventory {
  items: ActiveCve[];
  summary: Record<CveSeverity, number>;
  pagination: WazuhVulnerabilitiesPagination['pagination'];
  checked_at: string;
  kev_available: boolean;
  kev_updated_at: string | null;
  kev_max_age_seconds: number;
  contact_max_age_seconds: number;
  agent_count: number;
  finding_count: number;
  agents: Array<{ id: string; name: string }>;
}

export type InvestigationStatus = 'detected' | 'potential' | 'unaffected' | 'unknown';

export interface CveInvestigation {
  cve_id: string;
  checked_at: string;
  description?: string | null;
  published?: string | null;
  severity?: string | null;
  score?: number | null;
  products: string[];
  action?: string | null;
  advisories: string[];
  sources: Array<{
    name: string; url: string; status: 'found' | 'missing' | 'unavailable' | 'rejected';
    checked_at: string | null; updated_at: string | null;
  }>;
  index_available: boolean;
  agents_available: boolean;
  warnings: string[];
  counts: Record<InvestigationStatus, number>;
  agents: Array<{
    agent_id: string; name: string; os: string; last_contact: string | null; scanned_at: string | null;
    status: InvestigationStatus; coverage: 'observed' | 'rule' | 'unknown';
    reason: string; warnings: string[];
    evidence: Array<{
      package: string | null; version: string | null; arch: string | null;
      condition: string; fixed: string | null; source: string; status: InvestigationStatus;
      detected_at: string | null;
    }>;
  }>;
}

export interface ActiveCveFilters {
  page: number;
  page_size: number;
  severity?: CveSeverity;
  search?: string;
  agent_id?: string;
  kev_only?: boolean;
  include_usage?: boolean;
}

export interface MitreTechnique {
  technique_id: string;
  technique_name: string;
  count: number;
  last_seen: string;
}

export interface MitreTactic {
  tactic_id: string;
  tactic_name: string;
  techniques: MitreTechnique[];
  total_count: number;
}

export interface WazuhMitreMatrix {
  tactics: MitreTactic[];
  generated_at: string;
  not_available?: boolean;
}

export interface WazuhStatsSummary {
  total_alerts_24h: number;
  total_alerts_7d: number;
  critical_alerts_24h: number;
  high_alerts_24h: number;
  medium_alerts_24h: number;
  low_alerts_24h: number;
  active_agents: number;
  total_agents: number;
  vulnerabilities_total: number | null;
  vulnerabilities_critical: number | null;
  top_mitre_tactics: { tactic_id: string; tactic_name: string; count: number }[];
  not_available?: boolean;
}

/* ── Not-available helper type ──────────────────────────────────────────── */

export interface WazuhNotAvailable {
  not_available: true;
  reason: string;
}

/* ── MikroTik Extended Types ────────────────────────────────── */

export interface SystemHealthMikrotik {
  cpu_percent: number;
  ram_used_mb: number;
  ram_total_mb: number;
  ram_percent: number;
  uptime: string;
  temperature: string;
  board_name: string;
  version: string;
}

export interface AddressListEntry {
  id: string;
  address: string;
  list: string;
  timeout: string;
  comment: string;
  disabled: boolean;
  dynamic: boolean;
  creation_time: string;
}

export interface NatRule {
  id: string;
  chain: string;
  action: string;
  src_address: string;
  dst_address: string;
  src_port: string;
  dst_port: string;
  to_addresses: string;
  to_ports: string;
  protocol: string;
  in_interface: string;
  out_interface: string;
  comment: string;
  disabled: boolean;
  invalid: boolean;
  dynamic: boolean;
  bytes: number;
  packets: number;
}

export interface RouteEntry {
  id: string;
  dst_address: string;
  gateway: string;
  gateway_status: string;
  distance: number;
  scope: number;
  target_scope: number;
  routing_mark: string;
  comment: string;
  active: boolean;
  dynamic: boolean;
  disabled: boolean;
  static: boolean;
  connect: boolean;
  ospf: boolean;
}

export interface IPAddress {
  id: string;
  address: string;
  network: string;
  interface: string;
  actual_interface: string;
  comment: string;
  disabled: boolean;
  dynamic: boolean;
  invalid: boolean;
}

export interface BridgePort {
  id: string;
  interface: string;
  bridge: string;
  priority: string;
  path_cost: number;
  horizon: string;
  learn: string;
  discover: string;
  hw: boolean;
  comment: string;
  disabled: boolean;
  inactive: boolean;
  dynamic: boolean;
  pvid: number;
}

export interface QueueEntry {
  id: string;
  name: string;
  target: string;
  max_limit: string;
  burst_limit: string;
  burst_threshold: string;
  burst_time: string;
  priority: string;
  queue: string;
  parent: string;
  comment: string;
  disabled: boolean;
  invalid: boolean;
  dynamic: boolean;
  bytes: number;
  packets: number;
  dropped: number;
  rate: string;
  packet_rate: string;
  queued_bytes: string;
  queued_packets: string;
}

export interface QueueCreate {
  name: string;
  target: string;
  max_limit?: string;
  burst_limit?: string;
  burst_threshold?: string;
  burst_time?: string;
  comment?: string;
}

export interface QueueUpdate {
  name?: string;
  max_limit?: string;
  comment?: string;
  disabled?: boolean;
}

/* ── Phishing Types ─────────────────────────────────────────── */

export interface PhishingAlert {
  id: string;
  agent_name: string;
  agent_id: string;
  src_ip: string;
  dst_url: string;
  rule_description: string;
  timestamp: string;
  rule_level: number;
  user: string;
  rule_groups: string[];
}

export interface SuspiciousDomain {
  domain: string;
  hit_count: number;
  agents_affected: number;
  first_seen: string;
  last_seen: string;
  in_sinkhole: boolean;
}

export interface PhishingVictim {
  agent_name: string;
  agent_id: string;
  ip: string;
  url: string;
  timestamp: string;
  times: number;
}

export interface PhishingStats {
  total_alerts_today: number;
  unique_suspicious_domains: number;
  affected_agents: number;
  top_url: string;
  peak_hour: string;
}

export interface SinkholeEntry {
  domain: string;
  address: string;
  added_by: string;
  reason: string;
  created_at: string;
  comment: string;
}

/* ── Security Actions Types ─────────────────────────────────── */

export interface SecurityBlockIPRequest {
  ip: string;
  reason: string;
  duration_hours: number;
  source: 'manual' | 'auto';
}

export interface QuarantineRequest {
  agent_id: string;
  vlan_quarantine_id: number;
}

export interface GeoBlockRequest {
  country_code: string;
  ip_ranges: string[];
  duration_hours: number;
}

/* ── Network Search Types ────────────────────────────────────── */

export interface NetworkSearchResult {
  query: string;
  arp_match: ARPEntry | null;
  agent_match: WazuhAgent | null;
  recent_alerts: WazuhAlert[];
  glpi_match?: GlpiAsset | null;  // Extended: GLPI inventory asset
}


/* ── CLI Types ───────────────────────────────────────────────── */

export interface CLIResponse {
  command: string;
  output: Record<string, unknown>[] | string;
  count?: number;
  error?: string | null;
}

/* ── Security WebSocket Types ────────────────────────────────── */

export type SecurityActionType = 'block_ip' | 'sinkhole_domain' | 'quarantine' | 'dismiss' | 'view_ip_context';
export type SecurityAlertType = 'wazuh_alert' | 'phishing_detected' | 'interface_down' | 'auto_block_triggered' | 'crowdsec_decision';
export type SecurityAlertLevel = 'critical' | 'high' | 'medium';

export interface SecurityNotification {
  type: SecurityAlertType;
  level: SecurityAlertLevel;
  title: string;
  detail: string;
  actions: SecurityActionType[];
  data: Record<string, unknown>;
  id?: string; // Frontend-assigned for dedup/dismiss
  receivedAt?: string; // Frontend timestamp
}


/* ── GLPI Types ──────────────────────────────────────────────── */

export type GlpiAssetStatus =
  | 'activo'
  | 'reparacion'
  | 'retirado'
  | 'pendiente'
  | 'bajo_investigacion';

export type GlpiTicketStatus = 'pendiente' | 'en_progreso' | 'resuelto';
export type GlpiHealth = 'ok' | 'warning' | 'critical';
export type GlpiWazuhAgent = 'active' | 'disconnected' | 'not_installed';

export interface GlpiAsset {
  id: number;
  name: string;
  /** GLPI itemtype: Computer | Printer | Peripheral | Phone | NetworkEquipment | Monitor */
  type?: string;
  serial: string;
  ip: string;
  mac: string;
  os: string;
  cpu: string;
  ram: string;
  location: string;
  location_id: number | null;
  assigned_user: string;
  status: GlpiAssetStatus;
  comment: string;
  last_update: string;
}

export interface GlpiAssetDetail extends GlpiAsset {
  tickets: GlpiTicket[];
}

export interface GlpiAssetCreate {
  name: string;
  serial?: string;
  ip?: string;
  mac?: string;
  os?: string;
  cpu?: string;
  ram_gb?: string;
  location_id?: number;
  assigned_user_id?: number;
  status?: GlpiAssetStatus;
  comment?: string;
}

export interface GlpiAssetUpdate {
  name?: string;
  status?: GlpiAssetStatus;
  location_id?: number;
  assigned_user_id?: number;
  comment?: string;
}

export interface GlpiAssetStats {
  activo: number;
  reparacion: number;
  retirado: number;
  pendiente: number;
  total: number;
}

export interface GlpiAssetHealth {
  asset_id: number;
  name: string;
  type: string;
  /** IP de GLPI (pestaña Red → NetworkPort). "" si el activo no tiene IP. */
  ip?: string;
  location: string;
  assigned_user: string;
  glpi_status: GlpiAssetStatus;
  health: GlpiHealth;
  health_reason: string;
  last_update: string;
}

export interface GlpiHealthSummary {
  ok: number;
  warning: number;
  critical: number;
  total: number;
  active?: number;
  inactive?: number;
}

export interface GlpiHealthReport {
  assets: GlpiAssetHealth[];
  summary: GlpiHealthSummary;
  by_type?: Record<string, number>;
  by_status?: Record<string, number>;
  /** Todos los itemtypes presentes en el inventario (sin aplicar filtro). */
  available_types?: string[];
  /** Conteo por itemtype sobre el total (para los chips del filtro). */
  type_counts?: Record<string, number>;
  /** Itemtypes efectivamente filtrados en esta respuesta. */
  selected_types?: string[];
}

export interface GlpiNetworkContext {
  asset_id: number;
  asset_name: string;
  interface: string;
  vlan: string;
  ip_assigned: string;
  last_seen: string;
  mac: string;
}

export interface GlpiLocation {
  id: number;
  name: string;
  completename: string;
  comment: string;
  building: string;
  room: string;
}

export interface GlpiTicket {
  id: number;
  title: string;
  description: string;
  priority: number;
  priority_label: string;
  status: GlpiTicketStatus;
  status_id: number;
  assigned_user: string;
  asset_name: string;
  asset_id: number | null;
  category: string;
  created_at: string;
  due_date: string;
  is_netshield: boolean;
}

export interface GlpiTicketCreate {
  title: string;
  description?: string;
  priority?: number;
  asset_id?: number;
  category?: string;
}

export interface GlpiTicketKanban {
  pendiente: GlpiTicket[];
  en_progreso: GlpiTicket[];
  resuelto: GlpiTicket[];
}

export interface GlpiUser {
  id: number;
  name: string;
  realname: string;
  firstname: string;
  display_name: string;
  email: string;
  phone?: string;
  department: string;
  location?: string;
  title?: string;
  assets_assigned?: GlpiAsset[];
}

export interface GlpiQuarantineRequest {
  reason: string;
  wazuh_alert_id?: string;
  mikrotik_block_id?: string;
}

export interface GlpiUserCreate {
  name: string;
  realname: string;
  firstname: string;
  email?: string;
  phone?: string;
  department: string;
  location?: string;
  title?: string;
  comment?: string;
}

export interface GlpiUserUpdate {
  realname?: string;
  firstname?: string;
  email?: string;
  phone?: string;
  department?: string;
  location?: string;
  title?: string;
  comment?: string;
}

export interface GlpiAssignmentRequest {
  user_id: number | null;
}

export interface GlpiAvailability {
  available: boolean;
  message: string;
  url: string;
}

/* ── GLPI Full Detail Types (from Collector) ──────────────────── */

export interface GlpiProcessorInfo {
  name: string;
  frequency: number;
  cores: number;
  threads: number;
  serial: string;
}

export interface GlpiMemoryInfo {
  name: string;
  size_mb: number;
  serial: string;
}

export interface GlpiHardDriveInfo {
  name: string;
  capacity_mb: number;
  serial: string;
}

export interface GlpiGraphicCardInfo {
  name: string;
  memory_mb: number;
}

export interface GlpiControllerInfo {
  name: string;
}

export interface GlpiFirmwareInfo {
  name: string;
  serial: string;
}

export interface GlpiHardwareDetail {
  processors: GlpiProcessorInfo[];
  memory: GlpiMemoryInfo[];
  hard_drives: GlpiHardDriveInfo[];
  graphic_cards: GlpiGraphicCardInfo[];
  sound_cards: { name: string }[];
  network_cards: { name: string; mac: string }[];
  controllers: GlpiControllerInfo[];
  firmware: GlpiFirmwareInfo[];
}

export interface GlpiDiskInfo {
  name: string;
  mountpoint: string;
  device: string;
  filesystem: string;
  total_mb: number;
  free_mb: number;
  encrypted: boolean;
}

export interface GlpiSoftwareEntry {
  name: string;
  version: string;
  category: string;
  is_valid: boolean;
}

export interface GlpiAuditEntry {
  id: number;
  date: string;
  user: string;
  action: string;
  field: string;
  old_value: string;
  new_value: string;
}

export interface GlpiRelationship {
  type: string;
  target_name: string;
  target_type: string;
}

export interface GlpiNetworkInterface {
  name: string;
  mac: string;
  speed: number;
  type: string;
  ips: string[];
}

export interface GlpiAssetFullDetail {
  asset_id: number;
  last_sync: string | null;
  identification: {
    id: number;
    name: string;
    serial: string;
    otherserial: string;
    uuid: string;
    entity: string;
    type: string;
    model: string;
    manufacturer: string;
    comment: string;
    last_update: string;
    date_creation: string;
    last_inventory: string;
    last_boot: string;
  };
  location: {
    location_id: number | null;
    location_name: string;
    contact: string;
    contact_num: string;
  };
  status: {
    state_id: number;
    is_deleted: boolean;
    is_dynamic: boolean;
  };
  network: {
    interfaces: GlpiNetworkInterface[];
    primary_ip: string;
    primary_mac: string;
  };
  hardware: GlpiHardwareDetail;
  disks: GlpiDiskInfo[];
  software: GlpiSoftwareEntry[];
  audit: GlpiAuditEntry[];
  tickets: { id: number; title: string; status: number; priority: number; date: string }[];
  relationships: GlpiRelationship[];
}


export interface SuricataAlertWSMessage {
  type: 'suricata_alert';
  data: SuricataAlert;
}

export type WSMessage =
  | TrafficWSMessage
  | AlertWSMessage
  | ErrorWSMessage
  | VlanTrafficWSMessage
  | SuricataAlertWSMessage;

/* ── GeoIP Types ─────────────────────────────────────────────── */

/** Full GeoIP result for a single IP address */
export interface GeoIPResult {
  ip: string;
  country_code: string;  // ISO 3166-1 alpha-2 | "LOCAL" | "UNKNOWN"
  country_name: string;
  city: string | null;
  latitude: number | null;
  longitude: number | null;
  asn: number | null;
  as_name: string | null;
  network_type: string | null;  // "ISP" | "Hosting" | "Business" | "Residential" | "Local"
  is_datacenter: boolean;
  is_tor: boolean;
  raw_available: boolean;
}

/** Enrichment sub-object injected into existing Wazuh alerts */
export interface GeoIPGeo {
  country_code: string;
  country_name: string;
  city: string | null;
  latitude: number | null;
  longitude: number | null;
  network_type: string | null;
  is_datacenter: boolean;
  is_tor: boolean;
  raw_available: boolean;
}

export interface SourceCounts {
  crowdsec: number;
  wazuh: number;
  mikrotik: number;
}

export interface TopCountryItem {
  country_code: string;
  country_name: string;
  count: number;
  percentage: number;
  sources: SourceCounts;
  top_asns: string[];
}

export interface TopCountriesResponse {
  countries: TopCountryItem[];
  total_ips: number;
  source: string;
  generated_at: string;
}

export interface TopASNItem {
  asn: number;
  as_name: string;
  country_code: string;
  count: number;
  is_datacenter: boolean;
}

export interface SuggestionEvidence {
  crowdsec_ips: string[];
  wazuh_alerts: number;
  affected_agents: string[];
}

export interface GeoBlockSuggestion {
  id: string;
  type: 'country' | 'asn';
  target: string;       // country_code or "AS60729"
  target_name: string;
  reason: string;
  evidence: SuggestionEvidence;
  risk_level: 'high' | 'medium';
  estimated_block_count: number;
  suggested_duration: string;
}

export interface GeoIPDBEntry {
  loaded: boolean;
  path: string;
  build_epoch: number | null;
  description: string;
}

export interface GeoIPDBStatus {
  city_db: GeoIPDBEntry;
  asn_db: GeoIPDBEntry;
  cache_size: number;
  cache_ttl_seconds: number;
}

/* ── Suricata IDS/IPS/NSM Types ───────────────────────────────── */

export interface SuricataGeo {
  country: string;
  country_name: string;
  as_name: string;
}

export interface SuricataAlert {
  id: string;
  timestamp: string;
  signature_id: number;
  signature: string;
  category: string;
  severity: 1 | 2 | 3;  // 1=critical 2=major 3=minor
  protocol: string;
  src_ip: string;
  src_port: number;
  dst_ip: string;
  dst_port: number;
  action: 'alert' | 'drop' | 'pass';
  flow_id: string | null;
  app_proto: string | null;
  mitre_technique: string | null;
  mitre_name: string | null;
  wazuh_alert_id: string | null;
  crowdsec_decision_id: string | null;
  geo: SuricataGeo | null;
}

export interface NetworkFlow {
  id: string;
  timestamp: string;
  protocol: string;
  src_ip: string;
  src_port: number;
  dst_ip: string;
  dst_port: number;
  bytes_toserver: number;
  bytes_toclient: number;
  pkts_toserver: number;
  pkts_toclient: number;
  app_proto: string | null;
  state: 'new' | 'established' | 'closed';
  duration_ms: number;
  has_alert: boolean;
}

export interface DnsQuery {
  id: string;
  timestamp: string;
  src_ip: string;
  src_port: number;
  dst_ip: string;
  dst_port: number;
  query: string;
  type: string;
  response: string;
  is_suspicious: boolean;
  flow_id: string | null;
}

export interface HttpTransaction {
  id: string;
  timestamp: string;
  src_ip: string;
  dst_ip: string;
  dst_port: number;
  hostname: string;
  url: string;
  method: string;
  status: number;
  user_agent: string;
  content_type: string;
  response_bytes: number;
  is_suspicious: boolean;
  flow_id: string | null;
}

export interface TlsHandshake {
  id: string;
  timestamp: string;
  src_ip: string;
  dst_ip: string;
  dst_port: number;
  sni: string | null;
  version: string;
  ja3: string | null;
  ja3s: string | null;
  is_suspicious: boolean;
  flow_id: string | null;
}

export interface SuricataRule {
  sid: number;
  enabled: boolean;
  ruleset: string;
  category: string;
  rule: string;
  hits_total: number;
  hits_last_hour: number;
  last_hit: string | null;
}

export interface SuricataRuleset {
  name: string;
  description: string;
  rules_count: number;
  enabled_count: number;
  last_updated: string | null;
  version: string | null;
  is_active: boolean;
}

export interface EngineStats {
  running: boolean;
  mode: 'ids' | 'ips' | 'nsm';
  version: string;
  uptime_seconds: number;
  uptime_label: string;
  threads: { detect: number; output: number; capture: number };
  packets_captured: number;
  packets_decoded: number;
  packets_dropped: number;
  alerts_total: number;
  flows_active: number;
  bytes_processed: number;
  interface: string;
  rules_loaded: number;
  rules_failed: number;
  last_reload: string | null;
}

export interface EngineStatPoint {
  minute: string;
  packets_per_sec: number;
  alerts_per_min: number;
  dropped: number;
}

export interface AlertTimelinePoint {
  minute: string;
  count_ids: number;
  count_ips: number;
}

export interface TopSignature {
  sid: number;
  signature: string;
  category: string;
  hits: number;
  last_hit: string | null;
}

export interface CategoryDistribution {
  category: string;
  count: number;
  color: string;
}

export interface FlowsStats {
  total_flows: number;
  active_flows: number;
  top_protocols: { proto: string; count: number; bytes: number }[];
  top_app_protos: { app_proto: string; count: number; bytes: number }[];
  top_src_ips: { ip: string; flows: number; bytes: number; has_alerts?: boolean }[];
  top_dst_ports: { port: number; count: number }[];
}

export interface SuricataCorrelation {
  ip: string;
  suricata_alerts: number;
  suricata_signatures: string[];
  crowdsec_decision_id: string | null;
  crowdsec_scenario: string | null;
  crowdsec_type: string | null;
  correlation_type: 'confirmed_threat' | 'correlated' | 'suricata_only';
  geo: SuricataGeo | null;
}

export interface WazuhCorrelation {
  suricata_alert_id: string;
  suricata_signature: string;
  suricata_timestamp: string;
  wazuh_alert_id: string;
  wazuh_description: string;
  wazuh_timestamp: string;
  wazuh_agent: string;
  delta_seconds: number;
  correlation_strength: 'high' | 'medium' | 'low';
}

export interface AutoResponseConfig {
  enabled: boolean;
  auto_trigger: boolean;
  suricata_threshold: number;
  wazuh_level_required: number;
  actions: {
    crowdsec_ban: boolean;
    mikrotik_block: boolean;
    default_duration: string;
  };
  last_updated: string;
  updated_by: string;
}

export interface AutoResponseHistoryEntry {
  id: string;
  ip: string;
  triggered_at: string;
  triggered_by: string;
  trigger_alert_id?: string;
  suricata_alerts_count: number;
  wazuh_level: number | null;
  actions_taken: string[];
  crowdsec_decision_id?: string;
  mikrotik_rule_id?: string;
  duration: string;
  reason: string;
}

export interface AutoResponseTriggerResult {
  success: boolean;
  ip: string;
  trigger_alert_id: string;
  actions_taken: string[];
  history_entry_id: string;
  crowdsec?: unknown;
  mikrotik?: unknown;
  error?: string;
}

export interface SuricataIpContext {
  ip: string;
  alerts_count: number;
  recent_alerts: SuricataAlert[];
  flows_count: number;
  top_signatures: string[];
  last_seen: string | null;
}

/* ── Telegram Bot Types ──────────────────────────────────────────────── */

export interface TelegramStatus {
  connected: boolean;
  bot_username: string | null;
  chat_id: string | null;
  pending_messages: number;
  last_message_at: string | null;
}

export interface TelegramReportConfig {
  id: number;
  name: string;
  enabled: boolean;
  trigger: 'scheduled' | 'on_alert' | 'on_threshold';
  schedule: string | null;
  sources: string[];
  min_severity: number;
  audience: 'executive' | 'technical' | 'compliance';
  include_summary: boolean;
  include_charts: boolean;
  chat_id: string | null;
  last_triggered: string | null;
  created_at: string;
  updated_at: string;
}

export interface TelegramReportConfigCreate {
  name: string;
  enabled?: boolean;
  trigger: 'scheduled' | 'on_alert' | 'on_threshold';
  schedule?: string | null;
  sources: string[];
  min_severity?: number;
  audience?: 'executive' | 'technical' | 'compliance';
  include_summary?: boolean;
  include_charts?: boolean;
  chat_id?: string | null;
}

export interface TelegramMessageLog {
  id: number;
  direction: 'outbound' | 'inbound';
  chat_id: string;
  message_type: 'alert' | 'summary' | 'report' | 'test' | 'bot_query' | 'bot_response';
  content_summary: string;
  status: 'sent' | 'failed' | 'pending';
  error: string | null;
  created_at: string;
}

export interface TelegramSendResult {
  ok: boolean;
  message_id?: number;
  chat_id?: string;
  error?: string;
}

/* ── Custom Views Types ──────────────────────────────── */

export interface WidgetConfig {
  /** ID único del widget dentro de la vista (generado en el frontend) */
  id: string;
  /** Tipo del widget — coincide con el catálogo del backend */
  type: string;
  /** Título visible del widget */
  title: string;
  /** Tamaño del widget en el grid */
  size: 'small' | 'medium' | 'large' | 'full';
  /** Configuración específica del widget (filters, limits, etc.) */
  config: Record<string, unknown>;
}

export interface CustomView {
  id: string;
  name: string;
  description: string | null;
  widgets: WidgetConfig[];
  icon: string | null;
  color: string | null;
  is_default: boolean;
  created_at: string | null;
  updated_at: string | null;
}

export interface CustomViewCreate {
  name: string;
  description?: string;
  widgets: WidgetConfig[];
  icon?: string;
  color?: string;
}

export interface CustomViewUpdate {
  name?: string;
  description?: string;
  widgets?: WidgetConfig[];
  icon?: string;
  color?: string;
}

export interface WidgetConfigSchema {
  type: 'number' | 'string' | 'boolean';
  default: unknown;
  label: string;
}

export interface WidgetCatalogItem {
  type: string;
  title: string;
  description: string;
  icon: string;
  source: 'wazuh' | 'mikrotik' | 'crowdsec' | 'suricata' | 'glpi' | 'phishing' | 'general' | 'mixed';
  category?: 'standard' | 'visual' | 'technical' | 'hybrid';
  default_size: WidgetConfig['size'];
  available_sizes: WidgetConfig['size'][];
  config_schema: Record<string, WidgetConfigSchema>;
  preview_color?: string;
}

export interface WidgetCategory {
  id: 'standard' | 'visual' | 'technical' | 'hybrid';
  label: string;
  description: string;
  icon: string;
  widgets: WidgetCatalogItem[];
}

export interface WidgetCatalogResponse {
  categories: WidgetCategory[];
}

/* ── Widget Data Types (new endpoints) ────────────────────────── */

export interface ThreatLevelSource {
  count: number;
  score: number;
  weight: number;
  label: string;
}

export interface ThreatLevelData {
  score: number;
  breakdown: {
    wazuh: ThreatLevelSource;
    crowdsec: ThreatLevelSource;
    suricata: ThreatLevelSource;
  };
  generated_at: string;
}

export interface ActivityHeatmapData {
  matrix: number[][];  // [7][24] — day x hour
  labels_day: string[];
  max_value: number;
  generated_at: string;
}

export interface CorrelationPoint {
  timestamp: string;
  wazuh_alerts: number;
  suricata_alerts: number;
  crowdsec_decisions: number;
}

export interface CorrelationTimelineData {
  series: CorrelationPoint[];
  minutes: number;
  generated_at: string;
}

export interface ConfirmedThreatGeo {
  country_code: string;
  country_name: string;
  city: string | null;
  as_name: string | null;
}

export interface ConfirmedThreat {
  ip: string;
  sources: string[];  // 'suricata' | 'crowdsec' | 'wazuh'
  confirmation_level: number;  // 2 or 3
  score: number;
  geo: ConfirmedThreatGeo | null;
  suricata_signatures: string[];
  crowdsec_scenario: string | null;
  wazuh_level: number;
  last_seen: string;
}

export interface ConfirmedThreatsData {
  threats: ConfirmedThreat[];
  total: number;
  generated_at: string;
}

export interface IncidentStep {
  step: 'detection' | 'alert' | 'block' | 'ticket' | 'resolution';
  label: string;
  icon: string;
  status: 'done' | 'pending' | 'failed';
  timestamp: string | null;
  source: 'wazuh' | 'crowdsec' | 'mikrotik' | 'glpi' | 'suricata' | null;
  detail: string | null;
}

export interface IncidentLifecycleData {
  ip: string;
  steps: IncidentStep[];
  complete: boolean;
  generated_at: string;
}

export interface AssetCorrelation {
  asset_name: string;
  asset_id: number | null;
  asset_owner: string;
  asset_location: string;
  dst_ip: string;
  suricata_severity: 1 | 2 | 3;
  suricata_signature: string;
  suricata_category: string;
  wazuh_agent: boolean;
  timestamp: string;
}

export interface SuricataAssetCorrelationData {
  correlations: AssetCorrelation[];
  total: number;
  generated_at: string;
}

export interface WorldThreatCountry {
  country_code: string;
  country_name: string;
  score: number;  // 0-100
  crowdsec_count: number;
  wazuh_count: number;
  suricata_count: number;
  top_asn: string;
  wazuh_max_level: number;
  suricata_top_signature: string;
}

export interface WorldThreatMapData {
  countries: WorldThreatCountry[];
  total_countries_with_activity: number;
  generated_at: string;
}

/* ── DHCP Types ──────────────────────────────────────────────── */

export type DhcpLeaseStatus = 'bound' | 'offered' | 'waiting';

export interface DhcpServer {
  id: string;
  name: string;
  interface: string;
  address_pool: string;
  lease_time: string;
  disabled: boolean;
  authoritative: string;
  comment: string;
}

export interface DhcpLease {
  id: string;
  address: string;
  mac_address: string;
  client_id: string;
  host_name: string;
  server: string;
  status: DhcpLeaseStatus | string;
  expires_after: string;
  active_address: string;
  active_mac_address: string;
  rate_limit: string;
  comment: string;
  dynamic: boolean;
  blocked: boolean;
  disabled: boolean;
}

export interface DhcpNetwork {
  id: string;
  address: string;
  gateway: string;
  dns_server: string;
  domain: string;
  wins_server: string;
  ntp_server: string;
  comment: string;
}

export interface DhcpPool {
  id: string;
  name: string;
  ranges: string;
  next_pool: string;
}

export interface DhcpSubnetUsage {
  pool_name: string;
  ranges: string;
  total_ips: number;
  used_ips: number;
  free_ips: number;
  usage_percent: number;
  server_name: string;
}

export interface DhcpRogueAlert {
  id: string;
  interface: string;
  valid_server: string;
  alert_timeout: string;
  on_alert: string;
  disabled: boolean;
  unknown_server_detected: boolean;
}

export interface DhcpOption {
  id: string;
  name: string;
  code: number;
  value: string;
  raw: boolean;
}

export interface DhcpServerCreate {
  name: string;
  interface: string;
  address_pool: string;
  lease_time?: string;
  authoritative?: string;
  comment?: string;
}

export interface DhcpLeaseCreate {
  address: string;
  mac_address: string;
  server: string;
  comment?: string;
  rate_limit?: string;
}

export interface DhcpLeaseUpdate {
  comment?: string;
  rate_limit?: string;
  disabled?: boolean;
}

export interface DhcpNetworkCreate {
  address: string;
  gateway?: string;
  dns_server?: string;
  domain?: string;
  ntp_server?: string;
  comment?: string;
}

export interface DhcpNetworkUpdate {
  gateway?: string;
  dns_server?: string;
  domain?: string;
  ntp_server?: string;
  comment?: string;
}

export interface DhcpPoolCreate {
  name: string;
  ranges: string;
  next_pool?: string;
}

export interface DhcpRogueAlertCreate {
  interface: string;
  valid_server?: string;
  alert_timeout?: string;
  on_alert?: string;
}

export interface DhcpOptionCreate {
  name: string;
  code: number;
  value: string;
  raw?: boolean;
}

// ── DHCP Fase 2 — Cross-service types ────────────────────────────────────────

/** S1: DHCP lease enriched with GLPI inventory data */
export interface DhcpLeaseGlpiCorrelation extends DhcpLease {
  glpi_match: boolean;
  glpi_asset_id: number | null;
  glpi_asset_name: string | null;
  glpi_location: string | null;
  glpi_os: string | null;
  glpi_status: string | null;
  glpi_assigned_user: string | null;
}

/** S2: Single device entry in discovery response */
export interface DhcpDiscoveryDevice extends DhcpLease {
  in_arp: boolean;
  in_glpi: boolean;
  glpi_asset_name: string | null;
  glpi_location: string | null;
  /** 'registered' | 'unregistered' | 'stale' */
  discovery_status: 'registered' | 'unregistered' | 'stale';
}

/** S2: Full discovery response */
export interface DhcpDiscoveryResult {
  leases: DhcpDiscoveryDevice[];
  stale: DhcpDiscoveryDevice[];
}

/** S3: Wazuh alert enriched with DHCP lease context */
export interface DhcpEnrichedAlert {
  id: string;
  timestamp: string;
  agent_id: string;
  agent_name: string;
  agent_ip: string;
  rule_id: string;
  rule_level: number;
  rule_description: string;
  rule_groups: string[];
  full_log: string;
  src_ip: string;
  mitre_technique: string;
  mitre_id: string;
  // DHCP-enriched fields
  dhcp_hostname: string | null;
  dhcp_mac: string | null;
  dhcp_server: string | null;
  dhcp_expires: string | null;
  dhcp_is_static: boolean | null;
}

/* ── Auth Types ──────────────────────────────────────────────── */

export interface LoginRequest {
  username: string;
  password: string;
}

export interface TokenResponse {
  access_token: string;
  token_type: string;
}

export interface AuthUser {
  id: number;
  username: string;
  email: string | null;
  full_name: string | null;
  is_active: boolean;
  created_at: string;
}

export interface UserCreate {
  username: string;
  password: string;
  email?: string;
  full_name?: string;
}

export interface UserUpdate {
  email?: string | null;
  full_name?: string | null;
  password?: string;
  is_active?: boolean;
}

/* ── Audit / Action Log ──────────────────────────────────────────────── */

// Note: canonical definition is near line 149. This re-export keeps backward compat.
export type { ActionSeverity, ActionLogEntry, AuditPaginationMeta, AuditHistoryResponse };



/* ── Lista de bloqueo ───────────────────────────────────────── */

export interface BlocklistEntry {
  ip: string;
  comment: string;
  duration: string;
  source: string;
  added_by: string;
  added_at: string;
  enabled: boolean;
}

export interface BlocklistSettings {
  push_interval_minutes: number;
  api_write_enabled?: boolean | null;
  list_name: string;
  remove_missing: boolean;
}

export interface BlocklistLastPush {
  at: string;
  added: number;
  removed: number;
  total: number;
  ok: boolean;
  error?: string | null;
}

export interface BlocklistData {
  entries: BlocklistEntry[];
  settings: BlocklistSettings;
  last_push: BlocklistLastPush | null;
  count: number;
  active: number;
  path: string;
  export_urls: { txt: string; json: string };
  api_write_enabled: boolean;
  retention_hours?: number;
}

export interface BlocklistPushResult {
  ok: boolean;
  added: number;
  removed: number;
  total: number;
  list?: string;
  error?: string;
}


/* ── Reputación IP ───────────────────────────────────────────── */
export type ReputationVerdict = 'malicious' | 'suspicious' | 'clean' | 'unknown';

export interface ReputationSource {
  configured: boolean;
  ok: boolean;
  error?: string | null;
  // AbuseIPDB
  abuse_confidence_score?: number;
  total_reports?: number;
  num_distinct_users?: number;
  last_reported_at?: string | null;
  country_code?: string | null;
  isp?: string | null;
  domain?: string | null;
  usage_type?: string | null;
  is_whitelisted?: boolean | null;
  is_tor?: boolean | null;
  // VirusTotal
  malicious?: number;
  suspicious?: number;
  harmless?: number;
  undetected?: number;
  timeout?: number;
  reputation?: number | null;
  country?: string | null;
  as_owner?: string | null;
  asn?: number | null;
  network?: string | null;
  last_analysis_date?: string | null;
}

export interface IpReputation {
  ip: string;
  is_private: boolean;
  checked_at: string;
  cached: boolean;
  verdict: ReputationVerdict;
  any_configured: boolean;
  sources: { abuseipdb: ReputationSource; virustotal: ReputationSource };
}

export interface ReputationCapabilities {
  abuseipdb: boolean;
  virustotal: boolean;
  urlscan: boolean;
  report: {
    available: boolean;
    reason: string | null;
    source: string;
    categories?: AbuseCategory[];
    limits?: { min_comment: number; max_comment: number; max_age_hours: number };
  };
}

export interface AbuseCategory {
  id: number;
  label: string;
  group: string;
}

export interface ReportPayload {
  categories: number[];
  comment: string;
  timestamp?: string | null;
}

/* ── Daily Security Digest Types ──────────────────────────────── */

export type DigestRiskLevel = 'green' | 'yellow' | 'orange' | 'red';
export type AgentCategory   = 'proxy' | 'mail' | 'notebook' | 'server';

export interface TransientIncident {
  agent_id:         string;
  agent_name:       string;
  event_type:       'disconnect_reconnect' | 'disconnect_no_recovery';
  disconnected_at:  string;
  reconnected_at:   string | null;
  duration_seconds: number | null;
}

export interface AgentScanStatus {
  agent_id:            string;
  agent_name:          string;
  last_syscheck:       string | null;
  last_rootcheck:      string | null;
  syscheck_hours_ago:  number | null;
  rootcheck_hours_ago: number | null;
  is_stale:            boolean;
}

export type DailyGroup = 'new' | 'worse' | 'improved' | 'pending' | 'verified';
export interface DailyAction {
  agent_id: string;
  name: string;
  kind: string;
  reason: string;
  step: string;
  severity: string;
  kev: boolean;
  exposed: boolean;
  age_hours: number | null;
  origin: 'inventory' | 'period' | 'case' | 'verification';
  at: string | null;
  cve_id: string | null;
  finding_id: number | null;
  run_id: number | null;
}

export interface DigestDelta {
  summary?: {
    actions: DailyAction[];
    warnings: string[];
    previous_at: string | null;
    comparison_start: string | null;
    groups: Record<DailyGroup, { count: number; items: DailyAction[] }>;
  };
  ai_requested?: boolean;
  alerts_available?: boolean;
  agents_available?: boolean;
  incidents_available?: boolean;
  alerts_sampled?: boolean;
  period_start:         string;
  period_end:           string;
  yesterday_start:      string;
  yesterday_end:        string;
  alerts_today:         number;
  alerts_yesterday:     number;
  alerts_delta:         number;
  alerts_delta_percent: number;
  critical_today:       number;
  critical_yesterday:   number;
  critical_delta:       number;
  new_cves_today:       Record<string, unknown>[];
  resolved_cves:        Record<string, unknown>[];
  total_cves_today:     number;
  total_cves_yesterday: number;
  cves_period_available?: boolean;
  current_cves_available?: boolean;
  current_cves_checked_at?: string | null;
  current_cves_total?: number;
  previous_cves_total?: number | null;
  agents_active:        number;
  agents_disconnected:  number;
  transient_incidents:  TransientIncident[];
  new_techniques_today: string[];
  top_tactic:           string | null;
  agents_scan_status:   AgentScanStatus[];
}

export interface DigestAgent {
  agent_id:         string;
  agent_name:       string;
  status:           string;
  category:         AgentCategory;
  category_source:  'pattern' | 'manual_override';
  alerts_today:     number;
  alerts_yesterday: number;
  alerts_delta:     number;
  alert_details?:   {
    rule_id: string;
    description: string;
    level: number;
    today_count: number;
    yesterday_count: number;
    last_seen_today?: string | null;
    last_seen_yesterday?: string | null;
    source_ips?: string[];
  }[];
  new_cves:         number;
  current_cves?: number;
  current_cves_available?: boolean;
  current_cves_checked_at?: string | null;
  current_cve_details?: CurrentCveFinding[];
  new_since_previous?: string[] | null;
  no_longer_reported?: string[] | null;
  new_packages:     number;
  port_changes:     Record<string, unknown>[];
  ports_available?: boolean;
  ports_scanned_at?: string | null;
  last_syscheck:    string | null;
  last_rootcheck:   string | null;
  last_keep_alive?: string | null;
}

export interface CisaKevMatch {
  cve_id:             string;
  vendor:             string;
  product:            string;
  vulnerability_name: string;
  date_added:         string;
  due_date:           string | null;
  matched_agents:     string[];
  matched_packages:   string[];
  evidence?:          {
    agent_id: string;
    agent_name: string;
    package_name: string;
    package_version: string;
    detected_at: string | null;
    severity?: string | null;
    cvss_score?: number | null;
    status?: string | null;
  }[];
}

export interface DigestResponse {
  id:                    number;
  date:                  string;
  risk_level:            DigestRiskLevel;
  risk_score:            number;
  risk_reasoning:        string;
  delta:                 DigestDelta;
  agents_by_category:    Record<AgentCategory, DigestAgent[]>;
  cisa_kev_matches:      CisaKevMatch[];
  cisa_kev_possible_matches?: CisaKevMatch[];
  cisa_kev_status?:      'verified' | 'catalog_unavailable' | 'vulnerability_data_unavailable' | 'needs_regeneration' | 'simulated';
  cisa_kev_total_checked: number;
  cisa_kev_last_updated: string | null;
  ai_summary:            string | null;
  ai_model_used:         string | null;
  ai_is_mock:            boolean;
  ai_payload_sent:       Record<string, unknown> | null;
  ai_generated_at:       string | null;
  detector_healthy:      boolean;
  detector_last_scan:    string | null;
  generated_at:          string;
  generation_method:     string;
}

export interface DigestHistoryItem {
  incomplete?: boolean;
  alerts_available?: boolean;
  id:                number;
  date:              string;
  risk_level:        DigestRiskLevel;
  risk_score:        number;
  alerts_today:      number;
  critical_today:    number;
  new_cves:          number;
  cisa_matches:      number;
  ai_is_mock:        boolean;
  generated_at:      string;
  generation_method: string;
}

export interface DigestAgentInfo {
  agent_id:         string;
  agent_name:       string;
  status:           string;
  category:         AgentCategory;
  category_source:  'pattern' | 'manual_override';
  ip:               string;
  os:               string;
  last_keep_alive:  string;
}

export interface CisaKevStatus {
  loaded:       boolean;
  catalog_size: number;
  last_updated: string | null;
  feed_url:     string;
}

/* ── Mail Server Observability (Wazuh Indexer read-only) ───────── */

export type MailAttackPattern = 'distributed' | 'brute_force' | 'mixed' | 'low_volume';

export interface MailTimelinePoint {
  at: string;
  failures: number;
  local_failures?: number;
}

export interface MailGeoCountry {
  country: string;
  ips: number;
  attempts: number;
  is_home: boolean;
}

export interface MailGeoOrigin {
  source: 'wazuh_geolocation' | 'netshield_geoip' | 'unavailable';
  available: boolean;
  home_country: string;
  total_unique_ips: number;
  foreign_ips: number | null;
  home_ips: number | null;
  unknown_ips: number;
  foreign_percent: number | null;
  partial: boolean;
  note: string | null;
  top_countries: MailGeoCountry[];
}

export interface MailAccountRow {
  account: string;
  raw_account: string;
  attempts: number;
  percent: number;
  distinct_ips: number;
  ratio: number;
  pattern: MailAttackPattern;
  pattern_label: string;
  last_at: string | null;
}

export interface MailIpRow {
  ip: string;
  country: string | null;
  is_foreign: boolean;
  attempts: number;
  distinct_accounts: number;
  accounts: { account: string; attempts: number }[];
  last_at: string | null;
}

export interface MailLocalAccount {
  account: string;
  attempts: number;
  last_at: string | null;
}

export interface MailCompromiseSummary {
  days: number;
  checked?: boolean;
  possible_compromises: number;
  affected_ips: number;
  affected_accounts: string[];
  error: string | null;
  diagnostics: string[];
}

export interface MailRuleBreakdownRow {
  rule_id: string;
  label: string;
  description: string;
  service: string;
  level: number;
  groups: string[];
  decoder: string;
  is_correlation: boolean;
  count: number;
  percent: number;
  distinct_ips: number;
  last_at: string | null;
}

export interface MailOverview {
  minutes: number;
  interval: string;
  include_local: boolean;
  selected_agent: string;
  available_servers: string[];
  server_label: string;
  agent_label: string;
  total_failures: number;
  failures_without_user: number;
  unique_accounts: number;
  distributed_accounts: number;
  unique_ips: number;
  avg_attempts_per_ip: number;
  peak_bucket: number;
  local_failures_total: number;
  local_accounts: MailLocalAccount[];
  rule_counts: Record<string, number>;
  rules_breakdown: MailRuleBreakdownRow[];
  geo_origin: MailGeoOrigin;
  compromise_summary: MailCompromiseSummary;
  timeline: MailTimelinePoint[];
  accounts: MailAccountRow[];
  top_ips: MailIpRow[];
  agents: { name: string; events: number }[];
  diagnostics: string[];
}

export interface MailAccountDetail {
  found: boolean;
  account: string;
  minutes: number;
  interval: string;
  attempts?: number;
  distinct_ips?: number;
  ratio?: number;
  pattern?: MailAttackPattern;
  pattern_label?: string;
  protocols?: string[];
  first_at?: string | null;
  last_at?: string | null;
  timeline?: { at: string; failures: number }[];
  top_ips?: { ip: string; country: string | null; attempts: number; last_at: string | null }[];
  compromises_7d?: { at: string | null; ip: string; country: string | null; full_log: string }[];
  compromise_note?: string | null;
  recent?: {
    at: string | null;
    ip: string | null;
    country: string | null;
    rule_id: string;
    rule_label: string;
    agent_name: string | null;
    full_log: string;
  }[];
}

export interface MailEventRow {
  at: string | null;
  account: string;
  ip: string | null;
  country: string | null;
  rule_id: string;
  rule_level: number;
  rule_label: string;
  rule_description: string;
  agent_name: string | null;
  location: string | null;
  full_log: string;
}

export interface MailEventsResult {
  minutes: number;
  page: number;
  page_size: number;
  total: number;
  items: MailEventRow[];
}

export interface MailCompromiseHit {
  at: string | null;
  ip: string;
  country: string | null;
  account: string;
  prior_failures: number;
  last_failure_at: string | null;
  extracted_from_log: boolean;
  full_log: string;
}

export interface MailForeignLogin {
  at: string | null;
  ip: string | null;
  country: string | null;
  account: string;
  is_attacker_ip: boolean;
  full_log: string;
}

export interface MailCompromisesResult {
  days: number;
  include_local: boolean;
  home_country: string;
  total_9701: number;
  with_srcip_9701: number;
  with_geo_9701: number;
  used_rip_fallback: boolean;
  possible_compromises: MailCompromiseHit[];
  foreign_geo_source: 'wazuh_geolocation' | 'netshield_geoip' | 'unavailable';
  foreign_total: number;
  foreign_countries: { country: string; logins: number; accounts: number }[];
  foreign_logins: MailForeignLogin[];
  diagnostics: string[];
}

export interface MailSmtpRule {
  rule_id: string;
  description: string;
  level: number;
  groups: string[];
  count: number;
  last_at: string | null;
}

export interface MailSmtpResult {
  minutes: number;
  interval: string;
  location_prefix: string;
  total: number;
  unique_ips: number;
  timeline: { at: string; count: number }[];
  rules: MailSmtpRule[];
  top_ips: { ip: string; country: string | null; count: number; last_at: string | null }[];
  recent: {
    at: string | null;
    ip: string | null;
    country: string | null;
    user: string | null;
    rule_id: string;
    rule_level: number;
    rule_description: string;
    location: string | null;
    full_log: string;
  }[];
}

export interface MailCoverageSource {
  id: string;
  agent_id: string;
  agent_name: string;
  server_label: string;
  location: string;
  status: 'receiving' | 'stale';
  events_7d: number;
  events_15m: number;
  last_at: string | null;
  last_rule_id: string;
  last_rule_description: string;
}

export interface MailCoverageRule {
  rule_id: string;
  label: string;
  description: string;
  level: number;
  role?: 'auth_failure' | 'correlation' | 'auth_success' | 'noise_heartbeat' | 'service_lifecycle';
  groups?: string[];
  decoder?: string;
  count: number;
  last_at: string | null;
}

export interface MailCoverageResult {
  minutes: number;
  selected_agent?: string;
  server_label: string;
  agent_label: string;
  location_prefix: string;
  sources: MailCoverageSource[];
  dovecot_rules: MailCoverageRule[];
  other_rules: MailCoverageRule[];
  restarts_9703: number;
  archives_status?: {
    mail_archives_count: number;
    apache_archives_count: number;
    error: string | null;
  };
  future_backlog: string[];
}

export interface MailTrafficDestination {
  domain: string;
  sent: number;
  deferred: number;
  bounced: number;
  total: number;
  percent: number;
  is_internal: boolean;
  last_at: string | null;
}

export interface MailTrafficSender {
  user: string;
  count: number;
  sasl_count: number;
  is_spike: boolean;
  last_at: string | null;
}

export interface MailTrafficRecipient {
  user: string;
  count: number;
  last_at: string | null;
}

export interface MailTrafficInboundDomain {
  domain: string;
  count: number;
  percent: number;
  unique_senders: number;
  last_at: string | null;
}

export interface MailTrafficResult {
  minutes: number;
  interval: string;
  selected_agent: string;
  target_agents: string[];
  internal_domains: string[];
  sent_total: number;
  received_total: number;
  deferred_total: number;
  bounced_total: number;
  delivery_rate_percent: number;
  unique_destination_domains: number;
  spike_threshold: number;
  sample_size: number;
  total_delivery_docs: number;
  truncated: boolean;
  timeline: { at: string; sent: number; received: number; failed: number }[];
  top_destinations: MailTrafficDestination[];
  top_senders: MailTrafficSender[];
  top_recipients: MailTrafficRecipient[];
  top_inbound_sender_domains: MailTrafficInboundDomain[];
  diagnostics: string[];
}

export interface MailApacheSameIpMatch {
  ip: string;
  country: string | null;
  mail_failures: number;
  mail_rules: string[];
  apache_requests: number;
  apache_alerts: number;
  apache_4xx: number;
  apache_5xx: number;
  apache_domains: string[];
  apache_paths: string[];
  last_at: string | null;
}

export interface MailRoundcubeMatch {
  match_type: 'roundcube_direct' | 'apache_temporal';
  mail_at: string | null;
  apache_at: string | null;
  delta_seconds: number;
  account: string;
  mail_rule_id: string;
  real_ip: string;
  country: string | null;
  apache_host: string;
  apache_path: string;
  apache_status: string;
}

export interface MailSmtpApacheBurst {
  minute_at: string;
  smtp_outbound_count: number;
  web_origin_count: number;
  smtp_sample_domains: string[];
  apache_post_count: number;
  candidate_domain: string;
  candidate_path: string;
  top_client_ip: string | null;
}

export interface MailApacheCorrelationResult {
  minutes: number;
  selected_agent: string;
  roundcube_markers: string[];
  temporal_window_seconds: number;
  apache_posts_scanned: number;
  local_mail_events_scanned: number;
  same_ip_matches: MailApacheSameIpMatch[];
  roundcube_matches: MailRoundcubeMatch[];
  smtp_apache_bursts: MailSmtpApacheBurst[];
  diagnostics: string[];
}

