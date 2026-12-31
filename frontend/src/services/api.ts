import axios from 'axios';
import type {
  APIResponse,
  ProxyOverview,
  ProxySiteCatalog,
  ProxySiteDetail,
  ProxyMultiSiteResult,
  MailOverview,
  MailAccountDetail,
  MailEventsResult,
  MailCompromisesResult,
  MailSmtpResult,
  MailCoverageResult,
  MailTrafficResult,
  MailApacheCorrelationResult,
  ActivityParticipant,
  ActivityAccess,
  ActivityDirection,
  ActivityPage,
  BlocklistData,
  BlocklistPushResult,
  BlocklistSettings,
  // Auth
  LoginRequest,
  TokenResponse,
  AuthUser,
  UserCreate,
  UserUpdate,
  InterfaceInfo,
  ConnectionInfo,
  ARPEntry,
  TrafficData,
  FirewallRule,
  LogEntry,
  WazuhAgent,
  WazuhAlert,
  IPLabel,
  IPGroup,
  ReportDraft,
  ReportSource,
  PreparedReport,
  PreparedReportSource,
  PreparedMitreReport,
  ActionLogEntry,
  VlanInfo,
  VlanTrafficData,
  // New types
  CriticalAlert,
  AlertTimelinePoint,
  TopAgent,
  AgentsSummary,
  MitreSummaryItem,
  WazuhHealthResponse,
  SystemHealthMikrotik,
  AddressListEntry,
  NatRule,
  RouteEntry,
  IPAddress,
  BridgePort,
  QueueEntry,
  SecurityBlockIPRequest,
  QuarantineRequest,
  GeoBlockRequest,
  NetworkSearchResult,
  CLIResponse,
  // GLPI types
  GlpiAsset,
  GlpiAssetCreate,
  GlpiAssetUpdate,
  GlpiAssetStats,
  GlpiHealthReport,
  GlpiNetworkContext,
  GlpiLocation,
  GlpiTicket,
  GlpiTicketCreate,
  GlpiTicketKanban,
  GlpiUser,
  GlpiUserCreate,
  GlpiUserUpdate,
  GlpiAssignmentRequest,
  GlpiQuarantineRequest,
  GlpiAvailability,
  GlpiAssetFullDetail,
  // GeoIP
  GeoIPResult,
  GeoIPDBStatus,
  TopCountriesResponse,
  GeoBlockSuggestion,
  // Suricata
  SuricataAlert,
  NetworkFlow,
  DnsQuery,
  HttpTransaction,
  TlsHandshake,
  SuricataRule,
  SuricataRuleset,
  EngineStats,
  EngineStatPoint,
  AlertTimelinePoint as SuricataAlertTimelinePoint,
  TopSignature,
  CategoryDistribution,
  FlowsStats,
  WazuhCorrelation,
  AutoResponseConfig,
  AutoResponseHistoryEntry,
  AutoResponseTriggerResult,
  SuricataIpContext,
  // Telegram
  TelegramStatus,
  TelegramReportConfig,
  TelegramReportConfigCreate,
  TelegramMessageLog,
  TelegramSendResult,
  AuditHistoryResponse,
  // Report types (new)
    SavedReport,
    SavedReportPagination,
    ReportSchedule,
    ReportTemplate,
    // Wazuh extended (pagination, vulnerabilities, mitre, agent detail)
    WazuhAlertsFilters,
    WazuhAlertsPagination,
    WazuhAgentsFilters,
    WazuhAgentsPagination,
    WazuhAgentDetail,
    WazuhSyscheckEvent,
    WazuhSyscollectorInfo,
    WazuhVulnerabilitiesFilters,
    WazuhVulnerabilitiesPagination,
    ActiveCveFilters,
    ActiveCveInventory,
    CveInvestigation,
    WazuhMitreMatrix,
    WazuhStatsSummary,
  WazuhNodeResources,
  AgentVulnRanking,
  // Daily Digest
  DigestResponse,
  DigestHistoryItem,
  DigestAgentInfo,
  CisaKevStatus,
  AgentCategory,
  DiagnosisRun,
  DiagnosisRunHistoryItem,
  DiagnosisFinding, FindingEvent, FollowUpStatus, FindingVerification, RestartCheck,
  MitreReportRun,
  MitreReportHistoryItem,
  GroqUsageStatus,
  } from '../types';
import { groupMitreTactics, tacticForRow } from './mitre';
import { beginRequest, endRequest } from './requestActivity';

export const api = axios.create({
  baseURL: '/api',
  headers: { 'Content-Type': 'application/json' },
  timeout: 30000,
});

const activeRequests = new WeakSet<object>();

function finishRequest(config: object | undefined) {
  if (config && activeRequests.has(config)) {
    activeRequests.delete(config);
    endRequest();
  }
}

export const networkActivityApi = {
  participants: (params: { ip?: string; offset?: number; limit?: number }) =>
    api.get<APIResponse<ActivityPage<ActivityParticipant>>>('/network-activity/participants', { params }).then(r => r.data),
  accesses: (params: { direction: ActivityDirection; ip?: string; offset?: number; limit?: number }) =>
    api.get<APIResponse<ActivityPage<ActivityAccess>>>('/network-activity/accesses', { params }).then(r => r.data),
  reverseDns: (ip: string) =>
    api.get<APIResponse<{ ip: string; name: string | null; note: string }>>('/network-activity/reverse-dns', { params: { ip } }).then(r => r.data),
};

// ── JWT Interceptors ──────────────────────────────────────────────────────────

// Inject Authorization header automatically on every request
api.interceptors.request.use((config) => {
  const token = localStorage.getItem('netshield_token');
  if (token) {
    config.headers.Authorization = `Bearer ${token}`;
  }
  activeRequests.add(config);
  beginRequest();
  return config;
});

// Handle 401 globally: clear token and redirect to login.
// Also reject business-level failures (HTTP 200 with {success:false}) so
// callers go through React Query's isError path instead of receiving
// `data: null` and crashing on `.map`/`.includes` over null/undefined.
api.interceptors.response.use(
  (response) => {
    finishRequest(response.config);
    const body = response.data as APIResponse<unknown> | undefined;
    if (
      body &&
      typeof body === 'object' &&
      'success' in body &&
      body.success === false
    ) {
      return Promise.reject(
        new Error(body.error || 'Error en la solicitud')
      );
    }
    return response;
  },
  (error) => {
    finishRequest(error.config);
    if (error.response?.status === 401) {
      localStorage.removeItem('netshield_token');
      localStorage.removeItem('netshield_user');
      // Avoid redirect loop if already on /login
      if (window.location.pathname !== '/login') {
        window.location.href = '/login';
      }
    }
    return Promise.reject(error);
  }
);

/* ── MikroTik ─────────────────────────────────────────────────── */

export const mikrotikApi = {
  getInterfaces: () =>
    api.get<APIResponse<InterfaceInfo[]>>('/mikrotik/interfaces').then(r => r.data),

  getConnections: () =>
    api.get<APIResponse<ConnectionInfo[]>>('/mikrotik/connections').then(r => r.data),

  getArp: () =>
    api.get<APIResponse<ARPEntry[]>>('/mikrotik/arp').then(r => r.data),

  searchArp: (params: { ip?: string; mac?: string }) =>
    api.get<APIResponse<ARPEntry[]>>('/mikrotik/arp/search', { params }).then(r => r.data),

  getTraffic: () =>
    api.get<APIResponse<TrafficData[]>>('/mikrotik/traffic').then(r => r.data),

  getAllInterfaceTraffic: () =>
    api.get<APIResponse<TrafficData[]>>('/mikrotik/interfaces/traffic/all').then(r => r.data),

  getFirewallRules: () =>
    api.get<APIResponse<FirewallRule[]>>('/mikrotik/firewall/rules').then(r => r.data),

  blockIP: (ip: string, comment: string, duration?: number) =>
    api.post<APIResponse>('/mikrotik/firewall/block', { ip, comment, duration }).then(r => r.data),

  unblockIP: (ip: string) =>
    api.delete<APIResponse>('/mikrotik/firewall/block', { data: { ip } }).then(r => r.data),

  getLogs: (limit = 50) =>
    api.get<APIResponse<LogEntry[]>>('/mikrotik/logs', { params: { limit } }).then(r => r.data),

  getHealth: () =>
    api.get<APIResponse<SystemHealthMikrotik>>('/mikrotik/health').then(r => r.data),

  getAddressList: (listName?: string) =>
    api.get<APIResponse<AddressListEntry[]>>('/mikrotik/address-list', {
      params: listName ? { list: listName } : {},
    }).then(r => r.data),

  // ── NAT Rules ───────────────────────────────────────────────
  getNatRules: () =>
    api.get<APIResponse<NatRule[]>>('/mikrotik/nat-rules').then(r => r.data),

  // ── Network Topology ────────────────────────────────────────
  getRoutes: () =>
    api.get<APIResponse<RouteEntry[]>>('/mikrotik/routes').then(r => r.data),

  getIPAddresses: () =>
    api.get<APIResponse<IPAddress[]>>('/mikrotik/addresses').then(r => r.data),

  getBridgePorts: () =>
    api.get<APIResponse<BridgePort[]>>('/mikrotik/bridge-ports').then(r => r.data),

  // ── QoS / Simple Queues ─────────────────────────────────────
  getQueues: () =>
    api.get<APIResponse<QueueEntry[]>>('/mikrotik/queues').then(r => r.data),
};

/* ── Wazuh ────────────────────────────────────────────────────── */

export const wazuhApi = {
  getAgents: () =>
    api.get<APIResponse<WazuhAgent[]>>('/wazuh/agents').then(r => r.data),

  /** CPU / RAM / heap del nodo del Indexer. */
  getResources: () =>
    api.get<APIResponse<WazuhNodeResources>>('/wazuh/resources').then(r => r.data),

  /** Agentes activos ordenados por cantidad de vulnerabilidades. */
  getAgentsByVulnerabilities: (limit = 8) =>
    api.get<APIResponse<AgentVulnRanking[]>>('/wazuh/agents/by-vulnerabilities', {
      params: { limit },
    }).then(r => r.data),

  getAlerts: (limit = 50, levelMin?: number, offset = 0, timeFrom?: string) =>
    api.get<APIResponse<WazuhAlert[]>>('/wazuh/alerts', {
      params: { limit, level_min: levelMin, offset, time_from: timeFrom },
    }).then(r => r.data),

  getAlertsByAgent: (agentId: string, limit = 50, offset = 0) =>
    api.get<APIResponse<WazuhAlert[]>>(`/wazuh/alerts/agent/${agentId}`, {
      params: { limit, offset },
    }).then(r => r.data),

  getCriticalAlerts: (limit = 50, offset = 0) =>
    api.get<APIResponse<CriticalAlert[]>>('/wazuh/alerts/critical', {
      params: { limit, offset },
    }).then(r => r.data),

  getAlertsTimeline: (levelMin = 5) =>
    api.get<APIResponse<AlertTimelinePoint[]>>('/wazuh/alerts/timeline', {
      params: { level_min: levelMin },
    }).then(r => r.data),

  getLastCritical: () =>
    api.get<APIResponse<CriticalAlert | null>>('/wazuh/alerts/last-critical').then(r => r.data),

  getTopAgents: (limit = 10) =>
    api.get<APIResponse<TopAgent[]>>('/wazuh/agents/top', { params: { limit } }).then(r => r.data),

  getAgentsSummary: () =>
    api.get<APIResponse<AgentsSummary>>('/wazuh/agents/summary').then(r => r.data),

  getMitreSummary: () =>
    api.get<APIResponse<MitreSummaryItem[]>>('/wazuh/mitre/summary').then(r => r.data),

  getHealth: () =>
    api.get<APIResponse<WazuhHealthResponse>>('/wazuh/health').then(r => r.data),

  sendActiveResponse: (agentId: string, command: string, args: string[] = []) =>
      api.post<APIResponse>('/wazuh/active-response', {
        agent_id: agentId,
        command,
        args,
      }).then(r => r.data),
  };

  /**
   * wazuhApiExtended — Extended Wazuh API client.
   *
   * Some of these endpoints do NOT exist in the backend yet (e.g. /agents/{id},
   * /vulnerability, /mitre/matrix). When that's the case, each method catches
   * the network/server error and returns a not_available response so the UI
   * can render a graceful "Pendiente de integración backend" message instead
   * of crashing.
   *
   * Always prefer the existing wazuhApi for endpoints that are already wired
   * (health, alerts, alerts/critical, alerts/timeline, alerts/last-critical,
   * agents, agents/top, agents/summary, mitre/summary, active-response).
   */
export const wazuhApiExtended = {
  // ── Alerts with pagination + filters ─────────────────────────────
  getAlertsPaginated: async (filters: WazuhAlertsFilters): Promise<APIResponse<WazuhAlertsPagination>> => {
    try {
      // Build params, drop undefined/null to keep URL clean
      const params: Record<string, string | number> = { page: filters.page ?? 1, page_size: filters.page_size ?? 25 };
      if (filters.level_min != null) params.level_min = filters.level_min;
      if (filters.agent_id) params.agent_id = filters.agent_id;
      if (filters.rule_id) params.rule_id = filters.rule_id;
      if (filters.from_date) params.from_date = filters.from_date;
      if (filters.to_date) params.to_date = filters.to_date;
      if (filters.search) params.search = filters.search;

      return await api
        .get<APIResponse<WazuhAlertsPagination>>('/wazuh/alerts/paginated', { params })
        .then(r => r.data);
    } catch {
      return notAvailableResponse<WazuhAlertsPagination>('getAlertsPaginated');
    }
  },

  // ── Agents list with pagination + filters ────────────────────────
  getAgentsPaginated: async (filters: WazuhAgentsFilters): Promise<APIResponse<WazuhAgentsPagination>> => {
      try {
        const params: Record<string, string | number> = { page: filters.page ?? 1, page_size: filters.page_size ?? 50 };
        if (filters.status) params.status = filters.status;
        if (filters.search) params.search = filters.search;

        const resp = await api
          .get<APIResponse<WazuhAgentsPagination | WazuhAgent[]>>('/wazuh/agents', { params });

        // Normalize: backend may return either WazuhAgentsPagination OR a flat WazuhAgent[]
        // (depending on whether the backend honors pagination params).
        const payload = resp.data;
        if (payload?.success && payload.data) {
          if (Array.isArray(payload.data)) {
            // Flat list — paginate client-side and apply filters
            const all = payload.data;
            const filtered = all.filter(a => {
              if (filters.status && a.status !== filters.status) return false;
              if (filters.search) {
                const q = filters.search.toLowerCase();
                if (!a.name.toLowerCase().includes(q) && !a.ip.toLowerCase().includes(q) && !a.id.toLowerCase().includes(q)) return false;
              }
              return true;
            });
            const page = filters.page ?? 1;
            const size = filters.page_size ?? 50;
            return {
              success: true,
              data: {
                items: filtered.slice((page - 1) * size, page * size),
                pagination: {
                  page,
                  page_size: size,
                  total: filtered.length,
                  total_pages: Math.max(1, Math.ceil(filtered.length / size)),
                  has_next: page * size < filtered.length,
                  has_prev: page > 1,
                },
              },
              error: null,
            };
          }
          // Already in paginated form
          return payload as APIResponse<WazuhAgentsPagination>;
        }
        return payload as APIResponse<WazuhAgentsPagination>;
      } catch (e: unknown) {
        const status = (e as { response?: { status?: number } })?.response?.status;
        if (status && status >= 400 && status < 500) {
          try {
            const basic = await wazuhApi.getAgents();
            if (basic.success && basic.data) {
              const all = basic.data;
              const filtered = all.filter(a => {
                if (filters.status && a.status !== filters.status) return false;
                if (filters.search) {
                  const q = filters.search.toLowerCase();
                  if (!a.name.toLowerCase().includes(q) && !a.ip.toLowerCase().includes(q) && !a.id.toLowerCase().includes(q)) return false;
                }
                return true;
              });
              const page = filters.page ?? 1;
              const size = filters.page_size ?? 50;
              return {
                success: true,
                data: {
                  items: filtered.slice((page - 1) * size, page * size),
                  pagination: {
                    page,
                    page_size: size,
                    total: filtered.length,
                    total_pages: Math.max(1, Math.ceil(filtered.length / size)),
                    has_next: page * size < filtered.length,
                    has_prev: page > 1,
                  },
                },
                error: null,
              };
            }
          } catch {
            // ignore
          }
        }
        return notAvailableResponse<WazuhAgentsPagination>('getAgentsPaginated');
      }
    },

  // ── Agent detail (flat agent fields — same shape as the agents list) ──
  getAgentDetail: async (agentId: string): Promise<APIResponse<WazuhAgentDetail>> => {
    try {
      const agentRes = await api.get<APIResponse<WazuhAgentDetail>>(`/wazuh/agents/${encodeURIComponent(agentId)}`);
      const d = agentRes.data;
      if (d && d.success && d.data) {
        return d;
      }
      return notAvailableResponse<WazuhAgentDetail>('getAgentDetail');
    } catch {
      // Endpoint unavailable → fall back to the agents list (same flat shape)
      try {
        const agentsRes = await wazuhApi.getAgents();
        if (agentsRes.success && agentsRes.data) {
          const agent = agentsRes.data.find(a => a.id === agentId);
          if (agent) {
            return { success: true, data: agent as WazuhAgentDetail, error: null };
          }
        }
      } catch {
        // ignore — fallthrough
      }
      return notAvailableResponse<WazuhAgentDetail>('getAgentDetail');
    }
  },

  getAgentSyscheck: async (agentId: string): Promise<APIResponse<WazuhSyscheckEvent[]>> => {
    try {
      const res = await api.get<APIResponse<WazuhSyscheckEvent[]>>(`/wazuh/agents/${encodeURIComponent(agentId)}/syscheck`);
      const d = res.data;
      if (d && d.success && Array.isArray(d.data)) {
        return d;
      }
      return notAvailableResponse<WazuhSyscheckEvent[]>('getAgentSyscheck');
    } catch {
      return notAvailableResponse<WazuhSyscheckEvent[]>('getAgentSyscheck');
    }
  },

  getAgentSyscollector: async (agentId: string): Promise<APIResponse<WazuhSyscollectorInfo>> => {
    try {
      const res = await api.get<APIResponse<WazuhSyscollectorInfo>>(`/wazuh/agents/${encodeURIComponent(agentId)}/syscollector`);
      const d = res.data;
      if (d && d.success && d.data) {
        return d;
      }
      return notAvailableResponse<WazuhSyscollectorInfo>('getAgentSyscollector');
    } catch {
      return notAvailableResponse<WazuhSyscollectorInfo>('getAgentSyscollector');
    }
  },

  // ── Vulnerabilities ──────────────────────────────────────────────
  getVulnerabilities: async (filters: WazuhVulnerabilitiesFilters): Promise<APIResponse<WazuhVulnerabilitiesPagination>> => {
    try {
      const params: Record<string, string | number> = { page: filters.page ?? 1, page_size: filters.page_size ?? 25 };
      if (filters.severity) params.severity = filters.severity;
      if (filters.agent_id) params.agent_id = filters.agent_id;
      if (filters.search) params.search = filters.search;

      return await api
        .get<APIResponse<WazuhVulnerabilitiesPagination>>('/wazuh/vulnerabilities', { params })
        .then(r => r.data);
    } catch {
      return notAvailableResponse<WazuhVulnerabilitiesPagination>('getVulnerabilities');
    }
  },

  investigateCve: async (cveId: string, signal: AbortSignal) => {
    const res = await api.get<APIResponse<CveInvestigation>>(
      `/wazuh/vulnerabilities/investigate/${encodeURIComponent(cveId)}`, { signal, timeout: 100_000 },
    );
    if (!res.data.data) throw new Error('No se pudo consultar la CVE.');
    return res.data.data;
  },

  getActiveCveInventory: async (filters: ActiveCveFilters): Promise<APIResponse<ActiveCveInventory>> => {
    try {
      const params: Record<string, string | number | boolean> = {
        page: filters.page,
        page_size: filters.page_size,
      };
      if (filters.severity) params.severity = filters.severity;
      if (filters.agent_id) params.agent_id = filters.agent_id;
      if (filters.search) params.search = filters.search;
      if (filters.kev_only) params.kev_only = true;
      if (filters.include_usage === false) params.include_usage = false;
      return (await api.get<APIResponse<ActiveCveInventory>>('/wazuh/vulnerabilities/active', { params })).data;
    } catch (error) {
      if (error instanceof Error && !axios.isAxiosError(error)) {
        return { success: false, data: null, error: error.message };
      }
      return notAvailableResponse<ActiveCveInventory>('getActiveCveInventory');
    }
  },

  /** Exporta las vulnerabilidades filtradas como CSV (blob). */
  exportVulnerabilities: async (filters: ActiveCveFilters): Promise<Blob> => {
    const params: Record<string, string> = {};
    if (filters.severity) params.severity = filters.severity;
    if (filters.agent_id) params.agent_id = filters.agent_id;
    if (filters.search) params.search = filters.search;

    if (filters.kev_only) params.kev_only = 'true';
    const res = await api.get('/wazuh/vulnerabilities/export', { params, responseType: 'blob' });
    return res.data as Blob;
  },

  // ── MITRE matrix ─────────────────────────────────────────────────
  getMitreMatrix: async (): Promise<APIResponse<WazuhMitreMatrix>> => {
    try {
      // Try the dedicated matrix endpoint first
      return await api
        .get<APIResponse<WazuhMitreMatrix>>('/wazuh/mitre/matrix')
        .then(r => r.data);
    } catch {
      // Fallback: use the existing mitre summary endpoint and shape it into a matrix
      try {
        const summaryRes = await wazuhApi.getMitreSummary();
        if (summaryRes.success && summaryRes.data && summaryRes.data.length > 0) {
          // Group techniques by inferred tactic prefix (T1xxx → Initial Access, etc.)
          const tacticMap = new Map<string, { name: string; techniques: typeof summaryRes.data }>();
          for (const tech of summaryRes.data) {
            const tac = tacticForRow(tech);
            if (!tacticMap.has(tac.id)) tacticMap.set(tac.id, { name: tac.name, techniques: [] });
            tacticMap.get(tac.id)!.techniques.push(tech);
          }
          const tactics = Array.from(tacticMap.entries()).map(([id, v]) => ({
            tactic_id: id,
            tactic_name: v.name,
            techniques: v.techniques,
            total_count: v.techniques.reduce((s, t) => s + t.count, 0),
          }));
          return {
            success: true,
            data: { tactics, generated_at: new Date().toISOString() },
            error: null,
          };
        }
      } catch {
        // ignore
      }
      return notAvailableResponse<WazuhMitreMatrix>('getMitreMatrix');
    }
  },

  // ── Stats summary (aggregated dashboard KPIs) ──────────────────
  getStatsSummary: async (): Promise<APIResponse<WazuhStatsSummary>> => {
    try {
      // Compose from existing endpoints — no dedicated endpoint needed.
      // IMPORTANT: use getAlerts (ALL levels) for the totals, NOT getCriticalAlerts
      // (only level>=12 and capped — that reported a fixed "50").
      const [alertsRes, summaryRes, mitreRes, vulnRes] = await Promise.all([
        wazuhApi.getAlerts(500, undefined, 0, 'now-24h'),
        wazuhApi.getAgentsSummary(),
        wazuhApi.getMitreSummary(),
        wazuhApiExtended.getActiveCveInventory({ page: 1, page_size: 1, include_usage: false }),
      ]);

      const alerts = alertsRes.data ?? [];
      const total24h = alerts.length;
      const critical24h = alerts.filter(a => a.rule_level >= 12).length;
      const high24h = alerts.filter(a => a.rule_level >= 8 && a.rule_level < 12).length;
      const medium24h = alerts.filter(a => a.rule_level >= 5 && a.rule_level < 8).length;
      const low24h = alerts.filter(a => a.rule_level < 5).length;

      // Real tactics (from the Indexer's `tactic` field), no truncation.
      const topTactics = groupMitreTactics(mitreRes.data ?? []);

      const vulnPayload = vulnRes.data;
      return {
        success: true,
        data: {
          total_alerts_24h: total24h,
          total_alerts_7d: total24h,
          critical_alerts_24h: critical24h,
          high_alerts_24h: high24h,
          medium_alerts_24h: medium24h,
          low_alerts_24h: low24h,
          active_agents: summaryRes.data?.active ?? 0,
          total_agents: summaryRes.data?.total ?? 0,
          vulnerabilities_total: vulnRes.success ? (vulnPayload?.pagination?.total ?? null) : null,
          vulnerabilities_critical: vulnPayload?.summary?.critical ?? null,
          top_mitre_tactics: topTactics,
        },
        error: null,
      };
    } catch {
      return notAvailableResponse<WazuhStatsSummary>('getStatsSummary');
    }
  },
};

export const proxiesApi = {
  catalog: () =>
    api.get<APIResponse<ProxySiteCatalog>>('/proxies/catalog').then(r => r.data),
  overview: (minutes: number) =>
    api.get<APIResponse<ProxyOverview>>('/proxies/overview', { params: { minutes } }).then(r => r.data),
  site: (domain: string, minutes: number) =>
    api.get<APIResponse<ProxySiteDetail>>(`/proxies/sites/${encodeURIComponent(domain)}`, { params: { minutes } }).then(r => r.data),
  multiSiteIps: (minutes: number, page: number) =>
    api.get<APIResponse<ProxyMultiSiteResult>>('/proxies/ips/multi-site', { params: { minutes, page } }).then(r => r.data),
};

export const mailApi = {
  overview: (minutes: number, includeLocal: boolean, agent = '') =>
    api.get<APIResponse<MailOverview>>('/mail/overview', {
      params: { minutes, include_local: includeLocal, ...(agent ? { agent } : {}) },
    }).then(r => r.data),
  accountDetail: (account: string, minutes: number, includeLocal: boolean, agent = '') =>
    api.get<APIResponse<MailAccountDetail>>(`/mail/accounts/${encodeURIComponent(account)}`, {
      params: { minutes, include_local: includeLocal, ...(agent ? { agent } : {}) },
    }).then(r => r.data),
  events: (params: {
    minutes: number;
    include_local: boolean;
    account?: string;
    ip?: string;
    rule_id?: string;
    page?: number;
    page_size?: number;
    agent?: string;
  }) =>
    api.get<APIResponse<MailEventsResult>>('/mail/events', { params }).then(r => r.data),
  compromises: (days: number, includeLocal: boolean, agent = '') =>
    api.get<APIResponse<MailCompromisesResult>>('/mail/compromises', {
      params: { days, include_local: includeLocal, ...(agent ? { agent } : {}) },
    }).then(r => r.data),
  smtp: (minutes: number, agent = '') =>
    api.get<APIResponse<MailSmtpResult>>('/mail/smtp', {
      params: { minutes, ...(agent ? { agent } : {}) },
    }).then(r => r.data),
  coverage: (minutes: number, agent = '') =>
    api.get<APIResponse<MailCoverageResult>>('/mail/coverage', {
      params: { minutes, ...(agent ? { agent } : {}) },
    }).then(r => r.data),
  traffic: (minutes: number, agent = '') =>
    api.get<APIResponse<MailTrafficResult>>('/mail/traffic', {
      params: { minutes, ...(agent ? { agent } : {}) },
    }).then(r => r.data),
  apacheCorrelation: (minutes: number, agent = '') =>
    api.get<APIResponse<MailApacheCorrelationResult>>('/mail/apache-correlation', {
      params: { minutes, ...(agent ? { agent } : {}) },
    }).then(r => r.data),
};

/* ── Helpers ────────────────────────────────────────────────────── */

function notAvailableResponse<T>(_endpoint: string): APIResponse<T> {
  void _endpoint;
  return {
    success: false,
    data: null,
    error: 'no_disponible',
  };
}

/**
 * Map a MITRE technique ID (Txxxx) to its parent tactic.
 * This is a best-effort approximation based on the ATT&CK matrix
 * ordering — not exhaustive, but covers the most common prefixes.
 */
/* ── Network ──────────────────────────────────────────────────── */

export const networkApi = {
  createLabel: (ipAddress: string, label: string, description?: string, color?: string) =>
    api.post<APIResponse<IPLabel>>('/network/labels', {
      ip_address: ipAddress, label, description, color,
    }).then(r => r.data),

  getLabels: () =>
    api.get<APIResponse<IPLabel[]>>('/network/labels').then(r => r.data),

  deleteLabel: (labelId: number) =>
    api.delete<APIResponse>(`/network/labels/${labelId}`).then(r => r.data),

  createGroup: (name: string, description?: string, color?: string, criteria?: string) =>
    api.post<APIResponse<IPGroup>>('/network/groups', {
      name, description, color, criteria,
    }).then(r => r.data),

  getGroups: () =>
    api.get<APIResponse<IPGroup[]>>('/network/groups').then(r => r.data),

  addGroupMember: (groupId: number, ipAddress: string, reason = 'manual') =>
    api.post<APIResponse>(`/network/groups/${groupId}/members`, {
      ip_address: ipAddress, reason,
    }).then(r => r.data),

  removeGroupMember: (groupId: number, ipAddress: string) =>
    api.delete<APIResponse>(`/network/groups/${groupId}/members/${ipAddress}`).then(r => r.data),

  deleteGroup: (groupId: number) =>
    api.delete<APIResponse>(`/network/groups/${groupId}`).then(r => r.data),

  search: (query: string) =>
    api.get<APIResponse<NetworkSearchResult>>('/network/search', { params: { query } }).then(r => r.data),
};

/* ── Reports ──────────────────────────────────────────────────── */

export const reportsApi = {
  mitreLatest: () => api.get<APIResponse<MitreReportRun | null>>('/reports/mitre/latest').then(r => r.data),
  mitreById: (id: number) => api.get<APIResponse<MitreReportRun>>(`/reports/mitre/${id}`).then(r => r.data),
  mitreHistory: () => api.get<APIResponse<MitreReportHistoryItem[]>>('/reports/mitre/history').then(r => r.data),
  prepareMitre: ({ periodHours, format }: { periodHours: number; format: 'technical' | 'executive' }) =>
    api.post<APIResponse<PreparedMitreReport>>('/reports/mitre/prepare',
      { period_hours: periodHours, report_format: format }, { timeout: 120000 }).then(r => r.data),

  generateMitre: (preparationId: string) =>
    api.post<APIResponse<{ id: number; status: string }>>('/reports/mitre/generate',
      { preparation_id: preparationId }).then(r => r.data),

  // ── Generation ──────────────────────────────────────
  getSources: () =>
    api.get<APIResponse<ReportSource[]>>('/reports/sources').then(r => r.data),

  getPrepared: (id: string) =>
    api.get<APIResponse<PreparedReport>>(`/reports/prepare/${id}`).then(r => r.data),

  listScheduledPreparations: () =>
    api.get<APIResponse<{ preparation_id: string; schedule_name: string; created_at: string; model: string }[]>>
      ('/reports/prepare/scheduled').then(r => r.data),

  prepare: (params: {
    scope?: PreparedReport['configuration']['scope'];
    prompt: string;
    audience: string;
    attached_documents?: string[];
    data_sources?: string[];
    date_range?: { from_date: string; to_date: string };
  }) =>
    api.post<APIResponse<PreparedReport>>('/reports/prepare', params).then(r => r.data),

  selectRows: (id: string, selectedRows: Record<string, number[]>) =>
    api.put<APIResponse<PreparedReport>>(`/reports/prepare/${id}/selection`,
      { selected_rows: selectedRows }).then(r => r.data),

  generate: (preparationId: string, selectedRows: Record<string, number[]>) =>
    api.post<APIResponse<ReportDraft>>('/reports/generate',
      { preparation_id: preparationId, selected_rows: selectedRows }).then(r => r.data),

  exportPdf: (htmlContent: string, title: string, metadata: Record<string, string> = {}) =>
    api.post('/reports/export-pdf', {
      html_content: htmlContent, title, metadata,
    }, { responseType: 'blob' }).then(r => r.data),

  // ── Templates ─────────────────────────────────────
  getTemplates: () =>
    api.get<APIResponse<ReportTemplate[]>>('/reports/templates').then(r => r.data),

  // ── Saved Reports CRUD ────────────────────────────
  listSaved: (page = 1, pageSize = 20, audience?: string) =>
    api.get<APIResponse<SavedReportPagination>>('/reports/saved', {
      params: { page, page_size: pageSize, ...(audience ? { audience } : {}) },
    }).then(r => r.data),

  getSaved: (id: number) =>
    api.get<APIResponse<SavedReport>>(`/reports/saved/${id}`).then(r => r.data),

  createSaved: (data: { title: string; html_content: string; prompt?: string; audience?: string; model_used?: string; data_sources?: string[]; tokens_used?: number }) =>
    api.post<APIResponse<SavedReport>>('/reports/saved', data).then(r => r.data),

  updateSaved: (id: number, data: { title?: string; html_content?: string }) =>
    api.put<APIResponse<SavedReport>>(`/reports/saved/${id}`, data).then(r => r.data),

  deleteSaved: (id: number) =>
    api.delete<APIResponse<{ deleted: boolean }>>(`/reports/saved/${id}`).then(r => r.data),

  // ── Report Schedules CRUD ─────────────────────────
  listSchedules: () =>
    api.get<APIResponse<ReportSchedule[]>>('/reports/schedules').then(r => r.data),

  createSchedule: (data: Partial<ReportSchedule>) =>
    api.post<APIResponse<ReportSchedule>>('/reports/schedules', data).then(r => r.data),

  updateSchedule: (id: number, data: Partial<ReportSchedule>) =>
    api.put<APIResponse<ReportSchedule>>(`/reports/schedules/${id}`, data).then(r => r.data),

  deleteSchedule: (id: number) =>
    api.delete<APIResponse<{ deleted: boolean }>>(`/reports/schedules/${id}`).then(r => r.data),

  triggerSchedule: (id: number) =>
    api.post<APIResponse<unknown>>(`/reports/schedules/${id}/trigger`).then(r => r.data),

  // ── Legacy ─────────────────────────────────────────
  getHistory: (limit = 20) =>
    api.get<APIResponse<ActionLogEntry[]>>('/reports/history', { params: { limit } }).then(r => r.data),
};

export const reportWidgetApi = {
  source: (id: string) => api.get<APIResponse<PreparedReportSource>>(`/widgets/report-source/${id}`).then(r => r.data),
};

/* ── Actions ──────────────────────────────────────────────────── */

export const actionsApi = {
  getHistory: (limit = 50) =>
    api.get<APIResponse<ActionLogEntry[]>>('/actions/history', { params: { limit } }).then(r => r.data),
};

/* ── Health ────────────────────────────────────────────────────── */

export const healthApi = {
  check: () => api.get<APIResponse>('/health').then(r => r.data),
};

/* ── VLANs ────────────────────────────────────────────────────── */

export const vlansApi = {
  getVlans: () =>
    api.get<APIResponse<VlanInfo[]>>('/mikrotik/vlans/').then(r => r.data),

  getVlanTraffic: (vlanId: number) =>
    api.get<APIResponse<VlanTrafficData>>(`/mikrotik/vlans/${vlanId}/traffic`).then(r => r.data),

  getVlanAlerts: (vlanId: number) =>
    api.get<APIResponse>(`/mikrotik/vlans/${vlanId}/alerts`).then(r => r.data),

  getAllTraffic: () =>
    api.get<APIResponse<VlanTrafficData[]>>('/mikrotik/vlans/traffic/all').then(r => r.data),
};

/* ── Security (Hybrid Endpoints) ─────────────────────────────── */

export const securityApi = {
  blockIP: (req: SecurityBlockIPRequest) =>
    api.post<APIResponse>('/security/block-ip', req).then(r => r.data),

  autoBlock: (req: SecurityBlockIPRequest) =>
    api.post<APIResponse>('/security/auto-block', req).then(r => r.data),

  quarantine: (req: QuarantineRequest) =>
    api.post<APIResponse>('/security/quarantine', req).then(r => r.data),

  geoBlock: (req: GeoBlockRequest) =>
    api.post<APIResponse>('/security/geo-block', req).then(r => r.data),
};

/* ── CLI ──────────────────────────────────────────────────────── */

export const cliApi = {
  executeMikrotik: (command: string) =>
    api.post<APIResponse<CLIResponse>>('/cli/mikrotik', { command }).then(r => r.data),

  executeWazuhAgent: (agent_id: string, action: 'restart' | 'status') =>
    api.post<APIResponse<CLIResponse>>('/cli/wazuh-agent', { agent_id, action }).then(r => r.data),
};


/* ── GLPI — Inventory Management ─────────────────────────────── */

export const glpiApi = {
  /** Check GLPI availability */
  getStatus: () =>
    api.get<APIResponse<GlpiAvailability>>('/glpi/status').then(r => r.data),

  // ── Assets ──────────────────────────────────────────────
  getAssets: (params?: {
    search?: string;
    location_id?: number;
    status?: string;
    limit?: number;
    offset?: number;
  }) =>
    api.get<APIResponse<{ assets: GlpiAsset[]; total: number }>>(
      '/glpi/assets',
      { params }
    ).then(r => r.data),

  getAsset: (id: number, itemtype?: string) =>
    api.get<APIResponse<GlpiAsset>>(
      `/glpi/assets/${id}${itemtype ? `?itemtype=${encodeURIComponent(itemtype)}` : ''}`
    ).then(r => r.data),

  searchAssets: (q: string) =>
    api.get<APIResponse<{ results: GlpiAsset[]; query: string }>>(
      '/glpi/assets/search',
      { params: { q } }
    ).then(r => r.data),

  getAssetStats: () =>
    api.get<APIResponse<GlpiAssetStats>>('/glpi/assets/stats').then(r => r.data),

  getAssetHealth: (itemtypes?: string[]) =>
    api
      .get<APIResponse<GlpiHealthReport>>('/glpi/assets/health', {
        // Sin tipos seleccionados = todos (el backend interpreta igual).
        params: itemtypes && itemtypes.length ? { itemtypes: itemtypes.join(',') } : {},
      })
      .then(r => r.data),

  getAssetsByLocation: (locationId: number) =>
    api.get<APIResponse<{ assets: GlpiAsset[]; location_id: number }>>(
      `/glpi/assets/by-location/${locationId}`
    ).then(r => r.data),

  getAssetNetworkContext: (id: number) =>
    api.get<APIResponse<GlpiNetworkContext>>(`/glpi/assets/${id}/network-context`).then(r => r.data),

  getAssetFullDetail: (id: number, itemtype?: string) =>
    api.get<APIResponse<GlpiAssetFullDetail>>(
      itemtype
        ? `/glpi/assets/${encodeURIComponent(itemtype)}/${id}/full-detail`
        : `/glpi/assets/${id}/full-detail`
    ).then(r => r.data),

  createAsset: (data: GlpiAssetCreate) =>
    api.post<APIResponse>('/glpi/assets', data).then(r => r.data),

  updateAsset: (id: number, data: GlpiAssetUpdate, itemtype?: string) =>
    api.put<APIResponse>(
      `/glpi/assets/${id}${itemtype ? `?itemtype=${encodeURIComponent(itemtype)}` : ''}`, data
    ).then(r => r.data),

  deleteAsset: (id: number, itemtype?: string) =>
    api.delete<APIResponse>(
      `/glpi/assets/${id}${itemtype ? `?itemtype=${encodeURIComponent(itemtype)}` : ''}`
    ).then(r => r.data),

  assignAsset: (assetId: number, data: GlpiAssignmentRequest, itemtype?: string) =>
    api.put<APIResponse>(
      `/glpi/assets/${assetId}/assign${itemtype ? `?itemtype=${encodeURIComponent(itemtype)}` : ''}`, data
    ).then(r => r.data),

  quarantineAsset: (id: number, data: GlpiQuarantineRequest) =>
    api.post<APIResponse>(`/glpi/assets/${id}/quarantine`, data).then(r => r.data),

  unquarantineAsset: (id: number) =>
    api.post<APIResponse>(`/glpi/assets/${id}/unquarantine`, {}).then(r => r.data),

  // ── Tickets ─────────────────────────────────────────────
  getTickets: (params?: { priority?: number; status?: string; limit?: number }) =>
    api.get<APIResponse<{ tickets: GlpiTicket[]; kanban: GlpiTicketKanban }>>(
      '/glpi/tickets',
      { params }
    ).then(r => r.data),

  createTicket: (data: GlpiTicketCreate) =>
    api.post<APIResponse>('/glpi/tickets', data).then(r => r.data),

  updateTicketStatus: (id: number, status: number) =>
    api.put<APIResponse>(`/glpi/tickets/${id}/status`, { status }).then(r => r.data),

  createNetworkMaintenance: (data: {
    interface_name: string;
    error_count: number;
    error_type: string;
    asset_id?: number;
  }) =>
    api.post<APIResponse>('/glpi/tickets/network-maintenance', data).then(r => r.data),

  // ── Users ────────────────────────────────────────────────
  getUsers: (params?: { search?: string; limit?: number }) =>
    api.get<APIResponse<{ users: GlpiUser[] }>>(
      '/glpi/users',
      { params }
    ).then(r => r.data),

  getUserAssets: (userId: number) =>
    api.get<APIResponse<{ user_id: number; assets: GlpiAsset[] }>>(
      `/glpi/users/${userId}/assets`
    ).then(r => r.data),

  getUser: (id: number) =>
    api.get<APIResponse<GlpiUser>>(`/glpi/users/${id}`).then(r => r.data),

  createUser: (data: GlpiUserCreate) =>
    api.post<APIResponse>('/glpi/users', data).then(r => r.data),

  updateUser: (id: number, data: GlpiUserUpdate) =>
    api.put<APIResponse>(`/glpi/users/${id}`, data).then(r => r.data),

  deleteUser: (id: number) =>
    api.delete<APIResponse>(`/glpi/users/${id}`).then(r => r.data),

  // ── Locations ────────────────────────────────────────────
  getLocations: () =>
    api.get<APIResponse<{ locations: GlpiLocation[] }>>('/glpi/locations').then(r => r.data),
};


/* ── GeoIP ─────────────────────────────────────────────── */

export const geoipApi = {
  /** Geolocalize a single IP address */
  lookup: (ip: string) =>
    api.get<APIResponse<GeoIPResult>>(`/geoip/lookup/${encodeURIComponent(ip)}`).then(r => r.data),

  /** Batch geolocalize up to 200 IPs */
  lookupBulk: (ips: string[]) =>
    api.post<APIResponse<GeoIPResult[]>>('/geoip/lookup/bulk', { ips }).then(r => r.data),

  /** Top attacking countries, optionally filtered by source */
  getTopCountries: (params?: { limit?: number; source?: string }) =>
    api.get<APIResponse<TopCountriesResponse>>('/geoip/stats/top-countries', { params }).then(r => r.data),

  /** Top attacking ASNs */
  getTopASNs: (params?: { limit?: number }) =>
    api.get<APIResponse<{ asns: unknown[]; total_ips: number; generated_at: string }>>(
      '/geoip/stats/top-asns', { params }
    ).then(r => r.data),

  /** Automatic geo-block suggestions */
  getSuggestions: () =>
    api.get<APIResponse<GeoBlockSuggestion[]>>('/geoip/suggestions/geo-block').then(r => r.data),

  /** Apply a geo-block suggestion */
  applySuggestion: (id: string, duration: string) =>
    api.post<APIResponse>(`/geoip/suggestions/${encodeURIComponent(id)}/apply`, { duration }).then(r => r.data),

  /** Status of the GeoLite2 DB files and TTLCache */
  getDBStatus: () =>
    api.get<APIResponse<GeoIPDBStatus>>('/geoip/db/status').then(r => r.data),
};

/* ── Suricata ───────────────────────────────────────────────── */

export const suricataApi = {
  // ── Engine ──────────────────────────────────────────────
  getEngineStatus: () =>
    api.get<APIResponse<EngineStats>>('/suricata/engine/status').then(r => r.data),

  getEngineStats: (minutes = 30) =>
    api.get<APIResponse<{ stats: EngineStats; series: EngineStatPoint[] }>>(
      '/suricata/engine/stats', { params: { minutes } }
    ).then(r => r.data),

  getEngineMode: () =>
    api.get<APIResponse<{ mode: string; interface: string; version: string }>>('/suricata/engine/mode').then(r => r.data),

  reloadRules: () =>
    api.post<APIResponse<{ success: boolean; rules_loaded: number; rules_failed: number; reload_time_ms: number }>>(
      '/suricata/engine/reload-rules'
    ).then(r => r.data),

  // ── Alerts ─────────────────────────────────────────────
  getAlerts: (params?: {
    limit?: number; offset?: number;
    src_ip?: string; dst_ip?: string;
    category?: string; severity?: number;
  }) =>
    api.get<APIResponse<{ alerts: SuricataAlert[]; total: number; offset: number }>>(
      '/suricata/alerts', { params }
    ).then(r => r.data),

  getAlertsTimeline: (minutes = 120) =>
    api.get<APIResponse<{ timeline: SuricataAlertTimelinePoint[]; minutes: number }>>(
      '/suricata/alerts/timeline', { params: { minutes } }
    ).then(r => r.data),

  getTopSignatures: (limit = 10) =>
    api.get<APIResponse<{ signatures: TopSignature[] }>>(
      '/suricata/alerts/top-signatures', { params: { limit } }
    ).then(r => r.data),

  getCategories: () =>
    api.get<APIResponse<{ categories: CategoryDistribution[] }>>('/suricata/alerts/categories').then(r => r.data),

  getAlertDetail: (alertId: string) =>
    api.get<APIResponse<SuricataAlert>>(`/suricata/alerts/${encodeURIComponent(alertId)}`).then(r => r.data),

  // ── Flows NSM ───────────────────────────────────────────
  getFlows: (params?: {
    limit?: number; offset?: number;
    src_ip?: string; proto?: string;
    app_proto?: string; has_alert?: boolean;
  }) =>
    api.get<APIResponse<{ flows: NetworkFlow[]; total: number; offset: number }>>(
      '/suricata/flows', { params }
    ).then(r => r.data),

  getFlowsStats: () =>
    api.get<APIResponse<FlowsStats>>('/suricata/flows/stats').then(r => r.data),

  getDnsQueries: (params?: { limit?: number; suspicious_only?: boolean }) =>
    api.get<APIResponse<{ queries: DnsQuery[]; total: number }>>(
      '/suricata/flows/dns', { params }
    ).then(r => r.data),

  getHttpTransactions: (params?: { limit?: number; suspicious_only?: boolean }) =>
    api.get<APIResponse<{ transactions: HttpTransaction[]; total: number }>>(
      '/suricata/flows/http', { params }
    ).then(r => r.data),

  getTlsHandshakes: (params?: { limit?: number; suspicious_only?: boolean }) =>
    api.get<APIResponse<{ handshakes: TlsHandshake[]; total: number }>>(
      '/suricata/flows/tls', { params }
    ).then(r => r.data),

  // ── Rules ──────────────────────────────────────────────
  getRules: (params?: {
    limit?: number; offset?: number;
    enabled?: boolean; ruleset?: string; category?: string;
  }) =>
    api.get<APIResponse<{ rules: SuricataRule[]; total: number; offset: number }>>(
      '/suricata/rules', { params }
    ).then(r => r.data),

  getRulesets: () =>
    api.get<APIResponse<{ rulesets: SuricataRuleset[] }>>('/suricata/rules/rulesets').then(r => r.data),

  getRuleDetail: (sid: number) =>
    api.get<APIResponse<SuricataRule>>(`/suricata/rules/${sid}`).then(r => r.data),

  toggleRule: (sid: number, enabled: boolean) =>
    api.put<APIResponse<{ sid: number; enabled: boolean; message: string }>>(
      `/suricata/rules/${sid}/toggle`, { enabled }
    ).then(r => r.data),

  updateRules: () =>
    api.post<APIResponse<{ success: boolean; message: string; rules_updated: number }>>(
      '/suricata/rules/update'
    ).then(r => r.data),

  // ── Correlation ─────────────────────────────────────────
  getCorrelationWazuh: () =>
    api.get<APIResponse<{ correlations: WazuhCorrelation[]; total: number }>>(
      '/suricata/correlation/wazuh'
    ).then(r => r.data),

  // ── Auto-Response ────────────────────────────────────────
  triggerAutoResponse: (data: {
    ip: string;
    trigger_alert_id: string;
    duration?: string;
    reason?: string;
  }) =>
    api.post<APIResponse<AutoResponseTriggerResult>>('/suricata/autoresponse/trigger', data).then(r => r.data),

  getAutoResponseConfig: () =>
    api.get<APIResponse<{ config: AutoResponseConfig; recent_history: AutoResponseHistoryEntry[] }>>(
      '/suricata/autoresponse/config'
    ).then(r => r.data),

  updateAutoResponseConfig: (data: Partial<AutoResponseConfig & { crowdsec_ban?: boolean; mikrotik_block?: boolean; default_duration?: string }>) =>
    api.put<APIResponse<AutoResponseConfig>>('/suricata/autoresponse/config', data).then(r => r.data),

  // ── IP Context ──────────────────────────────────────────
  /** Alerts + flows for a specific IP — used by IpContextPanel */
  getIpContext: (ip: string) =>
    api.get<APIResponse<SuricataIpContext>>(
      `/suricata/context/ip/${encodeURIComponent(ip)}`
    ).then(r => r.data),
};

// ── Telegram Bot API ──────────────────────────────────────────────────────────

export const telegramApi = {
  // Status
  getStatus: () =>
    api.get<APIResponse<TelegramStatus>>('/reports/telegram/status').then(r => r.data),

  // Test message
  sendTest: () =>
    api.post<APIResponse<TelegramSendResult>>('/reports/telegram/test').then(r => r.data),

  // Report configs CRUD
  getConfigs: () =>
    api.get<APIResponse<TelegramReportConfig[]>>('/reports/telegram/configs').then(r => r.data),

  createConfig: (data: TelegramReportConfigCreate) =>
    api.post<APIResponse<TelegramReportConfig>>('/reports/telegram/configs', data).then(r => r.data),

  updateConfig: (id: number, data: Partial<TelegramReportConfigCreate>) =>
    api.put<APIResponse<TelegramReportConfig>>(`/reports/telegram/configs/${id}`, data).then(r => r.data),

  deleteConfig: (id: number) =>
    api.delete<APIResponse<{ deleted: boolean; id: number }>>(`/reports/telegram/configs/${id}`).then(r => r.data),

  triggerConfig: (id: number) =>
    api.post<APIResponse<{ triggered: boolean; config_id: number }>>(`/reports/telegram/configs/${id}/trigger-now`).then(r => r.data),

  // Manual send
  sendAlert: (data: { title: string; severity: string; source: string; description?: string; ip?: string; agent?: string }) =>
    api.post<APIResponse<TelegramSendResult>>('/reports/telegram/send-alert', data).then(r => r.data),

  sendSummary: (data?: { sources?: string[]; chat_id?: string }) =>
    api.post<APIResponse<TelegramSendResult>>('/reports/telegram/send-summary', data ?? {}).then(r => r.data),

  // Logs
  getLogs: (params?: { limit?: number; direction?: string; message_type?: string }) =>
    api.get<APIResponse<TelegramMessageLog[]>>('/reports/telegram/logs', { params }).then(r => r.data),
};

// ── Views API ────────────────────────────────────────────────────

import type {
  CustomView, CustomViewCreate, CustomViewUpdate,
  WidgetCatalogResponse,
  ThreatLevelData, ActivityHeatmapData, CorrelationTimelineData,
  ConfirmedThreatsData, IncidentLifecycleData, SuricataAssetCorrelationData,
  WorldThreatMapData,
  IpReputation, ReputationCapabilities, AbuseCategory, ReportPayload,
} from '../types';

export const viewsApi = {
  /** Lista todas las vistas personalizadas */
  getAll: () =>
    api.get<APIResponse<CustomView[]>>('/views').then(r => r.data),

  /** Obtiene el detalle de una vista por ID */
  getById: (id: string) =>
    api.get<APIResponse<CustomView>>(`/views/${id}`).then(r => r.data),

  /** Crea una nueva vista personalizada */
  create: (data: CustomViewCreate) =>
    api.post<APIResponse<CustomView>>('/views', data).then(r => r.data),

  /** Actualiza los campos de una vista existente */
  update: (id: string, data: CustomViewUpdate) =>
    api.put<APIResponse<CustomView>>(`/views/${id}`, data).then(r => r.data),

  /** Elimina una vista */
  delete: (id: string) =>
    api.delete<APIResponse<{ deleted: string }>>(`/views/${id}`).then(r => r.data),

  /** Marca una vista como la vista por defecto */
  setDefault: (id: string) =>
    api.put<APIResponse<CustomView>>(`/views/${id}/default`).then(r => r.data),

  /** Retorna el catálogo categorizado de widgets (4 categorías) */
  getWidgetCatalog: () =>
    api.get<APIResponse<WidgetCatalogResponse>>('/views/widgets/catalog').then(r => r.data),
};

/* ── Widgets Aggregation API ──────────────────────────────────── */

export const widgetsApi = {
  /** Score 0-100 de nivel de amenaza global (Wazuh + CrowdSec + Suricata) */
  getThreatLevel: () =>
    api.get<APIResponse<ThreatLevelData>>('/widgets/threat-level').then(r => r.data),

  /** Matrix 7x24 de actividad de alertas [Wazuh] */
  getActivityHeatmap: () =>
    api.get<APIResponse<ActivityHeatmapData>>('/widgets/activity-heatmap').then(r => r.data),

  /** 3 series alineadas en tiempo: Wazuh + Suricata + CrowdSec */
  getCorrelationTimeline: (minutes = 120) =>
    api.get<APIResponse<CorrelationTimelineData>>('/widgets/correlation-timeline', {
      params: { minutes },
    }).then(r => r.data),

  /** IPs detectadas por ≥2 fuentes simultáneamente */
  getConfirmedThreats: () =>
    api.get<APIResponse<ConfirmedThreatsData>>('/widgets/confirmed-threats').then(r => r.data),

  /** Timeline del ciclo de vida de un incidente para una IP */
  getIncidentLifecycle: (ip: string) =>
    api.get<APIResponse<IncidentLifecycleData>>('/widgets/incident-lifecycle', {
      params: { ip },
    }).then(r => r.data),

  /** Alertas Suricata cruzadas con inventario GLPI */
  getSuricataAssetCorrelation: (limit = 20) =>
    api.get<APIResponse<SuricataAssetCorrelationData>>('/widgets/suricata-asset-correlation', {
      params: { limit },
    }).then(r => r.data),

  /** Score de amenaza por país para mapa mundial */
  getWorldThreatMap: () =>
    api.get<APIResponse<WorldThreatMapData>>('/widgets/world-threat-map').then(r => r.data),

};

// ── DHCP API ──────────────────────────────────────────────────────────────────

import type {
  DhcpServer,
  DhcpLease,
  DhcpNetwork,
  DhcpPool,
  DhcpSubnetUsage,
  DhcpRogueAlert,
  DhcpOption,
  DhcpServerCreate,
  DhcpLeaseCreate,
  DhcpLeaseUpdate,
  DhcpNetworkCreate,
  DhcpNetworkUpdate,
  DhcpPoolCreate,
  DhcpRogueAlertCreate,
  DhcpOptionCreate,
  DhcpLeaseGlpiCorrelation,
  DhcpDiscoveryResult,
  DhcpEnrichedAlert,
} from '../types';

export const dhcpApi = {
  // Servers
  getServers: () =>
    api.get<APIResponse<DhcpServer[]>>('/dhcp/servers').then(r => r.data),

  createServer: (data: DhcpServerCreate) =>
    api.post<APIResponse<{ id: string; name: string }>>('/dhcp/servers', data).then(r => r.data),

  toggleServer: (id: string, disabled: boolean) =>
    api.put<APIResponse<{ id: string; disabled: boolean }>>(`/dhcp/servers/${id}/toggle`, { disabled }).then(r => r.data),

  // Leases
  getLeases: (params?: { server?: string; status?: string; search?: string }) =>
    api.get<APIResponse<DhcpLease[]>>('/dhcp/leases', { params }).then(r => r.data),

  createLease: (data: DhcpLeaseCreate) =>
    api.post<APIResponse<{ id: string; address: string }>>('/dhcp/leases', data).then(r => r.data),

  updateLease: (id: string, data: DhcpLeaseUpdate) =>
    api.put<APIResponse<{ id: string; action: string }>>(`/dhcp/leases/${id}`, data).then(r => r.data),

  deleteLease: (id: string) =>
    api.delete<APIResponse<{ id: string; action: string }>>(`/dhcp/leases/${id}`).then(r => r.data),

  makeLeaseStatic: (id: string) =>
    api.post<APIResponse<{ id: string; action: string }>>(`/dhcp/leases/${id}/make-static`).then(r => r.data),

  setLeaseBlock: (id: string, block: boolean) =>
    api.put<APIResponse<{ id: string; blocked: boolean }>>(`/dhcp/leases/${id}/block`, { block }).then(r => r.data),

  // Networks
  getNetworks: () =>
    api.get<APIResponse<DhcpNetwork[]>>('/dhcp/networks').then(r => r.data),

  createNetwork: (data: DhcpNetworkCreate) =>
    api.post<APIResponse<{ id: string; address: string }>>('/dhcp/networks', data).then(r => r.data),

  updateNetwork: (id: string, data: DhcpNetworkUpdate) =>
    api.put<APIResponse<{ id: string; action: string }>>(`/dhcp/networks/${id}`, data).then(r => r.data),

  // Pools
  getPools: () =>
    api.get<APIResponse<DhcpPool[]>>('/dhcp/pools').then(r => r.data),

  getSubnetUsage: () =>
    api.get<APIResponse<DhcpSubnetUsage[]>>('/dhcp/pools/usage').then(r => r.data),

  createPool: (data: DhcpPoolCreate) =>
    api.post<APIResponse<{ id: string; name: string }>>('/dhcp/pools', data).then(r => r.data),

  updatePool: (id: string, data: Partial<DhcpPoolCreate>) =>
    api.put<APIResponse<{ id: string; action: string }>>(`/dhcp/pools/${id}`, data).then(r => r.data),

  // Rogue Alerts
  getRogueAlerts: () =>
    api.get<APIResponse<DhcpRogueAlert[]>>('/dhcp/alerts').then(r => r.data),

  createRogueAlert: (data: DhcpRogueAlertCreate) =>
    api.post<APIResponse<{ id: string; interface: string }>>('/dhcp/alerts', data).then(r => r.data),

  // Options
  getOptions: () =>
    api.get<APIResponse<DhcpOption[]>>('/dhcp/options').then(r => r.data),

  createOption: (data: DhcpOptionCreate) =>
    api.post<APIResponse<{ id: string; name: string }>>('/dhcp/options', data).then(r => r.data),

  // ── Fase 2: Cross-service ─────────────────────────────────────────────────

  /** S1: DHCP leases enriched with GLPI inventory match */
  getGlpiCorrelation: () =>
    api.get<APIResponse<DhcpLeaseGlpiCorrelation[]>>('/dhcp/correlation/glpi').then(r => r.data),

  /** S2: Device discovery — registered vs unregistered vs stale */
  getDiscovery: () =>
    api.get<APIResponse<DhcpDiscoveryResult>>('/dhcp/discovery').then(r => r.data),

  /** S3: Wazuh alerts enriched with DHCP context */
  getWazuhEnriched: (params?: { limit?: number; level_min?: number }) =>
    api.get<APIResponse<DhcpEnrichedAlert[]>>('/dhcp/wazuh/enriched', { params }).then(r => r.data),

  /** S4: Block rogue DHCP via firewall */
  blockRogueDhcp: (alertId: string) =>
    api.post<APIResponse<{ blocked: boolean; interface: string; rule_comment: string }>>(
      `/dhcp/alerts/${alertId}/block-rogue`
    ).then(r => r.data),

  /** S5: Create GLPI ticket for unregistered device */
  createDiscoveryTicket: (ip: string) =>
    api.post<APIResponse<{ id: number; title: string }>>(
      '/dhcp/discovery/create-ticket', null, { params: { ip } }
    ).then(r => r.data),
};

/* ── Auth ─────────────────────────────────────────────────── */

export const authApi = {
  login: (data: LoginRequest) =>
    api.post<TokenResponse>('/auth/login', data).then(r => r.data),

  me: () =>
    api.get<APIResponse<AuthUser>>('/auth/me').then(r => r.data),

  logout: () =>
    api.post<APIResponse>('/auth/logout').then(r => r.data),

  getUsers: () =>
    api.get<APIResponse<AuthUser[]>>('/auth/users').then(r => r.data),

  createUser: (data: UserCreate) =>
    api.post<APIResponse<AuthUser>>('/auth/users', data).then(r => r.data),

  updateUser: (id: number, data: UserUpdate) =>
    api.put<APIResponse<AuthUser>>(`/auth/users/${id}`, data).then(r => r.data),

  deleteUser: (id: number) =>
    api.delete<APIResponse>(`/auth/users/${id}`).then(r => r.data),
};

/* ── Audit / Action History ───────────────────────────────────────────── */

export const auditApi = {
  /** Get paginated action history with server-side filters */
  getHistory: (params?: {
    page?: number;
    page_size?: number;
    action_type?: string;
    severity?: string;
    performed_by?: string;
    search?: string;
    date_from?: string;
    date_to?: string;
    target_ip?: string;
  }) =>
    api
      .get<APIResponse<AuditHistoryResponse>>('/actions/history', { params })
      .then(r => r.data),

  /** Get audit configuration (min severity, disabled actions) */
  getConfig: () =>
    api
      .get<APIResponse<{ min_severity: string; disabled_actions: string[] }>>('/audit/config')
      .then(r => r.data),
};


/* ── Lista de bloqueo ───────────────────────────────────────── */
// Revisión humana + push MANUAL al MikroTik (única escritura permitida).

export const blocklistApi = {
  list: () =>
    api.get<APIResponse<BlocklistData>>('/blocklist').then(r => r.data),

  add: (ip: string, comment = '', duration = '') =>
    api.post<APIResponse<unknown>>('/blocklist', { ip, comment, duration }).then(r => r.data),

  remove: (ip: string) =>
    api.delete<APIResponse<unknown>>(`/blocklist/${encodeURIComponent(ip)}`).then(r => r.data),

  update: (ip: string, patch: { enabled?: boolean; duration?: string; comment?: string }) =>
    api.patch<APIResponse<unknown>>(`/blocklist/${encodeURIComponent(ip)}`, patch).then(r => r.data),

  toggle: (ip: string, enabled: boolean) =>
    api.patch<APIResponse<unknown>>(`/blocklist/${encodeURIComponent(ip)}`, { enabled }).then(r => r.data),

  push: () =>
    api.post<APIResponse<BlocklistPushResult>>('/blocklist/push').then(r => r.data),

  saveSettings: (settings: Partial<BlocklistSettings>) =>
    api.put<APIResponse<BlocklistSettings>>('/blocklist/settings', settings).then(r => r.data),
};


/* ── Reputación IP ────────────────────────────────────────────── */

export const reputationApi = {
  capabilities: () =>
    api.get<APIResponse<ReputationCapabilities>>('/reputation/capabilities').then(r => r.data),

  lookup: (ip: string, refresh = false) =>
    api
      .get<APIResponse<IpReputation>>(
        `/reputation/${encodeURIComponent(ip)}${refresh ? '?refresh=true' : ''}`,
      )
      .then(r => r.data),

  categories: () =>
    api.get<APIResponse<AbuseCategory[]>>('/reputation/categories').then(r => r.data),

  report: (ip: string, payload: ReportPayload) =>
    api
      .post<APIResponse<unknown>>(`/reputation/${encodeURIComponent(ip)}/report`, payload)
      .then(r => r.data),
};


/* ── Daily Security Digest ─────────────────────────────────────── */

export const digestApi = {
  /** Get the most recent digest from SQLite. Fast — no Wazuh/AI calls. */
  getLatest: () =>
    api.get<APIResponse<DigestResponse | null>>('/digest/latest').then(r => r.data),

  /** Paginated list of past digests (date, risk, key metrics). */
  getHistory: (limit = 30) =>
    api
      .get<APIResponse<DigestHistoryItem[]>>('/digest/history', { params: { limit } })
      .then(r => r.data),

  /** Get digest for a specific date (YYYY-MM-DD). */
  getByDate: (date: string) =>
    api.get<APIResponse<DigestResponse>>(`/digest/${date}`).then(r => r.data),

  /**
   * Trigger full digest generation (Wazuh data + CISA KEV + Groq/mock).
   * Returns cached version if today's digest already exists and force=false.
   */
  generate: (force = false, includeAi = false) =>
    api
      .post<APIResponse<DigestResponse>>('/digest/generate', { force, include_ai: includeAi }, { timeout: 180_000 })
      .then(r => r.data),

  /** Live delta metrics — no AI, no DB write, real-time Wazuh comparison. */
  getDelta: () =>
    api.get<APIResponse<Partial<DigestResponse>>>('/digest/delta').then(r => r.data),

  /** Agent list with current categories and override status. */
  getAgents: () =>
    api.get<APIResponse<DigestAgentInfo[]>>('/digest/agents').then(r => r.data),

  /** CISA KEV catalog status (loaded, count, last updated). */
  getCisaKev: () =>
    api.get<APIResponse<CisaKevStatus>>('/digest/cisa-kev').then(r => r.data),

  /** Manually override the category of an agent (persisted in SQLite). */
  updateAgentCategory: (agentId: string, category: AgentCategory) =>
    api
      .put<APIResponse<{ agent_id: string; category: string }>>(
        `/digest/agents/${agentId}/category`,
        { category },
      )
      .then(r => r.data),
};

export const aiDiagnosisApi = {
  latest: () => api.get<APIResponse<DiagnosisRun | null>>('/ai-diagnosis/runs/latest').then(r => r.data),
  byId: (id: number) => api.get<APIResponse<DiagnosisRun>>(`/ai-diagnosis/runs/${id}`).then(r => r.data),
  history: () => api.get<APIResponse<DiagnosisRunHistoryItem[]>>('/ai-diagnosis/runs/history').then(r => r.data),
  start: (agentId: string | null) => api.post<APIResponse<{ id: number; status: string }>>(
    '/ai-diagnosis/runs', { agent_id: agentId }).then(r => r.data),
  findings: (runId: number, agentId: string) => api.get<APIResponse<DiagnosisFinding[]>>(
    `/ai-diagnosis/runs/${runId}/agents/${encodeURIComponent(agentId)}/findings`).then(r => r.data.data ?? []),
  findingHistory: (id: number) => api.get<APIResponse<FindingEvent[]>>(
    `/ai-diagnosis/findings/${id}/history`).then(r => r.data.data ?? []),
  verifications: (id: number) => api.get<APIResponse<FindingVerification[]>>(
    `/ai-diagnosis/findings/${id}/verifications`).then(r => r.data.data ?? []),
  verify: (id: number, restart: RestartCheck) => api.post<APIResponse<FindingVerification>>(
    `/ai-diagnosis/findings/${id}/verify`, { restart }, { timeout: 90_000 }).then(r => r.data.data!),
  trackPort: (runId: number, agentId: string, index: number) => api.post(
    `/ai-diagnosis/runs/${runId}/agents/${encodeURIComponent(agentId)}/ports/${index}/track`),
  followUp: (id: number, follow_up: FollowUpStatus, intervention_at: string | null) =>
    api.patch(`/ai-diagnosis/findings/${id}`, { follow_up, intervention_at }),
  usage: () => api.get<APIResponse<GroqUsageStatus>>('/ai-diagnosis/groq-usage').then(r => r.data),
};

