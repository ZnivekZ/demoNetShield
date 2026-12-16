import { createRoot } from 'react-dom/client';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { api } from './services/api';
import FibotPage from './components/fibot/FibotPage';
import './index.css';

// Standalone design preview. Every Fibot request stays in this tab.
const rows = [
  { rule: 'T1059.001 · PowerShell', cantidad: 42 },
  { rule: 'T1078 · Valid Accounts', cantidad: 31 },
  { rule: 'T1053 · Scheduled Task/Job', cantidad: 22 },
  { rule: 'T1046 · Network Service Scanning', cantidad: 18 },
];
const hours = [6, 9, 7, 12, 10, 18, 26, 22, 32, 21, 39, 27].map((cantidad, index) => ({
  hour: `2026-11-25T${String(index + 7).padStart(2, '0')}:00:00Z`, cantidad,
}));
const query = (group: string) => ({
  size: 3,
  track_total_hits: true,
  query: { bool: { filter: [
    { terms: { 'agent.id': ['001', '002'] } },
    { range: { timestamp: { gte: '2026-11-24T18:00:00Z', lt: '2026-11-25T18:00:00Z' } } },
  ] } },
  aggs: { groups: group === 'rule'
    ? { terms: { field: 'rule.mitre.id', size: 10 } }
    : { date_histogram: { field: 'timestamp', calendar_interval: 'hour' } } },
});
const result = (group: 'rule' | 'hour', queryId: string) => ({
  source: 'alerts', group, query_id: queryId,
  query: { source: 'alerts', group, period: '24h' },
  total_documents: 142, rows: group === 'rule' ? rows : hours,
  evidence: [{ 'rule.id': '92156', 'rule.mitre.id': 'T1059.001', 'agent.name': 'wazuh-agent-01' }],
  affected_agents: 2,
  window: { timestamp: { gte: '2026-11-24T18:00:00Z', lt: '2026-11-25T18:00:00Z' } },
});
const turn = {
  id: 7, request_id: 'demo-7', created: '2026-11-25T18:00:00Z',
  prompt: 'Mostrame las alertas MITRE más frecuentes de las últimas 24 horas',
  agents: ['001', '002'], status: 'done', rating: null,
  answer: 'Encontré 142 alertas. PowerShell concentra la mayor cantidad de eventos; debajo aparecen cuentas válidas y tareas programadas.',
  results: [result('rule', 'demo-rule'), result('hour', 'demo-hour')],
};
const steps = ['rule', 'hour'].flatMap((group, index) => {
  const body = query(group);
  const queryId = index === 0 ? 'demo-rule' : 'demo-hour';
  return [
    { at: '2026-11-25T18:00:01Z', label: 'Consulta a Wazuh', data: {
      query_id: queryId, index: 'wazuh-alerts-*', body,
      params: { allow_no_indices: false, allow_partial_search_results: false },
      devtools: `POST /wazuh-alerts-*/_search?allow_no_indices=false&allow_partial_search_results=false\n${JSON.stringify(body, null, 2)}`,
    } },
    { at: '2026-11-25T18:00:02Z', label: 'Respuesta de Wazuh', data: {
      query_id: queryId, total: { value: 142, relation: 'eq' }, took_ms: index === 0 ? 84 : 91,
      shards: { total: 2, successful: 2, failed: 0 },
      muestra: [{ 'rule.id': '92156', 'rule.mitre.id': 'T1059.001', 'agent.name': 'wazuh-agent-01' }],
      agregaciones: { groups: { buckets: rows.map(row => ({ key: row.rule, doc_count: row.cantidad })) } },
    } },
  ];
});
const chats = [{ id: 1, title: 'Alertas MITRE · últimas 24 horas' }];

const turnsList = [turn];
let nextTurnId = 8;

api.defaults.adapter = async config => {
  const path = config.url ?? '';
  const method = config.method?.toLowerCase() ?? 'get';
  let data: unknown;
  if (path === '/wazuh/agents') data = { data: [
    { id: '001', name: 'wazuh-agent-01' }, { id: '002', name: 'wazuh-agent-02' },
  ] };
  else if (path === '/fibot/quota') data = {
    configured: true, groq_configured: true, auto_model: true, turn_budget: 18000,
    model: 'openai/gpt-oss-120b',
    models: [
      { model: 'openai/gpt-oss-20b', limit_24h_configured: 200000, used_24h_local: 32000, remaining_24h_estimated: 168000,
        provider: { at: '2026-11-25T18:00:00Z', limit_requests: 1000, remaining_requests: 920, limit_tokens: 8000, remaining_tokens: 7200 } },
      { model: 'openai/gpt-oss-120b', limit_24h_configured: 200000, used_24h_local: 76000, remaining_24h_estimated: 124000,
        provider: { at: '2026-11-25T18:00:00Z', limit_requests: 1000, remaining_requests: 640, limit_tokens: 8000, remaining_tokens: 5800 } },
    ],
    cloudflare: {
      configured: true, limit: 9000, free_allocation_neurons: 10000, chat_reserve_neurons: 3000,
      reserved_neurons: 1260, budgeted_neurons: 1260, calculated_neurons: 1210, pending_neurons: 0, unknown_neurons: 0,
      remaining_estimated: 7740, resets_at_utc: '2026-11-26T00:00:00Z',
      by_model: {
        '@cf/openai/gpt-oss-20b': { budgeted_neurons: 310, calculated_neurons: 290 },
        '@cf/openai/gpt-oss-120b': { budgeted_neurons: 950, calculated_neurons: 920 },
      },
    },
  };
  else if (path === '/fibot/chats' && method === 'get') data = chats;
  else if (path === '/fibot/views' && method === 'get') data = [];
  else if (path === '/fibot/chats/1' && method === 'get') data = turnsList.map(item => ({ ...item }));
  else if (path.endsWith('/context')) data = { included: 1, trimmed: false, estimate: 800 };
  else if (path.endsWith('/trace')) data = steps;
  else if (path.endsWith('/coverage')) data = [
    { agente: 'wazuh-agent-01', cantidad: 94 }, { agente: 'wazuh-agent-02', cantidad: 48 },
  ];
  else if (path.includes('/evidence/')) data = { rows: [{ agente: 'wazuh-agent-01', regla: 'T1059.001', nivel: 10 }] };
  else if (path.endsWith('/rating') && method === 'put') {
    turn.rating = JSON.parse(String(config.data)).rating;
    data = { rating: turn.rating };
  } else if (method === 'post' && path.endsWith('/turns')) {
    const body = JSON.parse(String(config.data || '{}'));
    const created = {
      id: nextTurnId++, request_id: body.request_id || 'demo-running', created: new Date().toISOString(),
      prompt: body.prompt || '', agents: body.agents || [], status: 'running', rating: null, answer: '', results: [],
    };
    turnsList.push(created as typeof turn);
    data = { id: created.id };
  } else if (method === 'post' && path.endsWith('/cancel')) {
    const targetId = Number(path.split('/').at(-2));
    const item = turnsList.find(t => t.id === targetId);
    if (item && item.status === 'running') {
      item.status = 'cancelled';
      item.answer = 'Respuesta cancelada por el usuario.';
    }
    data = item ? { id: item.id, status: item.status, answer: item.answer } : { id: targetId, status: 'cancelled', answer: 'Respuesta cancelada por el usuario.' };
  } else data = [];
  return { data, status: 200, statusText: 'OK', headers: {}, config };
};

document.documentElement.dataset.theme = 'dark';
document.body.style.background = '#020617';
document.body.style.padding = '18px';
createRoot(document.getElementById('root')!).render(
  <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
    <div style={{ maxWidth: 1600, margin: '0 auto' }}>
      <div style={{ color: '#94a3b8', fontSize: 12, marginBottom: 12, display: 'flex', gap: 10, alignItems: 'center' }}>
        <strong style={{ color: '#f1f5f9' }}>Fibot · vista de demostración</strong>
        <span>Datos de ejemplo · sin conexión a Wazuh</span>
      </div>
      <FibotPage initialChat={1} />
    </div>
  </QueryClientProvider>,
);
