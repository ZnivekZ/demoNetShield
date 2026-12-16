import { createRoot } from 'react-dom/client';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { MemoryRouter, Routes, Route } from 'react-router-dom';
import { api } from './services/api';
import FibotWorkspace from './components/fibot/FibotWorkspace';
import './index.css';

// Development-only visual fixture. No request reaches a backend or AI provider.
const metadata = {titulo: 'Recolección de logs · ejemplo', producto: 'wazuh', tema: 'logs', version_producto: null,
  incidencias_conversion: ['Datos de demostración: no utilizar como procedimiento real.']};
const source = {citation_id: 'D1234', title: metadata.titulo, section: 'Configuración', product: 'wazuh',
  version: null, origin: 'Fixture visual local', excerpt: 'Este es un extracto de prueba, conservado junto a la respuesta.', url: null};
const turn = {id: 1, request_id: 'demo', created: new Date().toISOString(), prompt: '¿Cómo configuro la recolección de logs?',
  agents: [], status: 'done', rating: null as 'up' | 'down' | null, rating_reason: null as string | null, rating_comment: '',
  answer: `## Resumen
Consulté la documentación de ejemplo [D1234]. **La versión instalada todavía no está verificada.**

### Puntos principales
- La fuente está disponible para revisión.
- La configuración debe comprobarse en el equipo elegido.

| Fuente | Estado |
| --- | --- |
| Documento de ejemplo | Consultado |

> Esta vista usa datos de demostración.

Comando de lectura sugerido en el equipo elegido:

\`\`\`bash
printf "demostración\\n"
\`\`\``,
  results: [{source: 'documentation', rows: [source], retrieval: 'hybrid', notice: null}]};
let published = false;
api.defaults.adapter = async config => {
  const path = config.url || '';
  const method = config.method || 'get';
  const body = config.data ? JSON.parse(config.data) : {};
  let data: unknown = [];
  if (path === '/fibot/quota') data = {
    configured: true, groq_configured: true, auto_model: true, turn_budget: 18000,
    models: [
      {model: 'openai/gpt-oss-20b', limit_24h_configured: 200000, used_24h_local: 32000, remaining_24h_estimated: 168000},
      {model: 'openai/gpt-oss-120b', limit_24h_configured: 200000, used_24h_local: 76000, remaining_24h_estimated: 124000},
    ],
    cloudflare: {
      configured: true, limit: 9000, free_allocation_neurons: 10000, chat_reserve_neurons: 3000,
      reserved_neurons: 1260, budgeted_neurons: 1260, calculated_neurons: 1210, pending_neurons: 0, unknown_neurons: 0,
      remaining_estimated: 7740, resets_at_utc: '2026-11-26T00:00:00Z',
      by_model: {
        '@cf/openai/gpt-oss-20b': {budgeted_neurons: 310, calculated_neurons: 290},
        '@cf/openai/gpt-oss-120b': {budgeted_neurons: 950, calculated_neurons: 920},
      },
    },
    rag: {available: true, documents: 1},
  };
  else if (path === '/wazuh/agents') data = {data: []};
  else if (path === '/fibot/chats') data = [{id: 1, title: 'Consulta documental de ejemplo'}];
  else if (path === '/fibot/chats/1') data = [turn];
  else if (path.endsWith('/context')) data = {included: 1, estimate: 800, trimmed: false};
  else if (path.endsWith('/rating')) {
    turn.rating = body.rating; turn.rating_reason = body.reason || null; turn.rating_comment = body.comment || '';
    data = {rating: turn.rating};
  } else if (path === '/fibot/ratings') data = {items: turn.rating ? [{...turn, chat_id: 1, feedback_id: 1, user_id: 1,
    reason: turn.rating_reason, comment: turn.rating_comment, review_status: 'pendiente', review_note: ''}] : [], next: null};
  else if (path === '/fibot/documents/prompt') data = {version: 1, text: 'Vista de demostración. El prompt completo está disponible en la aplicación autenticada.'};
  else if (path === '/fibot/documents/status') data = {available: true, embeddings_configured: true};
  else if (path === '/fibot/documents/preview') data = {metadata, body: body.markdown, hash: 'demo', estimated_tokens: 100,
    chunks: [{position: 0, section: 'Ejemplo', text: body.markdown, tokens: 100}]};
  else if (path === '/fibot/documents' && method === 'post') {published = true; data = {id: 'job-demo', status: 'pendiente'};}
  else if (path === '/fibot/documents') data = published ? [{id: 'doc-demo', metadata, published: true, removed: false,
    status: 'listo', job_id: 'job-demo', done: 1, total: 1, error: null}] : [];
  else if (path === '/fibot/documents/jobs/job-demo') data = {id: 'job-demo', status: 'listo', done: 1, total: 1};
  return {data: JSON.parse(JSON.stringify(data)), status: 200, statusText: 'OK', headers: {}, config};
};
document.documentElement.dataset.theme = 'dark';
createRoot(document.getElementById('root')!).render(
  <QueryClientProvider client={new QueryClient({defaultOptions: {queries: {retry: false}}})}>
    <MemoryRouter initialEntries={['/fibot?chat=1']}><main style={{padding: 20, maxWidth: 1500, margin: 'auto'}}>
      <p style={{color: '#94a3b8'}}>Fibot RAG · datos de demostración · sin conexión a servicios</p>
      <Routes><Route path="/fibot/*" element={<FibotWorkspace/>}/></Routes>
    </main></MemoryRouter>
  </QueryClientProvider>,
);
