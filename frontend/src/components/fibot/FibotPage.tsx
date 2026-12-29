import { ActionIllustration } from '../common/ActionIllustration';
import { turnState } from '../common/actionStatus';
import { useEffect, useRef, useState } from 'react';
import axios from 'axios';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { Bar, BarChart, CartesianGrid, Cell, LabelList, Line, LineChart, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { ArrowRight, BarChart3, Check, ChevronDown, ChevronLeft, ChevronRight, Clipboard, Clock3, Code2, Gauge, History, ImagePlus, Loader2, Menu, Mic, PanelLeftClose, Plus, Search, Square, Table2, Trash2, X } from 'lucide-react';
import { api } from '../../services/api';
import { RatedResponses, RatingButtons, type Rating } from './ResponseRatings';
import { useDictation } from './useDictation';
import './fibot.css';
import { FibotAnswer, DocumentResults, type DocumentSource } from './FibotSources';
import { requestId } from './requestId';

type Agent = {id: string; name: string};
type Mode = 'auto' | 'all' | 'manual';
const modeLabels = {auto: 'Automático', all: 'Todos', manual: 'Manual'};
type Preferences = {detail: 'normal' | 'brief' | 'technical'; suggestions: boolean};
type ScopeConfig = {enabled: boolean; allowed: string[] | null; stale: boolean; agents: Agent[]; version: string | null; preferences: Preferences};
type Decision = {mode?: Mode; view?: boolean; manual?: string[]; version?: string | null; reason: string;
  expected: string[]; names: Record<string, string>; sources: string[]; warnings: string[]; pending: string[];
  consulted?: string[]; observed?: string[]; failed?: string[]; skipped?: string[]; excluded?: string[];
  window?: {start: string; end: string}; clarify?: string};
type Entry = {id: number; title: string};
type Attachment = {id: number; filename: string; mime: string; extracted_text?: string};
type Row = Record<string, unknown>;
type Provenance = {
  query_origin?: number; queried_at: string; freshness: 'interval' | 'snapshot' | 'mixed'; agents: string[]; status: string;
  retrieved_rows: number; model_rows: number; truncated: boolean; filters: Row; seconds?: number;
  difference?: number; error?: string; index_requests: number;
};
type Result = {hosts?: Row[]; links?: Row[]; common?: Row[]; changes?: Row[]; provenance?: Provenance; agent_counts?: Record<string, number | null>; agent_samples?: Record<string, Row>; notice?: string | null; source: string; resource?: string; group?: string; ip?: string; total_documents?: number; next_page?: number | null; truncated?: boolean; rows: Row[]; access_summary?: Row[]; access_summary_complete?: boolean; access_summary_truncated?: boolean; access_summary_page?: number; access_summary_next_page?: number | null; evidence?: Row[]; query?: Row; query_id?: string; window?: Record<string, {gte: string; lt: string}>; affected_agents?: number; other_documents?: number; scope?: string; sources?: {name: string; status: string; total_documents: number | null; shown: number; note: string; coverage: Row}[]};
type ResearchTask = {label: string; status: string; round: number; reason: string; issue?: string;
  procedure?: boolean; refreshed?: boolean; reused?: boolean; queried_at?: string};
type Investigation = {resume_of?: number; tasks?: Record<string, ResearchTask>; hypotheses?: string[];
  antecedent?: {turn: number; created: string; window: {start: string; end: string};
    totals: {agents?: number; web?: number; router?: number}}; reviewed?: number; findings?: string[]};
type Turn = {investigation?: Investigation; scope_info?: Decision; id: number; request_id: string; created: string; prompt: string; agents: string[]; status: string; answer: string; results: Result[]; attachments?: Attachment[]; rating: Rating | null; rating_reason?: string | null; rating_comment?: string};
type Step = {at: string; label: string; data: Row};
type ModelQuota = {model: string; used_24h_local?: number; limit_24h_configured?: number; remaining_24h_estimated?: number; provider?: {at: string; limit_tokens?: number; remaining_tokens?: number; reset_tokens?: string; limit_requests?: number; remaining_requests?: number; reset_requests?: string}};
type CloudflareModelUsage = {budgeted_neurons: number; calculated_neurons: number};
type CloudflareQuota = {configured: boolean; limit: number; reserved_neurons: number; budgeted_neurons: number; calculated_neurons: number; pending_neurons: number; unknown_neurons: number; free_allocation_neurons: number; chat_reserve_neurons: number; remaining_estimated: number; resets_at_utc: string; by_model?: Record<string, CloudflareModelUsage>};
type Quota = ModelQuota & {auto_model?: boolean; rag?: {available: boolean; documents: number}; groq_configured?: boolean; cloudflare?: CloudflareQuota; configured: boolean; turn_budget: number; models?: ModelQuota[]};
type QueryTarget = {resultIndex: number; wazuhIndex: number};
const base = '/fibot';
const get = async <T,>(url: string): Promise<T> => (await api.get<T>(url)).data;
const show = (v: unknown) => typeof v === 'object' && v !== null ? JSON.stringify(v) : String(v ?? '—');
const sourceStatus: Record<string, string> = {observed: 'Con registros', no_matches: 'Sin coincidencias', partial: 'Cobertura parcial', not_checked: 'No comprobada', not_applicable: 'No aplica', error: 'Error de consulta'};
const localTime = (iso?: string | null) => !iso || Number.isNaN(Date.parse(iso)) ? 'Fecha no disponible' :
  new Date(iso).toLocaleString('es-AR', {timeZone:'America/Argentina/Buenos_Aires', hourCycle:'h23'}) + ' ART';
const chartLabel = (value: unknown, group?: string) => {
  if ((group === 'hour' || group === 'day') && typeof value === 'string' && !Number.isNaN(Date.parse(value))) {
    return group === 'hour'
      ? new Date(value).toLocaleTimeString('es-AR', {timeZone:'America/Argentina/Buenos_Aires', hour:'2-digit', minute:'2-digit'})
      : new Date(value).toLocaleDateString('es-AR', {timeZone:'America/Argentina/Buenos_Aires', day:'2-digit', month:'2-digit'});
  }
  return show(value);
};
function err(e: unknown) {
  const detail = (e as {response?: {data?: {detail?: unknown}}})?.response?.data?.detail;
  return typeof detail === 'string' ? detail : e instanceof Error ? e.message : 'Error de conexión';
}
function Table({rows, inspect}: {rows: Row[]; inspect?: (index: number) => void}) {
  if (!rows.length) return <p>Sin filas devueltas para esta consulta.</p>;
  const keys = [...new Set(rows.flatMap(Object.keys))];
  return <div className="fb-scroll"><table><thead><tr>{inspect && <th>Detalle</th>}{keys.map(k => <th key={k}>{k}</th>)}</tr></thead>
    <tbody>{rows.map((row, i) => <tr key={i}>{inspect && <td><button onClick={() => inspect(i)}>Ver eventos</button></td>}{keys.map(k => <td key={k}>{show(row[k])}</td>)}</tr>)}</tbody></table></div>;
}

function SavedImage({chat, attachment}: {chat: number; attachment: Attachment}) {
  const [url, setUrl] = useState('');
  const [failed, setFailed] = useState(false);
  useEffect(() => {
    let active = true;
    let objectUrl = '';
    void api.get(base+'/chats/'+chat+'/attachments/'+attachment.id, {responseType:'blob'}).then(response => {
      objectUrl = URL.createObjectURL(response.data as Blob);
      if (active) setUrl(objectUrl); else URL.revokeObjectURL(objectUrl);
    }).catch(() => {if (active) setFailed(true);});
    return () => {active = false;if (objectUrl) URL.revokeObjectURL(objectUrl);};
  }, [chat, attachment.id]);
  return url ? <img src={url} alt={attachment.filename} className="max-h-48 max-w-64 rounded border border-surface-700 object-contain"/> : <small>{failed ? 'Imagen no disponible' : `Cargando ${attachment.filename}…`}</small>;
}

const API_MODELS = [
  {label: 'GPT-20B', groqId: 'openai/gpt-oss-20b', cfId: '@cf/openai/gpt-oss-20b', short: '20B'},
  {label: 'GPT-120B', groqId: 'openai/gpt-oss-120b', cfId: '@cf/openai/gpt-oss-120b', short: '120B'},
] as const;

function compactCount(value: number) {
  if (value >= 1_000_000) return `${(value / 1_000_000).toLocaleString('es-AR', {maximumFractionDigits: 1})}M`;
  if (value >= 1_000) return `${(value / 1_000).toLocaleString('es-AR', {maximumFractionDigits: value >= 10_000 ? 0 : 1})}k`;
  return Math.round(value).toLocaleString('es-AR');
}

function QuotaDonut({provider, accent, used, total, remaining, primaryLine, secondaryLine, tooltip, emptyLabel}: {
  provider: 'Groq' | 'Cloudflare';
  accent: string;
  used: number | null;
  total: number | null;
  remaining: number | null;
  primaryLine: string;
  secondaryLine: string;
  tooltip?: string;
  emptyLabel?: string;
}) {
  const valid = used !== null && remaining !== null && total !== null && total > 0;
  const pct = valid ? Math.max(0, Math.min(100, Math.round((remaining / total) * 100))) : null;
  const low = pct !== null && pct <= 15;
  const activeColor = low ? '#ef4444' : accent;
  const slices = valid && (remaining > 0 || used > 0)
    ? [{name: 'Disponible', value: Math.max(0, remaining), color: activeColor},
       {name: 'Usado o reservado', value: Math.max(0, used), color: 'var(--fb-donut-track)'}]
    : [{name: emptyLabel || 'Sin datos', value: 1, color: 'var(--fb-donut-track)'}];
  return <div className="fb-donut-box" title={tooltip}>
    <div className="fb-donut-provider"><span className="fb-provider-dot" style={{background: activeColor}}/>{provider}</div>
    <div className="fb-donut-wrap">
      <ResponsiveContainer width="100%" height="100%" minWidth={1} minHeight={1}>
        <PieChart>
          <Pie data={slices} dataKey="value" startAngle={90} endAngle={-270} innerRadius={35} outerRadius={46}
            paddingAngle={valid && remaining > 0 && used > 0 ? 2 : 0} cornerRadius={valid ? 6 : 0}
            stroke="none" isAnimationActive={false}>
            {slices.map((slice, index) => <Cell key={index} fill={slice.color}/>)}
          </Pie>
          {valid && <Tooltip formatter={(val: unknown) => typeof val === 'number' ? Math.round(val).toLocaleString('es-AR') : String(val ?? '')}
            contentStyle={{background: 'var(--color-surface-900)', color: 'var(--color-surface-100)', border: '1px solid var(--color-surface-700)', borderRadius: 8, fontSize: 11}}/>}
        </PieChart>
      </ResponsiveContainer>
      <div className="fb-donut-center">
        {pct !== null
          ? <><strong className={low ? 'fb-donut-low' : ''}>{pct}%</strong><span>libre</span></>
          : <><strong className="fb-donut-na">—</strong><span>{emptyLabel || 'sin datos'}</span></>}
      </div>
    </div>
    <div className="fb-donut-primary">{primaryLine}</div>
    <small className="fb-donut-secondary">{secondaryLine}</small>
  </div>;
}

function ApiUsagePanel({quota}: {quota: Quota | undefined}) {
  const cf = quota?.cloudflare;
  const groqConfigured = quota?.groq_configured !== false;
  return <div className="fb-api-panel" role="region" aria-label="Uso de API por modelo">
    <div className="fb-api-panel-label">USO DE API</div>
    <div className="fb-api-grid">
      {API_MODELS.map(spec => {
        const model = quota?.models?.find(item => item.model === spec.groqId);
        const provider = model?.provider;
        const limitTokens = model?.limit_24h_configured ?? 0;
        const hasLocal = groqConfigured && limitTokens > 0 && model?.remaining_24h_estimated != null;
        const hasRpd = groqConfigured && provider?.limit_requests != null && provider.remaining_requests != null;
        const groqUsed = hasLocal ? (model?.used_24h_local ?? Math.max(0, limitTokens - (model?.remaining_24h_estimated ?? 0)))
          : hasRpd ? Math.max(0, provider!.limit_requests! - provider!.remaining_requests!) : null;
        const groqRemaining = hasLocal ? (model?.remaining_24h_estimated ?? null)
          : hasRpd ? provider!.remaining_requests! : null;
        const groqTotal = hasLocal ? limitTokens : hasRpd ? provider!.limit_requests! : null;
        const groqPrimary = !groqConfigured ? 'Groq sin configurar'
          : hasLocal ? `${compactCount(groqRemaining!)} / ${compactCount(limitTokens)} tokens`
          : hasRpd ? `${groqRemaining!.toLocaleString('es-AR')} / ${provider!.limit_requests!.toLocaleString('es-AR')} req`
          : 'Sin datos suficientes';
        const groqSecondary = !groqConfigured ? 'Configurá GROQ_API_KEY'
          : hasRpd ? `Ventana 24 h · ${provider!.remaining_requests!.toLocaleString('es-AR')}/${provider!.limit_requests!.toLocaleString('es-AR')} req`
          : hasLocal ? 'Ventana móvil 24 h · local'
          : 'Sin cabeceras observadas';
        const groqTooltipParts = [
          hasLocal ? `Local 24 h: ${groqRemaining!.toLocaleString('es-AR')} de ${limitTokens.toLocaleString('es-AR')} tokens disponibles.` : null,
          provider?.limit_tokens != null && provider.remaining_tokens != null
            ? `TPM Groq: ${provider.remaining_tokens.toLocaleString('es-AR')}/${provider.limit_tokens.toLocaleString('es-AR')} tokens${provider.reset_tokens ? ` (reinicio ${provider.reset_tokens})` : ''}.`
            : null,
          provider ? `Última observación Groq: ${localTime(provider.at)}.` : null,
        ].filter(Boolean);

        const cfOk = !!cf?.configured && cf.limit > 0;
        const cfModelNeurons = Math.round(cf?.by_model?.[spec.cfId]?.budgeted_neurons ?? 0);
        const cfPrimary = cfOk
          ? `${Math.round(cf!.remaining_estimated).toLocaleString('es-AR')} / ${Math.round(cf!.limit).toLocaleString('es-AR')} Neurons`
          : 'Sin configurar';
        const cfSecondary = cfOk
          ? `${spec.short} hoy: ${cfModelNeurons.toLocaleString('es-AR')} · compartido`
          : 'Free sin confirmar';
        const cfTooltip = cfOk
          ? `Presupuesto interno: ${Math.round(cf!.limit).toLocaleString('es-AR')} de ${cf!.free_allocation_neurons.toLocaleString('es-AR')} Neurons gratuitos. Reserva de chat: ${cf!.chat_reserve_neurons.toLocaleString('es-AR')}. Calculado total: ${Math.round(cf!.calculated_neurons).toLocaleString('es-AR')}. Reinicio 00:00 UTC (21:00 ART).`
          : 'Configurá Cloudflare Workers AI Free para respaldo.';

        return <section className="fb-api-card" key={spec.groqId}>
          <div className="fb-api-card-head">
            <h3>{spec.label}</h3>
            <span className="fb-api-model-badge">{spec.groqId}</span>
          </div>
          <div className="fb-api-donuts">
            <QuotaDonut provider="Groq" accent="#3b82f6" used={groqUsed} total={groqTotal} remaining={groqRemaining}
              primaryLine={groqPrimary} secondaryLine={groqSecondary}
              tooltip={groqTooltipParts.join(' ') || undefined}
              emptyLabel={!groqConfigured ? 'sin config' : 'sin datos'}/>
            <QuotaDonut provider="Cloudflare" accent="#e5a94c"
              used={cfOk ? cf!.budgeted_neurons : null} total={cfOk ? cf!.limit : null} remaining={cfOk ? cf!.remaining_estimated : null}
              primaryLine={cfPrimary} secondaryLine={cfSecondary}
              tooltip={cfTooltip}
              emptyLabel="sin config"/>
          </div>
        </section>;
      })}
    </div>
    <small className="fb-api-footnote">Estimación local 24 h (Groq) · Cuota diaria compartida de Cloudflare (reinicio 21:00 ART) · Alerta en rojo si baja de 15%</small>
  </div>;
}

function QueryDrawer({chat, turn, target, close}: {chat: number; turn: Turn; target: QueryTarget | null; close: () => void}) {
  const [tab, setTab] = useState<'request' | 'response' | 'activity'>(target ? 'request' : 'activity');
  const [copied, setCopied] = useState(false);
  const panel = useRef<HTMLDivElement>(null);
  const traceId = (target && turn.results[target.resultIndex]?.provenance?.query_origin) || turn.id;
  const trace = useQuery({queryKey: ['fibot-trace', chat, traceId, turn.status],
    queryFn: () => get<Step[]>(base + '/chats/' + chat + '/turns/' + traceId + '/trace'),
    refetchInterval: turn.status === 'running' ? 1000 : false});
  useEffect(() => {
    panel.current?.focus();
    const onKey = (event: KeyboardEvent) => {if (event.key === 'Escape') close();};
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [close]);
  const steps = trace.data ?? [];
  const requests = steps.filter(step => step.label === 'Consulta a Wazuh');
  const completed = requests.flatMap(requestStep => {
    const from = steps.indexOf(requestStep) + 1;
    const next = steps.findIndex((step, i) => i >= from && step.label === 'Consulta a Wazuh');
    const reply = steps.slice(from, next < 0 ? undefined : next).find(step => step.label === 'Respuesta de Wazuh');
    return reply ? [{request: requestStep, response: reply}] : [];
  });
  const result = target ? turn.results[target.resultIndex] : undefined;
  const request = result?.query_id ? requests.find(step => step.data.query_id === result.query_id) : target ? completed[target.wazuhIndex]?.request : undefined;
  const response = result?.query_id ? steps.find(step => step.label === 'Respuesta de Wazuh' && step.data.query_id === result.query_id) : target ? completed[target.wazuhIndex]?.response : undefined;
  const devtools = typeof request?.data.devtools === 'string' ? request.data.devtools : '';
  const total = response?.data.total;
  const hits = typeof total === 'object' && total !== null ? (total as Row).value : total;
  return <div className="fb-drawer-layer"><button className="fb-drawer-scrim" aria-label="Cerrar panel de consulta" onClick={close}/>
    <div className="fb-query-drawer" role="dialog" aria-modal="true" aria-label="Consulta y respuesta de Wazuh" ref={panel} tabIndex={-1}>
      <header className="fb-drawer-head"><div><small>FIBOT / ACTIVIDAD</small><h2>{target ? 'Consulta a Wazuh' : 'Actividad de la respuesta'}</h2></div>
        <button className="fb-icon-button" aria-label="Cerrar panel" onClick={close}><X size={18}/></button></header>
      <div className="fb-drawer-tabs" role="tablist" aria-label="Detalle de Wazuh">
        {target && <><button role="tab" aria-selected={tab === 'request'} onClick={() => setTab('request')}>Consulta</button>
          <button role="tab" aria-selected={tab === 'response'} onClick={() => setTab('response')}>Respuesta</button></>}
        <button role="tab" aria-selected={tab === 'activity'} onClick={() => setTab('activity')}>Actividad</button>
      </div>
      <div className="fb-drawer-content">
        {trace.isLoading && <p role="status">Cargando actividad…</p>}
        {trace.isError && <p role="alert">{err(trace.error)}</p>}
        {target && tab === 'request' && <>
          <div className="fb-drawer-section-title"><span>Indexer DSL</span><button disabled={!devtools} onClick={async () => {
            try {await navigator.clipboard.writeText(devtools); setCopied(true); window.setTimeout(() => setCopied(false), 2000);}
            catch {setCopied(false);}
          }}>{copied ? <Check size={14}/> : <Clipboard size={14}/>} {copied ? 'Copiado' : 'Copiar'}</button></div>
          {request ? <><div className="fb-query-endpoint"><Code2 size={15}/> {devtools.split('\n')[0] || `POST /${show(request.data.index)}/_search`}</div>
            <pre className="fb-code">{JSON.stringify(request.data.body, null, 2)}</pre>
            <div className="fb-query-note">Consulta exacta registrada antes de enviarla al Indexer.</div></> : !trace.isLoading && <p>No se registró una consulta para este resultado.</p>}
          {response && <div className="fb-response-preview"><span className="fb-status-dot"/> Respuesta recibida · {show(hits)} coincidencias · {show(response.data.took_ms)} ms</div>}
          {result && <div className="fb-drawer-preview"><h3>Vista previa de datos</h3>
            <div className="fb-preview-stats"><div><small>COINCIDENCIAS</small><strong>{result.total_documents?.toLocaleString() ?? '—'}</strong></div>
              <div><small>FILAS</small><strong>{result.rows.length}</strong></div></div>
            {result.rows.slice(0, 4).map((row, i) => <div className="fb-preview-row" key={i}><span>{show(row[result.group ?? Object.keys(row)[0]] ?? Object.values(row)[0])}</span><b>{row.cantidad == null ? '' : show(row.cantidad)}</b></div>)}
          </div>}</>}
        {target && tab === 'response' && <><div className="fb-drawer-section-title"><span>Respuesta registrada</span></div>
          {response ? <><div className="fb-response-metrics"><div><small>COINCIDENCIAS</small><b>{show(hits)}</b></div>
            <div><small>DURACIÓN</small><b>{show(response.data.took_ms)} ms</b></div>
            <div><small>ESTADO</small><b className="fb-ok">Recibida</b></div></div>
            <p className="fb-query-note">El registro conserva el total, las agregaciones y una muestra de documentos de la respuesta.</p>
            <pre className="fb-code">{JSON.stringify(response.data, null, 2)}</pre></> : !trace.isLoading && <p>La respuesta de Wazuh todavía no está disponible.</p>}</>}
        {(tab === 'activity' || !target) && <div className="fb-activity"><h3>Pasos de esta respuesta</h3>
          {trace.data?.map((step, i) => <details key={i}><summary><span>{i + 1}. {step.label}</span><small>{new Date(step.at).toLocaleTimeString('es-AR')}</small></summary>
            <pre>{JSON.stringify(step.data, null, 2)}</pre></details>)}</div>}
      </div>
    </div></div>;
}

function AgentCounts({counts}: {counts: Record<string, number | null>}) {
  return <Table rows={Object.entries(counts).map(([agente, total]) => ({
    agente, coincidencias: total ?? 'Sin desglose verificable',
  }))}/>;
}

function ProvenanceDetail({result}: {result: Result}) {
  const info = result.provenance;
  if (!info) return null;
  const freshness = {snapshot: 'Lectura puntual', interval: 'Intervalo histórico', mixed: 'Histórico y estado actual'};
  return <details className="fb-provenance">
    <summary>Procedencia y alcance · {sourceStatus[info.status] ?? info.status} · {info.retrieved_rows} filas recuperadas · {info.model_rows} enviadas al modelo</summary>
    <p>{freshness[info.freshness]} · Consulta del {localTime(info.queried_at)}
      {info.seconds != null && ' · ' + (info.seconds / 60).toLocaleString('es-AR') + ' min'}
      {info.index_requests > 0 && ' · ' + info.index_requests + ' solicitudes al Indexer'}</p>
    {!!info.agents.length && <p>Agentes del alcance · {info.agents.join(', ')}</p>}
    {info.truncated && <p>La tabla contiene una muestra. El total se calcula antes de limitar las filas.</p>}
    {info.difference != null && <p>Diferencia entre los dos grupos mostrados · {info.difference.toLocaleString('es-AR')}</p>}
    {info.error && <p>{info.error}</p>}
    {result.agent_counts && <><p>Coincidencias por agente con los filtros originales. Un cero no garantiza cobertura de ingesta.</p>
      <AgentCounts counts={result.agent_counts}/></>}
    {result.agent_samples && Object.keys(result.agent_samples).length > 0 &&
      <><p>Ejemplo conservado de cada agente con evidencia</p><Table rows={Object.values(result.agent_samples)}/></>}
    <details><summary>Parámetros de la consulta</summary><pre className="fb-code">{JSON.stringify(info.filters, null, 2)}</pre></details>
  </details>;
}

function ResearchProgress({plan, running}: {plan: Investigation; running: boolean}) {
  const tasks = Object.values(plan.tasks ?? {});
  const complete = tasks.filter(t => t.status === 'verified').length;
  return <details className="fb-research" open={running || complete < tasks.length}>
    <summary>Plan de investigación · {complete} de {tasks.length} comprobaciones verificadas</summary>
    {plan.resume_of && <p>Continuación del turno {plan.resume_of} para el intervalo original.</p>}
    {plan.antecedent && <p>Antecedente del turno {plan.antecedent.turn} · {localTime(plan.antecedent.window.start)} a {localTime(plan.antecedent.window.end)}
      {plan.antecedent.totals.agents != null && <> · {plan.antecedent.totals.agents} alertas</>}
      {plan.antecedent.totals.web != null && <> · {plan.antecedent.totals.web} accesos HTTP</>}
      {plan.antecedent.totals.router != null && <> · {plan.antecedent.totals.router} registros de MikroTik</>}
    </p>}
    {plan.reviewed && <p>Procedimiento reevaluado · turno {plan.reviewed}</p>}
    {!!plan.hypotheses?.length && <p>Hipótesis a contrastar · {plan.hypotheses.join(' · ')}</p>}
    <ol>{tasks.map(t => <li key={t.label}>
      <strong>{t.label}</strong> · {t.status === 'verified' ? 'Verificado' : 'Pendiente'}
      {t.reused ? ' · evidencia recuperada' : t.refreshed ? ' · lectura actualizada' : ''}
      {t.queried_at && <small>Consulta del {localTime(t.queried_at)}</small>}
      <small>Ronda {t.round} · {t.reason}{t.procedure ? ' · procedimiento revisado' : ''}</small>
      {t.issue && <small>{t.issue}</small>}
    </li>)}</ol>
    {!!plan.findings?.length && <ul>{plan.findings.map(f => <li key={f}>{f}</li>)}</ul>}
  </details>;
}

function SecurityEvidence({result}: {result: Result}) {
  const [field, setField] = useState('agente');
  const groups = new Map<string, number[]>();
  for (const row of result.rows) {
    const value = row[field];
    if (value == null || value === '') continue;
    const key = String(value);
    const list = groups.get(key) ?? [];
    list.push(Number(row.fila));
    groups.set(key, list);
  }
  const sections: [string, Row[] | undefined][] = [
    ['Totales y muestras por agente', result.hosts],
    ['Reglas y tres períodos anteriores, del más reciente al más antiguo', result.changes],
    ['Usuarios e IP de origen en común', result.common],
    ['Vínculos y contradicciones por fila', result.links],
  ];
  return <div className="fb-security">
    {sections.map(([label, rows]) => rows?.length ? <details key={label} open={rows.length <= 6}>
      <summary>{label} · {rows.length}</summary><Table rows={rows}/>
    </details> : null)}
    {!!result.rows.length && <details>
      <summary>Agrupar filas de la muestra</summary>
      <label>Agrupar por <select value={field} onChange={e => setField(e.target.value)}>
        {['agente', 'regla', 'usuario', 'IP', 'fuente'].map(k => <option key={k}>{k}</option>)}
      </select></label>
      <Table rows={Array.from(groups, ([key, ids]) => ({[field]: key, cantidad: ids.length, filas: ids.join(', ')}))}/>
    </details>}
    <strong>Cronología · horarios en UTC</strong>
  </div>;
}

function Output({r, path, save, openQuery}: {r: Result; path: string; save: () => Promise<void>; openQuery: () => void}) {
  const [msg, setMsg] = useState('');
  const [detail, setDetail] = useState<string | null>(null);
  const [tab, setTab] = useState<'chart' | 'table' | 'json'>('chart');
  const drill = useQuery({queryKey:['fibot-detail',path,detail], enabled:!!detail,
    queryFn:async () => detail === 'coverage' ? get<Row[]>(path + '/coverage') : (await get<Result>(path + '/' + detail)).rows});
  const inspect = (i: number) => setDetail('evidence/' + i);
  const temporal = r.group === 'day' || r.group === 'hour';
  const chart = r.group && r.group !== 'documents' && r.rows.length > 0;
  const points = chart ? r.rows.map(row => ({label: chartLabel(row[r.group!], r.group), cantidad: Number(row.cantidad) || 0})) : [];
  const interval = Object.values(r.window ?? {})[0];
  const countLabel = r.sources?.length ? 'Resultados por fuente' : r.provenance?.status === 'not_checked' ?
    'Sin verificar' : (r.total_documents ?? r.rows.length).toLocaleString('es-AR') + ' coincidencias';
  const source = r.source === 'alerts' ? 'Wazuh Alerts' : r.source === 'archives' ? 'Wazuh Archives' : r.source === 'cves' ? 'Wazuh Vulnerabilities' : r.source === 'packages' ? 'Wazuh Inventory' : r.source;
  const title = r.resource === 'service_diagnostic' ? 'Evidencia del servicio' : r.resource === 'security_timeline' ? 'Eventos y coincidencias' : r.resource === 'mikrotik_incident' ? 'Línea temporal, cambios WAN/DNS y estado actual' : r.group === 'rule' ? 'Alertas por regla' : r.group === 'day' ? 'Actividad por día' : r.group === 'hour' ? 'Actividad por hora' : r.group === 'documents' ? 'Documentos encontrados' : `Resultados por ${r.group ?? 'fuente'}`;
  return <section className="fb-result">
    <div className={`fb-result-source${r.ip ? ' fb-result-source-ip' : ''}`}><span className="fb-source-icon"><Search size={13}/></span><b>{source}</b>{r.ip && <span>· {r.ip}</span>}<span className="fb-source-separator">·</span><span>{countLabel}</span>
      {r.query && <button className="fb-query-link" onClick={openQuery}>Ver consulta <ChevronLeft size={13}/></button>}</div>
    <div className="fb-result-body"><div className="fb-result-top"><div><small>VISUALIZACIÓN DE DATOS</small><h3>{title}</h3></div>
      {chart && <div className="fb-segmented" role="tablist" aria-label="Formato del resultado">
        <button role="tab" aria-selected={tab === 'chart'} onClick={() => setTab('chart')}><BarChart3 size={14}/> Gráfico</button>
        <button role="tab" aria-selected={tab === 'table'} onClick={() => setTab('table')}><Table2 size={14}/> Tabla</button>
        <button role="tab" aria-selected={tab === 'json'} onClick={() => setTab('json')}><Code2 size={14}/> JSON</button></div>}</div>
    {!!r.sources?.length && <div className="fb-source-matrix" aria-label="Cobertura por fuente">
      {r.sources.map(source => <details key={source.name}><summary><strong>{source.name}</strong><span>{sourceStatus[source.status] ?? source.status}</span><small>{source.total_documents == null || ['error', 'not_checked', 'not_applicable'].includes(source.status) ? 'Sin conteo' : `${source.total_documents.toLocaleString()} ${source.name.startsWith('MikroTik · muestras ') ? 'muestras' : 'coincidencias'}`}</small></summary>
        <p>{source.note}</p>
        {source.coverage.agent_counts != null && <AgentCounts counts={source.coverage.agent_counts as Record<string, number | null>}/>}{typeof source.coverage.fetched_at === 'string' && <small>Consultado: {localTime(source.coverage.fetched_at)}</small>}
        {typeof source.coverage.first_sample_at === 'string' && <small>Primera muestra: {localTime(source.coverage.first_sample_at)}</small>}
        {typeof source.coverage.last_sample_at === 'string' && <small>Última muestra: {localTime(source.coverage.last_sample_at)}</small>}
        {typeof source.coverage.gaps_in_window === 'number' && <small>Intervalos prolongados: {source.coverage.gaps_in_window}</small>}
        {typeof source.coverage.failed_reads === 'number' && <small>Lecturas fallidas: {source.coverage.failed_reads}</small>}
        {typeof source.coverage.transitions_found === 'number' && <small>Cambios en muestras analizadas: {source.coverage.transitions_found}</small>}</details>)}
    </div>}
    {chart && tab === 'chart' && <div className="fb-chart" style={{height: temporal ? 228 : Math.max(206, Math.min(points.length, 10) * 40 + 44)}}><ResponsiveContainer width="100%" height="100%" minWidth={1} minHeight={1}>{temporal ? <LineChart data={points} margin={{top:16,right:24,bottom:4,left:4}} onClick={state => {
      const i = Number(state.activeTooltipIndex);
      if (state.activeTooltipIndex != null && Number.isInteger(i) && i >= 0 && i < points.length) inspect(i);
    }}>
      <CartesianGrid stroke="var(--color-surface-700)" strokeDasharray="3 5" vertical={false}/><XAxis dataKey="label" tick={{fontSize:11,fill:'var(--color-surface-400)'}} minTickGap={30} tickLine={false} axisLine={false}/>
      <YAxis allowDecimals={false} width={36} tick={{fontSize:11,fill:'var(--color-surface-400)'}} tickLine={false} axisLine={false}/><Tooltip contentStyle={{background:'var(--color-surface-900)',color:'var(--color-surface-100)',border:'1px solid var(--color-surface-700)',borderRadius:8}}/>
      <Line type="monotone" dataKey="cantidad" stroke="#cda252" strokeWidth={2.5} dot={points.length < 18} activeDot={{r:5}}/>
    </LineChart> : <BarChart layout="vertical" data={points.slice(0,10)} margin={{top:8,right:42,bottom:0,left:0}} onClick={state => {
      const i = Number(state.activeTooltipIndex);
      if (state.activeTooltipIndex != null && Number.isInteger(i) && i >= 0 && i < points.length) inspect(i);
    }}><CartesianGrid stroke="var(--color-surface-700)" strokeDasharray="3 5" horizontal={false}/>
      <XAxis type="number" allowDecimals={false} tick={{fontSize:11,fill:'var(--color-surface-400)'}} tickLine={false} axisLine={false}/>
      <YAxis type="category" dataKey="label" width={190} tickFormatter={value => String(value).length > 29 ? String(value).slice(0,28) + '…' : String(value)} tick={{fontSize:11,fill:'var(--color-surface-400)'}} tickLine={false} axisLine={false}/>
      <Tooltip cursor={{fill:'var(--color-surface-800)',opacity:.5}} contentStyle={{background:'var(--color-surface-900)',color:'var(--color-surface-100)',border:'1px solid var(--color-surface-700)',borderRadius:8}}/>
      <Bar dataKey="cantidad" barSize={22} radius={[0,4,4,0]}>{points.slice(0,10).map((_, i) => <Cell key={i} fill={i === 0 ? '#d5a34c' : '#6c759a'}/>)}
        <LabelList dataKey="cantidad" position="right" fill="var(--color-surface-300)" fontSize={11}/></Bar>
    </BarChart>}</ResponsiveContainer></div>}
    {r.resource === 'service_diagnostic' && !!r.links?.length && <details className="fb-research" open={r.links.length <= 5}>
      <summary>Relaciones entre filas de la muestra · {r.links.length}</summary>
      <Table rows={r.links}/>
    </details>}
    {r.resource === 'security_timeline' && <SecurityEvidence result={r}/>}
    {(!chart || tab === 'table') && <Table rows={r.rows} inspect={chart ? inspect : undefined}/>}
    {!!r.access_summary?.length && <details open><summary>Accesos HTTP por destino y ruta · página {r.access_summary_page ?? 1} · {r.access_summary.length} grupos{r.access_summary_complete === false ? ' · cobertura parcial' : r.access_summary_truncated ? ' · tabla paginada' : ''}{r.access_summary_next_page ? ` · continúa en página ${r.access_summary_next_page}` : ''}</summary><Table rows={r.access_summary}/></details>}
    {chart && tab === 'json' && <pre className="fb-code">{JSON.stringify(r.rows, null, 2)}</pre>}
    </div>
    <footer className="fb-result-footer"><span>{r.rows.length} filas · {countLabel}</span>
    {interval && <small>Desde {localTime(interval.gte)} hasta {localTime(interval.lt)} · Buenos Aires</small>}
    {(r.scope || r.source === 'cves' || r.source === 'packages') &&
      <small>{r.scope ?? 'Inventario actual de los agentes consultados, sin intervalo temporal.'}</small>}
    {r.next_page && <small>Hay más resultados: solicitá la página {r.next_page}.</small>}
    {r.truncated && !r.next_page && <small>Las filas mostradas están limitadas; el total de documentos se informa aparte.</small>}
    {r.affected_agents != null && <small>Agentes con hallazgos · {r.affected_agents}</small>}
    {r.other_documents != null && r.other_documents > 0 && <small>Documentos en otros grupos · {r.other_documents}</small>}
    {r.query && <button onClick={()=>setDetail(detail === 'coverage' ? null : 'coverage')}>Volver a consultar cobertura por agente</button>}
    {r.query && <button onClick={() => save().then(() => setMsg('Vista guardada')).catch(e => setMsg(err(e)))}>Guardar vista</button>} <small>{msg}</small></footer>
    <ProvenanceDetail result={r}/>
    {detail && <section><b>{detail === 'coverage' ? 'Datos observados en la fuente y el período' : 'Eventos actuales de la fila · hasta 10'}</b>
      <button onClick={()=>setDetail(null)}>Cerrar</button>
      {drill.isFetching ? <p>Consultando Wazuh…</p> : drill.isError ? <p role="alert">{err(drill.error)}</p> : <Table rows={drill.data ?? []}/>}</section>}
    {!!r.evidence?.length && <details><summary>Eventos de respaldo · muestra de {r.evidence.length}</summary><Table rows={r.evidence}/></details>}
  </section>;
}

function ScopeDetail({info}: {info: Decision}) {
  const label = (id: string) => info.names[id] ? info.names[id] + ' (' + id + ')' : id;
  const groups: [string, string[] | undefined][] = [
    ['Previstos', info.expected], ['Consultados', info.consulted], ['Con registros verificados', info.observed],
    ['Con errores', info.failed], ['Sin consultar', info.skipped], ['Fuera del alcance', info.excluded],
  ];
  return <details className="fb-scope-info">
    <summary>{info.mode ? modeLabels[info.mode] + ' · ' : ''}{info.reason}</summary>
    {info.window && <p>{localTime(info.window.start)} → {localTime(info.window.end)} · fin excluido</p>}
    {info.sources?.length > 0 && <p>Fuentes previstas · {info.sources.join(', ')}</p>}
    {groups.map(([name, ids]) => ids && ids.length > 0 && <p key={name}>{name} · {ids.map(label).join(', ')}</p>)}
    {info.warnings?.map(w => <p key={w}>{w}</p>)}
    {info.pending?.length > 0 && <p>Pendiente · {info.pending.join(', ')}</p>}
    {!info.view && <small>Inventario · {localTime(info.version)}</small>}
  </details>;
}

type ReviewTarget = {turn: number};
function Conversation({chat, selectChat, review, toggleHistory, historyOpen}: {chat: number | null; selectChat: (id: number | null) => void; review: ReviewTarget | null; toggleHistory: () => void; historyOpen: boolean}) {
  const qc = useQueryClient();
  const [requestedMode, setMode] = useState<Mode | null>(null);
  const [saving, setSaving] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const [scope, setScope] = useState<string[] | null>(null);
  const [prompt, setPrompt] = useState('');
  const [imageFiles, setImageFiles] = useState<File[]>([]);
  const [imagePreviews, setImagePreviews] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const [cancelling, setCancelling] = useState(false);
  const [menuOpen, setMenuOpen] = useState(false);
  const [contextOpen, setContextOpen] = useState(false);
  const [apiOpen, setApiOpen] = useState(false);
  const [issue, setIssue] = useState('');
  const [submitFailed, setSubmitFailed] = useState(false);
  const draftChat = useRef<number | null>(chat);
  const menuRef = useRef<HTMLDivElement>(null);
  const plusBtnRef = useRef<HTMLButtonElement>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);
  const submitAbortRef = useRef<AbortController | null>(null);
  const [pendingId, setPendingId] = useState<string | null>(null);
  const [drawer, setDrawer] = useState<{turn: Turn; target: QueryTarget | null} | null>(null);
  const dictation = useDictation(text => {
    setPrompt(draft => draft ? draft.trimEnd() + ' ' + text : text);
    setPendingId(null);
  });
  const dictating = dictation.phase !== 'idle';
  useEffect(() => () => submitAbortRef.current?.abort(), []);
  useEffect(() => {
    const urls = imageFiles.map(file => URL.createObjectURL(file));
    setImagePreviews(urls);
    return () => urls.forEach(url => URL.revokeObjectURL(url));
  }, [imageFiles]);
  const addImages = (files: File[]) => {
    const allowed = files.filter(file => ['image/png','image/jpeg','image/webp'].includes(file.type) && file.size <= 4_000_000);
    if (allowed.length !== files.length) setIssue('Solo PNG, JPEG o WebP de hasta 4 MB por imagen.');
    if (imageFiles.length + allowed.length > 3) setIssue('Podés adjuntar hasta tres imágenes por pregunta.');
    setImageFiles(previous => [...previous, ...allowed].slice(0, 3));
    setPendingId(null);
  };
  const tooLong = prompt.length > 12000;
  const config = useQuery({queryKey: ['fibot-scope'], queryFn: () => get<ScopeConfig>(base + '/scope')});
  const automatic = config.data?.enabled === true;
  const changePreferences = async (changes: Partial<Preferences>) => {
    if (!config.data) return;
    setSaving(true);
    try {
      const preferences = {...config.data.preferences, ...changes};
      await api.put(base + '/preferences', preferences);
      qc.setQueryData(['fibot-scope'], {...config.data, preferences});
    } catch {setIssue('No se pudieron guardar las preferencias.');} finally {setSaving(false);}
  };
  const refreshAgents = async () => {
    setRefreshing(true);
    try {
      const updated = (await api.post<ScopeConfig>(base + '/scope/refresh')).data;
      qc.setQueryData(['fibot-scope'], updated);
      setIssue('');
    } catch (error) {setIssue(err(error));} finally {setRefreshing(false);}
  };
  const agents = useQuery({queryKey: ['fibot-agents'], enabled: config.data?.enabled === false, queryFn: async () => (await get<{data: Agent[]}>('/wazuh/agents')).data});
  const quota = useQuery({queryKey: ['fibot-quota'], queryFn: () => get<Quota>(base + '/quota'), refetchInterval: 30000});
  const turns = useQuery({queryKey: ['fibot-turns',chat], queryFn: () => get<Turn[]>(base + '/chats/' + chat),
    enabled: chat !== null, refetchInterval: q => q.state.data?.some(t => t.status === 'running') ? 1100 : false});
  const list = turns.data ?? [];
  const canFocusTurn = !!review && list.some(turn => turn.id === review.turn);
  useEffect(() => {
    if (review && canFocusTurn) document.getElementById('fb-turn-' + review.turn)?.focus();
  }, [review, canFocusTurn]);
  const last = list.at(-1);
  const options = automatic ? (config.data?.agents ?? []) : (agents.data ?? []).filter(a => !config.data?.allowed || config.data.allowed.includes(a.id));
  const previous = list.findLast(t => t.scope_info?.mode)?.scope_info;
  const mode: Mode = automatic ? requestedMode ?? previous?.mode ?? 'auto' : 'manual';
  const selected = mode === 'manual' ? scope ?? (automatic ? previous?.manual : last?.agents) ?? [] : [];
  const choose = (ids: string[]) => {setScope(ids); setPendingId(null);};
  const scopeBody = {agents:selected, mode:automatic ? mode : undefined};
  const active = last?.status === 'running';
  const isWorking = busy || active;
  const face = isWorking ? 'proceso' : turns.isError || (submitFailed && issue) ? 'error' : turnState(last?.status);
  const canSend = !!config.data && !turns.isLoading && !saving && !(automatic && mode === 'manual' && !selected.length) && !isWorking && !dictating && !tooLong && (!!prompt.trim() || !!imageFiles.length) && quota.data?.configured !== false;
  useEffect(() => {
    if (!menuOpen) return;
    const onPointerDown = (event: PointerEvent) => {
      if (!menuRef.current?.contains(event.target as Node)) setMenuOpen(false);
    };
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        setMenuOpen(false);
        plusBtnRef.current?.focus();
      }
    };
    document.addEventListener('pointerdown', onPointerDown);
    window.addEventListener('keydown', onKeyDown);
    return () => {
      document.removeEventListener('pointerdown', onPointerDown);
      window.removeEventListener('keydown', onKeyDown);
    };
  }, [menuOpen]);
  useEffect(() => {
    if (isWorking || dictating) setMenuOpen(false);
  }, [isWorking, dictating]);
  const context = useQuery({
    queryKey: ['fibot-context', chat, mode, selected, last?.id, last?.status],
    enabled: !!chat && !active,
    queryFn: async () => (await api.post<{included: number; trimmed: boolean; estimate: number}>(
      base + '/chats/' + chat + '/context', scopeBody)).data,
  });
  const resumeId = useRef<{turn: number; id: string} | null>(null);
  const resume = async (turn: Turn) => {
    if (isWorking || !chat) return;
    setBusy(true); setSubmitFailed(false); setIssue('');
    if (resumeId.current?.turn !== turn.id) resumeId.current = {turn: turn.id, id: requestId()};
    try {
      await api.post(base + '/chats/' + chat + '/turns/' + turn.id + '/resume',
        {agents: selected, mode, request_id: resumeId.current.id});
      await qc.invalidateQueries({queryKey: ['fibot-turns', chat]});
      resumeId.current = null;
    } catch (e) {
      setSubmitFailed(true);
      setIssue(err(e));
    } finally {setBusy(false);}
  };
  const submit = async () => {
    if (!canSend) return;
    setBusy(true); setSubmitFailed(false); setIssue(''); setMenuOpen(false);
    const controller = new AbortController();
    submitAbortRef.current = controller;
    const id = pendingId ?? requestId(); setPendingId(id);
    try {
      const dest = draftChat.current ?? (await api.post<Entry>(base + '/chats', undefined, {signal: controller.signal})).data.id;
      draftChat.current = dest;
      const question = prompt.trim() || 'Describí esta imagen y señalá los datos relevantes.';
      if (imageFiles.length) {
        const form = new FormData();
        form.append('request_id', id);
        form.append('prompt', question);
        form.append('agents_json', JSON.stringify(selected));
        if (automatic) form.append('mode', mode);
        imageFiles.forEach(file => form.append('images', file));
        await api.post(base + '/chats/' + dest + '/turns-with-images', form, {
          headers: {'Content-Type': undefined},
          signal: controller.signal,
        });
      } else {
        await api.post(base + '/chats/' + dest + '/turns', {prompt: question, ...scopeBody, request_id: id}, {signal: controller.signal});
      }
      await Promise.all([qc.invalidateQueries({queryKey:['fibot-chats']}), qc.invalidateQueries({queryKey:['fibot-turns',dest]})]);
      selectChat(dest); setPrompt(''); setImageFiles([]); setPendingId(null);
    } catch(e) {
      if (!axios.isCancel(e)) { setSubmitFailed(true); setIssue(err(e)); }
    } finally {
      if (submitAbortRef.current === controller) submitAbortRef.current = null;
      setBusy(false);
    }
  };
  const cancelTurn = async () => {
    if (cancelling) return;
    setCancelling(true);
    setIssue('');
    try {
      if (submitAbortRef.current) {
        submitAbortRef.current.abort();
        submitAbortRef.current = null;
      }
      const targetChat = chat ?? draftChat.current;
      if (targetChat != null) {
        let runningTurnId = last?.status === 'running' ? last.id : null;
        if (runningTurnId == null) {
          const latestTurns = await get<Turn[]>(base + '/chats/' + targetChat).catch(() => []);
          const running = latestTurns.find(item => item.status === 'running');
          if (running) runningTurnId = running.id;
        }
        if (runningTurnId != null) {
          await api.post(base + '/chats/' + targetChat + '/turns/' + runningTurnId + '/cancel');
          await Promise.all([
            qc.invalidateQueries({queryKey: ['fibot-turns', targetChat]}),
            qc.invalidateQueries({queryKey: ['fibot-trace', targetChat, runningTurnId]}),
          ]);
        }
      }
    } catch (e) {
      setIssue(err(e));
    } finally {
      setCancelling(false);
    }
  };
  return <main className="fb-chat"><header className="fb-chat-header"><div className="fb-chat-heading"><button className="fb-icon-button" aria-label={historyOpen ? 'Ocultar historial' : 'Mostrar historial'} aria-expanded={historyOpen} onClick={toggleHistory}><Menu size={19}/></button>
    {(last || face) && <ActionIllustration action="fibot" state={face} />}
    <div className="fb-chat-title"><small>FIBOT / INVESTIGACIÓN</small><h2>{last ? 'Investigación' : 'Nueva investigación'}</h2></div>
    <button className="fb-icon-button fb-new-chat" aria-label="Nueva conversación" title="Nueva conversación" onClick={() => selectChat(null)}><Plus size={18}/></button></div>
    <div className="fb-header-controls">
      <button type="button" className="fb-context-toggle" aria-expanded={contextOpen}
        onClick={() => { setContextOpen(value => !value); setApiOpen(false); }}>
        <ChevronRight size={14} className={contextOpen ? 'fb-rot-90' : ''}/> Contexto y modelo
      </button>
      <button type="button" className="fb-api-btn" aria-expanded={apiOpen}
        onClick={() => { setApiOpen(value => !value); setContextOpen(false); }}>
        <Gauge size={14}/><span>Uso de API</span>
        <ChevronDown size={13} className={apiOpen ? 'fb-rot-180' : ''}/>
      </button>
    </div>
    {contextOpen && <div className="fb-context-panel"><div className="fb-context-body">
    <small>Contexto · {context.data ? context.data.included + ' turnos previos resumidos' : 'hasta 3 turnos previos'}
      {context.data && ' · primera llamada estimada en ' + (context.data.estimate + Math.ceil(prompt.length / 3)) + ' tokens'}
      {' · presupuesto por pregunta ' + (quota.data?.turn_budget ?? '—') + ' tokens'}</small>
    {context.data?.trimmed && <small>Se redujo el historial para continuar dentro del presupuesto.</small>}
    {quota.data?.configured === false && <small>Chat · Sin proveedor configurado</small>}
    {quota.data?.auto_model && <small>Selección automática 20B / 120B según la pregunta y las fuentes. El modelo utilizado se muestra en la actividad.</small>}
    {quota.data?.rag && <small>Biblioteca · {quota.data.rag.available ? quota.data.rag.documents + ' documentos publicados' : 'No disponible'}</small>}
    {quota.data?.cloudflare && <small>Cloudflare · {quota.data.cloudflare.configured ? 'Reserva local disponible: ' + Math.floor(quota.data.cloudflare.remaining_estimated) + ' Neurons estimados' : 'Sin configurar o Free sin confirmar'}</small>}
    {quota.data?.groq_configured && (quota.data.models ?? [quota.data]).map((model, i) => <div key={model.model}>
      <small>Groq {quota.data?.auto_model ? 'disponible' : i === 0 ? 'principal' : 'respaldo'} · {model.model} · saldo local estimado 24 h: {model.remaining_24h_estimated?.toLocaleString() ?? 'sin dato'}</small>
      {model.provider && <small>Saldo informado por Groq a las {new Date(model.provider.at).toLocaleTimeString('es-AR')}
        {' · cuota por minuto: ' + (model.provider.remaining_tokens ?? '—') + ' tokens'}
        {' · cuota diaria: ' + (model.provider.remaining_requests ?? '—') + ' solicitudes'}</small>}
    </div>)}</div></div>}
    {apiOpen && <ApiUsagePanel quota={quota.data}/>}</header>
    <div className="fb-messages">
      {agents.isError && <p role="status">Inventario de agentes de Wazuh inaccesible.</p>}{turns.isError && <p role="alert">{err(turns.error)}</p>}
      {!list.length && !turns.isLoading && <p>
        {!face && <ActionIllustration action="fibot" />}
        {automatic ? 'Preguntá por la actividad general o nombrá un equipo para acotar la consulta.' : 'Preguntá sobre documentación o seleccioná agentes para consultar equipos.'}</p>}
      {list.map(t => <article key={t.id} id={'fb-turn-' + t.id} tabIndex={-1}><div className="fb-question"><small>{t.agents.length ? 'Agentes ' + t.agents.join(', ') : 'Sin alcance operativo'} · {localTime(t.created)}</small><strong>{t.prompt}</strong>{!!t.attachments?.length && <div className="flex flex-wrap gap-2 mt-2">{t.attachments.map(attachment => <SavedImage key={attachment.id} chat={chat!} attachment={attachment}/>)}</div>}</div>
        {t.scope_info && <ScopeDetail info={t.scope_info}/>}
        {t.investigation && <ResearchProgress plan={t.investigation} running={t.status === 'running'}/>}
        {t.status === 'partial' && <small className="fb-turn-badge">Resultado parcial</small>}
        {t.status === 'failed' && <small className="fb-turn-badge">Consulta interrumpida</small>}
        {t.status === 'cancelled' && <small className="fb-turn-badge fb-turn-badge-cancelled">Consulta cancelada</small>}
        {t.status === 'running' && !t.answer
          ? <div className="fb-answer fb-answer-running" role="status"><span className="fb-running-dot" aria-hidden="true"/><span>Consultando…</span></div>
          : <FibotAnswer answer={t.answer || 'Consultando…'} sources={t.results.filter(r => r.source === 'documentation').flatMap(r => r.rows as unknown as DocumentSource[])}/>}
        {t.results.map((r,i) => r.source === 'documentation' ? <DocumentResults key={i} sources={r.rows as unknown as DocumentSource[]} notice={r.notice} answer={t.answer}/> : <Output key={i} r={r} path={base + '/chats/' + chat + '/turns/' + t.id + '/results/' + i}
          openQuery={() => setDrawer({turn:t, target:{resultIndex:i, wazuhIndex:t.results.slice(0,i+1).filter(item => !!item.query).length - 1}})} save={async () => {
          await api.post(base + '/chats/' + chat + '/turns/' + t.id + '/views/' + i);
          await qc.invalidateQueries({queryKey:['fibot-views']});
        }}/>)}
        {t.investigation && ['partial','cancelled','failed'].includes(t.status) &&
          <button className="fb-resume" type="button" disabled={isWorking || dictating || !config.data}
            onClick={() => void resume(t)}>Retomar investigación en el intervalo original</button>}
        <div className="fb-response-actions">
          {t.status !== 'running' && !isWorking && <button type="button" disabled={!!prompt}
            onClick={() => {setPrompt(t.prompt);setPendingId(null);setIssue(t.attachments?.length ? 'Volvé a adjuntar las imágenes para reenviarlas.' : '');}}>
            {t.status === 'failed' ? 'Reintentar pregunta' : 'Corregir pregunta o alcance'}</button>}
          <button onClick={() => setDrawer({turn:t,target:null})}><History size={14}/> Ver actividad</button>
          {t.status !== 'running' && t.status !== 'cancelled' && <RatingButtons chat={chat!} turn={t.id} rating={t.rating} reason={t.rating_reason} comment={t.rating_comment}/>}
        </div></article>)}</div>
    <form onSubmit={e => {e.preventDefault(); void submit();}} onDragOver={e => e.preventDefault()} onDrop={e => {e.preventDefault();addImages(Array.from(e.dataTransfer.files));}}>
      {automatic && config.data && <div className="fb-scope-controls">
        <div role="group" aria-label="Alcance de la pregunta">
          {(['auto','all','manual'] as const).map(value => <button key={value} type="button" disabled={isWorking}
            aria-pressed={mode === value} onClick={() => {setMode(value); setPendingId(null);}}>
            {modeLabels[value]}</button>)}
        </div>
        <label>Respuesta <select value={config.data.preferences.detail} disabled={saving}
          onChange={e=>void changePreferences({detail:e.target.value as Preferences['detail']})}>
          <option value="brief">Breve</option><option value="normal">Normal</option><option value="technical">Técnica</option>
        </select></label>
        <label><input type="checkbox" checked={config.data.preferences.suggestions} disabled={saving}
          onChange={e=>void changePreferences({suggestions:e.target.checked})}/> Sugerencias</label>
      </div>}
      {(!automatic || mode === 'manual') && <details open={automatic || undefined}>
        <summary>Agentes · {selected.length ? selected.join(', ') : 'seleccionar'}</summary>
        {agents.isError && <p role="alert">Inventario de agentes inaccesible. <button type="button" onClick={() => agents.refetch()}>Reintentar</button></p>}
        <button type="button" onClick={() => choose(options.map(a=>a.id))}>Seleccionar todos</button>
        <button type="button" onClick={() => choose([])}>Ninguno</button>
        <div className="fb-agents">{options.map(a=><label key={a.id}><input type="checkbox" checked={selected.includes(a.id)}
          onChange={e=>choose(e.target.checked ? [...selected,a.id] : selected.filter(id=>id!==a.id))}/> {a.name} ({a.id})</label>)}</div>
      </details>}
      {automatic && config.data && <div className="fb-inventory">
        <span>{mode === 'auto' ? 'Podés escribir un nombre, alias o ID.' : mode === 'all' ?
          'Todos los agentes habilitados, incluido el gestor si está disponible.' : 'La selección limita esta conversación.'}</span>
        <button type="button" disabled={isWorking || refreshing} onClick={() => void refreshAgents()}>
          {refreshing ? 'Actualizando…' : 'Actualizar inventario'}</button>
        {config.data.stale && <span role="status">Inventario sin verificar · {localTime(config.data.version)}</span>}
      </div>}
      {config.isError && <p role="alert">No se pudo verificar el modo del servidor.
        <button type="button" onClick={()=>config.refetch()}>Reintentar</button></p>}
      <textarea aria-label="Pregunta para Fibot"
        placeholder={isWorking ? 'Fibot está procesando la respuesta…' : 'Escribí tu pregunta…'}
        value={prompt}
        onPaste={e => {const files = Array.from(e.clipboardData.files);if (files.length) {e.preventDefault();addImages(files);}}}
        onKeyDown={e => {
          if (e.key === 'Enter' && !e.shiftKey && !e.nativeEvent.isComposing) {
            e.preventDefault();
            if (canSend) void submit();
          }
        }}
        maxLength={12000} onChange={e=>{setPrompt(e.target.value);setPendingId(null);}}/>
      {!!imagePreviews.length && <div className="flex flex-wrap gap-2 mb-2">{imagePreviews.map((url,i) => <div key={url} className="relative"><img src={url} alt={imageFiles[i]?.name || 'Imagen adjunta'} className="max-h-28 max-w-40 rounded border border-surface-700 object-contain"/><button type="button" aria-label={`Quitar imagen ${i+1}`} onClick={() => setImageFiles(current => current.filter((_, index) => index !== i))} className="absolute top-1 right-1 bg-surface-900 rounded"><X size={14}/></button></div>)}</div>}
      {tooLong && <p role="alert">La pregunta tiene {prompt.length} caracteres. Acortala a 12000 para enviarla.</p>}
      <input ref={fileInputRef} type="file" accept="image/png,image/jpeg,image/webp" multiple className="sr-only"
        onChange={e => {addImages(Array.from(e.target.files || [])); e.target.value = '';}}/>
      <div className="fb-composer-bar">
        <div className="fb-composer-left">
          <div className="fb-plus-wrap" ref={menuRef}>
            <button ref={plusBtnRef} type="button" className="fb-plus-trigger" aria-label="Adjuntar imagen o dictar"
              title="Adjuntar imagen o dictar" aria-haspopup="menu" aria-expanded={menuOpen}
              disabled={isWorking || dictating} onClick={() => setMenuOpen(value => !value)}>
              <Plus size={18}/>
            </button>
            {menuOpen && <div className="fb-plus-menu" role="menu" aria-label="Opciones de entrada">
              <button type="button" role="menuitem" className="fb-plus-item" disabled={imageFiles.length >= 3}
                onClick={() => { setMenuOpen(false); fileInputRef.current?.click(); }}>
                <span className="fb-plus-item-icon"><ImagePlus size={16}/></span>
                <span className="fb-plus-item-text">
                  <strong>Adjuntar imagen</strong>
                  <small>{imageFiles.length >= 3 ? 'Máximo de 3 imágenes alcanzado' : 'PNG, JPG, WebP · máx. 3'}</small>
                </span>
              </button>
              <button type="button" role="menuitem" className="fb-plus-item"
                disabled={!!dictation.unavailable || quota.data?.groq_configured === false}
                onClick={() => { setMenuOpen(false); void dictation.start(); }}>
                <span className="fb-plus-item-icon"><Mic size={16}/></span>
                <span className="fb-plus-item-text">
                  <strong>Dictar</strong>
                  <small>{dictation.unavailable || (quota.data?.groq_configured === false ? 'Requiere Groq configurado' : `Hasta ${dictation.maxSeconds} s · Groq`)}</small>
                </span>
              </button>
            </div>}
          </div>
          {dictating && <div className="fb-dictation-pill" role="status">
            <span className={'fb-rec-dot' + (dictation.phase === 'recording' ? ' fb-rec-live' : '')} aria-hidden="true"/>
            <span className="fb-dictation-label">
              {dictation.phase === 'permission' ? 'Esperando micrófono…' :
               dictation.phase === 'transcribing' ? 'Transcribiendo…' :
               `Grabando · ${dictation.seconds} / ${dictation.maxSeconds} s`}
            </span>
            {dictation.phase === 'recording' && <button type="button" className="fb-dictation-action fb-dictation-stop" onClick={dictation.stop}>Transcribir</button>}
            <button type="button" className="fb-dictation-action" aria-label="Cancelar dictado" title="Cancelar dictado" onClick={dictation.cancel}><X size={13}/></button>
          </div>}
        </div>
        <div className="fb-composer-right">
          {isWorking
            ? <button type="button" className="fb-stop-btn" aria-label="Detener respuesta" title="Detener respuesta"
                disabled={cancelling} onClick={() => void cancelTurn()}>
                {cancelling ? <Loader2 size={16} className="fb-spin"/> : <Square size={12} fill="currentColor" strokeWidth={0}/>}
              </button>
            : <button type="submit" className="fb-send-btn" aria-label="Enviar pregunta" title="Enviar pregunta (Enter)"
                disabled={!canSend}>
                <ArrowRight size={18} strokeWidth={2.25}/>
              </button>}
        </div>
      </div>
      {dictation.error && <p role="alert">{dictation.error}</p>}
      {issue && <p role="alert">{issue}</p>}</form>
      {drawer && chat != null && <QueryDrawer key={drawer.turn.id + '-' + (drawer.target?.resultIndex ?? 'activity')} chat={chat} turn={drawer.turn} target={drawer.target} close={() => setDrawer(null)}/>}
    </main>;
}

export default function FibotPage({initialChat = null}: {initialChat?: number | null}) {
  const [chat,setChat] = useState<number | null>(initialChat);
  const [historyOpen, setHistoryOpen] = useState(false);
  const [review, setReview] = useState<ReviewTarget | null>(null);
  function openChat(id: number | null) {
    setReview(null);
    setChat(id);
    setHistoryOpen(false);
  }
  const [issue,setIssue] = useState('');
  const qc = useQueryClient();
  const chats = useQuery({queryKey:['fibot-chats'],queryFn:()=>get<Entry[]>(base+'/chats')});
  const views = useQuery({queryKey:['fibot-views'],queryFn:()=>get<Entry[]>(base+'/views')});
  const forgetChat = async (id: number, title: string) => {
    if (!window.confirm(`¿Borrar la conversación «${title}» y todas sus respuestas? El historial es compartido entre usuarios autenticados.`)) return;
    try {
      await api.delete(base+'/chats/'+id);
      if (chat === id) openChat(null);
      await Promise.all([qc.invalidateQueries({queryKey:['fibot-chats']}), qc.invalidateQueries({queryKey:['fibot-views']}), qc.invalidateQueries({queryKey:['fibot-turns']})]);
      setIssue('Conversación borrada.');
    } catch(e) {setIssue(err(e));}
  };
  const forgetAll = async () => {
    try {
      const preview = await get<{chat_ids:number[];count:number;running:number;shared:boolean}>(base+'/chats/delete-preview');
      if (!preview.count) {setIssue('No hay conversaciones para borrar.');return;}
      if (preview.running) {setIssue('Hay respuestas en curso; esperá a que terminen.');return;}
      if (!window.confirm(`¿Borrar ${preview.count} conversaciones y sus respuestas? Este historial es compartido entre usuarios autenticados.`)) return;
      await api.post(base+'/chats/delete-selected', {chat_ids:preview.chat_ids});
      openChat(null);
      await Promise.all([qc.invalidateQueries({queryKey:['fibot-chats']}), qc.invalidateQueries({queryKey:['fibot-views']}), qc.invalidateQueries({queryKey:['fibot-turns']})]);
      setIssue(`${preview.count} conversaciones borradas.`);
    } catch(e) {setIssue(err(e));}
  };
  return <div className={'fibot' + (historyOpen ? ' fb-history-open' : '')}>
    {historyOpen && <button className="fb-history-scrim" aria-label="Cerrar historial" onClick={() => setHistoryOpen(false)}/>}
    <aside className="fb-history" hidden={!historyOpen}><div className="fb-history-head"><div><small>ESPACIO DE TRABAJO</small><h1>Fibot</h1></div>
      <button className="fb-icon-button" aria-label="Ocultar historial" onClick={() => setHistoryOpen(false)}><PanelLeftClose size={18}/></button></div>
    <button className="fb-history-new" onClick={()=>openChat(null)}><Plus size={16}/> Nueva conversación</button>
    <RatedResponses openTurn={(chatId, turn) => {setChat(chatId); setReview({turn});}}/>
    <h3>Historial</h3>{chats.isError && <p>{err(chats.error)}</p>}{chats.data?.map(c=><div key={c.id} className="flex items-center gap-1"><button aria-current={chat===c.id} onClick={()=>openChat(c.id)}><Clock3 size={14}/> {c.title}</button><button className="fb-icon-button" title={`Borrar ${c.title}`} aria-label={`Borrar ${c.title}`} onClick={()=>void forgetChat(c.id,c.title)}><Trash2 size={14}/></button></div>)}
    {!!chats.data?.length && <button onClick={()=>void forgetAll()}><Trash2 size={14}/> Borrar todo el historial</button>}
    {!!views.data?.length && <h3>Actualizar vista guardada</h3>}{views.data?.map(v=><button key={v.id} onClick={async()=>{
      try {const res=await api.post(base+'/views/'+v.id+'/refresh', null,{params:{request_id:requestId()}});
        openChat(res.data.chat_id); await qc.invalidateQueries({queryKey:['fibot-turns']});setIssue('');
      } catch(e){setIssue(err(e));}
    }}>{v.title}</button>)}{issue && <p role="alert">{issue}</p>}</aside>
    <Conversation key={chat ?? 'new'} chat={chat} selectChat={openChat} review={review} toggleHistory={() => setHistoryOpen(value => !value)} historyOpen={historyOpen}/></div>;
}
