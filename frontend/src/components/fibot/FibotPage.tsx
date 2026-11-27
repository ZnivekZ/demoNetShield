import { useEffect, useRef, useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { Bar, BarChart, CartesianGrid, Cell, LabelList, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { BarChart3, Check, ChevronLeft, Clipboard, Clock3, Code2, History, Menu, PanelLeftClose, Plus, Search, Table2, X } from 'lucide-react';
import { api } from '../../services/api';
import { RatedResponses, RatingButtons, type Rating } from './ResponseRatings';
import { useDictation } from './useDictation';
import './fibot.css';
import { FibotAnswer, DocumentResults, type DocumentSource } from './FibotSources';
import { requestId } from './requestId';

type Agent = {id: string; name: string};
type Entry = {id: number; title: string};
type Row = Record<string, unknown>;
type Result = {notice?: string | null; source: string; group?: string; total_documents?: number; rows: Row[]; evidence?: Row[]; query?: Row; query_id?: string; window?: Record<string, {gte: string; lt: string}>; affected_agents?: number; other_documents?: number; scope?: string};
type Turn = {id: number; request_id: string; created: string; prompt: string; agents: string[]; status: string; answer: string; results: Result[]; rating: Rating | null; rating_reason?: string | null; rating_comment?: string};
type Step = {at: string; label: string; data: Row};
type ModelQuota = {model: string; remaining_24h_estimated?: number; provider?: {at: string; remaining_tokens?: string; remaining_requests?: string}};
type Quota = ModelQuota & {auto_model?: boolean; rag?: {available: boolean; documents: number}; groq_configured?: boolean; cloudflare?: {configured: boolean; remaining_estimated: number}; configured: boolean; turn_budget: number; models?: ModelQuota[]};
type QueryTarget = {resultIndex: number; wazuhIndex: number};
const base = '/fibot';
const get = async <T,>(url: string): Promise<T> => (await api.get<T>(url)).data;
const show = (v: unknown) => typeof v === 'object' && v !== null ? JSON.stringify(v) : String(v ?? '—');
const localTime = (iso: string) => new Date(iso).toLocaleString('es-AR', {timeZone:'America/Argentina/Buenos_Aires'});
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

function QueryDrawer({chat, turn, target, close}: {chat: number; turn: Turn; target: QueryTarget | null; close: () => void}) {
  const [tab, setTab] = useState<'request' | 'response' | 'activity'>(target ? 'request' : 'activity');
  const [copied, setCopied] = useState(false);
  const panel = useRef<HTMLDivElement>(null);
  const trace = useQuery({queryKey: ['fibot-trace', chat, turn.id, turn.status],
    queryFn: () => get<Step[]>(base + '/chats/' + chat + '/turns/' + turn.id + '/trace'),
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
  const source = r.source === 'alerts' ? 'Wazuh Alerts' : r.source === 'archives' ? 'Wazuh Archives' : r.source === 'cves' ? 'Wazuh Vulnerabilities' : r.source === 'packages' ? 'Wazuh Inventory' : r.source;
  const title = r.group === 'rule' ? 'Alertas por regla' : r.group === 'day' ? 'Actividad por día' : r.group === 'hour' ? 'Actividad por hora' : r.group === 'documents' ? 'Documentos encontrados' : `Resultados por ${r.group ?? 'fuente'}`;
  return <section className="fb-result">
    <div className="fb-result-source"><span className="fb-source-icon"><Search size={13}/></span><b>{source}</b><span className="fb-source-separator">·</span><span>{r.total_documents?.toLocaleString() ?? r.rows.length} coincidencias</span>
      {r.query && <button className="fb-query-link" onClick={openQuery}>Ver consulta <ChevronLeft size={13}/></button>}</div>
    <div className="fb-result-body"><div className="fb-result-top"><div><small>VISUALIZACIÓN DE DATOS</small><h3>{title}</h3></div>
      {chart && <div className="fb-segmented" role="tablist" aria-label="Formato del resultado">
        <button role="tab" aria-selected={tab === 'chart'} onClick={() => setTab('chart')}><BarChart3 size={14}/> Gráfico</button>
        <button role="tab" aria-selected={tab === 'table'} onClick={() => setTab('table')}><Table2 size={14}/> Tabla</button>
        <button role="tab" aria-selected={tab === 'json'} onClick={() => setTab('json')}><Code2 size={14}/> JSON</button></div>}</div>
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
    {(!chart || tab === 'table') && <Table rows={r.rows} inspect={chart ? inspect : undefined}/>}
    {chart && tab === 'json' && <pre className="fb-code">{JSON.stringify(r.rows, null, 2)}</pre>}
    </div>
    <footer className="fb-result-footer"><span>{r.rows.length} filas · {r.total_documents?.toLocaleString() ?? '—'} coincidencias</span>
    {interval && <small>Desde {localTime(interval.gte)} hasta {localTime(interval.lt)} · Buenos Aires</small>}
    {(r.scope || r.source === 'cves' || r.source === 'packages') &&
      <small>{r.scope ?? 'Inventario actual de los agentes consultados, sin intervalo temporal.'}</small>}
    {r.affected_agents != null && <small>Agentes con hallazgos · {r.affected_agents}</small>}
    {r.other_documents != null && r.other_documents > 0 && <small>Documentos en otros grupos · {r.other_documents}</small>}
    {r.query && <button onClick={()=>setDetail(detail === 'coverage' ? null : 'coverage')}>Cobertura por agente</button>}
    {r.query && <button onClick={() => save().then(() => setMsg('Vista guardada')).catch(e => setMsg(err(e)))}>Guardar vista</button>} <small>{msg}</small></footer>
    {detail && <section><b>{detail === 'coverage' ? 'Datos observados en la fuente y el período' : 'Eventos actuales de la fila · hasta 10'}</b>
      <button onClick={()=>setDetail(null)}>Cerrar</button>
      {drill.isFetching ? <p>Consultando Wazuh…</p> : drill.isError ? <p role="alert">{err(drill.error)}</p> : <Table rows={drill.data ?? []}/>}</section>}
    {!!r.evidence?.length && <details><summary>Eventos de respaldo · muestra de {r.evidence.length}</summary><Table rows={r.evidence}/></details>}
  </section>;
}

type ReviewTarget = {turn: number};
function Conversation({chat, selectChat, review, toggleHistory, historyOpen}: {chat: number | null; selectChat: (id: number | null) => void; review: ReviewTarget | null; toggleHistory: () => void; historyOpen: boolean}) {
  const qc = useQueryClient();
  const [scope, setScope] = useState<string[] | null>(null);
  const [prompt, setPrompt] = useState('');
  const [busy, setBusy] = useState(false);
  const [issue, setIssue] = useState('');
  const draftChat = useRef<number | null>(chat);
  const [pendingId, setPendingId] = useState<string | null>(null);
  const [drawer, setDrawer] = useState<{turn: Turn; target: QueryTarget | null} | null>(null);
  const dictation = useDictation(text => {
    setPrompt(draft => draft ? draft.trimEnd() + ' ' + text : text);
    setPendingId(null);
  });
  const dictating = dictation.phase !== 'idle';
  const tooLong = prompt.length > 12000;
  const agents = useQuery({queryKey: ['fibot-agents'], queryFn: async () => (await get<{data: Agent[]}>('/wazuh/agents')).data});
  const quota = useQuery({queryKey: ['fibot-quota'], queryFn: () => get<Quota>(base + '/quota'), refetchInterval: 30000});
  const turns = useQuery({queryKey: ['fibot-turns',chat], queryFn: () => get<Turn[]>(base + '/chats/' + chat),
    enabled: chat !== null, refetchInterval: q => q.state.data?.some(t => t.status === 'running') ? 1100 : false});
  const list = turns.data ?? [];
  const canFocusTurn = !!review && list.some(turn => turn.id === review.turn);
  useEffect(() => {
    if (review && canFocusTurn) document.getElementById('fb-turn-' + review.turn)?.focus();
  }, [review, canFocusTurn]);
  const last = list.at(-1);
  const options = agents.data ?? [];
  const selected = scope ?? last?.agents ?? [];
  const active = last?.status === 'running';
  const context = useQuery({
    queryKey: ['fibot-context', chat, selected, last?.id, last?.status],
    enabled: !!chat && !active,
    queryFn: async () => (await api.post<{included: number; trimmed: boolean; estimate: number}>(
      base + '/chats/' + chat + '/context', {agents:selected})).data,
  });
  const submit = async () => {
    if (!prompt.trim() || busy || active || dictating || tooLong) return;
    setBusy(true); setIssue('');
    const id = pendingId ?? requestId(); setPendingId(id);
    try {
      const dest = draftChat.current ?? (await api.post<Entry>(base + '/chats')).data.id;
      draftChat.current = dest;
      await api.post(base + '/chats/' + dest + '/turns', {prompt, agents:selected, request_id:id});
      await Promise.all([qc.invalidateQueries({queryKey:['fibot-chats']}), qc.invalidateQueries({queryKey:['fibot-turns',dest]})]);
      selectChat(dest); setPrompt(''); setPendingId(null);
    } catch(e) {setIssue(err(e));} finally {setBusy(false);}
  };
  return <main className="fb-chat"><header className="fb-chat-header"><div className="fb-chat-heading"><button className="fb-icon-button" aria-label={historyOpen ? 'Ocultar historial' : 'Mostrar historial'} aria-expanded={historyOpen} onClick={toggleHistory}><Menu size={19}/></button>
    <div className="fb-chat-title"><small>FIBOT / INVESTIGACIÓN</small><h2>{last ? 'Investigación' : 'Nueva investigación'}</h2></div>
    <button className="fb-icon-button fb-new-chat" aria-label="Nueva conversación" title="Nueva conversación" onClick={() => selectChat(null)}><Plus size={18}/></button></div>
    <details className="fb-context"><summary>Contexto y modelo</summary><div className="fb-context-body">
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
    </div>)}</div></details></header>
    <div className="fb-messages">
      {agents.isError && <p role="status">Inventario de agentes de Wazuh inaccesible.</p>}{turns.isError && <p role="alert">{err(turns.error)}</p>}
      {!list.length && !turns.isLoading && <p>Preguntá sobre documentación o conceptos generales. Seleccioná agentes cuando necesites datos de tus equipos.</p>}
      {list.map(t => <article key={t.id} id={'fb-turn-' + t.id} tabIndex={-1}><div className="fb-question"><small>{t.agents.length ? 'Agentes ' + t.agents.join(', ') : 'Sin alcance operativo'} · {new Date(t.created).toLocaleString('es-AR')}</small><strong>{t.prompt}</strong></div>
        {t.status === 'partial' && <small>Resultado parcial</small>}{t.status === 'failed' && <small>Consulta interrumpida</small>}
        <FibotAnswer answer={t.answer || 'Consultando…'} sources={t.results.filter(r => r.source === 'documentation').flatMap(r => r.rows as unknown as DocumentSource[])}/>
        {t.results.map((r,i) => r.source === 'documentation' ? <DocumentResults key={i} sources={r.rows as unknown as DocumentSource[]} notice={r.notice} answer={t.answer}/> : <Output key={i} r={r} path={base + '/chats/' + chat + '/turns/' + t.id + '/results/' + i}
          openQuery={() => setDrawer({turn:t, target:{resultIndex:i, wazuhIndex:t.results.slice(0,i+1).filter(item => !!item.query).length - 1}})} save={async () => {
          await api.post(base + '/chats/' + chat + '/turns/' + t.id + '/views/' + i);
          await qc.invalidateQueries({queryKey:['fibot-views']});
        }}/>)}
        <div className="fb-response-actions"><button onClick={() => setDrawer({turn:t,target:null})}><History size={14}/> Ver actividad</button>
          {t.status !== 'running' && <RatingButtons chat={chat!} turn={t.id} rating={t.rating} reason={t.rating_reason} comment={t.rating_comment}/>}
        </div></article>)}</div>
    <form onSubmit={e => {e.preventDefault(); void submit();}}>
      <details><summary>Agentes · {selected.length ? selected.join(', ') : 'seleccionar'}</summary>
        {agents.isError && <p role="alert">Inventario Wazuh no disponible. <button type="button" onClick={() => agents.refetch()}>Reintentar</button></p>}
        <button type="button" onClick={() => setScope(options.map(a=>a.id))}>Todos</button> <button type="button" onClick={() => setScope([])}>Ninguno</button>
        <div className="fb-agents">{options.map(a=><label key={a.id}><input type="checkbox" checked={selected.includes(a.id)}
          onChange={e=>setScope(e.target.checked ? [...selected,a.id] : selected.filter(id=>id!==a.id))}/> {a.name} ({a.id})</label>)}</div></details>
      <textarea aria-label="Pregunta para Fibot" placeholder="Preguntá sobre documentación o sobre los agentes seleccionados…" value={prompt}
        maxLength={12000} onChange={e=>{setPrompt(e.target.value);setPendingId(null);}}/>
      {tooLong && <p role="alert">La pregunta tiene {prompt.length} caracteres. Acortala a 12000 para enviarla.</p>}
      <div className="fb-composer-actions">
        <button className="fb-primary" type="submit" disabled={active || busy || dictating || tooLong || !prompt.trim() || quota.data?.configured === false}>Enviar pregunta</button>
        {!dictating && <button type="button" disabled={busy || !!dictation.unavailable || quota.data?.groq_configured === false}
          onClick={dictation.start}>Dictar</button>}
        {dictation.phase === 'recording' && <button type="button" onClick={dictation.stop}>Detener y transcribir</button>}
        {dictating && <button type="button" onClick={dictation.cancel}>Cancelar dictado</button>}
      </div>
      <small role="status">{dictation.unavailable ||
        (dictation.phase === 'permission' ? 'Esperando permiso de micrófono…' :
          dictation.phase === 'transcribing' ? 'Transcribiendo con Groq…' :
          dictation.phase === 'recording' ? `Grabando · ${dictation.seconds} / ${dictation.maxSeconds} s` :
          `Al detener la grabación o llegar a ${dictation.maxSeconds} s, el audio se envía a Groq.`)}</small>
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
  return <div className={'fibot' + (historyOpen ? ' fb-history-open' : '')}>
    {historyOpen && <button className="fb-history-scrim" aria-label="Cerrar historial" onClick={() => setHistoryOpen(false)}/>}
    <aside className="fb-history" hidden={!historyOpen}><div className="fb-history-head"><div><small>ESPACIO DE TRABAJO</small><h1>Fibot</h1></div>
      <button className="fb-icon-button" aria-label="Ocultar historial" onClick={() => setHistoryOpen(false)}><PanelLeftClose size={18}/></button></div>
    <button className="fb-history-new" onClick={()=>openChat(null)}><Plus size={16}/> Nueva conversación</button>
    <RatedResponses openTurn={(chatId, turn) => {setChat(chatId); setReview({turn});}}/>
    <h3>Historial</h3>{chats.isError && <p>{err(chats.error)}</p>}{chats.data?.map(c=><button key={c.id} aria-current={chat===c.id} onClick={()=>openChat(c.id)}><Clock3 size={14}/> {c.title}</button>)}
    {!!views.data?.length && <h3>Actualizar vista guardada</h3>}{views.data?.map(v=><button key={v.id} onClick={async()=>{
      try {const res=await api.post(base+'/views/'+v.id+'/refresh', null,{params:{request_id:requestId()}});
        openChat(res.data.chat_id); await qc.invalidateQueries({queryKey:['fibot-turns']});setIssue('');
      } catch(e){setIssue(err(e));}
    }}>{v.title}</button>)}{issue && <p role="alert">{issue}</p>}</aside>
    <Conversation key={chat ?? 'new'} chat={chat} selectChat={openChat} review={review} toggleHistory={() => setHistoryOpen(value => !value)} historyOpen={historyOpen}/></div>;
}
