import { useEffect, useRef, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Link, useSearchParams } from 'react-router-dom';
import { Bot, CalendarDays, RefreshCw, Save, ShieldCheck, ShieldQuestion, SlidersHorizontal } from 'lucide-react';
import { candidateApi } from '../../services/candidateApi';
import type { CandidateRow, CandidateRule, CandidateRuleInput } from '../../services/candidateApi';

const todayART = () => {
  const parts = new Intl.DateTimeFormat('en-US', { timeZone: 'America/Argentina/Buenos_Aires', year: 'numeric', month: '2-digit', day: '2-digit' }).formatToParts(new Date());
  const value = (type: string) => parts.find(part => part.type === type)?.value || '';
  return `${value('year')}-${value('month')}-${value('day')}`;
};

const emptyRule: CandidateRuleInput = {
  name: '', category: 'custom', sources: 'both', decision_mode: 'ai', enabled: true,
  min_level: 0, min_count: 5, window_minutes: 10, pattern: '', rule_ids: [],
};

const parseUtcMs = (value: string | null | undefined): number | null => {
  if (!value) return null;
  const ms = Date.parse(/(?:Z|[+-]\d{2}:?\d{2})$/.test(value) ? value : `${value}Z`);
  return Number.isNaN(ms) ? null : ms;
};

const formatTime = (value: string | null | undefined) => value
  ? new Date(/(?:Z|[+-]\d{2}:?\d{2})$/.test(value) ? value : `${value}Z`).toLocaleString('es-AR', { timeZone: 'America/Argentina/Buenos_Aires' })
  : '—';

const json = (value: unknown) => JSON.stringify(value, null, 2);
const statusLabels: Record<string, string> = {
  sin_evaluar: 'Sin evaluar', bajo_umbral: 'Bajo umbral', sin_regla: 'Sin regla aplicable',
  pendiente_revision: 'Pendiente de revisión', no_recomendada: 'No recomendada',
  cumple_criterio: 'Cumple criterio', excluida: 'Excluida de bloqueo',
};
const statusStyle = (status: string) => status === 'cumple_criterio'
  ? 'bg-red-900 text-red-200' : status === 'bajo_umbral'
    ? 'bg-amber-900 text-amber-200' : 'bg-surface-700 text-surface-200';
const simpleReason = (row: CandidateRow) => row.status === 'cumple_criterio'
  ? 'Alcanzó el criterio de recomendación. No se aplicó un bloqueo.'
  : row.status_reason || 'Se registró la alerta; todavía no hay una decisión.';
const reputationPath = (ip: string) => `/reputation?${new URLSearchParams({ ip })}`;

export default function BlockCandidatesPage() {
  const [searchParams] = useSearchParams();
  const initialIp = searchParams.get('ip');
  const qc = useQueryClient();
  const [viewMode, setViewMode] = useState<'simple' | 'detailed'>(initialIp ? 'detailed' : 'simple');
  const [tab, setTab] = useState<'daily' | 'rules' | 'config'>('daily');
  const [day, setDay] = useState(todayART);
  const [page, setPage] = useState(1);
  const [recentMinutes, setRecentMinutes] = useState<number | null>(null);
  const [customWindow, setCustomWindow] = useState(false);
  const [customMinutes, setCustomMinutes] = useState('60');
  const [statusFilter, setStatusFilter] = useState('');
  const [agentFilter, setAgentFilter] = useState('');
  const [minLevelFilter, setMinLevelFilter] = useState('');
  const previousToday = useRef(todayART());
  const historyRef = useRef<HTMLDivElement>(null);
  const [ip, setIp] = useState<string | null>(initialIp);
  const [ipSearch, setIpSearch] = useState(initialIp || '');
  const [evaluationId, setEvaluationId] = useState<number | null>(null);
  const [promptInput, setPrompt] = useState<string | null>(null);
  const [pollSecondsInput, setPollSeconds] = useState<number | null>(null);
  const [includedAgentsInput, setIncludedAgents] = useState<string | null>(null);
  const [excludedAgentsInput, setExcludedAgents] = useState<string | null>(null);
  const [excludedIpsInput, setExcludedIps] = useState<string | null>(null);
  const [editingRule, setEditingRule] = useState<number | null>(null);
  const [ruleDraft, setRuleDraft] = useState<CandidateRuleInput>(emptyRule);
  const [ruleIdsText, setRuleIdsText] = useState('');
  const [formMessage, setFormMessage] = useState('');
  const [nowMs, setNowMs] = useState(() => Date.now());

  const config = useQuery({ queryKey: ['candidates', 'config'], queryFn: candidateApi.config, refetchInterval: 15_000 });
  const days = useQuery({ queryKey: ['candidates', 'days'], queryFn: candidateApi.days, refetchInterval: 15_000 });
  const daily = useQuery({ queryKey: ['candidates', 'daily', day, page, statusFilter, agentFilter, minLevelFilter, recentMinutes],
    queryFn: () => candidateApi.daily(day, page, statusFilter, agentFilter, minLevelFilter, recentMinutes), refetchInterval: 15_000 });
  const rules = useQuery({ queryKey: ['candidates', 'rules'], queryFn: candidateApi.rules, enabled: viewMode === 'detailed' && tab === 'rules' });
  const history = useQuery({ queryKey: ['candidates', 'history', ip], queryFn: () => candidateApi.history(ip!), enabled: viewMode === 'detailed' && !!ip, refetchInterval: 15_000 });
  const evaluation = useQuery({ queryKey: ['candidates', 'evaluation', evaluationId], queryFn: () => candidateApi.evaluation(evaluationId!), enabled: viewMode === 'detailed' && evaluationId !== null });
  const scanStatus = useQuery({ queryKey: ['candidates', 'scan-status'], queryFn: candidateApi.scanStatus, refetchInterval: 5000 });
  const sources = useQuery({ queryKey: ['candidates', 'sources'], queryFn: candidateApi.sources, enabled: viewMode === 'detailed' && tab === 'daily', refetchInterval: 30_000 });
  const missing = useQuery({ queryKey: ['candidates', 'missing-origin', day], queryFn: () => candidateApi.missingOrigin(day), enabled: viewMode === 'detailed' && tab === 'daily' && recentMinutes === null, refetchInterval: 15_000 });
  const prompt = promptInput ?? config.data?.prompt_text ?? '';
  const pollSeconds = pollSecondsInput ?? config.data?.poll_seconds ?? 60;
  const includedAgents = includedAgentsInput ?? config.data?.included_agent_ids.join(', ') ?? '';
  const excludedAgents = excludedAgentsInput ?? config.data?.excluded_agent_ids.join(', ') ?? '';
  const excludedIps = excludedIpsInput ?? config.data?.excluded_ips.join(', ') ?? '';
  const cursorMs = parseUtcMs(config.data?.cursor_at);
  const liveLagSeconds = (() => {
    if (!config.data?.enabled) return null;
    if (typeof config.data.live_backlog_seconds === 'number') {
      const elapsedSinceFetch = config.dataUpdatedAt > 0 ? Math.max(0, Math.floor((nowMs - config.dataUpdatedAt) / 1000)) : 0;
      return Math.max(0, config.data.live_backlog_seconds + elapsedSinceFetch);
    }
    if (cursorMs !== null) {
      return Math.max(0, Math.floor((nowMs - cursorMs) / 1000));
    }
    return null;
  })();
  const lagWarningThreshold = Math.max(config.data?.poll_seconds ?? 60, 60) + 30;

  useEffect(() => {
    const timer = window.setInterval(() => {
      setNowMs(Date.now());
      const today = todayART();
      if (today !== previousToday.current) {
        const yesterday = previousToday.current;
        previousToday.current = today;
        setDay(current => current === yesterday ? today : current);
      }
    }, 5_000);
    return () => window.clearInterval(timer);
  }, []);

  useEffect(() => {
    if (!scanStatus.data?.running && scanStatus.data?.result) {
      void qc.invalidateQueries({ queryKey: ['candidates', 'daily'] });
      void qc.invalidateQueries({ queryKey: ['candidates', 'days'] });
      void qc.invalidateQueries({ queryKey: ['candidates', 'config'] });
      if (ip) void qc.invalidateQueries({ queryKey: ['candidates', 'history', ip] });
    }
  }, [scanStatus.data?.running, scanStatus.data?.result, qc, ip]);

  useEffect(() => {
    if (viewMode === 'detailed' && ip) historyRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
  }, [viewMode, ip]);

  const scan = useMutation({ mutationFn: () => candidateApi.scan(day), onSuccess: () => { setFormMessage('Análisis iniciado.'); void scanStatus.refetch(); }, onError: (error: Error) => setFormMessage(error.message) });
  const quickScan = useMutation({ mutationFn: () => candidateApi.scan(todayART(), 20), onSuccess: () => { setDay(todayART()); setFormMessage('Lectura de los últimos 20 minutos iniciada.'); void scanStatus.refetch(); }, onError: (error: Error) => setFormMessage(error.message) });
  const saveConfig = useMutation({ mutationFn: candidateApi.updateConfig, onSuccess: () => { setFormMessage('Configuración guardada.'); void qc.invalidateQueries({ queryKey: ['candidates', 'config'] }); }, onError: (error: Error) => setFormMessage(error.message) });
  const saveRule = useMutation({ mutationFn: (input: CandidateRuleInput) => editingRule === null ? candidateApi.createRule(input) : candidateApi.updateRule(editingRule, input),
    onSuccess: () => { setFormMessage('Regla guardada.'); setEditingRule(null); setRuleDraft(emptyRule); setRuleIdsText(''); void qc.invalidateQueries({ queryKey: ['candidates', 'rules'] }); },
    onError: (error: Error) => setFormMessage(error.message) });

  const edit = (rule: CandidateRule) => {
    const { id: _id, version: _version, ...input } = rule;
    void _id; void _version;
    setEditingRule(rule.id); setRuleDraft(input); setRuleIdsText(rule.rule_ids.join(', ')); setFormMessage('');
  };
  const updateRule = <K extends keyof CandidateRuleInput>(key: K, value: CandidateRuleInput[K]) => setRuleDraft(old => ({ ...old, [key]: value }));
  const splitAgents = (value: string) => value.split(',').map(item => item.trim()).filter(Boolean);
  const selectWindow = (minutes: number | null, custom = false) => {
    setCustomWindow(custom);
    setRecentMinutes(minutes);
    setPage(1);
    setIp(null);
    setEvaluationId(null);
  };
  const applyCustomWindow = () => {
    const minutes = Number(customMinutes);
    if (Number.isInteger(minutes) && minutes >= 1 && minutes <= 1440) selectWindow(minutes, true);
  };

  return (
    <div className="p-6 space-y-6 max-w-[1600px] mx-auto text-surface-100">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold flex items-center gap-2"><ShieldCheck className="text-brand-400" /> Candidatas a bloqueo</h1>
          <p className="text-sm text-surface-400 mt-1">IP observadas en alertas Wazuh. Esta pantalla no bloquea direcciones.</p>
        </div>
        <div className="flex items-center gap-3">
          <div role="group" aria-label="Vista de candidatas" className="flex rounded-lg border border-surface-700 p-1 bg-surface-900 text-sm">
            <button type="button" aria-pressed={viewMode === 'simple'} onClick={() => { setViewMode('simple'); setTab('daily'); }} className={`rounded px-3 py-1.5 ${viewMode === 'simple' ? 'bg-brand-600 text-white' : 'text-surface-400'}`}>Vista simple</button>
            <button type="button" aria-pressed={viewMode === 'detailed'} onClick={() => setViewMode('detailed')} className={`rounded px-3 py-1.5 ${viewMode === 'detailed' ? 'bg-brand-600 text-white' : 'text-surface-400'}`}>Vista detallada</button>
          </div>
        </div>
      </div>

      {viewMode === 'detailed' && <div className="flex gap-2 border-b border-surface-800 pb-2">
        {([['daily', 'Por día', CalendarDays], ['rules', 'Reglas', SlidersHorizontal], ['config', 'Configuración e IA', Bot]] as const).map(([key, label, Icon]) => (
          <button key={key} onClick={() => setTab(key)} className={`flex items-center gap-2 px-3 py-2 rounded-lg text-sm ${tab === key ? 'bg-brand-600 text-white' : 'text-surface-400 hover:bg-surface-800'}`}><Icon size={16} />{label}</button>
        ))}
      </div>}

      {formMessage && <div role="status" className="text-sm bg-surface-900 border border-surface-700 rounded-lg p-3">{formMessage}</div>}

      {tab === 'daily' && <div data-refresh="candidates.daily" className="space-y-5">
        {viewMode === 'simple' && <div className="flex flex-wrap gap-2 items-center justify-between rounded-xl border border-surface-800 bg-surface-900 p-4 text-sm">
          <span>{config.data?.enabled ? 'Monitoreo automático activo' : 'Monitoreo automático pausado'} · {recentMinutes === null
            ? `${days.data?.find(item => item.day === day)?.count ?? daily.data?.length ?? '—'} IP observadas el ${day}`
            : `${daily.data?.length ?? '—'} IP mostradas en los últimos ${recentMinutes} min · página ${page}`}</span>
          <span className="text-surface-400">
            Última sincronización: {formatTime(config.data?.cursor_at)}
            {liveLagSeconds !== null && liveLagSeconds > lagWarningThreshold && (
              <span className="ml-2 text-amber-300">· Atraso actual: {Math.ceil(liveLagSeconds / 60)} min</span>
            )}
          </span>
        </div>}
        {viewMode === 'detailed' && <div className="bg-surface-900 border border-surface-800 rounded-xl p-4 space-y-3">
          <div className="flex items-center justify-between gap-3"><h2 className="font-semibold text-sm">Recepción desde Wazuh Indexer</h2><button onClick={() => void sources.refetch()} className="text-xs text-brand-300 flex items-center gap-1"><RefreshCw size={13} /> Actualizar</button></div>
          <div className="grid gap-3 md:grid-cols-2">{sources.data?.map(source => <div key={source.source} className="border border-surface-700 rounded-lg p-3 text-sm">
            <div className="flex justify-between gap-2"><strong className="capitalize">{source.source}</strong><span className={source.status === 'receiving' ? 'text-green-400' : source.status === 'error' ? 'text-red-400' : 'text-amber-300'}>{source.status === 'receiving' ? 'Llegando' : source.status === 'error' ? 'Error' : 'Sin eventos recientes'}</span></div>
            {source.error ? <p className="text-red-400 text-xs mt-2">{source.error}</p> : <><p className="mt-2">Últimos 15 min: <b>{source.last_15m?.toLocaleString('es-AR') ?? '—'}</b> · Últimas 24 h: <b>{source.last_24h?.toLocaleString('es-AR') ?? '—'}</b></p>
              <p className="text-xs text-surface-400 mt-1">Último evento: {source.latest_at ? formatTime(source.latest_at) : '—'} · Con IP reconocible en muestra: {source.sample_with_ip}/{source.sample_size}</p>
              <p className="text-xs text-surface-500 mt-1">Agentes en muestra: {source.sample_agents.join(', ') || '—'}</p></>}
          </div>)}</div>
          {sources.isLoading && <p className="text-xs text-surface-400">Consultando el Indexer…</p>}
          {sources.isError && <p className="text-xs text-red-400">No se pudo consultar el estado de las fuentes.</p>}
          <p className="text-xs text-surface-500">Cada IP de origen reconocible en alertas aparece automáticamente, aunque esté bajo el umbral. Última sincronización: {formatTime(config.data?.cursor_at)}.</p>
          {liveLagSeconds !== null && liveLagSeconds > lagWarningThreshold && <p className="text-xs text-amber-300">Recuperando eventos atrasados: {Math.ceil(liveLagSeconds / 60)} minutos de atraso actual.</p>}
          {recentMinutes === null && !!missing.data?.count && <details className="text-xs text-amber-300"><summary>{missing.data.count} alertas del día sin IP de origen identificable</summary><div className="mt-2 max-h-32 overflow-auto">{missing.data.examples.map(item=><p key={item.ref}>{formatTime(item.at)} · agente {item.agent_id} · nivel {item.level} · {item.description} · ref {item.ref}</p>)}</div></details>}
        </div>}
        <div className="space-y-2">
          <div role="group" aria-label="Intervalo de candidatas" className="flex flex-wrap items-center gap-2 text-sm">
            <span className="text-surface-400">Mostrar</span>
            <button type="button" aria-pressed={recentMinutes === null} onClick={() => selectWindow(null)} className={`rounded-lg border px-3 py-2 ${recentMinutes === null ? 'border-brand-400 bg-brand-600 text-white' : 'border-surface-700 text-surface-300'}`}>Por día</button>
            {[5, 10, 15, 30].map(minutes => <button key={minutes} type="button" aria-pressed={!customWindow && recentMinutes === minutes} onClick={() => selectWindow(minutes)} className={`rounded-lg border px-3 py-2 ${!customWindow && recentMinutes === minutes ? 'border-brand-400 bg-brand-600 text-white' : 'border-surface-700 text-surface-300'}`}>{minutes} min</button>)}
            <button type="button" aria-pressed={customWindow} onClick={() => { const minutes = Number(customMinutes); selectWindow(Number.isInteger(minutes) && minutes >= 1 && minutes <= 1440 ? minutes : 60, true); }} className={`rounded-lg border px-3 py-2 ${customWindow ? 'border-brand-400 bg-brand-600 text-white' : 'border-surface-700 text-surface-300'}`}>Personalizado</button>
            {customWindow && <form onSubmit={event => { event.preventDefault(); applyCustomWindow(); }} className="flex items-center gap-2">
              <label className="text-surface-400">Minutos <input aria-label="Minutos personalizados" type="number" min="1" max="1440" step="1" required value={customMinutes} onChange={event => setCustomMinutes(event.target.value)} className="ml-1 w-20 rounded-lg border border-surface-700 bg-surface-900 px-2 py-2 text-surface-100" /></label>
              <button type="submit" className="rounded-lg border border-brand-500 px-3 py-2 text-brand-300">Aplicar</button>
            </form>}
          </div>
          {recentMinutes !== null && <p className="text-xs text-surface-400">IP con alertas Wazuh en los últimos {recentMinutes} minutos. Se actualiza cada 15 segundos. Las alertas de cada ficha son del día indicado; los intentos y el estado corresponden a su evaluación guardada.</p>}
        </div>
        <div className="flex flex-wrap items-center gap-3">
          {recentMinutes === null && <label className="text-sm">Día <input type="date" value={day} max={todayART()} onChange={event => { setDay(event.target.value); setPage(1); setIp(null); setEvaluationId(null); }} className="ml-2 bg-surface-900 border border-surface-700 rounded-lg px-3 py-2 text-surface-100" /></label>}
          <select aria-label="Filtrar por estado" value={statusFilter} onChange={event => {setStatusFilter(event.target.value);setPage(1);}} className="bg-surface-900 border border-surface-700 rounded-lg px-3 py-2 text-sm"><option value="">Todos los estados</option>{[['sin_evaluar','Sin evaluar'],['bajo_umbral','Bajo umbral'],['sin_regla','Sin regla'],['pendiente_revision','Pendiente'],['no_recomendada','No recomendada'],['cumple_criterio','Cumple criterio'],['excluida','Excluida']].map(([value,label])=><option key={value} value={value}>{label}</option>)}</select>
          {viewMode === 'detailed' && <><input aria-label="Filtrar por agente" placeholder="ID de agente" value={agentFilter} onChange={event => {setAgentFilter(event.target.value);setPage(1);}} className="bg-surface-900 border border-surface-700 rounded-lg px-3 py-2 text-sm w-28"/>
          <input aria-label="Nivel mínimo" type="number" min="0" max="16" placeholder="Nivel ≥" value={minLevelFilter} onChange={event => {setMinLevelFilter(event.target.value);setPage(1);}} className="bg-surface-900 border border-surface-700 rounded-lg px-3 py-2 text-sm w-24"/></>}
          {scanStatus.data?.running && <span className="text-sm text-brand-300">Analizando eventos…</span>}
          {scanStatus.data?.error && <span className="text-sm text-red-400">{scanStatus.data.error}</span>}
          {viewMode === 'detailed' && <form onSubmit={event => { event.preventDefault(); setIp(ipSearch.trim()); setEvaluationId(null); }} className="flex gap-2 ml-auto">
            <input aria-label="Buscar historial de IP" placeholder="Historial de IP" value={ipSearch} onChange={event => setIpSearch(event.target.value)} className="bg-surface-900 border border-surface-700 rounded-lg px-3 py-2 text-sm" />
            <button className="border border-surface-700 rounded-lg px-3 py-2 text-sm">Buscar</button>
          </form>}
        </div>
        {config.data?.last_error && <p className="text-sm text-red-400">Último análisis falló: {config.data.last_error}</p>}
        {viewMode === 'detailed' && <>{Array.isArray(config.data?.last_run?.warnings) && (config.data.last_run.warnings as string[]).map(warning => <p key={warning} className="text-sm text-amber-300">{warning}</p>)}
        {recentMinutes === null && <div className="flex flex-wrap gap-2 text-xs">{days.data?.slice(0, 30).map(item => <button key={item.day} onClick={() => {setDay(item.day);setPage(1);}} className={`px-3 py-1.5 rounded-full border ${day === item.day ? 'border-brand-400 text-brand-300' : 'border-surface-700 text-surface-400'}`}>{item.day} · {item.count}</button>)}</div>}</>}
        {viewMode === 'simple' && <div className="ns-results space-y-2" aria-label="IP observadas">
          {daily.data?.map(row => <div key={row.id} className="rounded-xl border border-surface-800 bg-surface-900 p-4 hover:border-brand-500">
            <div className="flex flex-wrap items-center justify-between gap-2"><div className="flex flex-wrap items-center gap-3"><span className="font-mono font-semibold text-brand-300">{row.ip}</span><Link to={reputationPath(row.ip)} className="inline-flex items-center gap-1 rounded border border-brand-500 px-2 py-1 text-xs text-brand-300 hover:bg-brand-600 hover:text-white"><ShieldQuestion size={13} />Consulta reputación</Link></div><span className={`rounded px-2 py-1 text-xs ${statusStyle(row.status)}`}>{statusLabels[row.status] || row.status}</span></div>
            <p className="mt-2 text-sm text-surface-200">{simpleReason(row)}</p>
            <div className="mt-2 flex flex-wrap justify-between gap-2 text-xs text-surface-400"><span>{row.observed_count} alertas del día {row.day} · Última: {formatTime(row.last_seen)}</span><button type="button" onClick={() => { setIp(row.ip); setEvaluationId(null); setViewMode('detailed'); }} className="text-brand-300 hover:text-brand-200">Ver detalle →</button></div>
          </div>)}
        </div>}
        {viewMode === 'detailed' && <div className="bg-surface-900 border border-surface-800 rounded-xl overflow-x-auto">
          <table className="w-full text-sm"><thead className="text-surface-400 text-left bg-surface-800/50"><tr>{['IP', 'Estado', 'Primera / última hora', 'Motivos', 'Agentes', 'Origen', 'Alertas / intentos', 'Reincidencia'].map(label => <th key={label} className="p-3 font-medium">{label}</th>)}</tr></thead>
            <tbody>{daily.data?.map(row => <tr key={row.id} className="border-t border-surface-800 hover:bg-surface-800/40 cursor-pointer" onClick={() => { setIp(row.ip); setEvaluationId(null); }}>
              <td className="p-3 font-mono text-brand-300"><span className="block">{row.ip}</span><Link to={reputationPath(row.ip)} onClick={event => event.stopPropagation()} className="mt-1 inline-flex items-center gap-1 rounded border border-brand-500 px-2 py-1 font-sans text-xs text-brand-300 hover:bg-brand-600 hover:text-white"><ShieldQuestion size={13} />Consulta reputación</Link></td>
              <td className="p-3 min-w-[180px]"><span className={`inline-block rounded px-2 py-1 text-xs ${statusStyle(row.status)}`}>{statusLabels[row.status] || row.status}</span>{row.legacy_coverage && <span className="ml-1 text-xs text-amber-300">Histórico parcial</span>}<div className="text-xs text-surface-400 mt-1">{row.status_reason}</div></td>
              <td className="p-3 whitespace-nowrap">{formatTime(row.first_seen)}<br />{formatTime(row.last_seen)}</td>
              <td className="p-3 min-w-[250px]">{row.reasons.join('; ') || '—'}</td><td className="p-3">{row.agent_names.join(', ')}</td>
              <td className="p-3">{row.decision_source === 'observation' ? 'Alerta Wazuh' : row.decision_source === 'automatic+ai' ? 'Automático + IA' : row.decision_source === 'ai' ? 'IA' : 'Automático'}<br /><span className="text-xs text-surface-500">{row.sources.join(', ')}</span></td>
              <td className="p-3">{row.observed_count} alertas del día {row.day}<br />{row.attempt_count === null ? 'Intentos sin confirmar' : `${row.attempt_count}${row.threshold_count ? `/${row.threshold_count}` : ''} intentos`}<br /><span className="text-xs text-surface-500">Nivel máximo {row.max_level}</span></td><td className="p-3">{row.days_seen} día(s)</td>
            </tr>)}</tbody></table>
        </div>}
        {daily.isLoading && <p className="p-4 text-sm text-surface-400">Cargando…</p>}
        {daily.isError && <p className="p-4 text-sm text-red-400">No se pudo cargar el listado.</p>}
        {daily.data?.length === 0 && <p className="p-4 text-sm text-surface-400">{recentMinutes === null ? 'No hay IP observadas para este día. Revisá el estado de recepción y sincronización.' : `No hay IP con alertas registradas en los últimos ${recentMinutes} minutos.`}</p>}
        <div className="flex items-center gap-3 text-sm"><button disabled={page <= 1} onClick={()=>setPage(value=>value-1)} className="border border-surface-700 rounded px-3 py-1 disabled:opacity-40">Anterior</button><span>Página {page}</span><button disabled={(daily.data?.length ?? 0) < 100} onClick={()=>setPage(value=>value+1)} className="border border-surface-700 rounded px-3 py-1 disabled:opacity-40">Siguiente</button></div>
        {viewMode === 'detailed' && ip && <div ref={historyRef} className="bg-surface-900 border border-surface-800 rounded-xl p-5 space-y-4">
          <div className="flex justify-between"><h2 className="text-lg font-semibold">Historial de {ip}</h2><button onClick={() => { setIp(null); setEvaluationId(null); }} className="text-sm text-surface-400">Cerrar</button></div>
          <p className="text-sm text-surface-400">{history.data?.days_seen ?? '…'} días con observaciones. Se conservan también las evaluaciones sin recomendación.</p>
          {history.isError && <p className="text-sm text-red-400">IP inválida o no se pudo cargar el historial.</p>}
          <div className="space-y-2">{history.data?.evaluations.map(item => <button key={item.id} onClick={() => setEvaluationId(item.id)} className={`w-full text-left border rounded-lg p-3 text-sm ${evaluationId === item.id ? 'border-brand-400' : 'border-surface-700'}`}>
            <span className={item.decision === 'SI' ? 'text-green-400 font-bold' : 'text-surface-400 font-bold'}>{item.decision_source === 'fallback' ? 'PENDIENTE' : item.decision}</span> · {item.day} · {formatTime(item.decided_at)} · {item.rule_name} · {item.decision_source === 'ai' ? 'IA' : item.decision_source === 'fallback' ? 'IA no disponible' : 'Automático'}<br /><span className="text-surface-300">{item.reason}</span>
          </button>)}</div>
          {evaluation.data && <div className="space-y-3 border-t border-surface-700 pt-4">
            <h3 className="font-semibold">Evaluación #{evaluation.data.id}</h3>
            <p className="text-sm">{evaluation.data.decision} · {evaluation.data.reason}</p>
            {evaluation.data.technical_reason && <p className="text-sm text-amber-300">Motivo técnico: {evaluation.data.technical_reason}</p>}
            <p className="text-xs text-surface-400">Modelo: {evaluation.data.ai_model || '—'} · Prompt versión {evaluation.data.prompt_version || '—'} · {evaluation.data.event_count} eventos</p>
            <details open><summary className="cursor-pointer text-sm">Datos exactos enviados a la IA / evidencia de regla</summary><pre className="mt-2 p-3 bg-surface-950 rounded-lg overflow-auto text-xs max-h-96">{json(evaluation.data.payload)}</pre></details>
            {evaluation.data.prompt_snapshot && <details><summary className="cursor-pointer text-sm">Instrucción exacta usada</summary><pre className="mt-2 p-3 bg-surface-950 rounded-lg overflow-auto whitespace-pre-wrap text-xs max-h-96">{evaluation.data.prompt_snapshot}</pre></details>}
            {evaluation.data.ai_response && <details><summary className="cursor-pointer text-sm">Respuesta completa de Groq</summary><pre className="mt-2 p-3 bg-surface-950 rounded-lg overflow-auto text-xs max-h-96">{json(evaluation.data.ai_response)}</pre></details>}
            <details><summary className="cursor-pointer text-sm">Regla aplicada</summary><pre className="mt-2 p-3 bg-surface-950 rounded-lg overflow-auto text-xs">{json(evaluation.data.rule_snapshot)}</pre></details>
          </div>}
        </div>}
      </div>}

      {tab === 'rules' && <div className="space-y-5">
        <p className="text-sm text-surface-400">Las reglas se aplican a todos los agentes incluidos. Los fallos se cuentan dentro de la ventana indicada; alertas y archives del mismo evento se deduplican.</p>
        <div className="grid gap-3 md:grid-cols-2">{rules.data?.map(rule => <div key={rule.id} className="bg-surface-900 border border-surface-800 rounded-xl p-4">
          <div className="flex justify-between gap-3"><h3 className="font-medium">{rule.name}</h3><button onClick={() => edit(rule)} className="text-sm text-brand-300">Editar</button></div>
          <p className="text-xs text-surface-400 mt-2">{rule.enabled ? 'Activa' : 'Pausada'} · {rule.category} · {rule.sources} · {rule.decision_mode === 'ai' ? 'IA' : 'Automático'} · {rule.min_count} {['ssh', 'windows', 'web'].includes(rule.category) ? 'intentos' : 'alertas'} / {rule.window_minutes} min · nivel ≥{rule.min_level} · versión {rule.version}</p>
          {rule.pattern && <p className="font-mono text-xs mt-2">{rule.pattern}</p>}
        </div>)}</div>
        <form onSubmit={event => { event.preventDefault(); setFormMessage(''); saveRule.mutate({ ...ruleDraft, rule_ids: splitAgents(ruleIdsText) }); }} className="bg-surface-900 border border-surface-800 rounded-xl p-5 space-y-4">
          <h2 className="font-semibold">{editingRule === null ? 'Nueva regla' : `Editar regla #${editingRule}`}</h2>
          <div className="grid md:grid-cols-3 gap-3">
            <label className="text-xs">Nombre<input required value={ruleDraft.name} onChange={e => updateRule('name', e.target.value)} className="w-full mt-1 bg-surface-950 border border-surface-700 rounded-lg p-2 text-sm" /></label>
            <label className="text-xs">Categoría<select value={ruleDraft.category} onChange={e => updateRule('category', e.target.value as CandidateRuleInput['category'])} className="w-full mt-1 bg-surface-950 border border-surface-700 rounded-lg p-2 text-sm">{['custom', 'ssh', 'windows', 'web', 'critical'].map(x => <option key={x}>{x}</option>)}</select></label>
            <label className="text-xs">Fuente<select value={ruleDraft.sources} onChange={e => updateRule('sources', e.target.value as CandidateRuleInput['sources'])} className="w-full mt-1 bg-surface-950 border border-surface-700 rounded-lg p-2 text-sm"><option value="both">alerts + archives</option><option value="alerts">alerts</option><option value="archives">archives</option></select></label>
            <label className="text-xs">Decisión<select value={ruleDraft.decision_mode} onChange={e => updateRule('decision_mode', e.target.value as CandidateRuleInput['decision_mode'])} className="w-full mt-1 bg-surface-950 border border-surface-700 rounded-lg p-2 text-sm"><option value="automatic">Automática (SI)</option><option value="ai">Groq (SI/NO)</option></select></label>
            <label className="text-xs">Cantidad mínima<input type="number" min="1" max="1000" value={ruleDraft.min_count} onChange={e => updateRule('min_count', Number(e.target.value))} className="w-full mt-1 bg-surface-950 border border-surface-700 rounded-lg p-2 text-sm" /></label>
            <label className="text-xs">Ventana (minutos)<input type="number" min="1" max="1440" value={ruleDraft.window_minutes} onChange={e => updateRule('window_minutes', Number(e.target.value))} className="w-full mt-1 bg-surface-950 border border-surface-700 rounded-lg p-2 text-sm" /></label>
            <label className="text-xs">Nivel Wazuh mínimo<input type="number" min="0" max="16" value={ruleDraft.min_level} onChange={e => updateRule('min_level', Number(e.target.value))} className="w-full mt-1 bg-surface-950 border border-surface-700 rounded-lg p-2 text-sm" /></label>
            <label className="text-xs md:col-span-2">IDs Wazuh (separados por coma)<input value={ruleIdsText} onChange={e => setRuleIdsText(e.target.value)} className="w-full mt-1 bg-surface-950 border border-surface-700 rounded-lg p-2 text-sm" /></label>
          </div>
          <label className="text-xs block">Patrón adicional (expresión regular)<input value={ruleDraft.pattern} onChange={e => updateRule('pattern', e.target.value)} className="w-full mt-1 bg-surface-950 border border-surface-700 rounded-lg p-2 text-sm font-mono" /></label>
          <label className="text-sm flex items-center gap-2"><input type="checkbox" checked={ruleDraft.enabled} onChange={e => updateRule('enabled', e.target.checked)} /> Activa</label>
          <div className="flex gap-3"><button disabled={saveRule.isPending} className="bg-brand-600 rounded-lg px-4 py-2 text-sm flex items-center gap-2"><Save size={15} /> Guardar regla</button>{editingRule !== null && <button type="button" onClick={() => { setEditingRule(null); setRuleDraft(emptyRule); setRuleIdsText(''); }} className="text-sm text-surface-400">Cancelar</button>}</div>
        </form>
      </div>}

      {tab === 'config' && <div className="space-y-5 max-w-4xl">
        <details className="bg-surface-900 border border-surface-800 rounded-xl p-5"><summary className="cursor-pointer text-sm">Reprocesamiento manual de diagnóstico</summary><div className="flex gap-3 mt-3"><button onClick={() => scan.mutate()} disabled={scan.isPending || scanStatus.data?.running} className="bg-brand-600 rounded-lg px-3 py-2 text-sm">Analizar día seleccionado</button><button onClick={() => quickScan.mutate()} disabled={quickScan.isPending || scanStatus.data?.running} className="border border-brand-500 rounded-lg px-3 py-2 text-sm">Probar últimos 20 min</button></div></details>
        <div className="bg-surface-900 border border-surface-800 rounded-xl p-5 space-y-4">
          <h2 className="font-semibold">Lectura automática</h2>
          <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={!!config.data?.enabled} onChange={e => saveConfig.mutate({ enabled: e.target.checked })} /> Activar monitoreo periódico</label>
          <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={!!config.data?.include_archives} onChange={e => saveConfig.mutate({ include_archives: e.target.checked })} /> Incluir archives indexados</label>
          <p className="text-xs text-surface-400">Archives requiere índices wazuh-archives-* en Wazuh Indexer. El archive del Manager puede registrar eventos recibidos de todos los agentes, según los logs que cada uno envíe.</p>
          <label className="text-sm block">Intervalo (segundos, mínimo 60)<input type="number" min="60" max="3600" value={pollSeconds} onChange={e => setPollSeconds(Number(e.target.value))} className="ml-3 w-24 bg-surface-950 border border-surface-700 rounded-lg p-2" /></label>
          <button onClick={() => saveConfig.mutate({ poll_seconds: pollSeconds })} disabled={pollSeconds < 60 || pollSeconds > 3600} className="border border-surface-700 rounded-lg px-3 py-2 text-sm disabled:opacity-50">Guardar intervalo</button>
          <div className="grid md:grid-cols-2 gap-3">
            <label className="text-xs">Solo estos IDs de agente (vacío = todos)<input value={includedAgents} onChange={e => setIncludedAgents(e.target.value)} className="w-full mt-1 bg-surface-950 border border-surface-700 rounded-lg p-2 text-sm" /></label>
            <label className="text-xs">Excluir IDs de agente<input value={excludedAgents} onChange={e => setExcludedAgents(e.target.value)} className="w-full mt-1 bg-surface-950 border border-surface-700 rounded-lg p-2 text-sm" /></label>
          </div>
          <button onClick={() => saveConfig.mutate({ included_agent_ids: splitAgents(includedAgents), excluded_agent_ids: splitAgents(excludedAgents) })} className="bg-brand-600 rounded-lg px-4 py-2 text-sm">Guardar agentes</button>
          <label className="text-xs block">Excluir IP o redes del criterio de bloqueo (siguen visibles)<input value={excludedIps} onChange={e=>setExcludedIps(e.target.value)} placeholder="192.0.2.1, 203.0.113.0/24" className="w-full mt-1 bg-surface-950 border border-surface-700 rounded-lg p-2 text-sm"/></label>
          <button onClick={() => saveConfig.mutate({excluded_ips:splitAgents(excludedIps)})} className="border border-surface-700 rounded-lg px-3 py-2 text-sm">Guardar exclusiones de IP</button>
          <p className="text-xs text-surface-500">Última consulta: {formatTime(config.data?.last_run_at)} · {json(config.data?.last_run ?? {})}</p>
        </div>
        <div className="bg-surface-900 border border-surface-800 rounded-xl p-5 space-y-3">
          <h2 className="font-semibold">Instrucción completa para Groq</h2>
          <p className="text-xs text-surface-400">Modelo principal: openai/gpt-oss-120b; reserva: openai/gpt-oss-20b. Cada evaluación conserva la instrucción y los datos exactos enviados. Si Groq falla, se registra NO técnico.</p>
          <textarea value={prompt} onChange={e => setPrompt(e.target.value)} rows={15} className="w-full bg-surface-950 border border-surface-700 rounded-lg p-3 text-sm font-mono" />
          <div className="flex items-center gap-3"><button onClick={() => saveConfig.mutate({ prompt_text: prompt })} disabled={saveConfig.isPending || !prompt.trim()} className="bg-brand-600 rounded-lg px-4 py-2 text-sm flex items-center gap-2 disabled:opacity-50"><Save size={15} /> Guardar instrucción</button><span className="text-xs text-surface-400">Versión {config.data?.prompt_version ?? '—'}</span></div>
        </div>
      </div>}
    </div>
  );
}
