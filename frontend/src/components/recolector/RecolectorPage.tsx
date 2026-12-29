import { useEffect, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { AlertTriangle, ChevronLeft, ChevronRight, Clock3, Database, RefreshCw, Search, X } from 'lucide-react';
import { api } from '../../services/api';
import { requireApiSuccess, getApiErrorMessage } from '../../services/apiResponse';
import type { APIResponse } from '../../types';

type CollectedEvent = {
  id: number;
  sequence: number;
  router_log_id: string;
  raw_time: string;
  occurred_at: string | null;
  received_at: string;
  topics: string;
  message: string;
  raw: Record<string, unknown>;
  wazuh_preview: Record<string, string | number>;
};

type CollectorState = {
  last_attempt_at: string | null;
  last_success_at: string | null;
  last_error: string | null;
  last_poll_count: number;
  last_new_count: number;
  gap_count: number;
  last_gap_at: string | null;
};

type CollectedView = {
  router: string;
  enabled: boolean;
  poll_seconds: number;
  retention_days: number;
  export: {
    enabled: boolean;
    target_path: string | null;
    last_success_at: string | null;
    last_error: string | null;
    last_sequence: number;
    last_written_count: number;
    gap_count: number;
  };
  total_events: number;
  matched_events: number;
  last_hour_events: number;
  last_day_events: number;
  hourly: { hour: string; count: number }[];
  has_more: boolean;
  next_before_sequence: number | null;
  state: CollectorState | null;
  events: CollectedEvent[];
  recent_gaps: {
    detected_at: string;
    previous_success_at: string | null;
    previous_count: number;
    current_count: number;
    reason: string;
  }[];
};

const PAGE_SIZE = 50;
const LOCAL_TIME = { timeZone: 'America/Argentina/Buenos_Aires' };

function localDate(value: string | null | undefined) {
  if (!value) return 'Sin fecha';
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return date.toLocaleString('es-AR', {
    ...LOCAL_TIME, day: '2-digit', month: '2-digit', year: 'numeric',
    hour: '2-digit', minute: '2-digit', second: '2-digit',
  });
}

function localHour(value: string) {
  const date = new Date(value);
  return date.toLocaleTimeString('es-AR', { ...LOCAL_TIME, hour: '2-digit', minute: '2-digit' });
}

function status(view: CollectedView) {
  if (!view.enabled) return { label: 'Desactivado', className: 'text-surface-300 border-surface-600 bg-surface-800/50' };
  if (view.state?.last_error) return { label: 'Error de lectura', className: 'text-red-300 border-red-500/30 bg-red-500/10' };
  if (!view.state?.last_success_at) return { label: 'Esperando primera lectura', className: 'text-amber-300 border-amber-500/30 bg-amber-500/10' };
  const age = Date.now() - new Date(view.state.last_success_at).getTime();
  if (age > Math.max(60_000, view.poll_seconds * 3_000)) {
    return { label: 'Lectura atrasada', className: 'text-amber-300 border-amber-500/30 bg-amber-500/10' };
  }
  return { label: 'Recibiendo', className: 'text-emerald-300 border-emerald-500/30 bg-emerald-500/10' };
}

function Metric({ label, value, detail }: { label: string; value: string | number; detail: string }) {
  return <div className="glass-card p-4">
    <p className="text-xs text-surface-400">{label}</p>
    <p className="mt-1 text-2xl font-semibold text-surface-100 tabular-nums">{typeof value === 'number' ? value.toLocaleString('es-AR') : value}</p>
    <p className="mt-1 text-xs text-surface-500">{detail}</p>
  </div>;
}

function EventDetail({ event, router, onClose }: { event: CollectedEvent; router: string; onClose: () => void }) {
  const [copied, setCopied] = useState(false);
  const [copiedWazuh, setCopiedWazuh] = useState(false);
  const wazuhLine = JSON.stringify(event.wazuh_preview);
  useEffect(() => {
    const onKeyDown = (keyboard: KeyboardEvent) => { if (keyboard.key === 'Escape') onClose(); };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [onClose]);

  return <div className="fixed inset-0 z-[70] flex items-center justify-center bg-black/70 p-3 sm:p-6" onMouseDown={e => { if (e.target === e.currentTarget) onClose(); }}>
    <section role="dialog" aria-modal="true" aria-labelledby="collector-detail-title" className="glass-card flex max-h-[90vh] w-full max-w-3xl flex-col overflow-hidden p-5 shadow-2xl" style={{ background: 'var(--bg-secondary)' }}>
      <div className="flex items-start justify-between gap-3 border-b border-surface-700 pb-4">
        <div><p className="text-xs uppercase tracking-widest text-brand-400">Evento #{event.sequence}</p>
          <h2 id="collector-detail-title" className="mt-1 text-lg font-semibold text-surface-100">Registro completo de MikroTik</h2></div>
        <button type="button" autoFocus aria-label="Cerrar detalle" onClick={onClose} className="rounded-lg p-2 text-surface-400 hover:bg-surface-800 hover:text-surface-100"><X size={18}/></button>
      </div>
      <div className="space-y-5 overflow-y-auto pt-4 text-sm">
        <dl className="grid gap-3 sm:grid-cols-2">
          <div><dt className="text-xs text-surface-500">Router</dt><dd className="break-all text-surface-200">{router}</dd></div>
          <div><dt className="text-xs text-surface-500">Topics</dt><dd className="break-words text-surface-200">{event.topics || 'Sin topics'}</dd></div>
          <div><dt className="text-xs text-surface-500">Hora del evento</dt><dd className="text-surface-200">{event.occurred_at ? localDate(event.occurred_at) : `Sin fecha verificable · ${event.raw_time || 'sin hora'}`}</dd></div>
          <div><dt className="text-xs text-surface-500">Recibido por NetShield</dt><dd className="text-surface-200">{localDate(event.received_at)}</dd></div>
          <div><dt className="text-xs text-surface-500">ID del búfer</dt><dd className="font-mono text-surface-200">{event.router_log_id || 'No informado'}</dd></div>
          <div><dt className="text-xs text-surface-500">Hora original</dt><dd className="font-mono text-surface-200">{event.raw_time || 'No informada'}</dd></div>
        </dl>
        <div><h3 className="mb-2 text-sm font-medium text-surface-100">Mensaje</h3>
          <p className="whitespace-pre-wrap break-words rounded-lg border border-surface-700 bg-surface-900/60 p-3 text-surface-200">{event.message || 'Sin mensaje'}</p></div>
        <div><div className="mb-2 flex items-center justify-between gap-2"><h3 className="text-sm font-medium text-surface-100">Respuesta original de RouterOS</h3>
          <button type="button" className="text-xs text-brand-400 hover:underline" onClick={() => navigator.clipboard.writeText(JSON.stringify(event.raw, null, 2)).then(() => setCopied(true)).catch(() => setCopied(false))}>{copied ? 'Copiado' : 'Copiar JSON'}</button></div>
          <pre className="max-h-72 overflow-auto rounded-lg border border-surface-700 bg-surface-900/60 p-3 text-xs text-surface-300">{JSON.stringify(event.raw, null, 2)}</pre></div>
        <div><div className="mb-2 flex flex-wrap items-center justify-between gap-2"><h3 className="text-sm font-medium text-surface-100">Vista previa para Wazuh · JSON por línea</h3>
          <button type="button" className="text-xs text-brand-400 hover:underline" onClick={() => navigator.clipboard.writeText(wazuhLine).then(() => setCopiedWazuh(true)).catch(() => setCopiedWazuh(false))}>{copiedWazuh ? 'Línea copiada' : 'Copiar línea JSON'}</button></div>
          <p className="mb-2 text-xs text-surface-400">Así se podría escribir una línea en un archivo que lea el agente Wazuh con <code>log_format=json</code>. Es una previsualización: NetShield todavía no escribe ni envía este evento a Wazuh, y las alertas requieren reglas.</p>
          <pre className="max-h-72 overflow-auto rounded-lg border border-surface-700 bg-surface-900/60 p-3 text-xs text-surface-300">{JSON.stringify(event.wazuh_preview, null, 2)}</pre>
          <p className="mt-2 text-xs text-surface-500">La hora original se conserva en <code>router_time</code>. <code>occurred_at</code> aparece solo si RouterOS informó una fecha completa; <code>received_at</code> indica cuándo NetShield lo leyó. <code>srcip</code> aparece solo cuando el mensaje identifica una IP tras “from”.</p></div>
      </div>
    </section>
  </div>;
}

export default function RecolectorPage() {
  const [draftTopic, setDraftTopic] = useState('');
  const [draftSearch, setDraftSearch] = useState('');
  const [filters, setFilters] = useState({ topic: '', search: '' });
  const [beforeSequence, setBeforeSequence] = useState<number | null>(null);
  const [previousPages, setPreviousPages] = useState<(number | null)[]>([]);
  const [selected, setSelected] = useState<CollectedEvent | null>(null);

  const query = useQuery({
    queryKey: ['mikrotik-collected-logs', filters, beforeSequence],
    queryFn: async () => requireApiSuccess((await api.get<APIResponse<CollectedView>>('/mikrotik/logs/collected', {
      params: { limit: PAGE_SIZE, before_sequence: beforeSequence ?? undefined,
        topic: filters.topic || undefined, search: filters.search || undefined },
    })).data),
    refetchInterval: 30_000,
  });
  const view = query.data;
  const currentStatus = view ? status(view) : null;
  const chart = (view?.hourly ?? []).map(point => ({ ...point, label: localHour(point.hour) }));
  const filtered = Boolean(filters.topic || filters.search);

  const applyFilters = (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setFilters({ topic: draftTopic.trim(), search: draftSearch.trim() });
    setBeforeSequence(null);
    setPreviousPages([]);
  };

  return <div data-refresh="mikrotik-collected-logs" className="min-w-0 space-y-5 pb-8">
    <header className="flex flex-wrap items-start justify-between gap-3">
      <div><div className="flex items-center gap-2"><Database className="h-6 w-6 text-brand-400"/><h1 className="text-2xl font-bold text-surface-100">Recolector</h1></div>
        <p className="mt-1 text-sm text-surface-400">Historial local de los logs que NetShield pudo leer del búfer de MikroTik.</p></div>
      <button type="button" onClick={() => query.refetch()} disabled={query.isFetching} className="btn-secondary inline-flex items-center gap-2 rounded-lg px-3 py-2 text-sm disabled:opacity-50">
        <RefreshCw size={15} className={query.isFetching ? 'animate-spin' : ''}/> Actualizar
      </button>
    </header>

    {query.isError && <p role="alert" className="rounded-lg border border-red-500/30 bg-red-500/10 p-3 text-sm text-red-300">No se pudieron cargar los registros: {getApiErrorMessage(query.error)}</p>}
    {query.isLoading && <div className="glass-card p-8 text-center text-sm text-surface-400">Cargando estado del recolector…</div>}

    {view && <>
      <section className="glass-card flex flex-wrap items-center justify-between gap-3 p-4" aria-label="Estado del recolector">
        <div className="min-w-0"><div className="flex flex-wrap items-center gap-2"><span className={`rounded-full border px-2.5 py-1 text-xs font-medium ${currentStatus?.className}`}>{currentStatus?.label}</span>
          <span className="text-sm font-medium text-surface-200">{view.router}</span></div>
          <p className="mt-2 text-xs text-surface-400">Última lectura correcta: {localDate(view.state?.last_success_at)} · cada {view.poll_seconds} s · retención {view.retention_days} días</p></div>
        <p className="text-xs text-surface-400">Último sondeo: {view.state ? `${view.state.last_new_count} nuevos de ${view.state.last_poll_count} visibles` : 'sin lecturas'}</p>
      </section>

      {!view.enabled && <p role="status" className="rounded-lg border border-amber-500/30 bg-amber-500/10 p-3 text-sm text-amber-200">La recolección está desactivada. Para iniciarla en el lab configurá <code>MIKROTIK_LOG_COLLECTOR_ENABLED=true</code> en el backend y reinicialo. Esta vista no consulta el router directamente.</p>}
      {view.state?.last_error && <p role="alert" className="rounded-lg border border-red-500/30 bg-red-500/10 p-3 text-sm text-red-300">Última lectura fallida: {view.state.last_error}. Se conserva el historial ya guardado.</p>}

      <section className="glass-card flex flex-wrap items-start justify-between gap-3 p-4" aria-label="Exportación para Wazuh">
        <div className="min-w-0"><h2 className="text-sm font-semibold text-surface-100">Archivo para Wazuh · {view.export.enabled ? 'habilitado' : 'desactivado'}</h2>
          <p className="mt-1 break-all text-xs text-surface-400">{view.export.enabled ? view.export.target_path : 'No se escribe ningún archivo JSONL.'}</p>
          <p className="mt-1 text-xs text-surface-500">Última exportación correcta: {localDate(view.export.last_success_at)} · último lote: {view.export.last_written_count} · hasta secuencia {view.export.last_sequence} · huecos: {view.export.gap_count}</p>
          <p className="mt-1 text-xs text-surface-500">Esta salida local no confirma que el agente o el manager Wazuh hayan recibido los eventos.</p></div>
        {view.export.last_error && <p role="alert" className="text-xs text-red-300">{view.export.last_error}</p>}
      </section>

      <section className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4" aria-label="Volumen de eventos">
        <Metric label="Guardados" value={view.total_events} detail="Dentro de la retención local"/>
        <Metric label="Última hora" value={view.last_hour_events} detail="Según hora de recepción"/>
        <Metric label="Últimas 24 horas" value={view.last_day_events} detail="Según hora de recepción"/>
        <Metric label="Huecos detectados" value={view.state?.gap_count ?? 0} detail="Falta de continuidad entre lecturas"/>
      </section>

      <section className="glass-card p-4 sm:p-5">
        <div className="mb-4 flex flex-wrap items-baseline justify-between gap-2"><h2 className="text-base font-semibold text-surface-100">Ritmo de recepción</h2><span className="text-xs text-surface-500">Eventos por hora · últimas 24 h · hora de Buenos Aires</span></div>
        {view.last_day_events > 0 ? <div className="h-56 w-full" role="img" aria-label={`Gráfico de eventos por hora; ${view.last_day_events} eventos recibidos en las últimas 24 horas`}>
          <ResponsiveContainer width="100%" height="100%" minWidth={1} minHeight={1}>
            <BarChart data={chart} margin={{ top: 8, right: 8, left: -20, bottom: 0 }}>
              <CartesianGrid stroke="var(--border-default)" strokeDasharray="3 5" vertical={false}/>
              <XAxis dataKey="label" tick={{ fontSize: 10, fill: 'var(--text-tertiary)' }} interval={3}/>
              <YAxis allowDecimals={false} tick={{ fontSize: 10, fill: 'var(--text-tertiary)' }}/>
              <Tooltip labelFormatter={(_, payload) => payload?.[0]?.payload?.hour ? localDate(payload[0].payload.hour) : ''}
                contentStyle={{ background: 'var(--bg-secondary)', border: '1px solid var(--border-default)', borderRadius: 8, color: 'var(--text-primary)' }}/>
              <Bar dataKey="count" name="Eventos" fill="var(--accent-primary)" radius={[4, 4, 0, 0]}/>
            </BarChart>
          </ResponsiveContainer>
        </div> : <p className="py-8 text-center text-sm text-surface-500">No se recibieron eventos durante las últimas 24 horas.</p>}
      </section>

      <section className="glass-card overflow-hidden">
        <div className="space-y-4 border-b border-surface-700 p-4 sm:p-5"><div><h2 className="text-base font-semibold text-surface-100">Eventos almacenados</h2>
          <p className="mt-1 text-xs text-surface-500">{view.matched_events.toLocaleString('es-AR')} coincidencias{filtered ? ' con los filtros actuales' : ''}. El detalle conserva la respuesta original del router.</p></div>
          <form onSubmit={applyFilters} className="flex flex-wrap items-end gap-2">
            <label className="flex min-w-36 flex-1 flex-col gap-1 text-xs text-surface-400">Topic
              <input value={draftTopic} onChange={event => setDraftTopic(event.target.value)} maxLength={80} placeholder="Ej. system,error" className="rounded-lg border border-surface-700 bg-surface-900 px-3 py-2 text-sm text-surface-100 outline-none focus:border-brand-500"/></label>
            <label className="flex min-w-48 flex-[2] flex-col gap-1 text-xs text-surface-400">Buscar texto o IP en mensaje
              <input value={draftSearch} onChange={event => setDraftSearch(event.target.value)} maxLength={120} placeholder="Ej. login failure" className="rounded-lg border border-surface-700 bg-surface-900 px-3 py-2 text-sm text-surface-100 outline-none focus:border-brand-500"/></label>
            <button type="submit" className="btn-secondary inline-flex items-center gap-2 rounded-lg px-3 py-2 text-sm"><Search size={14}/> Buscar</button>
            {filtered && <button type="button" onClick={() => { setDraftTopic(''); setDraftSearch(''); setFilters({ topic: '', search: '' }); setBeforeSequence(null); setPreviousPages([]); }} className="px-2 py-2 text-xs text-surface-400 hover:text-surface-100">Limpiar</button>}
          </form></div>
        <div className="overflow-x-auto"><table className="data-table min-w-[740px]"><thead><tr><th>Detalle</th><th>Hora del evento</th><th>Topics</th><th>Mensaje</th><th>Recibido</th></tr></thead>
          <tbody>{view.events.map(event => <tr key={event.id}>
            <td><button type="button" onClick={() => setSelected(event)} className="whitespace-nowrap text-xs font-medium text-brand-400 hover:underline" aria-label={`Ver detalle del evento ${event.sequence}`}>Ver</button></td>
            <td className="whitespace-nowrap text-xs">{event.occurred_at ? localDate(event.occurred_at) : `${event.raw_time || 'Sin hora'} · sin fecha`}</td>
            <td className="text-xs">{event.topics || '—'}</td>
            <td className="max-w-[34rem] break-words text-surface-200">{event.message || 'Sin mensaje'}</td>
            <td className="whitespace-nowrap text-xs">{localDate(event.received_at)}</td>
          </tr>)}</tbody></table>
          {!view.events.length && <p className="p-8 text-center text-sm text-surface-500">{filtered ? 'No hay eventos que coincidan con la búsqueda.' : 'Todavía no hay logs almacenados.'}</p>}
        </div>
        <div className="flex flex-wrap items-center justify-between gap-3 border-t border-surface-700 p-4 text-xs text-surface-400">
          <span>Página {previousPages.length + 1} · {view.events.length} eventos visibles</span>
          <div className="flex gap-2"><button type="button" disabled={!previousPages.length} onClick={() => { setBeforeSequence(previousPages[previousPages.length - 1]); setPreviousPages(previousPages.slice(0, -1)); }} className="inline-flex items-center gap-1 rounded-lg border border-surface-700 px-3 py-1.5 disabled:opacity-40"><ChevronLeft size={14}/> Más recientes</button>
            <button type="button" disabled={!view.has_more || view.next_before_sequence == null} onClick={() => { setPreviousPages([...previousPages, beforeSequence]); setBeforeSequence(view.next_before_sequence); }} className="inline-flex items-center gap-1 rounded-lg border border-surface-700 px-3 py-1.5 disabled:opacity-40">Anteriores <ChevronRight size={14}/></button></div>
        </div>
      </section>

      <section className="glass-card p-4 sm:p-5"><div className="flex items-center gap-2"><AlertTriangle size={16} className="text-amber-400"/><h2 className="text-base font-semibold text-surface-100">Continuidad de la recolección</h2></div>
        <p className="mt-1 text-xs text-surface-500">Se marca un posible hueco cuando dos lecturas consecutivas del búfer no comparten eventos. La ausencia de huecos detectados no garantiza que RouterOS haya registrado toda la actividad.</p>
        {view.recent_gaps.length ? <ul className="mt-4 space-y-2">{view.recent_gaps.map((gap, index) => <li key={`${gap.detected_at}-${index}`} className="rounded-lg border border-amber-500/20 bg-amber-500/5 p-3 text-sm text-surface-300">
          <div className="flex flex-wrap items-center gap-2"><Clock3 size={13} className="text-amber-400"/><strong className="text-amber-200">{localDate(gap.detected_at)}</strong><span>· {gap.reason}</span></div>
          <p className="mt-1 text-xs text-surface-500">Lectura previa: {gap.previous_count} entradas · lectura nueva: {gap.current_count} · último éxito anterior: {localDate(gap.previous_success_at)}</p>
        </li>)}</ul> : <p className="mt-4 text-sm text-surface-400">Sin huecos detectados dentro de los registros conservados.</p>}
      </section>
    </>}
    {selected && view && <EventDetail event={selected} router={view.router} onClose={() => setSelected(null)}/>}
  </div>;
}
