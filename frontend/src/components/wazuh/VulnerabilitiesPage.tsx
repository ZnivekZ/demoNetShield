import { ReportLink } from '../reports/ReportLink';
import { useState } from 'react';
import { CveInvestigator } from './CveInvestigator';
import { Link, useSearchParams } from 'react-router-dom';
import { Bug, ChevronDown, ChevronLeft, ChevronRight, Download, RefreshCw, Search, ShieldAlert } from 'lucide-react';
import { useActiveCveInventory } from '../../hooks/useWazuh';
import { useAgentsList } from '../../hooks/useWazuhSummary';
import { wazuhApiExtended } from '../../services/api';
import { formatDateTime } from '../utils/time';
import type { ActiveCveFilters, CveSeverity, WazuhAgent } from '../../types';

const severities: Record<CveSeverity, string> = {
  critical: 'Críticas', high: 'Altas', medium: 'Medias', low: 'Bajas', unknown: 'Sin clasificar',
};
const severityLabels: Record<CveSeverity, string> = {
  critical: 'Crítica', high: 'Alta', medium: 'Media', low: 'Baja', unknown: 'Sin clasificar',
};
const sizes = [20, 50, 100, 200];

function contactLabel(agent: WazuhAgent | undefined, maxAge: number) {
  if (!agent) return 'Contacto sin verificar';
  const age = (Date.now() - Date.parse(agent.last_keep_alive)) / 1000;
  const status = agent.status !== 'active' ? 'Sin conexión'
    : !Number.isFinite(age) || age < 0 ? 'Contacto sin verificar'
    : age > maxAge ? 'Contacto antiguo' : 'Último contacto';
  return agent.last_keep_alive && Number.isFinite(age)
    ? `${status} · ${formatDateTime(agent.last_keep_alive)}` : status;
}

function investigationUrl(params: URLSearchParams, id?: string) {
  const next = new URLSearchParams(params);
  next.set('tab', 'investigate');
  if (id) next.set('id', id);
  return '?' + next.toString();
}

export function WazuhVulnerabilitiesPage() {
  const [params] = useSearchParams();
  const investigating = params.get('tab') === 'investigate';
  const inventory = new URLSearchParams(params);
  inventory.delete('tab');
  inventory.delete('id');
  const tabClass = (active: boolean) => `px-3 py-2 text-sm border-b-2 ${active
    ? 'border-cyan-400 text-cyan-300' : 'border-transparent text-surface-400 hover:text-surface-200'}`;
  return <div className="space-y-4">
    <h1 className="flex items-center gap-2 text-2xl font-bold text-surface-100">
      <Bug className="w-5 h-5 text-amber-400" /> Vulnerabilidades
    </h1>
    <nav aria-label="Vulnerabilidades" className="flex gap-2 border-b border-surface-800">
      <Link className={tabClass(!investigating)} aria-current={!investigating ? 'page' : undefined}
        to={{ search: inventory.toString() }}>Inventario actual</Link>
      <Link className={tabClass(investigating)} aria-current={investigating ? 'page' : undefined}
        to={investigationUrl(params)}>Investigar CVE</Link>
    </nav>
    {investigating ? <CveInvestigator /> : <CurrentInventory />}
  </div>;
}

function CurrentInventory() {
  const [params, setParams] = useSearchParams();
  const [exporting, setExporting] = useState(false);
  const [exportError, setExportError] = useState('');
  const rawSeverity = params.get('severity') ?? '';
  const severity = Object.hasOwn(severities, rawSeverity) ? rawSeverity as CveSeverity : undefined;
  const size = Number(params.get('size'));
  const page = Number(params.get('page'));
  const search = params.get('search') || params.get('cve') || '';
  const agent = params.get('agent') || '';
  const kev = params.get('kev') === '1';
  const digest = params.get('digest');
  const filters: ActiveCveFilters = {
    page: Number.isSafeInteger(page) && page > 0 ? page : 1,
    page_size: sizes.includes(size) ? size : 20,
    severity, search: search || undefined, agent_id: agent || undefined,
    kev_only: kev, include_usage: false,
  };
  const { data, error, isFetching, refetch } = useActiveCveInventory(filters);
  const { data: agents = [], refetch: refreshAgents } = useAgentsList();
  const byId = new Map(agents.map(a => [a.id, a]));
  const names = new Map(data?.agents.map(a => [a.id, a.name]));
  for (const a of agents) names.set(a.id, a.name);
  if (agent && !names.has(agent)) names.set(agent, agent);
  const pagination = data?.pagination;
  const hasFilters = !!(severity || search || agent || kev);
  const kevAge = data?.kev_updated_at ? (Date.now() - Date.parse(data.kev_updated_at)) / 1000 : NaN;

  function change(values: Record<string, string>, resetPage = true) {
    const next = new URLSearchParams(params);
    if (resetPage) next.delete('page');
    if (!('open' in values)) next.delete('open');
    if ('search' in values) next.delete('cve');
    for (const [name, value] of Object.entries(values)) {
      if (value) next.set(name, value);
      else next.delete(name);
    }
    setExportError('');
    setParams(next, { replace: true });
  }

  async function handleExport() {
    setExporting(true);
    setExportError('');
    try {
      const blob = await wazuhApiExtended.exportVulnerabilities(filters);
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `vulnerabilidades_${agent || 'todos'}_${Date.now()}.csv`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    } catch (error) {
      setExportError(error instanceof Error && error.message.includes('413')
        ? 'La exportación supera el límite de filas. Acotá los filtros.'
        : 'No se pudo exportar el inventario completo. Volvé a consultar los datos.');
    } finally {
      setExporting(false);
    }
  }

  return (
    <div data-refresh="wazuh-ext.active-cves" className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <p className="text-sm text-surface-400">Inventario actual de Wazuh
            {data && ` · Consultado el ${formatDateTime(data.checked_at)}`}
          </p>
          {digest && /^\d{4}-\d{2}-\d{2}$/.test(digest) &&
            <Link className="text-xs text-cyan-400" to={`/digest?date=${digest}`}>← Volver al resumen del {digest}</Link>}
        </div>
        <div className="flex gap-2 flex-wrap">
          <button className="btn-secondary flex gap-2 items-center text-sm" disabled={isFetching}
            onClick={() => { void refetch(); void refreshAgents(); }}>
            <RefreshCw size={15} className={isFetching ? 'animate-spin' : ''} /> {isFetching ? 'Actualizando…' : 'Actualizar'}
          </button>
          <button className="btn-secondary flex gap-2 items-center text-sm disabled:opacity-50"
            disabled={exporting || !data?.finding_count || !!error || isFetching} onClick={handleExport}>
            <Download size={15} /> {exporting ? 'Exportando…' : 'Exportar CSV'}
          </button>
        </div>
      </div>

      <div className="glass-card p-4 space-y-3">
        <div className="flex flex-wrap items-center gap-3">
          <form key={search} className="flex flex-1 min-w-[200px] gap-2" onSubmit={event => {
            event.preventDefault();
            change({ search: String(new FormData(event.currentTarget).get('search') ?? '').trim() });
          }}>
            <input type="search" name="search" defaultValue={search} aria-label="Buscar CVE, paquete o equipo"
              className="input-sm min-w-0 flex-1" placeholder="CVE, paquete o equipo" />
            <button type="submit" className="btn-secondary flex items-center gap-1 text-xs"><Search size={14} /> Buscar</button>
          </form>
          <select className="input-sm max-w-full" aria-label="Equipo" value={agent} onChange={e => change({ agent: e.target.value })}>
            <option value="">Todos los equipos</option>
            {[...names].sort((a, b) => a[1].localeCompare(b[1])).map(([id, name]) =>
              <option key={id} value={id}>{name} ({id})</option>)}
          </select>
          <label className="flex items-center gap-2 text-sm text-surface-200">
            <input type="checkbox" checked={kev} onChange={e => change({ kev: e.target.checked ? '1' : '' })} />
            Solo CISA KEV
          </label>
          {hasFilters && <button className="text-xs text-cyan-400"
            onClick={() => change({ search: '', agent: '', severity: '', kev: '' })}>Limpiar filtros</button>}
        </div>
        <div className="flex flex-wrap gap-2">
          {['', ...Object.keys(severities)].map(key => {
            const active = key === (severity ?? '');
            const count = data && !error ? key ? data.summary[key as CveSeverity]
              : Object.values(data.summary).reduce((sum, n) => sum + n, 0) : null;
            return <button key={key} aria-pressed={active} onClick={() => change({ severity: key })}
              className={`text-xs border rounded-lg px-3 py-1.5 ${active
                ? 'text-amber-300 border-amber-400/50 bg-amber-500/10' : 'border-surface-700 text-surface-300'}`}>
              {key ? severities[key as CveSeverity] : 'Todas'} {count != null && <strong className="ml-1">{count}</strong>}
            </button>;
          })}
        </div>
        {search && <p className="text-xs text-surface-400">Búsqueda aplicada · {search}</p>}
      </div>
      {exportError && <p role="alert" className="text-red-300 text-sm">{exportError}</p>}
      {error && <div role="alert" className="glass-card p-5 flex items-center gap-2 text-amber-300 text-sm">
        <ShieldAlert size={18} /> {error.message} El resultado queda sin verificar.
      </div>}
      {!data && !error && <p role="status" className="text-sm text-surface-400">Consultando inventario…</p>}
      {data && !error && <>
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
          {Object.entries({ 'CVE únicas': data.pagination.total, 'Equipos afectados': data.agent_count,
            'Hallazgos por paquete': data.finding_count }).map(([label, count]) =>
            <div className="glass-card px-4 py-3 flex items-center justify-between gap-2" key={label}>
              <span className="text-sm text-surface-300">{label}</span>
              <strong className="text-lg text-surface-100">{count.toLocaleString('es-AR')}</strong>
            </div>)}
        </div>
        <p className="text-xs text-surface-400">
          {!data.kev_available ? 'Catálogo CISA KEV no disponible.'
            : !Number.isFinite(kevAge) || kevAge < 0 ? 'Fecha de CISA KEV sin verificar.'
            : `CISA KEV · ${formatDateTime(data.kev_updated_at!)}${kevAge > data.kev_max_age_seconds ? ' · Catálogo desactualizado' : ''}`}
          {agent && ` · ${contactLabel(byId.get(agent), data.contact_max_age_seconds)}`}
        </p>
        {!data.items.length && <p className="glass-card p-8 text-center text-sm text-surface-400">
          Wazuh no informó coincidencias en el inventario actual. Esto no confirma que los equipos estén libres de vulnerabilidades.
        </p>}
        {data.items.map(row => {
          const open = params.get('open') === row.cve_id;
          return <div className="glass-card overflow-hidden" key={row.cve_id}>
            <button className="w-full flex flex-wrap items-center gap-3 text-left px-4 py-3" aria-expanded={open}
              onClick={() => change({ open: open ? '' : row.cve_id }, false)}>
              <ChevronDown size={16} className={open ? 'rotate-180' : ''} />
              <span className="font-mono text-sm font-semibold text-amber-300">{row.cve_id}</span>
              <span className={`wazuh-sev-badge wazuh-sev-${row.severity}`}>{severityLabels[row.severity]}</span>
              {row.is_kev && <span className="text-xs font-semibold text-red-300">CISA KEV</span>}
              <span className="text-xs text-surface-400">CVSS {row.cvss_score?.toFixed(1) ?? '—'}</span>
              <span className="ml-auto text-xs text-surface-300">{row.agent_count} {row.agent_count === 1 ? 'equipo' : 'equipos'} · {row.agents.length} {row.agents.length === 1 ? 'hallazgo' : 'hallazgos'}</span>
            </button>
            {open && <div className="px-4 pb-3 space-y-2 text-xs">
              <Link className="inline-flex text-cyan-300 hover:underline" to={investigationUrl(params, row.cve_id)}>
                Investigar {row.cve_id} en todos los equipos →
              </Link>
              <div><ReportLink scope={{ kind: 'inventory', cve_id: row.cve_id,
                agent_id: agent || undefined, at: data.checked_at }} /></div>
              {row.description && <p className="text-surface-300 leading-relaxed break-words">{row.description}</p>}
              {row.agents.map(e => <div key={JSON.stringify([e.agent_id || e.agent_name, e.package_name, e.package_version])}
                className="grid gap-2 sm:grid-cols-3 pt-3 border-t border-surface-800">
                <div>{e.agent_id ? <Link to={`/wazuh/agents/${encodeURIComponent(e.agent_id)}`}
                  state={{ inventorySearch: params.toString() }} className="text-cyan-400 hover:underline">
                  {e.agent_name} ({e.agent_id})</Link> : e.agent_name}
                  <p className="text-surface-400">{contactLabel(byId.get(e.agent_id), data.contact_max_age_seconds)}</p>
                </div>
                <div className="break-words"><strong>{e.package_name || 'Paquete sin identificar'}</strong>
                  <p className="text-surface-400">{e.package_version || 'Versión sin informar'}</p>
                </div>
                <div className="text-surface-400">Detección · {e.detected_at ? formatDateTime(e.detected_at) : 'Sin fecha'}
                  <p>{severityLabels[e.severity]} · CVSS {e.cvss_score?.toFixed(1) ?? '—'}</p>
                </div>
              </div>)}
            </div>}
          </div>;
        })}
        {pagination && pagination.total > 0 && <div className="flex flex-wrap items-center justify-end gap-3 text-xs text-surface-300">
          <label>Por página <select value={filters.page_size} className="input-sm"
            onChange={e => change({ size: e.target.value })}>
            {sizes.map(size => <option key={size} value={size}>{size}</option>)}
          </select></label>
          <button disabled={!pagination.has_prev} className="btn-secondary flex items-center disabled:opacity-40"
            onClick={() => change({ page: String(pagination.page - 1) })}><ChevronLeft size={14} /> Anterior</button>
          Página {pagination.page} / {pagination.total_pages}
          <button disabled={!pagination.has_next} className="btn-secondary flex items-center disabled:opacity-40"
            onClick={() => change({ page: String(pagination.page + 1) })}>Siguiente <ChevronRight size={14} /></button>
        </div>}
      </>}
    </div>
  );
}
