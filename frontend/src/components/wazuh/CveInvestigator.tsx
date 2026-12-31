import { ReportLink } from '../reports/ReportLink';
import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Link, useSearchParams } from 'react-router-dom';
import { ChevronDown, ExternalLink, LoaderCircle, Search } from 'lucide-react';
import { wazuhApiExtended } from '../../services/api';
import type { CveInvestigation, InvestigationStatus } from '../../types';
import { formatDateTime } from '../utils/time';

const pattern = /^CVE-\d{4}-\d{4,31}$/;
const labels = {
  detected: 'Detectada por Wazuh', potential: 'Potencialmente afectado',
  unknown: 'Sin verificar', unaffected: 'No afectado según evidencia',
};
const comparison = {
  detected: 'Hallazgo activo', potential: 'Versión en rango', unknown: 'Comparación pendiente',
  unaffected: 'Versión fuera del rango afectado',
};
const colors = {
  detected: 'text-red-300', potential: 'text-amber-300', unknown: 'text-surface-300', unaffected: 'text-emerald-300',
};
const coverage = {
  observed: 'Detección observada', rule: 'Regla CTI compatible', unknown: 'Cobertura sin confirmar',
};
const severityLabels: Record<string, string> = {
  critical: 'Crítica', high: 'Alta', medium: 'Media', low: 'Baja', none: 'Ninguna',
};
const sourceStatus = { found: 'Presente', missing: 'Sin registro', unavailable: 'Sin verificar', rejected: 'Retirado' };
const date = (stamp?: string | null) => !stamp ? 'Sin fecha' : stamp.length === 10 ? stamp : formatDateTime(stamp);

export function CveInvestigator() {
  const [params, setParams] = useSearchParams();
  const id = (params.get('id') ?? '').trim().toUpperCase();
  const valid = pattern.test(id);
  const [invalid, setInvalid] = useState(false);
  const query = useQuery({
    queryKey: ['wazuh-ext', 'investigation', id],
    queryFn: ({ signal }) => wazuhApiExtended.investigateCve(id, signal),
    enabled: valid, retry: false, staleTime: 60_000,
  });
  return <div className="space-y-4">
    <form className="glass-card p-4 space-y-3" onSubmit={event => {
      event.preventDefault();
      const value = String(new FormData(event.currentTarget).get('identifier')).trim().toUpperCase();
      setInvalid(!pattern.test(value));
      if (!pattern.test(value)) return;
      if (id === value) void query.refetch();
      else {
        const next = new URLSearchParams(params);
        next.set('id', value);
        setParams(next);
      }
    }}>
      <label htmlFor="identifier" className="text-sm font-semibold text-surface-100">Investigar una CVE en todos los equipos</label>
      <div className="flex flex-wrap gap-2">
        <input key={id} id="identifier" name="identifier" required maxLength={40} defaultValue={id}
          onChange={() => setInvalid(false)} autoComplete="off" spellCheck={false}
          placeholder="CVE-2025-6491" className="input-sm min-w-[180px] flex-1 font-mono" />
        <button type="submit" className="btn btn-primary flex gap-2 items-center" disabled={query.isFetching}>
          {query.isFetching ? <LoaderCircle className="animate-spin" size={16} /> : <Search size={16} />}
          {query.isFetching ? 'Consultando…' : 'Investigar'}
        </button>
      </div>
      <p className="text-xs text-surface-400">Podés consultar una CVE aunque no aparezca en el inventario. Las fuentes públicas reciben solo el identificador.</p>
      {(invalid || (id && !valid)) && <p role="alert" className="text-sm text-amber-300">
        Ingresá un ID como CVE-2025-6491, con cuatro dígitos de año y al menos cuatro al final.
      </p>}
    </form>
    {query.isFetching && <p role="status" className="text-sm text-cyan-300">Revisando fuentes públicas, detecciones y paquetes de los agentes…</p>}
    {query.isError && <p role="alert" className="glass-card p-4 text-amber-300">No se pudo completar la consulta. Volvé a intentarlo.</p>}
    {query.data && !query.isError && <InvestigationResult key={id} data={query.data} returnSearch={params.toString()} />}
  </div>;
}

function InvestigationResult({ data, returnSearch }: { data: CveInvestigation; returnSearch: string }) {
  const [filter, setFilter] = useState<InvestigationStatus | null>(null);
  const [search, setSearch] = useState('');
  const [limit, setLimit] = useState(30);
  const source = (name: string) => data.sources.find(s => s.name === name);
  const cti = source('Wazuh CTI');
  const kev = source('CISA KEV');
  const rows = data.agents.filter(a => (!filter || a.status === filter) &&
    `${a.name} ${a.agent_id} ${a.os}`.toLowerCase().includes(search.trim().toLowerCase()));
  const failed = data.sources.filter(s => s.status === 'unavailable').map(s => s.name);
  const unknown = data.sources.length > 0 && data.sources.every(s => s.status === 'missing');
  const severity = data.severity && (severityLabels[data.severity.toLowerCase()] ?? data.severity);
  const described = data.agents.some(a => a.coverage === 'rule');
  return <>
    <section className="glass-card p-4 space-y-3">
      <div className="flex flex-wrap gap-3 items-center">
        <h2 className="font-mono font-semibold text-xl text-amber-300">{data.cve_id}</h2>
        <ReportLink scope={{ kind: 'investigation', cve_id: data.cve_id, at: data.checked_at,
          status: filter ?? undefined, search: search.trim() || undefined }} />
        <strong className="text-sm text-surface-100">CVSS {data.score?.toFixed(1) ?? 'sin datos'}{severity && ` · ${severity}`}</strong>
        <span className="text-xs text-surface-400 ml-auto">Consulta · {date(data.checked_at)}</span>
      </div>
      <p className="text-sm leading-relaxed text-surface-200 break-words">{data.description || (unknown
        ? 'ID sin registro en las fuentes públicas consultadas. Revisá el identificador.'
        : 'No se pudo obtener una descripción pública verificable.')}</p>
      {!!data.products.length && <p className="text-xs text-surface-300 break-words">Productos publicados · {data.products.slice(0, 12).join(', ')}
        {data.products.length > 12 && ` y ${data.products.length - 12} más`}</p>}
      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4 text-sm">
        {Object.entries({
          'Catálogo Wazuh CTI': cti ? sourceStatus[cti.status] : 'Sin verificar',
          'Cobertura del detector': data.counts.detected ? 'Observada en equipos' : described ? 'Hay reglas compatibles' : 'Sin confirmar',
          'Detecciones locales': data.index_available ? `${data.counts.detected} ${data.counts.detected === 1 ? 'equipo' : 'equipos'}` : 'Sin verificar',
          'Explotación conocida · CISA KEV': kev?.status === 'found' ? 'Incluida en KEV' : kev?.status === 'missing' ? 'No figura en KEV' : 'Sin verificar',
        }).map(([k, v]) => <div key={k} className="rounded-lg bg-surface-800/40 border border-surface-700/50 p-3">
          <p className="text-xs text-surface-400 mb-1">{k}</p><strong className="text-surface-100">{v}</strong>
        </div>)}
      </div>
      <p className="text-xs text-surface-400">Una regla compatible no garantiza que el detector local esté actualizado. La inclusión en KEV indica explotación conocida en el mundo. Ninguno de estos datos confirma explotación local.</p>
      {data.action && <p className="text-sm text-amber-200">Recomendación de CISA · {data.action}</p>}
      {!!data.advisories.length && <div className="flex gap-3 flex-wrap text-xs">Avisos de corrección
        {data.advisories.map(url => <a key={url} href={url} target="_blank" rel="noreferrer" className="text-cyan-300 inline-flex gap-1 items-center">
          {new URL(url).hostname} <ExternalLink size={12} /></a>)}
      </div>}
      {failed.length > 0 && <p className="text-xs text-amber-300">Fuentes sin respuesta válida · {failed.join(', ')}</p>}
      {data.warnings.map(w => <p role="alert" key={w} className="text-sm text-amber-300">{w}</p>)}
      <details className="text-xs text-surface-400">
        <summary className="cursor-pointer text-cyan-300">Fuentes y fechas{data.published ? ` · Publicación ${date(data.published)}` : ''}</summary>
        {data.sources.map(s => <p key={s.name} className="mt-2">
          <a href={s.url} target="_blank" rel="noreferrer" className="text-cyan-300 hover:underline">{s.name} ↗</a>
          {' · '}{sourceStatus[s.status]} · Consulta {date(s.checked_at)}
          {s.updated_at && ` · ${s.name === 'CISA KEV' ? 'Incorporación' : 'Actualización'} ${date(s.updated_at)}`}
        </p>)}
      </details>
    </section>
    <section className="space-y-3">
      <div className="flex items-center justify-between flex-wrap gap-2">
        <h2 className="font-semibold text-surface-100">Evidencia por equipo</h2>
        <input type="search" placeholder="Filtrar por equipo o sistema" aria-label="Filtrar equipos"
          className="input-sm sm:max-w-xs" value={search} onChange={e => { setSearch(e.target.value); setLimit(30); }} />
      </div>
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-2">
        {(Object.keys(labels) as InvestigationStatus[]).map(key =>
          <button key={key} aria-pressed={filter === key} onClick={() => { setFilter(filter === key ? null : key); setLimit(30); }}
            className={`glass-card px-3 py-2 text-left text-xs ${colors[key]} ${filter === key ? 'ring-1 ring-cyan-400' : ''}`}>
            <strong className="block text-lg">{(!data.agents_available && !data.counts[key]) || (key === 'detected' && !data.index_available)
              ? '—' : data.counts[key]}</strong>{labels[key]}
          </button>)}
      </div>
      <p className="text-xs text-surface-400">Comparación de versiones disponible para paquetes DEB de Ubuntu y Debian con reglas compatibles.
        {filter && <button className="ml-2 text-cyan-300" onClick={() => setFilter(null)}>Quitar filtro de estado</button>}</p>
      {!rows.length && <p className="text-sm text-surface-400">{data.agents_available ? 'Sin equipos para mostrar con esta selección.' : 'Listado de equipos no disponible.'}</p>}
      {rows.slice(0, limit).map(a => <details key={a.agent_id} className="glass-card p-4 group">
        <summary className="cursor-pointer list-none flex items-center flex-wrap gap-x-3 gap-y-1">
          <ChevronDown className="group-open:rotate-180" size={16} />
          <strong className="text-sm text-surface-100">{a.name} {a.agent_id && `(${a.agent_id})`}</strong>
          <span className="text-xs text-surface-400">{a.os}</span>
          <span className={`ml-auto text-xs font-semibold ${colors[a.status]}`}>{labels[a.status]}</span>
        </summary>
        <p className="text-sm mt-3">{a.reason}</p>
        <p className="text-xs text-surface-400 mt-1">{coverage[a.coverage]} · Escaneo {date(a.scanned_at)} · Contacto {date(a.last_contact)}</p>
        {a.warnings.map(w => <p key={w} className="mt-2 text-xs text-amber-300">{w}</p>)}
        {a.evidence.map((e, i) => <div key={i} className="mt-3 pt-2 border-t border-surface-700/60 grid gap-2 md:grid-cols-3 text-xs break-words">
          <p>{e.package || 'Paquete sin identificar'} · {e.version || 'Versión sin informar'} {e.arch}</p>
          <p>{e.condition}{e.fixed && <strong className="block mt-1">Corrección · {e.fixed}</strong>}</p>
          <p>{e.source} · {e.detected_at ? date(e.detected_at) : comparison[e.status]}</p>
        </div>)}
        {a.agent_id && <div className="mt-3"><ReportLink scope={{ kind: 'investigation',
          cve_id: data.cve_id, agent_id: a.agent_id, at: data.checked_at }} /></div>}
        {a.agent_id && <Link className="inline-block mt-3 text-cyan-300 text-xs hover:underline"
          state={{ investigationSearch: returnSearch }}
          to={`/ai-diagnosis?agent=${encodeURIComponent(a.agent_id)}&cve=${data.cve_id}`}>Abrir diagnóstico de {a.name} →</Link>}
      </details>)}
      {limit < rows.length && <button className="btn-secondary" onClick={() => setLimit(limit + 30)}>Mostrar más equipos</button>}
    </section>
  </>;
}
