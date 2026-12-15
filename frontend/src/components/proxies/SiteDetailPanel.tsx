import { Link } from 'react-router-dom';
import { AlertTriangle, ArrowUpRight, Globe2, Route, Server, X } from 'lucide-react';
import { useProxySite } from '../../hooks/useProxies';
import type { ProxySource } from '../../types';

const number = (value: number) => value.toLocaleString('es-AR');
const when = (value: string | null | undefined) => value
  ? new Date(value).toLocaleString('es-AR', { timeZone: 'America/Argentina/Buenos_Aires', day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' })
  : '—';

export default function SiteDetailPanel({ domain, minutes, sources, onClose }: {
  domain: string; minutes: number; sources: ProxySource[]; onClose: () => void;
}) {
  const detail = useProxySite(domain, minutes);
  const data = detail.data;
  const topRoute = data?.routes?.[0];
  const commonError = data?.codes?.find(row => /^[45]/.test(row.code));
  const topIp = data?.clients?.[0];
  const maxRoute = topRoute?.count || 1;
  const agentNames = new Map(sources.map(source => [source.agent_id, source.agent_name]));

  return <section className="glass-card overflow-hidden" aria-label={'Detalle de ' + domain}>
    <div className="flex items-start justify-between gap-3 border-b border-surface-800 p-4 sm:p-5">
      <div className="min-w-0">
        <p className="text-xs uppercase tracking-wide text-cyan-300">Detalle del dominio · todos los proxies</p>
        <h2 className="mt-1 text-xl font-semibold break-all">{domain}</h2>
        <p className="mt-1 text-xs text-surface-400">Las cifras corresponden al mismo período elegido arriba.</p>
      </div>
      <button type="button" onClick={onClose} aria-label="Cerrar detalle" className="rounded-lg p-2 text-surface-400 hover:bg-surface-800 hover:text-surface-100"><X size={18} /></button>
    </div>
    <div className="p-4 sm:p-5 space-y-5">
      {detail.isLoading && <p className="text-sm text-surface-400">Consultando el dominio…</p>}
      {detail.isError && <p className="text-sm text-red-300">No se pudo consultar el detalle. {String(detail.error)}</p>}
      {data && !data.found && <p className="text-sm text-surface-400">No hay solicitudes de este dominio en el período.</p>}
      {data?.found && <>
        <div className="grid gap-3 sm:grid-cols-3">
          <div className="rounded-xl border border-surface-800 bg-surface-900/60 p-4"><div className="flex items-center gap-2 text-xs text-surface-400"><Route size={15} /> Ruta más solicitada</div><div className="mt-2 font-mono text-sm break-all">{topRoute?.path || 'Sin ruta decodificada'}</div><p className="mt-1 text-xs text-surface-500">{topRoute ? number(topRoute.count) + ' solicitudes' : '—'}</p></div>
          <div className="rounded-xl border border-surface-800 bg-surface-900/60 p-4"><div className="flex items-center gap-2 text-xs text-surface-400"><AlertTriangle size={15} /> Error HTTP más común</div><div className="mt-2 text-lg font-semibold">{commonError ? 'HTTP ' + commonError.code : 'Sin 4xx/5xx'}</div><p className="mt-1 text-xs text-surface-500">{commonError ? number(commonError.count) + ' respuestas' : 'No se registraron errores decodificados'}</p></div>
          <div className="rounded-xl border border-surface-800 bg-surface-900/60 p-4"><div className="flex items-center gap-2 text-xs text-surface-400"><Globe2 size={15} /> IP con más solicitudes</div><div className="mt-2 font-mono text-sm break-all">{topIp ? <Link className="text-brand-300 hover:underline" to={'/reputation?' + new URLSearchParams({ ip: topIp.ip })}>{topIp.ip}</Link> : 'Sin IP decodificada'}</div><p className="mt-1 text-xs text-surface-500">{topIp ? number(topIp.count) + ' solicitudes' : '—'}</p></div>
        </div>

        <div className="grid gap-4 lg:grid-cols-2">
          <section className="rounded-xl border border-surface-800 p-4"><h3 className="font-semibold">Rutas más solicitadas</h3><p className="mb-3 text-xs text-surface-500">Sin parámetros de consulta</p>
            <div className="space-y-3">{data.routes?.map(row => <div key={row.path}><div className="flex justify-between gap-3 text-xs"><span className="font-mono break-all">{row.path}</span><b className="shrink-0">{number(row.count)}</b></div><div className="mt-1 h-1.5 rounded bg-surface-800"><div className="h-1.5 rounded bg-cyan-400" style={{ width: String(100 * row.count / maxRoute) + '%' }} /></div></div>)}</div>
            {!data.routes?.length && <p className="text-sm text-surface-500">Sin rutas decodificadas.</p>}
            {data.routes_partial && <p className="mt-3 text-xs text-amber-300">Este ranking es parcial: hay rutas fuera del límite de agregación.</p>}
          </section>
          <section className="rounded-xl border border-surface-800 p-4"><h3 className="font-semibold">Respuestas HTTP</h3><p className="mb-3 text-xs text-surface-500">Códigos devueltos al cliente</p>
            <div className="grid grid-cols-2 gap-2">{data.codes?.slice(0, 10).map(row => <div key={row.code} className="flex items-center justify-between rounded-lg bg-surface-900/60 px-3 py-2 text-sm"><span className={/^[45]/.test(row.code) ? 'text-amber-300' : 'text-surface-300'}>HTTP {row.code}</span><b>{number(row.count)}</b></div>)}</div>
            {!data.codes?.length && <p className="text-sm text-surface-500">Sin códigos decodificados.</p>}
          </section>
        </div>

        <section className="rounded-xl border border-surface-800 p-4"><h3 className="font-semibold">IP con más solicitudes</h3><p className="mb-3 text-xs text-surface-500">Clientes observados para este dominio</p>
          <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3">{data.clients?.map(row => <div key={row.ip} className="flex items-center justify-between gap-3 rounded-lg bg-surface-900/60 px-3 py-2 text-sm"><Link className="min-w-0 break-all font-mono text-brand-300 hover:underline" to={'/reputation?' + new URLSearchParams({ ip: row.ip })}>{row.ip}</Link><b className="shrink-0">{number(row.count)}</b></div>)}</div>
          {!data.clients?.length && <p className="text-sm text-surface-500">Sin IP decodificadas.</p>}
        </section>

        <section className="rounded-xl border border-surface-800 p-4"><div className="mb-3 flex items-center gap-2"><Server size={16} className="text-cyan-300" /><h3 className="font-semibold">Proxies que atendieron este dominio</h3></div>
          <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3">{data.proxies?.map(row => <div key={row.agent_id + ':' + row.location} className="rounded-lg bg-surface-900/60 p-3"><div className="flex justify-between gap-2 text-sm"><Link className="text-brand-300 hover:underline break-all" to={'/wazuh/agents/' + encodeURIComponent(row.agent_id)}>{agentNames.get(row.agent_id) || 'Agente ' + row.agent_id}</Link><b>{number(row.count)}</b></div><p className="mt-1 truncate font-mono text-[11px] text-surface-500" title={row.location}>{row.location}</p></div>)}</div>
          {!data.proxies?.length && <p className="text-sm text-surface-500">Sin proxy identificado.</p>}
        </section>

        <details className="rounded-xl border border-surface-800 p-4"><summary className="cursor-pointer font-semibold">Accesos recientes <span className="ml-1 text-xs font-normal text-surface-500">({data.recent?.length || 0} ejemplos)</span></summary>
          <div className="mt-3 overflow-x-auto"><table className="data-table w-full text-xs"><thead><tr><th>Hora</th><th>IP</th><th>HTTP</th><th>Ruta</th><th>Proxy</th></tr></thead><tbody>{data.recent?.map((row, index) => <tr key={String(row.at) + index}><td className="whitespace-nowrap">{when(row.at)}</td><td className="font-mono">{row.ip || '—'}</td><td>{row.status || '—'}</td><td className="max-w-72 truncate font-mono" title={row.path || ''}>{row.path || '—'}</td><td>{agentNames.get(row.agent_id || '') || row.agent_id || '—'}</td></tr>)}</tbody></table></div>
          {!data.recent?.length && <p className="mt-3 text-sm text-surface-500">Sin ejemplos recientes.</p>}
        </details>
        <details className="rounded-xl border border-surface-800 p-4"><summary className="cursor-pointer font-semibold">Alertas de Wazuh <span className="ml-1 text-xs font-normal text-surface-500">({data.alerts_recent?.length || 0} recientes)</span></summary>
          <div className="mt-3 space-y-2">{data.alerts_recent?.map((row, index) => <div key={String(row.at) + row.rule_id + index} className="flex flex-wrap gap-x-3 gap-y-1 border-b border-surface-800 pb-2 text-xs"><span className="text-surface-400">{when(row.at)}</span><span>Regla {row.rule_id}</span><span className="flex-1 min-w-40">{row.description}</span></div>)}</div>
          {!data.alerts_recent?.length && <p className="mt-3 text-sm text-surface-500">Sin alertas atribuibles a este dominio.</p>}
          {data.alerts_recent_partial && <p className="mt-3 text-xs text-amber-300">Muestra parcial o consulta de alertas no disponible.</p>}
          <Link to="/wazuh/alerts" className="mt-3 inline-flex items-center gap-1 text-xs text-brand-300 hover:underline">Abrir alertas Wazuh <ArrowUpRight size={13} /></Link>
        </details>
        <p className="text-xs text-surface-500">Las IP y los códigos HTTP describen tráfico observado; por sí solos no prueban actividad maliciosa.</p>
      </>}
    </div>
  </section>;
}
