import { useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { Activity, ArrowRight, Globe2, RefreshCw, Search, Server, ShieldAlert, X } from 'lucide-react';
import { Area, AreaChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { useProxyMultiSiteIps, useProxyOverview, useProxySite } from '../../hooks/useProxies';
import type { ProxySource } from '../../types';

type Tab = 'sites' | 'ips' | 'sources';
const PERIODS = [{ value: 1, label: '1 h' }, { value: 6, label: '6 h' },
  { value: 24, label: '24 h' }, { value: 168, label: '7 días' }];
const number = (value: number) => value.toLocaleString('es-AR');
const percent = (value: number) => `${value.toLocaleString('es-AR', { minimumFractionDigits: 2, maximumFractionDigits: 2 })} %`;
const when = (value: string | null | undefined) => value
  ? new Date(value).toLocaleString('es-AR', { timeZone: 'America/Argentina/Buenos_Aires', day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' })
  : '—';
const sourceLabels: Record<ProxySource['status'], string> = {
  receiving: 'Recibiendo accesos', stale: 'Sin accesos recientes',
  unparsed: 'Logs sin campos para el sitio', no_access_logs: 'Sin access logs verificados',
  disconnected: 'Agente desconectado',
};

function Stat({ label, value, note }: { label: string; value: string; note?: string }) {
  return <div className="glass-card p-4"><div className="text-xs text-surface-400">{label}</div>
    <div className="mt-1 text-2xl font-bold text-surface-100">{value}</div>
    {note && <div className="mt-1 text-[11px] text-surface-500">{note}</div>}
  </div>;
}

function SiteDetail({ domain, hours, onClose }: { domain: string; hours: number; onClose: () => void }) {
  const detail = useProxySite(domain, hours);
  const data = detail.data;
  const commonError = data?.codes?.find(row => /^[45]/.test(row.code));
  return <section className="glass-card p-4 sm:p-5 space-y-4" aria-label={`Detalle de ${domain}`}>
    <div className="flex items-start justify-between gap-3"><div><h2 className="text-lg font-semibold text-surface-100 break-all">{domain}</h2>
      <p className="text-xs text-surface-400">Rutas, respuestas y fuentes · mismo período del resumen</p></div>
      <button onClick={onClose} aria-label="Cerrar detalle" className="text-surface-400 hover:text-surface-100"><X size={18} /></button></div>
    {detail.isLoading && <p className="text-sm text-surface-400">Consultando detalle…</p>}
    {detail.isError && <p className="text-sm text-red-300">No se pudo consultar el detalle. {String(detail.error)}</p>}
    {data && !data.found && <p className="text-sm text-surface-400">No hay solicitudes de este sitio en el período.</p>}
    {data?.found && <>
      <div className="grid gap-4 lg:grid-cols-3">
        <div><h3 className="text-sm font-medium text-surface-200 mb-2">Rutas más solicitadas</h3>
          <div className="space-y-1">{data.routes?.map(row => <div key={row.path} className="flex justify-between gap-2 text-xs border-b border-surface-800 py-1"><span className="font-mono truncate" title={row.path}>{row.path}</span><b>{number(row.count)}</b></div>)}</div>
          {!data.routes?.length && <p className="text-xs text-surface-500">No hay rutas decodificadas.</p>}
          {data.routes_partial && <p className="text-xs text-amber-300 mt-2">Ranking parcial: hay URL fuera del límite de agregación.</p>}
        </div>
        <div><h3 className="text-sm font-medium text-surface-200 mb-2">Respuestas más comunes</h3>
          <p className="text-xs text-surface-400 mb-2">Error HTTP más común: <strong className="text-surface-100">{commonError ? `${commonError.code} · ${number(commonError.count)} respuestas` : 'sin 4xx/5xx registrados'}</strong></p>
          <div className="space-y-1">{data.codes?.slice(0, 10).map(row => <div key={row.code} className="flex justify-between text-xs border-b border-surface-800 py-1"><span>HTTP {row.code}</span><b>{number(row.count)}</b></div>)}</div>
          <h3 className="text-sm font-medium text-surface-200 mt-4 mb-2">IP con más solicitudes</h3>
          <div className="space-y-1">{data.clients?.slice(0, 6).map(row => <div key={row.ip} className="flex justify-between gap-2 text-xs border-b border-surface-800 py-1"><Link className="font-mono text-brand-300 hover:underline" to={`/reputation?${new URLSearchParams({ ip: row.ip })}`}>{row.ip}</Link><b>{number(row.count)}</b></div>)}</div>
        </div>
        <div><h3 className="text-sm font-medium text-surface-200 mb-2">Proxies que atendieron el sitio</h3>
          <div className="space-y-1">{data.proxies?.map(row => <div key={`${row.agent_id}:${row.location}`} className="text-xs border-b border-surface-800 py-1"><div className="flex justify-between gap-2"><Link className="text-brand-300 hover:underline" to={`/wazuh/agents/${encodeURIComponent(row.agent_id)}`}>Agente {row.agent_id}</Link><b>{number(row.count)}</b></div><div className="text-surface-500 truncate" title={row.location}>{row.location}</div></div>)}</div>
        </div>
      </div>
      <div><h3 className="text-sm font-medium text-surface-200 mb-2">Accesos recientes</h3>
        <div className="overflow-x-auto"><table className="data-table w-full text-xs"><thead><tr><th>Hora</th><th>IP</th><th>Estado</th><th>Ruta</th><th>Agente</th></tr></thead>
          <tbody>{data.recent?.map((row, index) => <tr key={`${row.at}-${index}`}><td className="whitespace-nowrap">{when(row.at)}</td><td className="font-mono">{row.ip || '—'}</td><td>{row.status || '—'}</td><td className="font-mono max-w-72 truncate" title={row.path || ''}>{row.path || '—'}</td><td>{row.agent_id || '—'}</td></tr>)}</tbody></table></div>
        {!data.recent?.length && <p className="text-xs text-surface-500">Sin ejemplos recientes.</p>}
      </div>
      <div><div className="flex items-center justify-between gap-2 mb-2"><h3 className="text-sm font-medium text-surface-200">Alertas recientes atribuidas al dominio</h3><Link to="/wazuh/alerts" className="text-xs text-brand-300 hover:underline">Abrir alertas Wazuh</Link></div>
        <div className="space-y-1">{data.alerts_recent?.map((row, index) => <div key={`${row.at}-${row.rule_id}-${index}`} className="flex flex-wrap gap-x-3 gap-y-1 text-xs border-b border-surface-800 py-1"><span className="text-surface-400">{when(row.at)}</span><span>Regla {row.rule_id}</span><span className="flex-1 min-w-40">{row.description}</span>{row.agent_id && <Link className="text-brand-300 hover:underline" to={`/wazuh/agents/${encodeURIComponent(row.agent_id)}`}>Agente {row.agent_id}</Link>}</div>)}</div>
        {!data.alerts_recent?.length && <p className="text-xs text-surface-500">Sin alertas recientes atribuibles a este dominio.</p>}
        {data.alerts_recent_partial && <p className="text-xs text-amber-300 mt-2">Muestra parcial o consulta de alertas no disponible.</p>}
      </div>
      <p className="text-xs text-surface-500">Las IP y los códigos HTTP describen tráfico observado; por sí solos no prueban actividad maliciosa. Las rutas se muestran sin parámetros de consulta.</p>
    </>}
  </section>;
}

export default function ProxiesPage() {
  const [hours, setHours] = useState(24);
  const [tab, setTab] = useState<Tab>('sites');
  const [search, setSearch] = useState('');
  const [allSites, setAllSites] = useState(false);
  const [domain, setDomain] = useState<string | null>(null);
  const [ip, setIp] = useState<string | null>(null);
  const [ipPage, setIpPage] = useState(1);
  const overview = useProxyOverview(hours);
  const multi = useProxyMultiSiteIps(hours, ipPage, tab === 'ips');
  const data = overview.data;
  const sites = useMemo(() => {
    const filtered = (data?.sites || []).filter(row => row.domain.includes(search.trim().toLowerCase()));
    return allSites || search ? filtered : filtered.slice(0, 10);
  }, [data?.sites, search, allSites]);
  const sourceCount = data?.sources.filter(row => row.status === 'receiving').length || 0;
  const total5 = data?.sites.reduce((sum, row) => sum + row.s5, 0) || 0;
  const chart = data?.timeline.map(row => ({ ...row, label: when(row.at) })) || [];
  const activeIp = multi.data?.items.find(row => row.ip === ip);

  return <div className="space-y-5 p-4 sm:p-6 max-w-[1600px] mx-auto text-surface-100">
    <div className="flex flex-wrap items-start justify-between gap-3"><div><div className="flex items-center gap-2"><Globe2 className="text-cyan-400" size={24} /><h1 className="text-2xl font-bold">Proxies y sitios</h1></div>
      <p className="text-sm text-surface-400 mt-1">Solicitudes registradas por Wazuh en todos los proxies con logs disponibles.</p></div>
      <div className="flex gap-2 items-center"><select aria-label="Período" className="input" value={hours} onChange={event => { setHours(Number(event.target.value)); setDomain(null); setIp(null); setIpPage(1); }}>{PERIODS.map(period => <option value={period.value} key={period.value}>{period.label}</option>)}</select>
        <button onClick={() => { void overview.refetch(); if (tab === 'ips') void multi.refetch(); }} className="btn-secondary flex items-center gap-2 text-sm"><RefreshCw size={15} className={overview.isFetching ? 'animate-spin' : ''} />Actualizar</button></div></div>
    {overview.isLoading && <p className="glass-card p-4 text-sm text-surface-400">Consultando Wazuh Indexer…</p>}
    {overview.isError && <p className="glass-card p-4 text-sm text-red-300">No se pudieron consultar los accesos. {String(overview.error)}</p>}
    {data && <>
      {(data.manager_error || data.archives_error || data.alerts_error) && <p className="glass-card p-3 text-sm text-amber-300">{data.manager_error && 'Inventario de agentes no disponible. '}{data.archives_error && `${data.archives_error}. `}{data.alerts_error && 'Alertas no disponibles; el tráfico sí fue consultado.'}</p>}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3"><Stat label="Solicitudes registradas" value={number(data.total_requests)} note="Puede haber registros repetidos entre proxies encadenados" />
        <Stat label="Sitios observados" value={number(data.sites.length)} note="Con dominio decodificado" />
        <Stat label="Respuestas 5xx con dominio" value={number(total5)} note="Errores del sitio o servidor de destino" />
        <Stat label="Fuentes recibiendo" value={`${sourceCount} / ${data.sources.length}`} note="Últimos 15 minutos" /></div>
      <div className="glass-card p-4"><div className="flex items-center gap-2 mb-3"><Activity size={16} className="text-cyan-400" /><h2 className="font-semibold">Actividad registrada</h2><span className="text-xs text-surface-500">{hours <= 6 ? 'por minuto' : 'por hora'}</span></div>
        {chart.length ? <div className="h-44"><ResponsiveContainer width="100%" height="100%"><AreaChart data={chart}><XAxis dataKey="label" tick={{ fontSize: 10 }} minTickGap={32} /><YAxis tick={{ fontSize: 10 }} width={40} /><Tooltip contentStyle={{ background: '#1e293b', border: '1px solid #334155' }} /><Area type="monotone" dataKey="requests" name="Solicitudes" stroke="#22d3ee" fill="#22d3ee" fillOpacity={0.14} /><Area type="monotone" dataKey="s4" name="4xx decodificados" stroke="#fbbf24" fill="none" /><Area type="monotone" dataKey="s5" name="5xx decodificados" stroke="#fb7185" fill="none" /></AreaChart></ResponsiveContainer></div> : <p className="text-sm text-surface-500">Sin actividad en el período.</p>}</div>
      <div role="tablist" aria-label="Secciones de proxies" className="flex gap-2 border-b border-surface-800 pb-2">{([['sites', 'Sitios'], ['ips', 'IP en varios sitios'], ['sources', 'Cobertura']] as const).map(([key, label]) => <button key={key} role="tab" aria-selected={tab === key} onClick={() => { setTab(key); setDomain(null); setIp(null); }} className={`px-3 py-2 rounded-lg text-sm ${tab === key ? 'bg-brand-600 text-white' : 'text-surface-400 hover:bg-surface-800'}`}>{label}</button>)}</div>
      {tab === 'sites' && <><section className="glass-card p-4 space-y-3"><div className="flex flex-wrap justify-between gap-3"><div><h2 className="font-semibold">{search ? 'Dominios encontrados' : 'Top de sitios'}</h2><p className="text-xs text-surface-500">Ordenado por solicitudes registradas. El porcentaje usa el total del período, incluidos los accesos sin dominio.</p></div>
        <label className="relative"><Search size={14} className="absolute left-2.5 top-2.5 text-surface-500" /><input aria-label="Buscar dominio" className="input pl-8" placeholder="Buscar dominio" value={search} onChange={event => { setSearch(event.target.value); setDomain(null); }} /></label></div>
        <div className="overflow-x-auto"><table className="data-table w-full text-sm"><thead><tr><th>Dominio</th><th>Solicitudes</th><th>% del total</th><th>2xx</th><th>3xx</th><th>4xx</th><th>5xx</th><th>Seguridad</th><th>Última</th></tr></thead><tbody>{sites.map(row => <tr key={row.domain} className="cursor-pointer hover:bg-surface-800/50" onClick={() => setDomain(row.domain)}><td><button className="text-left text-brand-300 font-medium hover:underline break-all">{row.domain}</button></td><td>{number(row.requests)}</td><td className="font-semibold">{percent(row.percent)}</td><td>{number(row.s2)}</td><td>{number(row.s3)}</td><td>{number(row.s4)}</td><td className={row.s5 ? 'text-red-300' : ''}>{number(row.s5)}</td><td>{data.alerts_error ? <span title="No se pudieron consultar las alertas">—</span> : <>{number(row.alerts_security)}{(row.alerts_warning || row.alerts_error) ? <span className="block text-[11px] text-surface-500">{row.alerts_warning} avisos · {row.alerts_error} errores técnicos</span> : null}</>}</td><td className="whitespace-nowrap">{when(row.last_at)}</td></tr>)}</tbody></table></div>
        {!sites.length && <p className="text-sm text-surface-500">No hay dominios para mostrar.</p>}
        {data.sites.length > 10 && !search && <button className="text-sm text-brand-300 hover:underline" onClick={() => setAllSites(value => !value)}>{allSites ? 'Mostrar top 10' : `Ver todos los sitios (${data.sites.length})`}</button>}
        {data.unidentified_requests > 0 && <p className="text-xs text-amber-300">{number(data.unidentified_requests)} solicitudes sin dominio identificable están incluidas en el total.</p>}
      </section>{domain && <SiteDetail domain={domain} hours={hours} onClose={() => setDomain(null)} />}</>}
      {tab === 'ips' && <section className="glass-card p-4 space-y-3"><div><h2 className="font-semibold">IP observadas en más de un dominio</h2><p className="text-xs text-surface-500">Los 4xx indican respuestas al cliente; los 5xx pueden ser fallos del sitio. Ninguno implica por sí solo un ataque.</p></div>
        {multi.isLoading && <p className="text-sm text-surface-400">Agrupando IP y dominios…</p>}
        {multi.isError && <p className="text-sm text-red-300">No se pudo completar la consulta. {String(multi.error)}</p>}
        {multi.data && <><div className="overflow-x-auto"><table className="data-table w-full text-sm"><thead><tr><th>IP</th><th>Dominios</th><th>Con 4xx</th><th>Solicitudes</th><th>4xx</th><th>5xx</th><th></th></tr></thead><tbody>{multi.data.items.map(row => <tr key={row.ip}><td className="font-mono">{row.ip}</td><td>{row.domain_count}</td><td>{row.failed_domain_count}</td><td>{number(row.requests)}</td><td>{number(row.s4)}</td><td>{number(row.s5)}</td><td><button className="text-brand-300 hover:underline flex items-center gap-1" onClick={() => setIp(ip === row.ip ? null : row.ip)}>Ver recorrido <ArrowRight size={13} /></button></td></tr>)}</tbody></table></div>
          {!multi.data.items.length && <p className="text-sm text-surface-500">No se encontraron IP en varios dominios en este período.</p>}
          {multi.data.total > multi.data.page_size && <div className="flex items-center justify-end gap-3 text-xs text-surface-400"><button className="btn-secondary disabled:opacity-40" disabled={ipPage <= 1} onClick={() => { setIpPage(page => page - 1); setIp(null); }}>Anterior</button><span>Página {ipPage} de {Math.ceil(multi.data.total / multi.data.page_size)}</span><button className="btn-secondary disabled:opacity-40" disabled={ipPage * multi.data.page_size >= multi.data.total} onClick={() => { setIpPage(page => page + 1); setIp(null); }}>Siguiente</button></div>}
          {activeIp && <div className="border-t border-surface-800 pt-4 space-y-3"><div className="flex flex-wrap items-center justify-between gap-2"><h3 className="font-semibold font-mono">{activeIp.ip}</h3><div className="flex gap-3 text-xs"><Link className="text-brand-300 hover:underline" to={`/reputation?${new URLSearchParams({ ip: activeIp.ip })}`}>Reputación</Link><Link className="text-brand-300 hover:underline" to={`/wazuh/candidates?${new URLSearchParams({ ip: activeIp.ip })}`}>Buscar en Candidatas</Link></div></div>
            <div className="overflow-x-auto"><table className="data-table w-full text-xs"><thead><tr><th>Dominio</th><th>Solicitudes</th><th>4xx</th><th>5xx</th></tr></thead><tbody>{activeIp.domains.map(row => <tr key={row.domain}><td>{row.domain}</td><td>{number(row.requests)}</td><td>{number(row.s4)}</td><td>{number(row.s5)}</td></tr>)}</tbody></table></div></div>}
        </>}
      </section>}
      {tab === 'sources' && <section className="glass-card p-4 space-y-3"><h2 className="font-semibold flex items-center gap-2"><Server size={16} /> Cobertura de proxies</h2><p className="text-xs text-surface-500">El agente puede estar conectado aunque sus logs de acceso aún no lleguen o no estén decodificados.</p>
        <div className="overflow-x-auto"><table className="data-table w-full text-sm"><thead><tr><th>Agente</th><th>Fuente</th><th>Estado</th><th>Último acceso</th></tr></thead><tbody>{data.sources.map(row => <tr key={row.id}><td><Link className="text-brand-300 hover:underline" to={`/wazuh/agents/${encodeURIComponent(row.agent_id)}`}>{row.agent_name}</Link><span className="block text-xs text-surface-500">{row.kind} · {row.agent_status}</span></td><td className="font-mono text-xs max-w-80 truncate" title={row.location || ''}>{row.location || '—'}</td><td className={row.status === 'receiving' ? 'text-emerald-300' : 'text-amber-300'}>{sourceLabels[row.status]}</td><td className="whitespace-nowrap">{when(row.last_at)}</td></tr>)}</tbody></table></div>
        {!data.sources.length && <p className="text-sm text-surface-500">Wazuh no informó fuentes de acceso de proxies en los últimos 7 días.</p>}
      </section>}
      <p className="text-xs text-surface-500 flex gap-1 items-start"><ShieldAlert size={13} className="shrink-0 mt-0.5" /> Las cifras representan registros recibidos por Wazuh. Una IP frecuente, un 4xx o la ausencia de alertas no confirman seguridad ni actividad maliciosa. Las solicitudes por minuto no miden concurrencia.</p>
    </>}
  </div>;
}
