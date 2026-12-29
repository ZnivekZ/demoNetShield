import { useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { Activity, ArrowRight, Globe2, RefreshCw, Search, Server, ShieldAlert } from 'lucide-react';
import { Area, AreaChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { useProxyCatalog, useProxyMultiSiteIps, useProxyOverview } from '../../hooks/useProxies';
import type { ProxyAgentSummary, ProxyOverview, ProxySite, ProxySiteByAgent, ProxySource } from '../../types';
import SiteDetailPanel from './SiteDetailPanel';

type Tab = 'sites' | 'ips' | 'sources';
type SiteMode = 'overall' | 'proxy';
const PRESETS = [
  { value: 5, label: '5 min' }, { value: 10, label: '10 min' },
  { value: 15, label: '15 min' }, { value: 30, label: '30 min' },
  { value: 60, label: '1 hora' }, { value: 120, label: '2 horas' },
  { value: 360, label: '6 horas' }, { value: 1440, label: '24 horas' },
  { value: 10080, label: '7 días' },
];
const number = (value: number) => value.toLocaleString('es-AR');
const percent = (value: number) => value.toLocaleString('es-AR', { minimumFractionDigits: 2, maximumFractionDigits: 2 }) + ' %';
const periodLabel = (minutes: number) => minutes < 60 ? minutes + ' min' : minutes % 1440 === 0 ? minutes / 1440 + (minutes === 1440 ? ' día' : ' días') : minutes % 60 === 0 ? minutes / 60 + ' h' : minutes + ' min';
const when = (value: string | null | undefined) => value
  ? new Date(value).toLocaleString('es-AR', { timeZone: 'America/Argentina/Buenos_Aires', day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' })
  : '—';
const sourceLabels: Record<ProxySource['status'], string> = {
  receiving: 'Accesos en los últimos 15 min', stale: 'Sin accesos en los últimos 15 min',
  unparsed: 'Logs sin dominio o estado HTTP', no_access_logs: 'Sin access logs verificados',
  disconnected: 'Agente desconectado',
};

function Stat({ label, value, note, onClick }: { label: string; value: string; note?: string; onClick?: () => void }) {
  const content = <><div className="text-xs text-surface-400">{label}</div><div className="mt-1 text-2xl font-bold text-surface-100">{value}</div>{note && <div className="mt-1 text-[11px] text-surface-500">{note}</div>}</>;
  return onClick
    ? <button type="button" onClick={onClick} className="glass-card p-4 text-left hover:border-cyan-500/50 focus:outline-none focus:ring-2 focus:ring-cyan-500">{content}</button>
    : <div className="glass-card p-4">{content}</div>;
}

function SitesCount({ data, onSelect }: { data: ProxyOverview; onSelect: (agentId: string) => void }) {
  const [open, setOpen] = useState(false);
  return <div className="glass-card group relative z-20 p-4">
    <button type="button" onClick={() => setOpen(value => !value)} aria-expanded={open} className="block w-full text-left focus:outline-none">
      <span className="block text-xs text-surface-400">Sitios observados</span>
      <span className="mt-1 block text-2xl font-bold">{number(data.sites.length)}</span>
      <span className="mt-1 block text-[11px] text-surface-500">Dominios con accesos · pasá el mouse o tocá para ver por proxy</span>
    </button>
    <div className={'absolute left-0 right-0 top-full z-30 mt-1 max-h-72 overflow-auto rounded-xl border border-surface-700 bg-surface-900 p-3 shadow-xl ' + (open ? 'block' : 'hidden group-hover:block group-focus-within:block')}>
      <p className="mb-2 text-xs font-semibold text-surface-300">Sitios con tráfico en este período, por proxy</p>
      {data.proxies.map(proxy => <button type="button" key={proxy.agent_id} onClick={() => { onSelect(proxy.agent_id); setOpen(false); }} className="flex w-full justify-between gap-3 rounded px-2 py-1.5 text-left text-xs hover:bg-surface-800"><span className="min-w-0 truncate">{proxy.agent_name}</span><b className="shrink-0">{number(proxy.sites_count)}</b></button>)}
      {!data.proxies.length && <p className="text-xs text-surface-500">No hay proxies detectados.</p>}
      <p className="mt-2 text-[11px] text-surface-500">Un dominio puede aparecer en varios proxies; el total cuenta cada uno una sola vez. La vista Por proxy también incluye sitios del historial.</p>
    </div>
  </div>;
}

function SitesTable({ rows, overall, total, alertsError, onSelect }: {
  rows: (ProxySite | ProxySiteByAgent)[]; overall: boolean; total: number;
  alertsError: boolean; onSelect: (domain: string) => void;
}) {
  return <div className="overflow-x-auto"><table className="data-table w-full text-sm"><thead><tr><th>Dominio</th><th>Solicitudes</th><th>{overall ? '% del total' : '% del proxy'}</th>{!overall && <th>Actividad</th>}<th>2xx</th><th>3xx</th><th>4xx</th><th>5xx</th>{overall && <th>Seguridad</th>}<th>{overall ? 'Última' : 'Última conocida'}</th></tr></thead>
    <tbody>{rows.map(row => <tr key={row.domain} className="hover:bg-surface-800/50"><td><button type="button" onClick={() => onSelect(row.domain)} className="text-left font-medium text-brand-300 hover:underline break-all">{row.domain}</button></td><td>{number(row.requests)}</td><td className="font-semibold">{percent(row.percent)}</td>{!overall && <td className="whitespace-nowrap text-xs">{'in_period' in row && !row.in_period ? <span className="text-surface-500">Sin tráfico en período</span> : <span className="text-emerald-300">En período</span>}</td>}<td>{number(row.s2)}</td><td>{number(row.s3)}</td><td>{number(row.s4)}</td><td className={row.s5 ? 'text-red-300' : ''}>{number(row.s5)}</td>{overall && <td>{alertsError ? '—' : 'alerts_security' in row ? number(row.alerts_security) : '—'}</td>}<td className="whitespace-nowrap">{when(row.last_at)}</td></tr>)}</tbody></table>
    {!rows.length && <p className="py-4 text-sm text-surface-500">No hay dominios para mostrar.</p>}
    {overall && total > rows.length && <p className="pt-2 text-xs text-surface-500">Mostrando {number(rows.length)} de {number(total)} dominios.</p>}
  </div>;
}

function ProxyPicker({ proxies, value, onChange }: { proxies: ProxyAgentSummary[]; value: string; onChange: (id: string) => void }) {
  return <label className="flex flex-col gap-1 text-xs text-surface-400">Proxy
    <select className="input min-w-52 text-sm" aria-label="Elegir proxy" value={value} onChange={event => onChange(event.target.value)}>
      {proxies.map(proxy => <option key={proxy.agent_id} value={proxy.agent_id}>{proxy.agent_name} · {proxy.sites_count} sitios</option>)}
    </select>
  </label>;
}

export default function ProxiesPage() {
  const [minutes, setMinutes] = useState(5);
  const [periodChoice, setPeriodChoice] = useState('5');
  const [customValue, setCustomValue] = useState(5);
  const [customUnit, setCustomUnit] = useState(1);
  const [periodError, setPeriodError] = useState('');
  const [tab, setTab] = useState<Tab>('sites');
  const [siteMode, setSiteMode] = useState<SiteMode>('overall');
  const [selectedProxyId, setSelectedProxyId] = useState('');
  const [search, setSearch] = useState('');
  const [allSites, setAllSites] = useState(false);
  const [domain, setDomain] = useState<string | null>(null);
  const [ip, setIp] = useState<string | null>(null);
  const [ipPage, setIpPage] = useState(1);
  const overview = useProxyOverview(minutes);
  const catalog = useProxyCatalog(tab === 'sites' && siteMode === 'proxy');
  const multi = useProxyMultiSiteIps(minutes, ipPage, tab === 'ips');
  const data = overview.data;
  const proxyList = useMemo(() => {
    const byAgent = new Map<string, ProxyAgentSummary>();
    for (const proxy of data?.proxies || []) {
      byAgent.set(proxy.agent_id, { ...proxy, sites: proxy.sites.map(site => ({ ...site, in_period: true })) });
    }
    for (const known of catalog.data?.proxies || []) {
      const proxy = byAgent.get(known.agent_id) || {
        agent_id: known.agent_id, agent_name: known.agent_name, kind: known.kind,
        requests: 0, sites_count: 0, sites: [] as ProxySiteByAgent[],
      };
      const sitesByDomain = new Map(proxy.sites.map(site => [site.domain, site]));
      for (const historical of known.domains) {
        if (!sitesByDomain.has(historical.domain)) {
          sitesByDomain.set(historical.domain, { domain: historical.domain, requests: 0,
            percent: 0, s2: 0, s3: 0, s4: 0, s5: 0,
            last_at: historical.last_at, in_period: false });
        }
      }
      proxy.sites = [...sitesByDomain.values()].sort((a, b) =>
        Number(!!b.in_period) - Number(!!a.in_period) || b.requests - a.requests || a.domain.localeCompare(b.domain));
      proxy.sites_count = proxy.sites.length;
      byAgent.set(proxy.agent_id, proxy);
    }
    return [...byAgent.values()].sort((a, b) => a.agent_name.localeCompare(b.agent_name));
  }, [data?.proxies, catalog.data?.proxies]);
  const selectedProxy = proxyList.find(proxy => proxy.agent_id === selectedProxyId) || proxyList[0];
  const baseSites = siteMode === 'proxy' ? selectedProxy?.sites || [] : data?.sites || [];
  const filteredSites = baseSites.filter(row => row.domain.includes(search.trim().toLowerCase()));
  const sites = siteMode === 'overall' && !allSites && !search ? filteredSites.slice(0, 10) : filteredSites;
  const chart = data?.timeline.map(row => ({ ...row, label: when(row.at) })) || [];
  const peak = Math.max(0, ...chart.map(row => row.requests));
  const trafficProxies = data?.proxies.filter(proxy => proxy.requests > 0).length || 0;
  const activeIp = multi.data?.items.find(row => row.ip === ip);

  function changePeriod(value: number) {
    setMinutes(value); setDomain(null); setIp(null); setIpPage(1); setPeriodError('');
  }

  function applyCustom() {
    const value = customValue * customUnit;
    if (!Number.isInteger(customValue) || !Number.isInteger(value) || value < 5 || value > 10080) {
      setPeriodError('Elegí un período entero entre 5 minutos y 7 días.');
      return;
    }
    changePeriod(value);
  }

  function selectProxy(agentId: string) {
    setSelectedProxyId(agentId); setSiteMode('proxy'); setTab('sites'); setDomain(null); setSearch('');
  }

  return <div data-refresh="proxies.overview proxies.multi-site-ips proxies.site" className="mx-auto max-w-[1600px] space-y-5 p-4 text-surface-100 sm:p-6">
    <div className="flex flex-wrap items-start justify-between gap-3"><div><div className="flex items-center gap-2"><Globe2 className="text-cyan-400" size={24} /><h1 className="text-2xl font-bold">Proxies y sitios</h1></div><p className="mt-1 text-sm text-surface-400">Solicitudes registradas por Wazuh en los proxies con logs disponibles.</p></div>
      <div className="flex flex-wrap items-end gap-2"><label className="flex flex-col gap-1 text-xs text-surface-400">Período
        <select aria-label="Período" className="input text-sm" value={periodChoice} onChange={event => { setPeriodChoice(event.target.value); if (event.target.value !== 'custom') changePeriod(Number(event.target.value)); }}>
          {PRESETS.map(period => <option value={period.value} key={period.value}>{period.label}</option>)}<option value="custom">Personalizar…</option>
        </select></label>
        <button type="button" onClick={() => { void overview.refetch(); if (tab === 'ips') void multi.refetch(); if (tab === 'sites' && siteMode === 'proxy') void catalog.refetch(); }} className="btn-secondary flex items-center gap-2 text-sm"><RefreshCw size={15} className={overview.isFetching || catalog.isFetching ? 'animate-spin' : ''} />Actualizar</button>
      </div>
    </div>
    {periodChoice === 'custom' && <div className="glass-card flex flex-wrap items-end gap-2 p-3"><label className="flex flex-col gap-1 text-xs text-surface-400">Duración<input type="number" min="1" step="1" className="input w-24 text-sm" value={customValue} onChange={event => setCustomValue(Number(event.target.value))} /></label><label className="flex flex-col gap-1 text-xs text-surface-400">Unidad<select className="input text-sm" value={customUnit} onChange={event => setCustomUnit(Number(event.target.value))}><option value={1}>minutos</option><option value={60}>horas</option><option value={1440}>días</option></select></label><button type="button" className="btn-secondary text-sm" onClick={applyCustom}>Aplicar</button><span className="text-xs text-surface-500">Activo: {periodLabel(minutes)} · máximo 7 días</span>{periodError && <p role="alert" className="w-full text-xs text-red-300">{periodError}</p>}</div>}
    {overview.isLoading && <p className="glass-card p-4 text-sm text-surface-400">Consultando Wazuh Indexer…</p>}
    {overview.isError && <p className="glass-card p-4 text-sm text-red-300">No se pudieron consultar los accesos. {String(overview.error)}</p>}
    {data && <>
      {(data.manager_error || data.archives_error || data.alerts_error) && <p className="glass-card p-3 text-sm text-amber-300">{data.manager_error && 'Inventario de agentes no disponible. '}{data.archives_error && data.archives_error + '. '}{data.alerts_error && 'Alertas no disponibles; el tráfico sí fue consultado.'}</p>}
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <Stat label="Solicitudes registradas" value={number(data.total_requests)} note="En el período; puede haber duplicados entre proxies encadenados" />
        <SitesCount data={data} onSelect={selectProxy} />
        <Stat label={'Pico de solicitudes/' + (minutes <= 360 ? 'min' : 'hora')} value={number(peak)} note="Mayor intervalo del gráfico; no mide usuarios simultáneos" />
        <Stat label="Proxies con tráfico" value={number(trafficProxies)} note={'De ' + number(data.proxies.length) + ' proxies detectados por Wazuh · ver cobertura'} onClick={() => setTab('sources')} />
      </div>
      <section className="glass-card p-4"><div className="mb-3 flex items-center gap-2"><Activity size={16} className="text-cyan-400" /><h2 className="font-semibold">Actividad registrada</h2><span className="text-xs text-surface-500">{minutes <= 360 ? 'por minuto' : 'por hora'} · últimos {periodLabel(minutes)}</span></div>
        {chart.length ? <div className="h-44"><ResponsiveContainer width="100%" height="100%"><AreaChart data={chart}><XAxis dataKey="label" tick={{ fontSize: 10 }} minTickGap={32} /><YAxis tick={{ fontSize: 10 }} width={40} /><Tooltip contentStyle={{ background: '#1e293b', border: '1px solid #334155' }} /><Area type="monotone" dataKey="requests" name="Solicitudes" stroke="#22d3ee" fill="#22d3ee" fillOpacity={0.14} /><Area type="monotone" dataKey="s4" name="4xx decodificados" stroke="#fbbf24" fill="none" /><Area type="monotone" dataKey="s5" name="5xx decodificados" stroke="#fb7185" fill="none" /></AreaChart></ResponsiveContainer></div> : <p className="text-sm text-surface-500">Sin actividad en el período.</p>}</section>
      <div role="tablist" aria-label="Secciones de proxies" className="flex flex-wrap gap-2 border-b border-surface-800 pb-2">{([['sites', 'Sitios'], ['ips', 'IP en varios sitios'], ['sources', 'Cobertura']] as const).map(([key, label]) => <button type="button" key={key} role="tab" aria-selected={tab === key} onClick={() => { setTab(key); setDomain(null); setIp(null); }} className={'rounded-lg px-3 py-2 text-sm ' + (tab === key ? 'bg-brand-600 text-white' : 'text-surface-400 hover:bg-surface-800')}>{label}</button>)}</div>
      {tab === 'sites' && <section className="space-y-4"><div className="glass-card space-y-4 p-4"><div className="flex flex-wrap items-start justify-between gap-3"><div><h2 className="font-semibold">{siteMode === 'overall' ? 'Sitios de todos los proxies' : 'Sitios por proxy'}</h2><p className="text-xs text-surface-500">{siteMode === 'overall' ? 'Top general por solicitudes; el porcentaje incluye accesos sin dominio.' : 'Catálogo del historial conservado por Wazuh. Primero aparecen los dominios con tráfico en el período; después, los históricos sin tráfico, por nombre.'}</p></div><label className="relative"><Search size={14} className="absolute left-2.5 top-2.5 text-surface-500" /><input aria-label="Buscar dominio" className="input pl-8" placeholder="Buscar dominio" value={search} onChange={event => { setSearch(event.target.value); setDomain(null); }} /></label></div>
          <div className="flex flex-wrap items-end gap-3"><div role="group" aria-label="Vista de sitios" className="flex rounded-lg border border-surface-700 p-1"><button type="button" aria-pressed={siteMode === 'overall'} onClick={() => { setSiteMode('overall'); setDomain(null); }} className={'rounded px-3 py-1.5 text-sm ' + (siteMode === 'overall' ? 'bg-brand-600 text-white' : 'text-surface-400')}>Top general</button><button type="button" aria-pressed={siteMode === 'proxy'} onClick={() => { setSiteMode('proxy'); setDomain(null); }} className={'rounded px-3 py-1.5 text-sm ' + (siteMode === 'proxy' ? 'bg-brand-600 text-white' : 'text-surface-400')}>Por proxy</button></div>{siteMode === 'proxy' && selectedProxy && <ProxyPicker proxies={proxyList} value={selectedProxy.agent_id} onChange={id => { setSelectedProxyId(id); setDomain(null); }} />}</div>
          {siteMode === 'proxy' && catalog.isLoading && <p role="status" className="text-sm text-cyan-300">Consultando todos los dominios del historial Wazuh…</p>}
          {siteMode === 'proxy' && catalog.isError && <p role="alert" className="text-sm text-amber-300">No se pudo cargar el catálogo histórico. Se muestran solo los sitios del período.</p>}
          {siteMode === 'proxy' && catalog.data?.archives_error && <p role="alert" className="text-sm text-amber-300">{catalog.data.archives_error}</p>}
          {siteMode === 'proxy' && selectedProxy && <div className="rounded-lg border border-surface-800 bg-surface-900/50 p-3 text-sm"><div className="flex flex-wrap justify-between gap-2"><div><strong>{selectedProxy.agent_name}</strong><span className="ml-2 text-xs text-surface-500">{selectedProxy.kind}</span></div><Link to={'/wazuh/agents/' + encodeURIComponent(selectedProxy.agent_id)} className="text-xs text-brand-300 hover:underline">Ver agente Wazuh</Link></div><p className="mt-1 text-xs text-surface-400">{number(selectedProxy.sites_count)} dominios conocidos por Wazuh · {number(selectedProxy.requests)} solicitudes en este período</p></div>}
          <SitesTable rows={sites} overall={siteMode === 'overall'} total={filteredSites.length} alertsError={!!data.alerts_error} onSelect={setDomain} />
          {siteMode === 'overall' && data.sites.length > 10 && !search && <button type="button" className="text-sm text-brand-300 hover:underline" onClick={() => setAllSites(value => !value)}>{allSites ? 'Mostrar top 10' : 'Ver todos los sitios (' + data.sites.length + ')'}</button>}
          {data.unidentified_requests > 0 && siteMode === 'overall' && <p className="text-xs text-amber-300">{number(data.unidentified_requests)} solicitudes sin dominio identificable están incluidas en el total.</p>}
          {siteMode === 'proxy' && <p className="text-xs text-surface-500">Se muestran dominios con al menos un registro archivado en Wazuh; esta vista no consulta la configuración de los proxies.</p>}
        </div>{domain && <SiteDetailPanel domain={domain} minutes={minutes} sources={data.sources} onClose={() => setDomain(null)} />}</section>}
      {tab === 'ips' && <section className="glass-card space-y-3 p-4"><div><h2 className="font-semibold">IP observadas en más de un dominio</h2><p className="text-xs text-surface-500">Los 4xx son respuestas al cliente; los 5xx pueden ser fallos del sitio. Ninguno implica por sí solo un ataque.</p></div>
        {multi.isLoading && <p className="text-sm text-surface-400">Agrupando IP y dominios…</p>}{multi.isError && <p className="text-sm text-red-300">No se pudo completar la consulta. {String(multi.error)}</p>}
        {multi.data && <><div className="overflow-x-auto"><table className="data-table w-full text-sm"><thead><tr><th>IP</th><th>Proxies de origen</th><th>Dominios</th><th>Con 4xx</th><th>Solicitudes</th><th>4xx</th><th>5xx</th><th></th></tr></thead><tbody>{multi.data.items.map(row => <tr key={row.ip}><td className="font-mono">{row.ip}</td><td><div className="flex max-w-56 flex-wrap gap-x-2 gap-y-1">{row.proxies?.map(proxy => <Link key={proxy.agent_id} to={'/wazuh/agents/' + encodeURIComponent(proxy.agent_id)} title={number(proxy.requests) + ' solicitudes'} className="text-xs text-brand-300 hover:underline">{proxy.agent_name}</Link>)}</div></td><td>{row.domain_count}</td><td>{row.failed_domain_count}</td><td>{number(row.requests)}</td><td>{number(row.s4)}</td><td>{number(row.s5)}</td><td><button type="button" className="flex items-center gap-1 text-brand-300 hover:underline" onClick={() => setIp(ip === row.ip ? null : row.ip)}>Ver recorrido <ArrowRight size={13} /></button></td></tr>)}</tbody></table></div>
          {!multi.data.items.length && <p className="text-sm text-surface-500">No se encontraron IP en varios dominios en este período.</p>}
          {multi.data.total > multi.data.page_size && <div className="flex items-center justify-end gap-3 text-xs text-surface-400"><button type="button" className="btn-secondary disabled:opacity-40" disabled={ipPage <= 1} onClick={() => { setIpPage(page => page - 1); setIp(null); }}>Anterior</button><span>Página {ipPage} de {Math.ceil(multi.data.total / multi.data.page_size)}</span><button type="button" className="btn-secondary disabled:opacity-40" disabled={ipPage * multi.data.page_size >= multi.data.total} onClick={() => { setIpPage(page => page + 1); setIp(null); }}>Siguiente</button></div>}
          {activeIp && <div className="space-y-3 border-t border-surface-800 pt-4"><div className="flex flex-wrap items-center justify-between gap-2"><h3 className="font-mono font-semibold">{activeIp.ip}</h3><div className="flex gap-3 text-xs"><Link className="text-brand-300 hover:underline" to={'/reputation?' + new URLSearchParams({ ip: activeIp.ip })}>Reputación</Link><Link className="text-brand-300 hover:underline" to={'/wazuh/candidates?' + new URLSearchParams({ ip: activeIp.ip })}>Buscar en Candidatas</Link></div></div><div className="overflow-x-auto"><table className="data-table w-full text-xs"><thead><tr><th>Dominio</th><th>Proxy</th><th>Solicitudes</th><th>4xx</th><th>5xx</th></tr></thead><tbody>{activeIp.domains.map(row => <tr key={row.domain}><td>{row.domain}</td><td>{row.proxies?.map(proxy => proxy.agent_name).join(', ') || '—'}</td><td>{number(row.requests)}</td><td>{number(row.s4)}</td><td>{number(row.s5)}</td></tr>)}</tbody></table></div></div>}
        </>}
      </section>}
      {tab === 'sources' && <section className="glass-card space-y-3 p-4"><h2 className="flex items-center gap-2 font-semibold"><Server size={16} /> Cobertura de logs</h2><p className="text-xs text-surface-500">Cada fila es un archivo de access log, no un proxy. “Últimos 15 min” describe ese archivo y puede diferir del período seleccionado arriba. Un proxy puede tener varios archivos.</p>
        <div className="overflow-x-auto"><table className="data-table w-full text-sm"><thead><tr><th>Proxy / agente</th><th>Archivo</th><th>Estado del log</th><th>Último acceso</th></tr></thead><tbody>{data.sources.map(row => <tr key={row.id}><td><Link className="text-brand-300 hover:underline" to={'/wazuh/agents/' + encodeURIComponent(row.agent_id)}>{row.agent_name}</Link><span className="block text-xs text-surface-500">{row.kind} · {row.agent_status}</span></td><td className="max-w-80 truncate font-mono text-xs" title={row.location || ''}>{row.location || '—'}</td><td className={row.status === 'receiving' ? 'text-emerald-300' : 'text-amber-300'}>{sourceLabels[row.status]}</td><td className="whitespace-nowrap">{when(row.last_at)}</td></tr>)}</tbody></table></div>
        {!data.sources.length && <p className="text-sm text-surface-500">Wazuh no informó fuentes de acceso de proxies en los últimos 7 días.</p>}
      </section>}
      <p className="flex items-start gap-1 text-xs text-surface-500"><ShieldAlert size={13} className="mt-0.5 shrink-0" /> Las cifras representan registros recibidos por Wazuh. Solicitudes por minuto y pico de tráfico no miden concurrencia.</p>
    </>}
  </div>;
}
