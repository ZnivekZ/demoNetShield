import { useState } from 'react';
import { useMutation, useQuery } from '@tanstack/react-query';
import { Link, useSearchParams } from 'react-router-dom';
import { Activity, Globe2, Mail, Search, ShieldQuestion } from 'lucide-react';
import { IpReputationView } from './IpReputationView';
import { reputationWorkbenchApi } from '../../services/reputationWorkbenchApi';
import type { ActionResult, EnrichmentResult, ProviderResult } from '../../services/reputationWorkbenchApi';
import { candidateApi } from '../../services/candidateApi';
import { api, blocklistApi, reputationApi } from '../../services/api';
import type { APIResponse } from '../../types';

const labels: Record<string, string> = {
  internetdb: 'Shodan InternetDB', ripe: 'RIPEstat', ipqualityscore: 'IPQualityScore',
  otx: 'AlienVault OTX', threatfox: 'ThreatFox', safebrowsing: 'Google Safe Browsing',
  phishtank: 'PhishTank', urlhaus: 'URLhaus', urlscan: 'urlscan.io', rdap: 'RDAP',
  a: 'DNS A', aaaa: 'DNS AAAA', mx: 'DNS MX', spf: 'DNS TXT / SPF',
  dmarc: 'DNS DMARC', mta_sts: 'DNS MTA-STS', disify: 'DISIFY',
  xposedornot: 'XposedOrNot', gravatar: 'Gravatar', github: 'GitHub público',
};

const statuses: Record<ProviderResult['status'], string> = {
  ok: 'Consultado', no_data: 'Sin datos', unconfigured: 'Sin configurar',
  rate_limited: 'Cuota agotada', error: 'No disponible',
};

function shortValue(value: unknown): string {
  if (value === null || value === undefined) return '—';
  if (typeof value === 'boolean') return value ? 'Sí' : 'No';
  if (Array.isArray(value)) return value.length ? `${value.length} elemento(s)` : 'Ninguno';
  if (typeof value === 'object') return 'Ver detalle';
  return String(value).slice(0, 140);
}

function signal(name: string, result: ProviderResult): { text: string; alert: boolean } | null {
  if (result.status !== 'ok' || !result.data) return null;
  const data = result.data;
  if (name === 'safebrowsing') return { text: Array.isArray(data.threats) && data.threats.length
    ? `${data.threats.length} amenaza(s) reportada(s)` : 'Sin coincidencias reportadas', alert: Array.isArray(data.threats) && data.threats.length > 0 };
  if (name === 'phishtank') {
    const info = data.results as Record<string, unknown> | undefined;
    if (typeof info?.in_database !== 'boolean') return null;
    return { text: info?.in_database ? 'URL registrada en PhishTank' : 'URL sin registro en PhishTank', alert: !!info?.in_database };
  }
  if (name === 'urlhaus') return { text: `URL registrada · ${String(data.url_status || 'estado no informado')}`, alert: true };
  if (name === 'threatfox') return { text: 'Indicador registrado en ThreatFox', alert: true };
  if (name === 'xposedornot') {
    const breaches = Array.isArray(data.breaches) ? data.breaches.flat().length : 0;
    return { text: breaches ? `${breaches} filtración(es) registrada(s)` : 'Sin filtraciones registradas', alert: breaches > 0 };
  }
  if (name === 'ipqualityscore' && typeof data.fraud_score === 'number')
    return { text: `Puntaje de riesgo: ${data.fraud_score}`, alert: data.fraud_score >= 75 };
  if (name === 'disify' && typeof data.disposable === 'boolean')
    return { text: data.disposable ? 'Dirección desechable detectada' : 'Sin señal de correo desechable', alert: data.disposable };
  if (name === 'internetdb' && Array.isArray(data.vulns))
    return { text: data.vulns.length ? `${data.vulns.length} CVE(s) vinculada(s) al host` : 'Sin CVE en InternetDB', alert: data.vulns.length > 0 };
  return null;
}

function ProviderCard({ name, result }: { name: string; result: ProviderResult }) {
  const values = result.data && typeof result.data === 'object' ? Object.entries(result.data).slice(0, 8) : [];
  const finding = signal(name, result);
  return <article className="rep-card">
    <div className="rep-card__head"><h3>{labels[name] || name}</h3><span className="rep-chip">{statuses[result.status]}</span></div>
    {finding && <p className={finding.alert ? 'rep-signal rep-signal--alert' : 'rep-signal'}>{finding.text}</p>}
    {result.error && <p className="rep-muted">{result.error}</p>}
    {result.status === 'ok' && values.length === 0 && <p className="rep-muted">Sin coincidencias registradas.</p>}
    {values.map(([key, value]) => <div key={key} className="rep-row"><span>{key.replaceAll('_', ' ')}</span><b>{shortValue(value)}</b></div>)}
    {result.data && <details className="mt-2 text-xs text-surface-400"><summary className="cursor-pointer">Ver datos de la fuente</summary><pre className="mt-2 max-h-56 overflow-auto whitespace-pre-wrap break-all rounded bg-surface-950 p-2">{JSON.stringify(result.data, null, 2)}</pre></details>}
    <p className="mt-2 text-xs text-surface-500">Consulta: {new Date(result.checked_at).toLocaleString('es-AR')}</p>
  </article>;
}

function SourceGroup({ title, keys, result }: { title: string; keys: string[]; result: EnrichmentResult }) {
  const sources = keys.filter(key => result.sources[key]);
  if (!sources.length) return null;
  return <section className="space-y-3"><h2 className="text-base font-semibold">{title}</h2>
    <div className="rep-grid">{sources.map(key => <ProviderCard key={key} name={key} result={result.sources[key]} />)}</div>
  </section>;
}

function ActionCard({ title, description, action, disabled = false }: {
  title: string; description: string; action: () => Promise<ActionResult>; disabled?: boolean;
}) {
  const mutation = useMutation({ mutationFn: action });
  return <div className="rep-card space-y-2"><h3 className="font-semibold text-sm">{title}</h3>
    <p className="text-xs text-surface-400">{description}</p>
    <button type="button" className="btn btn-primary" disabled={disabled || mutation.isPending} onClick={() => mutation.mutate()}>{mutation.isPending ? 'Consultando…' : 'Ejecutar'}</button>
    {mutation.isError && <p role="alert" className="text-xs text-red-400">{mutation.error.message}</p>}
    {mutation.data && <ProviderCard name={title} result={mutation.data} />}
  </div>;
}

function UrlscanAction({ target }: { target: string }) {
  const [scanId, setScanId] = useState('');
  const [startedAt, setStartedAt] = useState(0);
  const capabilities = useQuery({ queryKey: ['reputation-caps'], queryFn: reputationApi.capabilities });
  const canScan = capabilities.data?.data?.urlscan === true;
  const mutation = useMutation({ mutationFn: () => reputationWorkbenchApi.urlscan(target),
    onSuccess: result => { if (result.status === 'ok') { setStartedAt(Date.now()); setScanId(String(result.data?.uuid || '')); } } });
  const scan = useQuery({ queryKey: ['urlscan-result', scanId],
    queryFn: () => reputationWorkbenchApi.urlscanResult(scanId), enabled: !!scanId,
    refetchInterval: query => query.state.data?.status === 'ok' || query.state.data?.status === 'error'
      || Date.now() - startedAt > 90000 ? false : 3000, retry: false });
  return <div className="rep-card space-y-2"><h3 className="font-semibold text-sm">Escanear en urlscan.io</h3>
    <p className="text-xs text-surface-400">Envía la URL para un escaneo no listado. El resultado puede contener capturas y redirecciones.</p>
    <button type="button" className="btn btn-primary" disabled={!canScan || mutation.isPending} onClick={() => { setScanId(''); mutation.mutate(); }}>{capabilities.isPending ? 'Comprobando…' : canScan ? 'Escanear' : 'Sin API key'}</button>
    {capabilities.isError && <p className="text-xs text-amber-300">No se pudo consultar la disponibilidad de urlscan.io.</p>}
    {!capabilities.isPending && !capabilities.isError && !canScan && <p className="text-xs text-surface-400">La búsqueda pública funciona; enviar un escaneo requiere URLSCAN_API_KEY.</p>}
    {mutation.isError && <p role="alert" className="text-xs text-red-400">{mutation.error.message}</p>}
    {mutation.data?.status !== 'ok' && mutation.data?.error && <p className="text-xs text-amber-300">{mutation.data.error}</p>}
    {mutation.data?.data?.result && <a className="rep-link" href={String(mutation.data.data.result)} target="_blank" rel="noreferrer">Abrir resultado en urlscan.io</a>}
    {scan.data?.status === 'ok' ? <ProviderCard name="Resultado urlscan.io" result={scan.data} /> : scanId ? <p className="text-xs text-surface-400">Escaneo enviado. Si demora, abrí el enlace de urlscan.io para revisar el resultado.</p> : null}
  </div>;
}

function GlobalpingPanel({ target, mode }: { target: string; mode: 'ip' | 'web' | 'mail' }) {
  const [kind, setKind] = useState(mode === 'web' ? 'http' : mode === 'mail' ? 'dns' : 'ping');
  const [locations, setLocations] = useState(['Argentina', 'United States', 'Germany']);
  const [measurementId, setMeasurementId] = useState('');
  const measurementTarget = mode === 'web' && kind !== 'http' ? new URL(target).hostname : target;
  const mutation = useMutation({ mutationFn: () => reputationWorkbenchApi.measure(measurementTarget, kind, locations),
    onSuccess: result => { if (result.status === 'ok') setMeasurementId(String(result.data?.id || '')); } });
  const detail = useQuery({ queryKey: ['globalping', measurementId],
    queryFn: () => reputationWorkbenchApi.measureResult(measurementId),
    enabled: !!measurementId,
    refetchInterval: query => query.state.data?.data?.status === 'in-progress' ? 1500 : false,
  });
  const kinds = mode === 'web' ? ['http', 'dns', 'ping', 'traceroute', 'mtr']
    : mode === 'mail' ? ['dns'] : ['ping', 'traceroute', 'mtr'];
  return <section className="rep-card space-y-3"><h2 className="font-semibold">Diagnóstico global · Globalping</h2>
    <p className="text-xs text-surface-400">Medición manual desde hasta tres regiones. Cada región consume una prueba gratuita.</p>
    <div className="flex flex-wrap gap-2 items-center"><label className="text-xs">Prueba <select className="input ml-2" value={kind} onChange={event => setKind(event.target.value)}>{kinds.map(item => <option key={item}>{item}</option>)}</select></label>
      {['Argentina', 'United States', 'Germany'].map(location => <label key={location} className="text-xs flex gap-1 items-center"><input type="checkbox" checked={locations.includes(location)} onChange={() => setLocations(current => current.includes(location) ? current.filter(x => x !== location) : [...current, location])} />{location}</label>)}
      <button type="button" className="btn btn-primary" disabled={!target || !locations.length || mutation.isPending} onClick={() => { setMeasurementId(''); mutation.mutate(); }}>{mutation.isPending ? 'Iniciando…' : 'Medir'}</button></div>
    {mutation.data && mutation.data.status !== 'ok' && <p className="text-sm text-red-400">{mutation.data.error}</p>}
    {mutation.isError && <p className="text-sm text-red-400">{mutation.error.message}</p>}
    {detail.isFetching && !detail.data && <p className="text-xs">Esperando resultado…</p>}
    {detail.data && <ProviderCard name="Globalping" result={detail.data} />}
  </section>;
}

function IpContext({ ip }: { ip: string }) {
  const context = useQuery({ queryKey: ['reputation-ip-context', ip], queryFn: () => reputationWorkbenchApi.ipContext(ip), enabled: !!ip, retry: false });
  const history = useQuery({ queryKey: ['reputation-candidate-history', ip], queryFn: () => candidateApi.history(ip), enabled: !!ip, retry: false });
  const blocklist = useQuery({ queryKey: ['reputation-blocklist'], queryFn: blocklistApi.list, retry: false });
  const local = useQuery({ queryKey: ['reputation-local-context', ip], queryFn: async () => {
    const response = (await api.get<APIResponse<{ wazuh?: { available?: boolean; alerts_count?: number | null }; crowdsec?: unknown }>>(`/crowdsec/context/ip/${encodeURIComponent(ip)}`)).data;
    if (!response.success) throw new Error(response.error || 'Contexto local no disponible');
    return response.data;
  }, retry: false });
  const listed = blocklist.data?.data?.entries.some(entry => entry.ip === ip && entry.enabled);
  return <div className="space-y-5">
    {context.isLoading && <p className="rep-loading">Consultando contexto de IP…</p>}
    {context.isError && <p role="alert" className="rep-alert is-bad">{context.error.message}</p>}
    {context.data?.note && <p className="rep-muted">{context.data.note}</p>}
    {context.data && <><SourceGroup title="Exposición y red" keys={['internetdb', 'ripe']} result={context.data} />
      <SourceGroup title="Otras señales" keys={['ipqualityscore', 'otx', 'threatfox']} result={context.data} /></>}
    <section className="rep-card"><h2 className="font-semibold">Actividad local</h2>
      <p className="text-sm text-surface-300">{history.data ? `${history.data.days_seen} día(s) observado(s) en Candidatas` : history.isLoading ? 'Consultando Candidatas…' : 'Sin historial de Candidatas disponible.'}</p>
      <p className="text-sm text-surface-300">Lista de bloqueo: {blocklist.isLoading ? 'consultando…' : blocklist.isError ? 'no disponible' : listed ? 'IP activa' : 'sin entrada activa'}</p>
      <p className="text-sm text-surface-300">Alertas Wazuh (7 días): {local.isLoading ? 'consultando…' : local.isError || local.data?.wazuh?.available === false ? 'no disponible' : local.data?.wazuh?.alerts_count ?? '—'}</p>
      <Link className="rep-link" to="/wazuh/candidates">Abrir Candidatas</Link></section>
    {!context.data?.note && <GlobalpingPanel target={ip} mode="ip" />}
  </div>;
}

function LookupTab({ mode, initial, onLookup }: { mode: 'web' | 'mail'; initial: string; onLookup: (value: string) => void }) {
  const [input, setInput] = useState(initial);
  const [target, setTarget] = useState(initial);
  const lookup = useQuery({ queryKey: ['reputation', mode, target],
    queryFn: () => mode === 'web' ? reputationWorkbenchApi.web(target) : reputationWorkbenchApi.mail(target),
    enabled: !!target, retry: false });
  const result = lookup.data;
  const firstIp = result?.sources.a?.data?.Answer && Array.isArray(result.sources.a.data.Answer)
    ? (result.sources.a.data.Answer[0] as { data?: string } | undefined)?.data : undefined;
  return <div className="space-y-5">
    <form className="rep-search" onSubmit={event => { event.preventDefault(); const value = input.trim(); if (!value) return; onLookup(value); setTarget(value); if (value === target) void lookup.refetch(); }}>
      <input className="input" aria-label={mode === 'web' ? 'URL o dominio' : 'Correo o dominio'} placeholder={mode === 'web' ? 'https://ejemplo.org/ruta o ejemplo.org' : 'usuario@ejemplo.org o ejemplo.org'} value={input} onChange={event => setInput(event.target.value)} spellCheck={false} />
      <button className="btn btn-primary" disabled={!input.trim() || lookup.isFetching}><Search size={14} />Consultar</button>
    </form>
    {lookup.isLoading && <p className="rep-loading">Consultando fuentes…</p>}
    {lookup.isError && <p role="alert" className="rep-alert is-bad">{lookup.error.message}</p>}
    {result && <><div className="rep-verdict is-unknown"><ShieldQuestion size={20} /><div><b>Resultados por fuente</b><span className="rep-verdict__ip">{result.target}</span></div><span className="rep-chip">Sin coincidencias no significa seguro</span></div>
      {mode === 'web' ? <>
        <SourceGroup title="Amenazas conocidas" keys={['safebrowsing', 'phishtank', 'urlhaus', 'threatfox']} result={result} />
        <SourceGroup title="Perfil del dominio" keys={['urlscan', 'rdap', 'a', 'aaaa']} result={result} />
        <div className="rep-grid"><UrlscanAction target={result.target} />
          <ActionCard title="MDN HTTP Observatory" description="Escanea las cabeceras del sitio; el historial del dominio es público." action={() => reputationWorkbenchApi.observatory(result.domain || result.target)} /></div>
        {firstIp && <Link to={`/reputation?tab=ip&ip=${encodeURIComponent(firstIp)}`} className="rep-link">Investigar primera IP resuelta →</Link>}
        <GlobalpingPanel target={result.target} mode="web" />
      </> : <>
        {result.mode === 'email' && <><SourceGroup title="Dirección y exposición" keys={['disify', 'ipqualityscore', 'xposedornot']} result={result} />
          <SourceGroup title="Huella pública parcial" keys={['gravatar', 'github']} result={result} /></>}
        <SourceGroup title="Dominio de correo" keys={result.mode === 'domain' ? ['disify', 'mx', 'spf', 'dmarc', 'mta_sts'] : ['mx', 'spf', 'dmarc', 'mta_sts']} result={result} />
        <p className="text-xs text-surface-400">Las filtraciones y perfiles públicos no prueban que una cuenta siga activa. SPF y DMARC publicados no autentican un mensaje concreto.</p>
        <GlobalpingPanel target={result.domain || result.target} mode="mail" />
      </>}
    </>}
  </div>;
}

export default function ReputationWorkbench() {
  const [params, setParams] = useSearchParams();
  const active = params.get('tab') === 'web' || params.get('tab') === 'mail' ? params.get('tab') as 'web' | 'mail' : 'ip';
  const switchTab = (tab: 'ip' | 'web' | 'mail') => { const next = new URLSearchParams(params); next.set('tab', tab); setParams(next); };
  const ip = params.get('ip') || '';
  return <div className="rep-page p-6 max-w-[1500px] mx-auto text-surface-100">
    <header className="rep-head"><div><h1 className="rep-title"><ShieldQuestion size={21} />Reputación</h1><p className="rep-sub">Investigación de IP, sitios web y correos con evidencia separada por fuente.</p></div></header>
    <div role="tablist" aria-label="Tipo de consulta" className="flex gap-2 border-b border-surface-700 pb-2">{([['ip', 'IP', Activity], ['web', 'Web', Globe2], ['mail', 'Mail', Mail]] as const).map(([tab, label, Icon]) => <button key={tab} role="tab" aria-selected={active === tab} type="button" onClick={() => switchTab(tab)} className={`flex items-center gap-2 rounded px-4 py-2 ${active === tab ? 'bg-brand-600 text-white' : 'text-surface-400 hover:bg-surface-800'}`}><Icon size={16} />{label}</button>)}</div>
    {active === 'ip' && <><IpReputationView />{ip && <IpContext ip={ip} />}</>}
    {active === 'web' && <LookupTab key={`web:${params.get('web') || ''}`} mode="web" initial={params.get('web') || ''} onLookup={value => { const next = new URLSearchParams(params); next.set('tab', 'web'); next.set('web', value); setParams(next); }} />}
    {active === 'mail' && <LookupTab key={`mail:${params.get('mail') || ''}`} mode="mail" initial={params.get('mail') || ''} onLookup={value => { const next = new URLSearchParams(params); next.set('tab', 'mail'); next.set('mail', value); setParams(next); }} />}
  </div>;
}
