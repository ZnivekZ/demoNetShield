import { ReportLink } from '../reports/ReportLink';
import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { ArrowUpRight, AlertTriangle } from 'lucide-react';
import type { DailyAction, DailyGroup, DigestResponse } from '../../types';

const groups: [DailyGroup, string][] = [
  ['new', 'Novedades'], ['worse', 'Empeoramientos'], ['improved', 'Mejoras'],
  ['pending', 'Pendientes'], ['verified', 'Correcciones verificadas'],
];
const origins = { period: 'Alerta del período', inventory: 'Inventario', case: 'Diagnóstico', verification: 'Verificación' };

function date(value?: string | null) {
  if (!value || Number.isNaN(Date.parse(value))) return 'Sin fecha';
  return new Date(value).toLocaleString('es-AR', { timeZone: 'America/Argentina/Buenos_Aires',
    day: '2-digit', month: '2-digit', year: 'numeric', hour: '2-digit', minute: '2-digit', hour12: false });
}

function age(hours: number) {
  return hours < 1 ? 'menos de 1 h' : hours < 24 ? `${hours} h` : `${Math.floor(hours / 24)} d`;
}

function destination(row: DailyAction, digest: DigestResponse) {
  const params = new URLSearchParams({ digest: digest.date, generated: digest.generated_at });
  if (row.finding_id && row.run_id) {
    params.set('agent', row.agent_id);
    params.set('run', String(row.run_id));
    params.set('finding', String(row.finding_id));
    return [`/ai-diagnosis?${params}`, 'Abrir caso'];
  }
  if (row.cve_id) {
    params.set('agent', row.agent_id);
    params.set('cve', row.cve_id);
    params.set('open', row.cve_id);
    return [`/wazuh/vulnerabilities?${params}`, 'Ver CVE actual'];
  }
  return [`/wazuh/agents/${encodeURIComponent(row.agent_id)}?${params}`, 'Ver equipo'];
}

function Actions({ rows, digest }: { rows: DailyAction[]; digest: DigestResponse }) {
  return <ol className="divide-y divide-surface-700/50">
    {rows.map((row, i) => {
      const [url, label] = destination(row, digest);
      return <li key={i}>
        <Link to={url} className="group grid gap-2 py-3 px-4 sm:grid-cols-[minmax(8rem,1fr)_minmax(0,2.5fr)_auto] sm:gap-4 items-center hover:bg-cyan-500/5">
          <div className="min-w-0">
            <div className="font-semibold text-sm text-surface-100 break-words">{row.name} <span className="text-xs font-normal text-surface-400">#{row.agent_id}</span></div>
            <div className="mt-1 flex gap-2 flex-wrap text-xs">
              {row.kev && <strong className="text-red-300">CISA KEV</strong>}
              {row.exposed && <span className="text-amber-300">Exposición confirmada</span>}
              {row.severity !== 'Sin clasificar' && <span className={row.severity === 'Crítica' ? 'text-red-300' : row.severity === 'Alta' ? 'text-amber-300' : 'text-surface-400'}>{row.severity}</span>}
            </div>
          </div>
          <div className="text-sm break-words">
            <p className="font-medium text-surface-100">{row.reason}</p>
            <p className="text-surface-300 mt-0.5">{row.step}</p>
            <p className="text-xs text-surface-400 mt-1">{origins[row.origin]}{row.at && ` · ${date(row.at)}`}
              {row.age_hours !== null && row.origin !== 'verification' && ` · Antigüedad al generar · ${age(row.age_hours)}`}</p>
          </div>
          <span className="text-xs text-cyan-300 inline-flex gap-1 items-center group-hover:underline">{label}<ArrowUpRight size={14} /></span>
        </Link>
      </li>;
    })}
  </ol>;
}

export function DailyOverview({ digest }: { digest: DigestResponse }) {
  const [selected, setSelected] = useState<DailyGroup | null>(null);
  const d = digest.delta;
  const summary = d.summary;
  const group = selected ? summary?.groups[selected] : undefined;
  const [now, setNow] = useState(Date.now);
  useEffect(() => {
    const timer = window.setInterval(() => setNow(Date.now()), 60_000);
    return () => window.clearInterval(timer);
  }, []);
  const inventoryAge = d.current_cves_checked_at ? (now - Date.parse(d.current_cves_checked_at)) / 3600000 : NaN;
  return <div className="space-y-4">
    <div className="grid gap-3 sm:grid-cols-2 text-xs text-surface-300">
      <section className="glass-card p-4">
        <h2 className="text-sm font-semibold text-surface-100 mb-1">Eventos del período · Argentina</h2>
        <p>{date(d.period_start)} → {date(d.period_end)}</p>
        <ReportLink day={digest.date} scope={{ kind: 'digest', at: digest.generated_at }} />
        <p className="mt-2">{d.alerts_available === false ? 'Alertas sin datos' :
          `${d.alerts_today.toLocaleString('es-AR')} alertas · ${d.critical_today} críticas`}</p>
      </section>
      <section className="glass-card p-4">
        <h2 className="text-sm font-semibold text-surface-100 mb-1">Inventario al generar</h2>
        <p>{d.current_cves_available ? `${d.current_cves_total ?? 0} detecciones por equipo y CVE · ${date(d.current_cves_checked_at)}` : 'Inventario de CVE sin datos'}</p>
        <p className="mt-2">Generado el {date(digest.generated_at)}{Number.isFinite(inventoryAge) && inventoryAge >= 0 && ` · Lectura de hace ${age(Math.floor(inventoryAge))}`}</p>
      </section>
    </div>
    {!summary ? <p className="text-sm text-surface-400">Este resumen anterior conserva sus métricas originales. No se guardaron prioridades ni verificaciones.</p> : <>
      <section className="glass-card overflow-hidden">
        <div className="px-4 py-3 border-b border-surface-700/50 flex flex-wrap items-baseline justify-between gap-2">
          <h2 className="font-semibold text-surface-100">Acciones prioritarias</h2>
          <span className="text-xs text-surface-400">Hasta 5 · Explotación conocida, gravedad, exposición acreditada y antigüedad</span>
        </div>
        {summary.actions.length ? <Actions rows={summary.actions} digest={digest} /> :
          <p className="p-4 text-sm text-surface-400">Sin acciones identificadas con los datos disponibles.</p>}
      </section>
      {!!summary.warnings.length && <aside className="rounded-xl border border-amber-500/20 bg-amber-500/5 p-4 text-xs text-amber-200">
        <h3 className="font-semibold flex gap-2 items-center"><AlertTriangle size={15} /> Límites de cobertura</h3>
        <ul className="mt-2 list-disc pl-5 space-y-1">{summary.warnings.map(line => <li key={line}>{line}</li>)}</ul>
      </aside>}
      <section className="space-y-2">
        <h2 className="font-semibold text-surface-100">Cambios y seguimiento</h2>
        <p className="text-xs text-surface-400">{summary.previous_at ? `Comparación con el resumen generado el ${date(summary.previous_at)}.` :
          'Primera referencia disponible.'} Las correcciones cuentan desde {date(summary.comparison_start)} hasta la generación. Una mejora no confirma una corrección.</p>
        <div className="grid grid-cols-2 sm:grid-cols-3 xl:grid-cols-5 gap-2">
          {groups.map(([key, name]) => <button key={key} type="button" aria-expanded={selected === key}
            onClick={() => setSelected(selected === key ? null : key)}
            className={`glass-card text-left p-3 hover:bg-cyan-500/5 ${key === selected ? 'ring-1 ring-cyan-400' : ''}`}>
            <span className="block text-xs text-surface-300">{name}</span>
            <strong className={`text-xl ${key === 'verified' ? 'text-emerald-300' : key === 'worse' ? 'text-amber-300' : 'text-surface-100'}`}>{summary.groups[key].count}</strong>
          </button>)}
        </div>
        {group && <div className="glass-card">
          {group.count ? <Actions rows={group.items} digest={digest} /> : <p className="p-4 text-sm text-surface-400">Sin registros en este grupo.</p>}
          {group.count > group.items.length && <p className="p-3 text-xs text-surface-400">Se muestran los primeros {group.items.length} de {group.count} registros.</p>}
        </div>}
      </section>
    </>}
  </div>;
}
