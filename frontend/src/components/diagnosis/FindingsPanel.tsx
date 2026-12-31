import { ReportLink } from '../reports/ReportLink';
import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import { ChevronDown, ExternalLink } from 'lucide-react';
import { aiDiagnosisApi } from '../../services/api';
import type { DiagnosisFinding, FollowUpStatus } from '../../types';
import { formatDateTime } from '../utils/time';
import { VerificationLabel, VerificationPanel } from './VerificationPanel';

const eventLabels = {
  first: 'Primera observación', observed: 'Informado', reappeared: 'Reapareció',
  not_reported: 'Ya no informado', unknown: 'Sin datos', follow_up: 'Cambio de seguimiento',
};
const states = { pending: 'Pendiente', in_review: 'En revisión', awaiting_check: 'Por comprobar' };
const kinds = { cve: 'CVE', coverage: 'Cobertura', alert: 'Alertas', nat: 'Redirección', port: 'Escucha' };

function title(item: DiagnosisFinding) {
  return item.details.title || `${kinds[item.kind]} · ${Array.isArray(item.component) ? item.component.join(' · ') : item.component}`;
}

type OpenRun = (runId: number) => void;

function Tracking({ item, openRun }: { item: DiagnosisFinding; openRun: OpenRun }) {
  const client = useQueryClient();
  const [show, setShow] = useState(false);
  const [date, setDate] = useState('');
  const [draft, setDraft] = useState<FollowUpStatus | null>(null);
  const status = draft ?? item.follow_up;
  const query = useQuery({ queryKey: ['finding-history', item.id], enabled: show,
    queryFn: () => aiDiagnosisApi.findingHistory(item.id) });
  const save = useMutation({
    mutationFn: () => aiDiagnosisApi.followUp(item.id, status, date ? new Date(date).toISOString() : null),
    onSuccess: async () => {
      setDate('');
      setDraft(null);
      await Promise.all([client.invalidateQueries({ queryKey: ['diagnosis-findings'] }),
        client.invalidateQueries({ queryKey: ['finding-verifications', item.id] }),
        client.invalidateQueries({ queryKey: ['finding-history', item.id] })]);
    },
  });
  return <div className="pt-3 border-t border-surface-800 space-y-3">
    <p className="text-xs text-surface-400">Primera observación · {formatDateTime(item.first_seen)} · Última · {formatDateTime(item.last_seen)}
      {item.reappearances > 0 && ` · Reapariciones · ${item.reappearances}`}</p>
    <form className="flex items-end gap-3 flex-wrap" onSubmit={e => { e.preventDefault(); save.mutate(); }}>
      <label className="text-xs text-surface-300">Seguimiento actual
        <select className="input-sm mt-1" value={status} disabled={save.isPending} onChange={e => { save.reset(); setDraft(e.target.value as FollowUpStatus); }}>
          {Object.entries(states).map(([key, value]) => <option value={key} key={key}>{value}</option>)}
        </select>
      </label>
      <label className="text-xs text-surface-300">Registrar intervención (opcional)
        <input className="input-sm mt-1" type="datetime-local" value={date} disabled={save.isPending} onChange={e => { save.reset(); setDate(e.target.value); }} />
      </label>
      <button className="btn btn-ghost text-xs disabled:opacity-50" disabled={save.isPending || (!date && status === item.follow_up)}>
        {save.isPending ? 'Guardando…' : 'Guardar seguimiento'}
      </button>
      <button type="button" className="text-cyan-300 text-xs py-2" onClick={() => setShow(!show)} aria-expanded={show}>
        {show ? 'Ocultar historial' : 'Ver historial del caso'}
      </button>
    </form>
    {save.isError && <p role="alert" className="text-xs text-red-300">No se guardó el cambio. Comprobá que la fecha no sea futura.</p>}
    {save.isSuccess && <p role="status" className="text-xs text-emerald-300">Seguimiento guardado.</p>}
    <p className="text-xs text-surface-400">{item.intervention_at && `Última intervención registrada · ${formatDateTime(item.intervention_at)}. `}
      El seguimiento es compartido y actual. Registrar una intervención no confirma la corrección.</p>
    <VerificationPanel key={item.intervention_at} item={item} blocked={save.isPending || !!date || status !== item.follow_up} />
    {show && <div className="text-xs space-y-2 max-h-60 overflow-auto">
      {query.isLoading && 'Cargando historial…'}
      {query.isError && <p role="alert">No se pudo cargar el historial.</p>}
      {query.data?.map((event, i) => <p key={i}>
        {formatDateTime(event.at)} · {eventLabels[event.event]}
        {event.follow_up && ` · ${states[event.follow_up]}`}
        {event.intervention_at && ` · Intervención ${formatDateTime(event.intervention_at)}`}
        {event.versions.length > 0 && ` · ${event.versions.join(', ')}`}
        {event.run_id && <button className="ml-2 text-cyan-300 hover:underline"
          onClick={() => openRun(event.run_id!)}>Abrir consulta #{event.run_id}</button>}
      </p>)}
    </div>}
  </div>;
}

function Finding({ item, openRun }: { item: DiagnosisFinding; openRun: OpenRun }) {
  const info = item.details;
  return <div className="space-y-4 px-4 pb-4 text-sm leading-relaxed">
    {info.title ? <div className="grid lg:grid-cols-2 gap-4">
      <section>
        <h4 className="font-semibold text-surface-100 mb-1">Evidencia · {formatDateTime(info.observed_at ?? item.last_seen)}</h4>
        {info.evidence?.map((line, i) => <p key={i} className="break-words text-surface-300">{line}</p>)}
        {info.cve_id && <Link className="text-cyan-300 text-xs hover:underline"
          to={`/wazuh/vulnerabilities?tab=investigate&id=${encodeURIComponent(info.cve_id)}`}>Investigar {info.cve_id} →</Link>}
      </section>
      <section>
        <h4 className="font-semibold text-surface-100 mb-1">Qué significa</h4>
        <p className="break-words text-surface-300">{info.explanation}</p>
        {info.interpretation && <p className="mt-2 text-indigo-300">Interpretación IA · {info.interpretation}
          {info.citation && <a href={info.citation} target="_blank" rel="noreferrer" className="ml-2 text-cyan-300">Fuente ↗</a>}</p>}
      </section>
      <section>
        <h4 className="font-semibold text-surface-100 mb-1">Solución recomendada</h4>
        <ol className="list-decimal pl-5 text-surface-300">{info.steps?.map(step => <li key={step}>{step}</li>)}</ol>
        <div className="mt-2 flex gap-3 flex-wrap">
          {info.links?.map((source, i) => <a key={i} href={source.url} target="_blank" rel="noreferrer"
            className="inline-flex items-center gap-1 text-xs text-cyan-300 hover:underline">{source.kind}<ExternalLink size={12} /></a>)}
        </div>
      </section>
      <section>
        <h4 className="font-semibold text-surface-100 mb-1">Cómo verificar la corrección</h4>
        <ul className="list-disc pl-5 text-surface-300">{info.checks?.map(check => <li key={check}>{check}</li>)}</ul>
      </section>
    </div> : <p className="text-surface-400">Esta consulta no aporta evidencia positiva del hallazgo.
      Revisá la última observación en el historial antes de darlo por corregido.</p>}
    <Tracking item={item} openRun={openRun} />
  </div>;
}

export function FindingsPanel({ runId, agentId, focusCve, focusFinding, openRun }: {
  runId: number; agentId: string; focusCve?: string; focusFinding?: number; openRun: OpenRun;
}) {
  const [search, setSearch] = useState('');
  const [limit, setLimit] = useState(20);
  const [selected, setSelected] = useState<number | null | undefined>();
  const query = useQuery({ queryKey: ['diagnosis-findings', runId, agentId],
    queryFn: () => aiDiagnosisApi.findings(runId, agentId) });
  if (query.isLoading) return <p className="text-sm text-surface-400">Cargando hallazgos…</p>;
  if (query.isError || !query.data) return <p role="alert" className="text-sm text-amber-300">No se pudieron consultar los hallazgos.</p>;
  if (!query.data.length) return <p className="glass-card p-4 text-sm text-surface-400">Sin hallazgos registrados para este equipo en la consulta.</p>;
  const rows = query.data.filter(item => title(item).toLowerCase().includes(search.trim().toLowerCase()));
  if (focusCve) rows.sort((a, b) => Number(b.details.cve_id === focusCve) - Number(a.details.cve_id === focusCve));
  if (focusFinding) rows.sort((a, b) => Number(b.id === focusFinding) - Number(a.id === focusFinding));
  const expanded = selected === undefined ? rows[0]?.id : selected;
  return <div className="space-y-2">
    <div className="flex items-center justify-between gap-3 flex-wrap">
      <h3 className="font-medium text-surface-100">Seguimiento de hallazgos · {rows.length}</h3>
      <input type="search" className="input-sm sm:max-w-xs" aria-label="Buscar hallazgo" placeholder="Buscar CVE, paquete o motivo"
        value={search} onChange={e => { setSearch(e.target.value); setSelected(undefined); setLimit(20); }} />
    </div>
    {focusFinding && !query.data.some(item => item.id === focusFinding) &&
      <p className="text-sm text-amber-300">El caso del resumen no está disponible en esta consulta.</p>}
    {!rows.length && <p className="text-sm text-surface-400">Ningún caso coincide con la búsqueda.</p>}
    {rows.slice(0, limit).map(item => <div key={item.id} className="glass-card">
      <button className="w-full flex flex-wrap text-left items-center gap-2 px-4 py-3 text-sm"
        aria-expanded={expanded === item.id} onClick={() => setSelected(expanded === item.id ? null : item.id)}>
        <ChevronDown className={expanded === item.id ? 'rotate-180' : ''} size={16} />
        <strong className="break-words">{title(item)}</strong>
        {item.details.priority && <span className="text-xs text-surface-400">
          Prioridad al consultar · {item.details.priority === 'high' ? 'Alta' : 'Revisar'}</span>}
        {item.verification_status && <span className="text-xs text-surface-400">
          Última verificación · <VerificationLabel status={item.verification_status} /></span>}
        <span className="ml-auto text-xs text-surface-400">{eventLabels[item.event]} · {states[item.follow_up]}</span>
      </button>
      {expanded === item.id && <>
        <div className="px-4 pb-3"><ReportLink scope={{ kind: 'finding', run_id: runId, agent_id: agentId, finding_id: item.id }} /></div>
        <Finding item={item} openRun={openRun} />
      </>}
    </div>)}
    {rows.length > limit && <button className="btn-secondary" onClick={() => setLimit(limit + 20)}>Mostrar más casos</button>}
  </div>;
}
