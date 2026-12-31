import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { RefreshCw } from 'lucide-react';
import { aiDiagnosisApi } from '../../services/api';
import type { DiagnosisFinding, FindingVerification, RestartCheck, VerificationStatus } from '../../types';
import { formatDateTime as fmt } from '../utils/time';

const labels = {
  corrected: ['Corregido', 'text-emerald-300'],
  partial: ['Parcialmente corregido', 'text-amber-300'],
  persists: ['Persiste', 'text-red-300'],
  waiting: ['Esperando nuevo inventario', 'text-cyan-300'],
  insufficient: ['Sin evidencia suficiente', 'text-surface-300'],
};

export function VerificationLabel({ status }: { status: VerificationStatus }) {
  return <span className={`font-semibold text-xs ${labels[status][1]}`}>{labels[status][0]}</span>;
}

function Evidence({ result }: { result: FindingVerification }) {
  return <div className="space-y-2 text-xs text-surface-300">
    <p>{result.summary}</p>
    {result.pending.map(note => <p className="text-amber-300" key={note}>{note}</p>)}
    <div className="grid gap-2 md:grid-cols-2">
      <section className="rounded-lg bg-surface-900/50 p-3 break-words">
        <h5 className="text-surface-100 font-medium">Antes · Consulta #{result.run_id} · {fmt(result.observed_at)}</h5>
        {result.before.map((line, i) => <p key={i}>{line}</p>)}
        {result.intervention_at && <p>Intervención · {fmt(result.intervention_at)}</p>}
      </section>
      <section className="rounded-lg bg-surface-900/50 p-3 break-words">
        <h5 className="text-surface-100 font-medium">Después · {fmt(result.checked_at)}</h5>
        {result.after.map((line, i) => <p key={i}>{line}</p>)}
        {result.scanned_at && <p>Escaneo · {fmt(result.scanned_at)}</p>}
        {result.kernel_scanned_at && <p>Escaneo del kernel · {fmt(result.kernel_scanned_at)}</p>}
        {result.contact_at && <p>Contacto · {fmt(result.contact_at)}</p>}
        {result.source_url && <a className="text-cyan-300" target="_blank" rel="noreferrer" href={result.source_url}>Fuente del proveedor ↗</a>}
      </section>
    </div>
    <p className="text-surface-400">Criterio · {result.rule} Referencia · {fmt(result.reference_at)}</p>
  </div>;
}

export function VerificationPanel({ item, blocked }: { item: DiagnosisFinding; blocked: boolean }) {
  const client = useQueryClient();
  const [restart, setRestart] = useState<RestartCheck>('unknown');
  const key = ['finding-verifications', item.id];
  const history = useQuery({ queryKey: key, queryFn: () => aiDiagnosisApi.verifications(item.id) });
  const verify = useMutation({
    mutationFn: () => aiDiagnosisApi.verify(item.id, restart),
    onSuccess: async result => {
      setRestart('unknown');
      client.setQueryData<FindingVerification[]>(key, rows => [result, ...(rows ?? []).filter(r => r.id !== result.id)]);
      await Promise.all([client.invalidateQueries({ queryKey: ['diagnosis-findings'] }),
        client.invalidateQueries({ queryKey: key })]);
    },
  });
  const rows = history.data ?? [];
  const latest = rows[0]?.current ? rows[0] : undefined;
  const older = latest ? rows.slice(1) : rows;
  const service = item.kind === 'cve' && Array.isArray(item.component) && !/^(linux-image|kernel(?:-|$))/i.test(item.component[1]);
  return <section className="space-y-3 border-t border-surface-800 pt-3">
    <div className="flex flex-wrap gap-2 justify-between items-center">
      <h4 className="font-semibold text-surface-100">Verificación técnica</h4>
      <button type="button" className="inline-flex items-center gap-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 px-3 py-2 text-white text-xs font-medium"
        onClick={() => verify.mutate()} disabled={blocked || verify.isPending}>
        <RefreshCw size={14} className={verify.isPending ? 'animate-spin' : ''} />
        {verify.isPending ? 'Verificando…' : 'Verificar nuevamente'}
      </button>
    </div>
    <p className="text-xs text-surface-400">{blocked ? 'Guardá el seguimiento antes de verificar.' :
      'Se usa la última observación del caso o la intervención si es posterior. Solo se consultan datos, sin ejecutar cambios.'}</p>
    {service && <label className="block text-xs text-surface-300">Reinicio del servicio · declaración para la próxima verificación
      <select className="input-sm mt-1 max-w-full" value={restart} disabled={verify.isPending}
        onChange={e => setRestart(e.target.value as RestartCheck)}>
        <option value="unknown">Sin confirmar por el operador</option>
        <option value="not_required">No requiere reinicio</option>
        <option value="confirmed">Confirmé el reinicio después del cambio</option>
      </select>
    </label>}
    {verify.isError && <p className="text-xs text-red-300" role="alert">No se pudo guardar la verificación. Actualizá el caso y volvé a intentar.</p>}
    {history.isError && <p className="text-xs text-red-300" role="alert">No se pudo leer el historial de verificaciones.</p>}
    {history.isLoading && <p className="text-xs">Cargando verificaciones…</p>}
    {verify.data?.reused && !verify.isPending && <p className="text-xs text-cyan-300" role="status">El escaneo y el resultado siguen iguales. Se conserva la comprobación anterior.</p>}
    {latest && <div className="space-y-2" aria-live="polite">
      <div className="flex flex-wrap gap-2 items-center">
        <VerificationLabel status={latest.status} />
        <span className="text-xs text-surface-400">{fmt(latest.checked_at)}</span>
      </div>
      <Evidence result={latest} />
    </div>}
    {!latest && !!older.length && <p className="text-xs text-amber-300">Cambió la observación o la intervención. Hace falta una nueva verificación.</p>}
    {!!older.length && <details>
      <summary className="cursor-pointer text-xs text-cyan-300">Verificaciones anteriores · {older.length}</summary>
      {older.map(r => <details key={r.id} className="mt-3">
        <summary className="cursor-pointer text-xs mb-2">{fmt(r.checked_at)} · <VerificationLabel status={r.status} /></summary>
        <Evidence result={r} />
      </details>)}
    </details>}
  </section>;
}
