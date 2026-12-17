import { Link } from 'react-router-dom';
import { AlertTriangle, CheckCircle2, Clock, Globe2, ShieldAlert, X } from 'lucide-react';
import { Area, AreaChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { useMailAccountDetail } from '../../hooks/useMail';
import { formatApiError, formatIntervalLabel, formatNumber, formatWhen, patternBadgeClass } from './mailFormat';

export default function AccountDetailPanel({
  account,
  minutes,
  includeLocal,
  agent,
  onClose,
}: {
  account: string;
  minutes: number;
  includeLocal: boolean;
  agent: string;
  onClose: () => void;
}) {
  const detail = useMailAccountDetail(account, minutes, includeLocal, agent);
  const data = detail.data;
  const topIp = data?.top_ips?.[0];
  const compromises = data?.compromises_7d || [];
  const chart = (data?.timeline || []).map(point => ({ ...point, label: formatWhen(point.at) }));

  return (
    <section className="glass-card overflow-hidden" aria-label={`Detalle de ${account}`}>
      <div className="flex items-start justify-between gap-3 border-b border-surface-800 p-4 sm:p-5">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <p className="text-xs uppercase tracking-wide text-cyan-300">
              Detalle de cuenta · valor sin normalizar
            </p>
            {data?.found && data.pattern_label && (
              <span
                className={
                  'inline-flex items-center rounded-md border px-2 py-0.5 text-[11px] font-medium ' +
                  patternBadgeClass(data.pattern)
                }
              >
                {data.pattern_label}
              </span>
            )}
          </div>
          <h2 className="mt-1 break-all font-mono text-xl font-semibold text-surface-100">{account}</h2>
          <p className="mt-1 text-xs text-surface-400">
            {data?.found
              ? `${formatNumber(data.attempts)} fallos desde ${formatNumber(data.distinct_ips)} IPs distintas · ratio ${data.ratio} intentos/IP · Solo lectura`
              : 'Cifras correspondientes al mismo período seleccionado arriba.'}
          </p>
        </div>
        <button
          type="button"
          onClick={onClose}
          aria-label="Cerrar detalle de cuenta"
          className="rounded-lg p-2 text-surface-400 hover:bg-surface-800 hover:text-surface-100"
        >
          <X size={18} />
        </button>
      </div>

      <div className="space-y-5 p-4 sm:p-5">
        {detail.isLoading && <p className="text-sm text-surface-400">Consultando la cuenta en Wazuh Indexer…</p>}
        {detail.isError && (
          <p className="text-sm text-red-300">{formatApiError(detail.error)}</p>
        )}
        {data && !data.found && (
          <p className="text-sm text-surface-400">No hay fallos registrados para esta cuenta en el período.</p>
        )}

        {data?.found && (
          <>
            <div className="grid gap-3 sm:grid-cols-3">
              <div className="rounded-xl border border-surface-800 bg-surface-900/60 p-4">
                <div className="flex items-center gap-2 text-xs text-surface-400">
                  {compromises.length > 0 ? (
                    <AlertTriangle size={15} className="text-red-400" />
                  ) : (
                    <CheckCircle2 size={15} className="text-emerald-400" />
                  )}
                  Verificación de compromiso (9701)
                </div>
                <div className="mt-2">
                  {compromises.length > 0 ? (
                    <span className="inline-flex items-center rounded-md border border-red-500/40 bg-red-500/15 px-2.5 py-1 text-xs font-semibold text-red-300">
                      {formatNumber(compromises.length)} login(s) exitoso(s) desde IP atacante (7d)
                    </span>
                  ) : (
                    <span className="inline-flex items-center rounded-md border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-1 text-xs font-medium text-emerald-300">
                      Sin logins exitosos desde IPs atacantes (7 días)
                    </span>
                  )}
                </div>
                {data.compromise_note && (
                  <p className="mt-2 text-[11px] text-amber-300">{data.compromise_note}</p>
                )}
              </div>

              <div className="rounded-xl border border-surface-800 bg-surface-900/60 p-4">
                <div className="flex items-center gap-2 text-xs text-surface-400">
                  <Globe2 size={15} /> IP con más intentos
                </div>
                <div className="mt-2 font-mono text-sm break-all">
                  {topIp ? (
                    <Link
                      className="text-brand-300 hover:underline"
                      to={'/reputation?' + new URLSearchParams({ ip: topIp.ip })}
                    >
                      {topIp.ip}
                    </Link>
                  ) : (
                    'Sin IP decodificada'
                  )}
                </div>
                <p className="mt-1 text-xs text-surface-500">
                  {topIp
                    ? `${formatNumber(topIp.attempts)} intentos${topIp.country ? ' · ' + topIp.country : ''}`
                    : '—'}
                </p>
              </div>

              <div className="rounded-xl border border-surface-800 bg-surface-900/60 p-4">
                <div className="flex items-center gap-2 text-xs text-surface-400">
                  <Clock size={15} /> Ventana observada
                </div>
                <div className="mt-2 text-sm font-semibold text-surface-100">
                  Último: {formatWhen(data.last_at)}
                </div>
                <p className="mt-1 text-xs text-surface-500">
                  Primero: {formatWhen(data.first_at)}
                  {data.protocols?.length ? ` · ${data.protocols.join(', ')}` : ''}
                </p>
              </div>
            </div>

            {compromises.length > 0 && (
              <div className="rounded-xl border border-red-500/40 bg-red-500/10 p-4">
                <h3 className="flex items-center gap-2 text-sm font-semibold text-red-200">
                  <ShieldAlert size={16} /> Logins exitosos (9701) desde IPs atacantes de esta cuenta
                </h3>
                <div className="mt-3 overflow-x-auto">
                  <table className="data-table w-full text-xs">
                    <thead>
                      <tr>
                        <th>Hora (ART)</th>
                        <th>IP</th>
                        <th>País</th>
                        <th>Log</th>
                      </tr>
                    </thead>
                    <tbody>
                      {compromises.map((hit, idx) => (
                        <tr key={`${hit.ip}-${hit.at}-${idx}`}>
                          <td className="whitespace-nowrap">{formatWhen(hit.at)}</td>
                          <td className="font-mono">{hit.ip}</td>
                          <td>{hit.country || '—'}</td>
                          <td className="max-w-md truncate font-mono text-[11px] text-surface-300" title={hit.full_log}>
                            {hit.full_log || '—'}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            )}

            {chart.length > 0 && (
              <section className="rounded-xl border border-surface-800 p-4">
                <div className="mb-2 flex items-center justify-between gap-2">
                  <h3 className="text-sm font-semibold">Evolución de esta cuenta</h3>
                  <span className="text-xs text-surface-500">
                    {formatIntervalLabel(data.interval)} · ART -03:00
                  </span>
                </div>
                <div className="h-32">
                  <ResponsiveContainer width="100%" height="100%">
                    <AreaChart data={chart}>
                      <XAxis dataKey="label" tick={{ fontSize: 10 }} minTickGap={32} />
                      <YAxis tick={{ fontSize: 10 }} width={36} allowDecimals={false} />
                      <Tooltip
                        contentStyle={{ background: '#111111', border: '1px solid #2d2d2d', fontSize: 12 }}
                      />
                      <Area
                        type="monotone"
                        dataKey="failures"
                        name="Fallos"
                        stroke="#22d3ee"
                        fill="#22d3ee"
                        fillOpacity={0.14}
                      />
                    </AreaChart>
                  </ResponsiveContainer>
                </div>
              </section>
            )}

            <div className="grid gap-4 lg:grid-cols-2">
              <section className="rounded-xl border border-surface-800 p-4">
                <h3 className="font-semibold">Top IPs atacantes contra esta cuenta</h3>
                <p className="mb-3 text-xs text-surface-500">
                  Enlaces solo lectura hacia Reputación y Candidatas.
                </p>
                <div className="space-y-2">
                  {(data.top_ips || []).map(row => (
                    <div
                      key={row.ip}
                      className="flex flex-wrap items-center justify-between gap-2 rounded-lg bg-surface-900/60 px-3 py-2 text-xs"
                    >
                      <div className="min-w-0">
                        <span className="font-mono text-surface-100">{row.ip}</span>
                        {row.country && (
                          <span className="ml-2 text-surface-400">{row.country}</span>
                        )}
                      </div>
                      <div className="flex items-center gap-3">
                        <b className="text-surface-100">{formatNumber(row.attempts)}</b>
                        <Link
                          className="text-brand-300 hover:underline"
                          to={'/reputation?' + new URLSearchParams({ ip: row.ip })}
                        >
                          Reputación
                        </Link>
                        <Link
                          className="text-brand-300 hover:underline"
                          to={'/wazuh/candidates?' + new URLSearchParams({ ip: row.ip })}
                        >
                          Candidatas
                        </Link>
                      </div>
                    </div>
                  ))}
                  {!(data.top_ips || []).length && (
                    <p className="text-sm text-surface-500">Sin IPs decodificadas.</p>
                  )}
                </div>
              </section>

              <section className="rounded-xl border border-surface-800 p-4">
                <h3 className="font-semibold">Últimos fallos registrados</h3>
                <p className="mb-3 text-xs text-surface-500">
                  Muestra reciente de alertas Dovecot ({data.recent?.length || 0} eventos).
                </p>
                <div className="max-h-72 space-y-2 overflow-y-auto pr-1">
                  {(data.recent || []).map((row, idx) => (
                    <details
                      key={`${row.at}-${row.ip}-${idx}`}
                      className="rounded-lg border border-surface-800/80 bg-surface-900/50 px-3 py-2 text-xs"
                    >
                      <summary className="flex cursor-pointer flex-wrap items-center justify-between gap-2">
                        <span className="text-surface-400">{formatWhen(row.at)}</span>
                        <span className="font-mono text-surface-200">{row.ip || '—'}</span>
                        <span className="text-surface-300">
                          {row.rule_label} ({row.rule_id})
                        </span>
                      </summary>
                      {row.full_log && (
                        <pre className="mt-2 overflow-x-auto whitespace-pre-wrap break-all rounded bg-black/50 p-2 font-mono text-[11px] text-surface-300">
                          {row.full_log}
                        </pre>
                      )}
                    </details>
                  ))}
                  {!(data.recent || []).length && (
                    <p className="text-sm text-surface-500">Sin ejemplos recientes.</p>
                  )}
                </div>
              </section>
            </div>
          </>
        )}
      </div>
    </section>
  );
}
