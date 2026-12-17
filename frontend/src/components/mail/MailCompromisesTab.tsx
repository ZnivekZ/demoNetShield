import { useState } from 'react';
import { Link } from 'react-router-dom';
import { AlertTriangle, CheckCircle2, Globe2, ShieldAlert } from 'lucide-react';
import { useMailCompromises } from '../../hooks/useMail';
import { formatApiError, formatNumber, formatWhen } from './mailFormat';

const DAY_OPTIONS = [
  { value: 1, label: 'Últimas 24 h' },
  { value: 7, label: 'Últimos 7 días' },
  { value: 14, label: 'Últimos 14 días' },
  { value: 30, label: 'Últimos 30 días' },
];

export default function MailCompromisesTab({
  includeLocal,
  agent,
  enabled,
}: {
  includeLocal: boolean;
  agent: string;
  enabled: boolean;
}) {
  const [days, setDays] = useState(7);
  const query = useMailCompromises(days, includeLocal, agent, enabled);
  const data = query.data;

  return (
    <section className="space-y-4">
      <div className="glass-card flex flex-wrap items-center justify-between gap-3 p-4">
        <div>
          <h2 className="font-semibold">Compromisos y accesos exitosos (regla 9701)</h2>
          <p className="text-xs text-surface-500">
            Cruce de IPs con fallos 9705/9707 contra autenticaciones exitosas 9701 + detección de logins exitosos desde fuera de Argentina.
          </p>
        </div>
        <label className="flex items-center gap-2 text-xs text-surface-400">
          Ventana de análisis
          <select
            aria-label="Ventana de compromisos"
            className="input text-sm"
            value={days}
            onChange={event => setDays(Number(event.target.value))}
          >
            {DAY_OPTIONS.map(opt => (
              <option key={opt.value} value={opt.value}>
                {opt.label}
              </option>
            ))}
          </select>
        </label>
      </div>

      {query.isLoading && (
        <p className="glass-card p-4 text-sm text-surface-400">
          Cruzando IPs atacantes contra logins exitosos (9701)…
        </p>
      )}
      {query.isError && (
        <p className="glass-card border border-red-500/30 p-4 text-sm text-red-300">
          {formatApiError(query.error)}
        </p>
      )}

      {data && (
        <>
          {data.diagnostics.length > 0 && (
            <div className="glass-card space-y-1 border border-amber-500/30 p-3 text-xs text-amber-300">
              {data.diagnostics.map((msg, i) => (
                <p key={i} className="flex items-start gap-2">
                  <AlertTriangle size={14} className="mt-0.5 shrink-0" />
                  <span>{msg}</span>
                </p>
              ))}
            </div>
          )}

          {/* Block 1: Attacker IP -> 9701 */}
          <div className="glass-card space-y-3 p-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                {data.possible_compromises.length > 0 ? (
                  <ShieldAlert size={18} className="text-red-400" />
                ) : (
                  <CheckCircle2 size={18} className="text-emerald-400" />
                )}
                <h3 className="font-semibold">
                  Posibles compromisos (IP atacante con login exitoso 9701)
                </h3>
              </div>
              <span className="text-xs text-surface-500">
                {data.used_rip_fallback
                  ? `Últimos 500 de ${formatNumber(data.total_9701)} logins 9701 (fallback rip=)`
                  : `${formatNumber(data.total_9701)} logins 9701 totales en ${data.days} ${data.days === 1 ? 'día' : 'días'}`}
              </span>
            </div>

            {data.possible_compromises.length > 0 ? (
              <div className="overflow-x-auto">
                <table className="data-table w-full text-sm">
                  <thead>
                    <tr>
                      <th>Login exitoso (ART)</th>
                      <th>IP</th>
                      <th>País</th>
                      <th>Cuenta</th>
                      <th>Fallos previos</th>
                      <th>Enlaces</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.possible_compromises.map((row, idx) => (
                      <tr key={`${row.ip}-${row.account}-${row.at}-${idx}`} className="hover:bg-surface-800/50">
                        <td className="whitespace-nowrap">{formatWhen(row.at)}</td>
                        <td className="font-mono">
                          {row.ip}
                          {row.extracted_from_log && (
                            <span className="ml-1.5 rounded bg-amber-500/15 px-1.5 py-0.5 text-[10px] text-amber-300">
                              rip=
                            </span>
                          )}
                        </td>
                        <td>{row.country || '—'}</td>
                        <td className="font-mono text-surface-100">{row.account}</td>
                        <td className="font-semibold text-red-300">{formatNumber(row.prior_failures)}</td>
                        <td className="whitespace-nowrap text-xs">
                          <div className="flex items-center gap-3">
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
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <p className="rounded-lg border border-emerald-500/20 bg-emerald-500/5 p-3 text-sm text-emerald-300">
                No se detectaron logins exitosos (regla 9701) desde IPs con fallos de autenticación en los últimos {data.days}{' '}
                {data.days === 1 ? 'día' : 'días'}.
              </p>
            )}

            {data.possible_compromises.length > 0 && (
              <details className="rounded-lg border border-surface-800 p-3 text-xs">
                <summary className="cursor-pointer font-medium text-surface-300">
                  Ver logs completos de posibles compromisos ({data.possible_compromises.length})
                </summary>
                <div className="mt-2 space-y-2">
                  {data.possible_compromises.map((row, idx) => (
                    <pre
                      key={idx}
                      className="overflow-x-auto whitespace-pre-wrap break-all rounded bg-black/50 p-2 font-mono text-[11px] text-surface-300"
                    >
                      {row.full_log || '—'}
                    </pre>
                  ))}
                </div>
              </details>
            )}
          </div>

          {/* Block 2: Foreign 9701 logins (post-phishing indicator) */}
          <div className="glass-card space-y-3 p-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <Globe2 size={18} className="text-cyan-400" />
                <div>
                  <h3 className="font-semibold">
                    Accesos exitosos desde fuera de {data.home_country} (señal post-phishing)
                  </h3>
                  <p className="text-xs text-surface-500">
                    Detecta cuentas que iniciaron sesión correctamente (9701) desde el exterior, incluso sin fallos previos.
                  </p>
                </div>
              </div>
              {data.foreign_geo_source !== 'unavailable' && (
                <span className="rounded-lg border border-surface-700 bg-surface-900/70 px-2.5 py-1 text-xs text-surface-300">
                  {formatNumber(data.foreign_total)} login(s) del exterior
                </span>
              )}
            </div>

            {data.foreign_geo_source === 'unavailable' ? (
              <p className="rounded-lg border border-amber-500/30 bg-amber-500/10 p-3 text-sm text-amber-200">
                No se pudo evaluar el país de los logins 9701 porque Wazuh no incluyó{' '}
                <code className="font-mono">GeoLocation</code> en estos eventos y no hay base GeoLite2 local cargada.
              </p>
            ) : (
              <>
                {data.foreign_countries.length > 0 && (
                  <div className="flex flex-wrap gap-2">
                    {data.foreign_countries.map(c => (
                      <span
                        key={c.country}
                        className="rounded-lg border border-surface-700 bg-surface-900/70 px-2.5 py-1 text-xs text-surface-200"
                      >
                        {c.country}: <b>{formatNumber(c.logins)}</b> ({formatNumber(c.accounts)} cuentas)
                      </span>
                    ))}
                  </div>
                )}

                {data.foreign_logins.length > 0 ? (
                  <div className="overflow-x-auto">
                    <table className="data-table w-full text-sm">
                      <thead>
                        <tr>
                          <th>Hora (ART)</th>
                          <th>Cuenta</th>
                          <th>IP</th>
                          <th>País</th>
                          <th>¿En IPs atacantes?</th>
                          <th>Enlaces</th>
                        </tr>
                      </thead>
                      <tbody>
                        {data.foreign_logins.map((row, idx) => (
                          <tr key={`${row.ip}-${row.account}-${row.at}-${idx}`} className="hover:bg-surface-800/50">
                            <td className="whitespace-nowrap">{formatWhen(row.at)}</td>
                            <td className="font-mono text-surface-100">{row.account}</td>
                            <td className="font-mono">{row.ip || '—'}</td>
                            <td>{row.country || '—'}</td>
                            <td>
                              {row.is_attacker_ip ? (
                                <span className="rounded border border-red-500/40 bg-red-500/15 px-2 py-0.5 text-xs text-red-300">
                                  Sí (prioritario)
                                </span>
                              ) : (
                                <span className="text-xs text-surface-500">No</span>
                              )}
                            </td>
                            <td className="whitespace-nowrap text-xs">
                              {row.ip ? (
                                <Link
                                  className="text-brand-300 hover:underline"
                                  to={'/reputation?' + new URLSearchParams({ ip: row.ip })}
                                >
                                  Reputación
                                </Link>
                              ) : (
                                '—'
                              )}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                ) : (
                  <p className="text-sm text-surface-500">
                    No se registraron logins exitosos (9701) desde fuera de {data.home_country} en esta ventana.
                  </p>
                )}
              </>
            )}
          </div>
        </>
      )}
    </section>
  );
}
