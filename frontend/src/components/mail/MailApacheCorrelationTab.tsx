import { Link } from 'react-router-dom';
import { AlertTriangle, Flame, Globe2, Link2, ShieldAlert } from 'lucide-react';
import { useMailApacheCorrelation } from '../../hooks/useMail';
import { formatApiError, formatNumber, formatWhen } from './mailFormat';

export default function MailApacheCorrelationTab({
  minutes,
  agent,
  enabled,
}: {
  minutes: number;
  agent: string;
  enabled: boolean;
}) {
  const query = useMailApacheCorrelation(minutes, agent, enabled);
  const data = query.data;

  return (
    <section className="space-y-4">
      <div className="glass-card p-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Link2 size={18} className="text-cyan-400" />
            <div>
              <h2 className="font-semibold">Correlación Mail ↔ Apache (Roundcube y sitios web)</h2>
              <p className="text-xs text-surface-500">
                Cruce bajo demanda y solo lectura entre logs de correo y Apache en Wazuh (sin modificar Proxies y sitios).
              </p>
            </div>
          </div>
          {data && (
            <span className="text-xs text-surface-500">
              POST Apache analizados: <b className="text-surface-200">{formatNumber(data.apache_posts_scanned)}</b> ·
              Eventos locales 127.0.0.1:{' '}
              <b className="text-surface-200">{formatNumber(data.local_mail_events_scanned)}</b>
            </span>
          )}
        </div>
      </div>

      {query.isLoading && (
        <p className="glass-card p-4 text-sm text-surface-400">
          Correlacionando eventos de correo con logs y alertas de Apache…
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
              {data.diagnostics.map((msg, idx) => (
                <p key={idx} className="flex items-start gap-2">
                  <AlertTriangle size={14} className="mt-0.5 shrink-0" />
                  <span>{msg}</span>
                </p>
              ))}
            </div>
          )}

          {/* Scenario 3: Same external IP attacking Mail + Apache */}
          <section className="glass-card space-y-3 p-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <ShieldAlert size={17} className="text-red-400" />
                <div>
                  <h3 className="font-semibold">
                    1. Misma IP en Mail y Apache (match exacto por IP)
                  </h3>
                  <p className="text-xs text-surface-500">
                    IPs externas que fallaron autenticación en correo y además generaron tráfico o alertas en Apache.
                  </p>
                </div>
              </div>
              <span className="rounded-lg border border-surface-700 bg-surface-900/70 px-2.5 py-1 text-xs text-surface-300">
                {formatNumber(data.same_ip_matches.length)} coincidencia(s)
              </span>
            </div>

            {data.same_ip_matches.length > 0 ? (
              <div className="overflow-x-auto">
                <table className="data-table w-full text-sm">
                  <thead>
                    <tr>
                      <th>IP</th>
                      <th>País</th>
                      <th>Fallos Mail (reglas)</th>
                      <th>Apache req / alertas</th>
                      <th>4xx / 5xx</th>
                      <th>Dominios / rutas</th>
                      <th>Enlaces</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.same_ip_matches.map(row => (
                      <tr key={row.ip} className="hover:bg-surface-800/50">
                        <td className="font-mono text-surface-100">{row.ip}</td>
                        <td>{row.country || '—'}</td>
                        <td>
                          <b className="text-red-300">{formatNumber(row.mail_failures)}</b>{' '}
                          <span className="font-mono text-xs text-surface-400">
                            ({row.mail_rules.join(', ')})
                          </span>
                        </td>
                        <td>
                          {formatNumber(row.apache_requests)} req ·{' '}
                          <span className={row.apache_alerts ? 'text-amber-300' : 'text-surface-400'}>
                            {formatNumber(row.apache_alerts)} alertas
                          </span>
                        </td>
                        <td className="text-xs">
                          {formatNumber(row.apache_4xx)} / {formatNumber(row.apache_5xx)}
                        </td>
                        <td className="max-w-xs truncate font-mono text-xs text-surface-300">
                          {[...row.apache_domains, ...row.apache_paths].join(' · ') || '—'}
                        </td>
                        <td className="whitespace-nowrap text-xs">
                          <div className="flex gap-3">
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
              <p className="text-sm text-surface-500">
                No se detectaron IPs atacantes de correo con actividad simultánea en Apache en este período.
              </p>
            )}
          </section>

          {/* Scenario 1: Roundcube webmail 127.0.0.1 -> real external IP */}
          <section className="glass-card space-y-3 p-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <Globe2 size={17} className="text-cyan-400" />
                <div>
                  <h3 className="font-semibold">
                    2. Webmail Roundcube: origen 127.0.0.1 → IP externa candidata
                  </h3>
                  <p className="text-xs text-surface-500">
                    Prioriza logs directos de Roundcube si llegan a Wazuh; si no, cruza fallos locales contra{' '}
                    <code className="font-mono">POST</code> en Apache en una ventana de ±{data.temporal_window_seconds} s.
                  </p>
                </div>
              </div>
              <span className="rounded-lg border border-surface-700 bg-surface-900/70 px-2.5 py-1 text-xs text-surface-300">
                {formatNumber(data.roundcube_matches.length)} candidato(s)
              </span>
            </div>

            {data.roundcube_matches.length > 0 ? (
              <div className="overflow-x-auto">
                <table className="data-table w-full text-sm">
                  <thead>
                    <tr>
                      <th>Hora mail (ART)</th>
                      <th>Cuenta</th>
                      <th>IP externa candidata</th>
                      <th>País</th>
                      <th>Host / Ruta Apache</th>
                      <th>Tipo / Δ</th>
                      <th>Enlaces</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.roundcube_matches.map((row, idx) => (
                      <tr key={`${row.real_ip}-${row.mail_at}-${idx}`} className="hover:bg-surface-800/50">
                        <td className="whitespace-nowrap text-xs">{formatWhen(row.mail_at)}</td>
                        <td className="font-mono text-surface-100">{row.account}</td>
                        <td className="font-mono text-cyan-300">{row.real_ip}</td>
                        <td>{row.country || '—'}</td>
                        <td className="max-w-xs truncate font-mono text-xs text-surface-300" title={`${row.apache_host}${row.apache_path}`}>
                          {row.apache_host} · {row.apache_path} ({row.apache_status})
                        </td>
                        <td className="whitespace-nowrap text-xs">
                          {row.match_type === 'roundcube_direct' ? (
                            <span className="rounded border border-emerald-500/30 bg-emerald-500/10 px-1.5 py-0.5 text-emerald-300">
                              Roundcube exacto
                            </span>
                          ) : (
                            <span className="rounded border border-amber-500/30 bg-amber-500/10 px-1.5 py-0.5 text-amber-300">
                              Apache ±{row.delta_seconds} s
                            </span>
                          )}
                        </td>
                        <td className="whitespace-nowrap text-xs">
                          <Link
                            className="text-brand-300 hover:underline"
                            to={'/reputation?' + new URLSearchParams({ ip: row.real_ip })}
                          >
                            Reputación
                          </Link>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <p className="text-sm text-surface-500">
                Sin coincidencias entre fallos 127.0.0.1 y POST de Roundcube/Apache en este período.
              </p>
            )}
          </section>

          {/* Scenario 2: Apache sites -> SMTP outbound spam bursts */}
          <section className="glass-card space-y-3 p-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <Flame size={17} className="text-amber-400" />
                <div>
                  <h3 className="font-semibold">
                    3. Sitios Apache → picos de envío saliente SMTP
                  </h3>
                  <p className="text-xs text-surface-500">
                    Correlación temporal entre ráfagas salientes de Postfix (≥ 15 envíos/min o remitente{' '}
                    <code className="font-mono">www-data</code>/<code className="font-mono">apache</code>) y{' '}
                    <code className="font-mono">POST</code> a formularios/scripts en Apache.
                  </p>
                </div>
              </div>
              <span className="rounded-lg border border-surface-700 bg-surface-900/70 px-2.5 py-1 text-xs text-surface-300">
                {formatNumber(data.smtp_apache_bursts.length)} ráfaga(s)
              </span>
            </div>

            {data.smtp_apache_bursts.length > 0 ? (
              <div className="overflow-x-auto">
                <table className="data-table w-full text-sm">
                  <thead>
                    <tr>
                      <th>Minuto (ART)</th>
                      <th>Envíos SMTP</th>
                      <th>Sitio / ruta candidata en Apache</th>
                      <th>POST Apache</th>
                      <th>IP cliente top</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.smtp_apache_bursts.map((row, idx) => (
                      <tr key={`${row.minute_at}-${row.candidate_path}-${idx}`} className="hover:bg-surface-800/50">
                        <td className="whitespace-nowrap text-xs">{formatWhen(row.minute_at)}</td>
                        <td>
                          <b className="text-amber-300">{formatNumber(row.smtp_outbound_count)}</b>
                          {row.web_origin_count > 0 && (
                            <span className="ml-1.5 rounded bg-red-500/15 px-1.5 py-0.5 text-[10px] text-red-300">
                              www-data ({row.web_origin_count})
                            </span>
                          )}
                        </td>
                        <td className="font-mono text-xs text-surface-200">
                          {row.candidate_domain} · {row.candidate_path}
                        </td>
                        <td className="font-semibold">{formatNumber(row.apache_post_count)}</td>
                        <td className="font-mono text-xs">
                          {row.top_client_ip ? (
                            <Link
                              className="text-brand-300 hover:underline"
                              to={'/reputation?' + new URLSearchParams({ ip: row.top_client_ip })}
                            >
                              {row.top_client_ip}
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
                No se detectaron ráfagas de envío SMTP correlacionadas con POST de sitios Apache en este período.
              </p>
            )}
          </section>
        </>
      )}
    </section>
  );
}
