import { Link } from 'react-router-dom';
import { Activity, Send } from 'lucide-react';
import { Area, AreaChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { useMailSmtp } from '../../hooks/useMail';
import { formatApiError, formatIntervalLabel, formatNumber, formatWhen } from './mailFormat';

export default function MailSmtpTab({
  minutes,
  agent,
  enabled,
}: {
  minutes: number;
  agent: string;
  enabled: boolean;
}) {
  const query = useMailSmtp(minutes, agent, enabled);
  const data = query.data;
  const chart = (data?.timeline || []).map(row => ({ ...row, label: formatWhen(row.at) }));

  return (
    <section className="space-y-4">
      <div className="glass-card p-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Send size={18} className="text-cyan-400" />
            <div>
              <h2 className="font-semibold">SMTP / Postfix</h2>
              <p className="text-xs text-surface-500">
                Alertas generadas por Wazuh sobre Postfix en{' '}
                <code className="font-mono">{agent || 'servidores de mail'}</code>{' '}
                (fallos SASL SMTP 3332, Relay access denied, rechazos RBL/HELO, errores de entrega).
              </p>
            </div>
          </div>
          {data && (
            <div className="flex gap-3 text-xs text-surface-400">
              <span>
                Total: <b className="text-surface-100">{formatNumber(data.total)}</b>
              </span>
              <span>
                IPs únicas: <b className="text-surface-100">{formatNumber(data.unique_ips)}</b>
              </span>
              <span>
                Reglas: <b className="text-surface-100">{formatNumber(data.rules.length)}</b>
              </span>
            </div>
          )}
        </div>
      </div>

      {query.isLoading && (
        <p className="glass-card p-4 text-sm text-surface-400">Consultando alertas Postfix / SMTP…</p>
      )}
      {query.isError && (
        <p className="glass-card border border-red-500/30 p-4 text-sm text-red-300">
          {formatApiError(query.error)}
        </p>
      )}

      {data && data.total === 0 && (
        <div className="glass-card space-y-2 p-5 text-sm text-surface-400">
          <p className="font-medium text-surface-200">
            Sin alertas de Postfix en el período seleccionado.
          </p>
          <p className="text-xs text-surface-500">
            Nota: Wazuh stock solo emite alertas en <code className="font-mono">wazuh-alerts-*</code> para rechazos o
            errores de Postfix (no por cada correo enviado normalmente). Si esperabas ver tráfico Postfix, revisá la
            pestaña <b>Cobertura y salud</b> para confirmar si las reglas están entrando bajo otro grupo o prefijo de
            archivo.
          </p>
        </div>
      )}

      {data && data.total > 0 && (
        <>
          <section className="glass-card p-4">
            <div className="mb-3 flex items-center gap-2">
              <Activity size={16} className="text-cyan-400" />
              <h3 className="font-semibold">Actividad Postfix / SMTP</h3>
              <span className="text-xs text-surface-500">
                {formatIntervalLabel(data.interval)} · ART -03:00
              </span>
            </div>
            <div className="h-36">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={chart}>
                  <XAxis dataKey="label" tick={{ fontSize: 10 }} minTickGap={32} />
                  <YAxis tick={{ fontSize: 10 }} width={36} allowDecimals={false} />
                  <Tooltip
                    contentStyle={{ background: '#111111', border: '1px solid #2d2d2d', fontSize: 12 }}
                  />
                  <Area
                    type="monotone"
                    dataKey="count"
                    name="Alertas Postfix"
                    stroke="#3b82f6"
                    fill="#3b82f6"
                    fillOpacity={0.16}
                  />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          </section>

          <div className="grid gap-4 lg:grid-cols-2">
            <section className="glass-card space-y-3 p-4">
              <h3 className="font-semibold">Reglas Postfix disparadas</h3>
              <div className="overflow-x-auto">
                <table className="data-table w-full text-sm">
                  <thead>
                    <tr>
                      <th>Regla</th>
                      <th>Descripción</th>
                      <th>Nivel</th>
                      <th>Eventos</th>
                      <th>Última</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.rules.map(row => (
                      <tr key={row.rule_id} className="hover:bg-surface-800/50">
                        <td className="font-mono text-cyan-300">{row.rule_id}</td>
                        <td>{row.description}</td>
                        <td>{row.level}</td>
                        <td className="font-semibold">{formatNumber(row.count)}</td>
                        <td className="whitespace-nowrap text-xs">{formatWhen(row.last_at)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>

            <section className="glass-card space-y-3 p-4">
              <h3 className="font-semibold">Top IPs en alertas SMTP</h3>
              <div className="overflow-x-auto">
                <table className="data-table w-full text-sm">
                  <thead>
                    <tr>
                      <th>IP</th>
                      <th>País</th>
                      <th>Eventos</th>
                      <th>Enlaces</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.top_ips.map(row => (
                      <tr key={row.ip} className="hover:bg-surface-800/50">
                        <td className="font-mono">{row.ip}</td>
                        <td>{row.country || '—'}</td>
                        <td className="font-semibold">{formatNumber(row.count)}</td>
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
                {!data.top_ips.length && (
                  <p className="py-3 text-sm text-surface-500">Las alertas Postfix no incluyeron IP decodificada.</p>
                )}
              </div>
            </section>
          </div>

          <section className="glass-card space-y-3 p-4">
            <h3 className="font-semibold">Últimos eventos Postfix ({data.recent.length})</h3>
            <div className="space-y-2">
              {data.recent.map((row, idx) => (
                <details
                  key={`${row.at}-${row.rule_id}-${idx}`}
                  className="rounded-lg border border-surface-800 bg-surface-900/50 px-3 py-2 text-xs"
                >
                  <summary className="flex cursor-pointer flex-wrap items-center gap-x-3 gap-y-1">
                    <span className="text-surface-400">{formatWhen(row.at)}</span>
                    <span className="font-mono text-cyan-300">Regla {row.rule_id}</span>
                    {row.ip && <span className="font-mono text-surface-200">{row.ip}</span>}
                    {row.country && <span className="text-surface-400">({row.country})</span>}
                    <span className="flex-1 text-surface-200">{row.rule_description}</span>
                  </summary>
                  {row.full_log && (
                    <pre className="mt-2 overflow-x-auto whitespace-pre-wrap break-all rounded bg-black/50 p-2 font-mono text-[11px] text-surface-300">
                      {row.full_log}
                    </pre>
                  )}
                </details>
              ))}
            </div>
          </section>
        </>
      )}
    </section>
  );
}
