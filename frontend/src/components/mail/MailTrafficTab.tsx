import { useState } from 'react';
import { Activity, AlertTriangle, ArrowDownLeft, ArrowUpRight, Globe2, Inbox, MailCheck, Users } from 'lucide-react';
import { Area, AreaChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { useMailTraffic } from '../../hooks/useMail';
import { formatApiError, formatIntervalLabel, formatNumber, formatPercent, formatWhen } from './mailFormat';

type TrafficView = 'destinations' | 'users' | 'inbound';
type DestScope = 'external' | 'all' | 'internal';
type UserScope = 'senders' | 'recipients';

export default function MailTrafficTab({
  minutes,
  agent,
  enabled,
}: {
  minutes: number;
  agent: string;
  enabled: boolean;
}) {
  const [view, setView] = useState<TrafficView>('destinations');
  const [destScope, setDestScope] = useState<DestScope>('external');
  const [userScope, setUserScope] = useState<UserScope>('senders');

  const query = useMailTraffic(minutes, agent, enabled);
  const data = query.data;

  const chart = (data?.timeline || []).map(row => ({ ...row, label: formatWhen(row.at) }));
  const filteredDestinations = (data?.top_destinations || []).filter(row => {
    if (destScope === 'external') return !row.is_internal;
    if (destScope === 'internal') return row.is_internal;
    return true;
  });
  const maxDest = Math.max(1, ...filteredDestinations.map(d => d.total));
  const maxInbound = Math.max(1, ...(data?.top_inbound_sender_domains || []).map(d => d.count));

  return (
    <section className="space-y-4">
      <div className="glass-card p-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <MailCheck size={18} className="text-cyan-400" />
            <div>
              <h2 className="font-semibold">Tráfico de correo (Postfix · wazuh-archives)</h2>
              <p className="text-xs text-surface-500">
                Volumen de correos enviados, recibidos, top destinos, usuarios con más actividad y dominios remitentes
                entrantes. Dominios internos: <code className="font-mono">{data?.internal_domains.join(', ') || 'fi.mdp.edu.ar'}</code>.
              </p>
            </div>
          </div>
          {data && (
            <span className="text-xs text-surface-500">
              Agentes: <code className="font-mono">{data.target_agents.join(', ')}</code>
            </span>
          )}
        </div>
      </div>

      {query.isLoading && (
        <p className="glass-card p-4 text-sm text-surface-400">
          Consultando registros de entregas Postfix en wazuh-archives…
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

          {/* 4 KPI cards */}
          <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
            <div className="glass-card p-4">
              <div className="flex items-center gap-1.5 text-xs text-surface-400">
                <ArrowUpRight size={14} className="text-cyan-400" /> Mails enviados
              </div>
              <div className="mt-1 text-2xl font-bold text-surface-100">{formatNumber(data.sent_total)}</div>
              <div className="mt-1 text-[11px] text-surface-500">
                Salientes externos (status=sent)
              </div>
            </div>

            <div className="glass-card p-4">
              <div className="flex items-center gap-1.5 text-xs text-surface-400">
                <ArrowDownLeft size={14} className="text-emerald-400" /> Mails recibidos
              </div>
              <div className="mt-1 text-2xl font-bold text-surface-100">{formatNumber(data.received_total)}</div>
              <div className="mt-1 text-[11px] text-surface-500">
                Entregas internas / locales (status=sent)
              </div>
            </div>

            <div className="glass-card p-4">
              <div className="text-xs text-surface-400">Diferidos / Rebotados</div>
              <div className="mt-1 text-2xl font-bold text-surface-100">
                {formatNumber(data.deferred_total + data.bounced_total)}{' '}
                <span className="text-sm font-medium text-emerald-300">
                  ({formatPercent(data.delivery_rate_percent, 1)} OK)
                </span>
              </div>
              <div className="mt-1 text-[11px] text-surface-500">
                {formatNumber(data.deferred_total)} diferidos · {formatNumber(data.bounced_total)} rebotados
              </div>
            </div>

            <div className="glass-card p-4">
              <div className="flex items-center gap-1.5 text-xs text-surface-400">
                <Globe2 size={14} className="text-brand-400" /> Dominios destino externos
              </div>
              <div className="mt-1 text-2xl font-bold text-surface-100">
                {formatNumber(data.unique_destination_domains)}
              </div>
              <div className="mt-1 text-[11px] text-surface-500">
                Muestra: {formatNumber(data.sample_size)} de {formatNumber(data.total_delivery_docs)} entregas
              </div>
            </div>
          </div>

          {/* Timeline */}
          {chart.length > 0 && (
            <section className="glass-card p-4">
              <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <Activity size={16} className="text-cyan-400" />
                  <h3 className="font-semibold">Evolución de tráfico</h3>
                  <span className="text-xs text-surface-500">
                    {formatIntervalLabel(data.interval)} · ART -03:00
                  </span>
                </div>
                <div className="flex items-center gap-4 text-xs text-surface-400">
                  <span className="flex items-center gap-1.5">
                    <span className="inline-block h-2 w-2 rounded-full bg-cyan-400" /> Enviados
                  </span>
                  <span className="flex items-center gap-1.5">
                    <span className="inline-block h-2 w-2 rounded-full bg-emerald-400" /> Recibidos
                  </span>
                  <span className="flex items-center gap-1.5">
                    <span className="inline-block h-2 w-2 rounded-full bg-amber-400" /> Diferidos/Rebotados
                  </span>
                </div>
              </div>
              <div className="h-44">
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={chart}>
                    <XAxis dataKey="label" tick={{ fontSize: 10 }} minTickGap={32} />
                    <YAxis tick={{ fontSize: 10 }} width={38} allowDecimals={false} />
                    <Tooltip
                      contentStyle={{ background: '#111111', border: '1px solid #2d2d2d', fontSize: 12 }}
                    />
                    <Area type="monotone" dataKey="sent" name="Enviados" stroke="#22d3ee" fill="#22d3ee" fillOpacity={0.14} />
                    <Area type="monotone" dataKey="received" name="Recibidos" stroke="#22c55e" fill="#22c55e" fillOpacity={0.1} />
                    <Area type="monotone" dataKey="failed" name="Diferidos / Rebotados" stroke="#f59e0b" fill="none" />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            </section>
          )}

          {/* 3 internal sub-views */}
          <div className="glass-card space-y-4 p-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div role="group" aria-label="Vistas de tráfico" className="flex flex-wrap rounded-lg border border-surface-700 p-1">
                {(
                  [
                    ['destinations', 'Top destinos'],
                    ['users', 'Top usuarios'],
                    ['inbound', 'Remitentes entrantes'],
                  ] as const
                ).map(([key, label]) => (
                  <button
                    type="button"
                    key={key}
                    aria-pressed={view === key}
                    onClick={() => setView(key)}
                    className={
                      'rounded px-3 py-1.5 text-sm ' +
                      (view === key ? 'bg-brand-600 text-white' : 'text-surface-400')
                    }
                  >
                    {label}
                  </button>
                ))}
              </div>

              {view === 'destinations' && (
                <div className="flex rounded-lg border border-surface-700 p-1 text-xs">
                  {(
                    [
                      ['external', 'Externos'],
                      ['all', 'Todos'],
                      ['internal', 'Internos'],
                    ] as const
                  ).map(([key, label]) => (
                    <button
                      type="button"
                      key={key}
                      onClick={() => setDestScope(key)}
                      className={
                        'rounded px-2.5 py-1 ' +
                        (destScope === key ? 'bg-brand-600 text-white' : 'text-surface-400')
                      }
                    >
                      {label}
                    </button>
                  ))}
                </div>
              )}

              {view === 'users' && (
                <div className="flex rounded-lg border border-surface-700 p-1 text-xs">
                  {(
                    [
                      ['senders', 'Emisores (envían)'],
                      ['recipients', 'Destinatarios internos (reciben)'],
                    ] as const
                  ).map(([key, label]) => (
                    <button
                      type="button"
                      key={key}
                      onClick={() => setUserScope(key)}
                      className={
                        'rounded px-2.5 py-1 ' +
                        (userScope === key ? 'bg-brand-600 text-white' : 'text-surface-400')
                      }
                    >
                      {label}
                    </button>
                  ))}
                </div>
              )}
            </div>

            {/* View 1: Top destinos */}
            {view === 'destinations' && (
              <div className="overflow-x-auto">
                <table className="data-table w-full text-sm">
                  <thead>
                    <tr>
                      <th>Dominio destino</th>
                      <th>Entregados (sent)</th>
                      <th>Diferidos</th>
                      <th>Rebotados</th>
                      <th>% del total</th>
                      <th>Último envío</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredDestinations.map(row => (
                      <tr key={row.domain} className="hover:bg-surface-800/50">
                        <td className="min-w-44">
                          <div className="flex items-center gap-2">
                            <span className="font-mono font-medium text-surface-100">{row.domain}</span>
                            {row.is_internal && (
                              <span className="rounded border border-emerald-500/30 bg-emerald-500/10 px-1.5 py-0.5 text-[10px] text-emerald-300">
                                interno
                              </span>
                            )}
                          </div>
                          <div className="mt-1 h-1 rounded bg-surface-800">
                            <div
                              className="h-1 rounded bg-cyan-400"
                              style={{ width: `${Math.max(4, (100 * row.total) / maxDest)}%` }}
                            />
                          </div>
                        </td>
                        <td className="font-semibold text-surface-100">{formatNumber(row.sent)}</td>
                        <td className={row.deferred ? 'text-amber-300' : 'text-surface-400'}>
                          {formatNumber(row.deferred)}
                        </td>
                        <td className={row.bounced ? 'text-red-300' : 'text-surface-400'}>
                          {formatNumber(row.bounced)}
                        </td>
                        <td>{formatPercent(row.percent, 1)}</td>
                        <td className="whitespace-nowrap text-xs">{formatWhen(row.last_at)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
                {!filteredDestinations.length && (
                  <p className="py-4 text-sm text-surface-500">Sin destinos registrados en esta vista.</p>
                )}
              </div>
            )}

            {/* View 2: Top usuarios */}
            {view === 'users' && userScope === 'senders' && (
              <div className="space-y-2">
                <p className="flex items-center gap-1.5 text-xs text-surface-500">
                  <Users size={13} /> Emisores internos detectados vía <code className="font-mono">from=</code> /{' '}
                  <code className="font-mono">sasl_username=</code>. Se marca alerta de pico a partir de{' '}
                  <b>{formatNumber(data.spike_threshold)}</b> envíos en el período.
                </p>
                <div className="overflow-x-auto">
                  <table className="data-table w-full text-sm">
                    <thead>
                      <tr>
                        <th>Usuario emisor</th>
                        <th>Envíos</th>
                        <th>Autenticados (SASL)</th>
                        <th>Estado</th>
                        <th>Último envío</th>
                      </tr>
                    </thead>
                    <tbody>
                      {data.top_senders.map(row => (
                        <tr key={row.user} className="hover:bg-surface-800/50">
                          <td className="font-mono text-surface-100">{row.user}</td>
                          <td className="font-semibold">{formatNumber(row.count)}</td>
                          <td>{formatNumber(row.sasl_count)}</td>
                          <td>
                            {row.is_spike ? (
                              <span className="rounded border border-red-500/40 bg-red-500/15 px-2 py-0.5 text-xs text-red-300">
                                Pico anómalo
                              </span>
                            ) : (
                              <span className="text-xs text-surface-500">Normal</span>
                            )}
                          </td>
                          <td className="whitespace-nowrap text-xs">{formatWhen(row.last_at)}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                  {!data.top_senders.length && (
                    <p className="py-4 text-sm text-surface-500">Sin emisores registrados en este período.</p>
                  )}
                </div>
              </div>
            )}

            {view === 'users' && userScope === 'recipients' && (
              <div className="overflow-x-auto">
                <table className="data-table w-full text-sm">
                  <thead>
                    <tr>
                      <th>Casilla destinataria interna</th>
                      <th>Correos recibidos</th>
                      <th>Último recibido</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.top_recipients.map(row => (
                      <tr key={row.user} className="hover:bg-surface-800/50">
                        <td className="font-mono text-surface-100">{row.user}</td>
                        <td className="font-semibold">{formatNumber(row.count)}</td>
                        <td className="whitespace-nowrap text-xs">{formatWhen(row.last_at)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
                {!data.top_recipients.length && (
                  <p className="py-4 text-sm text-surface-500">Sin destinatarios internos registrados en este período.</p>
                )}
              </div>
            )}

            {/* View 3: Top dominios remitentes entrantes */}
            {view === 'inbound' && (
              <div className="space-y-2">
                <p className="flex items-center gap-1.5 text-xs text-surface-500">
                  <Inbox size={13} /> Dominios externos que más correo envían hacia tus servidores (útil para detectar
                  oleadas de spam entrante).
                </p>
                <div className="overflow-x-auto">
                  <table className="data-table w-full text-sm">
                    <thead>
                      <tr>
                        <th>Dominio remitente externo</th>
                        <th>Correos entrantes</th>
                        <th>% entrante</th>
                        <th>Remitentes distintos</th>
                        <th>Último correo</th>
                      </tr>
                    </thead>
                    <tbody>
                      {data.top_inbound_sender_domains.map(row => (
                        <tr key={row.domain} className="hover:bg-surface-800/50">
                          <td className="min-w-44">
                            <span className="font-mono font-medium text-surface-100">{row.domain}</span>
                            <div className="mt-1 h-1 rounded bg-surface-800">
                              <div
                                className="h-1 rounded bg-emerald-400"
                                style={{ width: `${Math.max(4, (100 * row.count) / maxInbound)}%` }}
                              />
                            </div>
                          </td>
                          <td className="font-semibold">{formatNumber(row.count)}</td>
                          <td>{formatPercent(row.percent, 1)}</td>
                          <td>{formatNumber(row.unique_senders)}</td>
                          <td className="whitespace-nowrap text-xs">{formatWhen(row.last_at)}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                  {!data.top_inbound_sender_domains.length && (
                    <p className="py-4 text-sm text-surface-500">
                      Sin dominios remitentes externos registrados en este período.
                    </p>
                  )}
                </div>
              </div>
            )}
          </div>
        </>
      )}
    </section>
  );
}
