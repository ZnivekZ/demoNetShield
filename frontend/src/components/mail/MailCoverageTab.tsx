import { Link } from 'react-router-dom';
import { Clock, Radar, Server } from 'lucide-react';
import { useMailCoverage } from '../../hooks/useMail';
import { formatApiError, formatNumber, formatWhen } from './mailFormat';

const ROLE_NOTES: Record<string, { label: string; cls: string }> = {
  auth_failure: { label: 'Contada en fallos', cls: 'text-red-300' },
  correlation: { label: 'Correlación', cls: 'text-amber-300' },
  auth_success: { label: 'Cruce 9701', cls: 'text-emerald-300' },
  noise_heartbeat: { label: 'Ruido excluido · latido', cls: 'text-surface-400' },
  service_lifecycle: { label: 'Ciclo de servicio', cls: 'text-surface-400' },
};

export default function MailCoverageTab({
  minutes,
  agent,
  enabled,
}: {
  minutes: number;
  agent: string;
  enabled: boolean;
}) {
  const query = useMailCoverage(minutes, agent, enabled);
  const data = query.data;

  return (
    <section className="space-y-4">
      {query.isLoading && (
        <p className="glass-card p-4 text-sm text-surface-400">
          Consultando cobertura de logs y reglas de correo en Wazuh Indexer…
        </p>
      )}
      {query.isError && (
        <p className="glass-card border border-red-500/30 p-4 text-sm text-red-300">
          {formatApiError(query.error)}
        </p>
      )}

      {data && (
        <>
          <section className="glass-card space-y-3 p-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2 className="flex items-center gap-2 font-semibold">
                <Server size={16} className="text-cyan-400" />
                Cobertura de logs · {data.server_label}
              </h2>
              <span className="text-xs text-surface-500">
                {data.location_prefix ? (
                  <>
                    Prefijo: <code className="font-mono">{data.location_prefix}*</code> ·{' '}
                  </>
                ) : (
                  'Rutas autodetectadas por agente · '
                )}
                Reinicios Dovecot (9703): <b className="text-surface-200">{formatNumber(data.restarts_9703)}</b>
              </span>
            </div>
            <p className="text-xs text-surface-500">
              El estado “Recibiendo logs” incluye cualquier regla del servidor (incluso 9706 de sesiones normales) para
              confirmar que el agente sigue activo aunque no haya habido fallos de login en los últimos 15 min.
            </p>
            {data.archives_status && (
              <div className="rounded-lg border border-surface-800 bg-surface-900/50 px-3 py-2 text-xs text-surface-300">
                <span className="font-medium text-surface-200">Cobertura en wazuh-archives (última hora): </span>
                {data.archives_status.error ? (
                  <span className="text-amber-300">{data.archives_status.error}</span>
                ) : (
                  <>
                    Mail: <b>{formatNumber(data.archives_status.mail_archives_count)}</b> docs · Apache:{' '}
                    <b>{formatNumber(data.archives_status.apache_archives_count)}</b> docs
                  </>
                )}
              </div>
            )}
            <div className="overflow-x-auto">
              <table className="data-table w-full text-sm">
                <thead>
                  <tr>
                    <th>Servidor / Agente Wazuh</th>
                    <th>Archivo de log</th>
                    <th>Estado (15 min)</th>
                    <th>Última regla vista</th>
                    <th>Última actividad (ART)</th>
                  </tr>
                </thead>
                <tbody>
                  {data.sources.map(row => (
                    <tr key={row.id}>
                      <td>
                        <div className="font-medium text-surface-100">{row.server_label}</div>
                        <Link
                          className="text-xs text-brand-300 hover:underline"
                          to={'/wazuh/agents/' + encodeURIComponent(row.agent_id)}
                        >
                          Agente {row.agent_name} (ID {row.agent_id})
                        </Link>
                      </td>
                      <td className="max-w-96 truncate font-mono text-xs" title={row.location}>
                        {row.location}
                      </td>
                      <td className={row.status === 'receiving' ? 'text-emerald-300' : 'text-amber-300'}>
                        {row.status === 'receiving'
                          ? `Recibiendo logs (${formatNumber(row.events_15m)} en 15m)`
                          : 'Sin eventos en los últimos 15 min'}
                      </td>
                      <td className="text-xs text-surface-300">
                        {row.last_rule_id ? `Regla ${row.last_rule_id}` : '—'}
                        {row.last_rule_description && (
                          <span className="block text-[11px] text-surface-500">{row.last_rule_description}</span>
                        )}
                      </td>
                      <td className="whitespace-nowrap">{formatWhen(row.last_at)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
              {!data.sources.length && (
                <p className="py-3 text-sm text-surface-500">
                  No se detectaron alertas con prefijo <code className="font-mono">{data.location_prefix}</code> en los
                  últimos 7 días.
                </p>
              )}
            </div>
          </section>

          <div className="grid gap-4 lg:grid-cols-2">
            <section className="glass-card space-y-3 p-4">
              <h3 className="font-semibold">Reglas de correo monitoreadas (Dovecot + Postfix)</h3>
              <p className="text-xs text-surface-500">
                La regla custom <code className="font-mono">100101</code> ya queda preparada: aparecerá con conteo apenas
                se habilite en <code className="font-mono">local_rules.xml</code> del Manager.
              </p>
              <div className="overflow-x-auto">
                <table className="data-table w-full text-sm">
                  <thead>
                    <tr>
                      <th>Regla</th>
                      <th>Rol en panel</th>
                      <th>Eventos</th>
                      <th>Última</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.dovecot_rules.map(row => {
                      const role = ROLE_NOTES[row.role || ''] || { label: '—', cls: 'text-surface-400' };
                      return (
                        <tr key={row.rule_id}>
                          <td>
                            <span className="font-mono text-cyan-300">{row.rule_id}</span>
                            <span className="block text-xs text-surface-400">{row.label}</span>
                          </td>
                          <td className={'text-xs ' + role.cls}>{role.label}</td>
                          <td className="font-semibold">{formatNumber(row.count)}</td>
                          <td className="whitespace-nowrap text-xs">{formatWhen(row.last_at)}</td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </section>

            <section className="glass-card space-y-3 p-4">
              <div className="flex items-center gap-2">
                <Radar size={16} className="text-cyan-400" />
                <h3 className="font-semibold">Otras reglas disparadas en el servidor</h3>
              </div>
              <p className="text-xs text-surface-500">
                Radar exploratorio de cualquier otra regla de Wazuh (Postfix, TLS, sistema, etc.) detectada en el agente
                fuera del set principal monitoreado.
              </p>
              <div className="overflow-x-auto">
                <table className="data-table w-full text-sm">
                  <thead>
                    <tr>
                      <th>Regla</th>
                      <th>Descripción</th>
                      <th>Nivel</th>
                      <th>Eventos</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.other_rules.map(row => (
                      <tr key={row.rule_id}>
                        <td className="font-mono text-cyan-300">{row.rule_id}</td>
                        <td>
                          <div>{row.description || row.label}</div>
                          {row.decoder && (
                            <span className="text-[11px] text-surface-500">decoder: {row.decoder}</span>
                          )}
                        </td>
                        <td>{row.level}</td>
                        <td className="font-semibold">{formatNumber(row.count)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
                {!data.other_rules.length && (
                  <p className="py-3 text-sm text-surface-500">
                    No se dispararon otras reglas en <code className="font-mono">{data.location_prefix}*</code> durante
                    este período.
                  </p>
                )}
              </div>
            </section>
          </div>

          <section className="glass-card space-y-2 p-4">
            <h3 className="flex items-center gap-2 text-sm font-semibold text-surface-300">
              <Clock size={15} className="text-surface-400" /> Pendientes asentados para futuras iteraciones
            </h3>
            <ul className="list-disc space-y-1 pl-5 text-xs text-surface-400">
              {data.future_backlog.map((item, idx) => (
                <li key={idx}>{item}</li>
              ))}
            </ul>
          </section>
        </>
      )}
    </section>
  );
}
