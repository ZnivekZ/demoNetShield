import { useState } from 'react';
import { Link } from 'react-router-dom';
import { useQueryClient } from '@tanstack/react-query';
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Mail,
  RefreshCw,
  Search,
  ShieldAlert,
} from 'lucide-react';
import { Area, AreaChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { useMailEvents, useMailOverview } from '../../hooks/useMail';
import type { MailAttackPattern, MailGeoOrigin, MailRuleBreakdownRow } from '../../types';
import AccountDetailPanel from './AccountDetailPanel';
import MailApacheCorrelationTab from './MailApacheCorrelationTab';
import MailCompromisesTab from './MailCompromisesTab';
import MailCoverageTab from './MailCoverageTab';
import MailSmtpTab from './MailSmtpTab';
import MailTrafficTab from './MailTrafficTab';
import {
  formatApiError,
  formatIntervalLabel,
  formatNumber,
  formatPercent,
  formatPeriodLabel,
  formatWhen,
  patternBadgeClass,
} from './mailFormat';

type MainTab = 'auth' | 'traffic' | 'apache' | 'compromises' | 'smtp' | 'coverage';
type AuthSubView = 'accounts' | 'ips' | 'rules' | 'events';
type PatternFilter = 'all' | 'distributed' | 'brute_force';

const PRESETS = [
  { value: 5, label: '5 min' },
  { value: 10, label: '10 min' },
  { value: 15, label: '15 min' },
  { value: 30, label: '30 min' },
  { value: 60, label: '1 hora' },
  { value: 120, label: '2 horas' },
  { value: 360, label: '6 horas' },
  { value: 1440, label: '24 horas' },
  { value: 10080, label: '7 días' },
];

function StatCard({
  label,
  value,
  note,
  onClick,
}: {
  label: string;
  value: string;
  note?: string;
  onClick?: () => void;
}) {
  const inner = (
    <>
      <div className="text-xs text-surface-400">{label}</div>
      <div className="mt-1 text-2xl font-bold text-surface-100">{value}</div>
      {note && <div className="mt-1 text-[11px] text-surface-500">{note}</div>}
    </>
  );
  return onClick ? (
    <button
      type="button"
      onClick={onClick}
      className="glass-card p-4 text-left hover:border-cyan-500/50 focus:outline-none focus:ring-2 focus:ring-cyan-500"
    >
      {inner}
    </button>
  ) : (
    <div className="glass-card p-4">{inner}</div>
  );
}

function ForeignIpsCard({ geo }: { geo: MailGeoOrigin }) {
  const [open, setOpen] = useState(false);

  if (!geo.available) {
    return (
      <div className="glass-card p-4">
        <div className="text-xs text-surface-400">IPs atacantes únicas</div>
        <div className="mt-1 text-2xl font-bold text-surface-100">
          {formatNumber(geo.total_unique_ips)}
        </div>
        <div className="mt-1 text-[11px] text-amber-300">
          GeoIP no disponible en Wazuh · no se pudo calcular % exterior
        </div>
      </div>
    );
  }

  return (
    <div className="glass-card group relative z-20 p-4">
      <button
        type="button"
        onClick={() => setOpen(v => !v)}
        aria-expanded={open}
        className="block w-full text-left focus:outline-none"
      >
        <span className="block text-xs text-surface-400">
          IPs fuera de {geo.home_country}
        </span>
        <span className="mt-1 block text-2xl font-bold text-surface-100">
          {formatNumber(geo.foreign_ips)}{' '}
          <span className="text-base font-semibold text-cyan-300">
            ({formatPercent(geo.foreign_percent, 1)})
          </span>
        </span>
        <span className="mt-1 block text-[11px] text-surface-500">
          de {formatNumber(geo.total_unique_ips)} IPs únicas · {formatNumber(geo.home_ips)} de{' '}
          {geo.home_country} · pasá el mouse o tocá para top países
        </span>
      </button>

      <div
        className={
          'absolute left-0 right-0 top-full z-30 mt-1 max-h-72 overflow-auto rounded-xl border border-surface-700 bg-surface-900 p-3 shadow-xl ' +
          (open ? 'block' : 'hidden group-hover:block group-focus-within:block')
        }
      >
        <p className="mb-2 text-xs font-semibold text-surface-300">
          Top países por IPs atacantes únicas
        </p>
        <div className="space-y-1">
          {geo.top_countries.map(row => (
            <div
              key={row.country}
              className="flex items-center justify-between gap-2 rounded px-2 py-1 text-xs"
            >
              <span className={row.is_home ? 'text-emerald-300' : 'text-surface-200'}>
                {row.country}
                {row.is_home ? ' (local)' : ''}
              </span>
              <span className="shrink-0 text-surface-300">
                <b>{formatNumber(row.ips)}</b> IPs · {formatNumber(row.attempts)} fallos
              </span>
            </div>
          ))}
          {!geo.top_countries.length && (
            <p className="text-xs text-surface-500">Sin países registrados en el período.</p>
          )}
        </div>
        <p className="mt-2 border-t border-surface-800 pt-2 text-[11px] text-surface-500">
          Fuente:{' '}
          {geo.source === 'wazuh_geolocation'
            ? 'Wazuh GeoLocation'
            : 'GeoLite2 local (respaldo)'}
          {geo.unknown_ips > 0 ? ` · ${formatNumber(geo.unknown_ips)} sin país` : ''}
          {geo.partial ? ' · muestra parcial (top 2.000 IPs)' : ''}
        </p>
      </div>
    </div>
  );
}

function RuleCell({ row }: { row: MailRuleBreakdownRow }) {
  const [open, setOpen] = useState(false);
  return (
    <div className="group relative inline-block max-w-64 text-left">
      <button
        type="button"
        onClick={() => setOpen(v => !v)}
        onBlur={() => setOpen(false)}
        aria-expanded={open}
        className="block w-full text-left focus:outline-none"
      >
        <span className="font-mono font-semibold text-cyan-300">{row.rule_id}</span>
        {row.is_correlation && (
          <span className="ml-1.5 rounded border border-amber-500/30 bg-amber-500/10 px-1.5 py-0.5 text-[10px] text-amber-300">
            correlación
          </span>
        )}
        <span className="block max-w-60 truncate text-[11px] text-surface-400">
          {row.label}
        </span>
      </button>
      <div
        className={
          'pointer-events-none absolute left-0 top-full z-40 mt-1 w-72 rounded-xl border border-surface-700 bg-surface-900 p-3 text-xs shadow-xl ' +
          (open ? 'block' : 'hidden group-hover:block group-focus-within:block')
        }
      >
        <p className="font-semibold text-surface-100">Regla {row.rule_id}</p>
        <p className="mt-1 text-surface-300">{row.description}</p>
        <div className="mt-2 flex flex-wrap gap-1.5 text-[10px] text-surface-400">
          <span className="rounded bg-surface-800 px-1.5 py-0.5">Servicio: {row.service}</span>
          <span className="rounded bg-surface-800 px-1.5 py-0.5">Nivel: {row.level}</span>
          {row.decoder && (
            <span className="rounded bg-surface-800 px-1.5 py-0.5 font-mono">decoder: {row.decoder}</span>
          )}
        </div>
        {row.groups.length > 0 && (
          <p className="mt-1.5 font-mono text-[10px] text-surface-500">
            grupos: {row.groups.join(', ')}
          </p>
        )}
      </div>
    </div>
  );
}

export default function MailPage() {
  const [minutes, setMinutes] = useState(5);
  const [periodChoice, setPeriodChoice] = useState('5');
  const [customValue, setCustomValue] = useState(5);
  const [customUnit, setCustomUnit] = useState(1);
  const [periodError, setPeriodError] = useState('');
  const [includeLocal, setIncludeLocal] = useState(false);
  const [selectedAgent, setSelectedAgent] = useState('');

  const [tab, setTab] = useState<MainTab>('auth');
  const [authSubView, setAuthSubView] = useState<AuthSubView>('accounts');
  const [patternFilter, setPatternFilter] = useState<PatternFilter>('all');
  const [accountSearch, setAccountSearch] = useState('');
  const [selectedAccount, setSelectedAccount] = useState<string | null>(null);
  const [showAllAccounts, setShowAllAccounts] = useState(false);

  const [ipSearch, setIpSearch] = useState('');
  const [expandedIp, setExpandedIp] = useState<string | null>(null);

  const [eventAccountFilter, setEventAccountFilter] = useState('');
  const [eventIpFilter, setEventIpFilter] = useState('');
  const [eventRuleFilter, setEventRuleFilter] = useState('');
  const [eventPage, setEventPage] = useState(1);

  const queryClient = useQueryClient();
  const overview = useMailOverview(minutes, includeLocal, selectedAgent);
  const eventsQuery = useMailEvents(
    {
      minutes,
      include_local: includeLocal,
      account: eventAccountFilter.trim() || undefined,
      ip: eventIpFilter.trim() || undefined,
      rule_id: eventRuleFilter || undefined,
      page: eventPage,
      page_size: 25,
      agent: selectedAgent || undefined,
    },
    tab === 'auth' && authSubView === 'events',
  );

  const data = overview.data;

  function changePeriod(value: number) {
    setMinutes(value);
    setSelectedAccount(null);
    setExpandedIp(null);
    setEventPage(1);
    setPeriodError('');
  }

  function applyCustom() {
    const value = customValue * customUnit;
    if (!Number.isInteger(customValue) || !Number.isInteger(value) || value < 5 || value > 10080) {
      setPeriodError('Elegí un período entero entre 5 minutos y 7 días.');
      return;
    }
    changePeriod(value);
  }

  const filteredAccounts = (data?.accounts || []).filter(row => {
    if (patternFilter !== 'all' && row.pattern !== (patternFilter as MailAttackPattern)) {
      return false;
    }
    if (accountSearch.trim()) {
      return row.account.toLowerCase().includes(accountSearch.trim().toLowerCase());
    }
    return true;
  });
  const visibleAccounts =
    !showAllAccounts && !accountSearch.trim() && patternFilter === 'all'
      ? filteredAccounts.slice(0, 15)
      : filteredAccounts;

  const filteredIps = (data?.top_ips || []).filter(row => {
    if (!ipSearch.trim()) return true;
    const q = ipSearch.trim().toLowerCase();
    return (
      row.ip.toLowerCase().includes(q) ||
      (row.country || '').toLowerCase().includes(q) ||
      row.accounts.some(acc => acc.account.toLowerCase().includes(q))
    );
  });

  const activeExpandedIp = filteredIps.find(row => row.ip === expandedIp);
  const chart = (data?.timeline || []).map(row => ({ ...row, label: formatWhen(row.at) }));
  const compromiseCount = data?.compromise_summary.possible_compromises || 0;
  const availableServers = data?.available_servers?.length ? data.available_servers : ['patora'];

  const dynamicRuleOptions = (() => {
    const map = new Map<string, string>([
      ['9705', '9705 · Fallo de autenticación (Dovecot)'],
      ['3332', '3332 · Fallo de autenticación SMTP (Postfix SASL)'],
      ['9707', '9707 · Login abortado (Dovecot)'],
      ['9751', '9751 · Fuerza bruta por IP'],
      ['100101', '100101 · Ataque distribuido'],
    ]);
    for (const row of data?.rules_breakdown || []) {
      if (!map.has(row.rule_id)) {
        map.set(row.rule_id, `${row.rule_id} · ${row.label}`);
      }
    }
    return [...map.entries()];
  })();

  return (
    <div data-refresh="mail" className="mx-auto max-w-[1600px] space-y-5 p-4 text-surface-100 sm:p-6">
      {/* Header */}
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <div className="flex items-center gap-2">
            <Mail className="text-cyan-400" size={24} />
            <h1 className="text-2xl font-bold">Servidor de mail</h1>
          </div>
          <p className="mt-1 text-sm text-surface-400">
            Autenticación, tráfico y correlación de correo en{' '}
            <span className="font-medium text-surface-200">{data?.server_label || 'patora'}</span> · Solo lectura
          </p>
        </div>

        <div className="flex flex-wrap items-end gap-2">
          <label className="flex flex-col gap-1 text-xs text-surface-400">
            Servidor
            <select
              aria-label="Servidor de mail"
              className="input text-sm"
              value={selectedAgent}
              onChange={event => {
                setSelectedAgent(event.target.value);
                setSelectedAccount(null);
                setExpandedIp(null);
                setEventPage(1);
              }}
            >
              <option value="">
                {availableServers.length > 1
                  ? `Todos (${availableServers.length})`
                  : `${availableServers[0]} (todos)`}
              </option>
              {availableServers.map(srv => (
                <option key={srv} value={srv}>
                  {srv}
                </option>
              ))}
            </select>
          </label>

          <label className="flex flex-col gap-1 text-xs text-surface-400">
            Período
            <select
              aria-label="Período"
              className="input text-sm"
              value={periodChoice}
              onChange={event => {
                setPeriodChoice(event.target.value);
                if (event.target.value !== 'custom') changePeriod(Number(event.target.value));
              }}
            >
              {PRESETS.map(p => (
                <option key={p.value} value={p.value}>
                  {p.label}
                </option>
              ))}
              <option value="custom">Personalizar…</option>
            </select>
          </label>

          <button
            type="button"
            onClick={() => {
              setIncludeLocal(v => !v);
              setSelectedAccount(null);
              setEventPage(1);
            }}
            aria-pressed={!includeLocal}
            className={
              'rounded-lg border px-3 py-2 text-xs font-medium transition-colors ' +
              (!includeLocal
                ? 'border-cyan-500/40 bg-cyan-500/10 text-cyan-200'
                : 'border-surface-700 bg-surface-900 text-surface-300 hover:bg-surface-800')
            }
            title="Separar fallos provenientes de webmail / proxy local (127.0.0.1)"
          >
            {!includeLocal ? '✓ Excluir 127.0.0.1' : 'Incluyendo 127.0.0.1'}
            {data ? ` (${formatNumber(data.local_failures_total)} locales)` : ''}
          </button>

          <button
            type="button"
            onClick={() => {
              void overview.refetch();
              if (tab === 'auth' && authSubView === 'events') void eventsQuery.refetch();
              if (tab === 'traffic') void queryClient.invalidateQueries({ queryKey: ['mail', 'traffic'] });
              if (tab === 'apache') void queryClient.invalidateQueries({ queryKey: ['mail', 'apache-correlation'] });
              if (tab === 'compromises') void queryClient.invalidateQueries({ queryKey: ['mail', 'compromises'] });
              if (tab === 'smtp') void queryClient.invalidateQueries({ queryKey: ['mail', 'smtp'] });
              if (tab === 'coverage') void queryClient.invalidateQueries({ queryKey: ['mail', 'coverage'] });
            }}
            className="btn-secondary flex items-center gap-2 text-sm"
          >
            <RefreshCw size={15} className={overview.isFetching ? 'animate-spin' : ''} />
            Actualizar
          </button>
        </div>
      </div>

      {/* Custom period bar */}
      {periodChoice === 'custom' && (
        <div className="glass-card flex flex-wrap items-end gap-2 p-3">
          <label className="flex flex-col gap-1 text-xs text-surface-400">
            Duración
            <input
              type="number"
              min="1"
              step="1"
              className="input w-24 text-sm"
              value={customValue}
              onChange={event => setCustomValue(Number(event.target.value))}
            />
          </label>
          <label className="flex flex-col gap-1 text-xs text-surface-400">
            Unidad
            <select
              className="input text-sm"
              value={customUnit}
              onChange={event => setCustomUnit(Number(event.target.value))}
            >
              <option value={1}>minutos</option>
              <option value={60}>horas</option>
              <option value={1440}>días</option>
            </select>
          </label>
          <button type="button" className="btn-secondary text-sm" onClick={applyCustom}>
            Aplicar
          </button>
          <span className="text-xs text-surface-500">
            Activo: {formatPeriodLabel(minutes)} · máximo 7 días
          </span>
          {periodError && (
            <p role="alert" className="w-full text-xs text-red-300">
              {periodError}
            </p>
          )}
        </div>
      )}

      {overview.isLoading && (
        <p className="glass-card p-4 text-sm text-surface-400">Consultando Wazuh Indexer…</p>
      )}
      {overview.isError && (
        <p className="glass-card border border-red-500/30 p-4 text-sm text-red-300">
          {formatApiError(overview.error)}
        </p>
      )}

      {data && (
        <>
          {/* Priority compromise status banner */}
          {data.compromise_summary.error ? (
            <div className="glass-card flex flex-wrap items-center justify-between gap-2 border border-amber-500/30 p-3 text-xs text-amber-300">
              <span className="flex items-center gap-2">
                <AlertTriangle size={15} />
                {data.compromise_summary.error}
              </span>
              <button
                type="button"
                onClick={() => setTab('compromises')}
                className="text-brand-300 hover:underline"
              >
                Abrir Compromisos (9701) →
              </button>
            </div>
          ) : data.compromise_summary.checked === false ? (
            <div className="glass-card flex flex-wrap items-center justify-between gap-2 border border-surface-700/70 p-2.5 text-xs text-surface-300">
              <span className="flex items-center gap-2">
                <ShieldAlert size={14} className="text-cyan-400" />
                Cruce de posibles compromisos (9701 · últimos {data.compromise_summary.days} días) bajo demanda para
                minimizar carga en Wazuh Indexer.
              </span>
              <button
                type="button"
                onClick={() => setTab('compromises')}
                className="font-medium text-brand-300 hover:underline"
              >
                Verificar compromisos (9701) →
              </button>
            </div>
          ) : compromiseCount > 0 ? (
            <div className="glass-card flex flex-wrap items-center justify-between gap-2 border border-red-500/40 bg-red-500/10 p-3 text-sm text-red-200">
              <span className="flex items-center gap-2 font-medium">
                <AlertTriangle size={16} className="shrink-0 text-red-400" />
                Posible compromiso detectado: {formatNumber(data.compromise_summary.affected_ips)} IP(s) atacante(s)
                registraron {formatNumber(compromiseCount)} login(s) exitoso(s) (regla 9701) en los últimos{' '}
                {data.compromise_summary.days} días
                {data.compromise_summary.affected_accounts.length > 0 && (
                  <span className="font-mono text-xs text-red-100">
                    ({data.compromise_summary.affected_accounts.join(', ')})
                  </span>
                )}
              </span>
              <button
                type="button"
                onClick={() => setTab('compromises')}
                className="text-xs font-semibold text-red-100 hover:underline"
              >
                Ver en Compromisos (9701) →
              </button>
            </div>
          ) : (
            <div className="glass-card flex flex-wrap items-center justify-between gap-2 border border-emerald-500/20 p-2.5 text-xs text-emerald-300">
              <span className="flex items-center gap-2">
                <CheckCircle2 size={14} />
                Sin logins exitosos (regla 9701) desde IPs atacantes en los últimos {data.compromise_summary.days} días.
              </span>
              <button
                type="button"
                onClick={() => setTab('compromises')}
                className="text-brand-300 hover:underline"
              >
                Revisar accesos del exterior →
              </button>
            </div>
          )}

          {/* Diagnostic warnings (non-blocking) */}
          {data.diagnostics.length > 0 && (
            <div className="glass-card space-y-1 border border-amber-500/30 p-3 text-xs text-amber-300">
              {data.diagnostics.map((msg, i) => (
                <p key={i}>{msg}</p>
              ))}
            </div>
          )}

          {/* 4 KPI cards */}
          <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
            <StatCard
              label="Fallos de autenticación"
              value={formatNumber(data.total_failures)}
              note={`9705: ${formatNumber(data.rule_counts['9705'] || 0)} · 3332: ${formatNumber(
                data.rule_counts['3332'] || 0,
              )} · 9707: ${formatNumber(data.rule_counts['9707'] || 0)} · 9751: ${formatNumber(
                data.rule_counts['9751'] || 0,
              )}${(data.rule_counts['100101'] || 0) > 0 ? ` · 100101: ${formatNumber(data.rule_counts['100101'])}` : ''}`}
            />
            <StatCard
              label="Cuentas atacadas"
              value={formatNumber(data.unique_accounts)}
              note={`Sin normalizar · ${formatNumber(data.distributed_accounts)} con patrón distribuido en top 50`}
            />
            <ForeignIpsCard geo={data.geo_origin} />
            <StatCard
              label={`Pico de fallos (${data.interval})`}
              value={formatNumber(data.peak_bucket)}
              note={`Promedio ${data.avg_attempts_per_ip} intentos/IP · ver cobertura`}
              onClick={() => setTab('coverage')}
            />
          </div>

          {/* Main timeline chart */}
          <section className="glass-card p-4">
            <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <Activity size={16} className="text-cyan-400" />
                <h2 className="font-semibold">Evolución de fallos</h2>
                <span className="text-xs text-surface-500">
                  {formatIntervalLabel(data.interval)} · ART -03:00 · últimos {formatPeriodLabel(minutes)}
                </span>
              </div>
              <div className="flex items-center gap-4 text-xs text-surface-400">
                <span className="flex items-center gap-1.5">
                  <span className="inline-block h-2 w-2 rounded-full bg-cyan-400" />
                  {includeLocal ? 'Todos los fallos' : 'IPs externas'}
                </span>
                {data.local_failures_total > 0 && !includeLocal && (
                  <span className="flex items-center gap-1.5">
                    <span className="inline-block h-0.5 w-3 border-t border-dashed border-amber-400" />
                    127.0.0.1 (webmail)
                  </span>
                )}
              </div>
            </div>
            {chart.length > 0 ? (
              <div className="h-48">
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={chart}>
                    <XAxis dataKey="label" tick={{ fontSize: 10 }} minTickGap={32} />
                    <YAxis tick={{ fontSize: 10 }} width={40} allowDecimals={false} />
                    <Tooltip
                      contentStyle={{ background: '#111111', border: '1px solid #2d2d2d', fontSize: 12 }}
                    />
                    <Area
                      type="monotone"
                      dataKey="failures"
                      name={includeLocal ? 'Fallos totales' : 'Fallos externos'}
                      stroke="#22d3ee"
                      fill="#22d3ee"
                      fillOpacity={0.14}
                    />
                    {data.local_failures_total > 0 && !includeLocal && (
                      <Area
                        type="monotone"
                        dataKey="local_failures"
                        name="127.0.0.1 (webmail)"
                        stroke="#f59e0b"
                        strokeDasharray="4 4"
                        fill="none"
                      />
                    )}
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            ) : (
              <p className="text-sm text-surface-500">Sin fallos registrados en el período.</p>
            )}
          </section>

          {/* 6 Main Tabs */}
          <div
            role="tablist"
            aria-label="Secciones del servidor de mail"
            className="flex flex-wrap gap-2 border-b border-surface-800 pb-2"
          >
            {(
              [
                ['auth', 'Fallos de auth'],
                ['traffic', 'Tráfico de correo'],
                ['apache', 'Correlación Apache'],
                [
                  'compromises',
                  compromiseCount > 0 ? `Compromisos (9701) · ${compromiseCount}` : 'Compromisos (9701)',
                ],
                ['smtp', 'SMTP / Postfix'],
                ['coverage', 'Cobertura y salud'],
              ] as const
            ).map(([key, label]) => (
              <button
                type="button"
                key={key}
                role="tab"
                aria-selected={tab === key}
                onClick={() => {
                  setTab(key);
                  setSelectedAccount(null);
                  setExpandedIp(null);
                }}
                className={
                  'rounded-lg px-3 py-2 text-sm ' +
                  (tab === key ? 'bg-brand-600 text-white' : 'text-surface-400 hover:bg-surface-800')
                }
              >
                {label}
              </button>
            ))}
          </div>

          {/* TAB 1: Fallos de auth */}
          {tab === 'auth' && (
            <section className="space-y-4">
              <div className="glass-card space-y-4 p-4">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div role="group" aria-label="Vista de fallos de auth" className="flex flex-wrap rounded-lg border border-surface-700 p-1">
                    {(
                      [
                        ['accounts', 'Cuentas atacadas'],
                        ['ips', 'IPs atacantes'],
                        ['rules', 'Por regla'],
                        ['events', 'Últimos fallos'],
                      ] as const
                    ).map(([key, label]) => (
                      <button
                        type="button"
                        key={key}
                        aria-pressed={authSubView === key}
                        onClick={() => {
                          setAuthSubView(key);
                          setSelectedAccount(null);
                          setExpandedIp(null);
                        }}
                        className={
                          'rounded px-3 py-1.5 text-sm ' +
                          (authSubView === key ? 'bg-brand-600 text-white' : 'text-surface-400')
                        }
                      >
                        {label}
                      </button>
                    ))}
                  </div>

                  {authSubView === 'accounts' && (
                    <div className="flex flex-wrap items-center gap-2">
                      <label className="relative">
                        <Search size={14} className="absolute left-2.5 top-2.5 text-surface-500" />
                        <input
                          aria-label="Buscar cuenta"
                          className="input pl-8 text-sm"
                          placeholder="Buscar cuenta…"
                          value={accountSearch}
                          onChange={event => {
                            setAccountSearch(event.target.value);
                            setSelectedAccount(null);
                          }}
                        />
                      </label>
                      <div className="flex rounded-lg border border-surface-700 p-1 text-xs">
                        {(
                          [
                            ['all', 'Todas'],
                            ['distributed', 'Distribuido'],
                            ['brute_force', 'Fuerza bruta'],
                          ] as const
                        ).map(([key, label]) => (
                          <button
                            type="button"
                            key={key}
                            onClick={() => setPatternFilter(key)}
                            className={
                              'rounded px-2.5 py-1 ' +
                              (patternFilter === key ? 'bg-brand-600 text-white' : 'text-surface-400')
                            }
                          >
                            {label}
                          </button>
                        ))}
                      </div>
                    </div>
                  )}

                  {authSubView === 'ips' && (
                    <label className="relative">
                      <Search size={14} className="absolute left-2.5 top-2.5 text-surface-500" />
                      <input
                        aria-label="Buscar IP o país"
                        className="input pl-8 text-sm"
                        placeholder="Filtrar IP, país o cuenta…"
                        value={ipSearch}
                        onChange={event => {
                          setIpSearch(event.target.value);
                          setExpandedIp(null);
                        }}
                      />
                    </label>
                  )}
                </div>

                {/* Sub-view 1A: Cuentas atacadas */}
                {authSubView === 'accounts' && (
                  <>
                    <p className="text-xs text-surface-500">
                      Valores de <code className="font-mono">data.srcuser</code> sin normalizar (solo se quitan{' '}
                      <code className="font-mono">&lt;&gt;</code>). Tocá cualquier cuenta para ver sus IPs, evolución y
                      chequeo 9701.
                      {data.failures_without_user > 0 && (
                        <span className="ml-1 text-amber-300">
                          ({formatNumber(data.failures_without_user)} fallos —ej. Postfix 3332— no incluyeron usuario en
                          el log; están contados en el total, IPs y Por regla.)
                        </span>
                      )}
                    </p>
                    <div className="overflow-x-auto">
                      <table className="data-table w-full text-sm">
                        <thead>
                          <tr>
                            <th>Cuenta</th>
                            <th>Intentos</th>
                            <th>% total</th>
                            <th>IPs distintas</th>
                            <th>Intentos / IP</th>
                            <th>Patrón</th>
                            <th>Último fallo</th>
                          </tr>
                        </thead>
                        <tbody>
                          {visibleAccounts.map(row => (
                            <tr key={row.raw_account} className="hover:bg-surface-800/50">
                              <td>
                                <button
                                  type="button"
                                  onClick={() => setSelectedAccount(row.account)}
                                  className="break-all text-left font-mono font-medium text-brand-300 hover:underline"
                                >
                                  {row.account}
                                </button>
                              </td>
                              <td className="font-semibold">{formatNumber(row.attempts)}</td>
                              <td>{formatPercent(row.percent, 1)}</td>
                              <td>{formatNumber(row.distinct_ips)}</td>
                              <td>{row.ratio.toLocaleString('es-AR', { maximumFractionDigits: 1 })}</td>
                              <td>
                                <span
                                  className={
                                    'inline-flex items-center rounded-md border px-2 py-0.5 text-xs font-medium ' +
                                    patternBadgeClass(row.pattern)
                                  }
                                >
                                  {row.pattern_label}
                                </span>
                              </td>
                              <td className="whitespace-nowrap">{formatWhen(row.last_at)}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                      {!visibleAccounts.length && (
                        <p className="py-4 text-sm text-surface-500">No hay cuentas para mostrar con estos filtros.</p>
                      )}
                    </div>
                    {filteredAccounts.length > 15 && !accountSearch.trim() && patternFilter === 'all' && (
                      <button
                        type="button"
                        className="text-sm text-brand-300 hover:underline"
                        onClick={() => setShowAllAccounts(v => !v)}
                      >
                        {showAllAccounts
                          ? 'Mostrar top 15'
                          : `Ver todas las cuentas cargadas (${filteredAccounts.length})`}
                      </button>
                    )}
                  </>
                )}

                {/* Sub-view 1B: IPs atacantes */}
                {authSubView === 'ips' && (
                  <div className="space-y-4">
                    <div className="overflow-x-auto">
                      <table className="data-table w-full text-sm">
                        <thead>
                          <tr>
                            <th>IP</th>
                            <th>País</th>
                            <th>Intentos</th>
                            <th>Cuentas distintas</th>
                            <th>Último fallo</th>
                            <th />
                          </tr>
                        </thead>
                        <tbody>
                          {filteredIps.map(row => (
                            <tr key={row.ip} className="hover:bg-surface-800/50">
                              <td className="font-mono">{row.ip}</td>
                              <td>{row.country || '—'}</td>
                              <td className="font-semibold">{formatNumber(row.attempts)}</td>
                              <td>{formatNumber(row.distinct_accounts)}</td>
                              <td className="whitespace-nowrap">{formatWhen(row.last_at)}</td>
                              <td>
                                <button
                                  type="button"
                                  className="flex items-center gap-1 text-xs text-brand-300 hover:underline"
                                  onClick={() => setExpandedIp(expandedIp === row.ip ? null : row.ip)}
                                >
                                  Ver cuentas <ArrowRight size={13} />
                                </button>
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                      {!filteredIps.length && (
                        <p className="py-4 text-sm text-surface-500">No se encontraron IPs atacantes en el período.</p>
                      )}
                    </div>

                    {activeExpandedIp && (
                      <div className="space-y-3 border-t border-surface-800 pt-4">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div>
                            <h3 className="font-mono font-semibold text-surface-100">
                              {activeExpandedIp.ip}
                              {activeExpandedIp.country ? ` · ${activeExpandedIp.country}` : ''}
                            </h3>
                            <p className="text-xs text-surface-500">
                              Top cuentas probadas por esta IP (solo lectura).
                            </p>
                          </div>
                          <div className="flex gap-3 text-xs">
                            <Link
                              className="text-brand-300 hover:underline"
                              to={'/reputation?' + new URLSearchParams({ ip: activeExpandedIp.ip })}
                            >
                              Reputación
                            </Link>
                            <Link
                              className="text-brand-300 hover:underline"
                              to={'/wazuh/candidates?' + new URLSearchParams({ ip: activeExpandedIp.ip })}
                            >
                              Buscar en Candidatas
                            </Link>
                          </div>
                        </div>
                        <div className="overflow-x-auto">
                          <table className="data-table w-full text-xs">
                            <thead>
                              <tr>
                                <th>Cuenta</th>
                                <th>Intentos</th>
                              </tr>
                            </thead>
                            <tbody>
                              {activeExpandedIp.accounts.map(acc => (
                                <tr key={acc.account}>
                                  <td>
                                    <button
                                      type="button"
                                      onClick={() => {
                                        setAuthSubView('accounts');
                                        setSelectedAccount(acc.account);
                                      }}
                                      className="font-mono text-brand-300 hover:underline"
                                    >
                                      {acc.account}
                                    </button>
                                  </td>
                                  <td>{formatNumber(acc.attempts)}</td>
                                </tr>
                              ))}
                            </tbody>
                          </table>
                        </div>
                      </div>
                    )}

                    {/* Separate local traffic section (127.0.0.1) */}
                    {data.local_failures_total > 0 && (
                      <div className="rounded-xl border border-amber-500/30 bg-amber-500/5 p-4">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <h3 className="text-sm font-semibold text-amber-200">
                            Tráfico local separado (127.0.0.1 / webmail)
                          </h3>
                          <span className="text-xs text-amber-300">
                            {formatNumber(data.local_failures_total)} fallos en el período
                          </span>
                        </div>
                        <p className="mt-1 text-xs text-surface-400">
                          Cuentas con fallos originados desde loopback local (separado de IPs externas).
                        </p>
                        <div className="mt-3 grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
                          {data.local_accounts.map(acc => (
                            <div
                              key={acc.account}
                              className="flex items-center justify-between gap-2 rounded-lg bg-surface-900/70 px-3 py-2 text-xs"
                            >
                              <span className="truncate font-mono text-surface-200">{acc.account}</span>
                              <b className="shrink-0 text-amber-300">{formatNumber(acc.attempts)}</b>
                            </div>
                          ))}
                        </div>
                      </div>
                    )}
                  </div>
                )}

                {/* Sub-view 1C: Por regla */}
                {authSubView === 'rules' && (
                  <div className="space-y-3">
                    <p className="text-xs text-surface-500">
                      Desglose por ID de regla de autenticación de correo (Dovecot + Postfix, incluida{' '}
                      <code className="font-mono">3332</code>). Pasá el mouse o tocá una regla para ver su descripción
                      completa de Wazuh.
                    </p>
                    <div className="overflow-x-auto pb-28">
                      <table className="data-table w-full text-sm">
                        <thead>
                          <tr>
                            <th>Regla</th>
                            <th>Servicio</th>
                            <th>Nivel</th>
                            <th>Fallos</th>
                            <th>% total</th>
                            <th>IPs distintas</th>
                            <th>Último evento</th>
                            <th />
                          </tr>
                        </thead>
                        <tbody>
                          {(data.rules_breakdown || []).map(row => (
                            <tr key={row.rule_id} className="hover:bg-surface-800/50">
                              <td>
                                <RuleCell row={row} />
                              </td>
                              <td>
                                <span
                                  className={
                                    'rounded border px-2 py-0.5 text-xs ' +
                                    (row.service === 'Postfix'
                                      ? 'border-blue-500/30 bg-blue-500/10 text-blue-300'
                                      : 'border-cyan-500/30 bg-cyan-500/10 text-cyan-300')
                                  }
                                >
                                  {row.service}
                                </span>
                              </td>
                              <td>{row.level || '—'}</td>
                              <td className="font-semibold">{formatNumber(row.count)}</td>
                              <td>{row.is_correlation ? '—' : formatPercent(row.percent, 1)}</td>
                              <td>{formatNumber(row.distinct_ips)}</td>
                              <td className="whitespace-nowrap text-xs">{formatWhen(row.last_at)}</td>
                              <td>
                                <button
                                  type="button"
                                  className="flex items-center gap-1 text-xs text-brand-300 hover:underline"
                                  onClick={() => {
                                    setEventRuleFilter(row.rule_id);
                                    setEventPage(1);
                                    setAuthSubView('events');
                                  }}
                                >
                                  Ver eventos <ArrowRight size={13} />
                                </button>
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                      {!(data.rules_breakdown || []).length && (
                        <p className="py-4 text-sm text-surface-500">
                          No se dispararon reglas de fallo de autenticación en este período.
                        </p>
                      )}
                    </div>
                  </div>
                )}

                {/* Sub-view 1D: Últimos fallos */}
                {authSubView === 'events' && (
                  <div className="space-y-3">
                    <div className="flex flex-wrap items-end gap-2">
                      <label className="flex flex-col gap-1 text-xs text-surface-400">
                        Cuenta exacta
                        <input
                          className="input text-sm"
                          placeholder="ej. ingenier@fi.mdp.edu.ar"
                          value={eventAccountFilter}
                          onChange={e => {
                            setEventAccountFilter(e.target.value);
                            setEventPage(1);
                          }}
                        />
                      </label>
                      <label className="flex flex-col gap-1 text-xs text-surface-400">
                        IP exacta
                        <input
                          className="input font-mono text-sm"
                          placeholder="ej. 41.139.37.221"
                          value={eventIpFilter}
                          onChange={e => {
                            setEventIpFilter(e.target.value);
                            setEventPage(1);
                          }}
                        />
                      </label>
                      <label className="flex flex-col gap-1 text-xs text-surface-400">
                        Regla
                        <select
                          className="input text-sm"
                          value={eventRuleFilter}
                          onChange={e => {
                            setEventRuleFilter(e.target.value);
                            setEventPage(1);
                          }}
                        >
                          <option value="">Todas las reglas de fallo de correo</option>
                          {dynamicRuleOptions.map(([id, label]) => (
                            <option key={id} value={id}>
                              {label}
                            </option>
                          ))}
                        </select>
                      </label>
                    </div>

                    {eventsQuery.isLoading && (
                      <p className="text-sm text-surface-400">Consultando últimos fallos…</p>
                    )}
                    {eventsQuery.isError && (
                      <p className="text-sm text-red-300">{formatApiError(eventsQuery.error)}</p>
                    )}

                    {eventsQuery.data && (
                      <>
                        <div className="space-y-2">
                          {eventsQuery.data.items.map((row, idx) => (
                            <details
                              key={`${row.at}-${row.ip}-${row.rule_id}-${idx}`}
                              className="rounded-lg border border-surface-800 bg-surface-900/50 px-3 py-2 text-xs"
                            >
                              <summary className="flex cursor-pointer flex-wrap items-center gap-x-3 gap-y-1">
                                <span className="whitespace-nowrap text-surface-400">{formatWhen(row.at)}</span>
                                <span className="font-mono text-brand-300">{row.account}</span>
                                <span className="font-mono text-surface-200">{row.ip || '—'}</span>
                                {row.country && <span className="text-surface-400">({row.country})</span>}
                                <span className="ml-auto text-surface-300">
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
                          {!eventsQuery.data.items.length && (
                            <p className="py-3 text-sm text-surface-500">
                              No se encontraron fallos con los filtros aplicados.
                            </p>
                          )}
                        </div>

                        {eventsQuery.data.total > eventsQuery.data.page_size && (
                          <div className="flex items-center justify-end gap-3 text-xs text-surface-400">
                            <button
                              type="button"
                              className="btn-secondary disabled:opacity-40"
                              disabled={eventPage <= 1}
                              onClick={() => setEventPage(p => p - 1)}
                            >
                              Anterior
                            </button>
                            <span>
                              Página {eventPage} de{' '}
                              {Math.ceil(eventsQuery.data.total / eventsQuery.data.page_size)} (
                              {formatNumber(eventsQuery.data.total)} eventos)
                            </span>
                            <button
                              type="button"
                              className="btn-secondary disabled:opacity-40"
                              disabled={eventPage * eventsQuery.data.page_size >= eventsQuery.data.total}
                              onClick={() => setEventPage(p => p + 1)}
                            >
                              Siguiente
                            </button>
                          </div>
                        )}
                      </>
                    )}
                  </div>
                )}
              </div>

              {selectedAccount && (
                <AccountDetailPanel
                  account={selectedAccount}
                  minutes={minutes}
                  includeLocal={includeLocal}
                  agent={selectedAgent}
                  onClose={() => setSelectedAccount(null)}
                />
              )}
            </section>
          )}

          {/* TAB 2: Tráfico de correo */}
          {tab === 'traffic' && (
            <MailTrafficTab minutes={minutes} agent={selectedAgent} enabled={tab === 'traffic'} />
          )}

          {/* TAB 3: Correlación Apache */}
          {tab === 'apache' && (
            <MailApacheCorrelationTab minutes={minutes} agent={selectedAgent} enabled={tab === 'apache'} />
          )}

          {/* TAB 4: Compromisos (9701) */}
          {tab === 'compromises' && (
            <MailCompromisesTab
              includeLocal={includeLocal}
              agent={selectedAgent}
              enabled={tab === 'compromises'}
            />
          )}

          {/* TAB 5: SMTP / Postfix */}
          {tab === 'smtp' && (
            <MailSmtpTab minutes={minutes} agent={selectedAgent} enabled={tab === 'smtp'} />
          )}

          {/* TAB 6: Cobertura y salud */}
          {tab === 'coverage' && (
            <MailCoverageTab minutes={minutes} agent={selectedAgent} enabled={tab === 'coverage'} />
          )}

          <p className="flex items-start gap-1 text-xs text-surface-500">
            <ShieldAlert size={13} className="mt-0.5 shrink-0" />
            Vista de solo lectura sobre Wazuh Indexer. Las etiquetas de patrón y correlaciones temporales son
            orientativas y no ejecutan bloqueos automáticos.
          </p>
        </>
      )}
    </div>
  );
}
