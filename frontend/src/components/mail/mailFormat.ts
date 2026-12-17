import type { MailAttackPattern } from '../../types';

export const formatNumber = (value: number | null | undefined) =>
  typeof value === 'number' ? value.toLocaleString('es-AR') : '—';

export const formatPercent = (value: number | null | undefined, digits = 1) =>
  typeof value === 'number'
    ? value.toLocaleString('es-AR', { minimumFractionDigits: digits, maximumFractionDigits: digits }) + ' %'
    : '—';

export const formatWhen = (value: string | null | undefined) =>
  value
    ? new Date(value).toLocaleString('es-AR', {
        timeZone: 'America/Argentina/Buenos_Aires',
        day: '2-digit',
        month: '2-digit',
        hour: '2-digit',
        minute: '2-digit',
      })
    : '—';

export const formatIntervalLabel = (interval: string) => {
  if (interval === '1m') return 'por minuto';
  if (interval === '5m') return 'cada 5 min';
  if (interval === '15m') return 'cada 15 min';
  if (interval === '30m') return 'cada 30 min';
  if (interval === '6h') return 'cada 6 h';
  return interval;
};

export const formatPeriodLabel = (minutes: number) =>
  minutes < 60
    ? `${minutes} min`
    : minutes % 1440 === 0
      ? `${minutes / 1440} ${minutes === 1440 ? 'día' : 'días'}`
      : minutes % 60 === 0
        ? `${minutes / 60} h`
        : `${minutes} min`;

export function formatApiError(error: unknown): string {
  if (error && typeof error === 'object') {
    const maybeAxios = error as {
      response?: { data?: { detail?: unknown; error?: unknown } };
      message?: string;
    };
    const detail = maybeAxios.response?.data?.detail;
    if (typeof detail === 'string' && detail.trim()) {
      return detail;
    }
    const apiErr = maybeAxios.response?.data?.error;
    if (typeof apiErr === 'string' && apiErr.trim()) {
      return apiErr;
    }
    if (typeof maybeAxios.message === 'string' && maybeAxios.message.trim()) {
      return maybeAxios.message;
    }
  }
  return String(error ?? 'Error desconocido');
}

export function patternBadgeClass(pattern: MailAttackPattern | undefined): string {
  switch (pattern) {
    case 'brute_force':
      return 'border-red-500/40 bg-red-500/15 text-red-300';
    case 'distributed':
      return 'border-cyan-500/40 bg-cyan-500/15 text-cyan-300';
    case 'mixed':
      return 'border-amber-500/40 bg-amber-500/15 text-amber-300';
    default:
      return 'border-surface-700 bg-surface-800/70 text-surface-400';
  }
}
