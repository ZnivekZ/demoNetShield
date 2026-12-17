import { useQuery } from '@tanstack/react-query';
import { mailApi } from '../services/api';

export function useMailOverview(minutes: number, includeLocal: boolean) {
  return useQuery({
    queryKey: ['mail', 'overview', minutes, includeLocal],
    queryFn: async () => (await mailApi.overview(minutes, includeLocal)).data,
    refetchInterval: 60_000,
  });
}

export function useMailAccountDetail(
  account: string | null,
  minutes: number,
  includeLocal: boolean,
) {
  return useQuery({
    queryKey: ['mail', 'account', account, minutes, includeLocal],
    queryFn: async () =>
      (await mailApi.accountDetail(account as string, minutes, includeLocal)).data,
    enabled: !!account,
    refetchInterval: 60_000,
  });
}

export function useMailEvents(
  params: {
    minutes: number;
    include_local: boolean;
    account?: string;
    ip?: string;
    rule_id?: string;
    page: number;
    page_size?: number;
  },
  enabled: boolean,
) {
  return useQuery({
    queryKey: ['mail', 'events', params],
    queryFn: async () => (await mailApi.events(params)).data,
    enabled,
    refetchInterval: 60_000,
  });
}

export function useMailCompromises(days: number, includeLocal: boolean, enabled: boolean) {
  return useQuery({
    queryKey: ['mail', 'compromises', days, includeLocal],
    queryFn: async () => (await mailApi.compromises(days, includeLocal)).data,
    enabled,
    refetchInterval: 60_000,
  });
}

export function useMailSmtp(minutes: number, enabled: boolean) {
  return useQuery({
    queryKey: ['mail', 'smtp', minutes],
    queryFn: async () => (await mailApi.smtp(minutes)).data,
    enabled,
    refetchInterval: 60_000,
  });
}

export function useMailCoverage(minutes: number, enabled: boolean) {
  return useQuery({
    queryKey: ['mail', 'coverage', minutes],
    queryFn: async () => (await mailApi.coverage(minutes)).data,
    enabled,
    refetchInterval: 60_000,
  });
}
