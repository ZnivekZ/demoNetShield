import { useQuery } from '@tanstack/react-query';
import { mailApi } from '../services/api';

// No automatic retries or background polling: keeps load minimal on low-RAM Wazuh Indexer nodes.
const MAIL_QUERY_OPTS = {
  retry: false,
  staleTime: 45_000,
  refetchInterval: false as const,
};

export function useMailOverview(minutes: number, includeLocal: boolean) {
  return useQuery({
    queryKey: ['mail', 'overview', minutes, includeLocal],
    queryFn: async () => (await mailApi.overview(minutes, includeLocal)).data,
    ...MAIL_QUERY_OPTS,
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
    ...MAIL_QUERY_OPTS,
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
    ...MAIL_QUERY_OPTS,
  });
}

export function useMailCompromises(days: number, includeLocal: boolean, enabled: boolean) {
  return useQuery({
    queryKey: ['mail', 'compromises', days, includeLocal],
    queryFn: async () => (await mailApi.compromises(days, includeLocal)).data,
    enabled,
    ...MAIL_QUERY_OPTS,
  });
}

export function useMailSmtp(minutes: number, enabled: boolean) {
  return useQuery({
    queryKey: ['mail', 'smtp', minutes],
    queryFn: async () => (await mailApi.smtp(minutes)).data,
    enabled,
    ...MAIL_QUERY_OPTS,
  });
}

export function useMailCoverage(minutes: number, enabled: boolean) {
  return useQuery({
    queryKey: ['mail', 'coverage', minutes],
    queryFn: async () => (await mailApi.coverage(minutes)).data,
    enabled,
    ...MAIL_QUERY_OPTS,
  });
}
