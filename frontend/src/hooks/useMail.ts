import { useQuery } from '@tanstack/react-query';
import { mailApi } from '../services/api';

// No automatic retries or background polling: keeps load minimal on low-RAM Wazuh Indexer nodes.
const MAIL_QUERY_OPTS = {
  retry: false,
  staleTime: 45_000,
  refetchInterval: false as const,
};

export function useMailOverview(minutes: number, includeLocal: boolean, agent = '') {
  return useQuery({
    queryKey: ['mail', 'overview', minutes, includeLocal, agent],
    queryFn: async () => (await mailApi.overview(minutes, includeLocal, agent)).data,
    ...MAIL_QUERY_OPTS,
  });
}

export function useMailAccountDetail(
  account: string | null,
  minutes: number,
  includeLocal: boolean,
  agent = '',
) {
  return useQuery({
    queryKey: ['mail', 'account', account, minutes, includeLocal, agent],
    queryFn: async () =>
      (await mailApi.accountDetail(account as string, minutes, includeLocal, agent)).data,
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
    agent?: string;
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

export function useMailCompromises(
  days: number,
  includeLocal: boolean,
  agent: string,
  enabled: boolean,
) {
  return useQuery({
    queryKey: ['mail', 'compromises', days, includeLocal, agent],
    queryFn: async () => (await mailApi.compromises(days, includeLocal, agent)).data,
    enabled,
    ...MAIL_QUERY_OPTS,
  });
}

export function useMailSmtp(minutes: number, agent: string, enabled: boolean) {
  return useQuery({
    queryKey: ['mail', 'smtp', minutes, agent],
    queryFn: async () => (await mailApi.smtp(minutes, agent)).data,
    enabled,
    ...MAIL_QUERY_OPTS,
  });
}

export function useMailCoverage(minutes: number, agent: string, enabled: boolean) {
  return useQuery({
    queryKey: ['mail', 'coverage', minutes, agent],
    queryFn: async () => (await mailApi.coverage(minutes, agent)).data,
    enabled,
    ...MAIL_QUERY_OPTS,
  });
}

export function useMailTraffic(minutes: number, agent: string, enabled: boolean) {
  return useQuery({
    queryKey: ['mail', 'traffic', minutes, agent],
    queryFn: async () => (await mailApi.traffic(minutes, agent)).data,
    enabled,
    ...MAIL_QUERY_OPTS,
  });
}

export function useMailApacheCorrelation(minutes: number, agent: string, enabled: boolean) {
  return useQuery({
    queryKey: ['mail', 'apache-correlation', minutes, agent],
    queryFn: async () => (await mailApi.apacheCorrelation(minutes, agent)).data,
    enabled,
    ...MAIL_QUERY_OPTS,
  });
}
