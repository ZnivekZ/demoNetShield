import { useQuery } from '@tanstack/react-query';
import { proxiesApi } from '../services/api';

export function useProxyOverview(hours: number) {
  return useQuery({
    queryKey: ['proxies', 'overview', hours],
    queryFn: async () => (await proxiesApi.overview(hours)).data,
    refetchInterval: 60_000,
  });
}

export function useProxySite(domain: string | null, hours: number) {
  return useQuery({
    queryKey: ['proxies', 'site', domain, hours],
    queryFn: async () => (await proxiesApi.site(domain as string, hours)).data,
    enabled: !!domain,
    refetchInterval: 60_000,
  });
}

export function useProxyMultiSiteIps(hours: number, page: number, enabled: boolean) {
  return useQuery({
    queryKey: ['proxies', 'multi-site-ips', hours, page],
    queryFn: async () => (await proxiesApi.multiSiteIps(hours, page)).data,
    enabled,
    refetchInterval: 60_000,
  });
}
