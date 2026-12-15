import { useQuery } from '@tanstack/react-query';
import { proxiesApi } from '../services/api';

export function useProxyOverview(minutes: number) {
  return useQuery({
    queryKey: ['proxies', 'overview', minutes],
    queryFn: async () => (await proxiesApi.overview(minutes)).data,
    refetchInterval: 60_000,
  });
}

export function useProxyCatalog(enabled: boolean) {
  return useQuery({
    queryKey: ['proxies', 'catalog'],
    queryFn: async () => (await proxiesApi.catalog()).data,
    enabled,
    staleTime: 300_000,
    refetchInterval: 300_000,
  });
}

export function useProxySite(domain: string | null, minutes: number) {
  return useQuery({
    queryKey: ['proxies', 'site', domain, minutes],
    queryFn: async () => (await proxiesApi.site(domain as string, minutes)).data,
    enabled: !!domain,
    refetchInterval: 60_000,
  });
}

export function useProxyMultiSiteIps(minutes: number, page: number, enabled: boolean) {
  return useQuery({
    queryKey: ['proxies', 'multi-site-ips', minutes, page],
    queryFn: async () => (await proxiesApi.multiSiteIps(minutes, page)).data,
    enabled,
    refetchInterval: 60_000,
  });
}
