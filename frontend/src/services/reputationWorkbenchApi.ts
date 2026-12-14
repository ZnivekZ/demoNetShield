import { api } from './api';
import type { APIResponse } from '../types';

export interface ProviderResult {
  status: 'ok' | 'no_data' | 'unconfigured' | 'rate_limited' | 'error';
  data: Record<string, unknown> | null;
  error: string | null;
  checked_at: string;
}

export interface EnrichmentResult {
  target: string;
  domain?: string;
  mode?: 'email' | 'domain';
  note?: string;
  sources: Record<string, ProviderResult>;
}

export interface ActionResult extends ProviderResult {
  data: Record<string, unknown> | null;
}

const unwrap = <T>(response: APIResponse<T>): T => {
  if (!response.success || response.data == null) throw new Error(response.error || 'Respuesta vacía');
  return response.data;
};

const post = async <T>(path: string, body: unknown): Promise<T> =>
  unwrap((await api.post<APIResponse<T>>(path, body, { timeout: 45000 })).data);

export const reputationWorkbenchApi = {
  ipContext: async (ip: string) => unwrap((await api.get<APIResponse<EnrichmentResult>>(
    `/reputation/ip/${encodeURIComponent(ip)}/context`, { timeout: 45000 })).data),
  web: (target: string) => post<EnrichmentResult>('/reputation/web/check', { target }),
  mail: (target: string) => post<EnrichmentResult>('/reputation/mail/check', { target }),
  urlscan: (target: string) => post<ActionResult>('/reputation/web/scan', { target }),
  urlscanResult: async (id: string) => unwrap((await api.get<APIResponse<ActionResult>>(
    `/reputation/web/scan/${encodeURIComponent(id)}`)).data),
  observatory: (target: string) => post<ActionResult>('/reputation/web/observatory', { target }),
  measure: (target: string, kind: string, locations: string[]) =>
    post<ActionResult>('/reputation/measurements', { target, kind, locations }),
  measureResult: async (id: string) => unwrap((await api.get<APIResponse<ActionResult>>(
    `/reputation/measurements/${encodeURIComponent(id)}`)).data),
};
