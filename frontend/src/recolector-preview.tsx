import React from 'react';
import { createRoot } from 'react-dom/client';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { AxiosHeaders } from 'axios';
import { api } from './services/api';
import RecolectorPage from './components/recolector/RecolectorPage';
import './index.css';

const now = Date.now();
const stamp = (minutesAgo: number) => new Date(now - minutesAgo * 60_000).toISOString();
const events = [
  { id: 6, sequence: 6, router_log_id: '*6', raw_time: stamp(2), occurred_at: stamp(2), received_at: stamp(2), topics: 'system,error,critical', message: 'router rebooted without proper shutdown', raw: { '.id': '*6', time: stamp(2), topics: 'system,error,critical', message: 'router rebooted without proper shutdown' } },
  { id: 5, sequence: 5, router_log_id: '*5', raw_time: stamp(7), occurred_at: stamp(7), received_at: stamp(7), topics: 'interface,info', message: 'ether1 link down', raw: { '.id': '*5', time: stamp(7), topics: 'interface,info', message: 'ether1 link down' } },
  { id: 4, sequence: 4, router_log_id: '*4', raw_time: stamp(8), occurred_at: stamp(8), received_at: stamp(8), topics: 'interface,info', message: 'ether1 link up (speed 1G, full duplex)', raw: { '.id': '*4', time: stamp(8), topics: 'interface,info', message: 'ether1 link up (speed 1G, full duplex)' } },
  { id: 3, sequence: 3, router_log_id: '*3', raw_time: stamp(62), occurred_at: stamp(62), received_at: stamp(62), topics: 'account,warning', message: 'login failure for user admin from 198.51.100.24 via winbox', raw: { '.id': '*3', time: stamp(62), topics: 'account,warning', message: 'login failure for user admin from 198.51.100.24 via winbox' } },
  { id: 2, sequence: 2, router_log_id: '*2', raw_time: stamp(130), occurred_at: stamp(130), received_at: stamp(130), topics: 'wireguard,info', message: 'failed to establish handshake with peer', raw: { '.id': '*2', time: stamp(130), topics: 'wireguard,info', message: 'failed to establish handshake with peer' } },
  { id: 1, sequence: 1, router_log_id: '*1', raw_time: stamp(180), occurred_at: stamp(180), received_at: stamp(180), topics: 'dhcp,info', message: 'assigned 10.2.61.22 to AA:BB:CC:DD:EE:FF', raw: { '.id': '*1', time: stamp(180), topics: 'dhcp,info', message: 'assigned 10.2.61.22 to AA:BB:CC:DD:EE:FF' } },
].map(event => ({ ...event, wazuh_preview: {
  integration: 'netshield_mikrotik', router: '192.0.2.1:8728', sequence: event.sequence,
  router_log_id: event.router_log_id, router_time: event.raw_time,
  occurred_at: event.occurred_at, received_at: event.received_at,
  topics: event.topics, message: event.message,
  ...(event.sequence === 3 ? { srcip: '198.51.100.24' } : {}),
} }));

api.defaults.adapter = async config => {
  const params = config.params as { topic?: string; search?: string; before_sequence?: number; limit?: number } | undefined;
  const topic = params?.topic?.toLowerCase() || '';
  const search = params?.search?.toLowerCase() || '';
  const filtered = events.filter(event => event.topics.toLowerCase().includes(topic) &&
    (event.message.toLowerCase().includes(search) || event.topics.toLowerCase().includes(search)));
  const page = filtered.filter(event => !params?.before_sequence || event.sequence < params.before_sequence);
  const limit = params?.limit ?? 50;
  const visible = page.slice(0, limit);
  const hour = new Date(now);
  hour.setUTCMinutes(0, 0, 0);
  const hourly = Array.from({ length: 25 }, (_, index) => {
    const start = hour.getTime() - (24 - index) * 3_600_000;
    return { hour: new Date(start).toISOString(), count: events.filter(event => Date.parse(event.received_at) >= start && Date.parse(event.received_at) < start + 3_600_000).length };
  });
  return { status: 200, statusText: 'OK', headers: new AxiosHeaders(), config,
    data: { success: true, error: null, data: {
      router: '192.0.2.1:8728', enabled: true, poll_seconds: 30, retention_days: 90,
      export: { enabled: true, target_path: '/var/log/netshield/mikrotik.jsonl', last_success_at: stamp(1),
        last_error: null, last_sequence: 6, last_written_count: 1, gap_count: 0 },
      total_events: events.length, matched_events: filtered.length, last_hour_events: 3,
      last_day_events: events.length, hourly, events: visible,
      has_more: page.length > limit, next_before_sequence: page.length > limit ? visible.at(-1)?.sequence ?? null : null,
      state: { last_attempt_at: stamp(1), last_success_at: stamp(1), last_error: null,
        last_poll_count: 6, last_new_count: 1, gap_count: 1, last_gap_at: stamp(240) },
      recent_gaps: [{ detected_at: stamp(240), previous_success_at: stamp(250), previous_count: 1000,
        current_count: 18, reason: 'No se encontró solapamiento entre lecturas del búfer' }],
    } },
  };
};

createRoot(document.getElementById('root')!).render(
  <React.StrictMode><QueryClientProvider client={new QueryClient()}>
    <main className="mx-auto w-full min-w-0 max-w-[1500px] p-4 sm:p-6"><p className="mb-4 text-xs text-surface-500">Vista local de demostración · datos simulados</p><RecolectorPage/></main>
  </QueryClientProvider></React.StrictMode>,
);
