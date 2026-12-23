export interface CatalogField {
  key: string;
  label: string;
  kind: 'string' | 'number' | 'boolean' | 'select' | 'string_list' | 'json' | 'plugin_ref';
  required?: boolean;
  options?: [string, string][];
  placeholder?: string | null;
}

export interface PluginMeta {
  id: string;
  name_zh: string;
  category: 'rule' | 'action';
  group_zh: string;
  description_zh: string;
  default_args: unknown;
  fields: CatalogField[];
  supports_inline_rule: boolean;
}

export interface ListenerConfig {
  tag: string;
  protocol: 'udp' | 'tcp' | 'dot' | 'doh' | 'doq';
  listen: string;
  entry: string;
  tls_cert?: string | null;
  tls_key?: string | null;
  url_path?: string | null;
}

export interface PluginSpec {
  tag: string;
  type: string;
  args: Record<string, unknown> | unknown[];
}

export interface RigelConfig {
  log: { level: string };
  api?: {
    listen: string;
    auth?: { type: 'basic'; username: string; password: string } | null;
    webui_root?: string | null;
  } | null;
  listeners: ListenerConfig[];
  plugins: PluginSpec[];
}

export interface SequenceStep {
  matches?: string[] | string;
  exec: string;
}

export interface DependencyGraph {
  nodes: { tag: string; plugin_type: string; category: 'rule' | 'action' }[];
  edges: { source: string; field: string; target: string; expected_category: 'rule' | 'action' }[];
  init_order: string[];
  sequence_flows: { tag: string; steps: { index: number; matches: string[]; exec: string }[] }[];
}

export interface UpstreamMetrics {
  tag: string;
  addr: string;
  so_mark?: number | null;
  queries: number;
  successes: number;
  errors: number;
  timeouts: number;
  avg_latency_ms: number;
}

export interface FailoverStatus {
  tag: string;
  primary: string;
  secondary: string;
  mode: 'auto' | 'force_primary' | 'force_secondary';
  degraded: boolean;
  auto_degraded: boolean;
  consecutive_failures: number;
  failure_threshold: number;
  consecutive_probe_ok: number;
  recovery_successes: number;
  last_transition_unix: number;
  last_probe_unix: number;
  last_error?: string | null;
}

export interface CacheStats {
  tag: string;
  entries: number;
  max_entries: number;
  used_bytes: number;
  max_bytes: number;
  hits: number;
  misses: number;
  coalesced: number;
  hit_rate: number;
}

export interface OverviewResponse {
  version: string;
  uptime_secs: number;
  reload: {
    status: string;
    in_progress: boolean;
    running_version: string;
    last_reload_unix: number;
    last_error?: string | null;
  };
  system: {
    process_rss_bytes: number;
    process_cpu_percent: number;
    total_memory_bytes: number;
    used_memory_bytes: number;
  };
  stats: {
    total_queries: number;
    inflight: number;
    cache_hits: number;
    blocked_total: number;
    error_total: number;
    avg_latency_ms: number;
    rcode_counts: Record<string, number>;
    qtype_counts: Record<string, number>;
    protocol_counts: Record<string, number>;
    top_domains: { key: string; count: number }[];
    top_clients: { key: string; count: number }[];
  };
  listeners: ListenerConfig[];
  failovers: FailoverStatus[];
  forwards: { tag: string; upstreams: UpstreamMetrics[]; egress: { egress_epoch: number; items: EgressItem[] } }[];
  caches: CacheStats[];
  selectors: Record<string, unknown>[];
  dualstacks: Record<string, unknown>[];
  recorders: Record<string, unknown>[];
  adguards: Record<string, unknown>[];
  classifiers: Record<string, unknown>[];
  dynamic_sets?: { tag: string; entries: number }[];
}

export interface ClassifierOverrides {
  exact: Record<string, string>;
  suffix: Record<string, string>;
}

export interface EgressItem {
  upstream_tag: string;
  static_ecs?: string | null;
  probe_url?: string | null;
  active_ip?: string | null;
  active_prefix?: number | null;
  source: string;
  updated_at_unix: number;
  revision: number;
  last_error?: string | null;
}

export interface TraceEvent {
  sequence: string;
  plugin: string;
  kind: string;
  detail: string;
  elapsed_us: number;
}

export interface QueryRecord {
  id: number;
  timestamp: string;
  client_ip: string;
  protocol: string;
  listen_tag: string;
  domain: string;
  qtype: string;
  rcode: string;
  answers: string[];
  upstream?: string | null;
  route?: string | null;
  cache_hit: boolean;
  blocked: boolean;
  latency_ms: number;
  ede_codes: number[];
  trace: TraceEvent[];
}

export interface LogEntry {
  id: number;
  timestamp: string;
  level: string;
  target: string;
  message: string;
}

export interface ConfigResponse {
  path: string;
  version: string;
  raw: string;
  config: RigelConfig;
  graph: DependencyGraph;
}

export class ApiError extends Error {
  status: number;
  constructor(message: string, status: number) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, {
    credentials: 'include',
    headers: { 'Content-Type': 'application/json', ...(init?.headers ?? {}) },
    ...init,
  });
  if (!res.ok) {
    let msg = `HTTP ${res.status}`;
    try {
      const data = await res.json();
      if (data?.error) msg = data.error;
    } catch {
      const txt = await res.text();
      if (txt) msg = txt;
    }
    throw new ApiError(msg, res.status);
  }
  return res.json();
}

export const api = {
  overview: () => request<OverviewResponse>('/api/overview'),
  catalog: () => request<{ plugins: PluginMeta[] }>('/api/catalog'),
  getConfig: () => request<ConfigResponse>('/api/config'),
  putConfig: (payload: { raw?: string; config?: RigelConfig; reload?: boolean }) =>
    request<{ ok: boolean; reloaded: boolean; graph: DependencyGraph }>('/api/config', {
      method: 'PUT',
      body: JSON.stringify(payload),
    }),
  validateConfig: (payload: { raw?: string; config?: RigelConfig }) =>
    request<{ valid: boolean; error?: string; dependency_graph?: DependencyGraph }>(
      '/api/config/validate',
      { method: 'POST', body: JSON.stringify(payload) },
    ),
  reload: () => request<{ ok: boolean }>('/api/reload', { method: 'POST' }),
  logs: (limit = 200) => request<{ items: LogEntry[] }>(`/api/logs?limit=${limit}`),
  dnsTest: (body: { domain: string; qtype: string; entry?: string; client_ip?: string }) =>
    request<{
      ok: boolean;
      rcode: string;
      answers: { name: string; type: string; ttl: number; data: string }[];
      ips: string[];
      upstream?: string;
      route?: string;
      cache_hit: boolean;
      blocked: boolean;
      ede_codes: number[];
      latency_ms: number;
      trace: TraceEvent[];
    }>('/api/dns/test', { method: 'POST', body: JSON.stringify(body) }),
  setFailoverMode: (tag: string, mode: 'auto' | 'force_primary' | 'force_secondary') =>
    request<FailoverStatus>(`/api/plugins/${encodeURIComponent(tag)}/health`, {
      method: 'POST',
      body: JSON.stringify({ mode }),
    }),
  refreshEgress: (tag: string) =>
    request(`/api/plugins/${encodeURIComponent(tag)}/egress`, {
      method: 'POST',
      body: JSON.stringify({ action: 'refresh' }),
    }),
  setEgressOverride: (tag: string, upstream_tag: string, cidr: string) =>
    request(`/api/plugins/${encodeURIComponent(tag)}/egress`, {
      method: 'POST',
      body: JSON.stringify({ upstream_tag, cidr }),
    }),
  cacheEntries: (tag: string, limit = 100, filter = '') =>
    request<{ stats: CacheStats; entries: Record<string, unknown>[] }>(
      `/api/plugins/${encodeURIComponent(tag)}/cache?limit=${limit}&filter=${encodeURIComponent(filter)}`,
    ),
  flushCache: (tag: string, domain?: string) =>
    request<{ ok: boolean; cleared: number }>(`/api/plugins/${encodeURIComponent(tag)}/cache/flush`, {
      method: 'POST',
      body: JSON.stringify(domain ? { domain } : {}),
    }),
  records: (tag: string, limit = 200, domain = '', client = '', onlyBlocked = false) =>
    request<{ status: Record<string, unknown>; items: QueryRecord[] }>(
      `/api/plugins/${encodeURIComponent(tag)}/records?limit=${limit}&domain=${encodeURIComponent(domain)}&client=${encodeURIComponent(client)}&only_blocked=${onlyBlocked}`,
    ),
  subscriptions: (tag: string) =>
    request<{ summary: Record<string, unknown>; subscriptions: Record<string, unknown>[] }>(
      `/api/plugins/${encodeURIComponent(tag)}/subscriptions`,
    ),
  syncSubscriptions: (tag: string, url?: string) =>
    request<Record<string, unknown>>(`/api/plugins/${encodeURIComponent(tag)}/sync`, {
      method: 'POST',
      body: JSON.stringify(url ? { url } : {}),
    }),
  testRule: (tag: string, domain: string, qtype?: string) =>
    request<Record<string, unknown>>(`/api/plugins/${encodeURIComponent(tag)}/test`, {
      method: 'POST',
      body: JSON.stringify({ domain, qtype }),
    }),
  getOverrides: (tag: string) =>
    request<ClassifierOverrides>(`/api/plugins/${encodeURIComponent(tag)}/overrides`),
  putOverrides: (tag: string, ov: ClassifierOverrides) =>
    request<ClassifierOverrides>(`/api/plugins/${encodeURIComponent(tag)}/overrides`, {
      method: 'PUT',
      body: JSON.stringify(ov),
    }),
  learned: (tag: string) =>
    request<{ items: Record<string, unknown>[] }>(`/api/plugins/${encodeURIComponent(tag)}/learned`),
  clearLearned: (tag: string, domain?: string) =>
    request<{ ok: boolean; cleared: number }>(`/api/plugins/${encodeURIComponent(tag)}/learned/clear`, {
      method: 'POST',
      body: JSON.stringify(domain ? { domain } : {}),
    }),
  metricsText: async () => {
    const res = await fetch('/api/metrics', { credentials: 'include' });
    return res.text();
  },
};

export function subscribeSse<T>(
  url: string,
  eventName: string,
  onItem: (item: T) => void,
  onLagged?: (missed: number) => void,
): () => void {
  const es = new EventSource(url, { withCredentials: true });
  const handler = (ev: MessageEvent) => {
    try {
      onItem(JSON.parse(ev.data) as T);
    } catch {
      /* ignore keepalive or malformed frame */
    }
  };
  const laggedHandler = (ev: MessageEvent) => {
    if (!onLagged) return;
    try {
      const data = JSON.parse(ev.data) as { missed?: number };
      onLagged(data.missed ?? 0);
    } catch {
      onLagged(0);
    }
  };
  es.addEventListener(eventName, handler);
  es.addEventListener('lagged', laggedHandler);
  es.onmessage = handler;
  return () => {
    es.removeEventListener(eventName, handler);
    es.removeEventListener('lagged', laggedHandler);
    es.close();
  };
}
