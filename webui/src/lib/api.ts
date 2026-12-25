// Rigel 0.1.0 Control-Plane API Client & Strongly-Typed Schema Definitions

export type Protocol = 'udp' | 'tcp' | 'dot' | 'doh' | 'doh3' | 'doq';
export type AnyPolicy = 'refuse' | 'udp_tc' | 'allow';
export type DomainSetKind = 'static' | 'classifier' | 'dynamic';
export type RateLimitMode = 'ingress_qps' | 'udp_rrl';

export interface ServerConfig {
  any_policy: AnyPolicy;
  block_non_in_recursion: boolean;
  max_inflight_queries: number;
  max_outbound_inflight: number;
  bootstrap_dns: string[];
  tcp_idle_timeout_secs: number;
  max_tcp_pipeline_inflight: number;
}

export interface LogConfig {
  level: string;
}

export type ApiAuthConfig =
  | { type: 'password'; username: string; password_hash: string; session_ttl_secs?: number }
  | { type: 'basic'; username: string; password: string };

export interface ApiTokenConfig {
  id: string;
  name: string;
  token_hash: string;
  scope: string;
  created_at_unix: number;
}

export interface ApiTokenView {
  id: string;
  name: string;
  scope: string;
  created_at_unix: number;
}

export interface AuthStatusResponse {
  setup_required: boolean;
  authenticated: boolean;
  username?: string | null;
  auth_type: 'none' | 'password' | 'basic';
  version: string;
}

export interface ApiConfig {
  listen: string;
  auth?: ApiAuthConfig | null;
  tokens?: ApiTokenConfig[];
  webui_root?: string | null;
  cors_origins: string[];
}

export interface ListenerConfig {
  id: string;
  protocol: Protocol;
  listen: string;
  workflow: string;
  tls_cert?: string | null;
  tls_key?: string | null;
  url_path?: string | null;
  trusted_proxies?: string[];
  udp_workers?: number | null;
  max_conns?: number | null;
  max_conns_per_ip?: number | null;
  pad_encrypted?: boolean | null;
  tcp_idle_timeout_secs?: number | null;
  max_tcp_pipeline_inflight?: number | null;
}

export interface SubscriptionSource {
  name: string;
  url: string;
  enabled: boolean;
  format: string;
  selector?: string | null;
  update_interval_secs?: number | null;
}

export interface UpstreamServerConfig {
  id: string;
  addr: string;
  dial_addr?: string | null;
  timeout_secs: number;
  so_mark?: number | null;
  dscp?: number | null;
  proxy?: string | null;
  bind_interface?: string | null;
  bind_ip?: string | null;
  bind_ip_v6?: string | null;
  ecs?: string | null;
  ecs_v4?: string | null;
  ecs_v6?: string | null;
  ecs_probe_url?: string | null;
  ecs_probe_urls_v4?: string[];
  ecs_probe_urls_v6?: string[];
  ecs_v4_prefix?: number;
  ecs_v6_prefix?: number;
  max_inflight?: number;
  idle_timeout_secs?: number;
}

export interface UpstreamGroupConfig {
  id: string;
  name: string;
  concurrent: number;
  selection: string;
  ecs_refresh_secs: number;
  respect_client_ecs_privacy: boolean;
  servers: UpstreamServerConfig[];
}

export interface DomainSetConfig {
  id: string;
  name: string;
  kind: DomainSetKind;
  rules: string[];
  files?: string[];
  subscriptions: SubscriptionSource[];
  update_interval_secs: number;
  max_file_mb?: number;
  cache_dir?: string | null;
  default_group?: string;
  overrides_file?: string | null;
  ttl_secs?: number;
  max_entries?: number;
  persist_enabled?: boolean;
}

export interface IpSetConfig {
  id: string;
  name: string;
  cidrs: string[];
  asns: number[];
  asn_entries: string[];
  files?: string[];
  subscriptions: SubscriptionSource[];
  update_interval_secs: number;
  max_file_mb?: number;
  cache_dir?: string | null;
}

export interface AdBlockConfig {
  id: string;
  name: string;
  rules: string[];
  files?: string[];
  subscriptions: SubscriptionSource[];
  update_interval_secs: number;
  max_file_mb?: number;
  cache_dir?: string | null;
  enable_cname_cloaking: boolean;
}

export interface LocalRrConfig {
  domain: string;
  type: string;
  value: string;
  ttl?: number | null;
}

export interface LocalDnsConfig {
  id: string;
  name: string;
  domain_suffix: string;
  records: LocalRrConfig[];
  hosts_files: string[];
  dhcp_leases_files: string[];
  static_devices: Record<string, string>;
  enable_arp_ndp: boolean;
  enable_mdns: boolean;
  enable_llmnr: boolean;
  auto_track_clients?: boolean;
  ptr_resolvers?: string[];
  ttl: number;
  block_private_ptr: boolean;
  block_unqualified: boolean;
}

export interface CacheConfig {
  id: string;
  name: string;
  max_memory_mb: number;
  max_entries: number;
  min_ttl_secs: number;
  max_ttl_secs: number;
  nodata_fallback_ttl_secs: number;
  failure_ttl_secs: number;
  prefetch_enabled: boolean;
  prefetch_min_hits: number;
  stale_ttl_secs?: number;
  dump_file?: string | null;
  dump_interval_secs?: number;
}

export interface OptimizerConfig {
  id: string;
  name: string;
  enable_ip_selection: boolean;
  selection_mode: string;
  probe_mode: string;
  probe_ports: number[];
  probe_timeout_ms: number;
  budget_ms: number;
  max_results: number;
  dualstack_mode: string;
  latency_threshold_ms: number;
  dnssec_policy: string;
  allow_private_targets: boolean;
  cache_size?: number;
  cache_ttl_secs?: number;
  fail_ttl_secs?: number;
  negative_cache_ttl_secs?: number;
  max_concurrent_probes?: number;
}

export interface RateLimitConfig {
  id: string;
  name: string;
  mode: RateLimitMode;
  qps: number;
  burst: number;
  responses_per_second: number;
  nxdomains_per_second?: number | null;
  errors_per_second?: number | null;
  nodata_per_second?: number | null;
  window_secs: number;
  v4_prefix: number;
  v6_prefix: number;
  slip: number;
  max_buckets: number;
  allowlist: string[];
}

export interface RemoteLogTargetConfig {
  id: string;
  name: string;
  enabled: boolean;
  kind:
    | 'syslog_udp'
    | 'syslog_tcp'
    | 'syslog_tls'
    | 'http_json'
    | 'victorialogs'
    | 'jsonl_file'
    | string;
  endpoint: string;
  format: 'rfc5424' | 'rfc3164' | 'json' | string;
  facility: number;
  app_name: string;
  octet_counting: boolean;
  token?: string | null;
  headers?: Record<string, string>;
  batch_size?: number;
  flush_ms?: number;
  compression?: string;
  site?: string | null;
  node_id?: string | null;
  spool_path?: string | null;
}

export interface RemoteLogReaderConfig {
  kind: string;
  endpoint: string;
  token?: string | null;
  headers?: Record<string, string>;
  site?: string | null;
  node_id?: string | null;
}

export interface LogStoreConfig {
  id: string;
  name: string;
  storage: string;
  local_mode?: string;
  ring_size: number;
  sqlite_path?: string | null;
  retention_days: number;
  restore_stats_on_start: boolean;
  trace_persist_mode?: 'errors_or_slow' | 'all' | 'none' | string;
  slow_query_ms?: number;
  remote_reader?: RemoteLogReaderConfig | null;
  remote_targets?: RemoteLogTargetConfig[];
  remote_url?: string | null;
  remote_token?: string | null;
  remote_batch_size?: number;
  remote_flush_ms?: number;
  remote_max_retries?: number;
  enable_trace: boolean;
}

export interface EgressProbeConfig {
  id: string;
  name: string;
  enabled: boolean;
  dscp?: number | null;
  so_mark?: number | null;
  bind_interface?: string | null;
  bind_ip?: string | null;
  bind_ip_v6?: string | null;
  probe_urls_v4: string[];
  probe_urls_v6: string[];
  fallback_v4?: string | null;
  fallback_v6?: string | null;
  v4_prefix: number;
  v6_prefix: number;
  refresh_secs: number;
}

export interface EgressProbeStatus {
  id: string;
  name: string;
  enabled: boolean;
  dscp?: number | null;
  so_mark?: number | null;
  bind_interface?: string | null;
  active_v4?: string | null;
  active_v4_prefix?: number | null;
  active_v6?: string | null;
  active_v6_prefix?: number | null;
  source: string;
  updated_at_unix: number;
  revision: number;
  last_error_v4?: string | null;
  last_error_v6?: string | null;
}

export interface ResourcesConfig {
  upstreams: UpstreamGroupConfig[];
  egress_probes?: EgressProbeConfig[];
  domain_sets: DomainSetConfig[];
  ip_sets: IpSetConfig[];
  adblocks: AdBlockConfig[];
  local_dns: LocalDnsConfig[];
  caches: CacheConfig[];
  optimizers: OptimizerConfig[];
  rate_limits: RateLimitConfig[];
  log_stores: LogStoreConfig[];
}

export type ConditionExpr =
  | { logic: 'all'; items: ConditionExpr[] }
  | { logic: 'any'; items: ConditionExpr[] }
  | { logic: 'not'; item: ConditionExpr }
  | { logic: 'rule'; field: string; op: string; value?: unknown; extra?: string | null };

export interface SwitchCase {
  id: string;
  label: string;
  condition: ConditionExpr;
}

export interface WeightedUpstreamRef {
  upstream_id: string;
  weight: number;
}

export interface QueryHealthConfig {
  enabled: boolean;
  failure_threshold: number;
  recovery_successes: number;
  probe_interval_secs: number;
  max_backoff_secs?: number;
  probe_domain: string;
  probe_qtype?: string;
  timeout_ms?: number;
}

export interface EcsTransformConfig {
  mode: string;
  preset?: string | null;
  probe_id?: string | null;
  v4_mask: number;
  v6_mask: number;
  respect_privacy_zero: boolean;
  allow_private_client: boolean;
}

export interface FilterRdataTransformConfig {
  ip_set_ids: string[];
  cidrs: string[];
  classes: string[];
  force_signed: boolean;
}

export type NodeConfig =
  | { type: 'entry'; log_store_id?: string | null }
  | { type: 'rate_limit'; rate_limit_id: string }
  | { type: 'switch'; cases: SwitchCase[] }
  | { type: 'cache'; cache_id: string }
  | {
      type: 'query';
      upstreams: WeightedUpstreamRef[];
      backup_upstreams?: WeightedUpstreamRef[];
      skip_cache_on_failover?: boolean;
      strategy: string;
      hedge_delay_ms?: number;
      egress_probe_ids?: string[];
      apply_probe_egress_binding?: boolean;
      aggregate_mode?: 'sync' | 'background' | string;
      aggregate_window_ms?: number;
      max_merge_ips?: number;
      health?: QueryHealthConfig;
      route_label?: string | null;
    }
  | { type: 'optimize'; optimizer_id: string }
  | {
      type: 'transform';
      redirect?: Record<string, string>;
      redirect_files?: string[];
      ecs?: EcsTransformConfig | null;
      strip_edns_codes?: number[];
      max_udp_payload?: number | null;
      drop_resp?: boolean;
      flatten_cname?: boolean;
      filter_rdata?: FilterRdataTransformConfig | null;
      strip_svcb_params?: string[];
      ttl_min?: number | null;
      ttl_max?: number | null;
      ede_code?: string | null;
      ede_text?: string | null;
      skip_parent_cache?: boolean;
      bypass_cache?: boolean;
      learn_domain_set_id?: string | null;
      learn_domain_set_ids?: string[];
      learn_reason?: string | null;
      add_marks?: number[];
      route_label?: string | null;
      call_subflow_id?: string | null;
    }
  | {
      type: 'respond';
      mode: string;
      local_dns_id?: string | null;
      adblock_id?: string | null;
      auth_zone_ids?: string[];
      authoritative_only?: boolean;
      view_ip_sets?: Record<string, string>;
      rcode?: string | null;
      ede_code?: string | null;
      ede_text?: string | null;
      soa_ttl?: number | null;
      mark_blocked?: boolean | null;
      black_hole_ips?: string[];
      static_records?: LocalRrConfig[];
      ttl?: number;
    };

export interface WorkflowNode {
  id: string;
  label: string;
  position: { x: number; y: number };
  config: NodeConfig;
}

export interface WorkflowEdge {
  id: string;
  from_node: string;
  from_port: string;
  to_node: string;
}

export interface WorkflowConfig {
  id: string;
  name: string;
  is_subflow: boolean;
  nodes: WorkflowNode[];
  edges: WorkflowEdge[];
}

export interface RigelConfig {
  version: string;
  log: LogConfig;
  server: ServerConfig;
  api?: ApiConfig | null;
  listeners: ListenerConfig[];
  resources: ResourcesConfig;
  workflows: WorkflowConfig[];
}

export interface TraceHop {
  workflow: string;
  node_id: string;
  node_type: string;
  out_port?: string | null;
  detail?: string | null;
  elapsed_us: number;
}

export interface WorkflowReport {
  id: string;
  name: string;
  is_subflow: boolean;
  entry_node_id: string;
  topological_order: string[];
  node_count: number;
  edge_count: number;
}

export interface ValidationReport {
  workflows: WorkflowReport[];
  warnings: string[];
}

export interface ConfigResponse {
  path: string;
  version: string;
  raw: string;
  config: RigelConfig;
  validation: ValidationReport;
}

export interface NodeTypeSchema {
  id: string;
  label: string;
  group: string;
  description: string;
  default_ports: [string, string][];
}

export interface ConditionFieldSchema {
  id: string;
  label: string;
  group: string;
  value_kind: string;
  operators: string[];
}

export interface SchemaCatalog {
  version: string;
  nodes: NodeTypeSchema[];
  condition_fields: ConditionFieldSchema[];
  operators: [string, string][];
}

export interface ListenerSnapshot {
  id: string;
  protocol: Protocol;
  listen: string;
  workflow: string;
  active_conns: number;
  active: boolean;
}

export interface TopItem {
  key: string;
  count: number;
  label?: string | null;
}

export interface TimeSeriesPoint {
  bucket_unix: number;
  total: number;
  cache_hits: number;
  blocked: number;
  errors: number;
  avg_latency_ms: number;
}

export interface TimeSeriesSnapshot {
  minutely_60m: TimeSeriesPoint[];
  hourly_24h: TimeSeriesPoint[];
}

export interface ServerStatsSnapshot {
  total_queries: number;
  inflight: number;
  cache_hits: number;
  blocked_total: number;
  error_total: number;
  avg_latency_ms: number;
  protocol_counts: Record<string, number>;
  qtype_counts: Record<string, number>;
  rcode_counts: Record<string, number>;
  top_domains: TopItem[];
  top_clients: TopItem[];
  timeseries?: TimeSeriesSnapshot;
}

export interface FailoverStatus {
  key: string;
  workflow_id: string;
  node_id: string;
  label: string;
  mode: string;
  degraded: boolean;
  consecutive_failures: number;
  consecutive_successes: number;
  last_probe_unix: number;
  last_error?: string | null;
}

export interface UpstreamServerMetrics {
  id: string;
  addr: string;
  proxy?: string | null;
  bind_interface?: string | null;
  queries: number;
  errors?: number;
  inflight?: number;
  ewma_rtt_ms?: number;
  avg_latency_ms?: number;
  in_backoff?: boolean;
}

export interface DynamicEcsState {
  server_id: string;
  static_ecs?: string | null;
  static_ecs_v4?: string | null;
  static_ecs_v6?: string | null;
  probe_url?: string | null;
  probe_urls_v4?: string[];
  probe_urls_v6?: string[];
  active_ip?: string | null;
  active_prefix?: number | null;
  active_v4?: string | null;
  active_v4_prefix?: number | null;
  active_v6?: string | null;
  active_v6_prefix?: number | null;
  source: string;
  updated_at_unix: number;
  revision: number;
  last_error?: string | null;
  last_error_v4?: string | null;
  last_error_v6?: string | null;
}

export interface AuthZoneRow {
  id: string;
  origin: string;
  kind: 'primary' | 'secondary' | string;
  soa_mname: string;
  soa_rname: string;
  serial: number;
  serial_policy: 'yyyymmddnn' | 'unix' | 'increment' | string;
  refresh: number;
  retry: number;
  expire: number;
  minimum: number;
  primary_addrs: string[];
  allow_transfer: string[];
  also_notify: string[];
  allow_update: string[];
  tsig_key_name?: string | null;
  enabled: boolean;
  updated_at_ms?: number;
}

export interface AuthRrRow {
  id?: number;
  zone_id: string;
  name: string;
  rtype: string;
  ttl: number;
  rdata: string;
  view: string;
  weight: number;
  enabled: boolean;
  comment: string;
  updated_at_ms?: number;
}

export interface AuthZoneBundle {
  zone: AuthZoneRow;
  records: AuthRrRow[];
}

export interface AuthZoneRevisionRow {
  id: number;
  zone_id: string;
  serial: number;
  source: string;
  actor: string;
  created_at_ms: number;
  snapshot_json: string;
}

export interface AuthTsigKeyRow {
  name: string;
  algorithm: string;
  secret_b64: string;
  scope: string;
  updated_at_ms?: number;
}

export interface UpstreamGroupStatus {
  id: string;
  name?: string;
  selection?: string;
  concurrent: number;
  upstreams: UpstreamServerMetrics[];
  egress?: { id?: string; egress_epoch?: number; items?: DynamicEcsState[] } | DynamicEcsState[];
}

export interface SubscriptionStatus {
  name: string;
  url: string;
  enabled: boolean;
  format: string;
  selector?: string | null;
  rule_count: number;
  last_sync_unix: number;
  last_error?: string | null;
}

export interface OverviewResources {
  upstreams: UpstreamGroupStatus[];
  egress_probes?: EgressProbeStatus[];
  caches: Record<string, unknown>[];
  optimizers: Record<string, unknown>[];
  adblocks: Record<string, unknown>[];
  domain_sets: Record<string, unknown>[];
  ip_sets: Record<string, unknown>[];
  local_dns: Record<string, unknown>[];
  rate_limits: Record<string, unknown>[];
  log_stores: Record<string, unknown>[];
  failovers: FailoverStatus[];
  auth_zones?: {
    zone_count: number;
    tsig_key_count: number;
    zones: {
      id: string;
      origin: string;
      kind: string;
      serial: number;
      enabled: boolean;
      record_count: number;
    }[];
  };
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
  stats: ServerStatsSnapshot;
  listeners: ListenerSnapshot[];
  resources: OverviewResources;
}

export interface QueryRecord {
  id: number;
  timestamp: string;
  client_ip: string;
  device_name?: string | null;
  protocol: string;
  listener_id: string;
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
  trace: TraceHop[];
}

export interface RecordQueryPage {
  source: string;
  items: QueryRecord[];
  next_cursor_id?: number | null;
  total_hint?: number | null;
}

export interface RuntimeLogEntry {
  timestamp: string;
  level: string;
  target: string;
  message: string;
}

export interface DeviceProfile {
  ip: string;
  hostname: string;
  mac?: string | null;
  source: string;
  last_seen_unix?: number;
  updated_at_unix?: number;
}

export interface DnsTestResponse {
  ok: boolean;
  workflow: string;
  dropped: boolean;
  rcode: string;
  aa?: boolean;
  ra?: boolean;
  answers: { name: string; type: string; ttl: number; data: string }[];
  ips: string[];
  upstream?: string | null;
  route?: string | null;
  cache_hit: boolean;
  blocked: boolean;
  device_name?: string | null;
  ede_codes: number[];
  latency_ms: number;
  trace: TraceHop[];
}

export interface CacheEntryView {
  key: string;
  qname: string;
  qtype: string;
  rcode: string;
  remaining_ttl_secs: number;
  hits: number;
  negative: boolean;
  size_bytes: number;
}

export interface IpProbeView {
  ip: string;
  rtt_ms?: number | null;
  reachable: boolean;
  method: string;
  age_secs: number;
}

export interface ClassifierOverrides {
  force_cn: string[];
  force_foreign: string[];
}

export interface LearnedDomainEntry {
  domain: string;
  reason: string;
  expires_in_secs: number;
}

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

async function requestJson<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, {
    credentials: 'same-origin',
    headers: {
      'Content-Type': 'application/json',
      ...(init?.headers ?? {}),
    },
    ...init,
  });
  if (!res.ok) {
    let msg = `${res.status} ${res.statusText}`;
    try {
      const data = await res.json();
      if (data && typeof data.error === 'string') msg = data.error;
    } catch {
      const txt = await res.text().catch(() => '');
      if (txt) msg = txt;
    }
    throw new ApiError(res.status, msg);
  }
  return res.json() as Promise<T>;
}

export const api = {
  authStatus: () => requestJson<AuthStatusResponse>('/api/auth/status'),
  authSetup: (username: string, password: string) =>
    requestJson<{ ok: boolean; username: string }>('/api/auth/setup', {
      method: 'POST',
      body: JSON.stringify({ username, password }),
    }),
  authLogin: (username: string, password: string) =>
    requestJson<{ ok: boolean; username: string }>('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify({ username, password }),
    }),
  authLogout: () => requestJson<{ ok: boolean }>('/api/auth/logout', { method: 'POST' }),
  authChangePassword: (body: {
    current_password: string;
    new_username?: string;
    new_password: string;
  }) =>
    requestJson<{ ok: boolean; username: string }>('/api/auth/password', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  authListTokens: () => requestJson<{ items: ApiTokenView[] }>('/api/auth/tokens'),
  authCreateToken: (name: string, scope: 'metrics_readonly' | 'admin') =>
    requestJson<ApiTokenView & { ok: boolean; token: string }>('/api/auth/tokens', {
      method: 'POST',
      body: JSON.stringify({ name, scope }),
    }),
  authDeleteToken: (id: string) =>
    requestJson<{ ok: boolean }>(`/api/auth/tokens/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),
  overview: () => requestJson<OverviewResponse>('/api/overview'),
  timeseries: (range: '1h' | '24h' | '7d' | '30d') =>
    requestJson<{ range: string; points: TimeSeriesPoint[] }>(
      `/api/stats/timeseries?range=${encodeURIComponent(range)}`,
    ),
  summary: () => requestJson<Record<string, unknown>>('/api/summary'),
  schema: () => requestJson<SchemaCatalog>('/api/schema'),
  getConfig: () => requestJson<ConfigResponse>('/api/config'),
  putConfig: (payload: { raw?: string; config?: RigelConfig; reload?: boolean }) =>
    requestJson<{ ok: boolean; reloaded: boolean; validation?: ValidationReport }>('/api/config', {
      method: 'PUT',
      body: JSON.stringify(payload),
    }),
  validateConfig: (payload: { raw?: string; config?: RigelConfig }) =>
    requestJson<{ valid: boolean; validation?: ValidationReport; error?: string }>(
      '/api/config/validate',
      { method: 'POST', body: JSON.stringify(payload) },
    ),
  reload: () => requestJson<{ ok: boolean }>('/api/reload', { method: 'POST' }),
  metrics: async (): Promise<string> => {
    const res = await fetch('/api/metrics', { credentials: 'same-origin' });
    if (!res.ok) throw new ApiError(res.status, `HTTP ${res.status}`);
    return res.text();
  },
  dnsTest: (body: {
    domain: string;
    qtype: string;
    workflow?: string;
    client_ip?: string;
    protocol?: string;
  }) => requestJson<DnsTestResponse>('/api/dns/test', { method: 'POST', body: JSON.stringify(body) }),
  getRuntimeLogs: (limit = 200) =>
    requestJson<{ items: RuntimeLogEntry[] }>(`/api/logs?limit=${limit}`),
  setFailoverMode: (wf: string, node: string, mode: string) =>
    requestJson<{ ok: boolean; status: FailoverStatus }>(
      `/api/workflows/${encodeURIComponent(wf)}/nodes/${encodeURIComponent(node)}/failover`,
      { method: 'POST', body: JSON.stringify({ mode }) },
    ),
  refreshUpstreamEgress: (id: string) =>
    requestJson<{ ok: boolean; egress: { items?: DynamicEcsState[] } | DynamicEcsState[] }>(
      `/api/resources/upstreams/${encodeURIComponent(id)}/egress`,
      { method: 'POST', body: JSON.stringify({ action: 'refresh' }) },
    ),
  overrideUpstreamEgress: (
    id: string,
    server_id: string,
    payload: { ip?: string; ipv4?: string; ipv6?: string },
  ) =>
    requestJson<{ ok: boolean; state: DynamicEcsState }>(
      `/api/resources/upstreams/${encodeURIComponent(id)}/egress`,
      { method: 'POST', body: JSON.stringify({ server_id, ...payload }) },
    ),
  refreshEgressProbe: (id: string) =>
    requestJson<{ ok: boolean; status: EgressProbeStatus }>(
      `/api/resources/egress-probes/${encodeURIComponent(id)}/refresh`,
      { method: 'POST' },
    ),
  overrideEgressProbe: (id: string, payload: { ipv4?: string; ipv6?: string }) =>
    requestJson<{ ok: boolean; status: EgressProbeStatus }>(
      `/api/resources/egress-probes/${encodeURIComponent(id)}/override`,
      { method: 'POST', body: JSON.stringify(payload) },
    ),
  syncRuleset: (kind: 'domain_set' | 'ip_set' | 'adblock', id: string, url?: string) =>
    requestJson<{ ok: boolean; result: unknown }>(
      `/api/resources/rulesets/${kind}/${encodeURIComponent(id)}/sync`,
      { method: 'POST', body: JSON.stringify(url ? { url } : {}) },
    ),
  testRuleset: (
    kind: 'domain_set' | 'ip_set' | 'adblock',
    id: string,
    payload: { domain?: string; ip?: string; qtype?: string },
  ) =>
    requestJson<Record<string, unknown>>(
      `/api/resources/rulesets/${kind}/${encodeURIComponent(id)}/test`,
      { method: 'POST', body: JSON.stringify(payload) },
    ),
  getOverrides: (id: string) =>
    requestJson<ClassifierOverrides>(
      `/api/resources/domain-sets/${encodeURIComponent(id)}/overrides`,
    ),
  putOverrides: (id: string, ov: ClassifierOverrides) =>
    requestJson<ClassifierOverrides>(
      `/api/resources/domain-sets/${encodeURIComponent(id)}/overrides`,
      { method: 'PUT', body: JSON.stringify(ov) },
    ),
  getLearned: (id: string) =>
    requestJson<{ items: LearnedDomainEntry[] }>(
      `/api/resources/domain-sets/${encodeURIComponent(id)}/learned`,
    ),
  getDomainSetHistory: (id: string, domain?: string, limit = 100) => {
    const p = new URLSearchParams({ limit: String(limit) });
    if (domain?.trim()) p.set('domain', domain.trim());
    return requestJson<{
      items: Array<{
        id: number;
        set_id: string;
        domain: string;
        route_state: string;
        reason: string;
        valid_from_ms: number;
        valid_to_ms?: number | null;
        expire_at_ms: number;
        last_seen_ms: number;
        hits: number;
      }>;
    }>(`/api/resources/domain-sets/${encodeURIComponent(id)}/history?${p.toString()}`);
  },
  clearLearned: (id: string, domain?: string) =>
    requestJson<{ ok: boolean; cleared: number }>(
      `/api/resources/domain-sets/${encodeURIComponent(id)}/learned/clear`,
      { method: 'POST', body: JSON.stringify(domain ? { domain } : {}) },
    ),
  pauseAdblock: (id: string, duration_secs: number) =>
    requestJson<{ ok: boolean; paused_remaining_secs: number }>(
      `/api/resources/adblocks/${encodeURIComponent(id)}/pause`,
      { method: 'POST', body: JSON.stringify({ duration_secs }) },
    ),
  getLocalDevices: (id: string) =>
    requestJson<{ id: string; items: DeviceProfile[] }>(
      `/api/resources/local-dns/${encodeURIComponent(id)}/devices`,
    ),
  getCacheEntries: (id: string, limit = 100, filter?: string) => {
    const p = new URLSearchParams({ limit: String(limit) });
    if (filter?.trim()) p.set('filter', filter.trim());
    return requestJson<{ stats: Record<string, unknown>; items: CacheEntryView[] }>(
      `/api/resources/caches/${encodeURIComponent(id)}/entries?${p.toString()}`,
    );
  },
  flushCache: (id: string, domain?: string) =>
    requestJson<{ ok: boolean; removed: number }>(
      `/api/resources/caches/${encodeURIComponent(id)}/flush`,
      { method: 'POST', body: JSON.stringify(domain ? { domain } : {}) },
    ),
  getOptimizerProbes: (id: string, limit = 100) =>
    requestJson<{ stats: Record<string, unknown>; items: IpProbeView[] }>(
      `/api/resources/optimizers/${encodeURIComponent(id)}/probes?limit=${limit}`,
    ),
  flushOptimizer: (id: string) =>
    requestJson<{ ok: boolean; removed: number }>(
      `/api/resources/optimizers/${encodeURIComponent(id)}/flush`,
      { method: 'POST' },
    ),
  queryLogRecords: (
    id: string,
    params: {
      source?: 'memory' | 'sqlite';
      limit?: number;
      cursor_id?: number;
      since?: string;
      until?: string;
      domain?: string;
      client?: string;
      qtype?: string;
      rcode?: string;
      only_blocked?: boolean;
    },
  ) => {
    const q = new URLSearchParams();
    if (params.source) q.set('source', params.source);
    if (params.limit) q.set('limit', String(params.limit));
    if (params.cursor_id != null) q.set('cursor_id', String(params.cursor_id));
    if (params.since) q.set('since', params.since);
    if (params.until) q.set('until', params.until);
    if (params.domain) q.set('domain', params.domain);
    if (params.client) q.set('client', params.client);
    if (params.qtype) q.set('qtype', params.qtype);
    if (params.rcode) q.set('rcode', params.rcode);
    if (params.only_blocked) q.set('only_blocked', 'true');
    return requestJson<RecordQueryPage>(
      `/api/resources/log-stores/${encodeURIComponent(id)}/records?${q.toString()}`,
    );
  },
  listAuthZones: () =>
    requestJson<{ storage_ready: boolean; items: AuthZoneBundle[] }>('/api/auth-zones'),
  upsertAuthZone: (zone: AuthZoneRow) =>
    requestJson<{ ok: boolean; zone: AuthZoneRow }>('/api/auth-zones', {
      method: 'POST',
      body: JSON.stringify(zone),
    }),
  deleteAuthZone: (id: string) =>
    requestJson<{ ok: boolean; deleted: boolean }>(`/api/auth-zones/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),
  replaceAuthRecords: (id: string, records: AuthRrRow[]) =>
    requestJson<{ ok: boolean; serial: number; count: number }>(
      `/api/auth-zones/${encodeURIComponent(id)}/records`,
      { method: 'PUT', body: JSON.stringify({ records }) },
    ),
  importAuthZone: (id: string, zone_text: string) =>
    requestJson<{ ok: boolean; serial: number; imported: number }>(
      `/api/auth-zones/${encodeURIComponent(id)}/import`,
      { method: 'POST', body: JSON.stringify({ zone_text }) },
    ),
  exportAuthZone: async (id: string): Promise<string> => {
    const res = await fetch(`/api/auth-zones/${encodeURIComponent(id)}/export`, {
      credentials: 'same-origin',
    });
    if (!res.ok) throw new ApiError(res.status, `HTTP ${res.status}`);
    return res.text();
  },
  listAuthRevisions: (id: string, limit = 50) =>
    requestJson<{ items: AuthZoneRevisionRow[] }>(
      `/api/auth-zones/${encodeURIComponent(id)}/revisions?limit=${limit}`,
    ),
  rollbackAuthZone: (id: string, serial: number) =>
    requestJson<{ ok: boolean; serial: number }>(
      `/api/auth-zones/${encodeURIComponent(id)}/rollback`,
      { method: 'POST', body: JSON.stringify({ serial }) },
    ),
  notifyAuthZone: (id: string) =>
    requestJson<{ ok: boolean; notified: number }>(
      `/api/auth-zones/${encodeURIComponent(id)}/notify`,
      { method: 'POST' },
    ),
  refreshAuthZone: (id: string) =>
    requestJson<{ ok: boolean; serial: number; records: number }>(
      `/api/auth-zones/${encodeURIComponent(id)}/refresh`,
      { method: 'POST' },
    ),
  listTsigKeys: () => requestJson<{ items: AuthTsigKeyRow[] }>('/api/auth-tsig-keys'),
  upsertTsigKey: (key: AuthTsigKeyRow) =>
    requestJson<{ ok: boolean; key: AuthTsigKeyRow }>('/api/auth-tsig-keys', {
      method: 'POST',
      body: JSON.stringify(key),
    }),
  deleteTsigKey: (name: string) =>
    requestJson<{ ok: boolean; deleted: boolean }>(
      `/api/auth-tsig-keys/${encodeURIComponent(name)}`,
      { method: 'DELETE' },
    ),
};
