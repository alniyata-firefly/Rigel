import { useEffect, useState } from 'react';
import {
  Button,
  Drawer,
  Dropdown,
  Input,
  InputNumber,
  Modal,
  Select,
  Space,
  Switch,
  Table,
  Tabs,
  Tag,
  message,
} from 'antd';
import {
  Database,
  Gauge,
  PauseCircle,
  PlayCircle,
  Plus,
  Radio,
  RefreshCw,
  Search,
  Server,
  Shield,
  Trash2,
} from 'lucide-react';
import { api } from '../lib/api';
import type {
  AdBlockConfig,
  CacheConfig,
  CacheEntryView,
  DomainSetConfig,
  EgressProbeConfig,
  EgressProbeStatus,
  IpProbeView,
  IpSetConfig,
  OptimizerConfig,
  OverviewResponse,
  RateLimitConfig,
  RigelConfig,
  SubscriptionSource,
  SubscriptionStatus,
  UpstreamGroupConfig,
  UpstreamGroupStatus,
} from '../lib/api';
import { formatBytes, formatCount, formatDuration, formatLatency, formatUnix } from '../lib/units';

interface Props {
  config: RigelConfig | null;
  overview: OverviewResponse | null;
  onSaveConfig: (next: RigelConfig, reload?: boolean) => Promise<boolean>;
  onRefresh: () => Promise<void>;
}

const SUB_FORMAT_OPTIONS = [
  { value: 'auto', label: '自动识别' },
  { value: 'text', label: '纯文本列表' },
  { value: 'json', label: 'JSON 规则' },
  { value: 'geosite', label: 'v2ray Geosite (.dat)' },
  { value: 'geoip', label: 'v2ray GeoIP (.dat)' },
  { value: 'mmdb', label: 'MaxMind (.mmdb)' },
  { value: 'srs', label: 'Sing-box (.srs)' },
  { value: 'mrs', label: 'Mihomo (.mrs)' },
  { value: 'yaml', label: 'Clash YAML (.yaml)' },
  { value: 'china_operator_ip', label: '国内运营商 CIDR' },
];

const SELECTION_LABELS: Record<string, string> = {
  prefer_positive: '优先有效响应',
  fastest: '最快响应',
  balanced: 'EWMA 负载均衡',
  consensus: '一致性校验',
};

const PROBE_MODE_LABELS: Record<string, string> = {
  tcp: 'TCP 探测',
  icmp: 'ICMP 探测',
  tcp_then_icmp: 'TCP 优先 + ICMP',
  hybrid: 'TCP/ICMP 混合探测',
};

const DUALSTACK_LABELS: Record<string, string> = {
  dual: '双栈透传',
  latency_select: '延迟择优双栈',
  prefer_ipv4: '优先 IPv4',
  prefer_ipv6: '优先 IPv6',
  block_aaaa: '屏蔽 IPv6 (AAAA)',
};

function cloneCfg(cfg: RigelConfig): RigelConfig {
  return structuredClone(cfg);
}

function rrlSlipLabel(slip: number): string {
  if (slip === 0) return '超限全部丢弃';
  if (slip === 1) return '超限全部返回 TC=1';
  return `每 ${slip} 次返回 1 次 TC=1`;
}

export default function ResourcesPage({ config, overview, onSaveConfig, onRefresh }: Props) {
  const [tab, setTab] = useState('upstreams');

  const [upModal, setUpModal] = useState<{ open: boolean; editing: UpstreamGroupConfig | null }>({
    open: false,
    editing: null,
  });
  const [probeModal, setProbeModal] = useState<{
    open: boolean;
    editing: EgressProbeConfig | null;
  }>({ open: false, editing: null });
  const [dsModal, setDsModal] = useState<{ open: boolean; editing: DomainSetConfig | null }>({
    open: false,
    editing: null,
  });
  const [adModal, setAdModal] = useState<{ open: boolean; editing: AdBlockConfig | null }>({
    open: false,
    editing: null,
  });
  const [ipModal, setIpModal] = useState<{ open: boolean; editing: IpSetConfig | null }>({
    open: false,
    editing: null,
  });
  const [syncingKey, setSyncingKey] = useState<string | null>(null);
  const [testInput, setTestInput] = useState('');
  const [testResult, setTestResult] = useState<string | null>(null);

  const [historyDrawer, setHistoryDrawer] = useState<{
    open: boolean;
    id: string;
    title: string;
    filter: string;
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
  }>({ open: false, id: '', title: '', filter: '', items: [] });

  const [cacheModal, setCacheModal] = useState<{ open: boolean; editing: CacheConfig | null }>({
    open: false,
    editing: null,
  });
  const [cacheDrawer, setCacheDrawer] = useState<{
    open: boolean;
    id: string;
    title: string;
    filter: string;
    items: CacheEntryView[];
  }>({ open: false, id: '', title: '', filter: '', items: [] });

  const [optModal, setOptModal] = useState<{ open: boolean; editing: OptimizerConfig | null }>({
    open: false,
    editing: null,
  });
  const [optDrawer, setOptDrawer] = useState<{
    open: boolean;
    id: string;
    title: string;
    items: IpProbeView[];
  }>({ open: false, id: '', title: '', items: [] });

  const [rlModal, setRlModal] = useState<{ open: boolean; editing: RateLimitConfig | null }>({
    open: false,
    editing: null,
  });

  useEffect(() => {
    setTestResult(null);
  }, [tab]);

  if (!config) return <div className="section-card">加载资源配置中...</div>;

  const saveResources = async (mutate: (res: RigelConfig['resources']) => void) => {
    const next = cloneCfg(config);
    mutate(next.resources);
    return onSaveConfig(next, true);
  };

  const upStatusMap = new Map<string, UpstreamGroupStatus>();
  for (const g of overview?.resources.upstreams ?? []) upStatusMap.set(g.id, g);
  const probeStatusMap = new Map<string, EgressProbeStatus>();
  for (const p of overview?.resources.egress_probes ?? []) probeStatusMap.set(p.id, p);
  const egressProbes = config.resources.egress_probes ?? [];

  const openNewUpstream = () =>
    setUpModal({
      open: true,
      editing: {
        id: `up_${Date.now().toString(36)}`,
        name: '新上游服务器组',
        concurrent: 2,
        selection: 'prefer_positive',
        ecs_refresh_secs: 1800,
        respect_client_ecs_privacy: true,
        servers: [
          {
            id: `srv_${Date.now().toString(36).slice(-4)}`,
            addr: 'udp://223.5.5.5:53',
            timeout_secs: 3,
            max_inflight: 512,
            idle_timeout_secs: 30,
          },
        ],
      },
    });

  const saveUpstream = async () => {
    const ed = upModal.editing;
    if (!ed || !ed.name.trim()) {
      message.error('请填写上游服务器组名称');
      return;
    }
    const ok = await saveResources((r) => {
      const idx = r.upstreams.findIndex((u) => u.id === ed.id);
      if (idx >= 0) r.upstreams[idx] = ed;
      else r.upstreams.push(ed);
    });
    if (ok) setUpModal({ open: false, editing: null });
  };

  const openCacheEntries = async (id: string, title: string, filter = '') => {
    try {
      const res = await api.getCacheEntries(id, 150, filter);
      setCacheDrawer({ open: true, id, title, filter, items: res.items });
    } catch (err) {
      message.error(err instanceof Error ? err.message : '读取缓存条目失败');
    }
  };

  const confirmFlushCache = (id: string, title: string, domain?: string) => {
    Modal.confirm({
      title: domain ? `清除域名缓存（${domain}）` : `清空缓存（${title}）`,
      content: domain
        ? `确认清除「${title}」中域名 ${domain} 的缓存记录？`
        : `确认清空「${title}」中的全部缓存记录？该操作不可撤销。`,
      okText: '确认清空',
      cancelText: '取消',
      okButtonProps: { danger: true },
      onOk: async () => {
        const res = await api.flushCache(id, domain);
        message.success(`已清除 ${res.removed} 条缓存记录`);
        await onRefresh();
        if (cacheDrawer.open && cacheDrawer.id === id) {
          await openCacheEntries(id, title, cacheDrawer.filter);
        }
      },
    });
  };

  const renderSubEditor = (
    subs: SubscriptionSource[],
    onChange: (next: SubscriptionSource[]) => void,
  ) => (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
        <span style={{ fontSize: 12.5, fontWeight: 550 }}>远程订阅源</span>
        <Button
          size="small"
          className="rigel-btn"
          icon={<Plus size={12} strokeWidth={1.75} />}
          onClick={() =>
            onChange([
              ...subs,
              {
                name: '新订阅',
                url: '',
                enabled: true,
                format: 'auto',
                selector: null,
                update_interval_secs: 86400,
              },
            ])
          }
        >
          新增订阅
        </Button>
      </div>
      {subs.map((s, idx) => (
        <div
          key={idx}
          style={{
            padding: 10,
            borderRadius: 10,
            border: '1px solid var(--card-border)',
            background: 'var(--surface-subtle)',
            display: 'flex',
            flexDirection: 'column',
            gap: 6,
          }}
        >
          <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
            <Switch
              size="small"
              checked={s.enabled}
              onChange={(v) => {
                const next = [...subs];
                next[idx] = { ...s, enabled: v };
                onChange(next);
              }}
            />
            <Input
              size="small"
              style={{ width: 130 }}
              placeholder="订阅名称"
              value={s.name}
              onChange={(e) => {
                const next = [...subs];
                next[idx] = { ...s, name: e.target.value };
                onChange(next);
              }}
            />
            <Select
              size="small"
              style={{ width: 155 }}
              value={s.format || 'auto'}
              onChange={(v) => {
                const next = [...subs];
                next[idx] = { ...s, format: v };
                onChange(next);
              }}
              options={SUB_FORMAT_OPTIONS}
            />
            <Input
              size="small"
              style={{ width: 110 }}
              placeholder="分组标签"
              value={s.selector ?? ''}
              onChange={(e) => {
                const next = [...subs];
                next[idx] = { ...s, selector: e.target.value || null };
                onChange(next);
              }}
            />
            <Button
              size="small"
              type="text"
              danger
              onClick={() => onChange(subs.filter((_, i) => i !== idx))}
            >
              删除
            </Button>
          </div>
          <div style={{ display: 'flex', gap: 8 }}>
            <Input
              size="small"
              placeholder="订阅地址（https://...）"
              value={s.url}
              onChange={(e) => {
                const next = [...subs];
                next[idx] = { ...s, url: e.target.value };
                onChange(next);
              }}
            />
            <InputNumber
              size="small"
              style={{ width: 140 }}
              min={300}
              addonBefore="周期"
              addonAfter="秒"
              value={s.update_interval_secs ?? 86400}
              onChange={(v) => {
                const next = [...subs];
                next[idx] = { ...s, update_interval_secs: v ?? 86400 };
                onChange(next);
              }}
            />
          </div>
        </div>
      ))}
    </div>
  );

  return (
    <div className="section-card">
      <Tabs
        activeKey={tab}
        onChange={setTab}
        items={[
          {
            key: 'upstreams',
            label: (
              <Space size={6}>
                <Server size={14} strokeWidth={1.75} />
                <span>上游服务器 ({config.resources.upstreams.length})</span>
              </Space>
            ),
            children: (
              <>
                <div className="section-header">
                  <div className="section-title">上游服务器组</div>
                  <Button
                    className="rigel-btn rigel-btn-primary"
                    icon={<Plus size={14} strokeWidth={1.75} />}
                    onClick={openNewUpstream}
                  >
                    新增上游组
                  </Button>
                </div>
                <Table
                  size="small"
                  rowKey="id"
                  pagination={false}
                  dataSource={config.resources.upstreams}
                  columns={[
                    {
                      title: '名称',
                      render: (_, r) => <span style={{ fontWeight: 600 }}>{r.name || r.id}</span>,
                    },
                    {
                      title: '调度策略',
                      render: (_, r) => (
                        <Space size={6}>
                          <Tag>{SELECTION_LABELS[r.selection] ?? r.selection}</Tag>
                          <span style={{ fontSize: 12.5, color: 'var(--muted)' }}>
                            {r.concurrent <= 1
                              ? '单上游顺序查询'
                              : `同时查询 ${r.concurrent} 个上游`}
                          </span>
                        </Space>
                      ),
                    },
                    {
                      title: '服务器节点',
                      render: (_, r) => {
                        const st = upStatusMap.get(r.id);
                        const egressList = Array.isArray(st?.egress)
                          ? st.egress
                          : (st?.egress?.items ?? []);
                        return (
                          <div style={{ display: 'flex', flexDirection: 'column', gap: 3 }}>
                            {r.servers.map((s) => {
                              const eg = egressList.find((e) => e.server_id === s.id);
                              const hasDynEcs =
                                Boolean(s.ecs_probe_url) ||
                                Boolean(s.ecs_probe_urls_v4?.length) ||
                                Boolean(s.ecs_probe_urls_v6?.length);
                              return (
                                <div key={s.id} className="mono" style={{ fontSize: 12 }}>
                                  {s.addr}
                                  {s.proxy && <Tag style={{ marginLeft: 6 }}>出站代理</Tag>}
                                  {s.dscp != null && (
                                    <Tag color="purple" style={{ marginLeft: 4 }}>
                                      DSCP {s.dscp}
                                    </Tag>
                                  )}
                                  {s.so_mark != null && (
                                    <Tag style={{ marginLeft: 4 }}>MARK {s.so_mark}</Tag>
                                  )}
                                  {s.bind_interface && <Tag style={{ marginLeft: 4 }}>{s.bind_interface}</Tag>}
                                  {hasDynEcs && (
                                    <Tag color="blue" style={{ marginLeft: 4 }}>
                                      双栈 ECS
                                    </Tag>
                                  )}
                                  {eg?.active_v4 && (
                                    <Tag color="geekblue" style={{ marginLeft: 4 }}>
                                      v4:{eg.active_v4}/{eg.active_v4_prefix ?? 24}
                                    </Tag>
                                  )}
                                  {eg?.active_v6 && (
                                    <Tag color="cyan" style={{ marginLeft: 4 }}>
                                      v6:{eg.active_v6}/{eg.active_v6_prefix ?? 56}
                                    </Tag>
                                  )}
                                </div>
                              );
                            })}
                          </div>
                        );
                      },
                    },
                    {
                      title: '平均响应延迟',
                      width: 150,
                      render: (_, r) => {
                        const st = upStatusMap.get(r.id);
                        if (!st) return '—';
                        return (
                          <div className="numeric" style={{ fontSize: 12 }}>
                            {(st.upstreams ?? []).map((u, i) => (
                              <div key={u.id}>
                                {st.upstreams.length > 1 ? `${i + 1}. ` : ''}
                                {formatLatency(u.avg_latency_ms ?? u.ewma_rtt_ms ?? 0)}
                              </div>
                            ))}
                          </div>
                        );
                      },
                    },
                    {
                      title: '操作',
                      width: 245,
                      render: (_, r) => (
                        <Space size={6}>
                          <Button
                            size="small"
                            className="rigel-btn"
                            onClick={() => setUpModal({ open: true, editing: structuredClone(r) })}
                          >
                            编辑
                          </Button>
                          <Button
                            size="small"
                            className="rigel-btn"
                            onClick={async () => {
                              await api.refreshUpstreamEgress(r.id);
                              message.success('已触发出口 IP 探测');
                              await onRefresh();
                            }}
                          >
                            探测出口 IP
                          </Button>
                          <Button
                            size="small"
                            className="rigel-btn rigel-btn-danger"
                            onClick={() =>
                              Modal.confirm({
                                title: `删除「${r.name || r.id}」`,
                                content: '若工作流仍在引用该上游组，保存将被静态校验拦截。',
                                onOk: () =>
                                  saveResources((res) => {
                                    res.upstreams = res.upstreams.filter((x) => x.id !== r.id);
                                  }),
                              })
                            }
                          >
                            删除
                          </Button>
                        </Space>
                      ),
                    },
                  ]}
                />
              </>
            ),
          },
          {
            key: 'egress_probes',
            label: (
              <Space size={6}>
                <Radio size={14} strokeWidth={1.75} />
                <span>出口探针 ({egressProbes.length})</span>
              </Space>
            ),
            children: (
              <>
                <div className="section-header">
                  <div className="section-title">双栈出口线路探针</div>
                  <Button
                    className="rigel-btn rigel-btn-primary"
                    icon={<Plus size={14} strokeWidth={1.75} />}
                    onClick={() =>
                      setProbeModal({
                        open: true,
                        editing: {
                          id: `probe_${Date.now().toString(36)}`,
                          name: '新线路出口探针',
                          enabled: true,
                          dscp: 10,
                          so_mark: null,
                          bind_interface: null,
                          bind_ip: null,
                          bind_ip_v6: null,
                          probe_urls_v4: ['https://4.ipw.cn'],
                          probe_urls_v6: ['https://6.ipw.cn'],
                          fallback_v4: null,
                          fallback_v6: null,
                          v4_prefix: 24,
                          v6_prefix: 56,
                          refresh_secs: 600,
                        },
                      })
                    }
                  >
                    新增出口探针
                  </Button>
                </div>
                <Table
                  size="small"
                  rowKey="id"
                  pagination={false}
                  dataSource={egressProbes}
                  columns={[
                    {
                      title: '启用',
                      width: 64,
                      render: (_, r) => (
                        <Switch
                          size="small"
                          checked={r.enabled}
                          onChange={(v) =>
                            saveResources((res) => {
                              res.egress_probes = (res.egress_probes ?? []).map((x) =>
                                x.id === r.id ? { ...x, enabled: v } : x,
                              );
                            })
                          }
                        />
                      ),
                    },
                    {
                      title: '线路名称',
                      render: (_, r) => <span style={{ fontWeight: 600 }}>{r.name || r.id}</span>,
                    },
                    {
                      title: '出口标记与绑定',
                      render: (_, r) => (
                        <Space size={4} wrap>
                          {r.dscp != null && <Tag color="purple">DSCP {r.dscp}</Tag>}
                          {r.so_mark != null && <Tag>MARK {r.so_mark}</Tag>}
                          {r.bind_interface && <Tag>{r.bind_interface}</Tag>}
                          {r.bind_ip && <Tag className="mono">{r.bind_ip}</Tag>}
                          {r.bind_ip_v6 && <Tag className="mono">{r.bind_ip_v6}</Tag>}
                          {r.dscp == null &&
                            r.so_mark == null &&
                            !r.bind_interface &&
                            !r.bind_ip &&
                            !r.bind_ip_v6 && (
                              <span style={{ fontSize: 12, color: 'var(--faint)' }}>默认路由</span>
                            )}
                        </Space>
                      ),
                    },
                    {
                      title: '当前双栈 ECS 前缀',
                      render: (_, r) => {
                        const st = probeStatusMap.get(r.id);
                        return (
                          <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
                            <Space size={4} wrap>
                              {st?.active_v4 ? (
                                <Tag color="geekblue" className="mono">
                                  v4: {st.active_v4}/{st.active_v4_prefix ?? r.v4_prefix}
                                </Tag>
                              ) : (
                                <Tag>v4 未就绪</Tag>
                              )}
                              {st?.active_v6 ? (
                                <Tag color="cyan" className="mono">
                                  v6: {st.active_v6}/{st.active_v6_prefix ?? r.v6_prefix}
                                </Tag>
                              ) : (
                                <Tag>v6 未就绪</Tag>
                              )}
                            </Space>
                            {(st?.last_error_v4 || st?.last_error_v6) && (
                              <div style={{ fontSize: 11.5, color: 'var(--danger)' }}>
                                {st.last_error_v4 ? `v4: ${st.last_error_v4}` : ''}
                                {st.last_error_v4 && st.last_error_v6 ? ' · ' : ''}
                                {st.last_error_v6 ? `v6: ${st.last_error_v6}` : ''}
                              </div>
                            )}
                          </div>
                        );
                      },
                    },
                    {
                      title: '刷新周期',
                      width: 110,
                      render: (_, r) => (
                        <span className="numeric">{formatDuration(r.refresh_secs)}</span>
                      ),
                    },
                    {
                      title: '操作',
                      width: 220,
                      render: (_, r) => (
                        <Space size={6}>
                          <Button
                            size="small"
                            className="rigel-btn"
                            onClick={() =>
                              setProbeModal({ open: true, editing: structuredClone(r) })
                            }
                          >
                            编辑
                          </Button>
                          <Button
                            size="small"
                            className="rigel-btn"
                            onClick={async () => {
                              try {
                                await api.refreshEgressProbe(r.id);
                                message.success('已触发双栈出口探测');
                                await onRefresh();
                              } catch (err) {
                                message.error(
                                  err instanceof Error ? err.message : '触发探测失败',
                                );
                              }
                            }}
                          >
                            立即探测
                          </Button>
                          <Button
                            size="small"
                            className="rigel-btn rigel-btn-danger"
                            onClick={() =>
                              Modal.confirm({
                                title: `删除出口探针「${r.name || r.id}」`,
                                content: '若流程编排中仍有节点引用该探针，保存将被静态校验拦截。',
                                onOk: () =>
                                  saveResources((res) => {
                                    res.egress_probes = (res.egress_probes ?? []).filter(
                                      (x) => x.id !== r.id,
                                    );
                                  }),
                              })
                            }
                          >
                            删除
                          </Button>
                        </Space>
                      ),
                    },
                  ]}
                />
              </>
            ),
          },
          {
            key: 'rulesets',
            label: (
              <Space size={6}>
                <Shield size={14} strokeWidth={1.75} />
                <span>
                  规则与订阅 (
                  {config.resources.adblocks.length +
                    config.resources.domain_sets.length +
                    config.resources.ip_sets.length}
                  )
                </span>
              </Space>
            ),
            children: (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
                {/* AdBlocks */}
                <div>
                  <div className="section-header">
                    <div className="section-title">广告过滤规则</div>
                    <Button
                      size="small"
                      className="rigel-btn rigel-btn-primary"
                      icon={<Plus size={13} strokeWidth={1.75} />}
                      onClick={() =>
                        setAdModal({
                          open: true,
                          editing: {
                            id: `ad_${Date.now().toString(36)}`,
                            name: '新广告过滤规则',
                            rules: [],
                            subscriptions: [],
                            update_interval_secs: 86400,
                            enable_cname_cloaking: true,
                          },
                        })
                      }
                    >
                      新增广告规则
                    </Button>
                  </div>
                  <Table
                    size="small"
                    rowKey="id"
                    pagination={false}
                    dataSource={config.resources.adblocks}
                    columns={[
                      {
                        title: 'CNAME 伪装拦截',
                        width: 130,
                        render: (_, r) => (
                          <Switch
                            size="small"
                            checked={r.enable_cname_cloaking}
                            onChange={(v) =>
                              saveResources((res) => {
                                const t = res.adblocks.find((x) => x.id === r.id);
                                if (t) t.enable_cname_cloaking = v;
                              })
                            }
                          />
                        ),
                      },
                      {
                        title: '名称',
                        render: (_, r) => <span style={{ fontWeight: 600 }}>{r.name || r.id}</span>,
                      },
                      {
                        title: '规则与订阅状态',
                        render: (_, r) => {
                          const st = (overview?.resources.adblocks ?? []).find((x) => x.id === r.id);
                          const paused = Number(st?.paused_remaining_secs ?? 0);
                          const subs = (st?.subscriptions as SubscriptionStatus[] | undefined) ?? [];
                          return (
                            <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
                              <Space size={6}>
                                <Tag>自定义规则 {r.rules.length} 条</Tag>
                                <Tag>规则总数 {formatCount(Number(st?.total_rules ?? 0))} 条</Tag>
                                {paused > 0 && (
                                  <Tag color="orange">已暂停（剩余 {formatDuration(paused)}）</Tag>
                                )}
                              </Space>
                              {subs.map((s) => (
                                <div key={s.url} style={{ fontSize: 11.5, color: 'var(--muted)' }}>
                                  {s.name || s.url} · {formatCount(s.rule_count)} 条 ·{' '}
                                  {s.last_sync_unix ? formatUnix(s.last_sync_unix) : '未同步'}
                                  {s.last_error && (
                                    <span style={{ color: 'var(--danger)', marginLeft: 6 }}>
                                      失败：{s.last_error}
                                    </span>
                                  )}
                                </div>
                              ))}
                            </div>
                          );
                        },
                      },
                      {
                        title: '操作',
                        width: 310,
                        render: (_, r) => {
                          const st = (overview?.resources.adblocks ?? []).find((x) => x.id === r.id);
                          const paused = Number(st?.paused_remaining_secs ?? 0);
                          return (
                            <Space wrap size={5}>
                              <Button
                                size="small"
                                className="rigel-btn"
                                onClick={() => setAdModal({ open: true, editing: structuredClone(r) })}
                              >
                                编辑
                              </Button>
                              {r.subscriptions.length > 0 && (
                                <Button
                                  size="small"
                                  className="rigel-btn"
                                  icon={<RefreshCw size={12} strokeWidth={1.75} />}
                                  loading={syncingKey === `ad:${r.id}`}
                                  onClick={async () => {
                                    setSyncingKey(`ad:${r.id}`);
                                    try {
                                      await api.syncRuleset('adblock', r.id);
                                      message.success('广告订阅同步完成');
                                      await onRefresh();
                                    } finally {
                                      setSyncingKey(null);
                                    }
                                  }}
                                >
                                  同步
                                </Button>
                              )}
                              {paused > 0 ? (
                                <Button
                                  size="small"
                                  className="rigel-btn rigel-btn-primary"
                                  icon={<PlayCircle size={12} strokeWidth={1.75} />}
                                  onClick={async () => {
                                    await api.pauseAdblock(r.id, 0);
                                    message.success('已恢复广告拦截');
                                    await onRefresh();
                                  }}
                                >
                                  恢复拦截
                                </Button>
                              ) : (
                                <Dropdown
                                  menu={{
                                    items: [
                                      { key: '300', label: '暂停 5 分钟' },
                                      { key: '900', label: '暂停 15 分钟' },
                                      { key: '3600', label: '暂停 60 分钟' },
                                    ],
                                    onClick: async ({ key }) => {
                                      const secs = Number(key);
                                      await api.pauseAdblock(r.id, secs);
                                      message.success(`已临时暂停广告拦截 ${secs / 60} 分钟`);
                                      await onRefresh();
                                    },
                                  }}
                                >
                                  <Button
                                    size="small"
                                    className="rigel-btn"
                                    icon={<PauseCircle size={12} strokeWidth={1.75} />}
                                  >
                                    临时暂停
                                  </Button>
                                </Dropdown>
                              )}
                              <Button
                                size="small"
                                className="rigel-btn rigel-btn-danger"
                                onClick={() =>
                                  saveResources((res) => {
                                    res.adblocks = res.adblocks.filter((x) => x.id !== r.id);
                                  })
                                }
                              >
                                删除
                              </Button>
                            </Space>
                          );
                        },
                      },
                    ]}
                  />
                </div>

                {/* Domain sets */}
                <div>
                  <div className="section-header">
                    <div className="section-title">域名规则集</div>
                    <Button
                      size="small"
                      className="rigel-btn rigel-btn-primary"
                      icon={<Plus size={13} strokeWidth={1.75} />}
                      onClick={() =>
                        setDsModal({
                          open: true,
                          editing: {
                            id: `ds_${Date.now().toString(36)}`,
                            name: '新域名规则集',
                            kind: 'static',
                            rules: [],
                            subscriptions: [],
                            update_interval_secs: 86400,
                            ttl_secs: 3600,
                            max_entries: 4096,
                          },
                        })
                      }
                    >
                      新增域名集
                    </Button>
                  </div>
                  <Table
                    size="small"
                    rowKey="id"
                    pagination={false}
                    dataSource={config.resources.domain_sets}
                    columns={[
                      {
                        title: '名称',
                        render: (_, r) => <span style={{ fontWeight: 600 }}>{r.name || r.id}</span>,
                      },
                      {
                        title: '类型',
                        width: 130,
                        render: (_, r) => (
                          <Tag
                            color={
                              r.kind === 'dynamic'
                                ? 'purple'
                                : r.kind === 'classifier'
                                  ? 'blue'
                                  : 'default'
                            }
                          >
                            {r.kind === 'dynamic'
                              ? '动态学习集'
                              : r.kind === 'classifier'
                                ? '国内外分流集'
                                : '静态域名集'}
                          </Tag>
                        ),
                      },
                      {
                        title: '规则规模',
                        render: (_, r) => (
                          <Space size={6}>
                            {r.kind === 'dynamic' ? (
                              <span>
                                上限 {formatCount(r.max_entries ?? 4096)} 条 · 有效期{' '}
                                {formatDuration(r.ttl_secs ?? 3600)}
                              </span>
                            ) : (
                              <>
                                <Tag>自定义规则 {r.rules.length} 条</Tag>
                                {r.subscriptions.length > 0 && (
                                  <Tag color="blue">远程订阅 {r.subscriptions.length} 个</Tag>
                                )}
                              </>
                            )}
                          </Space>
                        ),
                      },
                      {
                        title: '操作',
                        width: 240,
                        render: (_, r) => (
                          <Space size={6}>
                            <Button
                              size="small"
                              className="rigel-btn"
                              onClick={() => setDsModal({ open: true, editing: structuredClone(r) })}
                            >
                              编辑
                            </Button>
                            {r.subscriptions.length > 0 && (
                              <Button
                                size="small"
                                className="rigel-btn"
                                loading={syncingKey === `ds:${r.id}`}
                                onClick={async () => {
                                  setSyncingKey(`ds:${r.id}`);
                                  try {
                                    await api.syncRuleset('domain_set', r.id);
                                    message.success('域名规则集同步完成');
                                    await onRefresh();
                                  } finally {
                                    setSyncingKey(null);
                                  }
                                }}
                              >
                                同步
                              </Button>
                            )}
                            {r.kind === 'dynamic' && (
                              <>
                                <Button
                                  size="small"
                                  className="rigel-btn"
                                  onClick={async () => {
                                    const res = await api.getDomainSetHistory(r.id, undefined, 100);
                                    setHistoryDrawer({
                                      open: true,
                                      id: r.id,
                                      title: r.name || r.id,
                                      filter: '',
                                      items: res.items,
                                    });
                                  }}
                                >
                                  变更历史
                                </Button>
                                <Button
                                  size="small"
                                  className="rigel-btn"
                                  onClick={async () => {
                                    const res = await api.clearLearned(r.id);
                                    message.success(`已清空 ${res.cleared} 条动态学习记录`);
                                  }}
                                >
                                  清空记录
                                </Button>
                              </>
                            )}
                            <Button
                              size="small"
                              className="rigel-btn rigel-btn-danger"
                              onClick={() =>
                                saveResources((res) => {
                                  res.domain_sets = res.domain_sets.filter((x) => x.id !== r.id);
                                })
                              }
                            >
                              删除
                            </Button>
                          </Space>
                        ),
                      },
                    ]}
                  />
                </div>

                {/* IP / ASN sets */}
                <div>
                  <div className="section-header">
                    <div className="section-title">IP / ASN 规则集</div>
                    <Button
                      size="small"
                      className="rigel-btn rigel-btn-primary"
                      icon={<Plus size={13} strokeWidth={1.75} />}
                      onClick={() =>
                        setIpModal({
                          open: true,
                          editing: {
                            id: `ip_${Date.now().toString(36)}`,
                            name: '新 IP / ASN 规则集',
                            cidrs: [],
                            asns: [],
                            asn_entries: [],
                            subscriptions: [],
                            update_interval_secs: 86400,
                          },
                        })
                      }
                    >
                      新增 IP 规则集
                    </Button>
                  </div>
                  <Table
                    size="small"
                    rowKey="id"
                    pagination={false}
                    dataSource={config.resources.ip_sets}
                    columns={[
                      {
                        title: '名称',
                        render: (_, r) => <span style={{ fontWeight: 600 }}>{r.name || r.id}</span>,
                      },
                      {
                        title: '规则规模',
                        render: (_, r) => (
                          <Space size={6}>
                            {r.cidrs.length > 0 && <Tag>网段 {r.cidrs.length} 条</Tag>}
                            {r.asns.length > 0 && <Tag>ASN {r.asns.length} 个</Tag>}
                            {r.subscriptions.length > 0 && (
                              <Tag color="blue">远程订阅 {r.subscriptions.length} 个</Tag>
                            )}
                            {r.cidrs.length === 0 &&
                              r.asns.length === 0 &&
                              r.subscriptions.length === 0 && (
                                <span style={{ color: 'var(--faint)' }}>暂无规则</span>
                              )}
                          </Space>
                        ),
                      },
                      {
                        title: '操作',
                        width: 200,
                        render: (_, r) => (
                          <Space size={6}>
                            <Button
                              size="small"
                              className="rigel-btn"
                              onClick={() => setIpModal({ open: true, editing: structuredClone(r) })}
                            >
                              编辑
                            </Button>
                            {r.subscriptions.length > 0 && (
                              <Button
                                size="small"
                                className="rigel-btn"
                                loading={syncingKey === `ip:${r.id}`}
                                onClick={async () => {
                                  setSyncingKey(`ip:${r.id}`);
                                  try {
                                    await api.syncRuleset('ip_set', r.id);
                                    message.success('IP 规则集同步完成');
                                    await onRefresh();
                                  } finally {
                                    setSyncingKey(null);
                                  }
                                }}
                              >
                                同步
                              </Button>
                            )}
                            <Button
                              size="small"
                              className="rigel-btn rigel-btn-danger"
                              onClick={() =>
                                saveResources((res) => {
                                  res.ip_sets = res.ip_sets.filter((x) => x.id !== r.id);
                                })
                              }
                            >
                              删除
                            </Button>
                          </Space>
                        ),
                      },
                    ]}
                  />
                </div>

                {/* Quick rule tester */}
                <div
                  style={{
                    padding: 12,
                    borderRadius: 12,
                    background: 'var(--surface-subtle)',
                    border: '1px solid var(--line)',
                  }}
                >
                  <Space wrap>
                    <Input
                      style={{ width: 250 }}
                      value={testInput}
                      onChange={(e) => setTestInput(e.target.value)}
                      placeholder="输入域名或 IP 快速命中测试"
                    />
                    {config.resources.adblocks[0] && (
                      <Button
                        size="small"
                        className="rigel-btn"
                        icon={<Search size={12} strokeWidth={1.75} />}
                        onClick={async () => {
                          const res = await api.testRuleset(
                            'adblock',
                            config.resources.adblocks[0].id,
                            { domain: testInput },
                          );
                          setTestResult(JSON.stringify(res));
                        }}
                      >
                        测试广告规则
                      </Button>
                    )}
                    {config.resources.domain_sets[0] && (
                      <Button
                        size="small"
                        className="rigel-btn"
                        icon={<Search size={12} strokeWidth={1.75} />}
                        onClick={async () => {
                          const res = await api.testRuleset(
                            'domain_set',
                            config.resources.domain_sets[0].id,
                            { domain: testInput },
                          );
                          setTestResult(JSON.stringify(res));
                        }}
                      >
                        测试域名集
                      </Button>
                    )}
                    {config.resources.ip_sets[0] && (
                      <Button
                        size="small"
                        className="rigel-btn"
                        icon={<Search size={12} strokeWidth={1.75} />}
                        onClick={async () => {
                          const res = await api.testRuleset(
                            'ip_set',
                            config.resources.ip_sets[0].id,
                            { ip: testInput },
                          );
                          setTestResult(JSON.stringify(res));
                        }}
                      >
                        测试 IP / ASN
                      </Button>
                    )}
                  </Space>
                  {testResult && (
                    <div className="mono" style={{ marginTop: 8, color: 'var(--accent)' }}>
                      {testResult}
                    </div>
                  )}
                </div>
              </div>
            ),
          },
          {
            key: 'cache_opt',
            label: (
              <Space size={6}>
                <Database size={14} strokeWidth={1.75} />
                <span>
                  缓存与优选 ({config.resources.caches.length + config.resources.optimizers.length})
                </span>
              </Space>
            ),
            children: (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
                <div>
                  <div className="section-header">
                    <div className="section-title">DNS 缓存实例</div>
                    <Button
                      size="small"
                      className="rigel-btn rigel-btn-primary"
                      icon={<Plus size={13} strokeWidth={1.75} />}
                      onClick={() =>
                        setCacheModal({
                          open: true,
                          editing: {
                            id: `cache_${Date.now().toString(36)}`,
                            name: '新缓存实例',
                            max_memory_mb: 64,
                            max_entries: 65536,
                            min_ttl_secs: 30,
                            max_ttl_secs: 3600,
                            nodata_fallback_ttl_secs: 60,
                            failure_ttl_secs: 30,
                            prefetch_enabled: true,
                            prefetch_min_hits: 3,
                          },
                        })
                      }
                    >
                      新增缓存
                    </Button>
                  </div>
                  <Table
                    size="small"
                    rowKey="id"
                    pagination={false}
                    dataSource={config.resources.caches}
                    columns={[
                      {
                        title: '热点预刷新',
                        width: 100,
                        render: (_, r) => (
                          <Switch
                            size="small"
                            checked={r.prefetch_enabled}
                            onChange={(v) =>
                              saveResources((res) => {
                                const t = res.caches.find((x) => x.id === r.id);
                                if (t) t.prefetch_enabled = v;
                              })
                            }
                          />
                        ),
                      },
                      {
                        title: '名称',
                        render: (_, r) => <span style={{ fontWeight: 600 }}>{r.name || r.id}</span>,
                      },
                      {
                        title: '容量上限与 TTL 范围',
                        render: (_, r) => (
                          <span className="numeric">
                            {formatBytes(r.max_memory_mb * 1024 * 1024)} ·{' '}
                            {formatCount(r.max_entries)} 条 · TTL {formatDuration(r.min_ttl_secs)} ~{' '}
                            {formatDuration(r.max_ttl_secs)}
                          </span>
                        ),
                      },
                      {
                        title: '当前占用',
                        width: 170,
                        render: (_, r) => {
                          const st = (overview?.resources.caches ?? []).find((x) => x.id === r.id);
                          return (
                            <span className="numeric">
                              {formatCount(Number(st?.entries ?? 0))} 条 ·{' '}
                              {formatBytes(Number(st?.used_bytes ?? 0))}
                            </span>
                          );
                        },
                      },
                      {
                        title: '操作',
                        width: 240,
                        render: (_, r) => (
                          <Space size={6}>
                            <Button
                              size="small"
                              className="rigel-btn"
                              onClick={() => setCacheModal({ open: true, editing: structuredClone(r) })}
                            >
                              编辑
                            </Button>
                            <Button
                              size="small"
                              className="rigel-btn"
                              onClick={() => openCacheEntries(r.id, r.name || 'DNS 缓存')}
                            >
                              浏览条目
                            </Button>
                            <Button
                              size="small"
                              className="rigel-btn rigel-btn-danger"
                              onClick={() => confirmFlushCache(r.id, r.name || 'DNS 缓存')}
                            >
                              清空
                            </Button>
                          </Space>
                        ),
                      },
                    ]}
                  />
                </div>

                <div>
                  <div className="section-header">
                    <div className="section-title">IP 测速优选与智能双栈</div>
                    <Button
                      size="small"
                      className="rigel-btn rigel-btn-primary"
                      icon={<Plus size={13} strokeWidth={1.75} />}
                      onClick={() =>
                        setOptModal({
                          open: true,
                          editing: {
                            id: `opt_${Date.now().toString(36)}`,
                            name: '新 IP 优选器',
                            enable_ip_selection: true,
                            selection_mode: 'best_within_budget',
                            probe_mode: 'tcp',
                            probe_ports: [443, 80],
                            probe_timeout_ms: 1200,
                            budget_ms: 350,
                            max_results: 4,
                            dualstack_mode: 'latency_select',
                            latency_threshold_ms: 20,
                            dnssec_policy: 'skip',
                            allow_private_targets: false,
                          },
                        })
                      }
                    >
                      新增 IP 优选器
                    </Button>
                  </div>
                  <Table
                    size="small"
                    rowKey="id"
                    pagination={false}
                    dataSource={config.resources.optimizers}
                    columns={[
                      {
                        title: 'IP 测速',
                        width: 88,
                        render: (_, r) => (
                          <Switch
                            size="small"
                            checked={r.enable_ip_selection}
                            onChange={(v) =>
                              saveResources((res) => {
                                const t = res.optimizers.find((x) => x.id === r.id);
                                if (t) t.enable_ip_selection = v;
                              })
                            }
                          />
                        ),
                      },
                      {
                        title: '名称',
                        render: (_, r) => <span style={{ fontWeight: 600 }}>{r.name || r.id}</span>,
                      },
                      {
                        title: '探测模式与双栈策略',
                        render: (_, r) => (
                          <Space size={6}>
                            <Tag>{PROBE_MODE_LABELS[r.probe_mode] ?? r.probe_mode}</Tag>
                            <Tag color="blue">
                              {DUALSTACK_LABELS[r.dualstack_mode] ?? r.dualstack_mode}
                            </Tag>
                            <span className="numeric" style={{ fontSize: 12.5, color: 'var(--muted)' }}>
                              测速超时上限 {formatLatency(r.budget_ms)}
                            </span>
                          </Space>
                        ),
                      },
                      {
                        title: '操作',
                        width: 240,
                        render: (_, r) => (
                          <Space size={6}>
                            <Button
                              size="small"
                              className="rigel-btn"
                              onClick={() => setOptModal({ open: true, editing: structuredClone(r) })}
                            >
                              编辑
                            </Button>
                            <Button
                              size="small"
                              className="rigel-btn"
                              onClick={async () => {
                                const res = await api.getOptimizerProbes(r.id);
                                setOptDrawer({
                                  open: true,
                                  id: r.id,
                                  title: r.name || 'IP 优选器',
                                  items: res.items,
                                });
                              }}
                            >
                              测速缓存
                            </Button>
                            <Button
                              size="small"
                              className="rigel-btn rigel-btn-danger"
                              onClick={() =>
                                saveResources((res) => {
                                  res.optimizers = res.optimizers.filter((x) => x.id !== r.id);
                                })
                              }
                            >
                              删除
                            </Button>
                          </Space>
                        ),
                      },
                    ]}
                  />
                </div>
              </div>
            ),
          },
          {
            key: 'rate_limits',
            label: (
              <Space size={6}>
                <Gauge size={14} strokeWidth={1.75} />
                <span>速率限制 ({config.resources.rate_limits.length})</span>
              </Space>
            ),
            children: (
              <>
                <div className="section-header">
                  <div className="section-title">速率限制与 UDP 放大防护 (RRL)</div>
                  <Button
                    className="rigel-btn rigel-btn-primary"
                    icon={<Plus size={14} strokeWidth={1.75} />}
                    onClick={() =>
                      setRlModal({
                        open: true,
                        editing: {
                          id: `rl_${Date.now().toString(36)}`,
                          name: '新速率限制策略',
                          mode: 'udp_rrl',
                          qps: 100,
                          burst: 200,
                          responses_per_second: 120,
                          nxdomains_per_second: 40,
                          errors_per_second: 40,
                          nodata_per_second: null,
                          window_secs: 5,
                          v4_prefix: 24,
                          v6_prefix: 56,
                          slip: 2,
                          max_buckets: 65536,
                          allowlist: ['127.0.0.1/32', '::1/128'],
                        },
                      })
                    }
                  >
                    新增速率限制策略
                  </Button>
                </div>
                <Table
                  size="small"
                  rowKey="id"
                  pagination={false}
                  dataSource={config.resources.rate_limits}
                  columns={[
                    {
                      title: '名称',
                      render: (_, r) => <span style={{ fontWeight: 600 }}>{r.name || r.id}</span>,
                    },
                    {
                      title: '防护模式',
                      width: 140,
                      render: (_, r) => (
                        <Tag color={r.mode === 'udp_rrl' ? 'blue' : 'purple'}>
                          {r.mode === 'udp_rrl' ? 'UDP 响应限速 (RRL)' : '客户端 QPS 限速'}
                        </Tag>
                      ),
                    },
                    {
                      title: '聚合掩码与限速阈值',
                      render: (_, r) =>
                        r.mode === 'udp_rrl' ? (
                          <div className="numeric" style={{ fontSize: 12.5 }}>
                            <div>
                              IPv4 /{r.v4_prefix} · IPv6 /{r.v6_prefix} ·{' '}
                              {r.responses_per_second === 0
                                ? '不限速'
                                : `上限 ${formatCount(r.responses_per_second)} 次/秒 · 统计窗口 ${formatDuration(r.window_secs)}`}
                            </div>
                            {r.responses_per_second > 0 && (
                              <div style={{ color: 'var(--faint)', fontSize: 12 }}>
                                {rrlSlipLabel(r.slip)}
                              </div>
                            )}
                          </div>
                        ) : (
                          <span className="numeric" style={{ fontSize: 12.5 }}>
                            IPv4 /{r.v4_prefix} · IPv6 /{r.v6_prefix} ·{' '}
                            {r.qps === 0
                              ? '不限速'
                              : `上限 ${formatCount(r.qps)} 次/秒 · 突发令牌 ${formatCount(r.burst)}`}
                          </span>
                        ),
                    },
                    {
                      title: '丢弃 / TC=1 计数',
                      width: 145,
                      render: (_, r) => {
                        const st = (overview?.resources.rate_limits ?? []).find((x) => x.id === r.id);
                        return (
                          <span className="numeric">
                            {formatCount(Number(st?.dropped_total ?? 0))} /{' '}
                            {formatCount(Number(st?.slipped_total ?? 0))}
                          </span>
                        );
                      },
                    },
                    {
                      title: '操作',
                      width: 155,
                      render: (_, r) => (
                        <Space size={6}>
                          <Button
                            size="small"
                            className="rigel-btn"
                            onClick={() => setRlModal({ open: true, editing: structuredClone(r) })}
                          >
                            编辑
                          </Button>
                          <Button
                            size="small"
                            className="rigel-btn rigel-btn-danger"
                            onClick={() =>
                              saveResources((res) => {
                                res.rate_limits = res.rate_limits.filter((x) => x.id !== r.id);
                              })
                            }
                          >
                            删除
                          </Button>
                        </Space>
                      ),
                    },
                  ]}
                />
              </>
            ),
          },
        ]}
      />

      {/* Upstream Group Edit Modal */}
      <Modal
        title="配置上游服务器组"
        width={760}
        open={upModal.open}
        onCancel={() => setUpModal({ open: false, editing: null })}
        onOk={saveUpstream}
        okText="保存并热重载"
      >
        {upModal.editing && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            <Space wrap>
              <Input
                style={{ width: 220 }}
                addonBefore="名称"
                value={upModal.editing.name}
                onChange={(e) =>
                  setUpModal({ open: true, editing: { ...upModal.editing!, name: e.target.value } })
                }
              />
              <Select
                style={{ width: 170 }}
                value={upModal.editing.selection}
                onChange={(v) =>
                  setUpModal({ open: true, editing: { ...upModal.editing!, selection: v } })
                }
                options={Object.entries(SELECTION_LABELS).map(([value, label]) => ({
                  value,
                  label,
                }))}
              />
              <InputNumber
                min={1}
                max={16}
                addonBefore="并发上游数"
                addonAfter="个"
                value={upModal.editing.concurrent}
                onChange={(v) =>
                  setUpModal({
                    open: true,
                    editing: { ...upModal.editing!, concurrent: v ?? 2 },
                  })
                }
              />
            </Space>

            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <span style={{ fontWeight: 550 }}>服务器节点列表</span>
              <Button
                size="small"
                className="rigel-btn"
                icon={<Plus size={12} strokeWidth={1.75} />}
                onClick={() =>
                  setUpModal({
                    open: true,
                    editing: {
                      ...upModal.editing!,
                      servers: [
                        ...upModal.editing!.servers,
                        {
                          id: `srv_${Date.now().toString(36).slice(-4)}`,
                          addr: 'https://1.1.1.1/dns-query',
                          timeout_secs: 4,
                          max_inflight: 512,
                          idle_timeout_secs: 30,
                        },
                      ],
                    },
                  })
                }
              >
                添加节点
              </Button>
            </div>

            {upModal.editing.servers.map((srv, idx) => (
              <div
                key={idx}
                style={{
                  padding: 10,
                  borderRadius: 10,
                  border: '1px solid var(--card-border)',
                  background: 'var(--surface-subtle)',
                  display: 'flex',
                  flexDirection: 'column',
                  gap: 6,
                }}
              >
                <Space wrap style={{ width: '100%' }}>
                  <Input
                    size="small"
                    style={{ width: 340 }}
                    addonBefore="地址"
                    placeholder="如 udp://223.5.5.5:53 或 https://1.1.1.1/dns-query"
                    value={srv.addr}
                    onChange={(e) => {
                      const next = [...upModal.editing!.servers];
                      next[idx] = { ...srv, addr: e.target.value };
                      setUpModal({ open: true, editing: { ...upModal.editing!, servers: next } });
                    }}
                  />
                  <InputNumber
                    size="small"
                    min={1}
                    max={30}
                    addonBefore="超时"
                    addonAfter="秒"
                    value={srv.timeout_secs}
                    onChange={(v) => {
                      const next = [...upModal.editing!.servers];
                      next[idx] = { ...srv, timeout_secs: v ?? 3 };
                      setUpModal({ open: true, editing: { ...upModal.editing!, servers: next } });
                    }}
                  />
                  <Button
                    size="small"
                    type="text"
                    danger
                    icon={<Trash2 size={13} strokeWidth={1.75} />}
                    onClick={() =>
                      setUpModal({
                        open: true,
                        editing: {
                          ...upModal.editing!,
                          servers: upModal.editing!.servers.filter((_, i) => i !== idx),
                        },
                      })
                    }
                  />
                </Space>
                <Space wrap>
                  <Input
                    size="small"
                    style={{ width: 215 }}
                    placeholder="出站代理地址"
                    value={srv.proxy ?? ''}
                    onChange={(e) => {
                      const next = [...upModal.editing!.servers];
                      next[idx] = { ...srv, proxy: e.target.value || null };
                      setUpModal({ open: true, editing: { ...upModal.editing!, servers: next } });
                    }}
                  />
                  <InputNumber
                    size="small"
                    style={{ width: 120 }}
                    min={0}
                    max={63}
                    addonBefore="DSCP"
                    placeholder="0-63"
                    value={srv.dscp ?? undefined}
                    onChange={(v) => {
                      const next = [...upModal.editing!.servers];
                      next[idx] = { ...srv, dscp: v ?? null };
                      setUpModal({ open: true, editing: { ...upModal.editing!, servers: next } });
                    }}
                  />
                  <InputNumber
                    size="small"
                    style={{ width: 145 }}
                    min={0}
                    addonBefore="MARK"
                    placeholder="SO_MARK"
                    value={srv.so_mark ?? undefined}
                    onChange={(v) => {
                      const next = [...upModal.editing!.servers];
                      next[idx] = { ...srv, so_mark: v ?? null };
                      setUpModal({ open: true, editing: { ...upModal.editing!, servers: next } });
                    }}
                  />
                  <Input
                    size="small"
                    style={{ width: 130 }}
                    placeholder="出站绑定网卡"
                    value={srv.bind_interface ?? ''}
                    onChange={(e) => {
                      const next = [...upModal.editing!.servers];
                      next[idx] = { ...srv, bind_interface: e.target.value || null };
                      setUpModal({ open: true, editing: { ...upModal.editing!, servers: next } });
                    }}
                  />
                  <Input
                    size="small"
                    style={{ width: 140 }}
                    placeholder="出站源 IPv4"
                    value={srv.bind_ip ?? ''}
                    onChange={(e) => {
                      const next = [...upModal.editing!.servers];
                      next[idx] = { ...srv, bind_ip: e.target.value || null };
                      setUpModal({ open: true, editing: { ...upModal.editing!, servers: next } });
                    }}
                  />
                  <Input
                    size="small"
                    style={{ width: 165 }}
                    placeholder="出站源 IPv6"
                    value={srv.bind_ip_v6 ?? ''}
                    onChange={(e) => {
                      const next = [...upModal.editing!.servers];
                      next[idx] = { ...srv, bind_ip_v6: e.target.value || null };
                      setUpModal({ open: true, editing: { ...upModal.editing!, servers: next } });
                    }}
                  />
                </Space>
                <Space wrap>
                  <Input
                    size="small"
                    style={{ width: 170 }}
                    placeholder="静态 IPv4 ECS"
                    value={srv.ecs_v4 ?? srv.ecs ?? ''}
                    onChange={(e) => {
                      const next = [...upModal.editing!.servers];
                      next[idx] = { ...srv, ecs_v4: e.target.value.trim() || null, ecs: null };
                      setUpModal({ open: true, editing: { ...upModal.editing!, servers: next } });
                    }}
                  />
                  <Input
                    size="small"
                    style={{ width: 205 }}
                    placeholder="静态 IPv6 ECS"
                    value={srv.ecs_v6 ?? ''}
                    onChange={(e) => {
                      const next = [...upModal.editing!.servers];
                      next[idx] = { ...srv, ecs_v6: e.target.value.trim() || null };
                      setUpModal({ open: true, editing: { ...upModal.editing!, servers: next } });
                    }}
                  />
                </Space>
                <Space wrap style={{ width: '100%' }}>
                  <Select
                    mode="tags"
                    size="small"
                    style={{ width: 325 }}
                    tokenSeparators={[',', ' ', '\n']}
                    placeholder="IPv4 探针地址"
                    value={srv.ecs_probe_urls_v4 ?? (srv.ecs_probe_url ? [srv.ecs_probe_url] : [])}
                    onChange={(list) => {
                      const clean = list.map((x) => x.trim()).filter(Boolean);
                      const next = [...upModal.editing!.servers];
                      next[idx] = { ...srv, ecs_probe_urls_v4: clean, ecs_probe_url: null };
                      setUpModal({ open: true, editing: { ...upModal.editing!, servers: next } });
                    }}
                  />
                  <Select
                    mode="tags"
                    size="small"
                    style={{ width: 325 }}
                    tokenSeparators={[',', ' ', '\n']}
                    placeholder="IPv6 探针地址"
                    value={srv.ecs_probe_urls_v6 ?? []}
                    onChange={(list) => {
                      const clean = list.map((x) => x.trim()).filter(Boolean);
                      const next = [...upModal.editing!.servers];
                      next[idx] = { ...srv, ecs_probe_urls_v6: clean };
                      setUpModal({ open: true, editing: { ...upModal.editing!, servers: next } });
                    }}
                  />
                </Space>
              </div>
            ))}
          </div>
        )}
      </Modal>

      {/* Egress Probe Modal */}
      <Modal
        title="配置双栈出口探针"
        width={680}
        open={probeModal.open}
        onCancel={() => setProbeModal({ open: false, editing: null })}
        onOk={async () => {
          const ed = probeModal.editing;
          if (!ed || !ed.name.trim()) {
            message.error('请填写探针名称');
            return;
          }
          const ok = await saveResources((res) => {
            const list = [...(res.egress_probes ?? [])];
            const idx = list.findIndex((x) => x.id === ed.id);
            if (idx >= 0) list[idx] = ed;
            else list.push(ed);
            res.egress_probes = list;
          });
          if (ok) setProbeModal({ open: false, editing: null });
        }}
        okText="保存并热重载"
      >
        {probeModal.editing && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            <Space wrap>
              <Input
                style={{ width: 240 }}
                addonBefore="线路名称"
                placeholder="如 电信出口 / 联通出口 / 移动出口"
                value={probeModal.editing.name}
                onChange={(e) =>
                  setProbeModal({
                    open: true,
                    editing: { ...probeModal.editing!, name: e.target.value },
                  })
                }
              />
              <InputNumber
                style={{ width: 155 }}
                min={30}
                max={86400}
                addonBefore="周期"
                addonAfter="秒"
                value={probeModal.editing.refresh_secs}
                onChange={(v) =>
                  setProbeModal({
                    open: true,
                    editing: { ...probeModal.editing!, refresh_secs: v ?? 600 },
                  })
                }
              />
              <InputNumber
                style={{ width: 115 }}
                min={0}
                max={32}
                addonBefore="v4 /"
                value={probeModal.editing.v4_prefix}
                onChange={(v) =>
                  setProbeModal({
                    open: true,
                    editing: { ...probeModal.editing!, v4_prefix: v ?? 24 },
                  })
                }
              />
              <InputNumber
                style={{ width: 115 }}
                min={0}
                max={128}
                addonBefore="v6 /"
                value={probeModal.editing.v6_prefix}
                onChange={(v) =>
                  setProbeModal({
                    open: true,
                    editing: { ...probeModal.editing!, v6_prefix: v ?? 56 },
                  })
                }
              />
            </Space>

            <Space wrap>
              <InputNumber
                style={{ width: 135 }}
                min={0}
                max={63}
                addonBefore="DSCP"
                placeholder="0-63"
                value={probeModal.editing.dscp ?? undefined}
                onChange={(v) =>
                  setProbeModal({
                    open: true,
                    editing: { ...probeModal.editing!, dscp: v ?? null },
                  })
                }
              />
              <InputNumber
                style={{ width: 150 }}
                min={0}
                addonBefore="MARK"
                placeholder="SO_MARK"
                value={probeModal.editing.so_mark ?? undefined}
                onChange={(v) =>
                  setProbeModal({
                    open: true,
                    editing: { ...probeModal.editing!, so_mark: v ?? null },
                  })
                }
              />
              <Input
                style={{ width: 150 }}
                placeholder="出站绑定网卡"
                value={probeModal.editing.bind_interface ?? ''}
                onChange={(e) =>
                  setProbeModal({
                    open: true,
                    editing: { ...probeModal.editing!, bind_interface: e.target.value.trim() || null },
                  })
                }
              />
            </Space>

            <Space wrap>
              <Input
                style={{ width: 220 }}
                placeholder="出站源 IPv4"
                value={probeModal.editing.bind_ip ?? ''}
                onChange={(e) =>
                  setProbeModal({
                    open: true,
                    editing: { ...probeModal.editing!, bind_ip: e.target.value.trim() || null },
                  })
                }
              />
              <Input
                style={{ width: 280 }}
                placeholder="出站源 IPv6"
                value={probeModal.editing.bind_ip_v6 ?? ''}
                onChange={(e) =>
                  setProbeModal({
                    open: true,
                    editing: { ...probeModal.editing!, bind_ip_v6: e.target.value.trim() || null },
                  })
                }
              />
            </Space>

            <div>
              <div style={{ fontSize: 12, color: 'var(--muted)', marginBottom: 4 }}>
                IPv4 探针地址
              </div>
              <Select
                mode="tags"
                style={{ width: '100%' }}
                tokenSeparators={[',', ' ', '\n']}
                placeholder="https://4.ipw.cn"
                value={probeModal.editing.probe_urls_v4 ?? []}
                onChange={(list) =>
                  setProbeModal({
                    open: true,
                    editing: {
                      ...probeModal.editing!,
                      probe_urls_v4: list.map((x) => x.trim()).filter(Boolean),
                    },
                  })
                }
              />
            </div>

            <div>
              <div style={{ fontSize: 12, color: 'var(--muted)', marginBottom: 4 }}>
                IPv6 探针地址
              </div>
              <Select
                mode="tags"
                style={{ width: '100%' }}
                tokenSeparators={[',', ' ', '\n']}
                placeholder="https://6.ipw.cn"
                value={probeModal.editing.probe_urls_v6 ?? []}
                onChange={(list) =>
                  setProbeModal({
                    open: true,
                    editing: {
                      ...probeModal.editing!,
                      probe_urls_v6: list.map((x) => x.trim()).filter(Boolean),
                    },
                  })
                }
              />
            </div>

            <Space wrap>
              <Input
                style={{ width: 230 }}
                placeholder="静态兜底 IPv4 ECS"
                value={probeModal.editing.fallback_v4 ?? ''}
                onChange={(e) =>
                  setProbeModal({
                    open: true,
                    editing: { ...probeModal.editing!, fallback_v4: e.target.value.trim() || null },
                  })
                }
              />
              <Input
                style={{ width: 270 }}
                placeholder="静态兜底 IPv6 ECS"
                value={probeModal.editing.fallback_v6 ?? ''}
                onChange={(e) =>
                  setProbeModal({
                    open: true,
                    editing: { ...probeModal.editing!, fallback_v6: e.target.value.trim() || null },
                  })
                }
              />
            </Space>
          </div>
        )}
      </Modal>

      {/* AdBlock Modal */}
      <Modal
        title="配置广告过滤规则"
        width={680}
        open={adModal.open}
        onCancel={() => setAdModal({ open: false, editing: null })}
        onOk={async () => {
          const ed = adModal.editing;
          if (!ed || !ed.name.trim()) return;
          const ok = await saveResources((r) => {
            const idx = r.adblocks.findIndex((x) => x.id === ed.id);
            if (idx >= 0) r.adblocks[idx] = ed;
            else r.adblocks.push(ed);
          });
          if (ok) setAdModal({ open: false, editing: null });
        }}
        okText="保存并热重载"
      >
        {adModal.editing && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            <Input
              addonBefore="名称"
              value={adModal.editing.name}
              onChange={(e) =>
                setAdModal({ open: true, editing: { ...adModal.editing!, name: e.target.value } })
              }
            />
            <div>
              <div style={{ fontSize: 12, color: 'var(--muted)', marginBottom: 4 }}>
                自定义规则
              </div>
              <Input.TextArea
                rows={5}
                value={adModal.editing.rules.join('\n')}
                onChange={(e) =>
                  setAdModal({
                    open: true,
                    editing: {
                      ...adModal.editing!,
                      rules: e.target.value
                        .split('\n')
                        .map((s) => s.trim())
                        .filter(Boolean),
                    },
                  })
                }
              />
            </div>
            {renderSubEditor(adModal.editing.subscriptions, (subs) =>
              setAdModal({ open: true, editing: { ...adModal.editing!, subscriptions: subs } }),
            )}
          </div>
        )}
      </Modal>

      {/* Domain Set Modal */}
      <Modal
        title="配置域名规则集"
        width={680}
        open={dsModal.open}
        onCancel={() => setDsModal({ open: false, editing: null })}
        onOk={async () => {
          const ed = dsModal.editing;
          if (!ed || !ed.name.trim()) return;
          const ok = await saveResources((r) => {
            const idx = r.domain_sets.findIndex((x) => x.id === ed.id);
            if (idx >= 0) r.domain_sets[idx] = ed;
            else r.domain_sets.push(ed);
          });
          if (ok) setDsModal({ open: false, editing: null });
        }}
        okText="保存并热重载"
      >
        {dsModal.editing && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            <Space wrap>
              <Input
                style={{ width: 240 }}
                addonBefore="名称"
                value={dsModal.editing.name}
                onChange={(e) =>
                  setDsModal({ open: true, editing: { ...dsModal.editing!, name: e.target.value } })
                }
              />
              <Select
                style={{ width: 150 }}
                value={dsModal.editing.kind}
                onChange={(v) =>
                  setDsModal({ open: true, editing: { ...dsModal.editing!, kind: v } })
                }
                options={[
                  { value: 'static', label: '静态域名集' },
                  { value: 'classifier', label: '国内外分流集' },
                  { value: 'dynamic', label: '动态学习集' },
                ]}
              />
            </Space>
            {dsModal.editing.kind !== 'dynamic' && (
              <>
                <Input.TextArea
                  rows={5}
                  placeholder="每行一条规则"
                  value={dsModal.editing.rules.join('\n')}
                  onChange={(e) =>
                    setDsModal({
                      open: true,
                      editing: {
                        ...dsModal.editing!,
                        rules: e.target.value
                          .split('\n')
                          .map((s) => s.trim())
                          .filter(Boolean),
                      },
                    })
                  }
                />
                {renderSubEditor(dsModal.editing.subscriptions, (subs) =>
                  setDsModal({
                    open: true,
                    editing: { ...dsModal.editing!, subscriptions: subs },
                  }),
                )}
              </>
            )}
            {dsModal.editing.kind === 'dynamic' && (
              <Space wrap>
                <InputNumber
                  addonBefore="有效期"
                  addonAfter="秒"
                  min={60}
                  value={dsModal.editing.ttl_secs ?? 3600}
                  onChange={(v) =>
                    setDsModal({ open: true, editing: { ...dsModal.editing!, ttl_secs: v ?? 3600 } })
                  }
                />
                <InputNumber
                  addonBefore="最大条目数"
                  min={128}
                  value={dsModal.editing.max_entries ?? 4096}
                  onChange={(v) =>
                    setDsModal({
                      open: true,
                      editing: { ...dsModal.editing!, max_entries: v ?? 4096 },
                    })
                  }
                />
                <Space>
                  <Switch
                    size="small"
                    checked={dsModal.editing.persist_enabled ?? true}
                    onChange={(v) =>
                      setDsModal({
                        open: true,
                        editing: { ...dsModal.editing!, persist_enabled: v },
                      })
                    }
                  />
                  <span>重启持久化</span>
                </Space>
              </Space>
            )}
          </div>
        )}
      </Modal>

      {/* IP Set Modal */}
      <Modal
        title="配置 IP / ASN 规则集"
        width={680}
        open={ipModal.open}
        onCancel={() => setIpModal({ open: false, editing: null })}
        onOk={async () => {
          const ed = ipModal.editing;
          if (!ed || !ed.name.trim()) return;
          const ok = await saveResources((r) => {
            const idx = r.ip_sets.findIndex((x) => x.id === ed.id);
            if (idx >= 0) r.ip_sets[idx] = ed;
            else r.ip_sets.push(ed);
          });
          if (ok) setIpModal({ open: false, editing: null });
        }}
        okText="保存并热重载"
      >
        {ipModal.editing && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            <Input
              addonBefore="名称"
              value={ipModal.editing.name}
              onChange={(e) =>
                setIpModal({ open: true, editing: { ...ipModal.editing!, name: e.target.value } })
              }
            />
            <Input.TextArea
              rows={4}
              placeholder="每行一条 IPv4 / IPv6 网段"
              value={ipModal.editing.cidrs.join('\n')}
              onChange={(e) =>
                setIpModal({
                  open: true,
                  editing: {
                    ...ipModal.editing!,
                    cidrs: e.target.value
                      .split('\n')
                      .map((s) => s.trim())
                      .filter(Boolean),
                  },
                })
              }
            />
            <Input
              addonBefore="目标 ASN"
              placeholder="多个 ASN 逗号分隔，如 4134, 4837, 9808"
              value={ipModal.editing.asns.join(', ')}
              onChange={(e) =>
                setIpModal({
                  open: true,
                  editing: {
                    ...ipModal.editing!,
                    asns: e.target.value
                      .split(/[\s,]+/)
                      .map((s) => Number(s.replace(/^AS/i, '')))
                      .filter((n) => Number.isFinite(n) && n > 0),
                  },
                })
              }
            />
            {renderSubEditor(ipModal.editing.subscriptions, (subs) =>
              setIpModal({ open: true, editing: { ...ipModal.editing!, subscriptions: subs } }),
            )}
          </div>
        )}
      </Modal>

      {/* Cache Config Modal (never exposes dump_file) */}
      <Modal
        title="配置 DNS 缓存"
        open={cacheModal.open}
        onCancel={() => setCacheModal({ open: false, editing: null })}
        onOk={async () => {
          const ed = cacheModal.editing;
          if (!ed || !ed.name.trim()) return;
          const ok = await saveResources((r) => {
            const idx = r.caches.findIndex((x) => x.id === ed.id);
            if (idx >= 0) r.caches[idx] = { ...r.caches[idx], ...ed };
            else r.caches.push(ed);
          });
          if (ok) setCacheModal({ open: false, editing: null });
        }}
        okText="保存并热重载"
      >
        {cacheModal.editing && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            <Input
              addonBefore="名称"
              value={cacheModal.editing.name}
              onChange={(e) =>
                setCacheModal({
                  open: true,
                  editing: { ...cacheModal.editing!, name: e.target.value },
                })
              }
            />
            <Space wrap>
              <InputNumber
                addonBefore="内存上限"
                addonAfter="MiB"
                min={4}
                value={cacheModal.editing.max_memory_mb}
                onChange={(v) =>
                  setCacheModal({
                    open: true,
                    editing: { ...cacheModal.editing!, max_memory_mb: v ?? 64 },
                  })
                }
              />
              <InputNumber
                addonBefore="条目上限"
                min={256}
                value={cacheModal.editing.max_entries}
                onChange={(v) =>
                  setCacheModal({
                    open: true,
                    editing: { ...cacheModal.editing!, max_entries: v ?? 65536 },
                  })
                }
              />
              <InputNumber
                addonBefore="最小 TTL"
                addonAfter="秒"
                min={0}
                value={cacheModal.editing.min_ttl_secs}
                onChange={(v) =>
                  setCacheModal({
                    open: true,
                    editing: { ...cacheModal.editing!, min_ttl_secs: v ?? 30 },
                  })
                }
              />
              <InputNumber
                addonBefore="最大 TTL"
                addonAfter="秒"
                min={1}
                value={cacheModal.editing.max_ttl_secs}
                onChange={(v) =>
                  setCacheModal({
                    open: true,
                    editing: { ...cacheModal.editing!, max_ttl_secs: v ?? 3600 },
                  })
                }
              />
              <InputNumber
                addonBefore="否定缓存 TTL"
                addonAfter="秒"
                min={0}
                value={cacheModal.editing.nodata_fallback_ttl_secs}
                onChange={(v) =>
                  setCacheModal({
                    open: true,
                    editing: { ...cacheModal.editing!, nodata_fallback_ttl_secs: v ?? 60 },
                  })
                }
              />
              <InputNumber
                addonBefore="故障缓存 TTL"
                addonAfter="秒"
                min={0}
                value={cacheModal.editing.failure_ttl_secs}
                onChange={(v) =>
                  setCacheModal({
                    open: true,
                    editing: { ...cacheModal.editing!, failure_ttl_secs: v ?? 30 },
                  })
                }
              />
            </Space>
            <Space wrap>
              <Switch
                checked={cacheModal.editing.prefetch_enabled}
                onChange={(v) =>
                  setCacheModal({
                    open: true,
                    editing: { ...cacheModal.editing!, prefetch_enabled: v },
                  })
                }
              />
              <span>热点记录预刷新</span>
              <InputNumber
                min={1}
                addonBefore="预刷新触发命中数"
                value={cacheModal.editing.prefetch_min_hits}
                onChange={(v) =>
                  setCacheModal({
                    open: true,
                    editing: { ...cacheModal.editing!, prefetch_min_hits: v ?? 3 },
                  })
                }
              />
              <InputNumber
                min={0}
                max={604800}
                addonBefore="乐观缓存宽限"
                addonAfter="秒"
                value={cacheModal.editing.stale_ttl_secs ?? 0}
                onChange={(v) =>
                  setCacheModal({
                    open: true,
                    editing: { ...cacheModal.editing!, stale_ttl_secs: v ?? 0 },
                  })
                }
              />
            </Space>
          </div>
        )}
      </Modal>

      {/* Optimizer Config Modal */}
      <Modal
        title="配置 IP 优选器"
        open={optModal.open}
        onCancel={() => setOptModal({ open: false, editing: null })}
        onOk={async () => {
          const ed = optModal.editing;
          if (!ed || !ed.name.trim()) return;
          const ok = await saveResources((r) => {
            const idx = r.optimizers.findIndex((x) => x.id === ed.id);
            if (idx >= 0) r.optimizers[idx] = ed;
            else r.optimizers.push(ed);
          });
          if (ok) setOptModal({ open: false, editing: null });
        }}
        okText="保存并热重载"
      >
        {optModal.editing && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            <Input
              addonBefore="名称"
              value={optModal.editing.name}
              onChange={(e) =>
                setOptModal({
                  open: true,
                  editing: { ...optModal.editing!, name: e.target.value },
                })
              }
            />
            <Space wrap>
              <Select
                style={{ width: 185 }}
                value={optModal.editing.probe_mode}
                onChange={(v) =>
                  setOptModal({ open: true, editing: { ...optModal.editing!, probe_mode: v } })
                }
                options={Object.entries(PROBE_MODE_LABELS).map(([value, label]) => ({
                  value,
                  label,
                }))}
              />
              <Select
                style={{ width: 175 }}
                value={optModal.editing.dualstack_mode}
                onChange={(v) =>
                  setOptModal({ open: true, editing: { ...optModal.editing!, dualstack_mode: v } })
                }
                options={Object.entries(DUALSTACK_LABELS).map(([value, label]) => ({
                  value,
                  label,
                }))}
              />
              <InputNumber
                addonBefore="测速超时上限"
                addonAfter="ms"
                min={50}
                value={optModal.editing.budget_ms}
                onChange={(v) =>
                  setOptModal({
                    open: true,
                    editing: { ...optModal.editing!, budget_ms: v ?? 350 },
                  })
                }
              />
              <InputNumber
                addonBefore="双栈延迟容差"
                addonAfter="ms"
                min={0}
                value={optModal.editing.latency_threshold_ms}
                onChange={(v) =>
                  setOptModal({
                    open: true,
                    editing: { ...optModal.editing!, latency_threshold_ms: v ?? 20 },
                  })
                }
              />
            </Space>
            <Space>
              <Switch
                checked={optModal.editing.allow_private_targets}
                onChange={(v) =>
                  setOptModal({
                    open: true,
                    editing: { ...optModal.editing!, allow_private_targets: v },
                  })
                }
              />
              <span>允许探测私网地址</span>
            </Space>
          </div>
        )}
      </Modal>

      {/* Rate Limit Modal */}
      <Modal
        title="配置速率限制与 UDP RRL"
        open={rlModal.open}
        onCancel={() => setRlModal({ open: false, editing: null })}
        onOk={async () => {
          const ed = rlModal.editing;
          if (!ed || !ed.name.trim()) return;
          const ok = await saveResources((r) => {
            const idx = r.rate_limits.findIndex((x) => x.id === ed.id);
            if (idx >= 0) r.rate_limits[idx] = ed;
            else r.rate_limits.push(ed);
          });
          if (ok) setRlModal({ open: false, editing: null });
        }}
        okText="保存并热重载"
      >
        {rlModal.editing && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            <Space wrap>
              <Input
                addonBefore="名称"
                style={{ width: 230 }}
                value={rlModal.editing.name}
                onChange={(e) =>
                  setRlModal({ open: true, editing: { ...rlModal.editing!, name: e.target.value } })
                }
              />
              <Select
                style={{ width: 180 }}
                value={rlModal.editing.mode}
                onChange={(v) =>
                  setRlModal({ open: true, editing: { ...rlModal.editing!, mode: v } })
                }
                options={[
                  { value: 'udp_rrl', label: 'UDP 响应限速 (RRL)' },
                  { value: 'ingress_qps', label: '客户端 QPS 限速' },
                ]}
              />
            </Space>
            <Space wrap>
              <InputNumber
                addonBefore="IPv4 聚合掩码 /"
                min={0}
                max={32}
                value={rlModal.editing.v4_prefix}
                onChange={(v) =>
                  setRlModal({
                    open: true,
                    editing: { ...rlModal.editing!, v4_prefix: v ?? 24 },
                  })
                }
              />
              <InputNumber
                addonBefore="IPv6 聚合掩码 /"
                min={0}
                max={128}
                value={rlModal.editing.v6_prefix}
                onChange={(v) =>
                  setRlModal({
                    open: true,
                    editing: { ...rlModal.editing!, v6_prefix: v ?? 56 },
                  })
                }
              />
              <InputNumber
                addonBefore="最大客户端追踪数"
                min={256}
                value={rlModal.editing.max_buckets}
                onChange={(v) =>
                  setRlModal({
                    open: true,
                    editing: { ...rlModal.editing!, max_buckets: v ?? 65536 },
                  })
                }
              />
            </Space>
            {rlModal.editing.mode === 'udp_rrl' ? (
              <Space wrap>
                <InputNumber
                  addonBefore="响应上限"
                  addonAfter="次/秒"
                  min={0}
                  value={rlModal.editing.responses_per_second}
                  onChange={(v) =>
                    setRlModal({
                      open: true,
                      editing: { ...rlModal.editing!, responses_per_second: v ?? 0 },
                    })
                  }
                />
                <InputNumber
                  addonBefore="NXDOMAIN 上限"
                  addonAfter="次/秒"
                  min={0}
                  value={rlModal.editing.nxdomains_per_second ?? 0}
                  onChange={(v) =>
                    setRlModal({
                      open: true,
                      editing: { ...rlModal.editing!, nxdomains_per_second: v ?? 0 },
                    })
                  }
                />
                <InputNumber
                  addonBefore="错误响应上限"
                  addonAfter="次/秒"
                  min={0}
                  value={rlModal.editing.errors_per_second ?? 0}
                  onChange={(v) =>
                    setRlModal({
                      open: true,
                      editing: { ...rlModal.editing!, errors_per_second: v ?? 0 },
                    })
                  }
                />
                <InputNumber
                  addonBefore="统计窗口"
                  addonAfter="秒"
                  min={1}
                  max={60}
                  value={rlModal.editing.window_secs}
                  onChange={(v) =>
                    setRlModal({
                      open: true,
                      editing: { ...rlModal.editing!, window_secs: v ?? 5 },
                    })
                  }
                />
                <InputNumber
                  addonBefore="TC=1 截断比例"
                  min={0}
                  max={100}
                  value={rlModal.editing.slip}
                  onChange={(v) =>
                    setRlModal({
                      open: true,
                      editing: { ...rlModal.editing!, slip: v ?? 2 },
                    })
                  }
                />
              </Space>
            ) : (
              <Space>
                <InputNumber
                  addonBefore="速率上限"
                  addonAfter="次/秒"
                  min={0}
                  value={rlModal.editing.qps}
                  onChange={(v) =>
                    setRlModal({ open: true, editing: { ...rlModal.editing!, qps: v ?? 0 } })
                  }
                />
                <InputNumber
                  addonBefore="突发令牌数"
                  min={0}
                  value={rlModal.editing.burst}
                  onChange={(v) =>
                    setRlModal({ open: true, editing: { ...rlModal.editing!, burst: v ?? 0 } })
                  }
                />
              </Space>
            )}
            <Select
              mode="tags"
              placeholder="白名单网段"
              value={rlModal.editing.allowlist}
              onChange={(vals) =>
                setRlModal({ open: true, editing: { ...rlModal.editing!, allowlist: vals } })
              }
            />
          </div>
        )}
      </Modal>

      {/* Cache Entries Drawer */}
      <Drawer
        title={`缓存条目 · ${cacheDrawer.title}`}
        width={680}
        open={cacheDrawer.open}
        onClose={() => setCacheDrawer({ open: false, id: '', title: '', filter: '', items: [] })}
        extra={
          <Button
            size="small"
            className="rigel-btn rigel-btn-danger"
            onClick={() => confirmFlushCache(cacheDrawer.id, cacheDrawer.title)}
          >
            清空全部
          </Button>
        }
      >
        <Space style={{ marginBottom: 12 }}>
          <Input
            style={{ width: 260 }}
            placeholder="按域名筛选"
            value={cacheDrawer.filter}
            onChange={(e) => setCacheDrawer({ ...cacheDrawer, filter: e.target.value })}
            onPressEnter={() =>
              openCacheEntries(cacheDrawer.id, cacheDrawer.title, cacheDrawer.filter)
            }
          />
          <Button
            size="small"
            className="rigel-btn"
            onClick={() => openCacheEntries(cacheDrawer.id, cacheDrawer.title, cacheDrawer.filter)}
          >
            查询
          </Button>
        </Space>
        <Table
          size="small"
          rowKey="key"
          dataSource={cacheDrawer.items}
          columns={[
            {
              title: '域名',
              dataIndex: 'qname',
              render: (v: string) => <span className="mono">{v}</span>,
            },
            { title: '类型', dataIndex: 'qtype', width: 70 },
            {
              title: '剩余 TTL',
              dataIndex: 'remaining_ttl_secs',
              width: 110,
              render: (v: number) => <span className="numeric">{formatDuration(v)}</span>,
            },
            { title: '命中次数', dataIndex: 'hits', width: 85 },
            {
              title: '操作',
              width: 80,
              render: (_, r) => (
                <Button
                  size="small"
                  type="link"
                  danger
                  onClick={() => confirmFlushCache(cacheDrawer.id, cacheDrawer.title, r.qname)}
                >
                  清除
                </Button>
              ),
            },
          ]}
        />
      </Drawer>

      {/* Optimizer Probes Drawer */}
      <Drawer
        title={`测速缓存 · ${optDrawer.title}`}
        width={560}
        open={optDrawer.open}
        onClose={() => setOptDrawer({ open: false, id: '', title: '', items: [] })}
        extra={
          <Button
            size="small"
            className="rigel-btn rigel-btn-danger"
            onClick={async () => {
              const res = await api.flushOptimizer(optDrawer.id);
              message.success(`已清除 ${res.removed} 条测速记录`);
              setOptDrawer({ ...optDrawer, items: [] });
            }}
          >
            清空测速缓存
          </Button>
        }
      >
        <Table
          size="small"
          rowKey="ip"
          dataSource={optDrawer.items}
          columns={[
            { title: 'IP 地址', dataIndex: 'ip', render: (v: string) => <span className="mono">{v}</span> },
            {
              title: '探测延迟',
              dataIndex: 'rtt_ms',
              render: (v: number | null, r) =>
                r.reachable ? formatLatency(v) : <Tag color="red">不可达</Tag>,
            },
            {
              title: '探测方式',
              dataIndex: 'method',
              width: 90,
              render: (v: string) => v.toUpperCase(),
            },
            {
              title: '已缓存时长',
              dataIndex: 'age_secs',
              width: 110,
              render: (v: number) => <span className="numeric">{formatDuration(v)}</span>,
            },
          ]}
        />
      </Drawer>

      {/* Dynamic Route Learning Chain History Drawer */}
      <Drawer
        title={`路由学习变更历史 · ${historyDrawer.title}`}
        width={760}
        open={historyDrawer.open}
        onClose={() =>
          setHistoryDrawer({ open: false, id: '', title: '', filter: '', items: [] })
        }
      >
        <Space style={{ marginBottom: 12 }}>
          <Input
            allowClear
            style={{ width: 280 }}
            placeholder="按域名或后缀筛选"
            value={historyDrawer.filter}
            onChange={(e) => setHistoryDrawer({ ...historyDrawer, filter: e.target.value })}
            onPressEnter={async () => {
              const res = await api.getDomainSetHistory(
                historyDrawer.id,
                historyDrawer.filter,
                150,
              );
              setHistoryDrawer((prev) => ({ ...prev, items: res.items }));
            }}
          />
          <Button
            className="rigel-btn rigel-btn-primary"
            onClick={async () => {
              const res = await api.getDomainSetHistory(
                historyDrawer.id,
                historyDrawer.filter,
                150,
              );
              setHistoryDrawer((prev) => ({ ...prev, items: res.items }));
            }}
          >
            查询
          </Button>
        </Space>
        <Table
          size="small"
          rowKey="id"
          pagination={{ pageSize: 15 }}
          dataSource={historyDrawer.items}
          columns={[
            {
              title: '域名',
              dataIndex: 'domain',
              render: (v: string) => <span className="mono">{v}</span>,
            },
            {
              title: '状态',
              width: 90,
              render: (_, r) =>
                r.valid_to_ms == null ? (
                  <Tag color="green">生效中</Tag>
                ) : (
                  <Tag>{r.route_state === 'cleared' ? '已清除' : '已切换'}</Tag>
                ),
            },
            { title: '触发原因', dataIndex: 'reason', width: 150 },
            {
              title: '命中',
              dataIndex: 'hits',
              width: 70,
              render: (v: number) => <span className="numeric">{formatCount(v)}</span>,
            },
            {
              title: '生效时间',
              width: 165,
              render: (_, r) => (
                <span className="numeric" style={{ fontSize: 12 }}>
                  {new Date(r.valid_from_ms).toLocaleString()}
                </span>
              ),
            },
            {
              title: '结束时间',
              width: 165,
              render: (_, r) => (
                <span className="numeric" style={{ fontSize: 12, color: 'var(--faint)' }}>
                  {r.valid_to_ms != null ? new Date(r.valid_to_ms).toLocaleString() : '当前有效'}
                </span>
              ),
            },
          ]}
        />
      </Drawer>
    </div>
  );
}
