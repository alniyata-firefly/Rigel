import { useEffect, useState } from 'react';
import {
  Button,
  Drawer,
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
  Globe,
  HardDrive,
  PauseCircle,
  PlayCircle,
  Plus,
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
  DeviceProfile,
  DomainSetConfig,
  IpProbeView,
  IpSetConfig,
  LocalDnsConfig,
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

const RR_TYPES = ['A', 'AAAA', 'CNAME', 'TXT', 'PTR', 'MX', 'SRV', 'CAA', 'HTTPS', 'SVCB'];
const SUB_FORMATS = ['auto', 'text', 'json', 'geosite', 'geoip', 'mmdb', 'srs', 'china_operator_ip'];

function cloneCfg(cfg: RigelConfig): RigelConfig {
  return structuredClone(cfg);
}

export default function ResourcesPage({ config, overview, onSaveConfig, onRefresh }: Props) {
  const [tab, setTab] = useState('upstreams');

  // --- Upstreams modal ---
  const [upModal, setUpModal] = useState<{ open: boolean; editing: UpstreamGroupConfig | null }>({
    open: false,
    editing: null,
  });

  // --- Rulesets modals & runtime tests ---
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

  // --- Local DNS modal & devices ---
  const [localModal, setLocalModal] = useState<{ open: boolean; editing: LocalDnsConfig | null }>({
    open: false,
    editing: null,
  });
  const [devicesDrawer, setDevicesDrawer] = useState<{
    open: boolean;
    id: string;
    items: DeviceProfile[];
  }>({ open: false, id: '', items: [] });

  // --- Cache & Optimizer modals + runtime inspect ---
  const [cacheModal, setCacheModal] = useState<{ open: boolean; editing: CacheConfig | null }>({
    open: false,
    editing: null,
  });
  const [cacheDrawer, setCacheDrawer] = useState<{
    open: boolean;
    id: string;
    filter: string;
    items: CacheEntryView[];
  }>({ open: false, id: '', filter: '', items: [] });
  const [optModal, setOptModal] = useState<{ open: boolean; editing: OptimizerConfig | null }>({
    open: false,
    editing: null,
  });
  const [optDrawer, setOptDrawer] = useState<{
    open: boolean;
    id: string;
    items: IpProbeView[];
  }>({ open: false, id: '', items: [] });

  // --- Rate limits modal ---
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

  // ============================================================================
  // Upstreams Tab
  // ============================================================================
  const upStatusMap = new Map<string, UpstreamGroupStatus>();
  for (const g of overview?.resources.upstreams ?? []) upStatusMap.set(g.id, g);

  const openNewUpstream = () =>
    setUpModal({
      open: true,
      editing: {
        id: `up_${Date.now().toString(36).slice(-4)}`,
        name: '新上游组',
        concurrent: 2,
        selection: 'prefer_positive',
        ecs_refresh_secs: 1800,
        respect_client_ecs_privacy: true,
        servers: [
          {
            id: 'srv_1',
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
    if (!ed || !ed.id.trim()) return;
    const ok = await saveResources((r) => {
      const idx = r.upstreams.findIndex((u) => u.id === ed.id);
      if (idx >= 0) r.upstreams[idx] = ed;
      else r.upstreams.push(ed);
    });
    if (ok) setUpModal({ open: false, editing: null });
  };

  // ============================================================================
  // Cache Entries Inspect & Confirmed Flush
  // ============================================================================
  const openCacheEntries = async (id: string, filter = '') => {
    try {
      const res = await api.getCacheEntries(id, 150, filter);
      setCacheDrawer({ open: true, id, filter, items: res.items });
    } catch (err) {
      message.error(err instanceof Error ? err.message : '读取缓存条目失败');
    }
  };

  const confirmFlushCache = (id: string, domain?: string) => {
    Modal.confirm({
      title: domain ? `清理域名缓存 (${domain})` : `清空缓存 (${id})`,
      content: domain
        ? `确认清理缓存实例 ${id} 中域名 ${domain} 的全部记录？`
        : `确认清空缓存实例 ${id} 中的全部缓存条目？该操作不可撤销。`,
      okText: '确认清空',
      cancelText: '取消',
      okButtonProps: { danger: true },
      onOk: async () => {
        const res = await api.flushCache(id, domain);
        message.success(`已清理 ${res.removed} 条缓存`);
        await onRefresh();
        if (cacheDrawer.open && cacheDrawer.id === id) {
          await openCacheEntries(id, cacheDrawer.filter);
        }
      },
    });
  };

  // ============================================================================
  // Subscriptions Editor helper
  // ============================================================================
  const renderSubEditor = (
    subs: SubscriptionSource[],
    onChange: (next: SubscriptionSource[]) => void,
  ) => (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
        <span style={{ fontSize: 12.5, fontWeight: 550 }}>远程订阅源（支持 .txt / .dat / .mmdb / .srs）</span>
        <Button
          size="small"
          className="rigel-btn"
          icon={<Plus size={12} />}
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
              placeholder="名称"
              value={s.name}
              onChange={(e) => {
                const next = [...subs];
                next[idx] = { ...s, name: e.target.value };
                onChange(next);
              }}
            />
            <Select
              size="small"
              style={{ width: 130 }}
              value={s.format || 'auto'}
              onChange={(v) => {
                const next = [...subs];
                next[idx] = { ...s, format: v };
                onChange(next);
              }}
              options={SUB_FORMATS.map((f) => ({ value: f, label: f }))}
            />
            <Input
              size="small"
              style={{ width: 110 }}
              placeholder="标签 selector"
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
              placeholder="订阅 URL (https://...)"
              value={s.url}
              onChange={(e) => {
                const next = [...subs];
                next[idx] = { ...s, url: e.target.value };
                onChange(next);
              }}
            />
            <InputNumber
              size="small"
              style={{ width: 130 }}
              min={300}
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
                <Server size={14} />
                <span>上游服务器 ({config.resources.upstreams.length})</span>
              </Space>
            ),
            children: (
              <>
                <div className="section-header">
                  <div className="section-title">上游服务器组</div>
                  <Button
                    className="rigel-btn rigel-btn-primary"
                    icon={<Plus size={14} />}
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
                      title: '标识 / 名称',
                      render: (_, r) => (
                        <div>
                          <div style={{ fontWeight: 600 }}>{r.name || r.id}</div>
                          <div className="mono" style={{ fontSize: 11.5, color: 'var(--faint)' }}>
                            {r.id}
                          </div>
                        </div>
                      ),
                    },
                    {
                      title: '策略 / 并发',
                      render: (_, r) => (
                        <Space size={6}>
                          <Tag>{r.selection}</Tag>
                          <span className="numeric">并发 {r.concurrent}</span>
                        </Space>
                      ),
                    },
                    {
                      title: '服务器节点',
                      render: (_, r) => (
                        <div style={{ display: 'flex', flexDirection: 'column', gap: 3 }}>
                          {r.servers.map((s) => (
                            <div key={s.id} className="mono" style={{ fontSize: 12 }}>
                              {s.addr}
                              {s.proxy && <Tag style={{ marginLeft: 6 }}>代理</Tag>}
                              {s.bind_interface && <Tag style={{ marginLeft: 4 }}>{s.bind_interface}</Tag>}
                              {s.ecs_probe_url && <Tag color="blue" style={{ marginLeft: 4 }}>动态 ECS</Tag>}
                            </div>
                          ))}
                        </div>
                      ),
                    },
                    {
                      title: '实时延迟',
                      width: 140,
                      render: (_, r) => {
                        const st = upStatusMap.get(r.id);
                        if (!st) return '—';
                        return (
                          <div className="numeric" style={{ fontSize: 12 }}>
                            {st.upstreams.map((u) => (
                              <div key={u.id}>
                                {u.id}: {formatLatency(u.ewma_rtt_ms)}
                              </div>
                            ))}
                          </div>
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
                            探测 ECS
                          </Button>
                          <Button
                            size="small"
                            className="rigel-btn rigel-btn-danger"
                            onClick={() =>
                              Modal.confirm({
                                title: `删除上游组 ${r.id}`,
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
            key: 'rulesets',
            label: (
              <Space size={6}>
                <Shield size={14} />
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
                      icon={<Plus size={13} />}
                      onClick={() =>
                        setAdModal({
                          open: true,
                          editing: {
                            id: `ad_${Date.now().toString(36).slice(-4)}`,
                            name: '广告规则',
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
                        title: 'CNAME 伪装',
                        width: 100,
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
                        title: '名称 / ID',
                        render: (_, r) => (
                          <div>
                            <div style={{ fontWeight: 600 }}>{r.name || r.id}</div>
                            <div className="mono" style={{ fontSize: 11.5, color: 'var(--faint)' }}>
                              {r.id}
                            </div>
                          </div>
                        ),
                      },
                      {
                        title: '规则 / 订阅状态',
                        render: (_, r) => {
                          const st = (overview?.resources.adblocks ?? []).find((x) => x.id === r.id);
                          const paused = Number(st?.paused_remaining_secs ?? 0);
                          const subs = (st?.subscriptions as SubscriptionStatus[] | undefined) ?? [];
                          return (
                            <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
                              <Space size={6}>
                                <Tag>内联 {r.rules.length} 条</Tag>
                                <Tag>总计 {formatCount(Number(st?.total_rules ?? 0))} 条</Tag>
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
                              <Button
                                size="small"
                                className="rigel-btn"
                                icon={<RefreshCw size={12} />}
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
                              {paused > 0 ? (
                                <Button
                                  size="small"
                                  className="rigel-btn rigel-btn-primary"
                                  icon={<PlayCircle size={12} />}
                                  onClick={async () => {
                                    await api.pauseAdblock(r.id, 0);
                                    message.success('已恢复广告拦截');
                                    await onRefresh();
                                  }}
                                >
                                  恢复
                                </Button>
                              ) : (
                                <Button
                                  size="small"
                                  className="rigel-btn"
                                  icon={<PauseCircle size={12} />}
                                  onClick={async () => {
                                    await api.pauseAdblock(r.id, 900);
                                    message.success('已临时暂停广告拦截 15 分钟');
                                    await onRefresh();
                                  }}
                                >
                                  暂停15分
                                </Button>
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
                      icon={<Plus size={13} />}
                      onClick={() =>
                        setDsModal({
                          open: true,
                          editing: {
                            id: `ds_${Date.now().toString(36).slice(-4)}`,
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
                        title: '名称 / ID',
                        render: (_, r) => (
                          <div>
                            <div style={{ fontWeight: 600 }}>{r.name || r.id}</div>
                            <div className="mono" style={{ fontSize: 11.5, color: 'var(--faint)' }}>
                              {r.id}
                            </div>
                          </div>
                        ),
                      },
                      {
                        title: '类型',
                        width: 110,
                        render: (_, r) => (
                          <Tag color={r.kind === 'dynamic' ? 'purple' : r.kind === 'classifier' ? 'blue' : 'default'}>
                            {r.kind === 'dynamic' ? '动态学习' : r.kind === 'classifier' ? '分流器' : '静态集合'}
                          </Tag>
                        ),
                      },
                      {
                        title: '规则 / 订阅',
                        render: (_, r) => (
                          <Space size={6}>
                            <span>内联 {r.rules.length} 条</span>
                            <span>订阅 {r.subscriptions.length} 个</span>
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
                              <Button
                                size="small"
                                className="rigel-btn"
                                onClick={async () => {
                                  const res = await api.clearLearned(r.id);
                                  message.success(`已清空 ${res.cleared} 条学习记录`);
                                }}
                              >
                                清空学习
                              </Button>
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
                      icon={<Plus size={13} />}
                      onClick={() =>
                        setIpModal({
                          open: true,
                          editing: {
                            id: `ip_${Date.now().toString(36).slice(-4)}`,
                            name: '新 IP / ASN 集',
                            cidrs: [],
                            asns: [],
                            asn_entries: [],
                            subscriptions: [],
                            update_interval_secs: 86400,
                          },
                        })
                      }
                    >
                      新增 IP 集
                    </Button>
                  </div>
                  <Table
                    size="small"
                    rowKey="id"
                    pagination={false}
                    dataSource={config.resources.ip_sets}
                    columns={[
                      {
                        title: '名称 / ID',
                        render: (_, r) => (
                          <div>
                            <div style={{ fontWeight: 600 }}>{r.name || r.id}</div>
                            <div className="mono" style={{ fontSize: 11.5, color: 'var(--faint)' }}>
                              {r.id}
                            </div>
                          </div>
                        ),
                      },
                      {
                        title: '网段 / ASN / 订阅',
                        render: (_, r) => (
                          <Space size={6}>
                            <Tag>CIDR {r.cidrs.length}</Tag>
                            <Tag>目标 ASN {r.asns.length}</Tag>
                            <Tag>订阅 {r.subscriptions.length}</Tag>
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
                      style={{ width: 240 }}
                      value={testInput}
                      onChange={(e) => setTestInput(e.target.value)}
                      placeholder="输入域名或 IP 快速命中测试"
                    />
                    {config.resources.adblocks[0] && (
                      <Button
                        size="small"
                        className="rigel-btn"
                        icon={<Search size={12} />}
                        onClick={async () => {
                          const res = await api.testRuleset('adblock', config.resources.adblocks[0].id, {
                            domain: testInput,
                          });
                          setTestResult(JSON.stringify(res));
                        }}
                      >
                        测广告规则
                      </Button>
                    )}
                    {config.resources.domain_sets[0] && (
                      <Button
                        size="small"
                        className="rigel-btn"
                        icon={<Search size={12} />}
                        onClick={async () => {
                          const res = await api.testRuleset(
                            'domain_set',
                            config.resources.domain_sets[0].id,
                            { domain: testInput },
                          );
                          setTestResult(JSON.stringify(res));
                        }}
                      >
                        测域名集
                      </Button>
                    )}
                    {config.resources.ip_sets[0] && (
                      <Button
                        size="small"
                        className="rigel-btn"
                        icon={<Search size={12} />}
                        onClick={async () => {
                          const res = await api.testRuleset('ip_set', config.resources.ip_sets[0].id, {
                            ip: testInput,
                          });
                          setTestResult(JSON.stringify(res));
                        }}
                      >
                        测 IP / ASN 集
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
            key: 'local_dns',
            label: (
              <Space size={6}>
                <Globe size={14} />
                <span>本地解析 ({config.resources.local_dns.length})</span>
              </Space>
            ),
            children: (
              <>
                <div className="section-header">
                  <div className="section-title">局域网解析与设备发现</div>
                  <Button
                    className="rigel-btn rigel-btn-primary"
                    icon={<Plus size={14} />}
                    onClick={() =>
                      setLocalModal({
                        open: true,
                        editing: {
                          id: `lan_${Date.now().toString(36).slice(-4)}`,
                          name: '局域网本地解析',
                          domain_suffix: 'lan',
                          records: [],
                          hosts_files: [],
                          dhcp_leases_files: [],
                          static_devices: {},
                          enable_arp_ndp: true,
                          enable_mdns: false,
                          enable_llmnr: false,
                          ttl: 60,
                          block_private_ptr: true,
                          block_unqualified: true,
                        },
                      })
                    }
                  >
                    新增本地解析
                  </Button>
                </div>
                <Table
                  size="small"
                  rowKey="id"
                  pagination={false}
                  dataSource={config.resources.local_dns}
                  columns={[
                    {
                      title: '隐私盾',
                      width: 82,
                      render: (_, r) => (
                        <Switch
                          size="small"
                          checked={r.block_private_ptr}
                          onChange={(v) =>
                            saveResources((res) => {
                              const t = res.local_dns.find((x) => x.id === r.id);
                              if (t) t.block_private_ptr = v;
                            })
                          }
                        />
                      ),
                    },
                    {
                      title: '名称 / 后缀',
                      render: (_, r) => (
                        <div>
                          <div style={{ fontWeight: 600 }}>{r.name || r.id}</div>
                          <div className="mono" style={{ fontSize: 11.5, color: 'var(--faint)' }}>
                            *.{r.domain_suffix} · TTL {r.ttl}s
                          </div>
                        </div>
                      ),
                    },
                    {
                      title: '静态记录 & 设备发现源',
                      render: (_, r) => (
                        <Space wrap size={5}>
                          <Tag>记录 {r.records.length} 条</Tag>
                          {r.hosts_files.length > 0 && <Tag>Hosts {r.hosts_files.length}</Tag>}
                          {r.dhcp_leases_files.length > 0 && <Tag color="blue">DHCP 租约</Tag>}
                          {r.enable_arp_ndp && <Tag color="cyan">ARP/NDP</Tag>}
                          {r.enable_mdns && <Tag color="green">mDNS</Tag>}
                          {r.enable_llmnr && <Tag color="purple">LLMNR</Tag>}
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
                            onClick={() => setLocalModal({ open: true, editing: structuredClone(r) })}
                          >
                            编辑
                          </Button>
                          <Button
                            size="small"
                            className="rigel-btn"
                            onClick={async () => {
                              const res = await api.getLocalDevices(r.id);
                              setDevicesDrawer({ open: true, id: r.id, items: res.items });
                            }}
                          >
                            已发现设备
                          </Button>
                          <Button
                            size="small"
                            className="rigel-btn rigel-btn-danger"
                            onClick={() =>
                              saveResources((res) => {
                                res.local_dns = res.local_dns.filter((x) => x.id !== r.id);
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
            key: 'cache_opt',
            label: (
              <Space size={6}>
                <Database size={14} />
                <span>
                  缓存与优选 ({config.resources.caches.length + config.resources.optimizers.length})
                </span>
              </Space>
            ),
            children: (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
                <div>
                  <div className="section-header">
                    <div className="section-title">响应缓存实例</div>
                    <Button
                      size="small"
                      className="rigel-btn rigel-btn-primary"
                      icon={<Plus size={13} />}
                      onClick={() =>
                        setCacheModal({
                          open: true,
                          editing: {
                            id: `cache_${Date.now().toString(36).slice(-4)}`,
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
                        title: '主动预热',
                        width: 90,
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
                        title: '名称 / ID',
                        render: (_, r) => (
                          <div>
                            <div style={{ fontWeight: 600 }}>{r.name || r.id}</div>
                            <div className="mono" style={{ fontSize: 11.5, color: 'var(--faint)' }}>
                              {r.id}
                            </div>
                          </div>
                        ),
                      },
                      {
                        title: '容量 / TTL 范围',
                        render: (_, r) => (
                          <span className="numeric">
                            {r.max_memory_mb} MiB · {formatCount(r.max_entries)} 条 · TTL {r.min_ttl_secs}s~
                            {r.max_ttl_secs}s
                          </span>
                        ),
                      },
                      {
                        title: '实时占用',
                        width: 150,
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
                              onClick={() => openCacheEntries(r.id)}
                            >
                              浏览条目
                            </Button>
                            <Button
                              size="small"
                              className="rigel-btn rigel-btn-danger"
                              onClick={() => confirmFlushCache(r.id)}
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
                      icon={<Plus size={13} />}
                      onClick={() =>
                        setOptModal({
                          open: true,
                          editing: {
                            id: `opt_${Date.now().toString(36).slice(-4)}`,
                            name: '新优选优化器',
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
                      新增优选器
                    </Button>
                  </div>
                  <Table
                    size="small"
                    rowKey="id"
                    pagination={false}
                    dataSource={config.resources.optimizers}
                    columns={[
                      {
                        title: 'IP 优选',
                        width: 84,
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
                        title: '名称 / ID',
                        render: (_, r) => (
                          <div>
                            <div style={{ fontWeight: 600 }}>{r.name || r.id}</div>
                            <div className="mono" style={{ fontSize: 11.5, color: 'var(--faint)' }}>
                              {r.id}
                            </div>
                          </div>
                        ),
                      },
                      {
                        title: '探测模式 / 双栈策略',
                        render: (_, r) => (
                          <Space size={6}>
                            <Tag>{r.probe_mode}</Tag>
                            <Tag color="blue">{r.dualstack_mode}</Tag>
                            <span className="numeric">预算 {r.budget_ms} ms</span>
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
                                setOptDrawer({ open: true, id: r.id, items: res.items });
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
                <Gauge size={14} />
                <span>限速与防护 ({config.resources.rate_limits.length})</span>
              </Space>
            ),
            children: (
              <>
                <div className="section-header">
                  <div className="section-title">入口限速与 UDP RRL 放大防护</div>
                  <Button
                    className="rigel-btn rigel-btn-primary"
                    icon={<Plus size={14} />}
                    onClick={() =>
                      setRlModal({
                        open: true,
                        editing: {
                          id: `rl_${Date.now().toString(36).slice(-4)}`,
                          name: '新限速防护',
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
                    新增限速策略
                  </Button>
                </div>
                <Table
                  size="small"
                  rowKey="id"
                  pagination={false}
                  dataSource={config.resources.rate_limits}
                  columns={[
                    {
                      title: '名称 / ID',
                      render: (_, r) => (
                        <div>
                          <div style={{ fontWeight: 600 }}>{r.name || r.id}</div>
                          <div className="mono" style={{ fontSize: 11.5, color: 'var(--faint)' }}>
                            {r.id}
                          </div>
                        </div>
                      ),
                    },
                    {
                      title: '防护模式',
                      width: 120,
                      render: (_, r) => (
                        <Tag color={r.mode === 'udp_rrl' ? 'blue' : 'purple'}>
                          {r.mode === 'udp_rrl' ? 'UDP RRL' : '入口 QPS'}
                        </Tag>
                      ),
                    },
                    {
                      title: '掩码聚合 / 阈值',
                      render: (_, r) =>
                        r.mode === 'udp_rrl' ? (
                          <span className="numeric">
                            IPv4 /{r.v4_prefix} · IPv6 /{r.v6_prefix} · {r.responses_per_second} RPS ·
                            滑窗 {r.window_secs}s · Slip 1/{r.slip}
                          </span>
                        ) : (
                          <span className="numeric">
                            IPv4 /{r.v4_prefix} · IPv6 /{r.v6_prefix} · {r.qps} QPS · 突发 {r.burst}
                          </span>
                        ),
                    },
                    {
                      title: '丢弃 / TC=1 计数',
                      width: 150,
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
                      width: 160,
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
                style={{ width: 170 }}
                addonBefore="ID"
                value={upModal.editing.id}
                onChange={(e) =>
                  setUpModal({ open: true, editing: { ...upModal.editing!, id: e.target.value } })
                }
              />
              <Input
                style={{ width: 200 }}
                addonBefore="名称"
                value={upModal.editing.name}
                onChange={(e) =>
                  setUpModal({ open: true, editing: { ...upModal.editing!, name: e.target.value } })
                }
              />
              <Select
                style={{ width: 160 }}
                value={upModal.editing.selection}
                onChange={(v) =>
                  setUpModal({ open: true, editing: { ...upModal.editing!, selection: v } })
                }
                options={[
                  { value: 'prefer_positive', label: '优先有效应答' },
                  { value: 'fastest', label: '最快响应优先' },
                  { value: 'balanced', label: 'EWMA 均衡' },
                  { value: 'consensus', label: '一致校验' },
                ]}
              />
              <InputNumber
                min={1}
                max={16}
                addonBefore="并发"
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
                icon={<Plus size={12} />}
                onClick={() =>
                  setUpModal({
                    open: true,
                    editing: {
                      ...upModal.editing!,
                      servers: [
                        ...upModal.editing!.servers,
                        {
                          id: `srv_${upModal.editing!.servers.length + 1}`,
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
                <Space wrap>
                  <Input
                    size="small"
                    style={{ width: 120 }}
                    placeholder="节点 ID"
                    value={srv.id}
                    onChange={(e) => {
                      const next = [...upModal.editing!.servers];
                      next[idx] = { ...srv, id: e.target.value };
                      setUpModal({ open: true, editing: { ...upModal.editing!, servers: next } });
                    }}
                  />
                  <Input
                    size="small"
                    style={{ width: 290 }}
                    placeholder="udp:// tcp:// tls:// https:// h3:// quic://"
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
                    icon={<Trash2 size={13} />}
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
                    style={{ width: 210 }}
                    placeholder="代理 socks5:// 或 http://"
                    value={srv.proxy ?? ''}
                    onChange={(e) => {
                      const next = [...upModal.editing!.servers];
                      next[idx] = { ...srv, proxy: e.target.value || null };
                      setUpModal({ open: true, editing: { ...upModal.editing!, servers: next } });
                    }}
                  />
                  <Input
                    size="small"
                    style={{ width: 120 }}
                    placeholder="绑定网卡名"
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
                    placeholder="源出口 IP"
                    value={srv.bind_ip ?? ''}
                    onChange={(e) => {
                      const next = [...upModal.editing!.servers];
                      next[idx] = { ...srv, bind_ip: e.target.value || null };
                      setUpModal({ open: true, editing: { ...upModal.editing!, servers: next } });
                    }}
                  />
                  <Input
                    size="small"
                    style={{ width: 180 }}
                    placeholder="静态 ECS 或探测 URL"
                    value={srv.ecs ?? srv.ecs_probe_url ?? ''}
                    onChange={(e) => {
                      const v = e.target.value.trim();
                      const next = [...upModal.editing!.servers];
                      next[idx] = v.startsWith('http')
                        ? { ...srv, ecs: null, ecs_probe_url: v }
                        : { ...srv, ecs: v || null, ecs_probe_url: null };
                      setUpModal({ open: true, editing: { ...upModal.editing!, servers: next } });
                    }}
                  />
                </Space>
              </div>
            ))}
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
          if (!ed || !ed.id.trim()) return;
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
            <Space>
              <Input
                addonBefore="ID"
                value={adModal.editing.id}
                onChange={(e) =>
                  setAdModal({ open: true, editing: { ...adModal.editing!, id: e.target.value } })
                }
              />
              <Input
                addonBefore="名称"
                value={adModal.editing.name}
                onChange={(e) =>
                  setAdModal({ open: true, editing: { ...adModal.editing!, name: e.target.value } })
                }
              />
            </Space>
            <div>
              <div style={{ fontSize: 12, color: 'var(--muted)', marginBottom: 4 }}>
                内联 AdGuard 规则（每行一条，支持 ||domain^、@@放行、$dnsrewrite=）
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
          if (!ed || !ed.id.trim()) return;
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
                addonBefore="ID"
                value={dsModal.editing.id}
                onChange={(e) =>
                  setDsModal({ open: true, editing: { ...dsModal.editing!, id: e.target.value } })
                }
              />
              <Input
                addonBefore="名称"
                value={dsModal.editing.name}
                onChange={(e) =>
                  setDsModal({ open: true, editing: { ...dsModal.editing!, name: e.target.value } })
                }
              />
              <Select
                style={{ width: 130 }}
                value={dsModal.editing.kind}
                onChange={(v) =>
                  setDsModal({ open: true, editing: { ...dsModal.editing!, kind: v } })
                }
                options={[
                  { value: 'static', label: '静态集合' },
                  { value: 'classifier', label: '国内外分流器' },
                  { value: 'dynamic', label: '动态学习集' },
                ]}
              />
            </Space>
            {dsModal.editing.kind !== 'dynamic' && (
              <>
                <Input.TextArea
                  rows={5}
                  placeholder="每行一条规则，如 domain:qq.com / full:a.com / regexp:^api-"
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
              <Space>
                <InputNumber
                  addonBefore="TTL"
                  addonAfter="秒"
                  min={60}
                  value={dsModal.editing.ttl_secs ?? 3600}
                  onChange={(v) =>
                    setDsModal({ open: true, editing: { ...dsModal.editing!, ttl_secs: v ?? 3600 } })
                  }
                />
                <InputNumber
                  addonBefore="上限条数"
                  min={128}
                  value={dsModal.editing.max_entries ?? 4096}
                  onChange={(v) =>
                    setDsModal({
                      open: true,
                      editing: { ...dsModal.editing!, max_entries: v ?? 4096 },
                    })
                  }
                />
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
          if (!ed || !ed.id.trim()) return;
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
            <Space>
              <Input
                addonBefore="ID"
                value={ipModal.editing.id}
                onChange={(e) =>
                  setIpModal({ open: true, editing: { ...ipModal.editing!, id: e.target.value } })
                }
              />
              <Input
                addonBefore="名称"
                value={ipModal.editing.name}
                onChange={(e) =>
                  setIpModal({ open: true, editing: { ...ipModal.editing!, name: e.target.value } })
                }
              />
            </Space>
            <Input.TextArea
              rows={4}
              placeholder="CIDR 网段（每行一条，支持 IPv4 与 IPv6）"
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
              placeholder="如 4134, 4837, 9808"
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

      {/* Local DNS Modal */}
      <Modal
        title="配置局域网本地解析"
        width={720}
        open={localModal.open}
        onCancel={() => setLocalModal({ open: false, editing: null })}
        onOk={async () => {
          const ed = localModal.editing;
          if (!ed || !ed.id.trim()) return;
          const ok = await saveResources((r) => {
            const idx = r.local_dns.findIndex((x) => x.id === ed.id);
            if (idx >= 0) r.local_dns[idx] = ed;
            else r.local_dns.push(ed);
          });
          if (ok) setLocalModal({ open: false, editing: null });
        }}
        okText="保存并热重载"
      >
        {localModal.editing && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            <Space wrap>
              <Input
                addonBefore="ID"
                style={{ width: 170 }}
                value={localModal.editing.id}
                onChange={(e) =>
                  setLocalModal({
                    open: true,
                    editing: { ...localModal.editing!, id: e.target.value },
                  })
                }
              />
              <Input
                addonBefore="名称"
                style={{ width: 180 }}
                value={localModal.editing.name}
                onChange={(e) =>
                  setLocalModal({
                    open: true,
                    editing: { ...localModal.editing!, name: e.target.value },
                  })
                }
              />
              <Input
                addonBefore="后缀"
                style={{ width: 120 }}
                value={localModal.editing.domain_suffix}
                onChange={(e) =>
                  setLocalModal({
                    open: true,
                    editing: { ...localModal.editing!, domain_suffix: e.target.value },
                  })
                }
              />
              <InputNumber
                addonBefore="TTL"
                min={1}
                value={localModal.editing.ttl}
                onChange={(v) =>
                  setLocalModal({
                    open: true,
                    editing: { ...localModal.editing!, ttl: v ?? 60 },
                  })
                }
              />
            </Space>

            <Space wrap size={16}>
              <Space>
                <Switch
                  size="small"
                  checked={localModal.editing.enable_arp_ndp}
                  onChange={(v) =>
                    setLocalModal({
                      open: true,
                      editing: { ...localModal.editing!, enable_arp_ndp: v },
                    })
                  }
                />
                <span>ARP/NDP 发现</span>
              </Space>
              <Space>
                <Switch
                  size="small"
                  checked={localModal.editing.enable_mdns}
                  onChange={(v) =>
                    setLocalModal({
                      open: true,
                      editing: { ...localModal.editing!, enable_mdns: v },
                    })
                  }
                />
                <span>被动 mDNS</span>
              </Space>
              <Space>
                <Switch
                  size="small"
                  checked={localModal.editing.enable_llmnr}
                  onChange={(v) =>
                    setLocalModal({
                      open: true,
                      editing: { ...localModal.editing!, enable_llmnr: v },
                    })
                  }
                />
                <span>被动 LLMNR</span>
              </Space>
              <Space>
                <Switch
                  size="small"
                  checked={localModal.editing.block_unqualified}
                  onChange={(v) =>
                    setLocalModal({
                      open: true,
                      editing: { ...localModal.editing!, block_unqualified: v },
                    })
                  }
                />
                <span>拦截无点短名泄露</span>
              </Space>
            </Space>

            <Select
              mode="tags"
              placeholder="DHCP 租约文件路径（如 /tmp/dhcp.leases）"
              value={localModal.editing.dhcp_leases_files}
              onChange={(vals) =>
                setLocalModal({
                  open: true,
                  editing: { ...localModal.editing!, dhcp_leases_files: vals },
                })
              }
            />

            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <span style={{ fontWeight: 550 }}>自定义解析记录（支持通配符 *.lan 与全记录类型）</span>
              <Button
                size="small"
                className="rigel-btn"
                icon={<Plus size={12} />}
                onClick={() =>
                  setLocalModal({
                    open: true,
                    editing: {
                      ...localModal.editing!,
                      records: [
                        ...localModal.editing!.records,
                        { domain: 'host.lan', type: 'A', value: '192.0.2.1' },
                      ],
                    },
                  })
                }
              >
                添加记录
              </Button>
            </div>

            {localModal.editing.records.map((rec, idx) => (
              <Space key={idx} style={{ width: '100%' }}>
                <Input
                  size="small"
                  style={{ width: 190 }}
                  placeholder="域名或 *.lan"
                  value={rec.domain}
                  onChange={(e) => {
                    const next = [...localModal.editing!.records];
                    next[idx] = { ...rec, domain: e.target.value };
                    setLocalModal({
                      open: true,
                      editing: { ...localModal.editing!, records: next },
                    });
                  }}
                />
                <Select
                  size="small"
                  style={{ width: 96 }}
                  value={rec.type}
                  onChange={(v) => {
                    const next = [...localModal.editing!.records];
                    next[idx] = { ...rec, type: v };
                    setLocalModal({
                      open: true,
                      editing: { ...localModal.editing!, records: next },
                    });
                  }}
                  options={RR_TYPES.map((t) => ({ value: t, label: t }))}
                />
                <Input
                  size="small"
                  style={{ width: 280 }}
                  placeholder="记录值"
                  value={rec.value}
                  onChange={(e) => {
                    const next = [...localModal.editing!.records];
                    next[idx] = { ...rec, value: e.target.value };
                    setLocalModal({
                      open: true,
                      editing: { ...localModal.editing!, records: next },
                    });
                  }}
                />
                <Button
                  size="small"
                  type="text"
                  danger
                  onClick={() =>
                    setLocalModal({
                      open: true,
                      editing: {
                        ...localModal.editing!,
                        records: localModal.editing!.records.filter((_, i) => i !== idx),
                      },
                    })
                  }
                >
                  删除
                </Button>
              </Space>
            ))}
          </div>
        )}
      </Modal>

      {/* Cache Config Modal (strictly never exposes dump_file!) */}
      <Modal
        title="配置响应缓存"
        open={cacheModal.open}
        onCancel={() => setCacheModal({ open: false, editing: null })}
        onOk={async () => {
          const ed = cacheModal.editing;
          if (!ed || !ed.id.trim()) return;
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
            <Space>
              <Input
                addonBefore="ID"
                value={cacheModal.editing.id}
                onChange={(e) =>
                  setCacheModal({ open: true, editing: { ...cacheModal.editing!, id: e.target.value } })
                }
              />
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
            </Space>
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
                addonBefore="负缓存 TTL"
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
                addonBefore="失败缓存 TTL"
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
            <Space>
              <Switch
                checked={cacheModal.editing.prefetch_enabled}
                onChange={(v) =>
                  setCacheModal({
                    open: true,
                    editing: { ...cacheModal.editing!, prefetch_enabled: v },
                  })
                }
              />
              <span>热点条目到期前主动刷新（不返回过期数据）</span>
              <InputNumber
                min={1}
                addonBefore="最少命中"
                value={cacheModal.editing.prefetch_min_hits}
                onChange={(v) =>
                  setCacheModal({
                    open: true,
                    editing: { ...cacheModal.editing!, prefetch_min_hits: v ?? 3 },
                  })
                }
              />
            </Space>
          </div>
        )}
      </Modal>

      {/* Optimizer Config Modal */}
      <Modal
        title="配置优选优化器"
        open={optModal.open}
        onCancel={() => setOptModal({ open: false, editing: null })}
        onOk={async () => {
          const ed = optModal.editing;
          if (!ed || !ed.id.trim()) return;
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
            <Space>
              <Input
                addonBefore="ID"
                value={optModal.editing.id}
                onChange={(e) =>
                  setOptModal({ open: true, editing: { ...optModal.editing!, id: e.target.value } })
                }
              />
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
            </Space>
            <Space wrap>
              <Select
                style={{ width: 170 }}
                value={optModal.editing.probe_mode}
                onChange={(v) =>
                  setOptModal({ open: true, editing: { ...optModal.editing!, probe_mode: v } })
                }
                options={[
                  { value: 'tcp', label: 'TCP 测速' },
                  { value: 'icmp', label: 'ICMP Echo 测速' },
                  { value: 'tcp_then_icmp', label: 'TCP 优先 + ICMP' },
                  { value: 'hybrid', label: 'TCP/ICMP 混合并发' },
                ]}
              />
              <Select
                style={{ width: 170 }}
                value={optModal.editing.dualstack_mode}
                onChange={(v) =>
                  setOptModal({ open: true, editing: { ...optModal.editing!, dualstack_mode: v } })
                }
                options={[
                  { value: 'dual', label: '双栈透传' },
                  { value: 'latency_select', label: '按延迟择优双栈' },
                  { value: 'prefer_ipv4', label: '优先 IPv4' },
                  { value: 'prefer_ipv6', label: '优先 IPv6' },
                  { value: 'block_aaaa', label: '屏蔽 IPv6 (AAAA)' },
                ]}
              />
              <InputNumber
                addonBefore="预算"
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
                addonBefore="双栈阈值"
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
              <span>允许探测内网地址（关闭可防 SSRF）</span>
            </Space>
          </div>
        )}
      </Modal>

      {/* Rate Limit Modal (arbitrary IPv4 0..=32 & IPv6 0..=128) */}
      <Modal
        title="配置限速与 UDP RRL 防护"
        open={rlModal.open}
        onCancel={() => setRlModal({ open: false, editing: null })}
        onOk={async () => {
          const ed = rlModal.editing;
          if (!ed || !ed.id.trim()) return;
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
                addonBefore="ID"
                style={{ width: 170 }}
                value={rlModal.editing.id}
                onChange={(e) =>
                  setRlModal({ open: true, editing: { ...rlModal.editing!, id: e.target.value } })
                }
              />
              <Input
                addonBefore="名称"
                style={{ width: 180 }}
                value={rlModal.editing.name}
                onChange={(e) =>
                  setRlModal({ open: true, editing: { ...rlModal.editing!, name: e.target.value } })
                }
              />
              <Select
                style={{ width: 140 }}
                value={rlModal.editing.mode}
                onChange={(v) =>
                  setRlModal({ open: true, editing: { ...rlModal.editing!, mode: v } })
                }
                options={[
                  { value: 'udp_rrl', label: 'UDP RRL 防护' },
                  { value: 'ingress_qps', label: '入口 QPS 限速' },
                ]}
              />
            </Space>
            <Space wrap>
              <InputNumber
                addonBefore="IPv4 掩码 /"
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
                addonBefore="IPv6 掩码 /"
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
                addonBefore="最大桶数"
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
                  addonBefore="应答上限/秒"
                  min={1}
                  value={rlModal.editing.responses_per_second}
                  onChange={(v) =>
                    setRlModal({
                      open: true,
                      editing: { ...rlModal.editing!, responses_per_second: v ?? 120 },
                    })
                  }
                />
                <InputNumber
                  addonBefore="NXDOMAIN/秒"
                  min={1}
                  value={rlModal.editing.nxdomains_per_second ?? undefined}
                  onChange={(v) =>
                    setRlModal({
                      open: true,
                      editing: { ...rlModal.editing!, nxdomains_per_second: v },
                    })
                  }
                />
                <InputNumber
                  addonBefore="滑窗"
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
                  addonBefore="Slip (TC=1)"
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
                  addonBefore="QPS 上限"
                  min={1}
                  value={rlModal.editing.qps}
                  onChange={(v) =>
                    setRlModal({ open: true, editing: { ...rlModal.editing!, qps: v ?? 100 } })
                  }
                />
                <InputNumber
                  addonBefore="突发容量"
                  min={1}
                  value={rlModal.editing.burst}
                  onChange={(v) =>
                    setRlModal({ open: true, editing: { ...rlModal.editing!, burst: v ?? 200 } })
                  }
                />
              </Space>
            )}
            <Select
              mode="tags"
              placeholder="豁免白名单 CIDR（如 127.0.0.1/32, ::1/128）"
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
        title={`缓存条目 · ${cacheDrawer.id}`}
        width={680}
        open={cacheDrawer.open}
        onClose={() => setCacheDrawer({ open: false, id: '', filter: '', items: [] })}
        extra={
          <Button
            size="small"
            className="rigel-btn rigel-btn-danger"
            onClick={() => confirmFlushCache(cacheDrawer.id)}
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
            onPressEnter={() => openCacheEntries(cacheDrawer.id, cacheDrawer.filter)}
          />
          <Button
            size="small"
            className="rigel-btn"
            onClick={() => openCacheEntries(cacheDrawer.id, cacheDrawer.filter)}
          >
            查询
          </Button>
        </Space>
        <Table
          size="small"
          rowKey="key"
          dataSource={cacheDrawer.items}
          columns={[
            { title: '域名', dataIndex: 'qname', render: (v: string) => <span className="mono">{v}</span> },
            { title: '类型', dataIndex: 'qtype', width: 70 },
            { title: '剩余 TTL', dataIndex: 'remaining_ttl_secs', width: 90, render: (v: number) => `${v}s` },
            { title: '命中', dataIndex: 'hits', width: 70 },
            {
              title: '操作',
              width: 80,
              render: (_, r) => (
                <Button
                  size="small"
                  type="link"
                  danger
                  onClick={() => confirmFlushCache(cacheDrawer.id, r.qname)}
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
        title={`测速缓存 · ${optDrawer.id}`}
        width={560}
        open={optDrawer.open}
        onClose={() => setOptDrawer({ open: false, id: '', items: [] })}
        extra={
          <Button
            size="small"
            className="rigel-btn rigel-btn-danger"
            onClick={async () => {
              const res = await api.flushOptimizer(optDrawer.id);
              message.success(`已清理 ${res.removed} 条测速记录`);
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
            { title: 'IP', dataIndex: 'ip', render: (v: string) => <span className="mono">{v}</span> },
            {
              title: '延迟',
              dataIndex: 'rtt_ms',
              render: (v: number | null, r) => (r.reachable ? formatLatency(v) : <Tag color="red">不可达</Tag>),
            },
            { title: '方式', dataIndex: 'method', width: 80 },
            { title: '缓存时长', dataIndex: 'age_secs', width: 90, render: (v: number) => `${v}s` },
          ]}
        />
      </Drawer>

      {/* Local Discovered Devices Drawer */}
      <Drawer
        title={`局域网发现设备 · ${devicesDrawer.id}`}
        width={620}
        open={devicesDrawer.open}
        onClose={() => setDevicesDrawer({ open: false, id: '', items: [] })}
      >
        <Table
          size="small"
          rowKey="ip"
          dataSource={devicesDrawer.items}
          columns={[
            { title: 'IP', dataIndex: 'ip', render: (v: string) => <span className="mono">{v}</span> },
            { title: '设备主机名', dataIndex: 'hostname' },
            { title: 'MAC', dataIndex: 'mac', render: (v: string | null) => <span className="mono">{v || '—'}</span> },
            { title: '发现来源', dataIndex: 'source', render: (v: string) => <Tag>{v}</Tag> },
          ]}
        />
      </Drawer>
    </div>
  );
}
