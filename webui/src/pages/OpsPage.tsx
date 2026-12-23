import { useEffect, useState } from 'react';
import {
  Button,
  Input,
  InputNumber,
  Modal,
  Progress,
  Select,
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
  Pencil,
  Plus,
  RefreshCw,
  Save,
  Shield,
  Split,
  Trash2,
} from 'lucide-react';
import { api } from '../lib/api';
import type { ClassifierOverrides, OverviewResponse, RigelConfig } from '../lib/api';
import {
  formatBytes,
  formatCount,
  formatDuration,
  formatLatency,
  formatPercent,
  formatUnix,
} from '../lib/units';

interface Props {
  overview: OverviewResponse | null;
  config: RigelConfig | null;
  onRefresh: () => void;
}

interface SubItem {
  name?: string;
  url: string;
  enabled?: boolean;
  update_interval_secs?: number;
}

export default function OpsPage({ overview, config, onRefresh }: Props) {
  const caches = overview?.caches ?? [];
  const adguards = overview?.adguards ?? [];
  const forwards = overview?.forwards ?? [];
  const selectors = overview?.selectors ?? [];
  const dualstacks = overview?.dualstacks ?? [];
  const classifiers = overview?.classifiers ?? [];
  const dynamicSets = overview?.dynamic_sets ?? [];

  // Cache state
  const [selectedCache, setSelectedCache] = useState(caches[0]?.tag ?? '');
  const [cacheFilter, setCacheFilter] = useState('');
  const [cacheEntries, setCacheEntries] = useState<Record<string, unknown>[]>([]);
  const [flushDomain, setFlushDomain] = useState('');

  // AdGuard state (subscriptions + inline paste)
  const [selectedAdg, setSelectedAdg] = useState(String(adguards[0]?.tag ?? ''));
  const [subs, setSubs] = useState<Record<string, unknown>[]>([]);
  const [inlineRulesText, setInlineRulesText] = useState('');
  const [syncing, setSyncing] = useState(false);
  const [savingAdg, setSavingAdg] = useState(false);
  const [testDomain, setTestDomain] = useState('');
  const [testOut, setTestOut] = useState<string | null>(null);
  const [subModal, setSubModal] = useState(false);
  const [newSubName, setNewSubName] = useState('');
  const [newSubUrl, setNewSubUrl] = useState('');
  const [newSubHours, setNewSubHours] = useState<number>(24);

  // Manual ECS override modal
  const [ecsModal, setEcsModal] = useState<{ forwardTag: string; upstreamTag: string } | null>(null);
  const [ecsCidr, setEcsCidr] = useState('');

  // Classifier overrides state
  const [selectedCls, setSelectedCls] = useState(String(classifiers[0]?.tag ?? ''));
  const [overrides, setOverrides] = useState<ClassifierOverrides>({ exact: {}, suffix: {} });
  const [clsTestDomain, setClsTestDomain] = useState('');
  const [clsTestOut, setClsTestOut] = useState<string | null>(null);
  const [ovDomain, setOvDomain] = useState('');
  const [ovKind, setOvKind] = useState<'suffix' | 'exact'>('suffix');
  const [ovGroup, setOvGroup] = useState<'cn' | 'foreign'>('foreign');

  // Selector & dynamic learned domains state
  const [selectedSel, setSelectedSel] = useState(String(selectors[0]?.tag ?? ''));
  const [selEntries, setSelEntries] = useState<Record<string, unknown>[]>([]);
  const [selectedDyn, setSelectedDyn] = useState(dynamicSets[0]?.tag ?? '');
  const [learnedItems, setLearnedItems] = useState<Record<string, unknown>[]>([]);

  useEffect(() => {
    if (caches.length > 0 && !caches.some((c) => c.tag === selectedCache)) {
      setSelectedCache(caches[0].tag);
    }
  }, [caches.map((c) => c.tag).join(',')]);

  useEffect(() => {
    if (adguards.length > 0 && !adguards.some((a) => String(a.tag) === selectedAdg)) {
      setSelectedAdg(String(adguards[0].tag));
    }
  }, [adguards.map((a) => String(a.tag)).join(',')]);

  useEffect(() => {
    if (classifiers.length > 0 && !classifiers.some((c) => String(c.tag) === selectedCls)) {
      setSelectedCls(String(classifiers[0].tag));
    }
  }, [classifiers.map((c) => String(c.tag)).join(',')]);

  useEffect(() => {
    if (selectors.length > 0 && !selectors.some((s) => String(s.tag) === selectedSel)) {
      setSelectedSel(String(selectors[0].tag));
    }
  }, [selectors.map((s) => String(s.tag)).join(',')]);

  useEffect(() => {
    if (dynamicSets.length > 0 && !dynamicSets.some((d) => d.tag === selectedDyn)) {
      setSelectedDyn(dynamicSets[0].tag);
    }
  }, [dynamicSets.map((d) => d.tag).join(',')]);

  useEffect(() => {
    const spec = config?.plugins.find((p) => p.tag === selectedAdg);
    const args = (spec?.args ?? {}) as { rules?: string[] };
    setInlineRulesText(Array.isArray(args.rules) ? args.rules.join('\n') : '');
  }, [config, selectedAdg]);

  async function loadCache() {
    if (!selectedCache) return;
    try {
      const res = await api.cacheEntries(selectedCache, 100, cacheFilter);
      setCacheEntries(res.entries);
    } catch {
      /* ignore */
    }
  }

  async function loadSubs() {
    if (!selectedAdg) return;
    try {
      const res = await api.subscriptions(selectedAdg);
      setSubs(res.subscriptions);
    } catch {
      /* ignore */
    }
  }

  async function loadOverrides() {
    if (!selectedCls) return;
    try {
      const res = await api.getOverrides(selectedCls);
      setOverrides(res);
    } catch {
      setOverrides({ exact: {}, suffix: {} });
    }
  }

  async function loadSelector() {
    if (!selectedSel) return;
    try {
      const res = await api.cacheEntries(selectedSel, 100);
      setSelEntries(res.entries);
    } catch {
      /* ignore */
    }
  }

  async function loadLearned() {
    if (!selectedDyn) return;
    try {
      const res = await api.learned(selectedDyn);
      setLearnedItems(res.items);
    } catch {
      /* ignore */
    }
  }

  useEffect(() => { loadCache(); }, [selectedCache, cacheFilter]);
  useEffect(() => { loadSubs(); }, [selectedAdg]);
  useEffect(() => { loadOverrides(); }, [selectedCls]);
  useEffect(() => { loadSelector(); }, [selectedSel]);
  useEffect(() => { loadLearned(); }, [selectedDyn]);

  async function updateAdguardArgs(mutator: (args: Record<string, unknown>) => void) {
    if (!config || !selectedAdg) return;
    setSavingAdg(true);
    try {
      const nextCfg: RigelConfig = structuredClone(config);
      const spec = nextCfg.plugins.find((p) => p.tag === selectedAdg);
      if (!spec || Array.isArray(spec.args)) return;
      mutator(spec.args as Record<string, unknown>);
      await api.putConfig({ config: nextCfg, reload: true });
      message.success('广告规则配置已保存并热重载');
      onRefresh();
      loadSubs();
    } catch (e) {
      message.error(e instanceof Error ? e.message : '保存失败');
    } finally {
      setSavingAdg(false);
    }
  }

  function addSubscription() {
    const url = newSubUrl.trim();
    if (!url.startsWith('http://') && !url.startsWith('https://')) {
      message.warning('请输入有效的 http(s) 订阅链接');
      return;
    }
    setSubModal(false);
    updateAdguardArgs((args) => {
      const list = Array.isArray(args.subscriptions) ? (args.subscriptions as SubItem[]) : [];
      list.push({
        name: newSubName.trim() || url,
        url,
        enabled: true,
        update_interval_secs: Math.max(3600, Math.round(newSubHours * 3600)),
      });
      args.subscriptions = list;
    });
    setNewSubName('');
    setNewSubUrl('');
  }

  async function saveClassifierOverrides(next: ClassifierOverrides) {
    if (!selectedCls) return;
    try {
      const saved = await api.putOverrides(selectedCls, next);
      setOverrides(saved);
      message.success('分流覆盖表已更新');
      onRefresh();
    } catch (e) {
      message.error(e instanceof Error ? e.message : '保存覆盖表失败（需在分类库插件配置 overrides_file）');
    }
  }

  const overrideRows = [
    ...Object.entries(overrides.exact).map(([domain, group]) => ({
      key: `exact:${domain}`,
      kind: 'exact' as const,
      domain,
      group,
    })),
    ...Object.entries(overrides.suffix).map(([domain, group]) => ({
      key: `suffix:${domain}`,
      kind: 'suffix' as const,
      domain,
      group,
    })),
  ];

  return (
    <div className="section-card">
      <div className="section-header">
        <div className="section-title">
          <Gauge size={16} />
          <span>运维视图</span>
        </div>
        <Button className="rigel-btn" size="small" icon={<RefreshCw size={13} />} onClick={onRefresh}>
          刷新状态
        </Button>
      </div>

      <Tabs
        items={[
          {
            key: 'upstreams',
            label: '上游与出口 ECS',
            children: (
              <div style={{ display: 'grid', gap: 16 }}>
                {forwards.map((f) => (
                  <div key={f.tag} style={{ display: 'grid', gap: 10 }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                      <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                        <Globe size={15} style={{ color: 'var(--accent)' }} />
                        <strong>{f.tag}</strong>
                        <Tag>Epoch {f.egress?.egress_epoch ?? 0}</Tag>
                      </div>
                      <Button
                        className="rigel-btn"
                        size="small"
                        icon={<RefreshCw size={12} />}
                        onClick={async () => {
                          await api.refreshEgress(f.tag);
                          message.success(`已刷新 ${f.tag} 出口地址`);
                          onRefresh();
                        }}
                      >
                        探测出口 IP
                      </Button>
                    </div>
                    <Table
                      size="small"
                      pagination={false}
                      rowKey="upstream_tag"
                      dataSource={f.egress?.items ?? []}
                      columns={[
                        { title: '上游', dataIndex: 'upstream_tag', width: 150 },
                        {
                          title: '当前 ECS',
                          key: 'ecs',
                          render: (_, r) =>
                            r.active_ip ? (
                              <span className="mono">{r.active_ip}/{r.active_prefix}</span>
                            ) : (
                              '—'
                            ),
                        },
                        { title: '来源', dataIndex: 'source', width: 95 },
                        {
                          title: '更新时间',
                          dataIndex: 'updated_at_unix',
                          width: 165,
                          render: (v: number) => <span className="numeric">{formatUnix(v)}</span>,
                        },
                        {
                          title: '操作',
                          key: 'ops',
                          width: 110,
                          render: (_, r) => (
                            <Button
                              className="rigel-btn"
                              size="small"
                              icon={<Pencil size={12} />}
                              onClick={() => {
                                setEcsModal({ forwardTag: f.tag, upstreamTag: r.upstream_tag });
                                setEcsCidr(r.active_ip ? `${r.active_ip}/${r.active_prefix}` : '');
                              }}
                            >
                              手动覆盖
                            </Button>
                          ),
                        },
                      ]}
                    />
                  </div>
                ))}
              </div>
            ),
          },
          {
            key: 'adguard',
            label: '广告拦截与订阅',
            children: (
              <div style={{ display: 'grid', gap: 16 }}>
                <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap', alignItems: 'center' }}>
                  {adguards.length > 0 && (
                    <Select
                      value={selectedAdg}
                      onChange={setSelectedAdg}
                      style={{ width: 190 }}
                      options={adguards.map((a) => ({
                        value: String(a.tag),
                        label: `${String(a.tag)} (${formatCount(Number(a.supported_rules ?? 0))} 条)`,
                      }))}
                    />
                  )}
                  <Button
                    className="rigel-btn rigel-btn-primary"
                    size="small"
                    icon={<Plus size={13} />}
                    onClick={() => setSubModal(true)}
                  >
                    新增订阅
                  </Button>
                  <Button
                    className="rigel-btn"
                    size="small"
                    loading={syncing}
                    icon={<RefreshCw size={13} />}
                    onClick={async () => {
                      if (!selectedAdg) return;
                      setSyncing(true);
                      try {
                        await api.syncSubscriptions(selectedAdg);
                        message.success('订阅同步完成');
                        loadSubs();
                        onRefresh();
                      } catch (e) {
                        message.error(e instanceof Error ? e.message : '同步失败');
                      } finally {
                        setSyncing(false);
                      }
                    }}
                  >
                    同步全部订阅
                  </Button>
                  <Input
                    value={testDomain}
                    onChange={(e) => setTestDomain(e.target.value)}
                    placeholder="测试域名是否拦截"
                    style={{ width: 210 }}
                  />
                  <Button
                    className="rigel-btn"
                    size="small"
                    icon={<Shield size={13} />}
                    onClick={async () => {
                      if (!selectedAdg || !testDomain.trim()) return;
                      const r = await api.testRule(selectedAdg, testDomain.trim());
                      setTestOut(r.matched ? `命中拦截 (${String(r.reason)})` : '放行');
                    }}
                  >
                    测试
                  </Button>
                  {testOut && <Tag color={testOut.startsWith('命中') ? 'red' : 'green'}>{testOut}</Tag>}
                </div>

                <Table
                  size="small"
                  pagination={false}
                  rowKey="url"
                  dataSource={subs}
                  columns={[
                    {
                      title: '开关',
                      dataIndex: 'enabled',
                      width: 72,
                      render: (v: boolean, r) => (
                        <Switch
                          checked={v}
                          size="small"
                          onChange={(checked) =>
                            updateAdguardArgs((args) => {
                              const list = Array.isArray(args.subscriptions)
                                ? (args.subscriptions as SubItem[])
                                : [];
                              args.subscriptions = list.map((s) =>
                                s.url === r.url ? { ...s, enabled: checked } : s,
                              );
                            })
                          }
                        />
                      ),
                    },
                    { title: '订阅名称', dataIndex: 'name', width: 170 },
                    { title: '订阅链接', dataIndex: 'url', render: (v: string) => <span className="mono">{v}</span> },
                    {
                      title: '更新周期',
                      dataIndex: 'update_interval_secs',
                      width: 110,
                      render: (v: number) => <span className="numeric">{formatDuration(v)}</span>,
                    },
                    {
                      title: '本地缓存',
                      key: 'cached',
                      width: 110,
                      render: (_, r) => (
                        <span className="numeric">
                          {r.cached ? formatBytes(Number(r.cached_bytes ?? 0)) : '未缓存'}
                        </span>
                      ),
                    },
                    {
                      title: '操作',
                      key: 'ops',
                      width: 80,
                      render: (_, r) => (
                        <Button
                          className="rigel-btn rigel-btn-danger"
                          size="small"
                          icon={<Trash2 size={12} />}
                          onClick={() =>
                            updateAdguardArgs((args) => {
                              const list = Array.isArray(args.subscriptions)
                                ? (args.subscriptions as SubItem[])
                                : [];
                              args.subscriptions = list.filter((s) => s.url !== r.url);
                            })
                          }
                        />
                      ),
                    },
                  ]}
                />

                <div style={{ display: 'grid', gap: 8 }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                    <strong>内联规则（每行一条，支持 ||domain^、@@例外、$dnstype）</strong>
                    <Button
                      className="rigel-btn rigel-btn-primary"
                      size="small"
                      loading={savingAdg}
                      icon={<Save size={13} />}
                      onClick={() =>
                        updateAdguardArgs((args) => {
                          args.rules = inlineRulesText
                            .split('\n')
                            .map((s) => s.trim())
                            .filter(Boolean);
                        })
                      }
                    >
                      保存内联规则
                    </Button>
                  </div>
                  <Input.TextArea
                    rows={5}
                    className="mono"
                    value={inlineRulesText}
                    onChange={(e) => setInlineRulesText(e.target.value)}
                    placeholder="||ads.example.com^&#10;@@||allow.example.com^"
                  />
                </div>
              </div>
            ),
          },
          {
            key: 'classifier',
            label: '分流覆盖',
            children: (
              <div style={{ display: 'grid', gap: 14 }}>
                <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap', alignItems: 'center' }}>
                  {classifiers.length > 0 && (
                    <Select
                      value={selectedCls}
                      onChange={setSelectedCls}
                      style={{ width: 170 }}
                      options={classifiers.map((c) => ({ value: String(c.tag), label: String(c.tag) }))}
                    />
                  )}
                  <Input
                    value={clsTestDomain}
                    onChange={(e) => setClsTestDomain(e.target.value)}
                    placeholder="测试域名归属 (cn / foreign)"
                    style={{ width: 220 }}
                  />
                  <Button
                    className="rigel-btn"
                    size="small"
                    icon={<Split size={13} />}
                    onClick={async () => {
                      if (!selectedCls || !clsTestDomain.trim()) return;
                      const r = await api.testRule(selectedCls, clsTestDomain.trim());
                      setClsTestOut(`${String(r.group)} (${String(r.source)}: ${String(r.rule)})`);
                    }}
                  >
                    判定归属
                  </Button>
                  {clsTestOut && <Tag color="blue">{clsTestOut}</Tag>}
                </div>

                <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
                  <Input
                    value={ovDomain}
                    onChange={(e) => setOvDomain(e.target.value)}
                    placeholder="添加覆盖域名，如 github.com"
                    style={{ width: 220 }}
                  />
                  <Select
                    value={ovKind}
                    onChange={setOvKind}
                    style={{ width: 120 }}
                    options={[
                      { value: 'suffix', label: '后缀匹配' },
                      { value: 'exact', label: '精确匹配' },
                    ]}
                  />
                  <Select
                    value={ovGroup}
                    onChange={setOvGroup}
                    style={{ width: 120 }}
                    options={[
                      { value: 'cn', label: '国内 (cn)' },
                      { value: 'foreign', label: '国外 (foreign)' },
                    ]}
                  />
                  <Button
                    className="rigel-btn rigel-btn-primary"
                    size="small"
                    icon={<Plus size={13} />}
                    onClick={() => {
                      const d = ovDomain.trim().toLowerCase();
                      if (!d) return;
                      const next: ClassifierOverrides = {
                        exact: { ...overrides.exact },
                        suffix: { ...overrides.suffix },
                      };
                      next[ovKind][d] = ovGroup;
                      setOvDomain('');
                      saveClassifierOverrides(next);
                    }}
                  >
                    添加覆盖
                  </Button>
                </div>

                <Table
                  size="small"
                  pagination={{ pageSize: 15, showSizeChanger: false }}
                  rowKey="key"
                  dataSource={overrideRows}
                  columns={[
                    { title: '类型', dataIndex: 'kind', width: 95, render: (v: string) => <Tag>{v}</Tag> },
                    { title: '域名', dataIndex: 'domain', render: (v: string) => <span className="mono">{v}</span> },
                    {
                      title: '目标分组',
                      dataIndex: 'group',
                      width: 110,
                      render: (v: string) => (
                        <Tag color={v === 'foreign' ? 'purple' : 'blue'}>{v}</Tag>
                      ),
                    },
                    {
                      title: '操作',
                      key: 'ops',
                      width: 80,
                      render: (_, r) => (
                        <Button
                          className="rigel-btn rigel-btn-danger"
                          size="small"
                          icon={<Trash2 size={12} />}
                          onClick={() => {
                            const next: ClassifierOverrides = {
                              exact: { ...overrides.exact },
                              suffix: { ...overrides.suffix },
                            };
                            delete next[r.kind][r.domain];
                            saveClassifierOverrides(next);
                          }}
                        />
                      ),
                    },
                  ]}
                />
              </div>
            ),
          },
          {
            key: 'cache',
            label: '内存缓存',
            children: (
              <div style={{ display: 'grid', gap: 14 }}>
                <div className="kpi-grid" style={{ gridTemplateColumns: 'repeat(auto-fill, minmax(260px, 1fr))' }}>
                  {caches.map((c) => {
                    const pct = c.max_bytes > 0 ? Math.min(100, (c.used_bytes / c.max_bytes) * 100) : 0;
                    return (
                      <div key={c.tag} className="kpi-card">
                        <div className="kpi-card-top">
                          <strong>{c.tag}</strong>
                          <span className="kpi-icon success"><Database size={15} /></span>
                        </div>
                        <div className="numeric" style={{ fontSize: 18, fontWeight: 600 }}>
                          {formatBytes(c.used_bytes)} / {formatBytes(c.max_bytes)}
                        </div>
                        <Progress percent={Number(pct.toFixed(1))} size="small" showInfo={false} />
                        <div className="kpi-meta numeric">
                          <span>条目 {formatCount(c.entries)}</span>
                          <span>命中率 {formatPercent(c.hit_rate)}</span>
                        </div>
                      </div>
                    );
                  })}
                </div>

                <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap', alignItems: 'center' }}>
                  <Select
                    value={selectedCache}
                    onChange={setSelectedCache}
                    style={{ width: 160 }}
                    options={caches.map((c) => ({ value: c.tag, label: c.tag }))}
                  />
                  <Input
                    value={cacheFilter}
                    onChange={(e) => setCacheFilter(e.target.value)}
                    placeholder="检索缓存域名"
                    allowClear
                    style={{ width: 220 }}
                  />
                  <Input
                    value={flushDomain}
                    onChange={(e) => setFlushDomain(e.target.value)}
                    placeholder="按域名清理（留空清全部）"
                    style={{ width: 210 }}
                  />
                  <Button
                    className="rigel-btn rigel-btn-danger"
                    size="small"
                    icon={<Trash2 size={13} />}
                    onClick={async () => {
                      if (!selectedCache) return;
                      const r = await api.flushCache(selectedCache, flushDomain.trim() || undefined);
                      message.success(`已清理 ${r.cleared} 条缓存`);
                      loadCache();
                      onRefresh();
                    }}
                  >
                    清理缓存
                  </Button>
                </div>

                <Table
                  size="small"
                  rowKey={(r) => `${String(r.qname)}:${String(r.qtype)}`}
                  pagination={{ pageSize: 15, showSizeChanger: false }}
                  dataSource={cacheEntries}
                  columns={[
                    { title: '域名', dataIndex: 'qname', render: (v: string) => <span className="mono">{v}</span> },
                    { title: '类型', dataIndex: 'qtype', width: 80 },
                    { title: '状态码', dataIndex: 'rcode', width: 100 },
                    {
                      title: '剩余 TTL',
                      dataIndex: 'remaining_ttl_secs',
                      width: 110,
                      render: (v: number) => <span className="numeric">{v} s</span>,
                    },
                    {
                      title: '命中',
                      dataIndex: 'hits',
                      width: 90,
                      render: (v: number) => <span className="numeric">{formatCount(v)}</span>,
                    },
                    {
                      title: '占用',
                      dataIndex: 'bytes',
                      width: 95,
                      render: (v: number) => <span className="numeric">{formatBytes(v)}</span>,
                    },
                  ]}
                />
              </div>
            ),
          },
          {
            key: 'selector',
            label: '测速、双栈与动态学习',
            children: (
              <div style={{ display: 'grid', gap: 16 }}>
                <div className="two-col">
                  {selectors.map((s) => (
                    <div key={String(s.tag)} className="kpi-card">
                      <div className="kpi-card-top">
                        <strong>IP 测速 · {String(s.tag)}</strong>
                        <Tag>{String(s.mode)}</Tag>
                      </div>
                      <div className="kpi-meta numeric">
                        <span>缓存 IP {formatCount(Number(s.cache_entries ?? 0))}</span>
                        <span>总探测 {formatCount(Number(s.probes_total ?? 0))}</span>
                        <span>重排 {formatCount(Number(s.reordered_total ?? 0))}</span>
                      </div>
                    </div>
                  ))}
                  {dualstacks.map((d) => (
                    <div key={String(d.tag)} className="kpi-card">
                      <div className="kpi-card-top">
                        <strong>智能双栈 · {String(d.tag)}</strong>
                        <Tag>{String(d.mode)}</Tag>
                      </div>
                      <div className="kpi-meta numeric">
                        <span>阈值 {String(d.latency_threshold_ms)} ms</span>
                        <span>抑制 AAAA {formatCount(Number(d.suppressed_aaaa ?? 0))}</span>
                        <span>决策缓存 {formatCount(Number(d.cached_decisions ?? 0))}</span>
                      </div>
                    </div>
                  ))}
                </div>

                {selectedSel && (
                  <div style={{ display: 'grid', gap: 8 }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                      <strong>IP 测速缓存 ({selectedSel})</strong>
                      <Button
                        className="rigel-btn rigel-btn-danger"
                        size="small"
                        icon={<Trash2 size={12} />}
                        onClick={async () => {
                          const r = await api.flushCache(selectedSel);
                          message.success(`已清空 ${r.cleared} 条测速记录`);
                          loadSelector();
                          onRefresh();
                        }}
                      >
                        清空测速缓存
                      </Button>
                    </div>
                    <Table
                      size="small"
                      rowKey="ip"
                      pagination={{ pageSize: 10, showSizeChanger: false }}
                      dataSource={selEntries}
                      columns={[
                        { title: '探测 IP', dataIndex: 'ip', render: (v: string) => <span className="mono">{v}</span> },
                        {
                          title: '实测 TCP 延迟',
                          dataIndex: 'latency_ms',
                          width: 140,
                          render: (v: number | null) =>
                            v != null ? <Tag color="green">{formatLatency(v)}</Tag> : <Tag color="red">不可达</Tag>,
                        },
                        {
                          title: '剩余有效期',
                          dataIndex: 'remaining_secs',
                          width: 120,
                          render: (v: number) => <span className="numeric">{v} s</span>,
                        },
                      ]}
                    />
                  </div>
                )}

                {selectedDyn && (
                  <div style={{ display: 'grid', gap: 8 }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                      <strong>动态学习域名表 ({selectedDyn})</strong>
                      <Button
                        className="rigel-btn rigel-btn-danger"
                        size="small"
                        icon={<Trash2 size={12} />}
                        onClick={async () => {
                          const r = await api.clearLearned(selectedDyn);
                          message.success(`已清理 ${r.cleared} 条学习域名`);
                          loadLearned();
                          onRefresh();
                        }}
                      >
                        清空全部
                      </Button>
                    </div>
                    <Table
                      size="small"
                      rowKey="domain"
                      pagination={{ pageSize: 10, showSizeChanger: false }}
                      dataSource={learnedItems}
                      columns={[
                        { title: '域名', dataIndex: 'domain', render: (v: string) => <span className="mono">{v}</span> },
                        { title: '原因', dataIndex: 'reason', width: 140 },
                        {
                          title: '命中',
                          dataIndex: 'hits',
                          width: 85,
                          render: (v: number) => <span className="numeric">{formatCount(v)}</span>,
                        },
                        {
                          title: '过期时间',
                          dataIndex: 'expire_at_unix',
                          width: 165,
                          render: (v: number) => <span className="numeric">{formatUnix(v)}</span>,
                        },
                        {
                          title: '操作',
                          key: 'ops',
                          width: 80,
                          render: (_, r) => (
                            <Button
                              className="rigel-btn rigel-btn-danger"
                              size="small"
                              icon={<Trash2 size={12} />}
                              onClick={async () => {
                                await api.clearLearned(selectedDyn, String(r.domain));
                                loadLearned();
                              }}
                            />
                          ),
                        },
                      ]}
                    />
                  </div>
                )}
              </div>
            ),
          },
        ]}
      />

      <Modal
        title="新增 AdGuard 规则订阅"
        open={subModal}
        onCancel={() => setSubModal(false)}
        onOk={addSubscription}
        okText="保存并启用"
        cancelText="取消"
      >
        <div style={{ display: 'grid', gap: 12, marginTop: 12 }}>
          <div>
            <div style={{ marginBottom: 4, fontSize: 13, color: 'var(--muted)' }}>订阅名称</div>
            <Input value={newSubName} onChange={(e) => setNewSubName(e.target.value)} placeholder="Cat Team AdRules" />
          </div>
          <div>
            <div style={{ marginBottom: 4, fontSize: 13, color: 'var(--muted)' }}>订阅链接 URL</div>
            <Input value={newSubUrl} onChange={(e) => setNewSubUrl(e.target.value)} placeholder="https://.../dns.txt" />
          </div>
          <div>
            <div style={{ marginBottom: 4, fontSize: 13, color: 'var(--muted)' }}>更新周期（小时）</div>
            <InputNumber min={1} max={720} value={newSubHours} onChange={(v) => setNewSubHours(v ?? 24)} style={{ width: '100%' }} />
          </div>
        </div>
      </Modal>

      <Modal
        title={ecsModal ? `手动覆盖出口 ECS (${ecsModal.upstreamTag})` : '手动覆盖 ECS'}
        open={Boolean(ecsModal)}
        onCancel={() => setEcsModal(null)}
        onOk={async () => {
          if (!ecsModal || !ecsCidr.trim()) return;
          try {
            await api.setEgressOverride(ecsModal.forwardTag, ecsModal.upstreamTag, ecsCidr.trim());
            message.success('出口 ECS 已更新');
            setEcsModal(null);
            onRefresh();
          } catch (e) {
            message.error(e instanceof Error ? e.message : '设置失败');
          }
        }}
        okText="应用"
        cancelText="取消"
      >
        <div style={{ marginTop: 12 }}>
          <div style={{ marginBottom: 6, fontSize: 13, color: 'var(--muted)' }}>公网 IP 或 CIDR（例如 221.179.155.0/24）</div>
          <Input value={ecsCidr} onChange={(e) => setEcsCidr(e.target.value)} />
        </div>
      </Modal>
    </div>
  );
}
