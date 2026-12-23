import { useMemo, useState } from 'react';
import { Button, Input, Select, Space, Table, Tag, message } from 'antd';
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Cpu,
  Database,
  Globe,
  Play,
  Route,
  Server,
  ShieldAlert,
  Timer,
  Users,
} from 'lucide-react';
import { api } from '../lib/api';
import type {
  DnsTestResponse,
  FailoverStatus,
  OverviewResponse,
  RigelConfig,
  UpstreamGroupStatus,
} from '../lib/api';
import type { HighlightTraceState } from '../App';
import {
  formatBytes,
  formatCount,
  formatDuration,
  formatLatency,
  formatPercent,
} from '../lib/units';

interface Props {
  overview: OverviewResponse | null;
  config: RigelConfig | null;
  onRefresh: () => Promise<void>;
  onInspectTrace: (trace: HighlightTraceState) => void;
}

const QTYPES = ['A', 'AAAA', 'HTTPS', 'CNAME', 'TXT', 'MX', 'SRV', 'PTR', 'CAA'];
const PROTOCOLS = [
  { value: 'udp', label: 'UDP' },
  { value: 'tcp', label: 'TCP' },
  { value: 'dot', label: 'DoT' },
  { value: 'doh', label: 'DoH' },
  { value: 'doh3', label: 'DoH3' },
  { value: 'doq', label: 'DoQ' },
];

function DistributionCard({
  title,
  entries,
}: {
  title: string;
  entries: [string, number][];
}) {
  const total = entries.reduce((acc, [, v]) => acc + v, 0) || 1;
  return (
    <div className="section-card">
      <div className="section-header" style={{ marginBottom: 10 }}>
        <div className="section-title">{title}</div>
      </div>
      {entries.length === 0 ? (
        <div style={{ color: 'var(--faint)', fontSize: 13 }}>暂无统计数据</div>
      ) : (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
          {entries.slice(0, 8).map(([k, v]) => {
            const pct = Math.max(2, Math.round((v / total) * 100));
            return (
              <div className="bar-row" key={k}>
                <span className="mono" style={{ color: 'var(--ink)' }}>
                  {k}
                </span>
                <div className="bar-track">
                  <div className="bar-fill" style={{ width: `${pct}%` }} />
                </div>
                <span className="numeric" style={{ textAlign: 'right', color: 'var(--muted)' }}>
                  {formatCount(v)}
                </span>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}

export default function OverviewPage({ overview, config, onRefresh, onInspectTrace }: Props) {
  const [diagDomain, setDiagDomain] = useState('www.baidu.com');
  const [diagQtype, setDiagQtype] = useState('A');
  const [diagWorkflow, setDiagWorkflow] = useState<string | undefined>(undefined);
  const [diagClientIp, setDiagClientIp] = useState('');
  const [diagProtocol, setDiagProtocol] = useState('udp');
  const [diagLoading, setDiagLoading] = useState(false);
  const [diagResult, setDiagResult] = useState<DnsTestResponse | null>(null);
  const [switchingKey, setSwitchingKey] = useState<string | null>(null);

  const stats = overview?.stats;
  const totalQueries = stats?.total_queries ?? 0;
  const cacheHitRate = totalQueries > 0 ? (stats?.cache_hits ?? 0) / totalQueries : 0;
  const blockRate = totalQueries > 0 ? (stats?.blocked_total ?? 0) / totalQueries : 0;

  const totalCacheEntries = useMemo(() => {
    const list = overview?.resources.caches ?? [];
    return list.reduce((sum, item) => sum + Number(item.entries ?? 0), 0);
  }, [overview]);

  const protocolEntries = useMemo(
    () => Object.entries(stats?.protocol_counts ?? {}).sort((a, b) => b[1] - a[1]),
    [stats],
  );
  const qtypeEntries = useMemo(
    () => Object.entries(stats?.qtype_counts ?? {}).sort((a, b) => b[1] - a[1]),
    [stats],
  );
  const rcodeEntries = useMemo(
    () => Object.entries(stats?.rcode_counts ?? {}).sort((a, b) => b[1] - a[1]),
    [stats],
  );

  const upstreamRows = useMemo(() => {
    const rows: {
      key: string;
      groupId: string;
      groupName: string;
      id: string;
      addr: string;
      proxy?: string | null;
      queries: number;
      errors: number;
      inflight: number;
      ewma_rtt_ms: number;
      in_backoff: boolean;
    }[] = [];
    for (const g of (overview?.resources.upstreams ?? []) as UpstreamGroupStatus[]) {
      for (const u of g.upstreams ?? []) {
        rows.push({
          key: `${g.id}:${u.id}`,
          groupId: g.id,
          groupName: g.name || g.id,
          ...u,
        });
      }
    }
    return rows;
  }, [overview]);

  const handleFailoverSwitch = async (f: FailoverStatus, mode: string) => {
    setSwitchingKey(f.key);
    try {
      await api.setFailoverMode(f.workflow_id, f.node_id, mode);
      message.success(`已切换「${f.label}」为 ${mode === 'auto' ? '自动探测' : mode === 'force_primary' ? '强制主线' : '强制备线'}`);
      await onRefresh();
    } catch (err) {
      message.error(err instanceof Error ? err.message : '切换失败');
    } finally {
      setSwitchingKey(null);
    }
  };

  const runDiagnostic = async () => {
    const dom = diagDomain.trim();
    if (!dom) return;
    setDiagLoading(true);
    try {
      const res = await api.dnsTest({
        domain: dom,
        qtype: diagQtype,
        workflow: diagWorkflow,
        client_ip: diagClientIp.trim() || undefined,
        protocol: diagProtocol,
      });
      setDiagResult(res);
    } catch (err) {
      message.error(err instanceof Error ? err.message : '诊断测试失败');
    } finally {
      setDiagLoading(false);
    }
  };

  const failovers = overview?.resources.failovers ?? [];
  const mainWorkflows = (config?.workflows ?? []).filter((w) => !w.is_subflow);

  return (
    <>
      <div className="kpi-grid">
        <div className="kpi-card">
          <div className="kpi-card-top">
            <span>总查询量</span>
            <span className="kpi-icon">
              <Activity size={17} />
            </span>
          </div>
          <div className="kpi-value numeric">{formatCount(totalQueries)}</div>
          <div className="kpi-meta numeric">
            <span>处理中 {formatCount(stats?.inflight ?? 0)}</span>
            <span>运行时长 {formatDuration(overview?.uptime_secs)}</span>
          </div>
        </div>

        <div className="kpi-card">
          <div className="kpi-card-top">
            <span>缓存命中率</span>
            <span className="kpi-icon success">
              <Database size={17} />
            </span>
          </div>
          <div className="kpi-value numeric">{formatPercent(cacheHitRate)}</div>
          <div className="kpi-meta numeric">
            <span>命中 {formatCount(stats?.cache_hits ?? 0)}</span>
            <span>缓存条目 {formatCount(totalCacheEntries)}</span>
          </div>
        </div>

        <div className="kpi-card">
          <div className="kpi-card-top">
            <span>广告与策略拦截</span>
            <span className="kpi-icon warning">
              <ShieldAlert size={17} />
            </span>
          </div>
          <div className="kpi-value numeric">{formatPercent(blockRate)}</div>
          <div className="kpi-meta numeric">
            <span>拦截 {formatCount(stats?.blocked_total ?? 0)}</span>
            <span>异常 {formatCount(stats?.error_total ?? 0)}</span>
          </div>
        </div>

        <div className="kpi-card">
          <div className="kpi-card-top">
            <span>平均延迟与负载</span>
            <span className="kpi-icon">
              <Timer size={17} />
            </span>
          </div>
          <div className="kpi-value numeric">{formatLatency(stats?.avg_latency_ms)}</div>
          <div className="kpi-meta numeric">
            <span>
              <Cpu size={12} style={{ verticalAlign: -1, marginRight: 4 }} />
              {(overview?.system.process_cpu_percent ?? 0).toFixed(1)}%
            </span>
            <span>内存 {formatBytes(overview?.system.process_rss_bytes)}</span>
          </div>
        </div>
      </div>

      {failovers.length > 0 && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
          {failovers.map((f) => (
            <div key={f.key} className={`failover-banner ${f.degraded ? '' : 'healthy'}`}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                {f.degraded ? (
                  <AlertTriangle size={17} style={{ color: 'var(--warning)' }} />
                ) : (
                  <CheckCircle2 size={17} style={{ color: 'var(--success)' }} />
                )}
                <div>
                  <div style={{ fontWeight: 600, fontSize: 13.5 }}>
                    {f.label}
                    <span className="mono" style={{ marginLeft: 8, color: 'var(--faint)' }}>
                      {f.workflow_id} / {f.node_id}
                    </span>
                  </div>
                  <div style={{ fontSize: 12, color: 'var(--muted)' }}>
                    状态：{f.degraded ? '已切换至备线' : '主线正常'} · 模式：
                    {f.mode === 'auto'
                      ? '自动探测'
                      : f.mode === 'force_primary'
                        ? '强制主线'
                        : '强制备线'}
                    {f.last_error ? ` · 最近异常：${f.last_error}` : ''}
                  </div>
                </div>
              </div>
              <Space size={6}>
                <Button
                  size="small"
                  className={`rigel-btn ${f.mode === 'auto' ? 'rigel-btn-primary' : ''}`}
                  loading={switchingKey === f.key}
                  onClick={() => handleFailoverSwitch(f, 'auto')}
                >
                  自动
                </Button>
                <Button
                  size="small"
                  className={`rigel-btn ${f.mode === 'force_primary' ? 'rigel-btn-primary' : ''}`}
                  loading={switchingKey === f.key}
                  onClick={() => handleFailoverSwitch(f, 'force_primary')}
                >
                  强制主线
                </Button>
                <Button
                  size="small"
                  className={`rigel-btn ${f.mode === 'force_secondary' ? 'rigel-btn-primary' : ''}`}
                  loading={switchingKey === f.key}
                  onClick={() => handleFailoverSwitch(f, 'force_secondary')}
                >
                  强制备线
                </Button>
              </Space>
            </div>
          ))}
        </div>
      )}

      <div className="section-card">
        <div className="section-header">
          <div className="section-title">
            <Route size={16} />
            <span>链路诊断</span>
          </div>
          {diagResult && diagResult.trace.length > 0 && (
            <Button
              size="small"
              className="rigel-btn rigel-btn-primary"
              onClick={() =>
                onInspectTrace({
                  workflowId: diagResult.workflow,
                  domain: diagDomain.trim(),
                  hops: diagResult.trace,
                })
              }
            >
              在画布查看路径
            </Button>
          )}
        </div>

        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, alignItems: 'center' }}>
          <Input
            style={{ width: 240 }}
            value={diagDomain}
            onChange={(e) => setDiagDomain(e.target.value)}
            onPressEnter={runDiagnostic}
            placeholder="输入测试域名"
          />
          <Select
            style={{ width: 104 }}
            value={diagQtype}
            onChange={setDiagQtype}
            options={QTYPES.map((t) => ({ value: t, label: t }))}
          />
          <Select
            style={{ width: 156 }}
            allowClear
            placeholder="默认工作流"
            value={diagWorkflow}
            onChange={setDiagWorkflow}
            options={mainWorkflows.map((w) => ({ value: w.id, label: w.name || w.id }))}
          />
          <Input
            style={{ width: 156 }}
            value={diagClientIp}
            onChange={(e) => setDiagClientIp(e.target.value)}
            placeholder="模拟客户端 IP"
          />
          <Select
            style={{ width: 96 }}
            value={diagProtocol}
            onChange={setDiagProtocol}
            options={PROTOCOLS}
          />
          <Button
            className="rigel-btn rigel-btn-primary"
            icon={<Play size={14} />}
            loading={diagLoading}
            onClick={runDiagnostic}
          >
            执行诊断
          </Button>
        </div>

        {diagResult && (
          <div
            style={{
              marginTop: 14,
              padding: 14,
              borderRadius: 'var(--radius-subcard)',
              background: 'var(--surface-subtle)',
              border: '1px solid var(--line)',
            }}
          >
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, marginBottom: 10 }}>
              <Tag color={diagResult.rcode === 'NOERROR' ? 'green' : 'orange'}>
                {diagResult.rcode}
              </Tag>
              <Tag>{formatLatency(diagResult.latency_ms)}</Tag>
              {diagResult.route && <Tag color="blue">路由：{diagResult.route}</Tag>}
              {diagResult.upstream && <Tag>上游：{diagResult.upstream}</Tag>}
              {diagResult.cache_hit && <Tag color="cyan">缓存命中</Tag>}
              {diagResult.blocked && <Tag color="red">已拦截</Tag>}
              {diagResult.device_name && <Tag color="purple">设备：{diagResult.device_name}</Tag>}
              {diagResult.ede_codes.map((c) => (
                <Tag key={c} color="gold">
                  EDE {c}
                </Tag>
              ))}
            </div>

            {diagResult.answers.length > 0 && (
              <div className="mono" style={{ marginBottom: 10, fontSize: 12.5 }}>
                {diagResult.answers.map((a, idx) => (
                  <div key={idx}>
                    {a.name} {a.ttl} IN {a.type} {a.data}
                  </div>
                ))}
              </div>
            )}

            {diagResult.trace.length > 0 && (
              <div className="flow-strip" style={{ marginBottom: 0 }}>
                {diagResult.trace.map((hop, idx) => (
                  <span key={`${hop.node_id}-${idx}`} className="flow-node action">
                    <span>{hop.node_id}</span>
                    {hop.out_port && (
                      <span className="mono" style={{ color: 'var(--faint)' }}>
                        [{hop.out_port}]
                      </span>
                    )}
                    <span className="numeric" style={{ color: 'var(--faint)', fontSize: 11 }}>
                      {hop.elapsed_us} µs
                    </span>
                  </span>
                ))}
              </div>
            )}
          </div>
        )}
      </div>

      <div
        style={{
          display: 'grid',
          gridTemplateColumns: 'repeat(3, minmax(0, 1fr))',
          gap: 16,
        }}
      >
        <DistributionCard title="协议分布" entries={protocolEntries} />
        <DistributionCard title="记录类型分布" entries={qtypeEntries} />
        <DistributionCard title="状态码分布" entries={rcodeEntries} />
      </div>

      <div className="section-card">
        <div className="section-header">
          <div className="section-title">
            <Server size={16} />
            <span>上游服务器实时状态</span>
          </div>
        </div>
        <Table
          size="small"
          pagination={false}
          dataSource={upstreamRows}
          columns={[
            {
              title: '上游组',
              dataIndex: 'groupName',
              width: 150,
            },
            {
              title: '节点地址',
              dataIndex: 'addr',
              render: (v: string, r) => (
                <div>
                  <div className="mono">{v}</div>
                  {r.proxy && (
                    <div className="mono" style={{ fontSize: 11, color: 'var(--faint)' }}>
                      代理：{r.proxy}
                    </div>
                  )}
                </div>
              ),
            },
            {
              title: 'EWMA 延迟',
              dataIndex: 'ewma_rtt_ms',
              width: 110,
              render: (v: number) => <span className="numeric">{formatLatency(v)}</span>,
            },
            {
              title: '查询 / 异常',
              width: 130,
              render: (_, r) => (
                <span className="numeric">
                  {formatCount(r.queries)} / {formatCount(r.errors)}
                </span>
              ),
            },
            {
              title: '并发',
              dataIndex: 'inflight',
              width: 80,
              render: (v: number) => <span className="numeric">{v}</span>,
            },
            {
              title: '状态',
              width: 96,
              render: (_, r) =>
                r.in_backoff ? <Tag color="orange">退避中</Tag> : <Tag color="green">健康</Tag>,
            },
          ]}
        />
      </div>

      <div className="two-col">
        <div className="section-card">
          <div className="section-header">
            <div className="section-title">
              <Globe size={16} />
              <span>热门域名</span>
            </div>
          </div>
          <Table
            size="small"
            pagination={false}
            dataSource={(stats?.top_domains ?? []).slice(0, 10).map((item) => ({
              key: item.key,
              domain: item.key,
              count: item.count,
            }))}
            columns={[
              {
                title: '域名',
                dataIndex: 'domain',
                render: (v: string) => <span className="mono">{v}</span>,
              },
              {
                title: '次数',
                dataIndex: 'count',
                width: 90,
                align: 'right',
                render: (v: number) => <span className="numeric">{formatCount(v)}</span>,
              },
            ]}
          />
        </div>

        <div className="section-card">
          <div className="section-header">
            <div className="section-title">
              <Users size={16} />
              <span>活跃客户端</span>
            </div>
          </div>
          <Table
            size="small"
            pagination={false}
            dataSource={(stats?.top_clients ?? []).slice(0, 10).map((c) => ({
              key: c.key,
              ip: c.key,
              device_name: c.label,
              count: c.count,
            }))}
            columns={[
              {
                title: '客户端',
                dataIndex: 'ip',
                render: (v: string, r) => (
                  <Space size={6}>
                    <span className="mono">{v}</span>
                    {r.device_name && <Tag color="blue">{r.device_name}</Tag>}
                  </Space>
                ),
              },
              {
                title: '次数',
                dataIndex: 'count',
                width: 90,
                align: 'right',
                render: (v: number) => <span className="numeric">{formatCount(v)}</span>,
              },
            ]}
          />
        </div>
      </div>
    </>
  );
}
