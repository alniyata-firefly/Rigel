import { useState } from 'react';
import { Button, Input, Select, Table, Tag, message } from 'antd';
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Cpu,
  Database,
  Globe,
  Play,
  ShieldBan,
  Timer,
  Users,
} from 'lucide-react';
import { api } from '../lib/api';
import type { OverviewResponse, PluginMeta, PluginSpec, TraceEvent } from '../lib/api';
import { humanizeExec, humanizeTag } from '../lib/humanize';
import {
  formatBytes,
  formatCount,
  formatDuration,
  formatLatency,
  formatPercent,
} from '../lib/units';

interface Props {
  data: OverviewResponse | null;
  plugins?: PluginSpec[];
  catalog?: PluginMeta[];
  onRefresh: () => void;
}

export default function OverviewPage({ data, plugins = [], catalog = [], onRefresh }: Props) {
  const metaById = new Map(catalog.map((m) => [m.id, m]));
  const [diagDomain, setDiagDomain] = useState('www.bilibili.com');
  const [diagQtype, setDiagQtype] = useState('A');
  const [diagBusy, setDiagBusy] = useState(false);
  const [diagResult, setDiagResult] = useState<{
    rcode: string;
    answers: { name: string; type: string; ttl: number; data: string }[];
    upstream?: string;
    route?: string;
    cache_hit: boolean;
    blocked: boolean;
    ede_codes: number[];
    latency_ms: number;
    trace: TraceEvent[];
  } | null>(null);

  const stats = data?.stats;
  const total = stats?.total_queries ?? 0;
  const hitRate = total > 0 ? (stats?.cache_hits ?? 0) / total : 0;
  const blockRate = total > 0 ? (stats?.blocked_total ?? 0) / total : 0;

  const allUpstreams = (data?.forwards ?? []).flatMap((f) =>
    f.upstreams.map((u) => ({ ...u, forward: f.tag, key: `${f.tag}:${u.tag}` })),
  );

  async function switchFailover(tag: string, mode: 'auto' | 'force_primary' | 'force_secondary') {
    try {
      await api.setFailoverMode(tag, mode);
      message.success(`已切换 ${tag} 模式`);
      onRefresh();
    } catch (e) {
      message.error(e instanceof Error ? e.message : '切换失败');
    }
  }

  async function runDiag() {
    if (!diagDomain.trim()) return;
    setDiagBusy(true);
    try {
      const res = await api.dnsTest({ domain: diagDomain.trim(), qtype: diagQtype });
      setDiagResult(res);
      onRefresh();
    } catch (e) {
      message.error(e instanceof Error ? e.message : '探测失败');
    } finally {
      setDiagBusy(false);
    }
  }

  return (
    <>
      {(data?.failovers ?? []).map((hf) => (
        <div
          key={hf.tag}
          className={`failover-banner ${hf.degraded ? '' : 'healthy'}`}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
            {hf.degraded ? (
              <AlertTriangle size={18} style={{ color: 'var(--warning)' }} />
            ) : (
              <CheckCircle2 size={18} style={{ color: 'var(--success)' }} />
            )}
            <strong>{humanizeTag(hf.tag, plugins, metaById)}</strong>
            <Tag color={hf.degraded ? 'orange' : 'green'}>
              {hf.degraded ? '故障切备中' : '主路正常'}
            </Tag>
            <span style={{ color: 'var(--muted)', fontSize: 12.5 }}>
              {humanizeTag(hf.primary, plugins, metaById)} → {humanizeTag(hf.secondary, plugins, metaById)}
            </span>
            {hf.last_error && (
              <span style={{ color: 'var(--faint)', fontSize: 12 }}>{hf.last_error}</span>
            )}
          </div>
          <div className="pill-group">
            {(['auto', 'force_primary', 'force_secondary'] as const).map((m) => (
              <button
                key={m}
                type="button"
                className={`filter-pill ${hf.mode === m ? 'active' : ''}`}
                onClick={() => switchFailover(hf.tag, m)}
              >
                {m === 'auto' ? '自动探测' : m === 'force_primary' ? '强制主路' : '强制备路'}
              </button>
            ))}
          </div>
        </div>
      ))}

      <div className="kpi-grid">
        <div className="kpi-card">
          <div className="kpi-card-top">
            <span>总查询量</span>
            <span className="kpi-icon"><Activity size={17} /></span>
          </div>
          <div className="kpi-value numeric">{formatCount(total)}</div>
          <div className="kpi-meta numeric">
            <span>处理中 {stats?.inflight ?? 0}</span>
            <span>异常 {formatCount(stats?.error_total ?? 0)}</span>
          </div>
        </div>

        <div className="kpi-card">
          <div className="kpi-card-top">
            <span>缓存命中率</span>
            <span className="kpi-icon success"><Database size={17} /></span>
          </div>
          <div className="kpi-value numeric">{formatPercent(hitRate)}</div>
          <div className="kpi-meta numeric">
            <span>命中 {formatCount(stats?.cache_hits ?? 0)}</span>
            <span>平均延迟 {formatLatency(stats?.avg_latency_ms)}</span>
          </div>
        </div>

        <div className="kpi-card">
          <div className="kpi-card-top">
            <span>策略拦截</span>
            <span className="kpi-icon warning"><ShieldBan size={17} /></span>
          </div>
          <div className="kpi-value numeric">{formatCount(stats?.blocked_total ?? 0)}</div>
          <div className="kpi-meta numeric">
            <span>拦截率 {formatPercent(blockRate)}</span>
            <span>监听口 {data?.listeners.length ?? 0}</span>
          </div>
        </div>

        <div className="kpi-card">
          <div className="kpi-card-top">
            <span>进程资源</span>
            <span className="kpi-icon"><Cpu size={17} /></span>
          </div>
          <div className="kpi-value numeric">
            {formatBytes(data?.system.process_rss_bytes)}
          </div>
          <div className="kpi-meta numeric">
            <span>CPU {(data?.system.process_cpu_percent ?? 0).toFixed(1)}%</span>
            <span>运行 {formatDuration(data?.uptime_secs)}</span>
          </div>
        </div>
      </div>

      <div className="section-card">
        <div className="section-header">
          <div className="section-title">
            <Timer size={16} />
            <span>链路诊断测试</span>
          </div>
        </div>
        <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap', alignItems: 'center' }}>
          <Input
            value={diagDomain}
            onChange={(e) => setDiagDomain(e.target.value)}
            onPressEnter={runDiag}
            placeholder="输入域名，例如 www.bilibili.com"
            style={{ width: 280 }}
          />
          <Select
            value={diagQtype}
            onChange={setDiagQtype}
            style={{ width: 110 }}
            options={['A', 'AAAA', 'HTTPS', 'CNAME', 'TXT', 'PTR'].map((v) => ({
              value: v,
              label: v,
            }))}
          />
          <Button
            className="rigel-btn rigel-btn-primary"
            icon={<Play size={14} />}
            loading={diagBusy}
            onClick={runDiag}
          >
            执行诊断
          </Button>
          {diagResult && (
            <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
              <Tag color={diagResult.blocked ? 'red' : diagResult.rcode === 'NOERROR' ? 'green' : 'orange'}>
                {diagResult.rcode}
              </Tag>
              {diagResult.cache_hit && <Tag color="blue">缓存命中</Tag>}
              {diagResult.upstream && <Tag>{diagResult.upstream}</Tag>}
              {diagResult.route && <Tag>{diagResult.route}</Tag>}
              {diagResult.ede_codes.map((c) => (
                <Tag key={c} color="volcano">EDE {c}</Tag>
              ))}
              <span className="numeric" style={{ color: 'var(--muted)', fontSize: 12.5 }}>
                {formatLatency(diagResult.latency_ms)}
              </span>
            </div>
          )}
        </div>
        {diagResult && (
          <div style={{ marginTop: 12, display: 'grid', gap: 8 }}>
            {diagResult.answers.length > 0 && (
              <div className="mono" style={{ color: 'var(--ink)', display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                {diagResult.answers.map((a, i) => (
                  <Tag key={i}>
                    {a.type} {a.data} ({a.ttl}s)
                  </Tag>
                ))}
              </div>
            )}
            {diagResult.trace.length > 0 && (
              <div className="flow-strip" style={{ marginBottom: 0 }}>
                {diagResult.trace.map((ev, i) => (
                  <span key={i} className="flow-node">
                    <strong>{humanizeExec(ev.plugin, plugins, metaById)}</strong>
                    <span className="numeric" style={{ color: 'var(--faint)' }}>
                      {formatLatency(ev.elapsed_us / 1000)}
                    </span>
                  </span>
                ))}
              </div>
            )}
          </div>
        )}
      </div>

      <div className="section-card">
        <div className="section-header">
          <div className="section-title">
            <Globe size={16} />
            <span>上游健康状态</span>
          </div>
        </div>
        <Table
          size="small"
          pagination={false}
          dataSource={allUpstreams}
          columns={[
            { title: '转发器', dataIndex: 'forward', width: 140 },
            { title: '上游标识', dataIndex: 'tag', width: 150 },
            { title: '地址', dataIndex: 'addr', render: (v: string) => <span className="mono">{v}</span> },
            {
              title: '请求 / 成功 / 失败',
              key: 'counts',
              width: 170,
              render: (_, r) => (
                <span className="numeric">
                  {formatCount(r.queries)} / {formatCount(r.successes)} / {formatCount(r.errors)}
                </span>
              ),
            },
            {
              title: '平均延迟',
              dataIndex: 'avg_latency_ms',
              width: 110,
              render: (v: number) => <span className="numeric">{formatLatency(v)}</span>,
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
            rowKey="key"
            dataSource={stats?.top_domains ?? []}
            columns={[
              { title: '域名', dataIndex: 'key', render: (v: string) => <span className="mono">{v}</span> },
              {
                title: '查询次数',
                dataIndex: 'count',
                width: 110,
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
            rowKey="key"
            dataSource={stats?.top_clients ?? []}
            columns={[
              { title: '客户端 IP', dataIndex: 'key', render: (v: string) => <span className="mono">{v}</span> },
              {
                title: '查询次数',
                dataIndex: 'count',
                width: 110,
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
