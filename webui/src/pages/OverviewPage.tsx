import { useEffect, useMemo, useState } from 'react';
import { Space, Table, Tag } from 'antd';
import {
  Activity,
  BarChart3,
  Cpu,
  Database,
  Globe,
  Server,
  ShieldAlert,
  Timer,
  Users,
} from 'lucide-react';
import { api } from '../lib/api';
import type {
  OverviewResponse,
  RigelConfig,
  TimeSeriesPoint,
  UpstreamGroupStatus,
} from '../lib/api';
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
}

function buildSmoothPath(points: { x: number; y: number }[]): string {
  if (points.length === 0) return '';
  if (points.length === 1) return `M ${points[0].x} ${points[0].y}`;
  let d = `M ${points[0].x.toFixed(1)} ${points[0].y.toFixed(1)}`;
  for (let i = 1; i < points.length; i += 1) {
    const prev = points[i - 1];
    const curr = points[i];
    const cx = ((prev.x + curr.x) / 2).toFixed(1);
    d += ` C ${cx} ${prev.y.toFixed(1)}, ${cx} ${curr.y.toFixed(1)}, ${curr.x.toFixed(1)} ${curr.y.toFixed(1)}`;
  }
  return d;
}

function KpiSparkline({
  values,
  color,
  id,
}: {
  values: number[];
  color: string;
  id: string;
}) {
  const w = 220;
  const h = 42;
  const max = Math.max(...values, 1);
  const pts = values.map((v, i) => ({
    x: values.length > 1 ? (i / (values.length - 1)) * w : w,
    y: h - 4 - (v / max) * (h - 10),
  }));
  const line = buildSmoothPath(pts);
  const area = pts.length > 1 ? `${line} L ${w} ${h} L 0 ${h} Z` : '';

  return (
    <svg
      viewBox={`0 0 ${w} ${h}`}
      preserveAspectRatio="none"
      style={{ width: '100%', height: 42, display: 'block', marginTop: 2 }}
      aria-hidden="true"
    >
      <defs>
        <linearGradient id={`spark-${id}`} x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stopColor={color} stopOpacity="0.26" />
          <stop offset="100%" stopColor={color} stopOpacity="0.01" />
        </linearGradient>
      </defs>
      {area && <path d={area} fill={`url(#spark-${id})`} />}
      {line && (
        <path
          d={line}
          fill="none"
          stroke={color}
          strokeWidth="1.9"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
      )}
    </svg>
  );
}

type TrendRange = '1h' | '24h' | '7d' | '30d';

function formatBucketLabel(unix: number, mode: TrendRange): string {
  const d = new Date(unix * 1000);
  const mm = String(d.getMonth() + 1).padStart(2, '0');
  const dd = String(d.getDate()).padStart(2, '0');
  const hh = String(d.getHours()).padStart(2, '0');
  const mi = String(d.getMinutes()).padStart(2, '0');
  if (mode === '1h') return `${hh}:${mi}`;
  if (mode === '24h') return `${hh}:00`;
  return `${mm}-${dd}`;
}

function MainTrendChart({
  series,
  range,
  onChangeRange,
}: {
  series: TimeSeriesPoint[];
  range: TrendRange;
  onChangeRange: (r: TrendRange) => void;
}) {
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);
  const w = 960;
  const h = 210;
  const padL = 44;
  const padR = 14;
  const padT = 14;
  const padB = 26;
  const chartW = w - padL - padR;
  const chartH = h - padT - padB;

  const maxVal = Math.max(
    ...series.map((p) => Math.max(p.total, p.cache_hits, p.blocked)),
    4,
  );
  const yTicks = [0, 0.25, 0.5, 0.75, 1].map((r) => Math.round(maxVal * r));

  const mapPoints = (getter: (p: TimeSeriesPoint) => number) =>
    series.map((p, i) => ({
      x: padL + (series.length > 1 ? (i / (series.length - 1)) * chartW : chartW),
      y: padT + chartH - (getter(p) / maxVal) * chartH,
    }));

  const totalPts = mapPoints((p) => p.total);
  const cachePts = mapPoints((p) => p.cache_hits);
  const blockPts = mapPoints((p) => p.blocked);

  const totalLine = buildSmoothPath(totalPts);
  const cacheLine = buildSmoothPath(cachePts);
  const blockLine = buildSmoothPath(blockPts);
  const totalArea =
    totalPts.length > 1
      ? `${totalLine} L ${(padL + chartW).toFixed(1)} ${(padT + chartH).toFixed(1)} L ${padL} ${(padT + chartH).toFixed(1)} Z`
      : '';

  const hovered = hoverIdx != null ? series[hoverIdx] : null;
  const hoveredX = hoverIdx != null && totalPts[hoverIdx] ? totalPts[hoverIdx].x : null;

  return (
    <div className="section-card">
      <div className="section-header" style={{ marginBottom: 10 }}>
        <div className="section-title">
          <BarChart3 size={16} strokeWidth={1.75} />
          <span>DNS 查询趋势</span>
        </div>
        <div style={{ display: 'flex', alignItems: 'center', gap: 14, flexWrap: 'wrap' }}>
          <Space size={14} style={{ fontSize: 12, color: 'var(--muted)' }}>
            <span>
              <span
                style={{
                  display: 'inline-block',
                  width: 9,
                  height: 9,
                  borderRadius: 99,
                  background: 'var(--accent)',
                  marginRight: 5,
                }}
              />
              总查询
            </span>
            <span>
              <span
                style={{
                  display: 'inline-block',
                  width: 9,
                  height: 9,
                  borderRadius: 99,
                  background: 'var(--success)',
                  marginRight: 5,
                }}
              />
              缓存命中
            </span>
            <span>
              <span
                style={{
                  display: 'inline-block',
                  width: 9,
                  height: 9,
                  borderRadius: 99,
                  background: 'var(--warning)',
                  marginRight: 5,
                }}
              />
              已拦截
            </span>
          </Space>
          <div className="pill-group">
            {(
              [
                ['1h', '近 1 小时'],
                ['24h', '近 24 小时'],
                ['7d', '近 7 天'],
                ['30d', '近 30 天'],
              ] as const
            ).map(([k, label]) => (
              <button
                key={k}
                type="button"
                className={`filter-pill ${range === k ? 'active' : ''}`}
                onClick={() => onChangeRange(k)}
              >
                {label}
              </button>
            ))}
          </div>
        </div>
      </div>

      <div style={{ position: 'relative' }}>
        <svg
          viewBox={`0 0 ${w} ${h}`}
          style={{ width: '100%', height: 215, display: 'block' }}
          onMouseLeave={() => setHoverIdx(null)}
        >
          <defs>
            <linearGradient id="trend-total-fill" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="var(--accent)" stopOpacity="0.24" />
              <stop offset="100%" stopColor="var(--accent)" stopOpacity="0.01" />
            </linearGradient>
          </defs>

          {yTicks.map((val, idx) => {
            const y = padT + chartH - (val / maxVal) * chartH;
            return (
              <g key={idx}>
                <line
                  x1={padL}
                  y1={y}
                  x2={padL + chartW}
                  y2={y}
                  stroke="var(--line)"
                  strokeDasharray="3 3"
                />
                <text
                  x={padL - 8}
                  y={y + 4}
                  textAnchor="end"
                  fontSize="11"
                  fill="var(--faint)"
                >
                  {formatCount(val)}
                </text>
              </g>
            );
          })}

          {series.map((p, i) => {
            const step = range === '1h' ? 10 : range === '24h' ? 4 : range === '30d' ? 5 : 1;
            if (i % step !== 0 && i !== series.length - 1) return null;
            const x = padL + (series.length > 1 ? (i / (series.length - 1)) * chartW : chartW);
            return (
              <text
                key={p.bucket_unix}
                x={x}
                y={h - 6}
                textAnchor="middle"
                fontSize="11"
                fill="var(--faint)"
              >
                {formatBucketLabel(p.bucket_unix, range)}
              </text>
            );
          })}

          {totalArea && <path d={totalArea} fill="url(#trend-total-fill)" />}
          {totalLine && (
            <path d={totalLine} fill="none" stroke="var(--accent)" strokeWidth="2.1" />
          )}
          {cacheLine && (
            <path d={cacheLine} fill="none" stroke="var(--success)" strokeWidth="1.8" />
          )}
          {blockLine && (
            <path d={blockLine} fill="none" stroke="var(--warning)" strokeWidth="1.7" />
          )}

          {hoveredX != null && (
            <line
              x1={hoveredX}
              y1={padT}
              x2={hoveredX}
              y2={padT + chartH}
              stroke="var(--accent-border)"
              strokeDasharray="4 3"
            />
          )}

          {series.map((p, i) => {
            const sliceW = chartW / Math.max(series.length, 1);
            const x = padL + (series.length > 1 ? (i / (series.length - 1)) * chartW : 0) - sliceW / 2;
            return (
              <rect
                key={p.bucket_unix}
                x={Math.max(padL, x)}
                y={padT}
                width={sliceW}
                height={chartH}
                fill="transparent"
                onMouseEnter={() => setHoverIdx(i)}
              />
            );
          })}
        </svg>

        {hovered && (
          <div
            className="glass-surface numeric"
            style={{
              position: 'absolute',
              top: 10,
              right: 16,
              padding: '8px 12px',
              borderRadius: 12,
              fontSize: 12,
              pointerEvents: 'none',
            }}
          >
            <div style={{ fontWeight: 600, marginBottom: 4 }}>
              时段 {formatBucketLabel(hovered.bucket_unix, range)}
            </div>
            <div>总查询：{formatCount(hovered.total)}</div>
            <div style={{ color: 'var(--success)' }}>缓存命中：{formatCount(hovered.cache_hits)}</div>
            <div style={{ color: 'var(--warning)' }}>已拦截：{formatCount(hovered.blocked)}</div>
            <div style={{ color: 'var(--muted)' }}>
              平均延迟：{formatLatency(hovered.avg_latency_ms)}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}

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
                  {k.toUpperCase()}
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

export default function OverviewPage({ overview, config }: Props) {
  const [range, setRange] = useState<TrendRange>('1h');
  const [remoteSeries, setRemoteSeries] = useState<TimeSeriesPoint[] | null>(null);

  const stats = overview?.stats;
  const totalQueries = stats?.total_queries ?? 0;
  const cacheHitRate = totalQueries > 0 ? (stats?.cache_hits ?? 0) / totalQueries : 0;
  const blockRate = totalQueries > 0 ? (stats?.blocked_total ?? 0) / totalQueries : 0;

  useEffect(() => {
    if (range === '1h' || range === '24h') {
      setRemoteSeries(null);
      return;
    }
    let cancelled = false;
    api
      .timeseries(range)
      .then((res) => {
        if (!cancelled) setRemoteSeries(res.points);
      })
      .catch(() => {
        if (!cancelled) setRemoteSeries([]);
      });
    return () => {
      cancelled = true;
    };
  }, [range]);

  const series = useMemo(() => {
    if (range === '7d' || range === '30d') return remoteSeries ?? [];
    const ts = stats?.timeseries;
    if (!ts) return [];
    return range === '1h' ? ts.minutely_60m : ts.hourly_24h;
  }, [stats, range, remoteSeries]);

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

  // Check which upstream group IDs currently have an active failover triggered
  const degradedGroupIds = useMemo(() => {
    const set = new Set<string>();
    const activeFailovers = (overview?.resources.failovers ?? []).filter((f) => f.degraded);
    if (activeFailovers.length === 0 || !config) return set;
    for (const f of activeFailovers) {
      const wf = config.workflows.find((w) => w.id === f.workflow_id);
      const node = wf?.nodes.find((n) => n.id === f.node_id);
      if (node?.config.type === 'query') {
        for (const u of node.config.upstreams) set.add(u.upstream_id);
      }
    }
    return set;
  }, [overview, config]);

  const upstreamRows = useMemo(() => {
    const rows: {
      key: string;
      groupId: string;
      groupName: string;
      degraded: boolean;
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
      const cfgGroup = config?.resources.upstreams.find((u) => u.id === g.id);
      for (const u of g.upstreams ?? []) {
        rows.push({
          key: `${g.id}:${u.id}`,
          groupId: g.id,
          groupName: cfgGroup?.name || g.name || g.id,
          degraded: degradedGroupIds.has(g.id),
          id: u.id,
          addr: u.addr,
          proxy: u.proxy ?? null,
          queries: u.queries ?? 0,
          errors: u.errors ?? 0,
          inflight: u.inflight ?? 0,
          ewma_rtt_ms: u.avg_latency_ms ?? u.ewma_rtt_ms ?? 0,
          in_backoff: Boolean(u.in_backoff),
        });
      }
    }
    return rows;
  }, [overview, config, degradedGroupIds]);

  const sparkTotal = series.map((p) => p.total);
  const sparkCache = series.map((p) => p.cache_hits);
  const sparkBlock = series.map((p) => p.blocked);
  const sparkLatency = series.map((p) => p.avg_latency_ms);

  return (
    <>
      <div className="kpi-grid">
        <div className="kpi-card">
          <div className="kpi-card-top">
            <span>总查询量</span>
            <span className="kpi-icon">
              <Activity size={17} strokeWidth={1.75} />
            </span>
          </div>
          <div className="kpi-value numeric">{formatCount(totalQueries)}</div>
          <KpiSparkline values={sparkTotal} color="var(--accent)" id="total" />
          <div className="kpi-meta numeric">
            <span>当前并发查询 {formatCount(stats?.inflight ?? 0)}</span>
            <span>运行 {formatDuration(overview?.uptime_secs)}</span>
          </div>
        </div>

        <div className="kpi-card">
          <div className="kpi-card-top">
            <span>缓存命中率</span>
            <span className="kpi-icon success">
              <Database size={17} strokeWidth={1.75} />
            </span>
          </div>
          <div className="kpi-value numeric">{formatPercent(cacheHitRate)}</div>
          <KpiSparkline values={sparkCache} color="var(--success)" id="cache" />
          <div className="kpi-meta numeric">
            <span>命中 {formatCount(stats?.cache_hits ?? 0)}</span>
            <span>缓存记录 {formatCount(totalCacheEntries)} 条</span>
          </div>
        </div>

        <div className="kpi-card">
          <div className="kpi-card-top">
            <span>广告与策略拦截</span>
            <span className="kpi-icon warning">
              <ShieldAlert size={17} strokeWidth={1.75} />
            </span>
          </div>
          <div className="kpi-value numeric">{formatPercent(blockRate)}</div>
          <KpiSparkline values={sparkBlock} color="var(--warning)" id="block" />
          <div className="kpi-meta numeric">
            <span>拦截 {formatCount(stats?.blocked_total ?? 0)}</span>
            <span>失败 {formatCount(stats?.error_total ?? 0)}</span>
          </div>
        </div>

        <div className="kpi-card">
          <div className="kpi-card-top">
            <span>平均响应延迟</span>
            <span className="kpi-icon">
              <Timer size={17} strokeWidth={1.75} />
            </span>
          </div>
          <div className="kpi-value numeric">{formatLatency(stats?.avg_latency_ms)}</div>
          <KpiSparkline values={sparkLatency} color="var(--btn-accent)" id="lat" />
          <div className="kpi-meta numeric">
            <span>
              <Cpu size={12} strokeWidth={1.75} style={{ verticalAlign: -1, marginRight: 4 }} />
              {(overview?.system.process_cpu_percent ?? 0).toFixed(1)}%
            </span>
            <span>内存 {formatBytes(overview?.system.process_rss_bytes)}</span>
          </div>
        </div>
      </div>

      <MainTrendChart series={series} range={range} onChangeRange={setRange} />

      <div
        style={{
          display: 'grid',
          gridTemplateColumns: 'repeat(3, minmax(0, 1fr))',
          gap: 16,
        }}
      >
        <DistributionCard title="接入协议分布" entries={protocolEntries} />
        <DistributionCard title="记录类型分布" entries={qtypeEntries} />
        <DistributionCard title="响应状态码分布" entries={rcodeEntries} />
      </div>

      <div className="section-card">
        <div className="section-header">
          <div className="section-title">
            <Server size={16} strokeWidth={1.75} />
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
              width: 170,
              render: (v: string, r) => (
                <Space size={6}>
                  <span>{v}</span>
                  {r.degraded && <Tag color="orange">已故障转移</Tag>}
                </Space>
              ),
            },
            {
              title: '节点地址',
              dataIndex: 'addr',
              render: (v: string, r) => (
                <div>
                  <div className="mono">{v}</div>
                  {r.proxy && (
                    <div className="mono" style={{ fontSize: 11, color: 'var(--faint)' }}>
                      出站代理：{r.proxy}
                    </div>
                  )}
                </div>
              ),
            },
            {
              title: 'EWMA 延迟',
              dataIndex: 'ewma_rtt_ms',
              width: 115,
              render: (v: number) => <span className="numeric">{formatLatency(v)}</span>,
            },
            {
              title: '总请求 / 失败',
              width: 130,
              render: (_, r) => (
                <span className="numeric">
                  {formatCount(r.queries)} / {formatCount(r.errors)}
                </span>
              ),
            },
            {
              title: '当前并发',
              dataIndex: 'inflight',
              width: 90,
              render: (v: number) => <span className="numeric">{v}</span>,
            },
            {
              title: '状态',
              width: 100,
              render: (_, r) =>
                r.in_backoff ? <Tag color="orange">冷却退避</Tag> : <Tag color="green">正常</Tag>,
            },
          ]}
        />
      </div>

      <div className="two-col">
        <div className="section-card">
          <div className="section-header">
            <div className="section-title">
              <Globe size={16} strokeWidth={1.75} />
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
                title: '查询次数',
                dataIndex: 'count',
                width: 96,
                align: 'right',
                render: (v: number) => <span className="numeric">{formatCount(v)}</span>,
              },
            ]}
          />
        </div>

        <div className="section-card">
          <div className="section-header">
            <div className="section-title">
              <Users size={16} strokeWidth={1.75} />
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
                title: '查询次数',
                dataIndex: 'count',
                width: 96,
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
