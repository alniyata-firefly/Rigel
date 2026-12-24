import { useCallback, useEffect, useRef, useState } from 'react';
import {
  Button,
  Drawer,
  Input,
  Select,
  Space,
  Switch,
  Table,
  Tabs,
  Tag,
  message,
} from 'antd';
import {
  Pause,
  Play,
  RefreshCw,
  Route,
  ScrollText,
  Terminal,
} from 'lucide-react';
import { api } from '../lib/api';
import type {
  OverviewResponse,
  QueryRecord,
  RigelConfig,
  RuntimeLogEntry,
} from '../lib/api';
import type { HighlightTraceState } from '../App';
import { formatLatency } from '../lib/units';

interface Props {
  config: RigelConfig | null;
  overview: OverviewResponse | null;
  onInspectTrace: (trace: HighlightTraceState) => void;
}

const PORT_LABELS: Record<string, string> = {
  out: '下一步',
  pass: '放行',
  exceeded: '超限',
  hit: '命中',
  miss: '未命中',
  ok: '成功',
  error: '失败',
  degraded: '故障转移',
  default: '默认分支',
  end: '结束',
};

export default function LogsPage({ config, onInspectTrace }: Props) {
  const [tab, setTab] = useState('queries');
  const [storeId, setStoreId] = useState<string>('');
  const [sourceMode, setSourceMode] = useState<'memory' | 'sqlite'>('memory');
  const [liveStream, setLiveStream] = useState(true);
  const [records, setRecords] = useState<QueryRecord[]>([]);
  const [nextCursor, setNextCursor] = useState<number | null>(null);
  const [loading, setLoading] = useState(false);

  // Filters
  const [domainFilter, setDomainFilter] = useState('');
  const [clientFilter, setClientFilter] = useState('');
  const [qtypeFilter, setQtypeFilter] = useState<string | undefined>(undefined);
  const [rcodeFilter, setRcodeFilter] = useState<string | undefined>(undefined);
  const [onlyBlocked, setOnlyBlocked] = useState(false);
  const [selectedRecord, setSelectedRecord] = useState<QueryRecord | null>(null);

  // Runtime logs
  const [runtimeLogs, setRuntimeLogs] = useState<RuntimeLogEntry[]>([]);
  const [levelFilter, setLevelFilter] = useState<string>('ALL');

  const esRef = useRef<EventSource | null>(null);

  useEffect(() => {
    const stores = config?.resources.log_stores ?? [];
    if (stores.length > 0 && (!storeId || !stores.some((s) => s.id === storeId))) {
      setStoreId(stores[0].id);
    }
  }, [config, storeId]);

  const fetchRecords = useCallback(
    async (cursor?: number) => {
      if (!storeId) return;
      setLoading(true);
      try {
        const page = await api.queryLogRecords(storeId, {
          source: sourceMode,
          limit: 100,
          cursor_id: cursor,
          domain: domainFilter.trim() || undefined,
          client: clientFilter.trim() || undefined,
          qtype: qtypeFilter,
          rcode: rcodeFilter,
          only_blocked: onlyBlocked,
        });
        setRecords((prev) => (cursor != null ? [...prev, ...page.items] : page.items));
        setNextCursor(page.next_cursor_id ?? null);
      } catch (err) {
        message.error(err instanceof Error ? err.message : '加载查询日志失败');
      } finally {
        setLoading(false);
      }
    },
    [storeId, sourceMode, domainFilter, clientFilter, qtypeFilter, rcodeFilter, onlyBlocked],
  );

  useEffect(() => {
    if (tab === 'queries' && storeId) {
      fetchRecords();
    }
  }, [tab, storeId, fetchRecords]);

  useEffect(() => {
    esRef.current?.close();
    esRef.current = null;
    if (tab !== 'queries' || !storeId || sourceMode !== 'memory' || !liveStream) return;
    const es = new EventSource(`/api/resources/log-stores/${encodeURIComponent(storeId)}/stream`);
    es.addEventListener('query', (ev) => {
      try {
        const rec = JSON.parse((ev as MessageEvent).data) as QueryRecord;
        setRecords((prev) => [rec, ...prev].slice(0, 300));
      } catch {
        /* ignore */
      }
    });
    esRef.current = es;
    return () => es.close();
  }, [tab, storeId, sourceMode, liveStream]);

  const loadRuntimeLogs = useCallback(async () => {
    try {
      const res = await api.getRuntimeLogs(300);
      setRuntimeLogs(res.items);
    } catch {
      /* ignore */
    }
  }, []);

  useEffect(() => {
    if (tab !== 'runtime') return;
    loadRuntimeLogs();
    const es = new EventSource('/api/logs/stream');
    es.addEventListener('log', (ev) => {
      try {
        const entry = JSON.parse((ev as MessageEvent).data) as RuntimeLogEntry;
        setRuntimeLogs((prev) => [entry, ...prev].slice(0, 500));
      } catch {
        /* ignore */
      }
    });
    return () => es.close();
  }, [tab, loadRuntimeLogs]);

  const resolveListenerLabel = (listenerId: string) => {
    const ls = config?.listeners.find((l) => l.id === listenerId);
    return ls ? `${ls.protocol.toUpperCase()} ${ls.listen}` : listenerId;
  };

  const resolveTraceLabel = (wfId: string, nodeId: string, port?: string | null) => {
    const wf = config?.workflows.find((w) => w.id === wfId);
    const node = wf?.nodes.find((n) => n.id === nodeId);
    const wfName = wf?.name || '主流程';
    const nodeName = node?.label || nodeId;
    let portText = port ? PORT_LABELS[port] ?? port : '';
    if (node?.config.type === 'switch' && port) {
      const c = node.config.cases.find((x) => x.id === port);
      if (c?.label) portText = c.label;
    }
    return portText ? `${wfName} · ${nodeName} [${portText}]` : `${wfName} · ${nodeName}`;
  };

  const filteredRuntimeLogs =
    levelFilter === 'ALL'
      ? runtimeLogs
      : runtimeLogs.filter((l) => l.level.toUpperCase() === levelFilter);

  return (
    <div className="section-card">
      <Tabs
        activeKey={tab}
        onChange={setTab}
        items={[
          {
            key: 'queries',
            label: (
              <Space size={6}>
                <ScrollText size={14} strokeWidth={1.75} />
                <span>查询日志</span>
              </Space>
            ),
            children: (
              <>
                <div
                  style={{
                    display: 'flex',
                    flexWrap: 'wrap',
                    gap: 8,
                    marginBottom: 14,
                    alignItems: 'center',
                  }}
                >
                  <Select
                    style={{ width: 132 }}
                    value={sourceMode}
                    onChange={(v) => setSourceMode(v)}
                    options={[
                      { value: 'memory', label: '实时查询流' },
                      { value: 'sqlite', label: '本地历史记录' },
                    ]}
                  />
                  <Input
                    style={{ width: 185 }}
                    placeholder="按域名筛选"
                    value={domainFilter}
                    onChange={(e) => setDomainFilter(e.target.value)}
                    onPressEnter={() => fetchRecords()}
                  />
                  <Input
                    style={{ width: 170 }}
                    placeholder="按客户端 IP / 设备名"
                    value={clientFilter}
                    onChange={(e) => setClientFilter(e.target.value)}
                    onPressEnter={() => fetchRecords()}
                  />
                  <Select
                    allowClear
                    style={{ width: 100 }}
                    placeholder="类型"
                    value={qtypeFilter}
                    onChange={setQtypeFilter}
                    options={['A', 'AAAA', 'HTTPS', 'CNAME', 'TXT', 'PTR', 'SRV'].map((t) => ({
                      value: t,
                      label: t,
                    }))}
                  />
                  <Select
                    allowClear
                    style={{ width: 120 }}
                    placeholder="状态码"
                    value={rcodeFilter}
                    onChange={setRcodeFilter}
                    options={['NOERROR', 'NXDOMAIN', 'REFUSED', 'SERVFAIL'].map((r) => ({
                      value: r,
                      label: r,
                    }))}
                  />
                  <Space size={5}>
                    <Switch size="small" checked={onlyBlocked} onChange={setOnlyBlocked} />
                    <span style={{ fontSize: 12.5 }}>仅显示已拦截</span>
                  </Space>
                  <Button
                    size="small"
                    className="rigel-btn"
                    icon={<RefreshCw size={13} strokeWidth={1.75} />}
                    loading={loading}
                    onClick={() => fetchRecords()}
                  >
                    查询
                  </Button>
                  {sourceMode === 'memory' && (
                    <Button
                      size="small"
                      className={`rigel-btn ${liveStream ? 'rigel-btn-primary' : ''}`}
                      icon={
                        liveStream ? (
                          <Pause size={13} strokeWidth={1.75} />
                        ) : (
                          <Play size={13} strokeWidth={1.75} />
                        )
                      }
                      onClick={() => setLiveStream((v) => !v)}
                    >
                      {liveStream ? '实时推送中' : '已暂停推送'}
                    </Button>
                  )}
                </div>

                <Table
                  size="small"
                  rowKey={(r) => `${r.id}-${r.timestamp}`}
                  pagination={false}
                  dataSource={records}
                  onRow={(rec) => ({
                    onClick: () => setSelectedRecord(rec),
                    style: { cursor: 'pointer' },
                  })}
                  columns={[
                    {
                      title: '时间',
                      dataIndex: 'timestamp',
                      width: 104,
                      render: (v: string) => (
                        <span className="mono" style={{ fontSize: 11.5 }}>
                          {v.slice(11, 19)}
                        </span>
                      ),
                    },
                    {
                      title: '客户端',
                      width: 185,
                      render: (_, r) => (
                        <div>
                          <span className="mono">{r.client_ip}</span>
                          {r.device_name && (
                            <Tag color="blue" style={{ marginLeft: 6 }}>
                              {r.device_name}
                            </Tag>
                          )}
                        </div>
                      ),
                    },
                    {
                      title: '域名',
                      dataIndex: 'domain',
                      render: (v: string) => <span className="mono">{v}</span>,
                    },
                    { title: '类型', dataIndex: 'qtype', width: 68 },
                    {
                      title: '响应结果',
                      width: 240,
                      render: (_, r) => (
                        <Space wrap size={4}>
                          <Tag
                            color={r.blocked ? 'red' : r.rcode === 'NOERROR' ? 'green' : 'orange'}
                          >
                            {r.rcode}
                          </Tag>
                          {r.cache_hit && <Tag color="cyan">缓存</Tag>}
                          {r.route && <Tag>{r.route}</Tag>}
                          {r.answers.slice(0, 1).map((a, i) => (
                            <span key={i} className="mono" style={{ fontSize: 11.5 }}>
                              {a}
                            </span>
                          ))}
                        </Space>
                      ),
                    },
                    {
                      title: '耗时',
                      dataIndex: 'latency_ms',
                      width: 84,
                      align: 'right',
                      render: (v: number) => <span className="numeric">{formatLatency(v)}</span>,
                    },
                  ]}
                />

                {sourceMode === 'sqlite' && nextCursor != null && (
                  <div style={{ marginTop: 12, textAlign: 'center' }}>
                    <Button
                      className="rigel-btn"
                      loading={loading}
                      onClick={() => fetchRecords(nextCursor)}
                    >
                      加载更早记录
                    </Button>
                  </div>
                )}
              </>
            ),
          },
          {
            key: 'runtime',
            label: (
              <Space size={6}>
                <Terminal size={14} strokeWidth={1.75} />
                <span>运行日志</span>
              </Space>
            ),
            children: (
              <>
                <div style={{ display: 'flex', gap: 8, marginBottom: 12 }}>
                  <Select
                    style={{ width: 120 }}
                    value={levelFilter}
                    onChange={setLevelFilter}
                    options={[
                      { value: 'ALL', label: '全部级别' },
                      { value: 'ERROR', label: 'ERROR' },
                      { value: 'WARN', label: 'WARN' },
                      { value: 'INFO', label: 'INFO' },
                      { value: 'DEBUG', label: 'DEBUG' },
                    ]}
                  />
                  <Button size="small" className="rigel-btn" onClick={loadRuntimeLogs}>
                    刷新
                  </Button>
                </div>
                <Table
                  size="small"
                  rowKey={(r, i) => `${r.timestamp}-${i}`}
                  pagination={{ pageSize: 50 }}
                  dataSource={filteredRuntimeLogs}
                  columns={[
                    {
                      title: '时间',
                      dataIndex: 'timestamp',
                      width: 175,
                      render: (v: string) => <span className="mono">{v.slice(0, 19)}</span>,
                    },
                    {
                      title: '级别',
                      dataIndex: 'level',
                      width: 80,
                      render: (v: string) => (
                        <Tag
                          color={
                            v === 'ERROR'
                              ? 'red'
                              : v === 'WARN'
                                ? 'orange'
                                : v === 'INFO'
                                  ? 'blue'
                                  : 'default'
                          }
                        >
                          {v}
                        </Tag>
                      ),
                    },
                    {
                      title: '模块',
                      dataIndex: 'target',
                      width: 185,
                      render: (v: string) => <span className="mono">{v}</span>,
                    },
                    { title: '消息', dataIndex: 'message' },
                  ]}
                />
              </>
            ),
          },
        ]}
      />

      {/* Query Record Detail Drawer */}
      <Drawer
        title={selectedRecord ? `查询详情 · ${selectedRecord.domain}` : '查询详情'}
        width={520}
        open={Boolean(selectedRecord)}
        onClose={() => setSelectedRecord(null)}
        extra={
          selectedRecord && selectedRecord.trace.length > 0 ? (
            <Button
              size="small"
              className="rigel-btn rigel-btn-primary"
              icon={<Route size={13} strokeWidth={1.75} />}
              onClick={() => {
                onInspectTrace({
                  workflowId: selectedRecord.trace[0].workflow,
                  domain: selectedRecord.domain,
                  hops: selectedRecord.trace,
                });
                setSelectedRecord(null);
              }}
            >
              在画布高亮路径
            </Button>
          ) : null
        }
      >
        {selectedRecord && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            <Space wrap>
              <Tag color={selectedRecord.blocked ? 'red' : 'green'}>{selectedRecord.rcode}</Tag>
              <Tag>{selectedRecord.protocol.toUpperCase()}</Tag>
              <Tag>{selectedRecord.qtype}</Tag>
              <Tag>{formatLatency(selectedRecord.latency_ms)}</Tag>
              {selectedRecord.cache_hit && <Tag color="cyan">缓存命中</Tag>}
              {selectedRecord.device_name && <Tag color="blue">{selectedRecord.device_name}</Tag>}
            </Space>
            <div style={{ fontSize: 12.5, display: 'flex', flexDirection: 'column', gap: 3 }}>
              <div>时间：{selectedRecord.timestamp}</div>
              <div>客户端：{selectedRecord.client_ip}</div>
              <div>监听端口：{resolveListenerLabel(selectedRecord.listener_id)}</div>
              <div>上游节点：{selectedRecord.upstream || '—'}</div>
              <div>路由标记：{selectedRecord.route || '—'}</div>
            </div>
            <div>
              <div style={{ fontWeight: 550, marginBottom: 6 }}>响应记录</div>
              <div className="mono" style={{ fontSize: 12 }}>
                {selectedRecord.answers.length > 0
                  ? selectedRecord.answers.map((a, i) => <div key={i}>{a}</div>)
                  : '无响应记录'}
              </div>
            </div>
            {selectedRecord.trace.length > 0 && (
              <div>
                <div style={{ fontWeight: 550, marginBottom: 6 }}>路由轨迹</div>
                <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                  {selectedRecord.trace.map((h, i) => (
                    <div
                      key={i}
                      style={{
                        padding: '6px 10px',
                        borderRadius: 8,
                        background: 'var(--surface-subtle)',
                        border: '1px solid var(--line)',
                        fontSize: 12,
                        display: 'flex',
                        justifyContent: 'space-between',
                      }}
                    >
                      <span>{resolveTraceLabel(h.workflow, h.node_id, h.out_port)}</span>
                      <span className="numeric" style={{ color: 'var(--faint)' }}>
                        {formatLatency(h.elapsed_us / 1000)}
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        )}
      </Drawer>
    </div>
  );
}
