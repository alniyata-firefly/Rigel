import { useCallback, useEffect, useRef, useState } from 'react';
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
  Pause,
  Play,
  Plus,
  RefreshCw,
  Route,
  Save,
  ScrollText,
  Send,
  Settings2,
  Terminal,
} from 'lucide-react';
import { api } from '../lib/api';
import type {
  LogStoreConfig,
  OverviewResponse,
  QueryRecord,
  RemoteLogTargetConfig,
  RigelConfig,
  RuntimeLogEntry,
} from '../lib/api';
import type { HighlightTraceState } from '../App';
import { formatCount, formatLatency } from '../lib/units';

interface Props {
  config: RigelConfig | null;
  overview: OverviewResponse | null;
  onSaveConfig: (next: RigelConfig, reload?: boolean) => Promise<boolean>;
  onInspectTrace: (trace: HighlightTraceState) => void;
}

const REMOTE_KIND_OPTIONS = [
  { value: 'syslog_udp', label: 'Syslog UDP (RFC 5424 / 3164)' },
  { value: 'syslog_tcp', label: 'Syslog TCP' },
  { value: 'syslog_tls', label: 'Syslog TLS (RFC 5425)' },
  { value: 'victorialogs', label: 'VictoriaLogs (Gzip 批量)' },
  { value: 'http_json', label: 'HTTP / Webhook 批量 JSON' },
  { value: 'jsonl_file', label: 'JSONL 本地文件输出' },
];

const REMOTE_KIND_LABELS: Record<string, string> = {
  syslog_udp: 'Syslog UDP',
  syslog_tcp: 'Syslog TCP',
  syslog_tls: 'Syslog TLS',
  victorialogs: 'VictoriaLogs',
  http_json: 'HTTP 批量 JSON',
  jsonl_file: 'JSONL 文件',
};

const SYSLOG_FORMAT_OPTIONS = [
  { value: 'rfc5424', label: 'RFC 5424' },
  { value: 'rfc3164', label: 'RFC 3164' },
  { value: 'json', label: 'JSON' },
];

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

export default function LogsPage({ config, onSaveConfig, onInspectTrace }: Props) {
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

  // Local query log settings draft (always enabled, cannot disable/delete)
  const [localDraft, setLocalDraft] = useState<LogStoreConfig | null>(null);
  const [remoteModal, setRemoteModal] = useState<{
    open: boolean;
    editing: RemoteLogTargetConfig | null;
  }>({ open: false, editing: null });

  const esRef = useRef<EventSource | null>(null);

  const primaryStore = config?.resources.log_stores[0] ?? null;

  useEffect(() => {
    const stores = config?.resources.log_stores ?? [];
    if (stores.length > 0 && (!storeId || !stores.some((s) => s.id === storeId))) {
      setStoreId(stores[0].id);
    }
    if (primaryStore) {
      setLocalDraft(structuredClone(primaryStore));
    }
  }, [config, storeId, primaryStore]);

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

  const savePrimaryLogStore = async (mutator: (ls: LogStoreConfig) => void) => {
    if (!config) return false;
    const next = structuredClone(config);
    if (next.resources.log_stores.length === 0) {
      next.resources.log_stores.push({
        id: 'log_main',
        name: '本地查询日志',
        storage: 'sqlite',
        ring_size: 2000,
        sqlite_path: 'data/queries.db',
        retention_days: 30,
        restore_stats_on_start: true,
        enable_trace: true,
        remote_targets: [],
      });
    }
    const target = next.resources.log_stores[0];
    target.storage = 'sqlite';
    mutator(target);
    return onSaveConfig(next, true);
  };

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

  const remoteTargets = localDraft?.remote_targets ?? [];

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
          {
            key: 'settings',
            label: (
              <Space size={6}>
                <Settings2 size={14} strokeWidth={1.75} />
                <span>日志设置</span>
              </Space>
            ),
            children: localDraft && (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 22 }}>
                {/* Always-on local SQLite + ring buffer */}
                <div
                  style={{
                    padding: 16,
                    borderRadius: 14,
                    background: 'var(--surface-subtle)',
                    border: '1px solid var(--card-border)',
                    display: 'flex',
                    flexDirection: 'column',
                    gap: 14,
                  }}
                >
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                    <div className="section-title">
                      <Database size={16} strokeWidth={1.75} />
                      <span>本地查询日志</span>
                    </div>
                    <Tag color="green">运行中</Tag>
                  </div>

                  <Input
                    style={{ maxWidth: 560 }}
                    addonBefore="数据库存储路径"
                    placeholder="data/queries.db 或 /var/lib/rigel/queries.db"
                    value={localDraft.sqlite_path ?? 'data/queries.db'}
                    onChange={(e) =>
                      setLocalDraft({ ...localDraft, sqlite_path: e.target.value })
                    }
                  />

                  <Space wrap size={12}>
                    <InputNumber
                      addonBefore="实时缓冲"
                      addonAfter="条"
                      min={100}
                      max={50000}
                      value={localDraft.ring_size}
                      onChange={(v) => setLocalDraft({ ...localDraft, ring_size: v ?? 2000 })}
                    />
                    <InputNumber
                      addonBefore="历史保留"
                      addonAfter="天"
                      min={1}
                      max={3650}
                      value={localDraft.retention_days}
                      onChange={(v) => setLocalDraft({ ...localDraft, retention_days: v ?? 30 })}
                    />
                  </Space>

                  <Space wrap size={20}>
                    <Space>
                      <Switch
                        size="small"
                        checked={localDraft.restore_stats_on_start}
                        onChange={(v) =>
                          setLocalDraft({ ...localDraft, restore_stats_on_start: v })
                        }
                      />
                      <span>启动时恢复近 24 小时统计与趋势图</span>
                    </Space>
                    <Space>
                      <Switch
                        size="small"
                        checked={localDraft.enable_trace}
                        onChange={(v) => setLocalDraft({ ...localDraft, enable_trace: v })}
                      />
                      <span>记录路由轨迹</span>
                    </Space>
                    <Select
                      style={{ width: 170 }}
                      value={localDraft.trace_persist_mode ?? 'errors_or_slow'}
                      onChange={(v) =>
                        setLocalDraft({ ...localDraft, trace_persist_mode: v })
                      }
                      options={[
                        { value: 'errors_or_slow', label: '轨迹落盘：异常与慢查' },
                        { value: 'all', label: '轨迹落盘：全部记录' },
                        { value: 'none', label: '轨迹落盘：仅内存' },
                      ]}
                    />
                  </Space>

                  <div>
                    <Button
                      className="rigel-btn rigel-btn-primary"
                      icon={<Save size={14} strokeWidth={1.75} />}
                      onClick={() => {
                        const path = (localDraft.sqlite_path ?? '').trim();
                        if (!path) {
                          message.error('本地日志数据库存储路径不能为空');
                          return;
                        }
                        savePrimaryLogStore((ls) => {
                          ls.sqlite_path = path;
                          ls.ring_size = localDraft.ring_size;
                          ls.retention_days = localDraft.retention_days;
                          ls.restore_stats_on_start = localDraft.restore_stats_on_start;
                          ls.enable_trace = localDraft.enable_trace;
                          ls.trace_persist_mode =
                            localDraft.trace_persist_mode ?? 'errors_or_slow';
                        });
                      }}
                    >
                      保存本地日志设置
                    </Button>
                  </div>
                </div>

                {/* Multi-target remote forwarding */}
                <div>
                  <div className="section-header">
                    <div className="section-title">
                      <Send size={16} strokeWidth={1.75} />
                      <span>远程日志转发</span>
                    </div>
                    <Button
                      size="small"
                      className="rigel-btn rigel-btn-primary"
                      icon={<Plus size={13} strokeWidth={1.75} />}
                      onClick={() =>
                        setRemoteModal({
                          open: true,
                          editing: {
                            id: `rem_${Date.now().toString(36)}`,
                            name: 'Syslog 日志服务器',
                            enabled: true,
                            kind: 'syslog_udp',
                            endpoint: '192.0.2.10:514',
                            format: 'rfc5424',
                            facility: 16,
                            app_name: 'rigel',
                            octet_counting: false,
                            token: null,
                            headers: {},
                            batch_size: 100,
                            flush_ms: 2000,
                          },
                        })
                      }
                    >
                      新增远程转发目标
                    </Button>
                  </div>

                  <Table
                    size="small"
                    rowKey="id"
                    pagination={false}
                    dataSource={remoteTargets}
                    locale={{ emptyText: '暂未配置远程日志转发目标' }}
                    columns={[
                      {
                        title: '启用',
                        width: 72,
                        render: (_, r) => (
                          <Switch
                            size="small"
                            checked={r.enabled}
                            onChange={(v) =>
                              savePrimaryLogStore((ls) => {
                                ls.remote_targets = (ls.remote_targets ?? []).map((t) =>
                                  t.id === r.id ? { ...t, enabled: v } : t,
                                );
                              })
                            }
                          />
                        ),
                      },
                      {
                        title: '名称',
                        render: (_, r) => <span style={{ fontWeight: 600 }}>{r.name || '远程目标'}</span>,
                      },
                      {
                        title: '协议',
                        width: 145,
                        render: (_, r) => (
                          <Tag color="blue">{REMOTE_KIND_LABELS[r.kind] ?? r.kind}</Tag>
                        ),
                      },
                      {
                        title: '目标地址 / 格式',
                        render: (_, r) => (
                          <Space size={6}>
                            <span className="mono">{r.endpoint}</span>
                            {r.kind.startsWith('syslog') && (
                              <Tag>{r.format.toUpperCase()}</Tag>
                            )}
                            {(r.kind === 'http_json' || r.kind === 'victorialogs') && (
                              <span className="numeric" style={{ fontSize: 12, color: 'var(--faint)' }}>
                                每批 {formatCount(r.batch_size ?? 100)} 条
                              </span>
                            )}
                          </Space>
                        ),
                      },
                      {
                        title: '操作',
                        width: 150,
                        render: (_, r) => (
                          <Space size={6}>
                            <Button
                              size="small"
                              className="rigel-btn"
                              onClick={() =>
                                setRemoteModal({ open: true, editing: structuredClone(r) })
                              }
                            >
                              编辑
                            </Button>
                            <Button
                              size="small"
                              className="rigel-btn rigel-btn-danger"
                              onClick={() =>
                                savePrimaryLogStore((ls) => {
                                  ls.remote_targets = (ls.remote_targets ?? []).filter(
                                    (t) => t.id !== r.id,
                                  );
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

      {/* Remote Forwarding Target Edit Modal */}
      <Modal
        title="配置远程日志转发目标"
        width={560}
        open={remoteModal.open}
        onCancel={() => setRemoteModal({ open: false, editing: null })}
        onOk={async () => {
          const ed = remoteModal.editing;
          if (!ed || !ed.name.trim() || !ed.endpoint.trim()) {
            message.error('请填写名称与目标地址');
            return;
          }
          const ok = await savePrimaryLogStore((ls) => {
            const list = [...(ls.remote_targets ?? [])];
            const idx = list.findIndex((t) => t.id === ed.id);
            if (idx >= 0) list[idx] = ed;
            else list.push(ed);
            ls.remote_targets = list;
          });
          if (ok) setRemoteModal({ open: false, editing: null });
        }}
        okText="保存并热重载"
      >
        {remoteModal.editing && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            <Space wrap style={{ width: '100%' }}>
              <Input
                style={{ width: 220 }}
                addonBefore="名称"
                value={remoteModal.editing.name}
                onChange={(e) =>
                  setRemoteModal({
                    open: true,
                    editing: { ...remoteModal.editing!, name: e.target.value },
                  })
                }
              />
              <Select
                style={{ width: 240 }}
                value={remoteModal.editing.kind}
                onChange={(v) =>
                  setRemoteModal({
                    open: true,
                    editing: { ...remoteModal.editing!, kind: v },
                  })
                }
                options={REMOTE_KIND_OPTIONS}
              />
            </Space>

            <Input
              addonBefore={
                remoteModal.editing.kind === 'jsonl_file'
                  ? '文件路径'
                  : remoteModal.editing.kind === 'http_json' ||
                      remoteModal.editing.kind === 'victorialogs'
                    ? '接口地址'
                    : '服务器地址'
              }
              placeholder={
                remoteModal.editing.kind === 'jsonl_file'
                  ? '/var/log/rigel/queries.jsonl'
                  : remoteModal.editing.kind === 'victorialogs'
                    ? 'http://192.0.2.20:9428'
                    : remoteModal.editing.kind === 'http_json'
                      ? 'https://collector.example.com/ingest'
                      : '192.0.2.10:514 或 [2001:db8::10]:514'
              }
              value={remoteModal.editing.endpoint}
              onChange={(e) =>
                setRemoteModal({
                  open: true,
                  editing: { ...remoteModal.editing!, endpoint: e.target.value },
                })
              }
            />

            {remoteModal.editing.kind.startsWith('syslog') && (
              <>
                <Space wrap>
                  <Select
                    style={{ width: 215 }}
                    value={remoteModal.editing.format}
                    onChange={(v) =>
                      setRemoteModal({
                        open: true,
                        editing: { ...remoteModal.editing!, format: v },
                      })
                    }
                    options={SYSLOG_FORMAT_OPTIONS}
                  />
                  <InputNumber
                    addonBefore="Facility"
                    min={0}
                    max={23}
                    value={remoteModal.editing.facility}
                    onChange={(v) =>
                      setRemoteModal({
                        open: true,
                        editing: { ...remoteModal.editing!, facility: v ?? 16 },
                      })
                    }
                  />
                  <Input
                    style={{ width: 150 }}
                    addonBefore="应用名"
                    value={remoteModal.editing.app_name}
                    onChange={(e) =>
                      setRemoteModal({
                        open: true,
                        editing: { ...remoteModal.editing!, app_name: e.target.value },
                      })
                    }
                  />
                </Space>
                {(remoteModal.editing.kind === 'syslog_tcp' ||
                  remoteModal.editing.kind === 'syslog_tls') && (
                  <Space>
                    <Switch
                      size="small"
                      checked={remoteModal.editing.octet_counting}
                      onChange={(v) =>
                        setRemoteModal({
                          open: true,
                          editing: { ...remoteModal.editing!, octet_counting: v },
                        })
                      }
                    />
                    <span>RFC 6587 长度前缀分帧</span>
                  </Space>
                )}
              </>
            )}

            {(remoteModal.editing.kind === 'http_json' ||
              remoteModal.editing.kind === 'victorialogs') && (
              <>
                <Input.Password
                  addonBefore="Bearer Token"
                  placeholder="可选认证令牌"
                  value={remoteModal.editing.token ?? ''}
                  onChange={(e) =>
                    setRemoteModal({
                      open: true,
                      editing: { ...remoteModal.editing!, token: e.target.value || null },
                    })
                  }
                />
                <Space>
                  <InputNumber
                    addonBefore="批量条数"
                    min={1}
                    max={2000}
                    value={remoteModal.editing.batch_size ?? 100}
                    onChange={(v) =>
                      setRemoteModal({
                        open: true,
                        editing: { ...remoteModal.editing!, batch_size: v ?? 100 },
                      })
                    }
                  />
                  <InputNumber
                    addonBefore="刷新周期"
                    addonAfter="ms"
                    min={200}
                    max={60000}
                    value={remoteModal.editing.flush_ms ?? 2000}
                    onChange={(v) =>
                      setRemoteModal({
                        open: true,
                        editing: { ...remoteModal.editing!, flush_ms: v ?? 2000 },
                      })
                    }
                  />
                </Space>
              </>
            )}
          </div>
        )}
      </Modal>
    </div>
  );
}
