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
import { Pause, Play, Plus, RefreshCw, Route, ScrollText, Settings2, Terminal } from 'lucide-react';
import { api } from '../lib/api';
import type {
  LogStoreConfig,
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
  onSaveConfig: (next: RigelConfig, reload?: boolean) => Promise<boolean>;
  onInspectTrace: (trace: HighlightTraceState) => void;
}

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

  // Log store edit modal
  const [storeModal, setStoreModal] = useState<{ open: boolean; editing: LogStoreConfig | null }>({
    open: false,
    editing: null,
  });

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

  // Live SSE for query logs when in memory mode & liveStream is enabled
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

  // Runtime logs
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

  const filteredRuntimeLogs =
    levelFilter === 'ALL'
      ? runtimeLogs
      : runtimeLogs.filter((l) => l.level.toUpperCase() === levelFilter);

  const stores = config?.resources.log_stores ?? [];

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
                <ScrollText size={14} />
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
                    style={{ width: 150 }}
                    value={storeId || undefined}
                    placeholder="选择日志库"
                    onChange={setStoreId}
                    options={stores.map((s) => ({ value: s.id, label: s.name || s.id }))}
                  />
                  <Select
                    style={{ width: 126 }}
                    value={sourceMode}
                    onChange={(v) => setSourceMode(v)}
                    options={[
                      { value: 'memory', label: '实时内存流' },
                      { value: 'sqlite', label: 'SQLite 历史' },
                    ]}
                  />
                  <Input
                    style={{ width: 180 }}
                    placeholder="域名过滤"
                    value={domainFilter}
                    onChange={(e) => setDomainFilter(e.target.value)}
                    onPressEnter={() => fetchRecords()}
                  />
                  <Input
                    style={{ width: 160 }}
                    placeholder="客户端 IP / 设备名"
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
                    <span style={{ fontSize: 12.5 }}>仅看拦截</span>
                  </Space>
                  <Button
                    size="small"
                    className="rigel-btn"
                    icon={<RefreshCw size={13} />}
                    loading={loading}
                    onClick={() => fetchRecords()}
                  >
                    查询
                  </Button>
                  {sourceMode === 'memory' && (
                    <Button
                      size="small"
                      className={`rigel-btn ${liveStream ? 'rigel-btn-primary' : ''}`}
                      icon={liveStream ? <Pause size={13} /> : <Play size={13} />}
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
                      width: 112,
                      render: (v: string) => (
                        <span className="mono" style={{ fontSize: 11.5 }}>
                          {v.slice(11, 19)}
                        </span>
                      ),
                    },
                    {
                      title: '客户端',
                      width: 175,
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
                      title: '状态 / 结果',
                      width: 220,
                      render: (_, r) => (
                        <Space wrap size={4}>
                          <Tag color={r.blocked ? 'red' : r.rcode === 'NOERROR' ? 'green' : 'orange'}>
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
                      width: 82,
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
                <Terminal size={14} />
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
                    options={['ALL', 'ERROR', 'WARN', 'INFO', 'DEBUG'].map((l) => ({
                      value: l,
                      label: l,
                    }))}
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
                      width: 180,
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
                <Settings2 size={14} />
                <span>日志设置 ({stores.length})</span>
              </Space>
            ),
            children: (
              <>
                <div className="section-header">
                  <div className="section-title">查询日志存储库</div>
                  <Button
                    size="small"
                    className="rigel-btn rigel-btn-primary"
                    icon={<Plus size={13} />}
                    onClick={() =>
                      setStoreModal({
                        open: true,
                        editing: {
                          id: `log_${Date.now().toString(36).slice(-4)}`,
                          name: '新查询日志库',
                          storage: 'memory',
                          ring_size: 2000,
                          sqlite_path: null,
                          retention_days: 30,
                          restore_stats_on_start: true,
                          remote_url: null,
                          remote_token: null,
                          enable_trace: true,
                        },
                      })
                    }
                  >
                    新增日志库
                  </Button>
                </div>
                <Table
                  size="small"
                  rowKey="id"
                  pagination={false}
                  dataSource={stores}
                  columns={[
                    {
                      title: '记录轨迹',
                      width: 90,
                      render: (_, r) => (
                        <Switch
                          size="small"
                          checked={r.enable_trace}
                          onChange={(v) => {
                            if (!config) return;
                            const next = structuredClone(config);
                            const t = next.resources.log_stores.find((x) => x.id === r.id);
                            if (t) t.enable_trace = v;
                            onSaveConfig(next, true);
                          }}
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
                      title: '存储引擎',
                      render: (_, r) => (
                        <Space>
                          <Tag color="blue">{r.storage}</Tag>
                          {r.storage === 'sqlite' && <span className="mono">{r.sqlite_path}</span>}
                          {r.storage === 'remote' && <span className="mono">{r.remote_url}</span>}
                        </Space>
                      ),
                    },
                    {
                      title: '保留策略',
                      render: (_, r) => (
                        <span className="numeric">
                          内存 {r.ring_size} 条 · 保留 {r.retention_days} 天
                        </span>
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
                            onClick={() => setStoreModal({ open: true, editing: structuredClone(r) })}
                          >
                            编辑
                          </Button>
                          <Button
                            size="small"
                            className="rigel-btn rigel-btn-danger"
                            onClick={() => {
                              if (!config) return;
                              const next = structuredClone(config);
                              next.resources.log_stores = next.resources.log_stores.filter(
                                (x) => x.id !== r.id,
                              );
                              onSaveConfig(next, true);
                            }}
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
              icon={<Route size={13} />}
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
            <div className="mono" style={{ fontSize: 12.5 }}>
              <div>时间：{selectedRecord.timestamp}</div>
              <div>客户端：{selectedRecord.client_ip}</div>
              <div>监听：{selectedRecord.listener_id}</div>
              <div>上游：{selectedRecord.upstream || '—'}</div>
              <div>路由：{selectedRecord.route || '—'}</div>
            </div>
            <div>
              <div style={{ fontWeight: 550, marginBottom: 6 }}>应答记录</div>
              <div className="mono" style={{ fontSize: 12 }}>
                {selectedRecord.answers.length > 0
                  ? selectedRecord.answers.map((a, i) => <div key={i}>{a}</div>)
                  : '无应答记录'}
              </div>
            </div>
            {selectedRecord.trace.length > 0 && (
              <div>
                <div style={{ fontWeight: 550, marginBottom: 6 }}>执行轨迹</div>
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
                      <span className="mono">
                        {h.workflow} / {h.node_id}
                        {h.out_port ? ` [${h.out_port}]` : ''}
                      </span>
                      <span className="numeric" style={{ color: 'var(--faint)' }}>
                        {h.elapsed_us} µs
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        )}
      </Drawer>

      {/* Log Store Edit Modal */}
      <Modal
        title="配置查询日志存储库"
        open={storeModal.open}
        onCancel={() => setStoreModal({ open: false, editing: null })}
        onOk={async () => {
          if (!config || !storeModal.editing) return;
          const ed = storeModal.editing;
          const next = structuredClone(config);
          const idx = next.resources.log_stores.findIndex((x) => x.id === ed.id);
          if (idx >= 0) next.resources.log_stores[idx] = ed;
          else next.resources.log_stores.push(ed);
          const ok = await onSaveConfig(next, true);
          if (ok) setStoreModal({ open: false, editing: null });
        }}
        okText="保存并热重载"
      >
        {storeModal.editing && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            <Space>
              <Input
                addonBefore="ID"
                value={storeModal.editing.id}
                onChange={(e) =>
                  setStoreModal({ open: true, editing: { ...storeModal.editing!, id: e.target.value } })
                }
              />
              <Input
                addonBefore="名称"
                value={storeModal.editing.name}
                onChange={(e) =>
                  setStoreModal({
                    open: true,
                    editing: { ...storeModal.editing!, name: e.target.value },
                  })
                }
              />
            </Space>
            <Select
              value={storeModal.editing.storage}
              onChange={(v) =>
                setStoreModal({ open: true, editing: { ...storeModal.editing!, storage: v } })
              }
              options={[
                { value: 'memory', label: '仅内存环形缓冲（零落盘）' },
                { value: 'sqlite', label: 'SQLite WAL 本地历史库' },
                { value: 'remote', label: '远端 HTTP 批量上报' },
              ]}
            />
            <Space wrap>
              <InputNumber
                addonBefore="内存缓冲"
                min={100}
                value={storeModal.editing.ring_size}
                onChange={(v) =>
                  setStoreModal({
                    open: true,
                    editing: { ...storeModal.editing!, ring_size: v ?? 2000 },
                  })
                }
              />
              <InputNumber
                addonBefore="保留天数"
                min={1}
                value={storeModal.editing.retention_days}
                onChange={(v) =>
                  setStoreModal({
                    open: true,
                    editing: { ...storeModal.editing!, retention_days: v ?? 30 },
                  })
                }
              />
            </Space>
            {storeModal.editing.storage === 'sqlite' && (
              <>
                <Input
                  addonBefore="数据库路径"
                  placeholder="/var/lib/rigel/queries.db"
                  value={storeModal.editing.sqlite_path ?? ''}
                  onChange={(e) =>
                    setStoreModal({
                      open: true,
                      editing: { ...storeModal.editing!, sqlite_path: e.target.value || null },
                    })
                  }
                />
                <Space>
                  <Switch
                    checked={storeModal.editing.restore_stats_on_start}
                    onChange={(v) =>
                      setStoreModal({
                        open: true,
                        editing: { ...storeModal.editing!, restore_stats_on_start: v },
                      })
                    }
                  />
                  <span>启动时自动恢复近 24 小时统计汇总</span>
                </Space>
              </>
            )}
            {storeModal.editing.storage === 'remote' && (
              <>
                <Input
                  addonBefore="远端 URL"
                  placeholder="https://collector.example.com/ingest"
                  value={storeModal.editing.remote_url ?? ''}
                  onChange={(e) =>
                    setStoreModal({
                      open: true,
                      editing: { ...storeModal.editing!, remote_url: e.target.value || null },
                    })
                  }
                />
                <Input.Password
                  addonBefore="Bearer Token"
                  value={storeModal.editing.remote_token ?? ''}
                  onChange={(e) =>
                    setStoreModal({
                      open: true,
                      editing: { ...storeModal.editing!, remote_token: e.target.value || null },
                    })
                  }
                />
              </>
            )}
          </div>
        )}
      </Modal>
    </div>
  );
}
