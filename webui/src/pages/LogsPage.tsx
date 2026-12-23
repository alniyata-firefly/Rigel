import { useEffect, useRef, useState } from 'react';
import { Button, Drawer, Input, Select, Switch, Table, Tabs, Tag } from 'antd';
import { Pause, Play, RefreshCw, ScrollText, Search } from 'lucide-react';
import { api, subscribeSse } from '../lib/api';
import type { LogEntry, OverviewResponse, PluginMeta, PluginSpec, QueryRecord } from '../lib/api';
import { humanizeExec, humanizeTag } from '../lib/humanize';
import { formatLatency } from '../lib/units';

interface Props {
  overview: OverviewResponse | null;
  plugins?: PluginSpec[];
  catalog?: PluginMeta[];
}

export default function LogsPage({ overview, plugins = [], catalog = [] }: Props) {
  const metaById = new Map(catalog.map((m) => [m.id, m]));
  const recorderTags = (overview?.recorders ?? []).map((r) => String(r.tag ?? ''));
  const [recorderTag, setRecorderTag] = useState(recorderTags[0] ?? 'recorder');
  const [records, setRecords] = useState<QueryRecord[]>([]);
  const [logs, setLogs] = useState<LogEntry[]>([]);
  const [live, setLive] = useState(true);
  const [domainFilter, setDomainFilter] = useState('');
  const [clientFilter, setClientFilter] = useState('');
  const [onlyBlocked, setOnlyBlocked] = useState(false);
  const [selected, setSelected] = useState<QueryRecord | null>(null);

  // Store live filters in refs so typing never tears down/reconnects SSE streams (`D03`).
  const filtersRef = useRef({ domainFilter: '', clientFilter: '', onlyBlocked: false });
  filtersRef.current = { domainFilter, clientFilter, onlyBlocked };

  useEffect(() => {
    if (recorderTags.length > 0 && !recorderTags.includes(recorderTag)) {
      setRecorderTag(recorderTags[0]);
    }
  }, [recorderTags.join(',')]);

  async function loadRecords() {
    if (!recorderTag) return;
    try {
      const res = await api.records(recorderTag, 200, domainFilter, clientFilter, onlyBlocked);
      setRecords(res.items);
    } catch {
      /* ignore when no recorder configured */
    }
  }

  async function loadLogs() {
    try {
      const res = await api.logs(200);
      setLogs(res.items.reverse());
    } catch {
      /* ignore */
    }
  }

  useEffect(() => {
    loadRecords();
  }, [recorderTag, domainFilter, clientFilter, onlyBlocked]);

  useEffect(() => {
    loadLogs();
  }, []);

  useEffect(() => {
    if (!live || !recorderTag) return;
    const unsubRec = subscribeSse<QueryRecord>(
      `/api/plugins/${encodeURIComponent(recorderTag)}/stream`,
      'record',
      (item) => {
        const f = filtersRef.current;
        if (f.onlyBlocked && !item.blocked) return;
        if (f.domainFilter && !item.domain.includes(f.domainFilter.toLowerCase())) return;
        if (f.clientFilter && !item.client_ip.toLowerCase().includes(f.clientFilter.toLowerCase())) return;
        setRecords((prev) => [item, ...prev].slice(0, 300));
      },
      () => {
        loadRecords();
      },
    );
    const unsubLog = subscribeSse<LogEntry>(
      '/api/logs/stream',
      'log',
      (entry) => {
        setLogs((prev) => [entry, ...prev].slice(0, 300));
      },
      () => {
        loadLogs();
      },
    );
    return () => {
      unsubRec();
      unsubLog();
    };
  }, [live, recorderTag]);

  return (
    <div className="section-card">
      <div className="section-header">
        <div className="section-title">
          <ScrollText size={16} />
          <span>实时观测日志</span>
        </div>
        <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
          <Button
            className={`rigel-btn ${live ? 'rigel-btn-primary' : ''}`}
            size="small"
            icon={live ? <Pause size={13} /> : <Play size={13} />}
            onClick={() => setLive((v) => !v)}
          >
            {live ? '实时推送中' : '已暂停推送'}
          </Button>
          <Button
            className="rigel-btn"
            size="small"
            icon={<RefreshCw size={13} />}
            onClick={() => {
              loadRecords();
              loadLogs();
            }}
          >
            刷新
          </Button>
        </div>
      </div>

      <Tabs
        items={[
          {
            key: 'queries',
            label: `查询日志 (${records.length})`,
            children: (
              <>
                <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap', alignItems: 'center', marginBottom: 14 }}>
                  {recorderTags.length > 1 && (
                    <Select
                      value={recorderTag}
                      onChange={setRecorderTag}
                      style={{ width: 150 }}
                      options={recorderTags.map((t) => ({ value: t, label: t }))}
                    />
                  )}
                  <Input
                    prefix={<Search size={14} />}
                    value={domainFilter}
                    onChange={(e) => setDomainFilter(e.target.value)}
                    placeholder="过滤域名"
                    allowClear
                    style={{ width: 220 }}
                  />
                  <Input
                    value={clientFilter}
                    onChange={(e) => setClientFilter(e.target.value)}
                    placeholder="过滤客户端 IP"
                    allowClear
                    style={{ width: 170 }}
                  />
                  <div style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}>
                    <Switch checked={onlyBlocked} onChange={setOnlyBlocked} size="small" />
                    <span style={{ fontSize: 13, color: 'var(--muted)' }}>仅看拦截</span>
                  </div>
                </div>
                <Table
                  size="small"
                  rowKey="id"
                  pagination={{ pageSize: 25, showSizeChanger: false }}
                  dataSource={records}
                  onRow={(rec) => ({ onClick: () => setSelected(rec), style: { cursor: 'pointer' } })}
                  columns={[
                    {
                      title: '时间',
                      dataIndex: 'timestamp',
                      width: 110,
                      render: (v: string) => <span className="mono numeric">{v.slice(11, 23)}</span>,
                    },
                    {
                      title: '客户端',
                      dataIndex: 'client_ip',
                      width: 145,
                      render: (v: string, r) => (
                        <span className="mono">
                          {v} <Tag style={{ marginLeft: 4 }}>{r.protocol.toUpperCase()}</Tag>
                        </span>
                      ),
                    },
                    {
                      title: '查询域名',
                      dataIndex: 'domain',
                      render: (v: string) => <span className="mono">{v}</span>,
                    },
                    { title: '类型', dataIndex: 'qtype', width: 76 },
                    {
                      title: '结果',
                      dataIndex: 'rcode',
                      width: 120,
                      render: (v: string, r) => (
                        <Tag color={r.blocked ? 'red' : r.cache_hit ? 'blue' : v === 'NOERROR' ? 'green' : 'orange'}>
                          {r.blocked ? `拦截 ${v}` : r.cache_hit ? '缓存命中' : v}
                        </Tag>
                      ),
                    },
                    {
                      title: '应答 IP',
                      dataIndex: 'answers',
                      render: (ips: string[]) => (
                        <span className="mono">{ips.slice(0, 2).join(', ') || '—'}</span>
                      ),
                    },
                    {
                      title: '延迟',
                      dataIndex: 'latency_ms',
                      width: 86,
                      align: 'right',
                      render: (v: number) => <span className="numeric">{formatLatency(v)}</span>,
                    },
                  ]}
                />
              </>
            ),
          },
          {
            key: 'process',
            label: `进程日志 (${logs.length})`,
            children: (
              <Table
                size="small"
                rowKey="id"
                pagination={{ pageSize: 30, showSizeChanger: false }}
                dataSource={logs}
                columns={[
                  {
                    title: '时间',
                    dataIndex: 'timestamp',
                    width: 115,
                    render: (v: string) => <span className="mono numeric">{v.slice(11, 23)}</span>,
                  },
                  {
                    title: '级别',
                    dataIndex: 'level',
                    width: 82,
                    render: (v: string) => (
                      <Tag color={v === 'ERROR' ? 'red' : v === 'WARN' ? 'orange' : 'blue'}>{v}</Tag>
                    ),
                  },
                  {
                    title: '模块',
                    dataIndex: 'target',
                    width: 210,
                    render: (v: string) => <span className="mono">{v}</span>,
                  },
                  { title: '内容', dataIndex: 'message' },
                ]}
              />
            ),
          },
        ]}
      />

      <Drawer
        title={selected ? `${selected.domain} (${selected.qtype})` : '查询详情'}
        open={Boolean(selected)}
        onClose={() => setSelected(null)}
        width={520}
      >
        {selected && (
          <div style={{ display: 'grid', gap: 14 }}>
            <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
              <Tag color={selected.blocked ? 'red' : 'green'}>{selected.rcode}</Tag>
              <Tag>{selected.protocol.toUpperCase()}</Tag>
              {selected.cache_hit && <Tag color="blue">缓存命中</Tag>}
              {selected.upstream && <Tag>{selected.upstream}</Tag>}
              {selected.route && <Tag>{selected.route}</Tag>}
              {selected.ede_codes.map((c) => (
                <Tag key={c} color="volcano">EDE {c}</Tag>
              ))}
            </div>
            <div className="mono" style={{ display: 'grid', gap: 6 }}>
              <div>客户端：{selected.client_ip} ({selected.listen_tag})</div>
              <div>延迟：{formatLatency(selected.latency_ms)}</div>
              <div>应答：{selected.answers.join(', ') || '无'}</div>
            </div>
            <div>
              <h3 style={{ marginBottom: 8 }}>执行轨迹</h3>
              <div style={{ display: 'grid', gap: 6 }}>
                {selected.trace.map((ev, idx) => (
                  <div
                    key={idx}
                    style={{
                      display: 'flex',
                      justifyContent: 'space-between',
                      padding: '8px 10px',
                      borderRadius: 10,
                      background: 'var(--surface-subtle)',
                      border: '1px solid var(--line)',
                    }}
                  >
                    <span>
                      {humanizeTag(ev.sequence, plugins, metaById)} →{' '}
                      <strong>{humanizeExec(ev.plugin, plugins, metaById)}</strong>
                    </span>
                    <span className="numeric" style={{ color: 'var(--faint)' }}>
                      {formatLatency(ev.elapsed_us / 1000)}
                    </span>
                  </div>
                ))}
                {selected.trace.length === 0 && (
                  <span style={{ color: 'var(--faint)' }}>无轨迹记录</span>
                )}
              </div>
            </div>
          </div>
        )}
      </Drawer>
    </div>
  );
}
