import { useEffect, useState } from 'react';
import {
  Button,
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
  Activity,
  CheckCircle2,
  Copy,
  FileCode2,
  Lock,
  Plus,
  Radio,
  RefreshCw,
  Save,
  Sliders,
} from 'lucide-react';
import { api } from '../lib/api';
import type {
  ConfigResponse,
  ListenerConfig,
  OverviewResponse,
  Protocol,
  RigelConfig,
} from '../lib/api';

interface Props {
  configRes: ConfigResponse | null;
  overview: OverviewResponse | null;
  onSaveConfig: (next: RigelConfig, reload?: boolean) => Promise<boolean>;
  onRefresh: () => Promise<void>;
}

const PROTOCOL_OPTIONS: { value: Protocol; label: string }[] = [
  { value: 'udp', label: 'UDP' },
  { value: 'tcp', label: 'TCP' },
  { value: 'dot', label: 'DoT (TLS)' },
  { value: 'doh', label: 'DoH (HTTP/1.1 & H2)' },
  { value: 'doh3', label: 'DoH3 (HTTP/3 QUIC)' },
  { value: 'doq', label: 'DoQ (QUIC)' },
];

function addressFamilyTag(listen: string) {
  const s = listen.trim();
  if (s.startsWith('[::]:') || s === '[::]') return <Tag color="blue">IPv4/IPv6</Tag>;
  if (s.startsWith('[')) return <Tag color="cyan">IPv6</Tag>;
  return <Tag>IPv4</Tag>;
}

export default function SystemPage({ configRes, overview, onSaveConfig, onRefresh }: Props) {
  const [tab, setTab] = useState('listeners');
  const [listenerModal, setListenerModal] = useState<{
    open: boolean;
    editing: ListenerConfig | null;
    isEdit: boolean;
  }>({ open: false, editing: null, isEdit: false });

  // Global server settings draft
  const [serverDraft, setServerDraft] = useState<RigelConfig | null>(null);

  // Basic auth state
  const [authEnabled, setAuthEnabled] = useState(false);
  const [authUser, setAuthUser] = useState('admin');
  const [authPass, setAuthPass] = useState('');

  // Raw config editor
  const [rawJson, setRawJson] = useState('');
  const [validating, setValidating] = useState(false);

  // Prometheus metrics
  const [metricsText, setMetricsText] = useState('');
  const [metricsLoading, setMetricsLoading] = useState(false);

  useEffect(() => {
    if (!configRes) return;
    setServerDraft(structuredClone(configRes.config));
    setRawJson(configRes.raw);
    const auth = configRes.config.api?.auth;
    if (auth?.type === 'basic') {
      setAuthEnabled(true);
      setAuthUser(auth.username);
      setAuthPass(auth.password);
    } else {
      setAuthEnabled(false);
    }
  }, [configRes]);

  const loadMetrics = async () => {
    setMetricsLoading(true);
    try {
      const txt = await api.metrics();
      setMetricsText(txt);
    } catch (err) {
      message.error(err instanceof Error ? err.message : '加载指标失败');
    } finally {
      setMetricsLoading(false);
    }
  };

  useEffect(() => {
    if (tab === 'metrics') loadMetrics();
  }, [tab]);

  if (!configRes || !serverDraft) return <div className="section-card">加载系统设置中...</div>;

  const config = configRes.config;
  const mainWorkflows = config.workflows.filter((w) => !w.is_subflow);

  const saveListener = async () => {
    const ed = listenerModal.editing;
    if (!ed || !ed.id.trim() || !ed.listen.trim() || !ed.workflow) {
      message.error('请填写监听 ID、地址与绑定工作流');
      return;
    }
    const next = structuredClone(config);
    const idx = next.listeners.findIndex((l) => l.id === ed.id);
    if (idx >= 0) next.listeners[idx] = ed;
    else next.listeners.push(ed);
    const ok = await onSaveConfig(next, true);
    if (ok) setListenerModal({ open: false, editing: null, isEdit: false });
  };

  const saveGlobalSettings = async () => {
    await onSaveConfig(serverDraft, true);
  };

  const saveAuth = async () => {
    const next = structuredClone(config);
    if (!next.api) {
      next.api = { listen: '127.0.0.1:9090', cors_origins: [] };
    }
    if (authEnabled) {
      if (!authUser.trim() || !authPass) {
        message.error('开启访问认证时用户名与密码不能为空');
        return;
      }
      next.api.auth = { type: 'basic', username: authUser.trim(), password: authPass };
    } else {
      next.api.auth = null;
    }
    await onSaveConfig(next, true);
  };

  return (
    <div className="section-card">
      <Tabs
        activeKey={tab}
        onChange={setTab}
        items={[
          {
            key: 'listeners',
            label: (
              <Space size={6}>
                <Radio size={14} />
                <span>监听端口 ({config.listeners.length})</span>
              </Space>
            ),
            children: (
              <>
                <div className="section-header">
                  <div className="section-title">DNS 服务监听端口</div>
                  <Button
                    className="rigel-btn rigel-btn-primary"
                    icon={<Plus size={14} />}
                    onClick={() =>
                      setListenerModal({
                        open: true,
                        isEdit: false,
                        editing: {
                          id: `ls_${Date.now().toString(36).slice(-4)}`,
                          protocol: 'udp',
                          listen: '[::]:5353',
                          workflow: mainWorkflows[0]?.id ?? 'main',
                          trusted_proxies: [],
                          udp_workers: 0,
                          max_conns: 1024,
                          max_conns_per_ip: 64,
                          pad_encrypted: true,
                        },
                      })
                    }
                  >
                    新增监听端口
                  </Button>
                </div>
                <Table
                  size="small"
                  rowKey="id"
                  pagination={false}
                  dataSource={config.listeners}
                  columns={[
                    {
                      title: '标识',
                      dataIndex: 'id',
                      render: (v: string) => <span className="mono">{v}</span>,
                    },
                    {
                      title: '协议',
                      dataIndex: 'protocol',
                      width: 90,
                      render: (v: string) => <Tag color="blue">{v.toUpperCase()}</Tag>,
                    },
                    {
                      title: '监听地址',
                      dataIndex: 'listen',
                      render: (v: string) => (
                        <Space size={6}>
                          <span className="mono">{v}</span>
                          {addressFamilyTag(v)}
                        </Space>
                      ),
                    },
                    {
                      title: '绑定工作流',
                      dataIndex: 'workflow',
                      render: (v: string) => <Tag>{v}</Tag>,
                    },
                    {
                      title: '运行连接 / 参数',
                      render: (_, r) => {
                        const live = overview?.listeners.find((x) => x.id === r.id);
                        return (
                          <Space size={6}>
                            <Tag color={live?.active ? 'green' : 'default'}>
                              {live?.active ? '运行中' : '未绑定'}
                            </Tag>
                            {live && <span className="numeric">活跃连接 {live.active_conns}</span>}
                            {r.url_path && <span className="mono">{r.url_path}</span>}
                          </Space>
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
                            onClick={() =>
                              setListenerModal({
                                open: true,
                                isEdit: true,
                                editing: structuredClone(r),
                              })
                            }
                          >
                            编辑
                          </Button>
                          <Button
                            size="small"
                            className="rigel-btn rigel-btn-danger"
                            onClick={() =>
                              Modal.confirm({
                                title: `删除监听端口 ${r.id}`,
                                content: `确认停止并移除 ${r.protocol.toUpperCase()} ${r.listen}？`,
                                onOk: () => {
                                  const next = structuredClone(config);
                                  next.listeners = next.listeners.filter((x) => x.id !== r.id);
                                  return onSaveConfig(next, true);
                                },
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
            key: 'global',
            label: (
              <Space size={6}>
                <Sliders size={14} />
                <span>全局参数</span>
              </Space>
            ),
            children: (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 14, maxWidth: 680 }}>
                <div>
                  <div style={{ fontSize: 12.5, color: 'var(--muted)', marginBottom: 4 }}>
                    ANY 查询策略
                  </div>
                  <Select
                    style={{ width: 280 }}
                    value={serverDraft.server.any_policy}
                    onChange={(v) =>
                      setServerDraft({
                        ...serverDraft,
                        server: { ...serverDraft.server, any_policy: v },
                      })
                    }
                    options={[
                      { value: 'refuse', label: '直接拒答 REFUSED（推荐，同 BIND 9 默认）' },
                      { value: 'udp_tc', label: 'UDP 回空 TC=1 强制切 TCP' },
                      { value: 'allow', label: '允许通过（出站走 TCP）' },
                    ]}
                  />
                </div>
                <Space>
                  <Switch
                    checked={serverDraft.server.block_non_in_recursion}
                    onChange={(v) =>
                      setServerDraft({
                        ...serverDraft,
                        server: { ...serverDraft.server, block_non_in_recursion: v },
                      })
                    }
                  />
                  <span>拦截非 IN 类（CH / HS）递归查询</span>
                </Space>
                <Space wrap>
                  <InputNumber
                    addonBefore="入站最大并发"
                    min={64}
                    value={serverDraft.server.max_inflight_queries}
                    onChange={(v) =>
                      setServerDraft({
                        ...serverDraft,
                        server: { ...serverDraft.server, max_inflight_queries: v ?? 4096 },
                      })
                    }
                  />
                  <InputNumber
                    addonBefore="出站最大并发"
                    min={64}
                    value={serverDraft.server.max_outbound_inflight}
                    onChange={(v) =>
                      setServerDraft({
                        ...serverDraft,
                        server: { ...serverDraft.server, max_outbound_inflight: v ?? 2048 },
                      })
                    }
                  />
                  <InputNumber
                    addonBefore="TCP 空闲超时"
                    addonAfter="秒"
                    min={5}
                    value={serverDraft.server.tcp_idle_timeout_secs}
                    onChange={(v) =>
                      setServerDraft({
                        ...serverDraft,
                        server: { ...serverDraft.server, tcp_idle_timeout_secs: v ?? 30 },
                      })
                    }
                  />
                  <InputNumber
                    addonBefore="TCP 流水线并发"
                    min={1}
                    max={128}
                    value={serverDraft.server.max_tcp_pipeline_inflight}
                    onChange={(v) =>
                      setServerDraft({
                        ...serverDraft,
                        server: { ...serverDraft.server, max_tcp_pipeline_inflight: v ?? 16 },
                      })
                    }
                  />
                </Space>
                <div>
                  <div style={{ fontSize: 12.5, color: 'var(--muted)', marginBottom: 4 }}>
                    Bootstrap DNS（用于解析 DoH / DoT / DoQ 域名上游）
                  </div>
                  <Select
                    mode="tags"
                    style={{ width: '100%' }}
                    value={serverDraft.server.bootstrap_dns}
                    onChange={(vals) =>
                      setServerDraft({
                        ...serverDraft,
                        server: { ...serverDraft.server, bootstrap_dns: vals },
                      })
                    }
                  />
                </div>
                <Space wrap>
                  <Select
                    style={{ width: 160 }}
                    value={serverDraft.log.level}
                    onChange={(v) =>
                      setServerDraft({ ...serverDraft, log: { ...serverDraft.log, level: v } })
                    }
                    options={['error', 'warn', 'info', 'debug', 'trace'].map((l) => ({
                      value: l,
                      label: `日志级别：${l}`,
                    }))}
                  />
                </Space>
                <div>
                  <div style={{ fontSize: 12.5, color: 'var(--muted)', marginBottom: 4 }}>
                    管理接口允许的 CORS 来源（留空则仅同源）
                  </div>
                  <Select
                    mode="tags"
                    style={{ width: '100%' }}
                    value={serverDraft.api?.cors_origins ?? []}
                    onChange={(vals) =>
                      setServerDraft({
                        ...serverDraft,
                        api: {
                          listen: serverDraft.api?.listen ?? '127.0.0.1:9090',
                          auth: serverDraft.api?.auth ?? null,
                          webui_root: serverDraft.api?.webui_root ?? null,
                          cors_origins: vals,
                        },
                      })
                    }
                  />
                </div>
                <div>
                  <Button
                    className="rigel-btn rigel-btn-primary"
                    icon={<Save size={14} />}
                    onClick={saveGlobalSettings}
                  >
                    保存全局参数
                  </Button>
                </div>
              </div>
            ),
          },
          {
            key: 'auth',
            label: (
              <Space size={6}>
                <Lock size={14} />
                <span>访问认证</span>
              </Space>
            ),
            children: (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 14, maxWidth: 420 }}>
                <Space>
                  <Switch checked={authEnabled} onChange={setAuthEnabled} />
                  <span>启用管理接口 Basic Auth 认证</span>
                </Space>
                {authEnabled && (
                  <>
                    <Input
                      addonBefore="用户名"
                      value={authUser}
                      onChange={(e) => setAuthUser(e.target.value)}
                    />
                    <Input.Password
                      addonBefore="密码"
                      value={authPass}
                      onChange={(e) => setAuthPass(e.target.value)}
                    />
                  </>
                )}
                <div>
                  <Button
                    className="rigel-btn rigel-btn-primary"
                    icon={<Save size={14} />}
                    onClick={saveAuth}
                  >
                    保存认证设置
                  </Button>
                </div>
              </div>
            ),
          },
          {
            key: 'raw',
            label: (
              <Space size={6}>
                <FileCode2 size={14} />
                <span>配置文件</span>
              </Space>
            ),
            children: (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', flexWrap: 'wrap', gap: 8 }}>
                  <span className="mono" style={{ color: 'var(--faint)' }}>
                    {configRes.path} · 版本 {configRes.version.slice(0, 12)}
                  </span>
                  <Space>
                    <Button
                      size="small"
                      className="rigel-btn"
                      icon={<CheckCircle2 size={13} />}
                      loading={validating}
                      onClick={async () => {
                        setValidating(true);
                        try {
                          const res = await api.validateConfig({ raw: rawJson });
                          if (res.valid) message.success('静态校验通过');
                          else message.error(res.error || '配置存在错误');
                        } finally {
                          setValidating(false);
                        }
                      }}
                    >
                      校验配置
                    </Button>
                    <Button
                      size="small"
                      className="rigel-btn"
                      icon={<RefreshCw size={13} />}
                      onClick={async () => {
                        await api.reload();
                        message.success('已从磁盘热重载');
                        await onRefresh();
                      }}
                    >
                      磁盘热重载
                    </Button>
                    <Button
                      size="small"
                      className="rigel-btn rigel-btn-primary"
                      icon={<Save size={13} />}
                      onClick={async () => {
                        try {
                          await api.putConfig({ raw: rawJson, reload: true });
                          message.success('已保存并热重载');
                          await onRefresh();
                        } catch (err) {
                          message.error(err instanceof Error ? err.message : '保存失败');
                        }
                      }}
                    >
                      保存并热重载
                    </Button>
                  </Space>
                </div>
                <Input.TextArea
                  className="mono"
                  rows={22}
                  value={rawJson}
                  onChange={(e) => setRawJson(e.target.value)}
                />
              </div>
            ),
          },
          {
            key: 'metrics',
            label: (
              <Space size={6}>
                <Activity size={14} />
                <span>监控指标</span>
              </Space>
            ),
            children: (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                <Space>
                  <Button
                    size="small"
                    className="rigel-btn"
                    icon={<RefreshCw size={13} />}
                    loading={metricsLoading}
                    onClick={loadMetrics}
                  >
                    刷新指标
                  </Button>
                  <Button
                    size="small"
                    className="rigel-btn"
                    icon={<Copy size={13} />}
                    onClick={() => {
                      navigator.clipboard.writeText(metricsText);
                      message.success('已复制 Prometheus 指标');
                    }}
                  >
                    复制文本
                  </Button>
                </Space>
                <pre
                  className="mono"
                  style={{
                    margin: 0,
                    padding: 14,
                    borderRadius: 12,
                    background: 'var(--surface-subtle)',
                    border: '1px solid var(--line)',
                    maxHeight: 520,
                    overflow: 'auto',
                  }}
                >
                  {metricsText || '暂无指标数据'}
                </pre>
              </div>
            ),
          },
        ]}
      />

      {/* Listener Add/Edit Modal */}
      <Modal
        title={listenerModal.isEdit ? '编辑监听端口' : '新增监听端口'}
        width={580}
        open={listenerModal.open}
        onCancel={() => setListenerModal({ open: false, editing: null, isEdit: false })}
        onOk={saveListener}
        okText="保存并热重载"
      >
        {listenerModal.editing && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            <Space wrap>
              <Input
                addonBefore="ID"
                disabled={listenerModal.isEdit}
                style={{ width: 170 }}
                value={listenerModal.editing.id}
                onChange={(e) =>
                  setListenerModal({
                    ...listenerModal,
                    editing: { ...listenerModal.editing!, id: e.target.value },
                  })
                }
              />
              <Select
                style={{ width: 175 }}
                value={listenerModal.editing.protocol}
                onChange={(v) =>
                  setListenerModal({
                    ...listenerModal,
                    editing: { ...listenerModal.editing!, protocol: v },
                  })
                }
                options={PROTOCOL_OPTIONS}
              />
              <Select
                style={{ width: 170 }}
                value={listenerModal.editing.workflow}
                onChange={(v) =>
                  setListenerModal({
                    ...listenerModal,
                    editing: { ...listenerModal.editing!, workflow: v },
                  })
                }
                options={mainWorkflows.map((w) => ({ value: w.id, label: w.name || w.id }))}
              />
            </Space>
            <Input
              addonBefore="监听地址"
              placeholder="[::]:53 或 0.0.0.0:5353 或 127.0.0.1:8443"
              value={listenerModal.editing.listen}
              onChange={(e) =>
                setListenerModal({
                  ...listenerModal,
                  editing: { ...listenerModal.editing!, listen: e.target.value },
                })
              }
            />
            {['dot', 'doh', 'doh3', 'doq'].includes(listenerModal.editing.protocol) && (
              <>
                <Input
                  addonBefore="TLS 证书路径"
                  placeholder="/etc/rigel/cert.pem"
                  value={listenerModal.editing.tls_cert ?? ''}
                  onChange={(e) =>
                    setListenerModal({
                      ...listenerModal,
                      editing: { ...listenerModal.editing!, tls_cert: e.target.value || null },
                    })
                  }
                />
                <Input
                  addonBefore="TLS 私钥路径"
                  placeholder="/etc/rigel/key.pem"
                  value={listenerModal.editing.tls_key ?? ''}
                  onChange={(e) =>
                    setListenerModal({
                      ...listenerModal,
                      editing: { ...listenerModal.editing!, tls_key: e.target.value || null },
                    })
                  }
                />
              </>
            )}
            {['doh', 'doh3'].includes(listenerModal.editing.protocol) && (
              <>
                <Input
                  addonBefore="URL 路径"
                  placeholder="/dns-query"
                  value={listenerModal.editing.url_path ?? ''}
                  onChange={(e) =>
                    setListenerModal({
                      ...listenerModal,
                      editing: { ...listenerModal.editing!, url_path: e.target.value || null },
                    })
                  }
                />
                <Select
                  mode="tags"
                  placeholder="受信任反向代理 CIDR（用于解析 X-Forwarded-For）"
                  value={listenerModal.editing.trusted_proxies ?? []}
                  onChange={(vals) =>
                    setListenerModal({
                      ...listenerModal,
                      editing: { ...listenerModal.editing!, trusted_proxies: vals },
                    })
                  }
                />
              </>
            )}
            <Space wrap>
              {listenerModal.editing.protocol === 'udp' && (
                <InputNumber
                  addonBefore="UDP Workers"
                  min={0}
                  max={64}
                  value={listenerModal.editing.udp_workers ?? 0}
                  onChange={(v) =>
                    setListenerModal({
                      ...listenerModal,
                      editing: { ...listenerModal.editing!, udp_workers: v ?? 0 },
                    })
                  }
                />
              )}
              {listenerModal.editing.protocol !== 'udp' && (
                <>
                  <InputNumber
                    addonBefore="总连接上限"
                    min={16}
                    value={listenerModal.editing.max_conns ?? 1024}
                    onChange={(v) =>
                      setListenerModal({
                        ...listenerModal,
                        editing: { ...listenerModal.editing!, max_conns: v ?? 1024 },
                      })
                    }
                  />
                  <InputNumber
                    addonBefore="单 IP 上限"
                    min={1}
                    value={listenerModal.editing.max_conns_per_ip ?? 64}
                    onChange={(v) =>
                      setListenerModal({
                        ...listenerModal,
                        editing: { ...listenerModal.editing!, max_conns_per_ip: v ?? 64 },
                      })
                    }
                  />
                </>
              )}
              {['dot', 'doh', 'doh3', 'doq'].includes(listenerModal.editing.protocol) && (
                <Space>
                  <Switch
                    checked={listenerModal.editing.pad_encrypted ?? true}
                    onChange={(v) =>
                      setListenerModal({
                        ...listenerModal,
                        editing: { ...listenerModal.editing!, pad_encrypted: v },
                      })
                    }
                  />
                  <span>RFC 8467 加密报文填充</span>
                </Space>
              )}
            </Space>
          </div>
        )}
      </Modal>
    </div>
  );
}
