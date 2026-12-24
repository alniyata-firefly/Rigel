import { useCallback, useEffect, useState } from 'react';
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
  CheckCircle2,
  Copy,
  FileCode2,
  KeyRound,
  Lock,
  Plus,
  Radio,
  RefreshCw,
  Save,
  Sliders,
} from 'lucide-react';
import { api } from '../lib/api';
import type {
  ApiTokenView,
  ConfigResponse,
  ListenerConfig,
  OverviewResponse,
  Protocol,
  RigelConfig,
} from '../lib/api';
import { formatUnix } from '../lib/units';

interface Props {
  configRes: ConfigResponse | null;
  overview: OverviewResponse | null;
  username: string;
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

export default function SystemPage({
  configRes,
  overview,
  username,
  onSaveConfig,
  onRefresh,
}: Props) {
  const [tab, setTab] = useState('listeners');
  const [listenerModal, setListenerModal] = useState<{
    open: boolean;
    editing: ListenerConfig | null;
    isEdit: boolean;
  }>({ open: false, editing: null, isEdit: false });

  const [serverDraft, setServerDraft] = useState<RigelConfig | null>(null);
  const [rawJson, setRawJson] = useState('');
  const [validating, setValidating] = useState(false);

  // Password change state
  const [curPassword, setCurPassword] = useState('');
  const [newUsername, setNewUsername] = useState(username);
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [pwSaving, setPwSaving] = useState(false);

  // API tokens state
  const [tokens, setTokens] = useState<ApiTokenView[]>([]);
  const [newTokenName, setNewTokenName] = useState('');
  const [newTokenScope, setNewTokenScope] = useState<'metrics_readonly' | 'admin'>(
    'metrics_readonly',
  );
  const [createdToken, setCreatedToken] = useState<string | null>(null);

  useEffect(() => {
    if (!configRes) return;
    setServerDraft(structuredClone(configRes.config));
    setRawJson(configRes.raw);
  }, [configRes]);

  useEffect(() => {
    setNewUsername(username);
  }, [username]);

  const loadTokens = useCallback(async () => {
    try {
      const res = await api.authListTokens();
      setTokens(res.items);
    } catch {
      /* ignore */
    }
  }, []);

  useEffect(() => {
    if (tab === 'auth') loadTokens();
  }, [tab, loadTokens]);

  if (!configRes || !serverDraft) return <div className="section-card">加载系统设置中...</div>;

  const config = configRes.config;
  const mainWorkflows = config.workflows.filter((w) => !w.is_subflow);

  const workflowName = (id: string) =>
    config.workflows.find((w) => w.id === id)?.name || id;

  const saveListener = async () => {
    const ed = listenerModal.editing;
    if (!ed || !ed.listen.trim() || !ed.workflow) {
      message.error('请填写监听地址与绑定工作流');
      return;
    }
    const next = structuredClone(config);
    const idx = next.listeners.findIndex((l) => l.id === ed.id);
    if (idx >= 0) next.listeners[idx] = ed;
    else next.listeners.push(ed);
    const ok = await onSaveConfig(next, true);
    if (ok) setListenerModal({ open: false, editing: null, isEdit: false });
  };

  const handleChangePassword = async () => {
    if (!curPassword) {
      message.error('请输入当前密码');
      return;
    }
    if (newPassword.length < 6) {
      message.error('新密码长度至少需要 6 位');
      return;
    }
    if (newPassword !== confirmPassword) {
      message.error('两次输入的新密码不一致');
      return;
    }
    setPwSaving(true);
    try {
      await api.authChangePassword({
        current_password: curPassword,
        new_username: newUsername.trim() || undefined,
        new_password: newPassword,
      });
      message.success('管理员账户密码已更新');
      setCurPassword('');
      setNewPassword('');
      setConfirmPassword('');
      await onRefresh();
    } catch (err) {
      message.error(err instanceof Error ? err.message : '修改密码失败');
    } finally {
      setPwSaving(false);
    }
  };

  const handleCreateToken = async () => {
    const name = newTokenName.trim();
    if (!name) {
      message.error('请输入令牌名称');
      return;
    }
    try {
      const res = await api.authCreateToken(name, newTokenScope);
      setCreatedToken(res.token);
      setNewTokenName('');
      await loadTokens();
      message.success('已签发新 API 令牌，请妥善保存');
    } catch (err) {
      message.error(err instanceof Error ? err.message : '签发令牌失败');
    }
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
                <Radio size={14} strokeWidth={1.75} />
                <span>监听端口 ({config.listeners.length})</span>
              </Space>
            ),
            children: (
              <>
                <div className="section-header">
                  <div className="section-title">DNS 服务监听端口</div>
                  <Button
                    className="rigel-btn rigel-btn-primary"
                    icon={<Plus size={14} strokeWidth={1.75} />}
                    onClick={() =>
                      setListenerModal({
                        open: true,
                        isEdit: false,
                        editing: {
                          id: `ls_${Date.now().toString(36)}`,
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
                      title: '协议',
                      dataIndex: 'protocol',
                      width: 92,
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
                      render: (v: string) => <Tag>{workflowName(v)}</Tag>,
                    },
                    {
                      title: '运行状态',
                      render: (_, r) => {
                        const live = overview?.listeners.find((x) => x.id === r.id);
                        return (
                          <Space size={6}>
                            <Tag color={live?.active ? 'green' : 'default'}>
                              {live?.active ? '运行中' : '未绑定'}
                            </Tag>
                            {r.protocol === 'udp' ? (
                              <span style={{ fontSize: 12, color: 'var(--muted)' }}>
                                {!r.udp_workers
                                  ? '工作线程：自动'
                                  : `工作线程：${r.udp_workers}`}
                              </span>
                            ) : (
                              live && (
                                <span className="numeric" style={{ fontSize: 12, color: 'var(--muted)' }}>
                                  当前连接 {live.active_conns}
                                </span>
                              )
                            )}
                            {r.url_path && <span className="mono">{r.url_path}</span>}
                          </Space>
                        );
                      },
                    },
                    {
                      title: '操作',
                      width: 155,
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
                                title: `删除监听端口 ${r.protocol.toUpperCase()} ${r.listen}`,
                                content: '确认停止并移除该监听端口？',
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
                <Sliders size={14} strokeWidth={1.75} />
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
                      { value: 'refuse', label: '拒绝并返回 REFUSED' },
                      { value: 'udp_tc', label: 'UDP 返回 TC=1 强制切 TCP' },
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
                    addonBefore="入站最大并发查询数"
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
                    addonBefore="上游最大并发查询数"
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
                    addonBefore="单 TCP 连接并发查询数"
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
                    Bootstrap DNS（用于解析域名形式加密上游）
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
                <div>
                  <Select
                    style={{ width: 170 }}
                    value={serverDraft.log.level}
                    onChange={(v) =>
                      setServerDraft({ ...serverDraft, log: { ...serverDraft.log, level: v } })
                    }
                    options={['error', 'warn', 'info', 'debug', 'trace'].map((l) => ({
                      value: l,
                      label: `日志级别：${l.toUpperCase()}`,
                    }))}
                  />
                </div>
                <div>
                  <div style={{ fontSize: 12.5, color: 'var(--muted)', marginBottom: 4 }}>
                    管理接口允许的 CORS 跨域来源（留空仅允许同源）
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
                          tokens: serverDraft.api?.tokens ?? [],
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
                    icon={<Save size={14} strokeWidth={1.75} />}
                    onClick={() => onSaveConfig(serverDraft, true)}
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
                <Lock size={14} strokeWidth={1.75} />
                <span>访问认证</span>
              </Space>
            ),
            children: (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 22 }}>
                <div
                  style={{
                    padding: 16,
                    borderRadius: 14,
                    background: 'var(--surface-subtle)',
                    border: '1px solid var(--card-border)',
                    maxWidth: 460,
                    display: 'flex',
                    flexDirection: 'column',
                    gap: 12,
                  }}
                >
                  <div className="section-title">管理员账户与密码修改</div>
                  <Input
                    addonBefore="管理员用户名"
                    value={newUsername}
                    onChange={(e) => setNewUsername(e.target.value)}
                  />
                  <Input.Password
                    addonBefore="当前密码"
                    value={curPassword}
                    onChange={(e) => setCurPassword(e.target.value)}
                  />
                  <Input.Password
                    addonBefore="新密码"
                    placeholder="至少 6 位"
                    value={newPassword}
                    onChange={(e) => setNewPassword(e.target.value)}
                  />
                  <Input.Password
                    addonBefore="确认新密码"
                    value={confirmPassword}
                    onChange={(e) => setConfirmPassword(e.target.value)}
                  />
                  <div>
                    <Button
                      className="rigel-btn rigel-btn-primary"
                      icon={<Save size={14} strokeWidth={1.75} />}
                      loading={pwSaving}
                      onClick={handleChangePassword}
                    >
                      更新密码
                    </Button>
                  </div>
                </div>

                <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
                  <div className="section-title">
                    <KeyRound size={16} strokeWidth={1.75} />
                    <span>监控接入与只读 API 令牌</span>
                  </div>
                  <div
                    className="mono"
                    style={{
                      fontSize: 12.5,
                      color: 'var(--muted)',
                      padding: '10px 14px',
                      borderRadius: 10,
                      background: 'var(--surface-subtle)',
                      border: '1px solid var(--line)',
                    }}
                  >
                    Prometheus 采集接口：GET /api/metrics · Home Assistant 摘要接口：GET /api/summary（请求头携带 Authorization: Bearer &lt;令牌&gt;）
                  </div>

                  <Space wrap>
                    <Input
                      style={{ width: 220 }}
                      placeholder="令牌名称（如 Prometheus 采集）"
                      value={newTokenName}
                      onChange={(e) => setNewTokenName(e.target.value)}
                    />
                    <Select
                      style={{ width: 195 }}
                      value={newTokenScope}
                      onChange={setNewTokenScope}
                      options={[
                        { value: 'metrics_readonly', label: '只读监控 (/metrics & /summary)' },
                        { value: 'admin', label: '完整管理权限' },
                      ]}
                    />
                    <Button
                      className="rigel-btn rigel-btn-primary"
                      icon={<Plus size={14} strokeWidth={1.75} />}
                      onClick={handleCreateToken}
                    >
                      签发令牌
                    </Button>
                  </Space>

                  {createdToken && (
                    <div
                      style={{
                        padding: 12,
                        borderRadius: 10,
                        background: 'var(--success-soft)',
                        border: '1px solid rgba(45,147,112,0.34)',
                        display: 'flex',
                        alignItems: 'center',
                        justifyContent: 'space-between',
                        gap: 12,
                        flexWrap: 'wrap',
                      }}
                    >
                      <div>
                        <div style={{ fontSize: 12, color: 'var(--success)', fontWeight: 600 }}>
                          新令牌仅完整显示一次，请立即复制保存：
                        </div>
                        <div className="mono" style={{ marginTop: 4 }}>
                          {createdToken}
                        </div>
                      </div>
                      <Button
                        size="small"
                        className="rigel-btn"
                        icon={<Copy size={13} strokeWidth={1.75} />}
                        onClick={() => {
                          navigator.clipboard.writeText(createdToken);
                          message.success('已复制令牌');
                        }}
                      >
                        复制
                      </Button>
                    </div>
                  )}

                  <Table
                    size="small"
                    rowKey="id"
                    pagination={false}
                    dataSource={tokens}
                    locale={{ emptyText: '暂未签发 API 令牌' }}
                    columns={[
                      { title: '令牌名称', dataIndex: 'name' },
                      {
                        title: '权限范围',
                        dataIndex: 'scope',
                        render: (v: string) => (
                          <Tag color={v === 'metrics_readonly' ? 'blue' : 'orange'}>
                            {v === 'metrics_readonly' ? '只读监控' : '完整管理'}
                          </Tag>
                        ),
                      },
                      {
                        title: '创建时间',
                        dataIndex: 'created_at_unix',
                        render: (v: number) => <span className="numeric">{formatUnix(v)}</span>,
                      },
                      {
                        title: '操作',
                        width: 90,
                        render: (_, r) => (
                          <Button
                            size="small"
                            className="rigel-btn rigel-btn-danger"
                            onClick={async () => {
                              await api.authDeleteToken(r.id);
                              message.success('已吊销令牌');
                              await loadTokens();
                            }}
                          >
                            吊销
                          </Button>
                        ),
                      },
                    ]}
                  />
                </div>
              </div>
            ),
          },
          {
            key: 'raw',
            label: (
              <Space size={6}>
                <FileCode2 size={14} strokeWidth={1.75} />
                <span>配置文件</span>
              </Space>
            ),
            children: (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
                <div
                  style={{
                    display: 'flex',
                    justifyContent: 'space-between',
                    flexWrap: 'wrap',
                    gap: 8,
                  }}
                >
                  <span className="mono" style={{ color: 'var(--faint)' }}>
                    {configRes.path}
                  </span>
                  <Space>
                    <Button
                      size="small"
                      className="rigel-btn"
                      icon={<CheckCircle2 size={13} strokeWidth={1.75} />}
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
                      icon={<RefreshCw size={13} strokeWidth={1.75} />}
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
                      icon={<Save size={13} strokeWidth={1.75} />}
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
        ]}
      />

      {/* Listener Add/Edit Modal */}
      <Modal
        title={listenerModal.isEdit ? '编辑监听端口' : '新增监听端口'}
        width={560}
        open={listenerModal.open}
        onCancel={() => setListenerModal({ open: false, editing: null, isEdit: false })}
        onOk={saveListener}
        okText="保存并热重载"
      >
        {listenerModal.editing && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            <Space wrap>
              <Select
                style={{ width: 190 }}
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
                style={{ width: 220 }}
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
                  placeholder="受信任反向代理 CIDR（用于解析真实客户端 IP）"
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
                  addonBefore="UDP 工作线程（0 为自动）"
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
                    addonBefore="单 IP 连接上限"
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
