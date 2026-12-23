import { useEffect, useState } from 'react';
import { Button, Input, Modal, Select, Switch, Table, Tabs, Tag, message } from 'antd';
import {
  CheckCircle2,
  Lock,
  Plus,
  RefreshCw,
  Save,
  Server,
  SlidersHorizontal,
  Trash2,
} from 'lucide-react';
import { api } from '../lib/api';
import type { ConfigResponse, ListenerConfig, OverviewResponse } from '../lib/api';
import { formatUnix } from '../lib/units';

interface Props {
  configRes: ConfigResponse | null;
  overview: OverviewResponse | null;
  onSaved: () => void;
}

export default function SystemPage({ configRes, overview, onSaved }: Props) {
  const [rawText, setRawText] = useState(configRes?.raw ?? '');
  const [busy, setBusy] = useState(false);
  const [metricsText, setMetricsText] = useState('');

  // Listener modal
  const [listenerModal, setListenerModal] = useState(false);
  const [lTag, setLTag] = useState('');
  const [lProto, setLProto] = useState<ListenerConfig['protocol']>('udp');
  const [lAddr, setLAddr] = useState('0.0.0.0:53');
  const [lEntry, setLEntry] = useState('main');
  const [lCert, setLCert] = useState('');
  const [lKey, setLKey] = useState('');
  const [lPath, setLPath] = useState('/dns-query');

  // Basic auth state
  const [authEnabled, setAuthEnabled] = useState(false);
  const [authUser, setAuthUser] = useState('admin');
  const [authPass, setAuthPass] = useState('');

  useEffect(() => {
    setRawText(configRes?.raw ?? '');
    const auth = configRes?.config.api?.auth;
    setAuthEnabled(Boolean(auth));
    if (auth) {
      setAuthUser(auth.username);
      setAuthPass(auth.password);
    }
  }, [configRes]);

  async function loadMetrics() {
    try {
      setMetricsText(await api.metricsText());
    } catch {
      /* ignore */
    }
  }

  async function saveRaw(reload: boolean) {
    setBusy(true);
    try {
      const check = await api.validateConfig({ raw: rawText });
      if (!check.valid) {
        message.error(check.error ?? '配置校验失败');
        return;
      }
      await api.putConfig({ raw: rawText, reload });
      message.success(reload ? '配置已保存并零中断热重载' : '配置校验通过并已保存');
      onSaved();
    } catch (e) {
      message.error(e instanceof Error ? e.message : '操作失败');
    } finally {
      setBusy(false);
    }
  }

  async function triggerReload() {
    setBusy(true);
    try {
      await api.reload();
      message.success('零中断热重载完成');
      onSaved();
    } catch (e) {
      message.error(e instanceof Error ? e.message : '热重载失败');
    } finally {
      setBusy(false);
    }
  }

  async function saveListeners(nextListeners: ListenerConfig[]) {
    if (!configRes) return;
    const nextCfg = { ...configRes.config, listeners: nextListeners };
    setBusy(true);
    try {
      await api.putConfig({ config: nextCfg, reload: true });
      message.success('监听配置已热更新');
      onSaved();
    } catch (e) {
      message.error(e instanceof Error ? e.message : '更新失败');
    } finally {
      setBusy(false);
    }
  }

  function addListener() {
    if (!configRes) return;
    if (!lTag.trim() || !lAddr.trim() || !lEntry.trim()) {
      message.warning('请填写完整监听参数');
      return;
    }
    const item: ListenerConfig = {
      tag: lTag.trim(),
      protocol: lProto,
      listen: lAddr.trim(),
      entry: lEntry.trim(),
    };
    if (lProto === 'dot' || lProto === 'doq') {
      item.tls_cert = lCert.trim() || undefined;
      item.tls_key = lKey.trim() || undefined;
    }
    if (lProto === 'doh') {
      item.url_path = lPath.trim() || '/dns-query';
    }
    const next: ListenerConfig[] = [...configRes.config.listeners, item];
    setListenerModal(false);
    saveListeners(next);
  }

  async function saveAuth() {
    if (!configRes?.config.api) return;
    if (authEnabled && (!authUser.trim() || !authPass.trim())) {
      message.warning('启用认证时用户名与密码不能为空');
      return;
    }
    const nextCfg = structuredClone(configRes.config);
    nextCfg.api!.auth = authEnabled
      ? { type: 'basic', username: authUser.trim(), password: authPass }
      : null;
    setBusy(true);
    try {
      await api.putConfig({ config: nextCfg, reload: true });
      message.success('管理接口认证配置已热生效');
      onSaved();
    } catch (e) {
      message.error(e instanceof Error ? e.message : '保存失败');
    } finally {
      setBusy(false);
    }
  }

  const actions = (configRes?.config.plugins ?? []).filter((p) => p.type === 'sequence');

  return (
    <div className="section-card">
      <div className="section-header">
        <div className="section-title">
          <SlidersHorizontal size={16} />
          <span>系统管理</span>
        </div>
        <Button
          className="rigel-btn rigel-btn-primary"
          icon={<RefreshCw size={14} />}
          loading={busy}
          onClick={triggerReload}
        >
          零中断热重载
        </Button>
      </div>

      <Tabs
        onChange={(k) => {
          if (k === 'metrics') loadMetrics();
        }}
        items={[
          {
            key: 'listeners',
            label: '双栈监听口',
            children: (
              <div style={{ display: 'grid', gap: 14 }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                    <Server size={15} style={{ color: 'var(--accent)' }} />
                    <span className="mono" style={{ color: 'var(--muted)' }}>
                      配置文件：{configRes?.path ?? '—'}
                    </span>
                  </div>
                  <Button
                    className="rigel-btn rigel-btn-primary"
                    size="small"
                    icon={<Plus size={13} />}
                    onClick={() => {
                      setLTag(`dns_${(configRes?.config.listeners.length ?? 0) + 1}`);
                      setLEntry(actions[0]?.tag ?? 'main');
                      setListenerModal(true);
                    }}
                  >
                    新增监听
                  </Button>
                </div>

                <Table
                  size="small"
                  pagination={false}
                  rowKey="tag"
                  dataSource={configRes?.config.listeners ?? []}
                  columns={[
                    { title: '监听标识', dataIndex: 'tag', width: 160, render: (v: string) => <span className="mono">{v}</span> },
                    {
                      title: '协议',
                      dataIndex: 'protocol',
                      width: 85,
                      render: (v: string) => <Tag color="blue">{v.toUpperCase()}</Tag>,
                    },
                    {
                      title: '监听地址',
                      dataIndex: 'listen',
                      render: (v: string) => (
                        <span className="mono">
                          {v} <Tag style={{ marginLeft: 4 }}>{v.includes('[') ? 'IPv6' : 'IPv4'}</Tag>
                        </span>
                      ),
                    },
                    {
                      title: '附加参数',
                      key: 'extra',
                      render: (_, r) =>
                        r.url_path ? (
                          <span className="mono">{r.url_path}</span>
                        ) : r.tls_cert ? (
                          <span className="mono">{r.tls_cert}</span>
                        ) : (
                          '—'
                        ),
                    },
                    { title: '入口规则链', dataIndex: 'entry', width: 140, render: (v: string) => <span className="mono">{v}</span> },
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
                            saveListeners(
                              (configRes?.config.listeners ?? []).filter((l) => l.tag !== r.tag),
                            )
                          }
                        />
                      ),
                    },
                  ]}
                />
              </div>
            ),
          },
          {
            key: 'auth',
            label: '访问认证',
            children: (
              <div style={{ display: 'grid', gap: 14, maxWidth: 460 }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                  <Switch checked={authEnabled} onChange={setAuthEnabled} />
                  <Lock size={15} style={{ color: 'var(--accent)' }} />
                  <span>启用控制面 Basic Auth 认证</span>
                </div>
                {authEnabled && (
                  <>
                    <div>
                      <div style={{ marginBottom: 4, fontSize: 13, color: 'var(--muted)' }}>用户名</div>
                      <Input value={authUser} onChange={(e) => setAuthUser(e.target.value)} />
                    </div>
                    <div>
                      <div style={{ marginBottom: 4, fontSize: 13, color: 'var(--muted)' }}>密码</div>
                      <Input.Password value={authPass} onChange={(e) => setAuthPass(e.target.value)} />
                    </div>
                  </>
                )}
                <div>
                  <Button
                    className="rigel-btn rigel-btn-primary"
                    icon={<Save size={14} />}
                    loading={busy}
                    onClick={saveAuth}
                  >
                    保存认证配置
                  </Button>
                </div>
              </div>
            ),
          },
          {
            key: 'raw',
            label: '配置源码',
            children: (
              <div style={{ display: 'grid', gap: 12 }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', flexWrap: 'wrap', gap: 8 }}>
                  <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
                    <Tag color={overview?.reload.status === 'ok' ? 'green' : 'orange'}>
                      状态 {overview?.reload.status ?? 'ok'}
                    </Tag>
                    <span className="mono" style={{ color: 'var(--faint)' }}>
                      版本 {(configRes?.version ?? '').slice(0, 12)}
                    </span>
                    <span className="numeric" style={{ color: 'var(--faint)', fontSize: 12 }}>
                      上次重载 {formatUnix(overview?.reload.last_reload_unix)}
                    </span>
                  </div>
                  <div style={{ display: 'flex', gap: 8 }}>
                    <Button
                      className="rigel-btn"
                      size="small"
                      icon={<CheckCircle2 size={13} />}
                      loading={busy}
                      onClick={async () => {
                        const r = await api.validateConfig({ raw: rawText });
                        if (r.valid) message.success('配置校验通过');
                        else message.error(r.error ?? '校验失败');
                      }}
                    >
                      仅校验
                    </Button>
                    <Button
                      className="rigel-btn rigel-btn-primary"
                      size="small"
                      icon={<Save size={13} />}
                      loading={busy}
                      onClick={() => saveRaw(true)}
                    >
                      保存并热重载
                    </Button>
                  </div>
                </div>
                <Input.TextArea
                  rows={22}
                  className="mono"
                  value={rawText}
                  onChange={(e) => setRawText(e.target.value)}
                />
              </div>
            ),
          },
          {
            key: 'metrics',
            label: 'Prometheus 指标',
            children: (
              <div style={{ display: 'grid', gap: 10 }}>
                <div>
                  <Button className="rigel-btn" size="small" icon={<RefreshCw size={13} />} onClick={loadMetrics}>
                    拉取指标
                  </Button>
                </div>
                <pre
                  className="mono"
                  style={{
                    margin: 0,
                    padding: 14,
                    borderRadius: 12,
                    background: 'var(--surface-subtle)',
                    border: '1px solid var(--line)',
                    maxHeight: 460,
                    overflow: 'auto',
                  }}
                >
                  {metricsText || '点击拉取指标查看 /api/metrics'}
                </pre>
              </div>
            ),
          },
        ]}
      />

      <Modal
        title="新增 DNS 监听口"
        open={listenerModal}
        onCancel={() => setListenerModal(false)}
        onOk={addListener}
        okText="保存并启用"
        cancelText="取消"
      >
        <div style={{ display: 'grid', gap: 12, marginTop: 12 }}>
          <div>
            <div style={{ marginBottom: 4, fontSize: 13, color: 'var(--muted)' }}>监听标识</div>
            <Input value={lTag} onChange={(e) => setLTag(e.target.value)} />
          </div>
          <div>
            <div style={{ marginBottom: 4, fontSize: 13, color: 'var(--muted)' }}>传输协议</div>
            <Select
              value={lProto}
              onChange={setLProto}
              style={{ width: '100%' }}
              options={['udp', 'tcp', 'dot', 'doh', 'doq'].map((v) => ({
                value: v,
                label: v.toUpperCase(),
              }))}
            />
          </div>
          <div>
            <div style={{ marginBottom: 4, fontSize: 13, color: 'var(--muted)' }}>绑定地址（IPv4 或 [IPv6]:端口）</div>
            <Input value={lAddr} onChange={(e) => setLAddr(e.target.value)} placeholder="0.0.0.0:53 或 [::]:53" />
          </div>
          {(lProto === 'dot' || lProto === 'doq') && (
            <>
              <div>
                <div style={{ marginBottom: 4, fontSize: 13, color: 'var(--muted)' }}>TLS 证书路径 (PEM)</div>
                <Input value={lCert} onChange={(e) => setLCert(e.target.value)} placeholder="/etc/rigel/cert.pem" />
              </div>
              <div>
                <div style={{ marginBottom: 4, fontSize: 13, color: 'var(--muted)' }}>TLS 私钥路径 (PEM)</div>
                <Input value={lKey} onChange={(e) => setLKey(e.target.value)} placeholder="/etc/rigel/key.pem" />
              </div>
            </>
          )}
          {lProto === 'doh' && (
            <div>
              <div style={{ marginBottom: 4, fontSize: 13, color: 'var(--muted)' }}>DoH 路径</div>
              <Input value={lPath} onChange={(e) => setLPath(e.target.value)} placeholder="/dns-query" />
            </div>
          )}
          <div>
            <div style={{ marginBottom: 4, fontSize: 13, color: 'var(--muted)' }}>入口规则链</div>
            <Select
              value={lEntry}
              onChange={setLEntry}
              style={{ width: '100%' }}
              options={actions.map((a) => ({ value: a.tag, label: a.tag }))}
            />
          </div>
        </div>
      </Modal>
    </div>
  );
}
