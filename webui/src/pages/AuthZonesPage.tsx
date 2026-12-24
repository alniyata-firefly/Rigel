import { useCallback, useEffect, useState } from 'react';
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
  Download,
  Globe2,
  History,
  KeyRound,
  Plus,
  RefreshCw,
  Send,
  Trash2,
  Upload,
} from 'lucide-react';
import { api } from '../lib/api';
import type {
  AuthRrRow,
  AuthTsigKeyRow,
  AuthZoneBundle,
  AuthZoneRevisionRow,
  AuthZoneRow,
} from '../lib/api';
import { formatUnix } from '../lib/units';

interface Props {
  onRefresh: () => Promise<void>;
}

const AUTH_RR_TYPES = [
  'A',
  'AAAA',
  'CNAME',
  'ALIAS',
  'NS',
  'MX',
  'TXT',
  'SRV',
  'PTR',
  'CAA',
  'HTTPS',
  'SVCB',
];

const REVISION_SOURCE_LABELS: Record<string, string> = {
  api: '控制台编辑',
  import: 'BIND 导入',
  update: 'RFC 2136 动态更新',
  axfr: 'AXFR 区域同步',
  rollback: '版本回滚',
};

const TSIG_SCOPE_LABELS: Record<string, string> = {
  both: '区域传送与动态更新',
  transfer: '仅区域传送',
  update: '仅动态更新',
};

function generateBase64Secret(bytes = 32): string {
  const arr = new Uint8Array(bytes);
  crypto.getRandomValues(arr);
  let bin = '';
  for (let i = 0; i < arr.length; i++) bin += String.fromCharCode(arr[i]);
  return btoa(bin);
}

export default function AuthZonesPage({ onRefresh }: Props) {
  const [tab, setTab] = useState<'zones' | 'tsig'>('zones');
  const [loading, setLoading] = useState(false);
  const [storageReady, setStorageReady] = useState(true);
  const [bundles, setBundles] = useState<AuthZoneBundle[]>([]);
  const [tsigKeys, setTsigKeys] = useState<AuthTsigKeyRow[]>([]);

  const [zoneModal, setZoneModal] = useState<{ open: boolean; editing: AuthZoneRow | null }>({
    open: false,
    editing: null,
  });
  const [recordsDrawer, setRecordsDrawer] = useState<{
    open: boolean;
    zone: AuthZoneRow | null;
    records: AuthRrRow[];
    filter: string;
    saving: boolean;
  }>({ open: false, zone: null, records: [], filter: '', saving: false });

  const [importModal, setImportModal] = useState<{
    open: boolean;
    zoneId: string;
    origin: string;
    text: string;
    submitting: boolean;
  }>({ open: false, zoneId: '', origin: '', text: '', submitting: false });

  const [exportModal, setExportModal] = useState<{
    open: boolean;
    origin: string;
    text: string;
  }>({ open: false, origin: '', text: '' });

  const [revModal, setRevModal] = useState<{
    open: boolean;
    zoneId: string;
    origin: string;
    items: AuthZoneRevisionRow[];
  }>({ open: false, zoneId: '', origin: '', items: [] });

  const [tsigModal, setTsigModal] = useState<{ open: boolean; editing: AuthTsigKeyRow | null }>({
    open: false,
    editing: null,
  });

  const loadAll = useCallback(async () => {
    setLoading(true);
    try {
      const [zRes, kRes] = await Promise.all([api.listAuthZones(), api.listTsigKeys()]);
      setStorageReady(zRes.storage_ready);
      setBundles(zRes.items);
      setTsigKeys(kRes.items);
    } catch (err) {
      message.error(err instanceof Error ? err.message : '加载权威区域失败');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadAll();
  }, [loadAll]);

  const openNewZone = () =>
    setZoneModal({
      open: true,
      editing: {
        id: `zone_${Date.now().toString(36)}`,
        origin: '',
        kind: 'primary',
        soa_mname: '',
        soa_rname: '',
        serial: 0,
        serial_policy: 'yyyymmddnn',
        refresh: 3600,
        retry: 600,
        expire: 604800,
        minimum: 300,
        primary_addrs: [],
        allow_transfer: [],
        also_notify: [],
        allow_update: [],
        tsig_key_name: null,
        enabled: true,
      },
    });

  const saveZone = async () => {
    const ed = zoneModal.editing;
    if (!ed || !ed.origin.trim()) {
      message.error('请填写权威区域主域名');
      return;
    }
    const origin = ed.origin.trim().replace(/\.$/, '').toLowerCase();
    const payload: AuthZoneRow = {
      ...ed,
      origin,
      soa_mname: ed.soa_mname.trim() || `ns1.${origin}`,
      soa_rname: ed.soa_rname.trim() || `hostmaster.${origin}`,
    };
    try {
      await api.upsertAuthZone(payload);
      message.success('权威区域已保存');
      setZoneModal({ open: false, editing: null });
      await loadAll();
      await onRefresh();
    } catch (err) {
      message.error(err instanceof Error ? err.message : '保存权威区域失败');
    }
  };

  const openRecords = (b: AuthZoneBundle) => {
    setRecordsDrawer({
      open: true,
      zone: b.zone,
      records: (b.records ?? []).map((r) => ({ ...r })),
      filter: '',
      saving: false,
    });
  };

  const saveRecords = async () => {
    if (!recordsDrawer.zone) return;
    setRecordsDrawer((s) => ({ ...s, saving: true }));
    try {
      const res = await api.replaceAuthRecords(recordsDrawer.zone.id, recordsDrawer.records);
      message.success(`已保存 ${res.count} 条记录，新序列号 ${res.serial}`);
      await loadAll();
      await onRefresh();
      setRecordsDrawer((s) => ({ ...s, open: false, saving: false }));
    } catch (err) {
      message.error(err instanceof Error ? err.message : '校验或保存记录失败');
      setRecordsDrawer((s) => ({ ...s, saving: false }));
    }
  };

  const openExport = async (zone: AuthZoneRow) => {
    try {
      const text = await api.exportAuthZone(zone.id);
      setExportModal({ open: true, origin: zone.origin, text });
    } catch (err) {
      message.error(err instanceof Error ? err.message : '导出 Zone 文件失败');
    }
  };

  const openRevisions = async (zone: AuthZoneRow) => {
    try {
      const res = await api.listAuthRevisions(zone.id, 50);
      setRevModal({ open: true, zoneId: zone.id, origin: zone.origin, items: res.items });
    } catch (err) {
      message.error(err instanceof Error ? err.message : '加载版本历史失败');
    }
  };

  const saveTsig = async () => {
    const ed = tsigModal.editing;
    if (!ed || !ed.name.trim() || !ed.secret_b64.trim()) {
      message.error('请填写密钥名称与 Base64 密钥');
      return;
    }
    try {
      await api.upsertTsigKey(ed);
      message.success('TSIG 密钥已保存');
      setTsigModal({ open: false, editing: null });
      await loadAll();
      await onRefresh();
    } catch (err) {
      message.error(err instanceof Error ? err.message : '保存 TSIG 密钥失败');
    }
  };

  const filteredRecords = recordsDrawer.records.filter((r) => {
    const kw = recordsDrawer.filter.trim().toLowerCase();
    if (!kw) return true;
    return (
      r.name.toLowerCase().includes(kw) ||
      r.rtype.toLowerCase().includes(kw) ||
      r.rdata.toLowerCase().includes(kw) ||
      r.view.toLowerCase().includes(kw)
    );
  });

  return (
    <div className="section-card">
      {!storageReady && (
        <div
          style={{
            marginBottom: 14,
            padding: '10px 14px',
            borderRadius: 10,
            border: '1px solid rgba(220, 78, 88, 0.35)',
            background: 'var(--danger-soft)',
            fontSize: 13,
          }}
        >
          当前未启用本地 SQLite 状态库，请在「系统日志」中配置本地存储路径后再管理权威区域。
        </div>
      )}

      <Tabs
        activeKey={tab}
        onChange={(k) => setTab(k as 'zones' | 'tsig')}
        items={[
          {
            key: 'zones',
            label: (
              <Space size={6}>
                <Globe2 size={14} strokeWidth={1.75} />
                <span>权威区域 ({bundles.length})</span>
              </Space>
            ),
            children: (
              <>
                <div className="section-header">
                  <div className="section-title">权威域名区域列表</div>
                  <Space size={8}>
                    <Button
                      className="rigel-btn"
                      icon={<RefreshCw size={14} strokeWidth={1.75} />}
                      loading={loading}
                      onClick={loadAll}
                    >
                      刷新
                    </Button>
                    <Button
                      className="rigel-btn rigel-btn-primary"
                      icon={<Plus size={14} strokeWidth={1.75} />}
                      disabled={!storageReady}
                      onClick={openNewZone}
                    >
                      新增区域
                    </Button>
                  </Space>
                </div>

                <Table
                  size="small"
                  rowKey={(b) => b.zone.id}
                  loading={loading}
                  pagination={false}
                  dataSource={bundles}
                  columns={[
                    {
                      title: '启用',
                      width: 68,
                      render: (_, b) => (
                        <Switch
                          size="small"
                          checked={b.zone.enabled}
                          onChange={async (v) => {
                            await api.upsertAuthZone({ ...b.zone, enabled: v });
                            await loadAll();
                            await onRefresh();
                          }}
                        />
                      ),
                    },
                    {
                      title: '主域名',
                      render: (_, b) => (
                        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                          <span className="mono" style={{ fontWeight: 600 }}>
                            {b.zone.origin}
                          </span>
                          <Tag color={b.zone.kind === 'primary' ? 'blue' : 'purple'}>
                            {b.zone.kind === 'primary' ? '主区域' : '辅区域'}
                          </Tag>
                        </div>
                      ),
                    },
                    {
                      title: 'SOA 序列号',
                      width: 140,
                      render: (_, b) => <span className="mono">{b.zone.serial}</span>,
                    },
                    {
                      title: '记录数',
                      width: 90,
                      render: (_, b) => <span className="numeric">{(b.records ?? []).length}</span>,
                    },
                    {
                      title: '同步与鉴权',
                      render: (_, b) => (
                        <Space size={4} wrap>
                          {b.zone.tsig_key_name && <Tag color="geekblue">TSIG: {b.zone.tsig_key_name}</Tag>}
                          {b.zone.kind === 'primary' && (b.zone.also_notify ?? []).length > 0 && (
                            <Tag>NOTIFY {(b.zone.also_notify ?? []).length} 目标</Tag>
                          )}
                          {b.zone.kind === 'primary' && (b.zone.allow_update ?? []).length > 0 && (
                            <Tag color="green">动态更新</Tag>
                          )}
                          {b.zone.kind === 'secondary' && (b.zone.primary_addrs ?? []).length > 0 && (
                            <Tag>主节点 {(b.zone.primary_addrs ?? [])[0]}</Tag>
                          )}
                        </Space>
                      ),
                    },
                    {
                      title: '操作',
                      width: 380,
                      render: (_, b) => (
                        <Space size={4} wrap>
                          <Button
                            size="small"
                            className="rigel-btn"
                            onClick={() => openRecords(b)}
                          >
                            解析记录
                          </Button>
                          <Button
                            size="small"
                            className="rigel-btn"
                            onClick={() =>
                              setZoneModal({ open: true, editing: structuredClone(b.zone) })
                            }
                          >
                            区域设置
                          </Button>
                          {b.zone.kind === 'primary' ? (
                            <>
                              <Button
                                size="small"
                                className="rigel-btn"
                                icon={<Upload size={12} strokeWidth={1.75} />}
                                onClick={() =>
                                  setImportModal({
                                    open: true,
                                    zoneId: b.zone.id,
                                    origin: b.zone.origin,
                                    text: '',
                                    submitting: false,
                                  })
                                }
                              >
                                导入
                              </Button>
                              {b.zone.also_notify.length > 0 && (
                                <Button
                                  size="small"
                                  className="rigel-btn"
                                  icon={<Send size={12} strokeWidth={1.75} />}
                                  onClick={async () => {
                                    try {
                                      const res = await api.notifyAuthZone(b.zone.id);
                                      message.success(`已向 ${res.notified} 个辅节点发送 NOTIFY`);
                                    } catch (err) {
                                      message.error(err instanceof Error ? err.message : 'NOTIFY 失败');
                                    }
                                  }}
                                >
                                  通知
                                </Button>
                              )}
                            </>
                          ) : (
                            <Button
                              size="small"
                              className="rigel-btn"
                              icon={<RefreshCw size={12} strokeWidth={1.75} />}
                              onClick={async () => {
                                try {
                                  const res = await api.refreshAuthZone(b.zone.id);
                                  message.success(`AXFR 同步完成，序列号 ${res.serial}（${res.records} 条）`);
                                  await loadAll();
                                } catch (err) {
                                  message.error(err instanceof Error ? err.message : 'AXFR 拉取失败');
                                }
                              }}
                            >
                              立即同步
                            </Button>
                          )}
                          <Button
                            size="small"
                            className="rigel-btn"
                            icon={<Download size={12} strokeWidth={1.75} />}
                            onClick={() => openExport(b.zone)}
                          >
                            导出
                          </Button>
                          <Button
                            size="small"
                            className="rigel-btn"
                            icon={<History size={12} strokeWidth={1.75} />}
                            onClick={() => openRevisions(b.zone)}
                          >
                            版本
                          </Button>
                          <Button
                            size="small"
                            className="rigel-btn rigel-btn-danger"
                            onClick={() =>
                              Modal.confirm({
                                title: `删除权威区域「${b.zone.origin}」`,
                                content: '将同步删除该区域的全部记录与历史版本，且不可恢复。',
                                okText: '确认删除',
                                okButtonProps: { danger: true },
                                onOk: async () => {
                                  await api.deleteAuthZone(b.zone.id);
                                  message.success('权威区域已删除');
                                  await loadAll();
                                  await onRefresh();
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
            key: 'tsig',
            label: (
              <Space size={6}>
                <KeyRound size={14} strokeWidth={1.75} />
                <span>TSIG 密钥 ({tsigKeys.length})</span>
              </Space>
            ),
            children: (
              <>
                <div className="section-header">
                  <div className="section-title">RFC 8945 TSIG 认证密钥</div>
                  <Button
                    className="rigel-btn rigel-btn-primary"
                    icon={<Plus size={14} strokeWidth={1.75} />}
                    disabled={!storageReady}
                    onClick={() =>
                      setTsigModal({
                        open: true,
                        editing: {
                          name: '',
                          algorithm: 'hmac-sha256',
                          secret_b64: generateBase64Secret(32),
                          scope: 'both',
                        },
                      })
                    }
                  >
                    新增 TSIG 密钥
                  </Button>
                </div>
                <Table
                  size="small"
                  rowKey="name"
                  pagination={false}
                  dataSource={tsigKeys}
                  columns={[
                    {
                      title: '密钥名称',
                      dataIndex: 'name',
                      render: (v: string) => <span className="mono" style={{ fontWeight: 600 }}>{v}</span>,
                    },
                    {
                      title: '签名算法',
                      dataIndex: 'algorithm',
                      width: 140,
                      render: (v: string) => <Tag>{v}</Tag>,
                    },
                    {
                      title: '授权范围',
                      dataIndex: 'scope',
                      width: 220,
                      render: (v: string) => TSIG_SCOPE_LABELS[v] ?? v,
                    },
                    {
                      title: '密钥内容',
                      dataIndex: 'secret_b64',
                      render: (v: string) => (
                        <span className="mono" style={{ fontSize: 12, color: 'var(--muted)' }}>
                          {v.slice(0, 12)}...{v.slice(-6)}
                        </span>
                      ),
                    },
                    {
                      title: '操作',
                      width: 150,
                      render: (_, k) => (
                        <Space size={6}>
                          <Button
                            size="small"
                            className="rigel-btn"
                            onClick={() => setTsigModal({ open: true, editing: { ...k } })}
                          >
                            编辑
                          </Button>
                          <Button
                            size="small"
                            className="rigel-btn rigel-btn-danger"
                            onClick={() =>
                              Modal.confirm({
                                title: `删除 TSIG 密钥「${k.name}」`,
                                okText: '确认删除',
                                okButtonProps: { danger: true },
                                onOk: async () => {
                                  await api.deleteTsigKey(k.name);
                                  message.success('TSIG 密钥已删除');
                                  await loadAll();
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
        ]}
      />

      {/* Zone Settings Modal */}
      <Modal
        title="配置权威区域"
        width={680}
        open={zoneModal.open}
        onCancel={() => setZoneModal({ open: false, editing: null })}
        onOk={saveZone}
        okText="保存区域"
      >
        {zoneModal.editing && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            <Space wrap>
              <Input
                style={{ width: 280 }}
                addonBefore="主域名"
                placeholder="example.internal"
                value={zoneModal.editing.origin}
                onChange={(e) =>
                  setZoneModal({
                    open: true,
                    editing: { ...zoneModal.editing!, origin: e.target.value },
                  })
                }
              />
              <Select
                style={{ width: 170 }}
                value={zoneModal.editing.kind}
                onChange={(v) =>
                  setZoneModal({ open: true, editing: { ...zoneModal.editing!, kind: v } })
                }
                options={[
                  { value: 'primary', label: '主区域' },
                  { value: 'secondary', label: '辅区域' },
                ]}
              />
              <Select
                style={{ width: 170 }}
                value={zoneModal.editing.serial_policy}
                onChange={(v) =>
                  setZoneModal({
                    open: true,
                    editing: { ...zoneModal.editing!, serial_policy: v },
                  })
                }
                options={[
                  { value: 'yyyymmddnn', label: '日期序列' },
                  { value: 'unix', label: 'Unix 时间戳' },
                  { value: 'increment', label: '自增序列' },
                ]}
              />
            </Space>

            <Space wrap>
              <Input
                style={{ width: 300 }}
                addonBefore="SOA 主 NS"
                placeholder="ns1.example.internal"
                value={zoneModal.editing.soa_mname}
                onChange={(e) =>
                  setZoneModal({
                    open: true,
                    editing: { ...zoneModal.editing!, soa_mname: e.target.value },
                  })
                }
              />
              <Input
                style={{ width: 310 }}
                addonBefore="SOA 管理员"
                placeholder="hostmaster.example.internal"
                value={zoneModal.editing.soa_rname}
                onChange={(e) =>
                  setZoneModal({
                    open: true,
                    editing: { ...zoneModal.editing!, soa_rname: e.target.value },
                  })
                }
              />
            </Space>

            <Space wrap>
              <InputNumber
                addonBefore="刷新"
                addonAfter="秒"
                min={30}
                value={zoneModal.editing.refresh}
                onChange={(v) =>
                  setZoneModal({ open: true, editing: { ...zoneModal.editing!, refresh: v ?? 3600 } })
                }
              />
              <InputNumber
                addonBefore="重试"
                addonAfter="秒"
                min={30}
                value={zoneModal.editing.retry}
                onChange={(v) =>
                  setZoneModal({ open: true, editing: { ...zoneModal.editing!, retry: v ?? 600 } })
                }
              />
              <InputNumber
                addonBefore="过期"
                addonAfter="秒"
                min={60}
                value={zoneModal.editing.expire}
                onChange={(v) =>
                  setZoneModal({
                    open: true,
                    editing: { ...zoneModal.editing!, expire: v ?? 604800 },
                  })
                }
              />
              <InputNumber
                addonBefore="负缓存"
                addonAfter="秒"
                min={5}
                value={zoneModal.editing.minimum}
                onChange={(v) =>
                  setZoneModal({ open: true, editing: { ...zoneModal.editing!, minimum: v ?? 300 } })
                }
              />
            </Space>

            <div>
              <div style={{ fontSize: 12, color: 'var(--muted)', marginBottom: 4 }}>绑定 TSIG 密钥</div>
              <Select
                allowClear
                style={{ width: '100%' }}
                placeholder="不绑定 TSIG 密钥"
                value={zoneModal.editing.tsig_key_name ?? undefined}
                onChange={(v) =>
                  setZoneModal({
                    open: true,
                    editing: { ...zoneModal.editing!, tsig_key_name: v ?? null },
                  })
                }
                options={tsigKeys.map((k) => ({
                  value: k.name,
                  label: `${k.name} (${k.algorithm})`,
                }))}
              />
            </div>

            {zoneModal.editing.kind === 'primary' ? (
              <>
                <div>
                  <div style={{ fontSize: 12, color: 'var(--muted)', marginBottom: 4 }}>
                    允许区域传送网段
                  </div>
                  <Select
                    mode="tags"
                    style={{ width: '100%' }}
                    tokenSeparators={[',', ' ', '\n']}
                    placeholder="192.0.2.0/24"
                    value={zoneModal.editing.allow_transfer ?? []}
                    onChange={(list) =>
                      setZoneModal({
                        open: true,
                        editing: {
                          ...zoneModal.editing!,
                          allow_transfer: list.map((x) => x.trim()).filter(Boolean),
                        },
                      })
                    }
                  />
                </div>
                <div>
                  <div style={{ fontSize: 12, color: 'var(--muted)', marginBottom: 4 }}>
                    主动通知目标
                  </div>
                  <Select
                    mode="tags"
                    style={{ width: '100%' }}
                    tokenSeparators={[',', ' ', '\n']}
                    placeholder="198.51.100.5:53"
                    value={zoneModal.editing.also_notify ?? []}
                    onChange={(list) =>
                      setZoneModal({
                        open: true,
                        editing: {
                          ...zoneModal.editing!,
                          also_notify: list.map((x) => x.trim()).filter(Boolean),
                        },
                      })
                    }
                  />
                </div>
                <div>
                  <div style={{ fontSize: 12, color: 'var(--muted)', marginBottom: 4 }}>
                    允许动态更新网段
                  </div>
                  <Select
                    mode="tags"
                    style={{ width: '100%' }}
                    tokenSeparators={[',', ' ', '\n']}
                    placeholder="127.0.0.1/32"
                    value={zoneModal.editing.allow_update ?? []}
                    onChange={(list) =>
                      setZoneModal({
                        open: true,
                        editing: {
                          ...zoneModal.editing!,
                          allow_update: list.map((x) => x.trim()).filter(Boolean),
                        },
                      })
                    }
                  />
                </div>
              </>
            ) : (
              <div>
                <div style={{ fontSize: 12, color: 'var(--muted)', marginBottom: 4 }}>
                  主区域服务器地址
                </div>
                <Select
                  mode="tags"
                  style={{ width: '100%' }}
                  tokenSeparators={[',', ' ', '\n']}
                  placeholder="192.0.2.2:53"
                  value={zoneModal.editing.primary_addrs ?? []}
                  onChange={(list) =>
                    setZoneModal({
                      open: true,
                      editing: {
                        ...zoneModal.editing!,
                        primary_addrs: list.map((x) => x.trim()).filter(Boolean),
                      },
                    })
                  }
                />
              </div>
            )}
          </div>
        )}
      </Modal>

      {/* Records Drawer */}
      <Drawer
        title={recordsDrawer.zone ? `解析记录 — ${recordsDrawer.zone.origin}` : '解析记录'}
        width={960}
        open={recordsDrawer.open}
        onClose={() => setRecordsDrawer((s) => ({ ...s, open: false }))}
        extra={
          recordsDrawer.zone?.kind === 'primary' && (
            <Space>
              <Button
                className="rigel-btn"
                icon={<Plus size={14} strokeWidth={1.75} />}
                onClick={() =>
                  setRecordsDrawer((s) => ({
                    ...s,
                    records: [
                      ...s.records,
                      {
                        zone_id: s.zone!.id,
                        name: '@',
                        rtype: 'A',
                        ttl: s.zone!.minimum || 300,
                        rdata: '',
                        view: 'default',
                        weight: 1,
                        enabled: true,
                        comment: '',
                      },
                    ],
                  }))
                }
              >
                新增记录
              </Button>
              <Button
                className="rigel-btn rigel-btn-primary"
                loading={recordsDrawer.saving}
                onClick={saveRecords}
              >
                校验并保存
              </Button>
            </Space>
          )
        }
      >
        <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
          <Input
            allowClear
            placeholder="按主机名、类型、记录值或视图筛选..."
            value={recordsDrawer.filter}
            onChange={(e) => setRecordsDrawer((s) => ({ ...s, filter: e.target.value }))}
          />
          <Table
            size="small"
            pagination={{ pageSize: 50 }}
            rowKey={(_, i) => String(i)}
            dataSource={filteredRecords}
            columns={[
              {
                title: '启用',
                width: 60,
                render: (_, r) => {
                  const realIdx = recordsDrawer.records.indexOf(r);
                  return (
                    <Switch
                      size="small"
                      disabled={recordsDrawer.zone?.kind !== 'primary'}
                      checked={r.enabled}
                      onChange={(v) =>
                        setRecordsDrawer((s) => {
                          const next = [...s.records];
                          next[realIdx] = { ...r, enabled: v };
                          return { ...s, records: next };
                        })
                      }
                    />
                  );
                },
              },
              {
                title: '主机名',
                width: 190,
                render: (_, r) => {
                  const realIdx = recordsDrawer.records.indexOf(r);
                  return (
                    <Input
                      size="small"
                      className="mono"
                      disabled={recordsDrawer.zone?.kind !== 'primary'}
                      value={r.name}
                      onChange={(e) =>
                        setRecordsDrawer((s) => {
                          const next = [...s.records];
                          next[realIdx] = { ...r, name: e.target.value };
                          return { ...s, records: next };
                        })
                      }
                    />
                  );
                },
              },
              {
                title: '类型',
                width: 105,
                render: (_, r) => {
                  const realIdx = recordsDrawer.records.indexOf(r);
                  return (
                    <Select
                      size="small"
                      style={{ width: '100%' }}
                      disabled={recordsDrawer.zone?.kind !== 'primary'}
                      value={r.rtype}
                      onChange={(v) =>
                        setRecordsDrawer((s) => {
                          const next = [...s.records];
                          next[realIdx] = { ...r, rtype: v };
                          return { ...s, records: next };
                        })
                      }
                      options={AUTH_RR_TYPES.map((t) => ({ value: t, label: t }))}
                    />
                  );
                },
              },
              {
                title: 'TTL',
                width: 85,
                render: (_, r) => {
                  const realIdx = recordsDrawer.records.indexOf(r);
                  return (
                    <InputNumber
                      size="small"
                      min={1}
                      style={{ width: '100%' }}
                      disabled={recordsDrawer.zone?.kind !== 'primary'}
                      value={r.ttl}
                      onChange={(v) =>
                        setRecordsDrawer((s) => {
                          const next = [...s.records];
                          next[realIdx] = { ...r, ttl: v ?? 300 };
                          return { ...s, records: next };
                        })
                      }
                    />
                  );
                },
              },
              {
                title: '记录值',
                render: (_, r) => {
                  const realIdx = recordsDrawer.records.indexOf(r);
                  return (
                    <Input
                      size="small"
                      className="mono"
                      disabled={recordsDrawer.zone?.kind !== 'primary'}
                      value={r.rdata}
                      onChange={(e) =>
                        setRecordsDrawer((s) => {
                          const next = [...s.records];
                          next[realIdx] = { ...r, rdata: e.target.value };
                          return { ...s, records: next };
                        })
                      }
                    />
                  );
                },
              },
              {
                title: '视图',
                width: 105,
                render: (_, r) => {
                  const realIdx = recordsDrawer.records.indexOf(r);
                  return (
                    <Input
                      size="small"
                      disabled={recordsDrawer.zone?.kind !== 'primary'}
                      value={r.view || 'default'}
                      onChange={(e) =>
                        setRecordsDrawer((s) => {
                          const next = [...s.records];
                          next[realIdx] = { ...r, view: e.target.value || 'default' };
                          return { ...s, records: next };
                        })
                      }
                    />
                  );
                },
              },
              {
                title: '',
                width: 44,
                render: (_, r) => {
                  if (recordsDrawer.zone?.kind !== 'primary') return null;
                  const realIdx = recordsDrawer.records.indexOf(r);
                  return (
                    <Button
                      size="small"
                      type="text"
                      danger
                      icon={<Trash2 size={13} strokeWidth={1.75} />}
                      onClick={() =>
                        setRecordsDrawer((s) => ({
                          ...s,
                          records: s.records.filter((_, i) => i !== realIdx),
                        }))
                      }
                    />
                  );
                },
              },
            ]}
          />
        </div>
      </Drawer>

      {/* BIND Zone Import Modal */}
      <Modal
        title={`导入 BIND Zone 文件 — ${importModal.origin}`}
        width={680}
        open={importModal.open}
        confirmLoading={importModal.submitting}
        onCancel={() => setImportModal((s) => ({ ...s, open: false }))}
        okText="导入并覆盖记录"
        onOk={async () => {
          if (!importModal.text.trim()) {
            message.error('请粘贴 BIND Zone 文本内容');
            return;
          }
          setImportModal((s) => ({ ...s, submitting: true }));
          try {
            const res = await api.importAuthZone(importModal.zoneId, importModal.text);
            message.success(`成功导入 ${res.imported} 条记录，新序列号 ${res.serial}`);
            setImportModal({ open: false, zoneId: '', origin: '', text: '', submitting: false });
            await loadAll();
            await onRefresh();
          } catch (err) {
            message.error(err instanceof Error ? err.message : '导入失败');
            setImportModal((s) => ({ ...s, submitting: false }));
          }
        }}
      >
        <Input.TextArea
          rows={14}
          className="mono"
          placeholder="$TTL 300&#10;@ IN NS ns1&#10;www IN A 192.0.2.10"
          value={importModal.text}
          onChange={(e) => setImportModal((s) => ({ ...s, text: e.target.value }))}
        />
      </Modal>

      {/* BIND Zone Export Modal */}
      <Modal
        title={`导出 BIND Zone 文件 — ${exportModal.origin}`}
        width={680}
        open={exportModal.open}
        onCancel={() => setExportModal({ open: false, origin: '', text: '' })}
        footer={[
          <Button
            key="copy"
            className="rigel-btn"
            onClick={() => {
              navigator.clipboard?.writeText(exportModal.text);
              message.success('已复制到剪贴板');
            }}
          >
            复制文本
          </Button>,
          <Button
            key="close"
            className="rigel-btn rigel-btn-primary"
            onClick={() => setExportModal({ open: false, origin: '', text: '' })}
          >
            关闭
          </Button>,
        ]}
      >
        <Input.TextArea rows={16} readOnly className="mono" value={exportModal.text} />
      </Modal>

      {/* Revision History & Rollback Modal */}
      <Modal
        title={`版本历史与回滚 — ${revModal.origin}`}
        width={700}
        open={revModal.open}
        onCancel={() => setRevModal({ open: false, zoneId: '', origin: '', items: [] })}
        footer={null}
      >
        <Table
          size="small"
          rowKey="id"
          pagination={false}
          dataSource={revModal.items}
          columns={[
            {
              title: '序列号',
              dataIndex: 'serial',
              render: (v: number) => <span className="mono">{v}</span>,
            },
            {
              title: '变更来源',
              dataIndex: 'source',
              render: (v: string) => <Tag>{REVISION_SOURCE_LABELS[v] ?? v}</Tag>,
            },
            { title: '操作者', dataIndex: 'actor', width: 140 },
            {
              title: '变更时间',
              dataIndex: 'created_at_ms',
              width: 170,
              render: (v: number) => (
                <span className="numeric">{formatUnix(Math.floor(v / 1000))}</span>
              ),
            },
            {
              title: '操作',
              width: 90,
              render: (_, rev) => (
                <Button
                  size="small"
                  className="rigel-btn"
                  onClick={() =>
                    Modal.confirm({
                      title: `回滚到序列号 ${rev.serial}`,
                      content: '回滚将恢复该版本快照并自动递增生成新序列号。',
                      okText: '确认回滚',
                      onOk: async () => {
                        const res = await api.rollbackAuthZone(revModal.zoneId, rev.serial);
                        message.success(`已回滚至 ${rev.serial}，当前新序列号 ${res.serial}`);
                        await loadAll();
                        await onRefresh();
                        setRevModal({ open: false, zoneId: '', origin: '', items: [] });
                      },
                    })
                  }
                >
                  回滚
                </Button>
              ),
            },
          ]}
        />
      </Modal>

      {/* TSIG Key Modal */}
      <Modal
        title="配置 TSIG 密钥"
        width={560}
        open={tsigModal.open}
        onCancel={() => setTsigModal({ open: false, editing: null })}
        onOk={saveTsig}
        okText="保存密钥"
      >
        {tsigModal.editing && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            <Input
              addonBefore="密钥名称"
              placeholder="site-sync.tsig"
              value={tsigModal.editing.name}
              onChange={(e) =>
                setTsigModal({ open: true, editing: { ...tsigModal.editing!, name: e.target.value } })
              }
            />
            <Space style={{ width: '100%' }}>
              <Select
                style={{ width: 180 }}
                value={tsigModal.editing.algorithm}
                onChange={(v) =>
                  setTsigModal({
                    open: true,
                    editing: { ...tsigModal.editing!, algorithm: v },
                  })
                }
                options={[
                  { value: 'hmac-sha256', label: 'HMAC-SHA256' },
                  { value: 'hmac-sha512', label: 'HMAC-SHA512' },
                ]}
              />
              <Select
                style={{ width: 280 }}
                value={tsigModal.editing.scope}
                onChange={(v) =>
                  setTsigModal({ open: true, editing: { ...tsigModal.editing!, scope: v } })
                }
                options={Object.entries(TSIG_SCOPE_LABELS).map(([value, label]) => ({
                  value,
                  label,
                }))}
              />
            </Space>
            <Space.Compact style={{ width: '100%' }}>
              <Input
                className="mono"
                addonBefore="密钥 (Base64)"
                value={tsigModal.editing.secret_b64}
                onChange={(e) =>
                  setTsigModal({
                    open: true,
                    editing: { ...tsigModal.editing!, secret_b64: e.target.value },
                  })
                }
              />
              <Button
                className="rigel-btn"
                onClick={() =>
                  setTsigModal({
                    open: true,
                    editing: { ...tsigModal.editing!, secret_b64: generateBase64Secret(32) },
                  })
                }
              >
                随机生成
              </Button>
            </Space.Compact>
          </div>
        )}
      </Modal>
    </div>
  );
}
