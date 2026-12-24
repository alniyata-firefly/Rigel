import { useCallback, useEffect, useState } from 'react';
import { Button, Input, Modal, Space, Table, Tag, message } from 'antd';
import { Plus, RefreshCw } from 'lucide-react';
import { api } from '../lib/api';
import type { DeviceProfile, OverviewResponse, RigelConfig } from '../lib/api';
import { formatUnix } from '../lib/units';

interface Props {
  config: RigelConfig | null;
  overview: OverviewResponse | null;
  onSaveConfig: (next: RigelConfig, reload?: boolean) => Promise<boolean>;
}

const DEVICE_SOURCE_LABELS: Record<string, string> = {
  static: '静态命名',
  hosts: 'Hosts 文件',
  dhcp: 'DHCP 租约',
  arp: 'ARP/NDP',
  mdns: 'mDNS',
  llmnr: 'LLMNR',
  ptr: 'PTR 反查',
  query: '访问登记',
};

export default function ClientsPage({ config, onSaveConfig }: Props) {
  const [clients, setClients] = useState<DeviceProfile[]>([]);
  const [loading, setLoading] = useState(false);
  const [filter, setFilter] = useState('');
  const [modal, setModal] = useState<{
    open: boolean;
    ip: string;
    hostname: string;
    origIp: string | null;
  }>({ open: false, ip: '', hostname: '', origIp: null });

  const loadClients = useCallback(async () => {
    if (!config) return;
    setLoading(true);
    try {
      const merged = new Map<string, DeviceProfile>();
      for (const ld of config.resources.local_dns) {
        try {
          const res = await api.getLocalDevices(ld.id);
          for (const item of res.items ?? []) {
            merged.set(item.ip, item);
          }
        } catch {
          /* ignore */
        }
      }
      setClients(Array.from(merged.values()).sort((a, b) => a.hostname.localeCompare(b.hostname)));
    } finally {
      setLoading(false);
    }
  }, [config]);

  useEffect(() => {
    loadClients();
  }, [loadClients]);

  if (!config) return <div className="section-card">加载客户端列表中...</div>;

  const filtered = clients.filter((c) => {
    const kw = filter.trim().toLowerCase();
    if (!kw) return true;
    return (
      c.hostname.toLowerCase().includes(kw) ||
      c.ip.toLowerCase().includes(kw) ||
      (c.mac ?? '').toLowerCase().includes(kw)
    );
  });

  const saveStaticClient = async () => {
    const ip = modal.ip.trim();
    const hostname = modal.hostname.trim();
    if (!ip || !hostname) {
      message.error('请填写 IP 地址与设备名称');
      return;
    }
    const next = structuredClone(config);
    if (next.resources.local_dns.length === 0) {
      next.resources.local_dns.push({
        id: 'lan_main',
        name: '设备发现',
        domain_suffix: 'lan',
        records: [],
        hosts_files: [],
        dhcp_leases_files: [],
        static_devices: {},
        enable_arp_ndp: true,
        enable_mdns: true,
        enable_llmnr: true,
        ttl: 60,
        block_private_ptr: true,
        block_unqualified: true,
      });
    }
    const target = next.resources.local_dns[0];
    target.static_devices = { ...(target.static_devices ?? {}) };
    if (modal.origIp && modal.origIp !== ip) {
      delete target.static_devices[modal.origIp];
    }
    target.static_devices[ip] = hostname;
    const ok = await onSaveConfig(next, true);
    if (ok) {
      setModal({ open: false, ip: '', hostname: '', origIp: null });
      await loadClients();
    }
  };

  const deleteStaticClient = (ip: string, hostname: string) => {
    Modal.confirm({
      title: `移除静态客户端命名「${hostname}」`,
      content: `移除 ${ip} 的静态命名后，将恢复按自动发现结果展示。`,
      okText: '确认移除',
      okButtonProps: { danger: true },
      onOk: async () => {
        const next = structuredClone(config);
        for (const ld of next.resources.local_dns) {
          if (ld.static_devices && ip in ld.static_devices) {
            const nextMap = { ...ld.static_devices };
            delete nextMap[ip];
            ld.static_devices = nextMap;
          }
        }
        const ok = await onSaveConfig(next, true);
        if (ok) await loadClients();
      },
    });
  };

  return (
    <div className="section-card">
      <div className="section-header">
        <div className="section-title">局域网客户端列表</div>
        <Space size={8} wrap>
          <Input
            allowClear
            size="small"
            style={{ width: 220 }}
            placeholder="按设备名、IP 或 MAC 筛选..."
            value={filter}
            onChange={(e) => setFilter(e.target.value)}
          />
          <Button
            className="rigel-btn"
            icon={<RefreshCw size={14} strokeWidth={1.75} />}
            loading={loading}
            onClick={loadClients}
          >
            刷新
          </Button>
          <Button
            className="rigel-btn rigel-btn-primary"
            icon={<Plus size={14} strokeWidth={1.75} />}
            onClick={() => setModal({ open: true, ip: '', hostname: '', origIp: null })}
          >
            新增静态命名
          </Button>
        </Space>
      </div>

      <Table
        size="small"
        rowKey="ip"
        loading={loading}
        pagination={{ pageSize: 20 }}
        dataSource={filtered}
        locale={{ emptyText: '暂未发现局域网客户端' }}
        columns={[
          {
            title: '设备名称',
            dataIndex: 'hostname',
            render: (v: string) => <span style={{ fontWeight: 600 }}>{v}</span>,
          },
          {
            title: 'IP 地址',
            dataIndex: 'ip',
            render: (v: string) => <span className="mono">{v}</span>,
          },
          {
            title: 'MAC 地址',
            dataIndex: 'mac',
            width: 165,
            render: (v: string | null) => (
              <span className="mono" style={{ color: 'var(--muted)' }}>
                {v || '—'}
              </span>
            ),
          },
          {
            title: '来源',
            dataIndex: 'source',
            width: 115,
            render: (v: string) => (
              <Tag
                color={
                  v === 'static'
                    ? 'blue'
                    : v === 'mdns' || v === 'ptr'
                      ? 'green'
                      : 'default'
                }
              >
                {DEVICE_SOURCE_LABELS[v] ?? v}
              </Tag>
            ),
          },
          {
            title: '最近活跃',
            width: 165,
            render: (_, c) => {
              const ts = c.last_seen_unix || c.updated_at_unix || 0;
              return (
                <span className="numeric" style={{ fontSize: 12, color: 'var(--muted)' }}>
                  {ts ? formatUnix(ts) : '—'}
                </span>
              );
            },
          },
          {
            title: '操作',
            width: 155,
            render: (_, c) => (
              <Space size={6}>
                <Button
                  size="small"
                  className="rigel-btn"
                  onClick={() =>
                    setModal({
                      open: true,
                      ip: c.ip,
                      hostname: c.hostname,
                      origIp: c.source === 'static' ? c.ip : null,
                    })
                  }
                >
                  命名
                </Button>
                {c.source === 'static' && (
                  <Button
                    size="small"
                    className="rigel-btn rigel-btn-danger"
                    onClick={() => deleteStaticClient(c.ip, c.hostname)}
                  >
                    移除
                  </Button>
                )}
              </Space>
            ),
          },
        ]}
      />

      <Modal
        title="设置客户端静态名称"
        width={460}
        open={modal.open}
        onCancel={() => setModal({ open: false, ip: '', hostname: '', origIp: null })}
        onOk={saveStaticClient}
        okText="保存并热重载"
      >
        <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
          <Input
            addonBefore="IP 地址"
            className="mono"
            placeholder="IPv4 或 IPv6 地址"
            value={modal.ip}
            onChange={(e) => setModal((s) => ({ ...s, ip: e.target.value }))}
          />
          <Input
            addonBefore="设备名称"
            placeholder="例如 MacBook-Pro / NAS"
            value={modal.hostname}
            onChange={(e) => setModal((s) => ({ ...s, hostname: e.target.value }))}
          />
        </div>
      </Modal>
    </div>
  );
}
