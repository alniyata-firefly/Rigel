import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Background,
  Controls,
  Handle,
  MarkerType,
  MiniMap,
  Position,
  ReactFlow,
  addEdge,
  useEdgesState,
  useNodesState,
} from '@xyflow/react';
import type { Connection, Edge, Node, NodeProps } from '@xyflow/react';
import '@xyflow/react/dist/style.css';
import {
  Button,
  Drawer,
  Input,
  InputNumber,
  Modal,
  Select,
  Space,
  Switch,
  Tag,
  message,
} from 'antd';
import {
  AlertTriangle,
  ArrowDown,
  ArrowUp,
  CheckCircle2,
  GitBranch,
  LayoutGrid,
  Play,
  Plus,
  Route,
  Save,
  Sparkles,
  Trash2,
  X,
} from 'lucide-react';
import { api } from '../lib/api';
import type {
  ConditionExpr,
  DnsTestResponse,
  NodeConfig,
  OverviewResponse,
  RigelConfig,
  SchemaCatalog,
  SwitchCase,
  WorkflowConfig,
  WorkflowEdge,
  WorkflowNode,
} from '../lib/api';
import type { HighlightTraceState } from '../App';
import { formatLatency } from '../lib/units';

interface Props {
  config: RigelConfig | null;
  schema: SchemaCatalog | null;
  overview: OverviewResponse | null;
  dark: boolean;
  highlightTrace: HighlightTraceState | null;
  onClearTrace: () => void;
  onInspectTrace: (trace: HighlightTraceState) => void;
  onSaveConfig: (next: RigelConfig, reload?: boolean) => Promise<boolean>;
  onRefresh: () => Promise<void>;
}

const NODE_TYPE_META: Record<string, { label: string; color: string }> = {
  entry: { label: '请求入口', color: '#3f78d0' },
  rate_limit: { label: '速率限制', color: '#dc9221' },
  switch: { label: '条件分支', color: '#5e71d2' },
  cache: { label: 'DNS 缓存', color: '#2d9370' },
  query: { label: '上游查询', color: '#2563eb' },
  optimize: { label: 'IP 优选', color: '#0891b2' },
  transform: { label: '报文处理', color: '#7c3aed' },
  respond: { label: '响应输出', color: '#dc4e58' },
};

const QTYPE_OPTIONS = [
  'A',
  'AAAA',
  'HTTPS',
  'SVCB',
  'CNAME',
  'PTR',
  'TXT',
  'MX',
  'SRV',
  'CAA',
  'NS',
  'SOA',
  'ANY',
];
const QCLASS_OPTIONS = ['IN', 'CH', 'HS'];
const PROTOCOL_OPTIONS = [
  { value: 'udp', label: 'UDP' },
  { value: 'tcp', label: 'TCP' },
  { value: 'dot', label: 'DoT' },
  { value: 'doh', label: 'DoH' },
  { value: 'doh3', label: 'DoH3' },
  { value: 'doq', label: 'DoQ' },
];
const RCODE_OPTIONS = ['NOERROR', 'NXDOMAIN', 'SERVFAIL', 'REFUSED', 'FORMERR', 'NOTIMP'];
const IP_CLASS_OPTIONS = [
  { value: 'global', label: '公网单播' },
  { value: 'private', label: '局域网私网' },
  { value: 'loopback', label: '本机回环' },
  { value: 'cgnat', label: 'CGNAT' },
  { value: 'link_local', label: '链路本地地址' },
  { value: 'multicast', label: '组播地址' },
  { value: 'unspecified', label: '未指定 / 黑洞地址' },
  { value: 'documentation', label: '文档测试地址' },
  { value: 'benchmark', label: '基准测试地址' },
];
const SVCB_PARAM_OPTIONS = ['ipv6hint', 'ipv4hint', 'ech', 'alpn', 'port', 'mandatory'];
const WEEKDAY_OPTIONS = [
  { value: '1', label: '周一' },
  { value: '2', label: '周二' },
  { value: '3', label: '周三' },
  { value: '4', label: '周四' },
  { value: '5', label: '周五' },
  { value: '6', label: '周六' },
  { value: '7', label: '周日' },
];

function getNodePorts(cfg: NodeConfig): { id: string; label: string }[] {
  switch (cfg.type) {
    case 'entry':
    case 'optimize':
    case 'transform':
      return [{ id: 'out', label: '下一步' }];
    case 'rate_limit':
      return [
        { id: 'pass', label: '放行' },
        { id: 'exceeded', label: '超限' },
      ];
    case 'switch':
      return [
        ...(cfg.cases ?? []).map((c) => ({ id: c.id, label: c.label || '条件分支' })),
        { id: 'default', label: '默认分支' },
      ];
    case 'cache':
      return [
        { id: 'hit', label: '命中' },
        { id: 'miss', label: '未命中' },
      ];
    case 'query':
      // Only show extra degraded port when failover is enabled WITHOUT inline backup_upstreams
      if (cfg.health?.enabled && (!cfg.backup_upstreams || cfg.backup_upstreams.length === 0)) {
        return [
          { id: 'ok', label: '成功' },
          { id: 'error', label: '失败' },
          { id: 'degraded', label: '故障转移' },
        ];
      }
      return [
        { id: 'ok', label: '成功' },
        { id: 'error', label: '失败' },
      ];
    case 'respond':
      return [];
  }
}

function summarizeNode(cfg: NodeConfig, config: RigelConfig): string {
  const findName = <T extends { id: string; name?: string }>(list: T[], id?: string | null) => {
    if (!id) return '';
    const item = list.find((x) => x.id === id);
    return item?.name || id;
  };
  switch (cfg.type) {
    case 'entry': {
      const name = findName(config.resources.log_stores, cfg.log_store_id);
      return name ? `查询日志：${name}` : '未关联查询日志';
    }
    case 'rate_limit': {
      const name = findName(config.resources.rate_limits, cfg.rate_limit_id);
      return name ? `策略：${name}` : '未绑定速率限制策略';
    }
    case 'switch':
      return `${cfg.cases?.length ?? 0} 条条件分支 · 默认分支`;
    case 'cache': {
      const name = findName(config.resources.caches, cfg.cache_id);
      return name ? `实例：${name}` : '未绑定缓存实例';
    }
    case 'query': {
      const primary =
        (cfg.upstreams ?? [])
          .map((u) => findName(config.resources.upstreams, u.upstream_id))
          .join('、') || '未选择上游';
      const backup = (cfg.backup_upstreams ?? [])
        .map((u) => findName(config.resources.upstreams, u.upstream_id))
        .join('、');
      const st =
        cfg.strategy === 'race_merge'
          ? '竞速合并'
          : cfg.strategy === 'weighted'
            ? '加权负载均衡'
            : cfg.strategy === 'hedged'
              ? '阶梯对冲'
              : '单组转发';
      const probeNames = (cfg.egress_probe_ids ?? [])
        .map((id) => findName(config.resources.egress_probes ?? [], id))
        .filter(Boolean)
        .join('、');
      const base =
        backup && (cfg.health?.enabled || cfg.strategy === 'hedged')
          ? `${st} · 主：${primary} / 备：${backup}`
          : `${st} · ${primary}`;
      return probeNames ? `${base} · 探针：${probeNames}` : base;
    }
    case 'optimize': {
      const name = findName(config.resources.optimizers, cfg.optimizer_id);
      return name ? `优选器：${name}` : '未绑定 IP 优选器';
    }
    case 'transform': {
      const parts: string[] = [];
      if (cfg.ttl_min != null || cfg.ttl_max != null) parts.push('TTL 钳制');
      if (cfg.ecs) {
        if (cfg.ecs.mode === 'probe' && cfg.ecs.probe_id) {
          const pName = findName(config.resources.egress_probes ?? [], cfg.ecs.probe_id);
          parts.push(`ECS 引用 ${pName || cfg.ecs.probe_id}`);
        } else {
          parts.push('ECS 处理');
        }
      }
      if (cfg.filter_rdata) parts.push('异常 IP 过滤');
      if (cfg.flatten_cname) parts.push('CNAME 压平');
      if (cfg.strip_svcb_params?.length) parts.push('移除 SVCB 参数');
      const learnIds = [
        ...(cfg.learn_domain_set_id ? [cfg.learn_domain_set_id] : []),
        ...(cfg.learn_domain_set_ids ?? []),
      ];
      if (learnIds.length) {
        parts.push(
          `学习至 ${learnIds.map((id) => findName(config.resources.domain_sets, id)).join('、')}`,
        );
      }
      if (cfg.call_subflow_id) {
        const sf = config.workflows.find((w) => w.id === cfg.call_subflow_id);
        parts.push(`调用子流程 ${sf?.name || cfg.call_subflow_id}`);
      }
      if (cfg.skip_parent_cache) parts.push('跳过父级缓存');
      return parts.length ? parts.join(' / ') : '未配置处理项';
    }
    case 'respond': {
      const localName = findName(config.resources.local_dns, cfg.local_dns_id);
      const adName = findName(config.resources.adblocks, cfg.adblock_id);
      const map: Record<string, string> = {
        passthrough: '透传响应',
        local_dns: localName ? `本地解析 · ${localName}` : '本地解析',
        auth_zone: cfg.authoritative_only ? '权威区域解析 (纯权威)' : '权威区域解析',
        adblock_rewrite: adName ? `广告拦截与改写 · ${adName}` : '广告拦截与改写',
        reject: `拒答 ${cfg.rcode || 'REFUSED'}`,
        black_hole: '黑洞地址响应',
        static_rr: '静态记录响应',
        drop: '静默丢弃',
      };
      return map[cfg.mode] ?? cfg.mode;
    }
  }
}

interface RigelNodeData extends Record<string, unknown> {
  wfNode: WorkflowNode;
  summary: string;
  degraded: boolean;
  traced: boolean;
  traceElapsedUs?: number;
}

function RigelFlowNode({ data, selected }: NodeProps<Node<RigelNodeData>>) {
  const wfNode = data.wfNode;
  const meta = NODE_TYPE_META[wfNode.config.type] ?? { label: wfNode.config.type, color: '#5e71d2' };
  const ports = getNodePorts(wfNode.config);
  const showTarget = wfNode.config.type !== 'entry';

  return (
    <div
      className={`rf-node ${selected ? 'selected' : ''} ${data.traced ? 'traced' : ''} ${
        data.degraded ? 'degraded' : ''
      }`}
    >
      {showTarget && <Handle type="target" position={Position.Left} style={{ top: 20 }} />}
      <div className="rf-node-head">
        <span className="rf-node-type-pill" style={{ borderColor: meta.color, color: meta.color }}>
          {meta.label}
        </span>
        {data.degraded && (
          <Tag color="orange" style={{ margin: 0 }}>
            故障转移中
          </Tag>
        )}
        {data.traced && data.traceElapsedUs != null && (
          <span className="numeric" style={{ fontSize: 11, color: 'var(--accent)' }}>
            {formatLatency(data.traceElapsedUs / 1000)}
          </span>
        )}
      </div>
      <div className="rf-node-body">
        <div style={{ fontWeight: 600, color: 'var(--ink)', fontSize: 13 }}>
          {wfNode.label || meta.label}
        </div>
        <div style={{ marginTop: 4, fontSize: 12 }}>{data.summary}</div>
      </div>
      {ports.length > 0 && (
        <div className="rf-node-ports">
          {ports.map((p) => (
            <div className="rf-port-row" key={p.id}>
              <span>{p.label}</span>
              <Handle type="source" position={Position.Right} id={p.id} style={{ right: -6 }} />
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

const NODE_TYPES = { rigelNode: RigelFlowNode };

function defaultNodeConfig(type: NodeConfig['type'], config: RigelConfig): NodeConfig {
  switch (type) {
    case 'entry':
      return { type: 'entry', log_store_id: config.resources.log_stores[0]?.id ?? null };
    case 'rate_limit':
      return { type: 'rate_limit', rate_limit_id: config.resources.rate_limits[0]?.id ?? '' };
    case 'switch':
      return {
        type: 'switch',
        cases: [
          {
            id: `case_${Date.now().toString(36).slice(-4)}`,
            label: '域名匹配分支',
            condition: { logic: 'rule', field: 'qname', op: 'suffix', value: 'example.com' },
          },
        ],
      };
    case 'cache':
      return { type: 'cache', cache_id: config.resources.caches[0]?.id ?? '' };
    case 'query':
      return {
        type: 'query',
        strategy: 'single',
        upstreams: config.resources.upstreams[0]
          ? [{ upstream_id: config.resources.upstreams[0].id, weight: 1 }]
          : [],
        backup_upstreams: [],
        skip_cache_on_failover: true,
        health: {
          enabled: false,
          failure_threshold: 3,
          recovery_successes: 2,
          probe_interval_secs: 30,
          probe_domain: 'cloudflare.com',
        },
      };
    case 'optimize':
      return { type: 'optimize', optimizer_id: config.resources.optimizers[0]?.id ?? '' };
    case 'transform':
      return { type: 'transform', ttl_min: 30, ttl_max: 3600 };
    case 'respond':
      return { type: 'respond', mode: 'passthrough' };
  }
}

function autoLayoutWorkflow(wf: WorkflowConfig): WorkflowConfig {
  const indeg = new Map<string, number>();
  const adj = new Map<string, string[]>();
  for (const n of wf.nodes) {
    indeg.set(n.id, 0);
    adj.set(n.id, []);
  }
  for (const e of wf.edges) {
    adj.get(e.from_node)?.push(e.to_node);
    indeg.set(e.to_node, (indeg.get(e.to_node) ?? 0) + 1);
  }
  const layer = new Map<string, number>();
  const queue: string[] = [];
  for (const [id, d] of indeg.entries()) {
    if (d === 0) {
      queue.push(id);
      layer.set(id, 0);
    }
  }
  while (queue.length > 0) {
    const cur = queue.shift()!;
    const curLayer = layer.get(cur) ?? 0;
    for (const next of adj.get(cur) ?? []) {
      layer.set(next, Math.max(layer.get(next) ?? 0, curLayer + 1));
      const rem = (indeg.get(next) ?? 1) - 1;
      indeg.set(next, rem);
      if (rem === 0) queue.push(next);
    }
  }
  const buckets = new Map<number, WorkflowNode[]>();
  for (const n of wf.nodes) {
    const l = layer.get(n.id) ?? 0;
    const arr = buckets.get(l) ?? [];
    arr.push(n);
    buckets.set(l, arr);
  }
  const positioned = new Map<string, { x: number; y: number }>();
  for (const [l, list] of buckets.entries()) {
    list.forEach((n, idx) => {
      positioned.set(n.id, { x: 40 + l * 290, y: 40 + idx * 175 });
    });
  }
  return {
    ...wf,
    nodes: wf.nodes.map((n) => ({ ...n, position: positioned.get(n.id) ?? n.position })),
  };
}

function operatorDisplayLabel(field: string, op: string, baseMap: Map<string, string>): string {
  if (field === 'qname' && op === 'in_dataset') return '命中域名集';
  if (field === 'qname' && op === 'not_in_dataset') return '未命中域名集';
  if ((field === 'client_ip' || field === 'resp_ip' || field === 'ptr_ip') && op === 'in_dataset') {
    return '命中 IP 规则集';
  }
  if (
    (field === 'client_ip' || field === 'resp_ip' || field === 'ptr_ip') &&
    op === 'all_in_dataset'
  ) {
    return '全部命中 IP 规则集';
  }
  if (
    (field === 'client_ip' || field === 'resp_ip' || field === 'ptr_ip') &&
    op === 'not_in_dataset'
  ) {
    return '未命中 IP 规则集';
  }
  if (field === 'time_window' && op === 'eq') return '位于时段内';
  if (field === 'time_window' && op === 'ne') return '位于时段外';
  return baseMap.get(op) ?? op;
}

function RegexTester({ pattern }: { pattern: string }) {
  const [sample, setSample] = useState('');
  const check = useMemo(() => {
    if (!pattern.trim()) return { valid: true, matched: null as boolean | null, err: '' };
    try {
      const re = new RegExp(pattern, 'i');
      return { valid: true, matched: sample ? re.test(sample) : null, err: '' };
    } catch (e) {
      return { valid: false, matched: null, err: e instanceof Error ? e.message : '正则语法错误' };
    }
  }, [pattern, sample]);

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
      {!check.valid && (
        <div style={{ fontSize: 11.5, color: 'var(--danger)' }}>正则语法无效：{check.err}</div>
      )}
      {check.valid && pattern.trim() && (
        <div style={{ display: 'flex', gap: 6, alignItems: 'center' }}>
          <Input
            size="small"
            value={sample}
            onChange={(e) => setSample(e.target.value)}
            placeholder="输入样例测试正则"
          />
          {check.matched !== null && (
            <Tag color={check.matched ? 'green' : 'default'} style={{ margin: 0 }}>
              {check.matched ? '命中' : '未命中'}
            </Tag>
          )}
        </div>
      )}
    </div>
  );
}

function ConditionEditor({
  expr,
  onChange,
  schema,
  config,
  depth = 0,
}: {
  expr: ConditionExpr;
  onChange: (next: ConditionExpr) => void;
  schema: SchemaCatalog | null;
  config: RigelConfig;
  depth?: number;
}) {
  const fields = schema?.condition_fields ?? [];
  const opLabelMap = useMemo(() => {
    const m = new Map<string, string>();
    for (const [k, v] of schema?.operators ?? []) m.set(k, v);
    return m;
  }, [schema]);

  const groupedFieldOptions = useMemo(() => {
    const groups = new Map<string, { value: string; label: string }[]>();
    for (const f of fields) {
      const arr = groups.get(f.group) ?? [];
      arr.push({ value: f.id, label: f.label });
      groups.set(f.group, arr);
    }
    return Array.from(groups.entries()).map(([label, options]) => ({ label, options }));
  }, [fields]);

  const failoverQueryOptions = useMemo(() => {
    const out: { value: string; label: string }[] = [];
    for (const wf of config.workflows) {
      for (const n of wf.nodes) {
        if (n.config.type === 'query' && n.config.health?.enabled) {
          out.push({
            value: `${wf.id}:${n.id}`,
            label: `${wf.name || wf.id} · ${n.label || '上游查询'}`,
          });
        }
      }
    }
    return out;
  }, [config]);

  if (expr.logic === 'all' || expr.logic === 'any') {
    return (
      <div className="cond-group">
        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            gap: 6,
          }}
        >
          <Select
            size="small"
            style={{ width: 146 }}
            value={expr.logic}
            onChange={(v) => onChange({ logic: v as 'all' | 'any', items: expr.items })}
            options={[
              { value: 'all', label: '同时满足全部' },
              { value: 'any', label: '满足任意一条' },
            ]}
          />
          <Space size={4}>
            <Button
              size="small"
              className="rigel-btn"
              onClick={() =>
                onChange({
                  ...expr,
                  items: [
                    ...expr.items,
                    { logic: 'rule', field: 'qname', op: 'suffix', value: '' },
                  ],
                })
              }
            >
              添加条件
            </Button>
            {depth < 2 && (
              <Button
                size="small"
                className="rigel-btn"
                onClick={() =>
                  onChange({
                    ...expr,
                    items: [
                      ...expr.items,
                      {
                        logic: expr.logic === 'all' ? 'any' : 'all',
                        items: [{ logic: 'rule', field: 'qname', op: 'suffix', value: '' }],
                      },
                    ],
                  })
                }
              >
                添加条件组
              </Button>
            )}
          </Space>
        </div>
        {expr.items.map((child, idx) => (
          <div key={idx} style={{ position: 'relative' }}>
            <ConditionEditor
              expr={child}
              schema={schema}
              config={config}
              depth={depth + 1}
              onChange={(updated) => {
                const next = [...expr.items];
                next[idx] = updated;
                onChange({ ...expr, items: next });
              }}
            />
            {expr.items.length > 1 && (
              <Button
                size="small"
                type="text"
                danger
                style={{ position: 'absolute', top: 4, right: 4 }}
                onClick={() =>
                  onChange({ ...expr, items: expr.items.filter((_, i) => i !== idx) })
                }
              >
                删除
              </Button>
            )}
          </div>
        ))}
      </div>
    );
  }

  if (expr.logic === 'not') {
    return (
      <div className="cond-group" style={{ borderLeftColor: 'var(--warning)' }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
          <Tag color="orange">条件取反</Tag>
          <Button size="small" type="text" onClick={() => onChange(expr.item)}>
            取消取反
          </Button>
        </div>
        <ConditionEditor
          expr={expr.item}
          schema={schema}
          config={config}
          depth={depth + 1}
          onChange={(updated) => onChange({ logic: 'not', item: updated })}
        />
      </div>
    );
  }

  const fieldDef = fields.find((f) => f.id === expr.field);
  const availOps = fieldDef?.operators ?? ['eq', 'in', 'suffix', 'contains', 'regex'];
  const isBoolField = fieldDef?.value_kind === 'boolean';

  const toStrArray = (v: unknown): string[] =>
    Array.isArray(v) ? v.map(String) : typeof v === 'string' && v ? [v] : [];

  const renderValueControl = () => {
    if (expr.op === 'in_auth_zone' || expr.op === 'not_in_auth_zone') {
      return (
        <Input
          size="small"
          allowClear
          placeholder="留空匹配全部权威区域，或填区域 ID / 主域名"
          value={typeof expr.value === 'string' ? expr.value : ''}
          onChange={(e) => onChange({ ...expr, value: e.target.value })}
        />
      );
    }
    if (expr.op === 'in_adblock' || expr.op === 'not_in_adblock') {
      return (
        <Select
          size="small"
          style={{ width: '100%' }}
          placeholder="选择广告过滤规则"
          value={typeof expr.value === 'string' ? expr.value : undefined}
          onChange={(v) => onChange({ ...expr, value: v })}
          options={config.resources.adblocks.map((a) => ({ value: a.id, label: a.name || a.id }))}
        />
      );
    }
    if (
      (expr.op === 'in_dataset' || expr.op === 'not_in_dataset' || expr.op === 'all_in_dataset') &&
      expr.field === 'qname'
    ) {
      return (
        <Select
          size="small"
          style={{ width: '100%' }}
          placeholder="选择域名规则集"
          value={typeof expr.value === 'string' ? expr.value : undefined}
          onChange={(v) => onChange({ ...expr, value: v })}
          options={config.resources.domain_sets.map((d) => ({ value: d.id, label: d.name || d.id }))}
        />
      );
    }
    if (
      (expr.op === 'in_dataset' || expr.op === 'not_in_dataset' || expr.op === 'all_in_dataset') &&
      (expr.field === 'client_ip' || expr.field === 'resp_ip' || expr.field === 'ptr_ip')
    ) {
      return (
        <Select
          size="small"
          style={{ width: '100%' }}
          placeholder="选择 IP / ASN 规则集"
          value={typeof expr.value === 'string' ? expr.value : undefined}
          onChange={(v) => onChange({ ...expr, value: v })}
          options={config.resources.ip_sets.map((i) => ({ value: i.id, label: i.name || i.id }))}
        />
      );
    }
    if (expr.op === 'in_cidr' || expr.op === 'not_in_cidr' || expr.op === 'all_in_cidr') {
      return (
        <Select
          size="small"
          mode="tags"
          style={{ width: '100%' }}
          placeholder="输入 IPv4/IPv6 CIDR 网段后回车，如 192.168.1.0/24"
          value={toStrArray(expr.value)}
          onChange={(vals) => onChange({ ...expr, value: vals })}
        />
      );
    }
    if (expr.op === 'classifier_group') {
      return (
        <Space style={{ width: '100%' }}>
          <Select
            size="small"
            style={{ width: 170 }}
            placeholder="选择国内外分流规则集"
            value={expr.extra ?? undefined}
            onChange={(v) => onChange({ ...expr, extra: v })}
            options={config.resources.domain_sets
              .filter((d) => d.kind === 'classifier')
              .map((d) => ({ value: d.id, label: d.name || d.id }))}
          />
          <Select
            size="small"
            style={{ width: 100 }}
            value={typeof expr.value === 'string' ? expr.value : 'cn'}
            onChange={(v) => onChange({ ...expr, value: v })}
            options={[
              { value: 'cn', label: '国内' },
              { value: 'foreign', label: '海外' },
            ]}
          />
        </Space>
      );
    }
    if (fieldDef?.value_kind === 'select_family') {
      return (
        <Select
          size="small"
          style={{ width: '100%' }}
          value={typeof expr.value === 'string' ? expr.value : 'ipv4'}
          onChange={(v) => onChange({ ...expr, value: v })}
          options={[
            { value: 'ipv4', label: 'IPv4' },
            { value: 'ipv6', label: 'IPv6' },
          ]}
        />
      );
    }
    if (fieldDef?.value_kind === 'qtype_list') {
      return (
        <Select
          size="small"
          mode="tags"
          style={{ width: '100%' }}
          placeholder="选择或输入记录类型"
          value={toStrArray(expr.value)}
          onChange={(vals) => onChange({ ...expr, value: vals })}
          options={QTYPE_OPTIONS.map((t) => ({ value: t, label: t }))}
        />
      );
    }
    if (fieldDef?.value_kind === 'qclass_list') {
      return (
        <Select
          size="small"
          mode="multiple"
          style={{ width: '100%' }}
          value={toStrArray(expr.value)}
          onChange={(vals) => onChange({ ...expr, value: vals })}
          options={QCLASS_OPTIONS.map((t) => ({ value: t, label: t }))}
        />
      );
    }
    if (fieldDef?.value_kind === 'protocol_list') {
      return (
        <Select
          size="small"
          mode="multiple"
          style={{ width: '100%' }}
          value={toStrArray(expr.value)}
          onChange={(vals) => onChange({ ...expr, value: vals })}
          options={PROTOCOL_OPTIONS}
        />
      );
    }
    if (fieldDef?.value_kind === 'listener_list') {
      return (
        <Select
          size="small"
          mode="multiple"
          style={{ width: '100%' }}
          placeholder="选择监听端口"
          value={toStrArray(expr.value)}
          onChange={(vals) => onChange({ ...expr, value: vals })}
          options={config.listeners.map((l) => ({
            value: l.id,
            label: `${l.protocol.toUpperCase()} ${l.listen}`,
          }))}
        />
      );
    }
    if (fieldDef?.value_kind === 'rcode_list') {
      return (
        <Select
          size="small"
          mode="multiple"
          style={{ width: '100%' }}
          value={toStrArray(expr.value)}
          onChange={(vals) => onChange({ ...expr, value: vals })}
          options={RCODE_OPTIONS.map((r) => ({ value: r, label: r }))}
        />
      );
    }
    if (fieldDef?.value_kind === 'ip_class_list') {
      return (
        <Select
          size="small"
          mode="multiple"
          style={{ width: '100%' }}
          placeholder="选择 IP 地址类型"
          value={toStrArray(expr.value)}
          onChange={(vals) => onChange({ ...expr, value: vals })}
          options={IP_CLASS_OPTIONS}
        />
      );
    }
    if (fieldDef?.value_kind === 'svcb_list') {
      return (
        <Select
          size="small"
          mode="tags"
          style={{ width: '100%' }}
          value={toStrArray(expr.value)}
          onChange={(vals) => onChange({ ...expr, value: vals })}
          options={SVCB_PARAM_OPTIONS.map((s) => ({ value: s, label: s }))}
        />
      );
    }
    if (fieldDef?.value_kind === 'failover_node') {
      return (
        <Select
          size="small"
          style={{ width: '100%' }}
          placeholder="选择启用健康检查的上游查询节点"
          value={typeof expr.value === 'string' ? expr.value : undefined}
          onChange={(v) => onChange({ ...expr, value: v })}
          options={failoverQueryOptions}
        />
      );
    }
    if (fieldDef?.value_kind === 'doh_header') {
      return (
        <Space direction="vertical" size={4} style={{ width: '100%' }}>
          <Input
            size="small"
            addonBefore="请求头名"
            placeholder="例如 X-Client-Group"
            value={expr.extra ?? ''}
            onChange={(e) => onChange({ ...expr, extra: e.target.value || null })}
          />
          <Input
            size="small"
            addonBefore="匹配值"
            placeholder="输入请求头匹配内容"
            value={String(expr.value ?? '')}
            onChange={(e) => onChange({ ...expr, value: e.target.value })}
          />
          {(expr.op === 'regex' || expr.op === 'not_regex') && (
            <RegexTester pattern={String(expr.value ?? '')} />
          )}
        </Space>
      );
    }
    if (fieldDef?.value_kind === 'time_window') {
      const days = (expr.extra ?? '1,2,3,4,5,6,7')
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      return (
        <Space direction="vertical" size={4} style={{ width: '100%' }}>
          <Input
            size="small"
            addonBefore="时段"
            placeholder="HH:MM-HH:MM，如 22:00-07:00"
            value={String(expr.value ?? '22:00-07:00')}
            onChange={(e) => onChange({ ...expr, value: e.target.value })}
          />
          <Select
            size="small"
            mode="multiple"
            style={{ width: '100%' }}
            placeholder="生效星期"
            value={days}
            onChange={(vals) => onChange({ ...expr, extra: vals.join(',') || null })}
            options={WEEKDAY_OPTIONS}
          />
        </Space>
      );
    }
    if (isBoolField) {
      return (
        <Select
          size="small"
          style={{ width: '100%' }}
          value={Boolean(expr.value)}
          onChange={(v) => onChange({ ...expr, value: v })}
          options={[
            { value: true, label: '是' },
            { value: false, label: '否' },
          ]}
        />
      );
    }
    if (fieldDef?.value_kind === 'number') {
      return (
        <InputNumber
          size="small"
          style={{ width: '100%' }}
          value={typeof expr.value === 'number' ? expr.value : Number(expr.value ?? 0)}
          onChange={(v) => onChange({ ...expr, value: v ?? 0 })}
        />
      );
    }
    if (fieldDef?.value_kind === 'number_list') {
      const text = Array.isArray(expr.value)
        ? expr.value.join(', ')
        : String(expr.value ?? '');
      return (
        <Space direction="vertical" size={4} style={{ width: '100%' }}>
          {expr.field === 'resp_asn' && (
            <Select
              size="small"
              style={{ width: '100%' }}
              placeholder="选择含 ASN 映射的 IP 规则集"
              value={expr.extra ?? undefined}
              onChange={(v) => onChange({ ...expr, extra: v })}
              options={config.resources.ip_sets.map((i) => ({
                value: i.id,
                label: i.name || i.id,
              }))}
            />
          )}
          <Input
            size="small"
            value={text}
            placeholder="多个数字逗号分隔，如 4134, 4837"
            onChange={(e) => {
              const nums = e.target.value
                .split(/[\s,]+/)
                .map((s) => Number(s.trim().replace(/^AS/i, '')))
                .filter((n) => Number.isFinite(n) && n > 0);
              onChange({ ...expr, value: nums });
            }}
          />
        </Space>
      );
    }
    const strVal = Array.isArray(expr.value) ? expr.value.join(', ') : String(expr.value ?? '');
    return (
      <Space direction="vertical" size={4} style={{ width: '100%' }}>
        <Input
          size="small"
          value={strVal}
          placeholder={
            expr.op === 'regex' || expr.op === 'not_regex'
              ? '输入线性时间正则表达式，如 ^api-[0-9]+\\.example\\.com$'
              : '输入匹配内容'
          }
          onChange={(e) => onChange({ ...expr, value: e.target.value })}
        />
        {(expr.op === 'regex' || expr.op === 'not_regex') && <RegexTester pattern={strVal} />}
      </Space>
    );
  };

  return (
    <div className="cond-leaf">
      <div style={{ display: 'flex', gap: 6, alignItems: 'center', flexWrap: 'wrap' }}>
        <Select
          size="small"
          style={{ flex: 1, minWidth: 145 }}
          value={expr.field}
          showSearch
          optionFilterProp="label"
          onChange={(f) => {
            const nextField = fields.find((x) => x.id === f);
            const nextOp = nextField?.operators[0] ?? 'eq';
            let defVal: unknown = '';
            if (nextField?.value_kind === 'boolean') defVal = true;
            else if (nextField?.value_kind === 'select_family') defVal = 'ipv4';
            else if (nextField?.value_kind === 'time_window') defVal = '22:00-07:00';
            else if (nextField?.value_kind?.endsWith('_list')) defVal = [];
            onChange({ logic: 'rule', field: f, op: nextOp, value: defVal });
          }}
          options={groupedFieldOptions}
        />
        {!isBoolField && (
          <Select
            size="small"
            style={{ width: 136 }}
            value={expr.op}
            onChange={(op) => onChange({ ...expr, op })}
            options={availOps.map((o) => ({
              value: o,
              label: operatorDisplayLabel(expr.field, o, opLabelMap),
            }))}
          />
        )}
        {depth < 2 && (
          <Space size={2}>
            <Button
              size="small"
              type="text"
              onClick={() => onChange({ logic: 'all', items: [expr] })}
              title="转为组合条件"
            >
              组合
            </Button>
            <Button
              size="small"
              type="text"
              onClick={() => onChange({ logic: 'not', item: expr })}
              title="条件取反"
            >
              取反
            </Button>
          </Space>
        )}
      </div>
      {renderValueControl()}
    </div>
  );
}

export default function FlowPage({
  config,
  schema,
  overview,
  dark,
  highlightTrace,
  onClearTrace,
  onInspectTrace,
  onSaveConfig,
  onRefresh,
}: Props) {
  const [draft, setDraft] = useState<RigelConfig | null>(null);
  const [activeWfId, setActiveWfId] = useState<string>('');
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [validating, setValidating] = useState(false);
  const [switchingFailover, setSwitchingFailover] = useState(false);
  const [validationMsg, setValidationMsg] = useState<{
    ok: boolean;
    text: string;
    warnings?: string[];
  } | null>(null);
  const [newWfOpen, setNewWfOpen] = useState(false);
  const [newWfName, setNewWfName] = useState('');
  const [newWfSubflow, setNewWfSubflow] = useState(false);

  // Integrated DNS Resolve Test Drawer (moved from Overview -> Flow canvas)
  const [testOpen, setTestOpen] = useState(false);
  const [testDomain, setTestDomain] = useState('www.baidu.com');
  const [testQtype, setTestQtype] = useState('A');
  const [testClientIp, setTestClientIp] = useState('');
  const [testProtocol, setTestProtocol] = useState('udp');
  const [testLoading, setTestLoading] = useState(false);
  const [testResult, setTestResult] = useState<DnsTestResponse | null>(null);

  useEffect(() => {
    if (!config) return;
    setDraft(structuredClone(config));
    setActiveWfId((prev) =>
      prev && config.workflows.some((w) => w.id === prev)
        ? prev
        : config.workflows[0]?.id ?? '',
    );
  }, [config]);

  useEffect(() => {
    if (
      highlightTrace?.workflowId &&
      draft?.workflows.some((w) => w.id === highlightTrace.workflowId)
    ) {
      setActiveWfId(highlightTrace.workflowId);
    }
  }, [highlightTrace, draft]);

  const activeWf = useMemo(
    () => draft?.workflows.find((w) => w.id === activeWfId) ?? null,
    [draft, activeWfId],
  );

  const degradedNodeSet = useMemo(() => {
    const s = new Set<string>();
    for (const f of overview?.resources.failovers ?? []) {
      if (f.degraded && f.workflow_id === activeWfId) s.add(f.node_id);
    }
    return s;
  }, [overview, activeWfId]);

  const traceNodeMap = useMemo(() => {
    const m = new Map<string, number>();
    if (!highlightTrace || highlightTrace.workflowId !== activeWfId) return m;
    for (const hop of highlightTrace.hops) {
      if (hop.workflow === activeWfId) m.set(hop.node_id, hop.elapsed_us);
    }
    return m;
  }, [highlightTrace, activeWfId]);

  const traceEdgeSet = useMemo(() => {
    const s = new Set<string>();
    if (!highlightTrace || highlightTrace.workflowId !== activeWfId) return s;
    const hops = highlightTrace.hops.filter((h) => h.workflow === activeWfId);
    for (let i = 0; i < hops.length - 1; i += 1) {
      s.add(`${hops[i].node_id}:${hops[i].out_port ?? ''}->${hops[i + 1].node_id}`);
      s.add(`${hops[i].node_id}->${hops[i + 1].node_id}`);
    }
    return s;
  }, [highlightTrace, activeWfId]);

  const rfNodesInitial: Node<RigelNodeData>[] = useMemo(() => {
    if (!activeWf || !draft) return [];
    return activeWf.nodes.map((n) => ({
      id: n.id,
      type: 'rigelNode',
      position: { x: n.position?.x ?? 80, y: n.position?.y ?? 80 },
      data: {
        wfNode: n,
        summary: summarizeNode(n.config, draft),
        degraded: degradedNodeSet.has(n.id),
        traced: traceNodeMap.has(n.id),
        traceElapsedUs: traceNodeMap.get(n.id),
      },
    }));
  }, [activeWf, draft, degradedNodeSet, traceNodeMap]);

  const rfEdgesInitial: Edge[] = useMemo(() => {
    if (!activeWf) return [];
    return activeWf.edges.map((e) => {
      const isDegradedEdge = degradedNodeSet.has(e.from_node) && e.from_port === 'degraded';
      const isTraced =
        traceEdgeSet.has(`${e.from_node}:${e.from_port}->${e.to_node}`) ||
        traceEdgeSet.has(`${e.from_node}->${e.to_node}`);
      const stroke = isDegradedEdge
        ? '#dc9221'
        : isTraced
          ? '#3f78d0'
          : dark
            ? 'rgba(148, 163, 184, 0.55)'
            : 'rgba(100, 116, 139, 0.52)';
      return {
        id: e.id,
        source: e.from_node,
        sourceHandle: e.from_port,
        target: e.to_node,
        animated: isTraced || isDegradedEdge,
        style: {
          stroke,
          strokeWidth: isTraced || isDegradedEdge ? 2.6 : 1.7,
          strokeDasharray: isDegradedEdge ? '6 4' : undefined,
        },
        markerEnd: { type: MarkerType.ArrowClosed, color: stroke },
      };
    });
  }, [activeWf, degradedNodeSet, traceEdgeSet, dark]);

  const [nodes, setNodes, onNodesChange] = useNodesState<Node<RigelNodeData>>(rfNodesInitial);
  const [edges, setEdges, onEdgesChange] = useEdgesState<Edge>(rfEdgesInitial);

  useEffect(() => {
    setNodes(rfNodesInitial);
  }, [rfNodesInitial, setNodes]);

  useEffect(() => {
    setEdges(rfEdgesInitial);
  }, [rfEdgesInitial, setEdges]);

  const updateActiveWorkflow = useCallback(
    (updater: (wf: WorkflowConfig) => WorkflowConfig) => {
      setDraft((prev) => {
        if (!prev) return prev;
        return {
          ...prev,
          workflows: prev.workflows.map((w) => (w.id === activeWfId ? updater(w) : w)),
        };
      });
    },
    [activeWfId],
  );

  const handleNodeDragStop = useCallback(
    (_: unknown, node: Node) => {
      updateActiveWorkflow((wf) => ({
        ...wf,
        nodes: wf.nodes.map((n) =>
          n.id === node.id
            ? {
                ...n,
                position: { x: Math.round(node.position.x), y: Math.round(node.position.y) },
              }
            : n,
        ),
      }));
    },
    [updateActiveWorkflow],
  );

  const handleConnect = useCallback(
    (conn: Connection) => {
      if (!conn.source || !conn.target) return;
      const fromPort = conn.sourceHandle || 'out';
      const edgeId = `e_${Date.now().toString(36)}_${Math.floor(Math.random() * 1000)}`;
      updateActiveWorkflow((wf) => {
        const filtered = wf.edges.filter(
          (e) => !(e.from_node === conn.source && e.from_port === fromPort),
        );
        const nextEdge: WorkflowEdge = {
          id: edgeId,
          from_node: conn.source!,
          from_port: fromPort,
          to_node: conn.target!,
        };
        return { ...wf, edges: [...filtered, nextEdge] };
      });
      setEdges((eds) => addEdge({ ...conn, id: edgeId }, eds));
    },
    [updateActiveWorkflow, setEdges],
  );

  const handleEdgeClick = useCallback(
    (_: unknown, edge: Edge) => {
      const fromNode = activeWf?.nodes.find((n) => n.id === edge.source);
      const toNode = activeWf?.nodes.find((n) => n.id === edge.target);
      const fromLabel = fromNode?.label || NODE_TYPE_META[fromNode?.config.type ?? '']?.label || '节点';
      const toLabel = toNode?.label || NODE_TYPE_META[toNode?.config.type ?? '']?.label || '节点';
      Modal.confirm({
        title: '删除连线',
        content: `确认删除「${fromLabel}」到「${toLabel}」的连线？`,
        okText: '删除',
        cancelText: '取消',
        onOk: () => {
          updateActiveWorkflow((wf) => ({
            ...wf,
            edges: wf.edges.filter((e) => e.id !== edge.id),
          }));
        },
      });
    },
    [activeWf, updateActiveWorkflow],
  );

  const addNewNode = (type: NodeConfig['type']) => {
    if (!draft || !activeWf) return;
    if (type === 'entry' && activeWf.nodes.some((n) => n.config.type === 'entry')) {
      message.warning('每个工作流仅允许一个请求入口节点');
      return;
    }
    const id = `${type}_${Date.now().toString(36).slice(-5)}`;
    const maxX = activeWf.nodes.reduce((m, n) => Math.max(m, n.position?.x ?? 0), 0);
    const node: WorkflowNode = {
      id,
      label: NODE_TYPE_META[type]?.label ?? type,
      position: { x: Math.min(maxX + 160, 1400), y: 120 + (activeWf.nodes.length % 4) * 110 },
      config: defaultNodeConfig(type, draft),
    };
    updateActiveWorkflow((wf) => ({ ...wf, nodes: [...wf.nodes, node] }));
    setSelectedNodeId(id);
  };

  const applyPresetTemplate = (kind: 'simple' | 'dual') => {
    if (!draft || !activeWf) return;
    const up0 = draft.resources.upstreams[0]?.id ?? '';
    const up1 = draft.resources.upstreams[1]?.id ?? up0;
    const cache0 = draft.resources.caches[0]?.id ?? '';
    const ad0 = draft.resources.adblocks[0]?.id ?? '';
    const log0 = draft.resources.log_stores[0]?.id ?? null;
    if (!up0) {
      message.warning('请先在「资源管理 -> 上游服务器」中创建至少一个上游组');
      return;
    }
    Modal.confirm({
      title: '应用预置编排模板',
      content: '该操作将替换当前工作流中的节点与连线，确认继续？',
      okText: '确认替换',
      cancelText: '取消',
      onOk: () => {
        if (kind === 'simple') {
          const nodesList: WorkflowNode[] = [
            { id: 'entry', label: '请求入口', position: { x: 40, y: 180 }, config: { type: 'entry', log_store_id: log0 } },
            ...(cache0
              ? [{ id: 'cache_1', label: 'DNS 缓存', position: { x: 320, y: 180 }, config: { type: 'cache' as const, cache_id: cache0 } }]
              : []),
            {
              id: 'query_1',
              label: '上游查询',
              position: { x: 600, y: 200 },
              config: { type: 'query', strategy: 'single', upstreams: [{ upstream_id: up0, weight: 1 }] },
            },
            { id: 'resp_1', label: '响应输出', position: { x: 900, y: 180 }, config: { type: 'respond', mode: 'passthrough' } },
          ];
          const edgesList: WorkflowEdge[] = cache0
            ? [
                { id: 'e1', from_node: 'entry', from_port: 'out', to_node: 'cache_1' },
                { id: 'e2', from_node: 'cache_1', from_port: 'hit', to_node: 'resp_1' },
                { id: 'e3', from_node: 'cache_1', from_port: 'miss', to_node: 'query_1' },
                { id: 'e4', from_node: 'query_1', from_port: 'ok', to_node: 'resp_1' },
                { id: 'e5', from_node: 'query_1', from_port: 'error', to_node: 'resp_1' },
              ]
            : [
                { id: 'e1', from_node: 'entry', from_port: 'out', to_node: 'query_1' },
                { id: 'e2', from_node: 'query_1', from_port: 'ok', to_node: 'resp_1' },
                { id: 'e3', from_node: 'query_1', from_port: 'error', to_node: 'resp_1' },
              ];
          updateActiveWorkflow((wf) => autoLayoutWorkflow({ ...wf, nodes: nodesList, edges: edgesList }));
        } else {
          const nodesList: WorkflowNode[] = [
            { id: 'entry', label: '请求入口', position: { x: 40, y: 200 }, config: { type: 'entry', log_store_id: log0 } },
            {
              id: 'sw',
              label: '条件分支',
              position: { x: 320, y: 180 },
              config: {
                type: 'switch',
                cases: ad0
                  ? [
                      {
                        id: 'ad',
                        label: '广告拦截',
                        condition: { logic: 'rule', field: 'qname', op: 'in_adblock', value: ad0 },
                      },
                    ]
                  : [],
              },
            },
            ...(ad0
              ? [
                  {
                    id: 'resp_ad',
                    label: '拦截响应',
                    position: { x: 640, y: 40 },
                    config: {
                      type: 'respond' as const,
                      mode: 'adblock_rewrite',
                      adblock_id: ad0,
                      rcode: 'NXDOMAIN',
                      ede_code: 'blocked',
                    },
                  },
                ]
              : []),
            {
              id: 'q_main',
              label: '主备上游查询',
              position: { x: 640, y: 220 },
              config: {
                type: 'query',
                strategy: 'single',
                upstreams: [{ upstream_id: up0, weight: 1 }],
                backup_upstreams: [{ upstream_id: up1, weight: 1 }],
                skip_cache_on_failover: true,
                health: {
                  enabled: true,
                  failure_threshold: 3,
                  recovery_successes: 2,
                  probe_interval_secs: 30,
                  probe_domain: 'cloudflare.com',
                },
              },
            },
            { id: 'resp_ok', label: '响应输出', position: { x: 980, y: 220 }, config: { type: 'respond', mode: 'passthrough' } },
          ];
          const edgesList: WorkflowEdge[] = [
            { id: 'e1', from_node: 'entry', from_port: 'out', to_node: 'sw' },
            ...(ad0 ? [{ id: 'e2', from_node: 'sw', from_port: 'ad', to_node: 'resp_ad' }] : []),
            { id: 'e3', from_node: 'sw', from_port: 'default', to_node: 'q_main' },
            { id: 'e4', from_node: 'q_main', from_port: 'ok', to_node: 'resp_ok' },
            { id: 'e5', from_node: 'q_main', from_port: 'error', to_node: 'resp_ok' },
          ];
          updateActiveWorkflow((wf) => autoLayoutWorkflow({ ...wf, nodes: nodesList, edges: edgesList }));
        }
        setSelectedNodeId(null);
      },
    });
  };

  const handleValidate = async () => {
    if (!draft) return;
    setValidating(true);
    try {
      const res = await api.validateConfig({ config: draft });
      if (res.valid) {
        setValidationMsg({
          ok: true,
          text: '静态校验通过：所有流程为合法无环图，资源引用与正则语法有效',
          warnings: res.validation?.warnings ?? [],
        });
      } else {
        setValidationMsg({ ok: false, text: res.error || '配置校验未通过' });
      }
    } catch (err) {
      setValidationMsg({ ok: false, text: err instanceof Error ? err.message : '校验接口异常' });
    } finally {
      setValidating(false);
    }
  };

  const handleSave = async () => {
    if (!draft) return;
    setSaving(true);
    try {
      const ok = await onSaveConfig(draft, true);
      if (ok) setValidationMsg(null);
    } finally {
      setSaving(false);
    }
  };

  const createWorkflow = () => {
    if (!draft) return;
    const name = newWfName.trim();
    if (!name) {
      message.error('请输入工作流名称');
      return;
    }
    const id = `wf_${Date.now().toString(36)}`;
    const wf: WorkflowConfig = {
      id,
      name,
      is_subflow: newWfSubflow,
      nodes: [
        {
          id: 'entry',
          label: '请求入口',
          position: { x: 60, y: 180 },
          config: { type: 'entry', log_store_id: draft.resources.log_stores[0]?.id ?? null },
        },
        {
          id: 'resp',
          label: '响应输出',
          position: { x: 420, y: 180 },
          config: { type: 'respond', mode: 'passthrough' },
        },
      ],
      edges: [{ id: 'e1', from_node: 'entry', from_port: 'out', to_node: 'resp' }],
    };
    setDraft({ ...draft, workflows: [...draft.workflows, wf] });
    setActiveWfId(id);
    setNewWfOpen(false);
    setNewWfName('');
    setNewWfSubflow(false);
  };

  const runResolveTest = async () => {
    const dom = testDomain.trim();
    if (!dom) return;
    setTestLoading(true);
    try {
      const res = await api.dnsTest({
        domain: dom,
        qtype: testQtype,
        workflow: activeWf && !activeWf.is_subflow ? activeWf.id : undefined,
        client_ip: testClientIp.trim() || undefined,
        protocol: testProtocol,
      });
      setTestResult(res);
      if (res.trace.length > 0) {
        onInspectTrace({ workflowId: res.workflow, domain: dom, hops: res.trace });
      }
    } catch (err) {
      message.error(err instanceof Error ? err.message : '解析测试失败');
    } finally {
      setTestLoading(false);
    }
  };

  const selectedNode = useMemo(
    () => activeWf?.nodes.find((n) => n.id === selectedNodeId) ?? null,
    [activeWf, selectedNodeId],
  );

  const selectedFailoverState = useMemo(() => {
    if (!selectedNode || selectedNode.config.type !== 'query') return null;
    const key = `${activeWfId}:${selectedNode.id}`;
    return (overview?.resources.failovers ?? []).find((f) => f.key === key) ?? null;
  }, [overview, activeWfId, selectedNode]);

  const patchSelectedNode = (updater: (node: WorkflowNode) => WorkflowNode) => {
    if (!selectedNodeId) return;
    updateActiveWorkflow((wf) => ({
      ...wf,
      nodes: wf.nodes.map((n) => (n.id === selectedNodeId ? updater(n) : n)),
    }));
  };

  const addPresetSwitchCase = (preset: 'ad' | 'lan' | 'cn' | 'cloak' | 'rebind' | 'client') => {
    if (!draft || !selectedNode || selectedNode.config.type !== 'switch') return;
    const id = `case_${Date.now().toString(36).slice(-5)}`;
    let nextCase: SwitchCase;
    if (preset === 'ad') {
      nextCase = {
        id,
        label: '广告拦截',
        condition: {
          logic: 'rule',
          field: 'qname',
          op: 'in_adblock',
          value: draft.resources.adblocks[0]?.id ?? '',
        },
      };
    } else if (preset === 'lan') {
      nextCase = {
        id,
        label: '局域网域名',
        condition: { logic: 'rule', field: 'qname_is_lan_tld', op: 'eq', value: true },
      };
    } else if (preset === 'cn') {
      nextCase = {
        id,
        label: '国内域名分流',
        condition: {
          logic: 'rule',
          field: 'qname',
          op: 'in_dataset',
          value: draft.resources.domain_sets[0]?.id ?? '',
        },
      };
    } else if (preset === 'cloak') {
      nextCase = {
        id,
        label: 'CNAME 广告伪装拦截',
        condition: {
          logic: 'rule',
          field: 'resp_adblock_cloak',
          op: 'in_adblock',
          value: draft.resources.adblocks[0]?.id ?? '',
        },
      };
    } else if (preset === 'rebind') {
      nextCase = {
        id,
        label: '私网地址防重绑定',
        condition: {
          logic: 'rule',
          field: 'resp_ip_class',
          op: 'in',
          value: ['private', 'loopback', 'link_local'],
        },
      };
    } else {
      nextCase = {
        id,
        label: '指定客户端分流',
        condition: {
          logic: 'rule',
          field: 'client_ip',
          op: 'in_cidr',
          value: ['192.168.1.0/24'],
        },
      };
    }
    patchSelectedNode((n) =>
      n.config.type === 'switch'
        ? { ...n, config: { ...n.config, cases: [...n.config.cases, nextCase] } }
        : n,
    );
  };

  const moveSwitchCase = (idx: number, delta: -1 | 1) => {
    patchSelectedNode((n) => {
      if (n.config.type !== 'switch') return n;
      const target = idx + delta;
      if (target < 0 || target >= n.config.cases.length) return n;
      const next = [...n.config.cases];
      [next[idx], next[target]] = [next[target], next[idx]];
      return { ...n, config: { ...n.config, cases: next } };
    });
  };

  const deleteSelectedNode = () => {
    if (!selectedNode) return;
    if (selectedNode.config.type === 'entry') {
      message.warning('请求入口节点不可删除');
      return;
    }
    updateActiveWorkflow((wf) => ({
      ...wf,
      nodes: wf.nodes.filter((n) => n.id !== selectedNode.id),
      edges: wf.edges.filter(
        (e) => e.from_node !== selectedNode.id && e.to_node !== selectedNode.id,
      ),
    }));
    setSelectedNodeId(null);
  };

  if (!draft) return <div className="section-card">加载流程编排中...</div>;

  return (
    <>
      <div className="section-card" style={{ padding: '14px 18px' }}>
        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            flexWrap: 'wrap',
            gap: 10,
          }}
        >
          <Space wrap size={8}>
            <Select
              style={{ width: 220 }}
              value={activeWfId}
              onChange={(v) => {
                setActiveWfId(v);
                setSelectedNodeId(null);
              }}
              options={draft.workflows.map((w) => ({
                value: w.id,
                label: `${w.name || '未命名流程'}${w.is_subflow ? ' · 子流程' : ''}`,
              }))}
            />
            <Button
              size="small"
              className="rigel-btn"
              icon={<Plus size={14} strokeWidth={1.75} />}
              onClick={() => setNewWfOpen(true)}
            >
              新建流程
            </Button>
            <Button
              size="small"
              className="rigel-btn"
              icon={<LayoutGrid size={14} strokeWidth={1.75} />}
              onClick={() => updateActiveWorkflow(autoLayoutWorkflow)}
            >
              自动排版
            </Button>
            <Button
              size="small"
              className="rigel-btn"
              icon={<Sparkles size={14} strokeWidth={1.75} />}
              onClick={() => applyPresetTemplate('simple')}
            >
              缓存转发模板
            </Button>
            <Button
              size="small"
              className="rigel-btn"
              icon={<GitBranch size={14} strokeWidth={1.75} />}
              onClick={() => applyPresetTemplate('dual')}
            >
              主备容灾模板
            </Button>
          </Space>

          <Space wrap size={8}>
            <Button
              className="rigel-btn"
              icon={<Route size={14} strokeWidth={1.75} />}
              onClick={() => setTestOpen(true)}
            >
              解析测试
            </Button>
            <Button
              className="rigel-btn"
              icon={<CheckCircle2 size={14} strokeWidth={1.75} />}
              loading={validating}
              onClick={handleValidate}
            >
              静态校验
            </Button>
            <Button
              className="rigel-btn rigel-btn-primary"
              icon={<Save size={14} strokeWidth={1.75} />}
              loading={saving}
              onClick={handleSave}
            >
              保存并热重载
            </Button>
          </Space>
        </div>

        <div
          style={{
            display: 'flex',
            flexWrap: 'wrap',
            gap: 6,
            marginTop: 12,
            paddingTop: 10,
            borderTop: '1px solid var(--line)',
            alignItems: 'center',
          }}
        >
          <span style={{ fontSize: 12, color: 'var(--faint)', marginRight: 4 }}>添加节点：</span>
          {(['rate_limit', 'switch', 'cache', 'query', 'optimize', 'transform', 'respond'] as const).map(
            (t) => (
              <button
                key={t}
                type="button"
                className="filter-pill"
                onClick={() => addNewNode(t)}
              >
                <Plus size={12} strokeWidth={1.75} />
                <span>{NODE_TYPE_META[t].label}</span>
              </button>
            ),
          )}
        </div>

        {highlightTrace && (
          <div
            style={{
              marginTop: 10,
              padding: '8px 12px',
              borderRadius: 10,
              background: 'var(--accent-soft)',
              border: '1px solid var(--accent-border)',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
            }}
          >
            <span style={{ fontSize: 12.5, color: 'var(--accent)', fontWeight: 500 }}>
              正在高亮解析路径：{highlightTrace.domain}（经过 {highlightTrace.hops.length} 个节点）
            </span>
            <Button size="small" type="text" icon={<X size={14} />} onClick={onClearTrace}>
              清除高亮
            </Button>
          </div>
        )}

        {validationMsg && (
          <div
            style={{
              marginTop: 10,
              padding: '8px 12px',
              borderRadius: 10,
              background: validationMsg.ok ? 'var(--success-soft)' : 'var(--danger-soft)',
              border: `1px solid ${validationMsg.ok ? 'rgba(45,147,112,0.3)' : 'rgba(220,78,88,0.4)'}`,
              fontSize: 12.5,
            }}
          >
            <div style={{ display: 'flex', alignItems: 'center', gap: 6, fontWeight: 500 }}>
              {validationMsg.ok ? (
                <CheckCircle2 size={14} style={{ color: 'var(--success)' }} />
              ) : (
                <AlertTriangle size={14} style={{ color: 'var(--danger)' }} />
              )}
              <span>{validationMsg.text}</span>
            </div>
            {(validationMsg.warnings ?? []).map((w, i) => (
              <div key={i} style={{ marginTop: 4, color: 'var(--warning)' }}>
                警告：{w}
              </div>
            ))}
          </div>
        )}
      </div>

      <div className="flow-canvas-wrap">
        <ReactFlow
          nodes={nodes}
          edges={edges}
          nodeTypes={NODE_TYPES}
          onNodesChange={onNodesChange}
          onEdgesChange={onEdgesChange}
          onConnect={handleConnect}
          onNodeDragStop={handleNodeDragStop}
          onNodeClick={(_, node) => setSelectedNodeId(node.id)}
          onEdgeClick={handleEdgeClick}
          fitView
        >
          <Background gap={18} size={1} />
          <Controls />
          <MiniMap pannable zoomable />
        </ReactFlow>
      </div>

      {/* Node Inspector Drawer */}
      <Drawer
        title={
          selectedNode
            ? `${NODE_TYPE_META[selectedNode.config.type]?.label ?? selectedNode.config.type} · ${
                selectedNode.label || NODE_TYPE_META[selectedNode.config.type]?.label
              }`
            : '节点属性'
        }
        width={520}
        open={Boolean(selectedNode)}
        onClose={() => setSelectedNodeId(null)}
        extra={
          selectedNode && selectedNode.config.type !== 'entry' ? (
            <Button
              size="small"
              className="rigel-btn rigel-btn-danger"
              icon={<Trash2 size={13} strokeWidth={1.75} />}
              onClick={deleteSelectedNode}
            >
              删除节点
            </Button>
          ) : null
        }
      >
        {selectedNode && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
            <div>
              <div style={{ fontSize: 12, color: 'var(--muted)', marginBottom: 4 }}>节点名称</div>
              <Input
                value={selectedNode.label}
                onChange={(e) => patchSelectedNode((n) => ({ ...n, label: e.target.value }))}
              />
            </div>

            {selectedNode.config.type === 'entry' && (
              <div>
                <div style={{ fontSize: 12, color: 'var(--muted)', marginBottom: 4 }}>关联查询日志</div>
                <Select
                  style={{ width: '100%' }}
                  value={selectedNode.config.log_store_id ?? undefined}
                  onChange={(v) =>
                    patchSelectedNode((n) => ({
                      ...n,
                      config: { type: 'entry', log_store_id: v ?? null },
                    }))
                  }
                  options={draft.resources.log_stores.map((l) => ({
                    value: l.id,
                    label: l.name || '本地查询日志',
                  }))}
                />
              </div>
            )}

            {selectedNode.config.type === 'rate_limit' && (
              <div>
                <div style={{ fontSize: 12, color: 'var(--muted)', marginBottom: 4 }}>速率限制策略</div>
                <Select
                  style={{ width: '100%' }}
                  value={selectedNode.config.rate_limit_id || undefined}
                  onChange={(v) =>
                    patchSelectedNode((n) => ({
                      ...n,
                      config: { type: 'rate_limit', rate_limit_id: v },
                    }))
                  }
                  options={draft.resources.rate_limits.map((r) => ({
                    value: r.id,
                    label: `${r.name || '速率限制'}（${r.mode === 'udp_rrl' ? 'UDP RRL' : '客户端 QPS'}）`,
                  }))}
                />
              </div>
            )}

            {selectedNode.config.type === 'cache' && (
              <div>
                <div style={{ fontSize: 12, color: 'var(--muted)', marginBottom: 4 }}>DNS 缓存实例</div>
                <Select
                  style={{ width: '100%' }}
                  value={selectedNode.config.cache_id || undefined}
                  onChange={(v) =>
                    patchSelectedNode((n) => ({
                      ...n,
                      config: { type: 'cache', cache_id: v },
                    }))
                  }
                  options={draft.resources.caches.map((c) => ({
                    value: c.id,
                    label: c.name || 'DNS 缓存',
                  }))}
                />
              </div>
            )}

            {selectedNode.config.type === 'optimize' && (
              <div>
                <div style={{ fontSize: 12, color: 'var(--muted)', marginBottom: 4 }}>IP 优选器</div>
                <Select
                  style={{ width: '100%' }}
                  value={selectedNode.config.optimizer_id || undefined}
                  onChange={(v) =>
                    patchSelectedNode((n) => ({
                      ...n,
                      config: { type: 'optimize', optimizer_id: v },
                    }))
                  }
                  options={draft.resources.optimizers.map((o) => ({
                    value: o.id,
                    label: o.name || 'IP 优选器',
                  }))}
                />
              </div>
            )}

            {selectedNode.config.type === 'query' && (
              <>
                <div>
                  <div style={{ fontSize: 12, color: 'var(--muted)', marginBottom: 4 }}>上游查询模式</div>
                  <Select
                    style={{ width: '100%' }}
                    value={selectedNode.config.strategy}
                    onChange={(v) =>
                      patchSelectedNode((n) =>
                        n.config.type === 'query'
                          ? { ...n, config: { ...n.config, strategy: v } }
                          : n,
                      )
                    }
                    options={[
                      { value: 'single', label: '单组转发' },
                      { value: 'hedged', label: '阶梯对冲' },
                      { value: 'race_merge', label: '多组竞速合并' },
                      { value: 'weighted', label: '加权负载均衡' },
                    ]}
                  />
                </div>
                {selectedNode.config.strategy === 'hedged' && (
                  <div>
                    <div style={{ fontSize: 12, color: 'var(--muted)', marginBottom: 4 }}>
                      对冲触发延迟
                    </div>
                    <InputNumber
                      style={{ width: '100%' }}
                      min={10}
                      max={10000}
                      addonAfter="ms"
                      value={selectedNode.config.hedge_delay_ms ?? 500}
                      onChange={(v) =>
                        patchSelectedNode((n) =>
                          n.config.type === 'query'
                            ? { ...n, config: { ...n.config, hedge_delay_ms: v ?? 500 } }
                            : n,
                        )
                      }
                    />
                  </div>
                )}
                <div>
                  <div style={{ fontSize: 12, color: 'var(--muted)', marginBottom: 4 }}>主用上游组</div>
                  <Select
                    mode="multiple"
                    style={{ width: '100%' }}
                    value={selectedNode.config.upstreams.map((u) => u.upstream_id)}
                    onChange={(ids) =>
                      patchSelectedNode((n) =>
                        n.config.type === 'query'
                          ? {
                              ...n,
                              config: {
                                ...n.config,
                                upstreams: ids.map((id) => ({ upstream_id: id, weight: 1 })),
                              },
                            }
                          : n,
                      )
                    }
                    options={draft.resources.upstreams.map((u) => ({
                      value: u.id,
                      label: u.name || u.id,
                    }))}
                  />
                </div>
                <div>
                  <div style={{ fontSize: 12, color: 'var(--muted)', marginBottom: 4 }}>
                    关联出口探针
                  </div>
                  <Select
                    mode="multiple"
                    allowClear
                    style={{ width: '100%' }}
                    placeholder="不关联探针"
                    value={selectedNode.config.egress_probe_ids ?? []}
                    onChange={(ids) =>
                      patchSelectedNode((n) =>
                        n.config.type === 'query'
                          ? { ...n, config: { ...n.config, egress_probe_ids: ids } }
                          : n,
                      )
                    }
                    options={(draft.resources.egress_probes ?? []).map((p) => ({
                      value: p.id,
                      label: p.dscp != null ? `${p.name || p.id} (DSCP ${p.dscp})` : p.name || p.id,
                    }))}
                  />
                </div>
                {(selectedNode.config.egress_probe_ids?.length ?? 0) > 0 && (
                  <div
                    style={{
                      padding: 10,
                      borderRadius: 10,
                      background: 'var(--surface-subtle)',
                      border: '1px solid var(--line)',
                      display: 'flex',
                      flexDirection: 'column',
                      gap: 8,
                    }}
                  >
                    <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                      <span style={{ fontSize: 12.5 }}>查询包套用探针出口绑定</span>
                      <Switch
                        size="small"
                        checked={Boolean(selectedNode.config.apply_probe_egress_binding)}
                        onChange={(v) =>
                          patchSelectedNode((n) =>
                            n.config.type === 'query'
                              ? { ...n, config: { ...n.config, apply_probe_egress_binding: v } }
                              : n,
                          )
                        }
                      />
                    </div>
                    {(selectedNode.config.egress_probe_ids?.length ?? 0) > 1 && (
                      <Space wrap>
                        <Select
                          size="small"
                          style={{ width: 120 }}
                          value={selectedNode.config.aggregate_mode || 'sync'}
                          options={[
                            { value: 'sync', label: '同步合并' },
                            { value: 'background', label: '后台合并' },
                          ]}
                          onChange={(v) =>
                            patchSelectedNode((n) =>
                              n.config.type === 'query'
                                ? { ...n, config: { ...n.config, aggregate_mode: v } }
                                : n,
                            )
                          }
                        />
                        <InputNumber
                          size="small"
                          min={0}
                          max={2000}
                          addonBefore="合并等待"
                          addonAfter="ms"
                          value={selectedNode.config.aggregate_window_ms ?? 30}
                          onChange={(v) =>
                            patchSelectedNode((n) =>
                              n.config.type === 'query'
                                ? { ...n, config: { ...n.config, aggregate_window_ms: v ?? 30 } }
                                : n,
                            )
                          }
                        />
                        <InputNumber
                          size="small"
                          min={1}
                          max={64}
                          addonBefore="最多合并"
                          addonAfter="IP"
                          value={selectedNode.config.max_merge_ips ?? 16}
                          onChange={(v) =>
                            patchSelectedNode((n) =>
                              n.config.type === 'query'
                                ? { ...n, config: { ...n.config, max_merge_ips: v ?? 16 } }
                                : n,
                            )
                          }
                        />
                      </Space>
                    )}
                  </div>
                )}
                <div>
                  <div style={{ fontSize: 12, color: 'var(--muted)', marginBottom: 4 }}>自定义路由标记</div>
                  <Input
                    value={selectedNode.config.route_label ?? ''}
                    placeholder="如 国内 / 海外"
                    onChange={(e) =>
                      patchSelectedNode((n) =>
                        n.config.type === 'query'
                          ? { ...n, config: { ...n.config, route_label: e.target.value || null } }
                          : n,
                      )
                    }
                  />
                </div>

                {/* Built-in Primary/Backup Health Check & Failover */}
                <div
                  style={{
                    padding: 12,
                    borderRadius: 12,
                    background: 'var(--surface-subtle)',
                    border: '1px solid var(--line)',
                    display: 'flex',
                    flexDirection: 'column',
                    gap: 10,
                  }}
                >
                  <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                    <span style={{ fontWeight: 550 }}>启用健康检查与故障转移</span>
                    <Switch
                      checked={Boolean(selectedNode.config.health?.enabled)}
                      onChange={(checked) =>
                        patchSelectedNode((n) =>
                          n.config.type === 'query'
                            ? {
                                ...n,
                                config: {
                                  ...n.config,
                                  health: {
                                    failure_threshold: 3,
                                    recovery_successes: 2,
                                    probe_interval_secs: 30,
                                    probe_domain: 'cloudflare.com',
                                    ...(n.config.health ?? {}),
                                    enabled: checked,
                                  },
                                },
                              }
                            : n,
                        )
                      }
                    />
                  </div>
                  {selectedNode.config.health?.enabled && (
                    <>
                      <div>
                        <div style={{ fontSize: 12, color: 'var(--muted)', marginBottom: 4 }}>
                          备用上游组
                        </div>
                        <Select
                          mode="multiple"
                          style={{ width: '100%' }}
                          placeholder="选择故障转移时接管的备用上游组"
                          value={(selectedNode.config.backup_upstreams ?? []).map(
                            (u) => u.upstream_id,
                          )}
                          onChange={(ids) =>
                            patchSelectedNode((n) =>
                              n.config.type === 'query'
                                ? {
                                    ...n,
                                    config: {
                                      ...n.config,
                                      backup_upstreams: ids.map((id) => ({
                                        upstream_id: id,
                                        weight: 1,
                                      })),
                                    },
                                  }
                                : n,
                            )
                          }
                          options={draft.resources.upstreams.map((u) => ({
                            value: u.id,
                            label: u.name || u.id,
                          }))}
                        />
                      </div>
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                        <span style={{ fontSize: 12.5 }}>故障转移时跳过父级缓存</span>
                        <Switch
                          size="small"
                          checked={selectedNode.config.skip_cache_on_failover ?? true}
                          onChange={(v) =>
                            patchSelectedNode((n) =>
                              n.config.type === 'query'
                                ? { ...n, config: { ...n.config, skip_cache_on_failover: v } }
                                : n,
                            )
                          }
                        />
                      </div>
                      <Space wrap>
                        <InputNumber
                          size="small"
                          min={1}
                          addonBefore="连续失败阈值"
                          value={selectedNode.config.health.failure_threshold}
                          onChange={(v) =>
                            patchSelectedNode((n) =>
                              n.config.type === 'query' && n.config.health
                                ? {
                                    ...n,
                                    config: {
                                      ...n.config,
                                      health: { ...n.config.health, failure_threshold: v ?? 3 },
                                    },
                                  }
                                : n,
                            )
                          }
                        />
                        <InputNumber
                          size="small"
                          min={5}
                          addonBefore="探测间隔"
                          addonAfter="秒"
                          value={selectedNode.config.health.probe_interval_secs}
                          onChange={(v) =>
                            patchSelectedNode((n) =>
                              n.config.type === 'query' && n.config.health
                                ? {
                                    ...n,
                                    config: {
                                      ...n.config,
                                      health: { ...n.config.health, probe_interval_secs: v ?? 30 },
                                    },
                                  }
                                : n,
                            )
                          }
                        />
                      </Space>
                      <Input
                        size="small"
                        addonBefore="探测域名"
                        value={selectedNode.config.health.probe_domain}
                        onChange={(e) =>
                          patchSelectedNode((n) =>
                            n.config.type === 'query' && n.config.health
                              ? {
                                  ...n,
                                  config: {
                                    ...n.config,
                                    health: { ...n.config.health, probe_domain: e.target.value },
                                  },
                                }
                              : n,
                          )
                        }
                      />

                      {selectedFailoverState && (
                        <div
                          style={{
                            paddingTop: 8,
                            borderTop: '1px solid var(--line)',
                            display: 'flex',
                            flexDirection: 'column',
                            gap: 8,
                          }}
                        >
                          <div style={{ fontSize: 12, color: 'var(--muted)' }}>
                            当前运行状态：
                            <Tag color={selectedFailoverState.degraded ? 'orange' : 'green'}>
                              {selectedFailoverState.degraded ? '已故障转移' : '主用正常'}
                            </Tag>
                          </div>
                          <Space size={6}>
                            {(
                              [
                                ['auto', '自动故障转移'],
                                ['force_primary', '锁定主用'],
                                ['force_secondary', '切换至备用'],
                              ] as const
                            ).map(([mode, label]) => (
                              <Button
                                key={mode}
                                size="small"
                                loading={switchingFailover}
                                className={`rigel-btn ${
                                  selectedFailoverState.mode === mode ? 'rigel-btn-primary' : ''
                                }`}
                                onClick={async () => {
                                  setSwitchingFailover(true);
                                  try {
                                    await api.setFailoverMode(activeWfId, selectedNode.id, mode);
                                    message.success(`已切换为「${label}」`);
                                    await onRefresh();
                                  } catch (err) {
                                    message.error(err instanceof Error ? err.message : '切换失败');
                                  } finally {
                                    setSwitchingFailover(false);
                                  }
                                }}
                              >
                                {label}
                              </Button>
                            ))}
                          </Space>
                        </div>
                      )}
                    </>
                  )}
                </div>
              </>
            )}

            {selectedNode.config.type === 'switch' && (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                  <span style={{ fontWeight: 550 }}>条件分支</span>
                  <Button
                    size="small"
                    className="rigel-btn"
                    icon={<Plus size={13} strokeWidth={1.75} />}
                    onClick={() => {
                      const nextCase: SwitchCase = {
                        id: `case_${Date.now().toString(36).slice(-5)}`,
                        label: '新建分支',
                        condition: { logic: 'rule', field: 'qname', op: 'suffix', value: '' },
                      };
                      patchSelectedNode((n) =>
                        n.config.type === 'switch'
                          ? { ...n, config: { ...n.config, cases: [...n.config.cases, nextCase] } }
                          : n,
                      );
                    }}
                  >
                    新增分支
                  </Button>
                </div>

                <div style={{ display: 'flex', flexWrap: 'wrap', gap: 5 }}>
                  {(
                    [
                      ['ad', '广告拦截'],
                      ['lan', '局域网域名'],
                      ['cn', '国内域名分流'],
                      ['cloak', 'CNAME 伪装'],
                      ['rebind', '防私网重绑定'],
                      ['client', '指定客户端'],
                    ] as const
                  ).map(([k, lbl]) => (
                    <button
                      key={k}
                      type="button"
                      className="filter-pill"
                      style={{ height: 26, fontSize: 11.5, padding: '0 10px' }}
                      onClick={() => addPresetSwitchCase(k)}
                    >
                      + {lbl}
                    </button>
                  ))}
                </div>

                {selectedNode.config.cases.map((c, idx, arr) => (
                  <div
                    key={c.id}
                    style={{
                      padding: 12,
                      borderRadius: 12,
                      border: '1px solid var(--card-border)',
                      background: 'var(--surface-subtle)',
                    }}
                  >
                    <div style={{ display: 'flex', gap: 6, marginBottom: 8, alignItems: 'center' }}>
                      <Input
                        size="small"
                        value={c.label}
                        placeholder="分支名称"
                        onChange={(e) =>
                          patchSelectedNode((n) => {
                            if (n.config.type !== 'switch') return n;
                            const next = [...n.config.cases];
                            next[idx] = { ...next[idx], label: e.target.value };
                            return { ...n, config: { ...n.config, cases: next } };
                          })
                        }
                      />
                      <Button
                        size="small"
                        type="text"
                        disabled={idx === 0}
                        icon={<ArrowUp size={13} strokeWidth={1.75} />}
                        onClick={() => moveSwitchCase(idx, -1)}
                        title="上移优先级"
                      />
                      <Button
                        size="small"
                        type="text"
                        disabled={idx === arr.length - 1}
                        icon={<ArrowDown size={13} strokeWidth={1.75} />}
                        onClick={() => moveSwitchCase(idx, 1)}
                        title="下移优先级"
                      />
                      <Button
                        size="small"
                        type="text"
                        danger
                        onClick={() =>
                          patchSelectedNode((n) =>
                            n.config.type === 'switch'
                              ? {
                                  ...n,
                                  config: {
                                    ...n.config,
                                    cases: n.config.cases.filter((_, i) => i !== idx),
                                  },
                                }
                              : n,
                          )
                        }
                      >
                        删除
                      </Button>
                    </div>
                    <ConditionEditor
                      expr={c.condition}
                      schema={schema}
                      config={draft}
                      onChange={(nextCond) =>
                        patchSelectedNode((n) => {
                          if (n.config.type !== 'switch') return n;
                          const next = [...n.config.cases];
                          next[idx] = { ...next[idx], condition: nextCond };
                          return { ...n, config: { ...n.config, cases: next } };
                        })
                      }
                    />
                  </div>
                ))}
              </div>
            )}

            {selectedNode.config.type === 'transform' && (
              <>
                <Space>
                  <InputNumber
                    addonBefore="最小 TTL"
                    addonAfter="秒"
                    min={0}
                    value={selectedNode.config.ttl_min ?? undefined}
                    onChange={(v) =>
                      patchSelectedNode((n) =>
                        n.config.type === 'transform'
                          ? { ...n, config: { ...n.config, ttl_min: v } }
                          : n,
                      )
                    }
                  />
                  <InputNumber
                    addonBefore="最大 TTL"
                    addonAfter="秒"
                    min={0}
                    value={selectedNode.config.ttl_max ?? undefined}
                    onChange={(v) =>
                      patchSelectedNode((n) =>
                        n.config.type === 'transform'
                          ? { ...n, config: { ...n.config, ttl_max: v } }
                          : n,
                      )
                    }
                  />
                </Space>
                <div>
                  <div style={{ fontSize: 12, color: 'var(--muted)', marginBottom: 4 }}>
                    移除 HTTPS/SVCB 参数
                  </div>
                  <Select
                    mode="tags"
                    style={{ width: '100%' }}
                    value={selectedNode.config.strip_svcb_params ?? []}
                    onChange={(vals) =>
                      patchSelectedNode((n) =>
                        n.config.type === 'transform'
                          ? { ...n, config: { ...n.config, strip_svcb_params: vals } }
                          : n,
                      )
                    }
                    options={SVCB_PARAM_OPTIONS.map((s) => ({ value: s, label: s }))}
                  />
                </div>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                  <span>CNAME 压平</span>
                  <Switch
                    checked={Boolean(selectedNode.config.flatten_cname)}
                    onChange={(v) =>
                      patchSelectedNode((n) =>
                        n.config.type === 'transform'
                          ? { ...n, config: { ...n.config, flatten_cname: v } }
                          : n,
                      )
                    }
                  />
                </div>
                <div>
                  <div style={{ fontSize: 12, color: 'var(--muted)', marginBottom: 4 }}>ECS 子网注入</div>
                  <Space direction="vertical" style={{ width: '100%' }} size={6}>
                    <Select
                      allowClear
                      style={{ width: '100%' }}
                      placeholder="不修改 ECS"
                      value={selectedNode.config.ecs?.mode ?? undefined}
                      onChange={(mode) =>
                        patchSelectedNode((n) => {
                          if (n.config.type !== 'transform') return n;
                          if (!mode) return { ...n, config: { ...n.config, ecs: null } };
                          return {
                            ...n,
                            config: {
                              ...n.config,
                              ecs: {
                                v4_mask: 24,
                                v6_mask: 56,
                                respect_privacy_zero: true,
                                allow_private_client: false,
                                ...(n.config.ecs ?? {}),
                                mode,
                              },
                            },
                          };
                        })
                      }
                      options={[
                        { value: 'probe', label: '引用出口探针' },
                        { value: 'preset', label: '静态预设子网' },
                        { value: 'strip_and_preset', label: '清除原 ECS 并预设' },
                        { value: 'client', label: '透传客户端网段' },
                        { value: 'strip', label: '剥离 ECS 选项' },
                      ]}
                    />
                    {selectedNode.config.ecs?.mode === 'probe' && (
                      <Select
                        style={{ width: '100%' }}
                        placeholder="选择出口探针"
                        value={selectedNode.config.ecs.probe_id ?? undefined}
                        onChange={(pid) =>
                          patchSelectedNode((n) =>
                            n.config.type === 'transform' && n.config.ecs
                              ? { ...n, config: { ...n.config, ecs: { ...n.config.ecs, probe_id: pid } } }
                              : n,
                          )
                        }
                        options={(draft.resources.egress_probes ?? []).map((p) => ({
                          value: p.id,
                          label: p.dscp != null ? `${p.name || p.id} (DSCP ${p.dscp})` : p.name || p.id,
                        }))}
                      />
                    )}
                    {(selectedNode.config.ecs?.mode === 'preset' ||
                      selectedNode.config.ecs?.mode === 'strip_and_preset') && (
                      <Input
                        placeholder="例如 114.114.114.0/24"
                        value={selectedNode.config.ecs.preset ?? ''}
                        onChange={(e) =>
                          patchSelectedNode((n) =>
                            n.config.type === 'transform' && n.config.ecs
                              ? { ...n, config: { ...n.config, ecs: { ...n.config.ecs, preset: e.target.value } } }
                              : n,
                          )
                        }
                      />
                    )}
                  </Space>
                </div>
                <div>
                  <div style={{ fontSize: 12, color: 'var(--muted)', marginBottom: 4 }}>
                    自动学习至域名集
                  </div>
                  <Select
                    mode="multiple"
                    allowClear
                    style={{ width: '100%' }}
                    value={Array.from(
                      new Set([
                        ...(selectedNode.config.learn_domain_set_id
                          ? [selectedNode.config.learn_domain_set_id]
                          : []),
                        ...(selectedNode.config.learn_domain_set_ids ?? []),
                      ]),
                    )}
                    onChange={(vals) =>
                      patchSelectedNode((n) =>
                        n.config.type === 'transform'
                          ? {
                              ...n,
                              config: {
                                ...n.config,
                                learn_domain_set_id: null,
                                learn_domain_set_ids: vals,
                              },
                            }
                          : n,
                      )
                    }
                    options={draft.resources.domain_sets
                      .filter((d) => d.kind === 'dynamic')
                      .map((d) => ({ value: d.id, label: d.name || d.id }))}
                  />
                </div>
                <div>
                  <div style={{ fontSize: 12, color: 'var(--muted)', marginBottom: 4 }}>学习原因标记</div>
                  <Input
                    placeholder="cn_non_cn_ip"
                    value={selectedNode.config.learn_reason ?? ''}
                    onChange={(e) =>
                      patchSelectedNode((n) =>
                        n.config.type === 'transform'
                          ? {
                              ...n,
                              config: {
                                ...n.config,
                                learn_reason: e.target.value || null,
                              },
                            }
                          : n,
                      )
                    }
                  />
                </div>
                <div>
                  <div style={{ fontSize: 12, color: 'var(--muted)', marginBottom: 4 }}>调用子流程</div>
                  <Select
                    allowClear
                    style={{ width: '100%' }}
                    value={selectedNode.config.call_subflow_id ?? undefined}
                    onChange={(v) =>
                      patchSelectedNode((n) =>
                        n.config.type === 'transform'
                          ? { ...n, config: { ...n.config, call_subflow_id: v ?? null } }
                          : n,
                      )
                    }
                    options={draft.workflows
                      .filter((w) => w.is_subflow && w.id !== activeWfId)
                      .map((w) => ({ value: w.id, label: w.name || w.id }))}
                  />
                </div>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                  <span>跳过父级缓存</span>
                  <Switch
                    checked={Boolean(selectedNode.config.skip_parent_cache)}
                    onChange={(v) =>
                      patchSelectedNode((n) =>
                        n.config.type === 'transform'
                          ? { ...n, config: { ...n.config, skip_parent_cache: v } }
                          : n,
                      )
                    }
                  />
                </div>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                  <span>丢弃已有响应</span>
                  <Switch
                    checked={Boolean(selectedNode.config.drop_resp)}
                    onChange={(v) =>
                      patchSelectedNode((n) =>
                        n.config.type === 'transform'
                          ? { ...n, config: { ...n.config, drop_resp: v } }
                          : n,
                      )
                    }
                  />
                </div>
              </>
            )}

            {selectedNode.config.type === 'respond' && (
              <>
                <div>
                  <div style={{ fontSize: 12, color: 'var(--muted)', marginBottom: 4 }}>响应模式</div>
                  <Select
                    style={{ width: '100%' }}
                    value={selectedNode.config.mode}
                    onChange={(v) =>
                      patchSelectedNode((n) =>
                        n.config.type === 'respond' ? { ...n, config: { ...n.config, mode: v } } : n,
                      )
                    }
                    options={[
                      { value: 'passthrough', label: '透传当前响应' },
                      { value: 'local_dns', label: '局域网本地解析' },
                      { value: 'auth_zone', label: '权威区域应答' },
                      { value: 'adblock_rewrite', label: '广告规则拦截与改写' },
                      { value: 'reject', label: '指定状态码拒答' },
                      { value: 'black_hole', label: '黑洞地址响应' },
                      { value: 'static_rr', label: '静态记录响应' },
                      { value: 'drop', label: '静默丢弃' },
                    ]}
                  />
                </div>
                {selectedNode.config.mode === 'auth_zone' && (
                  <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                    <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                      <span style={{ fontSize: 12.5 }}>纯权威模式</span>
                      <Switch
                        size="small"
                        checked={Boolean(selectedNode.config.authoritative_only)}
                        onChange={(v) =>
                          patchSelectedNode((n) =>
                            n.config.type === 'respond'
                              ? { ...n, config: { ...n.config, authoritative_only: v } }
                              : n,
                          )
                        }
                      />
                    </div>
                    <div>
                      <div style={{ fontSize: 12, color: 'var(--muted)', marginBottom: 4 }}>
                        智能视图映射
                      </div>
                      {Object.entries(selectedNode.config.view_ip_sets ?? {}).map(([vName, setId], vIdx) => (
                        <div key={vIdx} style={{ display: 'flex', gap: 6, marginBottom: 6 }}>
                          <Input
                            size="small"
                            style={{ width: 110 }}
                            placeholder="视图名"
                            defaultValue={vName}
                            onBlur={(e) => {
                              const nextKey = e.target.value.trim();
                              if (!nextKey || nextKey === vName) return;
                              patchSelectedNode((n) => {
                                if (n.config.type !== 'respond') return n;
                                const nextMap: Record<string, string> = {};
                                for (const [k, val] of Object.entries(n.config.view_ip_sets ?? {})) {
                                  nextMap[k === vName ? nextKey : k] = val;
                                }
                                return { ...n, config: { ...n.config, view_ip_sets: nextMap } };
                              });
                            }}
                          />
                          <Select
                            size="small"
                            style={{ flex: 1 }}
                            value={setId}
                            onChange={(nextSet) =>
                              patchSelectedNode((n) => {
                                if (n.config.type !== 'respond') return n;
                                const nextMap = { ...(n.config.view_ip_sets ?? {}) };
                                nextMap[vName] = nextSet;
                                return { ...n, config: { ...n.config, view_ip_sets: nextMap } };
                              })
                            }
                            options={draft.resources.ip_sets.map((s) => ({
                              value: s.id,
                              label: s.name || s.id,
                            }))}
                          />
                          <Button
                            size="small"
                            type="text"
                            danger
                            onClick={() =>
                              patchSelectedNode((n) => {
                                if (n.config.type !== 'respond') return n;
                                const nextMap = { ...(n.config.view_ip_sets ?? {}) };
                                delete nextMap[vName];
                                return { ...n, config: { ...n.config, view_ip_sets: nextMap } };
                              })
                            }
                          >
                            删除
                          </Button>
                        </div>
                      ))}
                      {draft.resources.ip_sets.length > 0 && (
                        <Button
                          size="small"
                          className="rigel-btn"
                          onClick={() => {
                            const key = `view_${Object.keys(selectedNode.config.type === 'respond' ? selectedNode.config.view_ip_sets ?? {} : {}).length + 1}`;
                            patchSelectedNode((n) => {
                              if (n.config.type !== 'respond') return n;
                              return {
                                ...n,
                                config: {
                                  ...n.config,
                                  view_ip_sets: {
                                    ...(n.config.view_ip_sets ?? {}),
                                    [key]: draft.resources.ip_sets[0].id,
                                  },
                                },
                              };
                            });
                          }}
                        >
                          新增视图映射
                        </Button>
                      )}
                    </div>
                  </div>
                )}
                {selectedNode.config.mode === 'local_dns' && (
                  <Select
                    style={{ width: '100%' }}
                    placeholder="选择本地解析资源"
                    value={selectedNode.config.local_dns_id ?? undefined}
                    onChange={(v) =>
                      patchSelectedNode((n) =>
                        n.config.type === 'respond'
                          ? { ...n, config: { ...n.config, local_dns_id: v } }
                          : n,
                      )
                    }
                    options={draft.resources.local_dns.map((l) => ({
                      value: l.id,
                      label: l.name || l.id,
                    }))}
                  />
                )}
                {selectedNode.config.mode === 'adblock_rewrite' && (
                  <Select
                    style={{ width: '100%' }}
                    placeholder="选择广告过滤规则"
                    value={selectedNode.config.adblock_id ?? undefined}
                    onChange={(v) =>
                      patchSelectedNode((n) =>
                        n.config.type === 'respond'
                          ? { ...n, config: { ...n.config, adblock_id: v } }
                          : n,
                      )
                    }
                    options={draft.resources.adblocks.map((a) => ({
                      value: a.id,
                      label: a.name || a.id,
                    }))}
                  />
                )}
                {(selectedNode.config.mode === 'reject' ||
                  selectedNode.config.mode === 'adblock_rewrite') && (
                  <Space>
                    <Select
                      style={{ width: 150 }}
                      value={selectedNode.config.rcode ?? 'NXDOMAIN'}
                      onChange={(v) =>
                        patchSelectedNode((n) =>
                          n.config.type === 'respond'
                            ? { ...n, config: { ...n.config, rcode: v } }
                            : n,
                        )
                      }
                      options={['NXDOMAIN', 'REFUSED', 'NOERROR', 'SERVFAIL'].map((r) => ({
                        value: r,
                        label: r,
                      }))}
                    />
                    <Select
                      style={{ width: 160 }}
                      allowClear
                      placeholder="EDE 扩展错误码"
                      value={selectedNode.config.ede_code ?? undefined}
                      onChange={(v) =>
                        patchSelectedNode((n) =>
                          n.config.type === 'respond'
                            ? { ...n, config: { ...n.config, ede_code: v ?? null } }
                            : n,
                        )
                      }
                      options={[
                        { value: 'blocked', label: '已拦截 (EDE 15)' },
                        { value: 'filtered', label: '已过滤 (EDE 17)' },
                        { value: 'prohibited', label: '禁止访问 (EDE 18)' },
                        { value: 'not_supported', label: '不支持 (EDE 21)' },
                      ]}
                    />
                  </Space>
                )}
              </>
            )}
          </div>
        )}
      </Drawer>

      {/* Integrated Resolve Test Drawer */}
      <Drawer
        title="DNS 解析测试与路径高亮"
        width={460}
        open={testOpen}
        onClose={() => setTestOpen(false)}
      >
        <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
          <Input
            addonBefore="域名"
            value={testDomain}
            onChange={(e) => setTestDomain(e.target.value)}
            onPressEnter={runResolveTest}
            placeholder="输入要测试的域名"
          />
          <Space style={{ width: '100%' }}>
            <Select
              style={{ width: 110 }}
              value={testQtype}
              onChange={setTestQtype}
              options={QTYPE_OPTIONS.map((t) => ({ value: t, label: t }))}
            />
            <Select
              style={{ width: 110 }}
              value={testProtocol}
              onChange={setTestProtocol}
              options={PROTOCOL_OPTIONS}
            />
            <Input
              style={{ flex: 1 }}
              value={testClientIp}
              onChange={(e) => setTestClientIp(e.target.value)}
              placeholder="模拟客户端 IP"
            />
          </Space>
          <Button
            className="rigel-btn rigel-btn-primary"
            icon={<Play size={14} strokeWidth={1.75} />}
            loading={testLoading}
            onClick={runResolveTest}
          >
            执行测试并在画布高亮
          </Button>

          {testResult && (
            <div
              style={{
                padding: 14,
                borderRadius: 12,
                background: 'var(--surface-subtle)',
                border: '1px solid var(--line)',
                display: 'flex',
                flexDirection: 'column',
                gap: 10,
              }}
            >
              <Space wrap size={6}>
                <Tag color={testResult.rcode === 'NOERROR' ? 'green' : 'orange'}>
                  {testResult.rcode}
                </Tag>
                <Tag>{formatLatency(testResult.latency_ms)}</Tag>
                {testResult.cache_hit && <Tag color="cyan">缓存命中</Tag>}
                {testResult.blocked && <Tag color="red">已拦截</Tag>}
                {testResult.device_name && <Tag color="blue">{testResult.device_name}</Tag>}
                {testResult.ede_codes.map((c) => (
                  <Tag key={c} color="gold">
                    EDE {c}
                  </Tag>
                ))}
              </Space>

              {testResult.answers.length > 0 && (
                <div className="mono" style={{ fontSize: 12 }}>
                  {testResult.answers.map((a, idx) => (
                    <div key={idx}>
                      {a.name} {a.ttl} IN {a.type} {a.data}
                    </div>
                  ))}
                </div>
              )}

              {testResult.trace.length > 0 && (
                <div style={{ display: 'flex', flexDirection: 'column', gap: 5 }}>
                  <div style={{ fontSize: 12, fontWeight: 550 }}>经过节点</div>
                  {testResult.trace.map((hop, idx) => {
                    const wf = draft.workflows.find((w) => w.id === hop.workflow);
                    const nd = wf?.nodes.find((n) => n.id === hop.node_id);
                    const nLabel = nd?.label || NODE_TYPE_META[hop.node_type]?.label || hop.node_type;
                    return (
                      <div
                        key={idx}
                        style={{
                          display: 'flex',
                          justifyContent: 'space-between',
                          fontSize: 12,
                          padding: '5px 8px',
                          borderRadius: 8,
                          background: 'var(--surface-card)',
                          border: '1px solid var(--line)',
                        }}
                      >
                        <span>{nLabel}</span>
                        <span className="numeric" style={{ color: 'var(--faint)' }}>
                          {formatLatency(hop.elapsed_us / 1000)}
                        </span>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          )}
        </div>
      </Drawer>

      {/* New Workflow Modal (auto-generates internal ID, user only enters Chinese name) */}
      <Modal
        title="新建工作流"
        open={newWfOpen}
        onCancel={() => setNewWfOpen(false)}
        onOk={createWorkflow}
        okText="创建"
      >
        <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
          <Input
            placeholder="输入流程名称，如 访客网络分流"
            value={newWfName}
            onChange={(e) => setNewWfName(e.target.value)}
          />
          <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
            <Switch checked={newWfSubflow} onChange={setNewWfSubflow} />
            <span>设为子流程</span>
          </div>
        </div>
      </Modal>
    </>
  );
}
