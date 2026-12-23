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
  CheckCircle2,
  GitBranch,
  LayoutGrid,
  Plus,
  Save,
  Sparkles,
  Trash2,
  X,
} from 'lucide-react';
import { api } from '../lib/api';
import type {
  ConditionExpr,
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

interface Props {
  config: RigelConfig | null;
  schema: SchemaCatalog | null;
  overview: OverviewResponse | null;
  dark: boolean;
  highlightTrace: HighlightTraceState | null;
  onClearTrace: () => void;
  onSaveConfig: (next: RigelConfig, reload?: boolean) => Promise<boolean>;
}

const NODE_TYPE_META: Record<string, { label: string; color: string }> = {
  entry: { label: '请求入口', color: '#3f78d0' },
  rate_limit: { label: '限速防护', color: '#dc9221' },
  switch: { label: '条件分支', color: '#5e71d2' },
  cache: { label: '缓存控制', color: '#2d9370' },
  query: { label: '上游查询', color: '#2563eb' },
  optimize: { label: '优选优化', color: '#0891b2' },
  transform: { label: '改写动作', color: '#7c3aed' },
  respond: { label: '应答终点', color: '#dc4e58' },
};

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
        ...(cfg.cases ?? []).map((c) => ({ id: c.id, label: c.label || c.id })),
        { id: 'default', label: '默认分支' },
      ];
    case 'cache':
      return [
        { id: 'hit', label: '命中' },
        { id: 'miss', label: '未命中' },
      ];
    case 'query':
      return [
        { id: 'ok', label: '成功' },
        { id: 'error', label: '失败' },
        { id: 'degraded', label: '切备' },
      ];
    case 'respond':
      return [];
  }
}

function summarizeNode(cfg: NodeConfig): string {
  switch (cfg.type) {
    case 'entry':
      return cfg.log_store_id ? `日志库：${cfg.log_store_id}` : '未绑定日志库';
    case 'rate_limit':
      return `规则：${cfg.rate_limit_id || '未选择'}`;
    case 'switch':
      return `${cfg.cases?.length ?? 0} 个条件分支 + 默认`;
    case 'cache':
      return `缓存：${cfg.cache_id || '未选择'}`;
    case 'query': {
      const ups = (cfg.upstreams ?? []).map((u) => u.upstream_id).join(', ') || '未选择';
      const st =
        cfg.strategy === 'race_merge'
          ? '竞速合并'
          : cfg.strategy === 'weighted'
            ? '加权轮询'
            : '单组查询';
      return `${st} · ${ups}`;
    }
    case 'optimize':
      return `优选器：${cfg.optimizer_id || '未选择'}`;
    case 'transform': {
      const parts: string[] = [];
      if (cfg.ttl_min != null || cfg.ttl_max != null) parts.push('TTL 钳制');
      if (cfg.ecs) parts.push('ECS');
      if (cfg.filter_rdata) parts.push('过滤 IP');
      if (cfg.strip_svcb_params?.length) parts.push('剥离 SVCB');
      if (cfg.learn_domain_set_id) parts.push(`学习→${cfg.learn_domain_set_id}`);
      if (cfg.call_subflow_id) parts.push(`子流程→${cfg.call_subflow_id}`);
      if (cfg.skip_parent_cache) parts.push('跳过父缓存');
      return parts.length ? parts.join(' / ') : '无改写项';
    }
    case 'respond': {
      const map: Record<string, string> = {
        passthrough: '透传响应',
        local_dns: `本地解析 (${cfg.local_dns_id || '-'})`,
        adblock_rewrite: `广告改写/拦截 (${cfg.adblock_id || '-'})`,
        reject: `拒答 ${cfg.rcode || 'REFUSED'}`,
        black_hole: '黑洞 IP',
        static_rr: '静态记录',
        drop: '静默丢弃',
      };
      return map[cfg.mode] ?? cfg.mode;
    }
  }
}

interface RigelNodeData extends Record<string, unknown> {
  wfNode: WorkflowNode;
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
        {data.degraded && <Tag color="orange" style={{ margin: 0 }}>切备</Tag>}
        {data.traced && data.traceElapsedUs != null && (
          <span className="numeric" style={{ fontSize: 11, color: 'var(--accent)' }}>
            {data.traceElapsedUs} µs
          </span>
        )}
      </div>
      <div className="rf-node-body">
        <div style={{ fontWeight: 600, color: 'var(--ink)', fontSize: 13 }}>
          {wfNode.label || wfNode.id}
        </div>
        <div className="mono" style={{ fontSize: 11, color: 'var(--faint)' }}>
          {wfNode.id}
        </div>
        <div style={{ marginTop: 4, fontSize: 12 }}>{summarizeNode(wfNode.config)}</div>
      </div>
      {ports.length > 0 && (
        <div className="rf-node-ports">
          {ports.map((p) => (
            <div className="rf-port-row" key={p.id}>
              <span>{p.label}</span>
              <Handle
                type="source"
                position={Position.Right}
                id={p.id}
                style={{ right: -6 }}
              />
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
            id: 'case_1',
            label: '分支条件',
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

  if (expr.logic === 'all' || expr.logic === 'any') {
    return (
      <div className="cond-group">
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 6 }}>
          <Select
            size="small"
            style={{ width: 140 }}
            value={expr.logic}
            onChange={(v) => onChange({ logic: v as 'all' | 'any', items: expr.items })}
            options={[
              { value: 'all', label: '满足全部 (AND)' },
              { value: 'any', label: '满足任一 (OR)' },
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
              加条件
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
                加子组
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
          <Tag color="orange">取反 (NOT)</Tag>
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

  // Leaf rule
  const fieldDef = fields.find((f) => f.id === expr.field);
  const availOps = fieldDef?.operators ?? ['eq', 'in', 'suffix', 'contains', 'regex'];

  const renderValueControl = () => {
    if (expr.op === 'in_adblock' || expr.op === 'not_in_adblock') {
      return (
        <Select
          size="small"
          style={{ width: '100%' }}
          placeholder="选择广告规则资源"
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
    if (expr.op === 'classifier_group') {
      return (
        <Space style={{ width: '100%' }}>
          <Select
            size="small"
            style={{ width: 160 }}
            placeholder="分流规则集"
            value={expr.extra ?? undefined}
            onChange={(v) => onChange({ ...expr, extra: v })}
            options={config.resources.domain_sets
              .filter((d) => d.kind === 'classifier')
              .map((d) => ({ value: d.id, label: d.name || d.id }))}
          />
          <Select
            size="small"
            style={{ width: 110 }}
            value={typeof expr.value === 'string' ? expr.value : 'cn'}
            onChange={(v) => onChange({ ...expr, value: v })}
            options={[
              { value: 'cn', label: '国内 (cn)' },
              { value: 'foreign', label: '海外 (foreign)' },
            ]}
          />
        </Space>
      );
    }
    if (fieldDef?.value_kind === 'boolean') {
      return (
        <Select
          size="small"
          style={{ width: '100%' }}
          value={Boolean(expr.value)}
          onChange={(v) => onChange({ ...expr, value: v })}
          options={[
            { value: true, label: '是 (true)' },
            { value: false, label: '否 (false)' },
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
              placeholder="选择 ASN 映射 IP 规则集"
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
    if (fieldDef?.value_kind === 'string_list') {
      const arr = Array.isArray(expr.value)
        ? expr.value.map(String)
        : typeof expr.value === 'string' && expr.value
          ? [expr.value]
          : [];
      return (
        <Select
          size="small"
          mode="tags"
          style={{ width: '100%' }}
          value={arr}
          placeholder="输入后回车添加多项"
          onChange={(vals) => onChange({ ...expr, value: vals })}
        />
      );
    }
    return (
      <Input
        size="small"
        value={Array.isArray(expr.value) ? expr.value.join(', ') : String(expr.value ?? '')}
        placeholder={
          expr.op === 'regex' || expr.op === 'not_regex'
            ? '输入 Rust 线性时间正则表达式，如 ^api-[0-9]+\\.example\\.com$'
            : '输入匹配值'
        }
        onChange={(e) => onChange({ ...expr, value: e.target.value })}
      />
    );
  };

  return (
    <div className="cond-leaf">
      <div style={{ display: 'flex', gap: 6, alignItems: 'center', flexWrap: 'wrap' }}>
        <Select
          size="small"
          style={{ flex: 1, minWidth: 130 }}
          value={expr.field}
          showSearch
          optionFilterProp="label"
          onChange={(f) => {
            const nextField = fields.find((x) => x.id === f);
            const nextOp = nextField?.operators[0] ?? 'eq';
            onChange({
              logic: 'rule',
              field: f,
              op: nextOp,
              value: nextField?.value_kind === 'boolean' ? true : '',
            });
          }}
          options={fields.map((f) => ({ value: f.id, label: `${f.label} (${f.group})` }))}
        />
        <Select
          size="small"
          style={{ width: 130 }}
          value={expr.op}
          onChange={(op) => onChange({ ...expr, op })}
          options={availOps.map((o) => ({ value: o, label: opLabelMap.get(o) ?? o }))}
        />
        {depth < 2 && (
          <Space size={2}>
            <Button
              size="small"
              type="text"
              onClick={() => onChange({ logic: 'all', items: [expr] })}
              title="转为 AND 组合"
            >
              AND
            </Button>
            <Button
              size="small"
              type="text"
              onClick={() => onChange({ logic: 'not', item: expr })}
              title="取反"
            >
              NOT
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
  onSaveConfig,
}: Props) {
  const [draft, setDraft] = useState<RigelConfig | null>(null);
  const [activeWfId, setActiveWfId] = useState<string>('');
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [validating, setValidating] = useState(false);
  const [validationMsg, setValidationMsg] = useState<{
    ok: boolean;
    text: string;
    warnings?: string[];
  } | null>(null);
  const [newWfOpen, setNewWfOpen] = useState(false);
  const [newWfId, setNewWfId] = useState('');
  const [newWfName, setNewWfName] = useState('');
  const [newWfSubflow, setNewWfSubflow] = useState(false);

  // Sync draft when config loads or changes from server
  useEffect(() => {
    if (!config) return;
    setDraft(structuredClone(config));
    setActiveWfId((prev) =>
      prev && config.workflows.some((w) => w.id === prev)
        ? prev
        : config.workflows[0]?.id ?? '',
    );
  }, [config]);

  // If user jumped from Overview/Logs trace, switch to that workflow automatically
  useEffect(() => {
    if (highlightTrace?.workflowId && draft?.workflows.some((w) => w.id === highlightTrace.workflowId)) {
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
      if (f.degraded && f.workflow_id === activeWfId) {
        s.add(f.node_id);
      }
    }
    return s;
  }, [overview, activeWfId]);

  const traceNodeMap = useMemo(() => {
    const m = new Map<string, number>();
    if (!highlightTrace || highlightTrace.workflowId !== activeWfId) return m;
    for (const hop of highlightTrace.hops) {
      if (hop.workflow === activeWfId) {
        m.set(hop.node_id, hop.elapsed_us);
      }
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
    if (!activeWf) return [];
    return activeWf.nodes.map((n) => ({
      id: n.id,
      type: 'rigelNode',
      position: { x: n.position?.x ?? 80, y: n.position?.y ?? 80 },
      data: {
        wfNode: n,
        degraded: degradedNodeSet.has(n.id),
        traced: traceNodeMap.has(n.id),
        traceElapsedUs: traceNodeMap.get(n.id),
      },
    }));
  }, [activeWf, degradedNodeSet, traceNodeMap]);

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
            ? { ...n, position: { x: Math.round(node.position.x), y: Math.round(node.position.y) } }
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
      const edgeId = `e_${conn.source}_${fromPort}_${conn.target}_${Date.now() % 10000}`;
      updateActiveWorkflow((wf) => {
        // One outgoing edge per port: replace existing edge on the same (from_node, from_port)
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
      Modal.confirm({
        title: '删除连线',
        content: `确认删除连线 ${edge.source} (${edge.sourceHandle ?? 'out'}) → ${edge.target}？`,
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
    [updateActiveWorkflow],
  );

  const addNewNode = (type: NodeConfig['type']) => {
    if (!draft || !activeWf) return;
    if (type === 'entry' && activeWf.nodes.some((n) => n.config.type === 'entry')) {
      message.warning('每个工作流仅允许一个请求入口节点');
      return;
    }
    const id = `${type}_${Date.now().toString(36).slice(-4)}`;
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
    const cache0 = draft.resources.caches[0]?.id ?? '';
    const ad0 = draft.resources.adblocks[0]?.id ?? '';
    const log0 = draft.resources.log_stores[0]?.id ?? null;
    if (!up0) {
      message.warning('请先在“资源管理 -> 上游服务器”中创建至少一个上游组');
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
              ? [{ id: 'cache_1', label: '响应缓存', position: { x: 320, y: 180 }, config: { type: 'cache' as const, cache_id: cache0 } }]
              : []),
            {
              id: 'query_1',
              label: '上游查询',
              position: { x: 600, y: 200 },
              config: { type: 'query', strategy: 'single', upstreams: [{ upstream_id: up0, weight: 1 }] },
            },
            { id: 'resp_1', label: '透传返回', position: { x: 900, y: 180 }, config: { type: 'respond', mode: 'passthrough' } },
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
          const up1 = draft.resources.upstreams[1]?.id ?? up0;
          const nodesList: WorkflowNode[] = [
            { id: 'entry', label: '请求入口', position: { x: 40, y: 200 }, config: { type: 'entry', log_store_id: log0 } },
            {
              id: 'sw',
              label: '广告与分流',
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
                    label: '拦截返回',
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
              label: '主上游查询',
              position: { x: 640, y: 220 },
              config: {
                type: 'query',
                strategy: 'single',
                upstreams: [{ upstream_id: up0, weight: 1 }],
                health: {
                  enabled: true,
                  failure_threshold: 3,
                  recovery_successes: 2,
                  probe_interval_secs: 30,
                  probe_domain: 'cloudflare.com',
                },
              },
            },
            {
              id: 'q_backup',
              label: '备线查询',
              position: { x: 940, y: 340 },
              config: { type: 'query', strategy: 'single', upstreams: [{ upstream_id: up1, weight: 1 }] },
            },
            { id: 'resp_ok', label: '正常返回', position: { x: 1200, y: 220 }, config: { type: 'respond', mode: 'passthrough' } },
          ];
          const edgesList: WorkflowEdge[] = [
            { id: 'e1', from_node: 'entry', from_port: 'out', to_node: 'sw' },
            ...(ad0 ? [{ id: 'e2', from_node: 'sw', from_port: 'ad', to_node: 'resp_ad' }] : []),
            { id: 'e3', from_node: 'sw', from_port: 'default', to_node: 'q_main' },
            { id: 'e4', from_node: 'q_main', from_port: 'ok', to_node: 'resp_ok' },
            { id: 'e5', from_node: 'q_main', from_port: 'degraded', to_node: 'q_backup' },
            { id: 'e6', from_node: 'q_main', from_port: 'error', to_node: 'q_backup' },
            { id: 'e7', from_node: 'q_backup', from_port: 'ok', to_node: 'resp_ok' },
            { id: 'e8', from_node: 'q_backup', from_port: 'error', to_node: 'resp_ok' },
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
          text: '静态校验通过：所有工作流均为合法 DAG，引用与正则语法有效',
          warnings: res.validation?.warnings ?? [],
        });
      } else {
        setValidationMsg({ ok: false, text: res.error || '配置校验未通过' });
      }
    } catch (err) {
      setValidationMsg({
        ok: false,
        text: err instanceof Error ? err.message : '校验接口异常',
      });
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
    const id = newWfId.trim();
    if (!id || draft.workflows.some((w) => w.id === id)) {
      message.error('工作流 ID 不能为空且不可重复');
      return;
    }
    const wf: WorkflowConfig = {
      id,
      name: newWfName.trim() || id,
      is_subflow: newWfSubflow,
      nodes: [
        {
          id: 'entry',
          label: '请求入口',
          position: { x: 60, y: 180 },
          config: { type: 'entry', log_store_id: null },
        },
        {
          id: 'resp',
          label: '透传返回',
          position: { x: 420, y: 180 },
          config: { type: 'respond', mode: 'passthrough' },
        },
      ],
      edges: [{ id: 'e1', from_node: 'entry', from_port: 'out', to_node: 'resp' }],
    };
    setDraft({ ...draft, workflows: [...draft.workflows, wf] });
    setActiveWfId(id);
    setNewWfOpen(false);
    setNewWfId('');
    setNewWfName('');
    setNewWfSubflow(false);
  };

  const selectedNode = useMemo(
    () => activeWf?.nodes.find((n) => n.id === selectedNodeId) ?? null,
    [activeWf, selectedNodeId],
  );

  const patchSelectedNode = (updater: (node: WorkflowNode) => WorkflowNode) => {
    if (!selectedNodeId) return;
    updateActiveWorkflow((wf) => ({
      ...wf,
      nodes: wf.nodes.map((n) => (n.id === selectedNodeId ? updater(n) : n)),
    }));
  };

  const deleteSelectedNode = () => {
    if (!selectedNode) return;
    if (selectedNode.config.type === 'entry') {
      message.warning('入口节点不可删除');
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

  if (!draft) return <div className="section-card">加载编排数据中...</div>;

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
                label: `${w.name || w.id}${w.is_subflow ? ' [子流程]' : ''}`,
              }))}
            />
            <Button
              size="small"
              className="rigel-btn"
              icon={<Plus size={14} />}
              onClick={() => setNewWfOpen(true)}
            >
              新建流程
            </Button>
            <Button
              size="small"
              className="rigel-btn"
              icon={<LayoutGrid size={14} />}
              onClick={() => updateActiveWorkflow(autoLayoutWorkflow)}
            >
              自动排版
            </Button>
            <Button
              size="small"
              className="rigel-btn"
              icon={<Sparkles size={14} />}
              onClick={() => applyPresetTemplate('simple')}
            >
              缓存转发模板
            </Button>
            <Button
              size="small"
              className="rigel-btn"
              icon={<GitBranch size={14} />}
              onClick={() => applyPresetTemplate('dual')}
            >
              主备容灾模板
            </Button>
          </Space>

          <Space wrap size={8}>
            <Button
              className="rigel-btn"
              icon={<CheckCircle2 size={14} />}
              loading={validating}
              onClick={handleValidate}
            >
              静态校验
            </Button>
            <Button
              className="rigel-btn rigel-btn-primary"
              icon={<Save size={14} />}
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
                <Plus size={12} />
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
              正在高亮诊断路径：{highlightTrace.domain}（经过 {highlightTrace.hops.length} 个节点）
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

      <Drawer
        title={
          selectedNode
            ? `${NODE_TYPE_META[selectedNode.config.type]?.label ?? selectedNode.config.type} · ${selectedNode.label || selectedNode.id}`
            : '节点属性'
        }
        width={480}
        open={Boolean(selectedNode)}
        onClose={() => setSelectedNodeId(null)}
        extra={
          selectedNode && selectedNode.config.type !== 'entry' ? (
            <Button
              size="small"
              className="rigel-btn rigel-btn-danger"
              icon={<Trash2 size={13} />}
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
              <div style={{ fontSize: 12, color: 'var(--muted)', marginBottom: 4 }}>节点显示名称</div>
              <Input
                value={selectedNode.label}
                onChange={(e) =>
                  patchSelectedNode((n) => ({ ...n, label: e.target.value }))
                }
              />
            </div>

            {selectedNode.config.type === 'entry' && (
              <div>
                <div style={{ fontSize: 12, color: 'var(--muted)', marginBottom: 4 }}>绑定查询日志库</div>
                <Select
                  style={{ width: '100%' }}
                  allowClear
                  placeholder="不记录查询日志"
                  value={selectedNode.config.log_store_id ?? undefined}
                  onChange={(v) =>
                    patchSelectedNode((n) => ({
                      ...n,
                      config: { type: 'entry', log_store_id: v ?? null },
                    }))
                  }
                  options={draft.resources.log_stores.map((l) => ({
                    value: l.id,
                    label: l.name || l.id,
                  }))}
                />
              </div>
            )}

            {selectedNode.config.type === 'rate_limit' && (
              <div>
                <div style={{ fontSize: 12, color: 'var(--muted)', marginBottom: 4 }}>绑定限速防护策略</div>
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
                    label: `${r.name || r.id} (${r.mode === 'udp_rrl' ? 'UDP RRL' : '入口 QPS'})`,
                  }))}
                />
              </div>
            )}

            {selectedNode.config.type === 'cache' && (
              <div>
                <div style={{ fontSize: 12, color: 'var(--muted)', marginBottom: 4 }}>绑定缓存实例</div>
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
                    label: c.name || c.id,
                  }))}
                />
              </div>
            )}

            {selectedNode.config.type === 'optimize' && (
              <div>
                <div style={{ fontSize: 12, color: 'var(--muted)', marginBottom: 4 }}>绑定优选优化器</div>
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
                    label: o.name || o.id,
                  }))}
                />
              </div>
            )}

            {selectedNode.config.type === 'query' && (
              <>
                <div>
                  <div style={{ fontSize: 12, color: 'var(--muted)', marginBottom: 4 }}>查询模式</div>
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
                      { value: 'single', label: '单组查询 (single)' },
                      { value: 'race_merge', label: '多组竞速合并 (race_merge)' },
                      { value: 'weighted', label: '加权分发 (weighted)' },
                    ]}
                  />
                </div>
                <div>
                  <div style={{ fontSize: 12, color: 'var(--muted)', marginBottom: 4 }}>关联上游组</div>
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
                  <div style={{ fontSize: 12, color: 'var(--muted)', marginBottom: 4 }}>路由标签</div>
                  <Input
                    value={selectedNode.config.route_label ?? ''}
                    placeholder="如 cn / global"
                    onChange={(e) =>
                      patchSelectedNode((n) =>
                        n.config.type === 'query'
                          ? { ...n, config: { ...n.config, route_label: e.target.value || null } }
                          : n,
                      )
                    }
                  />
                </div>
                <div
                  style={{
                    padding: 12,
                    borderRadius: 10,
                    background: 'var(--surface-subtle)',
                    border: '1px solid var(--line)',
                    display: 'flex',
                    flexDirection: 'column',
                    gap: 10,
                  }}
                >
                  <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                    <span style={{ fontWeight: 550 }}>启用健康探测与故障切备</span>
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
                      <Space style={{ width: '100%' }}>
                        <div>
                          <div style={{ fontSize: 11.5, color: 'var(--faint)' }}>失败阈值</div>
                          <InputNumber
                            min={1}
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
                        </div>
                        <div>
                          <div style={{ fontSize: 11.5, color: 'var(--faint)' }}>探测间隔 (秒)</div>
                          <InputNumber
                            min={5}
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
                        </div>
                      </Space>
                      <div>
                        <div style={{ fontSize: 11.5, color: 'var(--faint)' }}>探测域名</div>
                        <Input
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
                      </div>
                    </>
                  )}
                </div>
              </>
            )}

            {selectedNode.config.type === 'switch' && (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                  <span style={{ fontWeight: 550 }}>条件分支（自上而下优先匹配）</span>
                  <Button
                    size="small"
                    className="rigel-btn"
                    icon={<Plus size={13} />}
                    onClick={() => {
                      const nextCase: SwitchCase = {
                        id: `case_${Date.now().toString(36).slice(-4)}`,
                        label: '新分支',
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

                {selectedNode.config.cases.map((c, idx) => (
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
                      <span className="mono" style={{ fontSize: 11, color: 'var(--faint)' }}>
                        {c.id}
                      </span>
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
                  <div>
                    <div style={{ fontSize: 12, color: 'var(--muted)' }}>最小 TTL (秒)</div>
                    <InputNumber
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
                  </div>
                  <div>
                    <div style={{ fontSize: 12, color: 'var(--muted)' }}>最大 TTL (秒)</div>
                    <InputNumber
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
                  </div>
                </Space>
                <div>
                  <div style={{ fontSize: 12, color: 'var(--muted)', marginBottom: 4 }}>剥离 HTTPS/SVCB 参数</div>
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
                    options={['ipv6hint', 'ipv4hint', 'ech', 'alpn'].map((s) => ({
                      value: s,
                      label: s,
                    }))}
                  />
                </div>
                <div>
                  <div style={{ fontSize: 12, color: 'var(--muted)', marginBottom: 4 }}>写入动态域名学习集</div>
                  <Select
                    allowClear
                    style={{ width: '100%' }}
                    value={selectedNode.config.learn_domain_set_id ?? undefined}
                    onChange={(v) =>
                      patchSelectedNode((n) =>
                        n.config.type === 'transform'
                          ? { ...n, config: { ...n.config, learn_domain_set_id: v ?? null } }
                          : n,
                      )
                    }
                    options={draft.resources.domain_sets
                      .filter((d) => d.kind === 'dynamic')
                      .map((d) => ({ value: d.id, label: d.name || d.id }))}
                  />
                </div>
                <div>
                  <div style={{ fontSize: 12, color: 'var(--muted)', marginBottom: 4 }}>调用复用子流程</div>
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
                  <span>禁止回填父级缓存（切备防污染）</span>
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
                  <span>清空当前响应内容</span>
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
                  <div style={{ fontSize: 12, color: 'var(--muted)', marginBottom: 4 }}>应答模式</div>
                  <Select
                    style={{ width: '100%' }}
                    value={selectedNode.config.mode}
                    onChange={(v) =>
                      patchSelectedNode((n) =>
                        n.config.type === 'respond'
                          ? { ...n, config: { ...n.config, mode: v } }
                          : n,
                      )
                    }
                    options={[
                      { value: 'passthrough', label: '透传当前响应' },
                      { value: 'local_dns', label: '局域网本地解析' },
                      { value: 'adblock_rewrite', label: '广告规则拦截 / 改写' },
                      { value: 'reject', label: '指定状态码拒答' },
                      { value: 'black_hole', label: '黑洞 IP 应答' },
                      { value: 'static_rr', label: '静态记录应答' },
                      { value: 'drop', label: '静默丢弃' },
                    ]}
                  />
                </div>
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
                    placeholder="选择广告规则资源"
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
                      style={{ width: 150 }}
                      allowClear
                      placeholder="EDE 扩展码"
                      value={selectedNode.config.ede_code ?? undefined}
                      onChange={(v) =>
                        patchSelectedNode((n) =>
                          n.config.type === 'respond'
                            ? { ...n, config: { ...n.config, ede_code: v ?? null } }
                            : n,
                        )
                      }
                      options={[
                        { value: 'blocked', label: 'Blocked (15)' },
                        { value: 'filtered', label: 'Filtered (17)' },
                        { value: 'prohibited', label: 'Prohibited (18)' },
                        { value: 'not_supported', label: 'NotSupported (21)' },
                      ]}
                    />
                  </Space>
                )}
              </>
            )}
          </div>
        )}
      </Drawer>

      <Modal
        title="新建工作流"
        open={newWfOpen}
        onCancel={() => setNewWfOpen(false)}
        onOk={createWorkflow}
        okText="创建"
      >
        <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
          <Input
            placeholder="工作流 ID（英文/数字/下划线，如 guest_lan）"
            value={newWfId}
            onChange={(e) => setNewWfId(e.target.value)}
          />
          <Input
            placeholder="显示名称（如 访客网络分流）"
            value={newWfName}
            onChange={(e) => setNewWfName(e.target.value)}
          />
          <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
            <Switch checked={newWfSubflow} onChange={setNewWfSubflow} />
            <span>作为可复用子流程（供改写节点调用）</span>
          </div>
        </div>
      </Modal>
    </>
  );
}
