import { useEffect, useMemo, useState } from 'react';
import {
  Button,
  Input,
  InputNumber,
  Modal,
  Select,
  Switch,
  Table,
  Tabs,
  Tag,
  Tooltip,
  message,
} from 'antd';
import {
  ArrowDown,
  ArrowRight,
  ArrowUp,
  CheckCircle2,
  Layers,
  Pencil,
  Plus,
  Save,
  Search,
  Sparkles,
  Trash2,
  Workflow,
} from 'lucide-react';
import { api } from '../lib/api';
import type {
  CatalogField,
  DependencyGraph,
  PluginMeta,
  PluginSpec,
  RigelConfig,
  SequenceStep,
} from '../lib/api';
import {
  buildExecFromForm,
  cleanMetaName,
  humanizeExec,
  humanizeMatch,
  humanizeTag,
  parseExecToForm,
} from '../lib/humanize';
import type { ExecFormKind, ExecFormState } from '../lib/humanize';

interface Props {
  catalog: PluginMeta[];
  config: RigelConfig | null;
  graph: DependencyGraph | null;
  onSaved: () => void;
}

const QUICK_CONDITIONS: { value: string; label: string }[] = [
  { value: 'qtype AAAA', label: '查询类型为 IPv6 (AAAA)' },
  { value: 'qtype HTTPS SVCB', label: '查询类型为 HTTPS / SVCB' },
  { value: 'qtype PTR', label: '查询类型为反向解析 (PTR)' },
  { value: 'resp_ip_class private loopback link_local', label: '响应包含私网/环回地址（防重绑定）' },
  { value: 'resp_ip_class bogon', label: '响应包含保留/非法地址' },
  { value: 'has_resp', label: '已取得上游响应' },
  { value: '!has_resp', label: '尚未取得响应' },
  { value: 'has_wanted_ans', label: '包含有效目标记录' },
  { value: '!cache_hit', label: '非缓存命中（实时上游结果）' },
  { value: 'cache_hit', label: '命中本地缓存' },
  { value: 'rcode SERVFAIL', label: '上游返回服务失败' },
  { value: 'rcode NXDOMAIN', label: '上游返回域名不存在' },
  { value: 'svcb_param ech', label: 'HTTPS 记录包含 ECH 参数' },
  { value: 'qname_feature single_label', label: '单标签短主机名（局域网设备）' },
  { value: 'conn_ip_family v6', label: '客户端经 IPv6 接入' },
];

const EXEC_KIND_OPTIONS: { value: ExecFormKind; label: string }[] = [
  { value: 'plugin', label: '调用已配置功能模块' },
  { value: 'goto', label: '转入指定规则链并结束' },
  { value: 'jump', label: '调用子规则链后继续' },
  { value: 'reject', label: '直接拦截拒答' },
  { value: 'black_hole', label: '返回黑洞地址 (0.0.0.0 / ::)' },
  { value: 'ttl', label: '覆写响应 TTL 时长' },
  { value: 'set_ede', label: '附加 EDE 诊断原因码' },
  { value: 'drop_resp', label: '清空当前响应' },
  { value: 'bypass_cache', label: '本次查询跳过缓存' },
  { value: 'accept', label: '立即放行并结束' },
  { value: 'return', label: '返回上层规则链' },
  { value: 'set_mark', label: '写入上下文标记' },
  { value: 'custom', label: '原始自定义指令' },
];

function normalizeSteps(args: unknown): SequenceStep[] {
  const arr = Array.isArray(args)
    ? args
    : args && typeof args === 'object' && Array.isArray((args as { steps?: unknown[] }).steps)
      ? (args as { steps: unknown[] }).steps
      : [];
  return arr.map((item) => {
    const o = (item ?? {}) as { matches?: string | string[]; exec?: string };
    const matches = Array.isArray(o.matches)
      ? o.matches
      : typeof o.matches === 'string' && o.matches.trim()
        ? [o.matches]
        : [];
    return { matches, exec: o.exec ?? '' };
  });
}

export default function EnginePage({ catalog, config, graph, onSaved }: Props) {
  const [draft, setDraft] = useState<RigelConfig | null>(config);
  const [selectedSeq, setSelectedSeq] = useState<string>('');
  const [saving, setSaving] = useState(false);
  const [validError, setValidError] = useState<string | null>(null);

  // Catalog filter & plugin modal
  const [catFilter, setCatFilter] = useState<'all' | 'rule' | 'action'>('all');
  const [catQuery, setCatQuery] = useState('');
  const [modalOpen, setModalOpen] = useState(false);
  const [editingTag, setEditingTag] = useState<string | null>(null);
  const [pluginMeta, setPluginMeta] = useState<PluginMeta | null>(null);
  const [tagInput, setTagInput] = useState('');
  const [argsObj, setArgsObj] = useState<Record<string, unknown>>({});
  const [jsonMode, setJsonMode] = useState(false);
  const [jsonText, setJsonText] = useState('{}');
  const [attachSeq, setAttachSeq] = useState(false);

  // Structured Chinese step modal
  const [stepModalOpen, setStepModalOpen] = useState(false);
  const [editingStepIdx, setEditingStepIdx] = useState<number | null>(null);
  const [stepMatches, setStepMatches] = useState<string[]>([]);
  const [execForm, setExecForm] = useState<ExecFormState>(() => parseExecToForm(''));

  useEffect(() => {
    setDraft(config ? structuredClone(config) : null);
  }, [config]);

  const plugins = draft?.plugins ?? [];
  const metaById = useMemo(() => new Map(catalog.map((m) => [m.id, m])), [catalog]);

  const sequences = useMemo(
    () => plugins.filter((p) => p.type === 'sequence'),
    [plugins],
  );

  useEffect(() => {
    if (sequences.length > 0 && !sequences.some((s) => s.tag === selectedSeq)) {
      setSelectedSeq(sequences[0].tag);
    }
  }, [sequences, selectedSeq]);

  const activeSeq = sequences.find((s) => s.tag === selectedSeq);
  const activeSteps = useMemo(() => normalizeSteps(activeSeq?.args), [activeSeq]);

  const ruleInstances = useMemo(
    () => plugins.filter((p) => metaById.get(p.type)?.category === 'rule'),
    [plugins, metaById],
  );
  const actionInstances = useMemo(
    () => plugins.filter((p) => metaById.get(p.type)?.category === 'action'),
    [plugins, metaById],
  );

  function updateSeqSteps(nextSteps: SequenceStep[]) {
    if (!draft || !activeSeq) return;
    setDraft({
      ...draft,
      plugins: draft.plugins.map((p) =>
        p.tag === activeSeq.tag
          ? {
              ...p,
              args: nextSteps.map((s) =>
                Array.isArray(s.matches) && s.matches.length > 0
                  ? { matches: s.matches, exec: s.exec }
                  : { exec: s.exec },
              ),
            }
          : p,
      ),
    });
  }

  function moveStep(idx: number, delta: number) {
    const target = idx + delta;
    if (target < 0 || target >= activeSteps.length) return;
    const copy = [...activeSteps];
    const [item] = copy.splice(idx, 1);
    copy.splice(target, 0, item);
    updateSeqSteps(copy);
  }

  function openAddStep() {
    setEditingStepIdx(null);
    setStepMatches([]);
    setExecForm({
      ...parseExecToForm(''),
      targetTag: actionInstances.find((a) => a.type !== 'sequence')?.tag ?? '',
    });
    setStepModalOpen(true);
  }

  function openEditStep(idx: number) {
    const s = activeSteps[idx];
    setEditingStepIdx(idx);
    setStepMatches(Array.isArray(s.matches) ? s.matches : []);
    setExecForm(parseExecToForm(s.exec));
    setStepModalOpen(true);
  }

  function saveStepModal() {
    const builtExec = buildExecFromForm(execForm);
    if (!builtExec) {
      message.warning('请选择要执行的功能模块或规则链');
      return;
    }
    const next = [...activeSteps];
    const item: SequenceStep = {
      matches: stepMatches.filter((m) => m.trim().length > 0),
      exec: builtExec,
    };
    if (editingStepIdx === null) {
      next.push(item);
    } else {
      next[editingStepIdx] = item;
    }
    updateSeqSteps(next);
    setStepModalOpen(false);
  }

  function openCreatePlugin(meta: PluginMeta) {
    setEditingTag(null);
    setPluginMeta(meta);
    const baseTag = `${meta.id}_${plugins.length + 1}`;
    setTagInput(baseTag);
    const def = structuredClone(meta.default_args ?? {});
    const isObj = def && typeof def === 'object' && !Array.isArray(def);
    setArgsObj(isObj ? (def as Record<string, unknown>) : {});
    setJsonText(JSON.stringify(def, null, 2));
    setJsonMode(!isObj || meta.fields.length === 0);
    setAttachSeq(meta.category === 'action' && meta.id !== 'sequence');
    setModalOpen(true);
  }

  function openEditPlugin(spec: PluginSpec) {
    const meta = metaById.get(spec.type) ?? null;
    setEditingTag(spec.tag);
    setPluginMeta(meta);
    setTagInput(spec.tag);
    const isObj = spec.args && typeof spec.args === 'object' && !Array.isArray(spec.args);
    setArgsObj(isObj ? structuredClone(spec.args as Record<string, unknown>) : {});
    setJsonText(JSON.stringify(spec.args ?? {}, null, 2));
    setJsonMode(!meta || !isObj || meta.fields.length === 0);
    setAttachSeq(false);
    setModalOpen(true);
  }

  function commitPluginModal() {
    if (!draft || !pluginMeta) return;
    const tag = tagInput.trim();
    if (!tag) {
      message.warning('插件标识不能为空');
      return;
    }
    if (!editingTag && draft.plugins.some((p) => p.tag === tag)) {
      message.error(`标识 ${tag} 已存在`);
      return;
    }
    let finalArgs: Record<string, unknown> | unknown[];
    if (jsonMode) {
      try {
        finalArgs = JSON.parse(jsonText);
      } catch (e) {
        message.error(`JSON 格式错误：${e instanceof Error ? e.message : ''}`);
        return;
      }
    } else {
      finalArgs = argsObj;
    }

    let nextPlugins = editingTag
      ? draft.plugins.map((p) => (p.tag === editingTag ? { ...p, args: finalArgs } : p))
      : [...draft.plugins, { tag, type: pluginMeta.id, args: finalArgs }];

    if (!editingTag && attachSeq && activeSeq) {
      const steps = normalizeSteps(activeSeq.args);
      steps.push({ exec: `$${tag}` });
      nextPlugins = nextPlugins.map((p) =>
        p.tag === activeSeq.tag ? { ...p, args: steps } : p,
      );
    }

    setDraft({ ...draft, plugins: nextPlugins });
    setModalOpen(false);
    message.success(
      editingTag
        ? `已更新 ${humanizeTag(tag, nextPlugins, metaById)}（请点击保存生效）`
        : `已添加 ${humanizeTag(tag, nextPlugins, metaById)}（请点击保存生效）`,
    );
  }

  function deletePlugin(tag: string) {
    if (!draft) return;
    const refs = (graph?.edges ?? []).filter((e) => e.target === tag).map((e) => e.source);
    const listenerRefs = draft.listeners.filter((l) => l.entry === tag).map((l) => l.tag);
    if (refs.length > 0 || listenerRefs.length > 0) {
      const names = [...refs.map((r) => humanizeTag(r, plugins, metaById)), ...listenerRefs];
      message.error(`无法删除：仍被 ${names.join('、')} 引用`);
      return;
    }
    setDraft({ ...draft, plugins: draft.plugins.filter((p) => p.tag !== tag) });
    message.success('已移除实例（请点击保存生效）');
  }

  async function validateAndSave(reload: boolean) {
    if (!draft) return;
    setSaving(true);
    setValidError(null);
    try {
      const check = await api.validateConfig({ config: draft });
      if (!check.valid) {
        setValidError(check.error ?? '配置校验失败');
        message.error(check.error ?? '配置校验失败');
        return;
      }
      await api.putConfig({ config: draft, reload });
      message.success(reload ? '配置已保存并零中断热重载' : '配置校验通过并已保存');
      onSaved();
    } catch (e) {
      const err = e instanceof Error ? e.message : '保存失败';
      setValidError(err);
      message.error(err);
    } finally {
      setSaving(false);
    }
  }

  function applyPreset(preset: 'rebinding' | 'block_https_ech') {
    if (!draft || !activeSeq) return;
    const nextSteps = [...activeSteps];
    if (preset === 'rebinding') {
      nextSteps.push({
        matches: ['resp_ip_class private loopback link_local'],
        exec: 'reject REFUSED filtered',
      });
    } else {
      nextSteps.push({
        matches: ['qtype HTTPS', 'svcb_param ech'],
        exec: 'drop_resp',
      });
    }
    updateSeqSteps(nextSteps);
    message.success('已插入防护步骤（保存并热重载后生效）');
  }

  const filteredCatalog = useMemo(() => {
    const q = catQuery.trim().toLowerCase();
    return catalog.filter((m) => {
      if (catFilter !== 'all' && m.category !== catFilter) return false;
      if (!q) return true;
      return `${m.id} ${m.name_zh} ${m.group_zh} ${m.description_zh}`.toLowerCase().includes(q);
    });
  }, [catalog, catFilter, catQuery]);

  function renderField(f: CatalogField) {
    const val = argsObj[f.key];
    if (f.kind === 'boolean') {
      return (
        <Switch
          checked={Boolean(val)}
          onChange={(checked) => setArgsObj({ ...argsObj, [f.key]: checked })}
        />
      );
    }
    if (f.kind === 'number') {
      return (
        <InputNumber
          value={typeof val === 'number' ? val : undefined}
          onChange={(v) => setArgsObj({ ...argsObj, [f.key]: v ?? 0 })}
          placeholder={f.placeholder ?? undefined}
          style={{ width: '100%' }}
        />
      );
    }
    if (f.kind === 'select') {
      return (
        <Select
          value={typeof val === 'string' ? val : undefined}
          onChange={(v) => setArgsObj({ ...argsObj, [f.key]: v })}
          style={{ width: '100%' }}
          options={(f.options ?? []).map(([v, label]) => ({ value: v, label }))}
        />
      );
    }
    if (f.kind === 'plugin_ref') {
      return (
        <Select
          showSearch
          value={typeof val === 'string' ? val : undefined}
          onChange={(v) => setArgsObj({ ...argsObj, [f.key]: v })}
          style={{ width: '100%' }}
          options={plugins.map((p) => ({
            value: p.tag,
            label: humanizeTag(p.tag, plugins, metaById),
          }))}
        />
      );
    }
    if (f.kind === 'string_list') {
      const list = Array.isArray(val) ? val.map(String) : [];
      return (
        <Select
          mode="tags"
          value={list}
          onChange={(v) => setArgsObj({ ...argsObj, [f.key]: v })}
          placeholder={f.placeholder ?? '输入后回车添加'}
          style={{ width: '100%' }}
        />
      );
    }
    if (f.kind === 'json') {
      return (
        <Input.TextArea
          rows={5}
          className="mono"
          defaultValue={JSON.stringify(val ?? [], null, 2)}
          onBlur={(e) => {
            try {
              setArgsObj({ ...argsObj, [f.key]: JSON.parse(e.target.value) });
            } catch {
              message.warning(`${f.label} JSON 格式无效`);
            }
          }}
        />
      );
    }
    return (
      <Input
        value={typeof val === 'string' ? val : ''}
        onChange={(e) => setArgsObj({ ...argsObj, [f.key]: e.target.value })}
        placeholder={f.placeholder ?? undefined}
      />
    );
  }

  return (
    <div className="section-card">
      <div className="section-header">
        <div className="section-title">
          <Workflow size={16} />
          <span>规则引擎</span>
        </div>
        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
          <Button
            className="rigel-btn"
            icon={<CheckCircle2 size={14} />}
            loading={saving}
            onClick={() => validateAndSave(false)}
          >
            校验并保存
          </Button>
          <Button
            className="rigel-btn rigel-btn-primary"
            icon={<Save size={14} />}
            loading={saving}
            onClick={() => validateAndSave(true)}
          >
            保存并热重载
          </Button>
        </div>
      </div>

      {validError && (
        <div
          style={{
            marginBottom: 14,
            padding: '10px 14px',
            borderRadius: 12,
            border: '1px solid rgba(220, 78, 88, 0.4)',
            background: 'var(--danger-soft)',
            color: 'var(--danger)',
            fontSize: 13,
          }}
        >
          {validError}
        </div>
      )}

      <Tabs
        items={[
          {
            key: 'orchestration',
            label: '规则编排',
            children: (
              <>
                <div style={{ display: 'flex', justifyContent: 'space-between', flexWrap: 'wrap', gap: 10, marginBottom: 14 }}>
                  <div className="pill-group">
                    {sequences.map((seq) => (
                      <button
                        key={seq.tag}
                        type="button"
                        className={`filter-pill ${seq.tag === selectedSeq ? 'active' : ''}`}
                        onClick={() => setSelectedSeq(seq.tag)}
                      >
                        {humanizeTag(seq.tag, plugins, metaById)}
                      </button>
                    ))}
                  </div>
                  <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                    <Button
                      className="rigel-btn"
                      size="small"
                      icon={<Sparkles size={13} />}
                      onClick={() => applyPreset('rebinding')}
                    >
                      插入防重绑定规则
                    </Button>
                    <Button
                      className="rigel-btn rigel-btn-primary"
                      size="small"
                      icon={<Plus size={13} />}
                      onClick={openAddStep}
                    >
                      新增步骤
                    </Button>
                  </div>
                </div>

                {activeSteps.length > 0 && (
                  <div className="flow-strip">
                    <span className="flow-node">查询入口</span>
                    {activeSteps.map((s, idx) => {
                      const hasCond = Array.isArray(s.matches) && s.matches.length > 0;
                      const condText = hasCond
                        ? (s.matches as string[]).map((m) => humanizeMatch(m, plugins, metaById)).join(' 且 ')
                        : '';
                      const execText = humanizeExec(s.exec, plugins, metaById);
                      return (
                        <span key={idx} style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}>
                          <ArrowRight size={14} style={{ color: 'var(--faint)', flexShrink: 0 }} />
                          <Tooltip title={hasCond ? `条件：${condText} → 动作：${execText}` : execText}>
                            <span className={`flow-node ${hasCond ? 'rule' : 'action'}`}>
                              {hasCond ? `${condText} → ${execText}` : execText}
                            </span>
                          </Tooltip>
                        </span>
                      );
                    })}
                  </div>
                )}

                <div style={{ display: 'grid', gap: 10 }}>
                  {activeSteps.map((step, idx) => {
                    const condList = Array.isArray(step.matches) ? step.matches : [];
                    return (
                      <div key={idx} className="step-card">
                        <span className="numeric" style={{ color: 'var(--faint)', textAlign: 'center', fontWeight: 500 }}>
                          {idx + 1}
                        </span>
                        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
                          {condList.length > 0 ? (
                            condList.map((m, mi) => (
                              <Tooltip key={mi} title={`规则表达式：${m}`}>
                                <Tag color="blue">{humanizeMatch(m, plugins, metaById)}</Tag>
                              </Tooltip>
                            ))
                          ) : (
                            <Tag>始终执行</Tag>
                          )}
                          <ArrowRight size={14} style={{ color: 'var(--faint)' }} />
                          <Tooltip title={`底层指令：${step.exec}`}>
                            <Tag color="geekblue">{humanizeExec(step.exec, plugins, metaById)}</Tag>
                          </Tooltip>
                        </div>
                        <div style={{ display: 'flex', gap: 6 }}>
                          <Button
                            className="rigel-btn"
                            size="small"
                            disabled={idx === 0}
                            icon={<ArrowUp size={13} />}
                            onClick={() => moveStep(idx, -1)}
                          />
                          <Button
                            className="rigel-btn"
                            size="small"
                            disabled={idx === activeSteps.length - 1}
                            icon={<ArrowDown size={13} />}
                            onClick={() => moveStep(idx, 1)}
                          />
                          <Button
                            className="rigel-btn"
                            size="small"
                            icon={<Pencil size={13} />}
                            onClick={() => openEditStep(idx)}
                          />
                          <Button
                            className="rigel-btn rigel-btn-danger"
                            size="small"
                            icon={<Trash2 size={13} />}
                            onClick={() => updateSeqSteps(activeSteps.filter((_, i) => i !== idx))}
                          />
                        </div>
                      </div>
                    );
                  })}
                  {activeSteps.length === 0 && (
                    <div style={{ textAlign: 'center', padding: 28, color: 'var(--faint)' }}>
                      当前规则链暂无步骤
                    </div>
                  )}
                </div>
              </>
            ),
          },
          {
            key: 'catalog',
            label: `插件库 (${catalog.length})`,
            children: (
              <div style={{ display: 'grid', gap: 18 }}>
                <div>
                  <div className="section-header" style={{ marginBottom: 10 }}>
                    <div className="section-title">
                      <Layers size={15} />
                      <span>已配置实例 ({plugins.length})</span>
                    </div>
                  </div>
                  <Table
                    size="small"
                    rowKey="tag"
                    pagination={{ pageSize: 10, showSizeChanger: false }}
                    dataSource={plugins}
                    columns={[
                      {
                        title: '实例名称',
                        key: 'name',
                        render: (_, r) => (
                          <span>
                            <strong>{humanizeTag(r.tag, plugins, metaById)}</strong>
                            <span className="mono" style={{ marginLeft: 8, color: 'var(--faint)', fontSize: 12 }}>
                              {r.tag}
                            </span>
                          </span>
                        ),
                      },
                      {
                        title: '分类',
                        dataIndex: 'type',
                        width: 110,
                        render: (t: string) => {
                          const m = metaById.get(t);
                          return (
                            <Tag color={m?.category === 'rule' ? 'blue' : 'purple'}>
                              {m?.category === 'rule' ? '规则类' : '功能类'}
                            </Tag>
                          );
                        },
                      },
                      {
                        title: '原子能力',
                        key: 'zh',
                        width: 200,
                        render: (_, r) => cleanMetaName(metaById.get(r.type)?.name_zh ?? r.type),
                      },
                      {
                        title: '操作',
                        key: 'ops',
                        width: 150,
                        render: (_, r) => (
                          <div style={{ display: 'flex', gap: 6 }}>
                            <Button
                              className="rigel-btn"
                              size="small"
                              icon={<Pencil size={12} />}
                              onClick={() => openEditPlugin(r)}
                            >
                              编辑
                            </Button>
                            <Button
                              className="rigel-btn rigel-btn-danger"
                              size="small"
                              icon={<Trash2 size={12} />}
                              onClick={() => deletePlugin(r.tag)}
                            />
                          </div>
                        ),
                      },
                    ]}
                  />
                </div>

                <div>
                  <div style={{ display: 'flex', justifyContent: 'space-between', flexWrap: 'wrap', gap: 10, marginBottom: 12 }}>
                    <div className="pill-group">
                      {(
                        [
                          ['all', `全部 (${catalog.length})`],
                          ['rule', `规则类 (${catalog.filter((c) => c.category === 'rule').length})`],
                          ['action', `功能类 (${catalog.filter((c) => c.category === 'action').length})`],
                        ] as const
                      ).map(([k, label]) => (
                        <button
                          key={k}
                          type="button"
                          className={`filter-pill ${catFilter === k ? 'active' : ''}`}
                          onClick={() => setCatFilter(k)}
                        >
                          {label}
                        </button>
                      ))}
                    </div>
                    <Input
                      prefix={<Search size={14} />}
                      value={catQuery}
                      onChange={(e) => setCatQuery(e.target.value)}
                      placeholder="按中文名称或用途检索插件"
                      allowClear
                      style={{ width: 240 }}
                    />
                  </div>
                  <div className="catalog-grid">
                    {filteredCatalog.map((item) => (
                      <div key={item.id} className="catalog-card">
                        <div>
                          <div className="catalog-card-head">
                            <div>
                              <div style={{ fontWeight: 600, fontSize: 13.5 }}>
                                {cleanMetaName(item.name_zh)}
                              </div>
                              <div style={{ color: 'var(--faint)', fontSize: 12 }}>
                                {item.group_zh}
                              </div>
                            </div>
                            <Tag color={item.category === 'rule' ? 'blue' : 'purple'}>
                              {item.category === 'rule' ? '规则类' : '功能类'}
                            </Tag>
                          </div>
                          <div className="catalog-desc" style={{ marginTop: 8 }}>
                            {item.description_zh}
                          </div>
                        </div>
                        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                          <span style={{ fontSize: 11.5, color: 'var(--faint)' }}>
                            {item.supports_inline_rule ? '可直接作为步骤条件' : '独立配置实例'}
                          </span>
                          <Button
                            className="rigel-btn rigel-btn-primary"
                            size="small"
                            icon={<Plus size={12} />}
                            onClick={() => openCreatePlugin(item)}
                          >
                            添加实例
                          </Button>
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            ),
          },
        ]}
      />

      <Modal
        title={editingStepIdx === null ? '新增规则步骤' : '编辑规则步骤'}
        open={stepModalOpen}
        onCancel={() => setStepModalOpen(false)}
        onOk={saveStepModal}
        okText="确定"
        cancelText="取消"
        width={560}
      >
        <div style={{ display: 'grid', gap: 14, marginTop: 12 }}>
          <div>
            <div style={{ marginBottom: 6, fontSize: 13, color: 'var(--muted)' }}>
              满足以下条件时触发（留空表示始终执行，多条条件为「且」关系）
            </div>
            <Select
              mode="tags"
              value={stepMatches}
              onChange={setStepMatches}
              style={{ width: '100%' }}
              placeholder="选择已配置规则或常用条件"
              options={[
                ...ruleInstances.map((r) => ({
                  value: `$${r.tag}`,
                  label: humanizeTag(r.tag, plugins, metaById),
                })),
                ...ruleInstances.map((r) => ({
                  value: `!$${r.tag}`,
                  label: `不满足：${humanizeTag(r.tag, plugins, metaById)}`,
                })),
                ...QUICK_CONDITIONS,
              ]}
            />
          </div>

          <div>
            <div style={{ marginBottom: 6, fontSize: 13, color: 'var(--muted)' }}>执行动作类型</div>
            <Select
              value={execForm.kind}
              onChange={(kind) => {
                const defaultTarget =
                  kind === 'goto' || kind === 'jump'
                    ? sequences.find((s) => s.tag !== activeSeq?.tag)?.tag ?? sequences[0]?.tag ?? ''
                    : actionInstances.find((a) => a.type !== 'sequence')?.tag ?? '';
                setExecForm({ ...execForm, kind, targetTag: execForm.targetTag || defaultTarget });
              }}
              style={{ width: '100%' }}
              options={EXEC_KIND_OPTIONS}
            />
          </div>

          {execForm.kind === 'plugin' && (
            <div>
              <div style={{ marginBottom: 6, fontSize: 13, color: 'var(--muted)' }}>选择功能模块</div>
              <Select
                showSearch
                value={execForm.targetTag || undefined}
                onChange={(v) => setExecForm({ ...execForm, targetTag: v })}
                style={{ width: '100%' }}
                placeholder="选择要执行的功能实例"
                options={actionInstances.map((a) => ({
                  value: a.tag,
                  label: humanizeTag(a.tag, plugins, metaById),
                }))}
              />
            </div>
          )}

          {(execForm.kind === 'goto' || execForm.kind === 'jump') && (
            <div>
              <div style={{ marginBottom: 6, fontSize: 13, color: 'var(--muted)' }}>目标规则链</div>
              <Select
                showSearch
                value={execForm.targetTag || undefined}
                onChange={(v) => setExecForm({ ...execForm, targetTag: v })}
                style={{ width: '100%' }}
                options={sequences
                  .filter((s) => s.tag !== activeSeq?.tag)
                  .map((s) => ({
                    value: s.tag,
                    label: humanizeTag(s.tag, plugins, metaById),
                  }))}
              />
            </div>
          )}

          {execForm.kind === 'reject' && (
            <div className="two-col">
              <div>
                <div style={{ marginBottom: 6, fontSize: 13, color: 'var(--muted)' }}>返回状态码</div>
                <Select
                  value={execForm.rejectRcode}
                  onChange={(v) => setExecForm({ ...execForm, rejectRcode: v })}
                  style={{ width: '100%' }}
                  options={[
                    { value: 'NXDOMAIN', label: '域名不存在 (NXDOMAIN)' },
                    { value: 'REFUSED', label: '拒绝解析 (REFUSED)' },
                    { value: 'NOERROR', label: '空应答 (NOERROR)' },
                    { value: 'SERVFAIL', label: '服务失败 (SERVFAIL)' },
                  ]}
                />
              </div>
              <div>
                <div style={{ marginBottom: 6, fontSize: 13, color: 'var(--muted)' }}>诊断原因码</div>
                <Select
                  value={execForm.rejectEde}
                  onChange={(v) => setExecForm({ ...execForm, rejectEde: v })}
                  style={{ width: '100%' }}
                  options={[
                    { value: 'blocked', label: '广告/策略拦截' },
                    { value: 'filtered', label: '安全过滤' },
                    { value: 'prohibited', label: '禁止访问' },
                    { value: '', label: '不附带诊断码' },
                  ]}
                />
              </div>
            </div>
          )}

          {execForm.kind === 'black_hole' && (
            <div>
              <div style={{ marginBottom: 6, fontSize: 13, color: 'var(--muted)' }}>黑洞应答 IP（空格分隔）</div>
              <Input
                value={execForm.blackHoleIps}
                onChange={(e) => setExecForm({ ...execForm, blackHoleIps: e.target.value })}
              />
            </div>
          )}

          {execForm.kind === 'ttl' && (
            <div className="two-col">
              <div>
                <div style={{ marginBottom: 6, fontSize: 13, color: 'var(--muted)' }}>最小 TTL（秒）</div>
                <InputNumber
                  min={1}
                  max={86400}
                  value={execForm.ttlMin}
                  onChange={(v) => setExecForm({ ...execForm, ttlMin: v ?? 1 })}
                  style={{ width: '100%' }}
                />
              </div>
              <div>
                <div style={{ marginBottom: 6, fontSize: 13, color: 'var(--muted)' }}>最大 TTL（秒）</div>
                <InputNumber
                  min={1}
                  max={86400}
                  value={execForm.ttlMax}
                  onChange={(v) => setExecForm({ ...execForm, ttlMax: v ?? 15 })}
                  style={{ width: '100%' }}
                />
              </div>
            </div>
          )}

          {execForm.kind === 'set_ede' && (
            <div className="two-col">
              <div>
                <div style={{ marginBottom: 6, fontSize: 13, color: 'var(--muted)' }}>EDE 原因码</div>
                <Select
                  value={execForm.edeCode}
                  onChange={(v) => setExecForm({ ...execForm, edeCode: v })}
                  style={{ width: '100%' }}
                  options={[
                    { value: 'blocked', label: '15 · 广告/策略拦截 (blocked)' },
                    { value: 'censored', label: '16 · 内容审查 (censored)' },
                    { value: 'filtered', label: '17 · 安全过滤 (filtered)' },
                    { value: 'prohibited', label: '18 · 禁止访问 (prohibited)' },
                    { value: 'forged', label: '4 · 伪造应答 (forged)' },
                  ]}
                />
              </div>
              <div>
                <div style={{ marginBottom: 6, fontSize: 13, color: 'var(--muted)' }}>附带说明文本</div>
                <Input
                  value={execForm.edeText}
                  onChange={(e) => setExecForm({ ...execForm, edeText: e.target.value })}
                  placeholder="可选说明"
                />
              </div>
            </div>
          )}

          {execForm.kind === 'set_mark' && (
            <div>
              <div style={{ marginBottom: 6, fontSize: 13, color: 'var(--muted)' }}>标记数值（空格分隔多个）</div>
              <Input
                value={execForm.markValue}
                onChange={(e) => setExecForm({ ...execForm, markValue: e.target.value })}
              />
            </div>
          )}

          {execForm.kind === 'custom' && (
            <div>
              <div style={{ marginBottom: 6, fontSize: 13, color: 'var(--muted)' }}>原始执行指令</div>
              <Input
                className="mono"
                value={execForm.customRaw}
                onChange={(e) => setExecForm({ ...execForm, customRaw: e.target.value })}
                placeholder="保留原始指令表达式"
              />
            </div>
          )}
        </div>
      </Modal>

      <Modal
        title={pluginMeta ? `${editingTag ? '编辑' : '新建'} ${cleanMetaName(pluginMeta.name_zh)}` : '插件配置'}
        open={modalOpen}
        onCancel={() => setModalOpen(false)}
        onOk={commitPluginModal}
        okText="确定"
        cancelText="取消"
        width={620}
      >
        {pluginMeta && (
          <div style={{ display: 'grid', gap: 14, marginTop: 12 }}>
            <div>
              <div style={{ marginBottom: 6, fontSize: 13, color: 'var(--muted)' }}>实例标识</div>
              <Input
                value={tagInput}
                disabled={Boolean(editingTag)}
                onChange={(e) => setTagInput(e.target.value)}
              />
            </div>

            {pluginMeta.fields.length > 0 && (
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <span style={{ fontSize: 13, color: 'var(--muted)' }}>高级配置</span>
                <div style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}>
                  <Switch
                    size="small"
                    checked={jsonMode}
                    onChange={(v) => {
                      if (v) {
                        setJsonText(JSON.stringify(argsObj, null, 2));
                      } else {
                        try {
                          const parsed = JSON.parse(jsonText);
                          if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
                            setArgsObj(parsed);
                          }
                        } catch {
                          /* ignore */
                        }
                      }
                      setJsonMode(v);
                    }}
                  />
                  <span style={{ fontSize: 12.5 }}>JSON 源码</span>
                </div>
              </div>
            )}

            {jsonMode ? (
              <Input.TextArea
                rows={10}
                className="mono"
                value={jsonText}
                onChange={(e) => setJsonText(e.target.value)}
              />
            ) : (
              <div style={{ display: 'grid', gap: 12 }}>
                {pluginMeta.fields.map((f) => (
                  <div key={f.key}>
                    <div style={{ marginBottom: 5, fontSize: 13, color: 'var(--muted)' }}>{f.label}</div>
                    {renderField(f)}
                  </div>
                ))}
              </div>
            )}

            {!editingTag && pluginMeta.category === 'action' && activeSeq && pluginMeta.id !== 'sequence' && (
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <Switch size="small" checked={attachSeq} onChange={setAttachSeq} />
                <span style={{ fontSize: 13 }}>
                  同时加入当前规则链（{humanizeTag(activeSeq.tag, plugins, metaById)}）
                </span>
              </div>
            )}
          </div>
        )}
      </Modal>
    </div>
  );
}
