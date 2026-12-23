import type { PluginMeta, PluginSpec } from './api';

const IP_CLASS_ZH: Record<string, string> = {
  private: '私网地址',
  loopback: '环回地址',
  link_local: '链路本地',
  unspecified: '未指定地址',
  cgnat: '运营商级 NAT',
  multicast: '组播地址',
  nat64: 'NAT64',
  documentation: '文档保留段',
  bogon: '非法保留段',
  public: '公网地址',
};

const RCODE_ZH: Record<string, string> = {
  NOERROR: '空应答',
  NXDOMAIN: '域名不存在',
  REFUSED: '拒绝解析',
  SERVFAIL: '服务失败',
  FORMERR: '格式错误',
  NOTIMP: '不支持',
  '0': '空应答',
  '2': '服务失败',
  '3': '域名不存在',
  '5': '拒绝解析',
};

const EDE_ZH: Record<string, string> = {
  blocked: '广告/策略拦截',
  '15': '广告/策略拦截',
  censored: '内容审查',
  '16': '内容审查',
  filtered: '安全过滤',
  '17': '安全过滤',
  prohibited: '禁止访问',
  '18': '禁止访问',
  forged: '伪造应答',
  '4': '伪造应答',
};

const FEATURE_ZH: Record<string, string> = {
  single_label: '单标签短主机名',
  lan: '局域网专用后缀',
  special_lan_tld: '局域网专用后缀',
  punycode: '国际化编码域名',
};

const COMMON_TAG_ZH: Record<string, string> = {
  main: '主入口规则链',
  cn_seq: '国内解析规则链',
  cn_degraded_seq: '国内降级规则链',
  foreign_seq: '国外解析规则链',
  recorder: '查询审计与实时日志',
  lan_hosts: '内网设备名解析',
  ad_rules: '广告拦截规则集',
  cname_ad_check: 'CNAME 广告伪装复检',
  rebind_check: 'DNS 重绑定防护检测',
  reject_ad: '拦截广告（域名不存在）',
  reject_rebind: '拦截重绑定（拒绝解析）',
  domain_rules: '国内外域名分类库',
  is_foreign: '命中国外域名',
  learned_foreign: '动态学习国外域名',
  cn_forward: '国内上游转发',
  foreign_forward: '国外上游转发',
  cn_cache: '国内内存缓存',
  foreign_cache: '国外内存缓存',
  cn_selector: '国内 IP 测速优选',
  dualstack: '智能双栈优选',
  ttl_15s: '限制 TTL 不超 15 秒',
  foreign_safe: '国外链路健康切换',
};

export function cleanMetaName(nameZh: string): string {
  return nameZh.replace(/\s*\([^)]*\)\s*$/g, '').trim();
}

export function humanizeTag(
  rawTag: string,
  plugins: PluginSpec[] = [],
  metaById?: Map<string, PluginMeta>,
): string {
  const tag = rawTag.trim().replace(/^\$/, '');
  if (!tag) return '未指定';
  if (COMMON_TAG_ZH[tag]) return COMMON_TAG_ZH[tag];
  const spec = plugins.find((p) => p.tag === tag);
  if (spec) {
    const meta = metaById?.get(spec.type);
    if (meta) {
      return `${cleanMetaName(meta.name_zh)} · ${tag}`;
    }
  }
  return tag;
}

export function humanizeMatch(
  raw: string,
  plugins: PluginSpec[] = [],
  metaById?: Map<string, PluginMeta>,
): string {
  const trimmed = raw.trim();
  if (!trimmed) return '无条件';
  const negated = trimmed.startsWith('!');
  const expr = negated ? trimmed.slice(1).trim() : trimmed;
  const prefix = negated ? '不满足：' : '';

  if (expr.startsWith('$')) {
    return `${prefix}${humanizeTag(expr.slice(1), plugins, metaById)}`;
  }

  const parts = expr.split(/\s+/);
  const head = parts[0]?.toLowerCase() ?? '';
  const rest = parts.slice(1);

  switch (head) {
    case 'qtype':
      return `${prefix}查询类型为 ${rest.join(' / ')}`;
    case 'qclass':
      return `${prefix}查询类为 ${rest.join(' / ')}`;
    case 'resp_ip_class': {
      const labels = rest
        .filter((t) => t !== 'any' && t !== 'all')
        .map((t) => IP_CLASS_ZH[t.toLowerCase()] ?? t);
      const mode = rest.includes('all') ? '全部属于' : '包含';
      return `${prefix}响应 IP ${mode} ${labels.join('、')}`;
    }
    case 'resp_ip': {
      const mode = rest.includes('all') ? '全部命中' : '任一命中';
      const items = rest
        .filter((t) => t !== 'any' && t !== 'all')
        .map((t) => (t.startsWith('$') ? humanizeTag(t, plugins, metaById) : t));
      return `${prefix}响应 IP ${mode} ${items.join('、')}`;
    }
    case 'has_resp':
      return negated ? '尚未获得响应' : '已有上游响应';
    case 'has_wanted_ans':
      return negated ? '无有效目标记录' : '包含有效目标记录';
    case 'cache_hit':
      return negated ? '未命中缓存' : '命中本地缓存';
    case 'rcode': {
      const labels = rest.map((r) => RCODE_ZH[r.toUpperCase()] ?? r);
      return `${prefix}响应状态为 ${labels.join(' / ')}`;
    }
    case 'client_ip':
      return `${prefix}客户端网段 ${rest.join(', ')}`;
    case 'ptr_ip':
      return `${prefix}反向解析网段 ${rest.join(', ')}`;
    case 'protocol':
      return `${prefix}接入协议 ${rest.map((s) => s.toUpperCase()).join(' / ')}`;
    case 'conn_ip_family':
      return `${prefix}客户端连接为 ${rest.includes('v6') ? 'IPv6' : 'IPv4'}`;
    case 'listen_tag':
      return `${prefix}来自监听口 ${rest.join(' / ')}`;
    case 'qname':
      return `${prefix}查询域名匹配 ${rest.join(' / ')}`;
    case 'qname_feature':
      return `${prefix}域名特征：${rest.map((f) => FEATURE_ZH[f.toLowerCase()] ?? f).join('、')}`;
    case 'svcb_param':
      return `${prefix}HTTPS 参数含 ${rest.join(' / ')}`;
    case 'cname':
      return `${prefix}CNAME 指向 ${rest.join(' / ')}`;
    case 'cname_cloaking':
      return `${prefix}CNAME 伪装命中 ${rest.map((t) => humanizeTag(t, plugins, metaById)).join('、')}`;
    case 'domain_group': {
      const grp = rest[1]?.toLowerCase() === 'foreign' ? '国外域名' : '国内域名';
      return `${prefix}域名归属为 ${grp}`;
    }
    case 'mark':
      return `${prefix}携带标记 ${rest.join(' / ')}`;
    default:
      if (plugins.some((p) => p.tag === expr)) {
        return `${prefix}${humanizeTag(expr, plugins, metaById)}`;
      }
      return `${prefix}${expr}`;
  }
}

export function humanizeExec(
  raw: string,
  plugins: PluginSpec[] = [],
  metaById?: Map<string, PluginMeta>,
): string {
  const trimmed = raw.trim();
  if (!trimmed) return '未设置动作';
  if (trimmed.startsWith('$')) {
    return humanizeTag(trimmed.slice(1), plugins, metaById);
  }

  const parts = trimmed.split(/\s+/);
  const cmd = parts[0]?.toLowerCase() ?? '';
  const rest = parts.slice(1);

  switch (cmd) {
    case 'accept':
      return '立即放行并结束';
    case 'return':
      return '返回上层规则链';
    case 'drop_resp':
      return '清空当前响应';
    case 'bypass_cache':
      return '跳过本地缓存';
    case 'goto':
      return `转入 ${humanizeTag(rest[0] ?? '', plugins, metaById)} 并结束`;
    case 'jump':
      return `调用子链 ${humanizeTag(rest[0] ?? '', plugins, metaById)}`;
    case 'reject': {
      const code = RCODE_ZH[(rest[0] ?? 'REFUSED').toUpperCase()] ?? rest[0] ?? '拒绝解析';
      const ede = rest[1] ? ` · ${EDE_ZH[rest[1].toLowerCase()] ?? rest[1]}` : '';
      return `拦截拒答（${code}${ede}）`;
    }
    case 'black_hole':
      return rest.length > 0 ? `黑洞应答（${rest.join(', ')}）` : '黑洞应答（0.0.0.0 / ::）';
    case 'ttl': {
      const range = rest.join(' - ') || '默认';
      return `限制响应 TTL（${range} 秒）`;
    }
    case 'set_ede': {
      const ede = EDE_ZH[(rest[0] ?? '').toLowerCase()] ?? rest[0] ?? '';
      return `附加诊断原因（${ede}）`;
    }
    case 'set_mark':
      return `写入上下文标记（${rest.join(', ')}）`;
    default:
      if (plugins.some((p) => p.tag === trimmed)) {
        return humanizeTag(trimmed, plugins, metaById);
      }
      return trimmed;
  }
}

export type ExecFormKind =
  | 'plugin'
  | 'goto'
  | 'jump'
  | 'reject'
  | 'black_hole'
  | 'ttl'
  | 'set_ede'
  | 'drop_resp'
  | 'bypass_cache'
  | 'accept'
  | 'return'
  | 'set_mark'
  | 'custom';

export interface ExecFormState {
  kind: ExecFormKind;
  targetTag: string;
  rejectRcode: string;
  rejectEde: string;
  ttlMin: number;
  ttlMax: number;
  edeCode: string;
  edeText: string;
  markValue: string;
  blackHoleIps: string;
  customRaw: string;
}

export function parseExecToForm(raw: string): ExecFormState {
  const base: ExecFormState = {
    kind: 'plugin',
    targetTag: '',
    rejectRcode: 'NXDOMAIN',
    rejectEde: 'blocked',
    ttlMin: 1,
    ttlMax: 15,
    edeCode: 'blocked',
    edeText: '',
    markValue: '1',
    blackHoleIps: '0.0.0.0 ::',
    customRaw: raw.trim(),
  };
  const trimmed = raw.trim();
  if (!trimmed) return base;
  if (trimmed.startsWith('$')) {
    return { ...base, kind: 'plugin', targetTag: trimmed.slice(1) };
  }
  const parts = trimmed.split(/\s+/);
  const cmd = parts[0]?.toLowerCase() ?? '';
  const rest = parts.slice(1);
  switch (cmd) {
    case 'goto':
      return { ...base, kind: 'goto', targetTag: (rest[0] ?? '').replace(/^\$/, '') };
    case 'jump':
      return { ...base, kind: 'jump', targetTag: (rest[0] ?? '').replace(/^\$/, '') };
    case 'reject':
      return {
        ...base,
        kind: 'reject',
        rejectRcode: (rest[0] ?? 'REFUSED').toUpperCase(),
        rejectEde: rest[1] ?? '',
      };
    case 'black_hole':
      return { ...base, kind: 'black_hole', blackHoleIps: rest.join(' ') || '0.0.0.0 ::' };
    case 'ttl': {
      const seg = rest[0] ?? '1-15';
      if (seg.includes('-')) {
        const [a, b] = seg.split('-');
        return { ...base, kind: 'ttl', ttlMin: Number(a) || 1, ttlMax: Number(b) || 15 };
      }
      return {
        ...base,
        kind: 'ttl',
        ttlMin: Number(seg) || 1,
        ttlMax: Number(rest[1] ?? seg) || 15,
      };
    }
    case 'set_ede':
      return {
        ...base,
        kind: 'set_ede',
        edeCode: rest[0] ?? 'blocked',
        edeText: rest.slice(1).join(' '),
      };
    case 'drop_resp':
      return { ...base, kind: 'drop_resp' };
    case 'bypass_cache':
      return { ...base, kind: 'bypass_cache' };
    case 'accept':
      return { ...base, kind: 'accept' };
    case 'return':
      return { ...base, kind: 'return' };
    case 'set_mark':
      return { ...base, kind: 'set_mark', markValue: rest.join(' ') || '1' };
    default:
      // Single bare identifier -> plugin tag; multi-token unknown instruction -> lossless custom mode.
      if (parts.length === 1) {
        return { ...base, kind: 'plugin', targetTag: trimmed };
      }
      return { ...base, kind: 'custom', customRaw: trimmed };
  }
}

export function buildExecFromForm(form: ExecFormState): string {
  switch (form.kind) {
    case 'plugin':
      return form.targetTag ? `$${form.targetTag.replace(/^\$/, '')}` : '';
    case 'goto':
      return form.targetTag ? `goto $${form.targetTag.replace(/^\$/, '')}` : '';
    case 'jump':
      return form.targetTag ? `jump $${form.targetTag.replace(/^\$/, '')}` : '';
    case 'reject':
      return form.rejectEde
        ? `reject ${form.rejectRcode} ${form.rejectEde}`
        : `reject ${form.rejectRcode}`;
    case 'black_hole':
      return form.blackHoleIps.trim()
        ? `black_hole ${form.blackHoleIps.trim()}`
        : 'black_hole';
    case 'ttl':
      return `ttl ${form.ttlMin}-${form.ttlMax}`;
    case 'set_ede': {
      const code = form.edeCode.trim() || 'blocked';
      const text = form.edeText.trim();
      return text ? `set_ede ${code} ${text}` : `set_ede ${code}`;
    }
    case 'drop_resp':
      return 'drop_resp';
    case 'bypass_cache':
      return 'bypass_cache';
    case 'accept':
      return 'accept';
    case 'return':
      return 'return';
    case 'set_mark':
      return `set_mark ${form.markValue.trim() || '1'}`;
    case 'custom':
      return form.customRaw.trim();
  }
}
