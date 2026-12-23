use std::any::Any;
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;

use async_trait::async_trait;
use rigel_core::{
    ActionPlugin, BuiltPlugin, CatalogField, DependencyEdge, ExecStep, NextStep, PluginCategory,
    PluginFactory, PluginInitCtx, PluginMeta, PluginRegistry, PluginSpec, QueryContext, Result,
    RigelError, RulePlugin,
};
use rigel_proto::{
    A, AAAA, EdeCode, RData, Record, RecordType, ResponseCode, attach_synthetic_soa, clamp_ttls,
    make_response, set_ede,
};
use serde::Deserialize;

const MAX_SEQUENCE_RECURSION_DEPTH: u8 = 16;

const BUILTIN_EXEC_CMDS: &[&str] = &[
    "accept",
    "return",
    "drop_resp",
    "bypass_cache",
    "jump",
    "goto",
    "reject",
    "black_hole",
    "ttl",
    "set_ede",
    "set_mark",
];

const BUILTIN_INLINE_RULES: &[&str] = &[
    "client_ip",
    "listen_tag",
    "protocol",
    "conn_ip_family",
    "qtype",
    "qclass",
    "ptr_ip",
    "edns",
    "domain_group",
    "qname",
    "qname_feature",
    "resp_ip",
    "resp_ip_class",
    "rcode",
    "has_resp",
    "has_wanted_ans",
    "cname",
    "cname_cloaking",
    "svcb_param",
    "mark",
    "cache_hit",
];

/// Resolve a rule expression (supports leading `!`, `$rule_tag`, or inline `<type> <args>`).
pub(crate) fn resolve_rule_expr(
    raw: &str,
    ctx: &PluginInitCtx<'_>,
) -> Result<(bool, Arc<dyn RulePlugin>)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(RigelError::Config("empty rule expression".into()));
    }
    let (negated, expr) = if let Some(rest) = trimmed.strip_prefix('!') {
        (true, rest.trim())
    } else {
        (false, trimmed)
    };
    if let Some(tag) = expr.strip_prefix('$') {
        return Ok((negated, ctx.rule(tag.trim())?));
    }
    let mut split = expr.splitn(2, char::is_whitespace);
    let plugin_type = split.next().unwrap_or("");
    let args = split.next().unwrap_or("").trim();
    if let Some(factory) = ctx.registry.get(plugin_type) {
        let rule = factory.build_inline_rule(args, ctx)?;
        return Ok((negated, rule));
    }
    // Allow bare rule tag without leading `$` if it exists in context.
    if let Ok(rule) = ctx.rule(expr) {
        return Ok((negated, rule));
    }
    Err(RigelError::Config(format!(
        "unknown rule expression or tag '{raw}'"
    )))
}

#[derive(Debug, Clone, Deserialize)]
struct SequenceStepSpec {
    #[serde(default)]
    matches: MatchList,
    exec: String,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(untagged)]
enum MatchList {
    #[default]
    Empty,
    Single(String),
    Many(Vec<String>),
}

impl MatchList {
    fn as_vec(&self) -> Vec<String> {
        match self {
            Self::Empty => Vec::new(),
            Self::Single(s) if s.trim().is_empty() => Vec::new(),
            Self::Single(s) => vec![s.clone()],
            Self::Many(v) => v
                .iter()
                .filter(|s| !s.trim().is_empty())
                .cloned()
                .collect(),
        }
    }
}

fn parse_step_specs(args: &serde_json::Value) -> Result<Vec<SequenceStepSpec>> {
    if args.is_null() {
        return Ok(Vec::new());
    }
    if let Some(arr) = args.as_array() {
        return serde_json::from_value(serde_json::Value::Array(arr.clone()))
            .map_err(|e| RigelError::Config(format!("invalid sequence steps: {e}")));
    }
    if let Some(steps) = args.get("steps") {
        return serde_json::from_value(steps.clone())
            .map_err(|e| RigelError::Config(format!("invalid sequence.steps: {e}")));
    }
    Err(RigelError::Config(
        "sequence args must be an array of steps or { \"steps\": [...] }".into(),
    ))
}

#[derive(Debug)]
enum CompiledExec {
    Plugin(Arc<dyn ActionPlugin>),
    Jump(Arc<dyn ActionPlugin>),
    Goto(Arc<dyn ActionPlugin>),
    Accept,
    Return,
    Reject {
        rcode: ResponseCode,
        ede: Option<(u16, Option<String>)>,
        mark_blocked: bool,
    },
    BlackHole(Vec<IpAddr>),
    Ttl {
        min: Option<u32>,
        max: Option<u32>,
    },
    SetEde {
        code: u16,
        text: Option<String>,
    },
    DropResp,
    BypassCache,
    SetMark(Vec<u32>),
}

#[derive(Debug)]
struct CompiledStep {
    matches: Vec<(bool, Arc<dyn RulePlugin>)>,
    exec: CompiledExec,
    label: String,
}

#[derive(Debug)]
pub struct SequenceAction {
    tag: String,
    steps: Arc<Vec<CompiledStep>>,
}

impl SequenceAction {
    fn run_from<'a>(
        tag: String,
        steps: Arc<Vec<CompiledStep>>,
        index: usize,
        ctx: &'a mut QueryContext,
    ) -> Pin<Box<dyn Future<Output = Result<ExecStep>> + Send + 'a>> {
        Box::pin(async move {
            let mut idx = index;
            while idx < steps.len() {
                let step = &steps[idx];
                let mut matched = true;
                for (negated, rule) in &step.matches {
                    let hit = rule.is_match(ctx);
                    if hit == *negated {
                        matched = false;
                        break;
                    }
                }
                if !matched {
                    idx += 1;
                    continue;
                }

                ctx.record_trace(&tag, &step.label, "exec", "matched");

                match &step.exec {
                    CompiledExec::Accept => return Ok(ExecStep::Stop),
                    CompiledExec::Return => return Ok(ExecStep::Return),
                    CompiledExec::DropResp => {
                        ctx.response = None;
                        ctx.wire_response = None;
                        ctx.wire_rcode = None;
                        ctx.wire_answer_summary = None;
                        idx += 1;
                    }
                    CompiledExec::BypassCache => {
                        ctx.bypass_cache = true;
                        idx += 1;
                    }
                    CompiledExec::SetMark(marks) => {
                        for m in marks {
                            ctx.marks.insert(*m);
                        }
                        idx += 1;
                    }
                    CompiledExec::Reject {
                        rcode,
                        ede,
                        mark_blocked,
                    } => {
                        let mut resp = make_response(&ctx.request, *rcode);
                        if matches!(rcode, ResponseCode::NXDomain | ResponseCode::NoError) {
                            attach_synthetic_soa(&mut resp, 60);
                        }
                        if let Some((code, text)) = ede {
                            set_ede(&mut resp, *code, text.as_deref());
                        }
                        ctx.set_response(resp);
                        if *mark_blocked {
                            ctx.blocked = true;
                        }
                        return Ok(ExecStep::Stop);
                    }
                    CompiledExec::BlackHole(ips) => {
                        let mut resp = make_response(&ctx.request, ResponseCode::NoError);
                        if let Some(q) = ctx.first_query() {
                            let qtype = q.query_type();
                            let owner = q.name().clone();
                            for ip in ips {
                                match (qtype, ip) {
                                    (RecordType::A, IpAddr::V4(v4)) => {
                                        resp.add_answer(Record::from_rdata(
                                            owner.clone(),
                                            60,
                                            RData::A(A(*v4)),
                                        ));
                                    }
                                    (RecordType::AAAA, IpAddr::V6(v6)) => {
                                        resp.add_answer(Record::from_rdata(
                                            owner.clone(),
                                            60,
                                            RData::AAAA(AAAA(*v6)),
                                        ));
                                    }
                                    _ => {}
                                }
                            }
                            if resp.answers().is_empty() {
                                attach_synthetic_soa(&mut resp, 60);
                            }
                        }
                        ctx.set_response(resp);
                        ctx.blocked = true;
                        return Ok(ExecStep::Stop);
                    }
                    CompiledExec::Ttl { min, max } => {
                        if let Some(resp) = ctx.ensure_decoded_response() {
                            clamp_ttls(resp, *min, *max);
                            ctx.wire_response = None;
                        }
                        idx += 1;
                    }
                    CompiledExec::SetEde { code, text } => {
                        if let Some(resp) = ctx.ensure_decoded_response() {
                            set_ede(resp, *code, text.as_deref());
                            ctx.wire_response = None;
                        }
                        idx += 1;
                    }
                    CompiledExec::Jump(action) => {
                        let res = action.execute(ctx, None).await?;
                        if res == ExecStep::Stop {
                            return Ok(ExecStep::Stop);
                        }
                        idx += 1;
                    }
                    CompiledExec::Goto(action) => {
                        let _ = action.execute(ctx, None).await?;
                        return Ok(ExecStep::Stop);
                    }
                    CompiledExec::Plugin(action) => {
                        if action.wraps_next() {
                            let next_tag = tag.clone();
                            let next_steps = steps.clone();
                            let next_idx = idx + 1;
                            let next = NextStep::new(move |c| {
                                Self::run_from(next_tag, next_steps, next_idx, c)
                            });
                            return action.execute(ctx, Some(next)).await;
                        }
                        match action.execute(ctx, None).await? {
                            ExecStep::Next => idx += 1,
                            ExecStep::Stop => return Ok(ExecStep::Stop),
                            ExecStep::Return => return Ok(ExecStep::Return),
                        }
                    }
                }
            }
            Ok(ExecStep::Next)
        })
    }
}

#[async_trait]
impl ActionPlugin for SequenceAction {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn plugin_type(&self) -> &str {
        "sequence"
    }

    fn as_any(&self) -> &dyn Any {
        self
    }

    async fn execute(&self, ctx: &mut QueryContext, next: Option<NextStep>) -> Result<ExecStep> {
        if ctx.recursion_depth >= MAX_SEQUENCE_RECURSION_DEPTH {
            return Err(RigelError::Runtime(format!(
                "sequence '{}' exceeded max call depth ({MAX_SEQUENCE_RECURSION_DEPTH})",
                self.tag
            )));
        }
        ctx.recursion_depth += 1;
        let res = Self::run_from(self.tag.clone(), self.steps.clone(), 0, ctx).await;
        ctx.recursion_depth = ctx.recursion_depth.saturating_sub(1);
        let step = res?;
        // Confine `ExecStep::Return` to this sequence frame so callers continue normally (`C08`).
        let normalized = match step {
            ExecStep::Return => ExecStep::Next,
            other => other,
        };
        if normalized == ExecStep::Next
            && let Some(cont) = next
        {
            return cont.run(ctx).await;
        }
        Ok(normalized)
    }
}

fn parse_rcode_str(raw: &str) -> Result<ResponseCode> {
    if let Ok(n) = raw.parse::<u16>() {
        if n > 4095 {
            return Err(RigelError::Config(format!(
                "RCODE '{n}' out of 12-bit DNS range (0..=4095)"
            )));
        }
        let low = (n & 0x0f) as u8;
        let high = ((n >> 4) & 0xff) as u8;
        return Ok(ResponseCode::from(high, low));
    }
    Ok(match raw.trim().to_ascii_uppercase().as_str() {
        "NOERROR" => ResponseCode::NoError,
        "FORMERR" => ResponseCode::FormErr,
        "SERVFAIL" => ResponseCode::ServFail,
        "NXDOMAIN" => ResponseCode::NXDomain,
        "NOTIMP" => ResponseCode::NotImp,
        "REFUSED" => ResponseCode::Refused,
        "YXDOMAIN" => ResponseCode::YXDomain,
        other => return Err(RigelError::Config(format!("unknown rcode '{other}'"))),
    })
}

fn compile_exec(raw: &str, ctx: &PluginInitCtx<'_>) -> Result<CompiledExec> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(RigelError::Config(
            "sequence step 'exec' cannot be empty".into(),
        ));
    }
    if let Some(tag) = trimmed.strip_prefix('$') {
        return Ok(CompiledExec::Plugin(ctx.action(tag.trim())?));
    }
    let mut parts = trimmed.split_whitespace();
    let cmd = parts.next().unwrap_or("");
    match cmd {
        "accept" => Ok(CompiledExec::Accept),
        "return" => Ok(CompiledExec::Return),
        "drop_resp" => Ok(CompiledExec::DropResp),
        "bypass_cache" => Ok(CompiledExec::BypassCache),
        "jump" => {
            let target = parts
                .next()
                .ok_or_else(|| RigelError::Config("jump requires target action".into()))?
                .trim_start_matches('$');
            Ok(CompiledExec::Jump(ctx.action(target)?))
        }
        "goto" => {
            let target = parts
                .next()
                .ok_or_else(|| RigelError::Config("goto requires target action".into()))?
                .trim_start_matches('$');
            Ok(CompiledExec::Goto(ctx.action(target)?))
        }
        "reject" => {
            let rcode = match parts.next() {
                Some(tok) => parse_rcode_str(tok)?,
                None => ResponseCode::Refused,
            };
            let ede = parts
                .next()
                .and_then(EdeCode::parse_name)
                .map(|c| (c, None));
            let mark_blocked = matches!(rcode, ResponseCode::NXDomain | ResponseCode::Refused)
                || ede.as_ref().is_some_and(|(c, _)| (15..=18).contains(c));
            Ok(CompiledExec::Reject {
                rcode,
                ede,
                mark_blocked,
            })
        }
        "black_hole" => {
            let mut ips = Vec::new();
            for tok in parts {
                let ip: IpAddr = tok
                    .parse()
                    .map_err(|_| RigelError::Config(format!("invalid black_hole IP '{tok}'")))?;
                ips.push(ip);
            }
            if ips.is_empty() {
                ips.push("0.0.0.0".parse().unwrap());
                ips.push("::".parse().unwrap());
            }
            Ok(CompiledExec::BlackHole(ips))
        }
        "ttl" => {
            let first = parts.next().ok_or_else(|| {
                RigelError::Config("ttl expects '<min> [max]' or '<min>-<max>'".into())
            })?;
            if let Some((a, b)) = first.split_once('-') {
                let min = if a.is_empty() {
                    None
                } else {
                    Some(
                        a.parse::<u32>()
                            .map_err(|_| RigelError::Config(format!("invalid ttl '{a}'")))?,
                    )
                };
                let max = if b.is_empty() {
                    None
                } else {
                    Some(
                        b.parse::<u32>()
                            .map_err(|_| RigelError::Config(format!("invalid ttl '{b}'")))?,
                    )
                };
                Ok(CompiledExec::Ttl { min, max })
            } else {
                let min: u32 = first
                    .parse()
                    .map_err(|_| RigelError::Config(format!("invalid ttl '{first}'")))?;
                let max = match parts.next() {
                    Some(b) => Some(
                        b.parse::<u32>()
                            .map_err(|_| RigelError::Config(format!("invalid ttl '{b}'")))?,
                    ),
                    None => Some(min),
                };
                Ok(CompiledExec::Ttl {
                    min: Some(min),
                    max,
                })
            }
        }
        "set_ede" => {
            let code_tok = parts
                .next()
                .ok_or_else(|| RigelError::Config("set_ede requires an EDE code".into()))?;
            let code = EdeCode::parse_name(code_tok)
                .ok_or_else(|| RigelError::Config(format!("unknown EDE code '{code_tok}'")))?;
            let rest: Vec<&str> = parts.collect();
            let text = if rest.is_empty() {
                None
            } else {
                Some(rest.join(" "))
            };
            Ok(CompiledExec::SetEde { code, text })
        }
        "set_mark" => {
            let marks = parts
                .map(|t| {
                    t.parse::<u32>()
                        .map_err(|_| RigelError::Config(format!("invalid mark '{t}'")))
                })
                .collect::<Result<Vec<_>>>()?;
            Ok(CompiledExec::SetMark(marks))
        }
        other => {
            if let Ok(act) = ctx.action(other) {
                return Ok(CompiledExec::Plugin(act));
            }
            Err(RigelError::Config(format!(
                "unknown sequence exec instruction '{trimmed}'"
            )))
        }
    }
}

fn collect_rule_deps(source: &str, raw: &str, out: &mut Vec<DependencyEdge>) {
    let expr = raw.trim().trim_start_matches('!').trim();
    if let Some(tag) = expr.strip_prefix('$') {
        out.push(DependencyEdge {
            source: source.to_string(),
            field: "matches".into(),
            target: tag.trim().to_string(),
            expected_category: PluginCategory::Rule,
        });
        return;
    }
    let tokens: Vec<&str> = expr.split_whitespace().collect();
    if tokens.is_empty() {
        return;
    }
    // Single bare token not matching a built-in inline rule -> treat as bare rule tag dependency (`C08`).
    if tokens.len() == 1 && !BUILTIN_INLINE_RULES.contains(&tokens[0]) {
        out.push(DependencyEdge {
            source: source.to_string(),
            field: "matches".into(),
            target: tokens[0].to_string(),
            expected_category: PluginCategory::Rule,
        });
        return;
    }
    for tok in &tokens[1..] {
        if let Some(tag) = tok.strip_prefix('$') {
            out.push(DependencyEdge {
                source: source.to_string(),
                field: "matches".into(),
                target: tag.trim().to_string(),
                expected_category: PluginCategory::Rule,
            });
        }
    }
}

fn collect_exec_deps(source: &str, raw: &str, out: &mut Vec<DependencyEdge>) {
    let trimmed = raw.trim();
    if let Some(tag) = trimmed.strip_prefix('$') {
        out.push(DependencyEdge {
            source: source.to_string(),
            field: "exec".into(),
            target: tag.trim().to_string(),
            expected_category: PluginCategory::Action,
        });
        return;
    }
    let tokens: Vec<&str> = trimmed.split_whitespace().collect();
    if tokens.is_empty() {
        return;
    }
    if matches!(tokens[0], "jump" | "goto")
        && let Some(target) = tokens.get(1)
    {
        out.push(DependencyEdge {
            source: source.to_string(),
            field: "exec".into(),
            target: target.trim_start_matches('$').to_string(),
            expected_category: PluginCategory::Action,
        });
        return;
    }
    // Single bare token not matching a built-in command -> treat as bare action tag dependency (`C08`).
    if tokens.len() == 1 && !BUILTIN_EXEC_CMDS.contains(&tokens[0]) {
        out.push(DependencyEdge {
            source: source.to_string(),
            field: "exec".into(),
            target: tokens[0].to_string(),
            expected_category: PluginCategory::Action,
        });
    }
}

struct SequenceFactory;
impl PluginFactory for SequenceFactory {
    fn meta(&self) -> PluginMeta {
        PluginMeta {
            id: "sequence".into(),
            name_zh: "规则链编排 (sequence)".into(),
            category: PluginCategory::Action,
            group_zh: "编排与控制流".into(),
            description_zh: "按顺序将规则类条件与功能类动作自由组合；支持中间件包裹、条件分支、jump/goto 与单帧 return 控制。".into(),
            default_args: serde_json::json!([
                { "exec": "$recorder" },
                { "matches": ["$ad_rules"], "exec": "reject NXDOMAIN blocked" },
                { "exec": "$cn_forward" }
            ]),
            fields: vec![CatalogField {
                key: "steps".into(),
                label: "编排步骤列表".into(),
                kind: "json".into(),
                required: true,
                options: vec![],
                placeholder: None,
            }],
            supports_inline_rule: false,
        }
    }

    fn dependencies(&self, spec: &PluginSpec) -> Result<Vec<DependencyEdge>> {
        let steps = parse_step_specs(&spec.args)?;
        let mut edges = Vec::new();
        for step in &steps {
            for m in step.matches.as_vec() {
                collect_rule_deps(&spec.tag, &m, &mut edges);
            }
            collect_exec_deps(&spec.tag, &step.exec, &mut edges);
        }
        Ok(edges)
    }

    fn build(&self, spec: &PluginSpec, ctx: &PluginInitCtx<'_>) -> Result<BuiltPlugin> {
        let step_specs = parse_step_specs(&spec.args)?;
        let mut steps = Vec::with_capacity(step_specs.len());
        for s in step_specs {
            let mut matches = Vec::new();
            for m in s.matches.as_vec() {
                matches.push(resolve_rule_expr(&m, ctx)?);
            }
            let exec = compile_exec(&s.exec, ctx)?;
            steps.push(CompiledStep {
                matches,
                exec,
                label: s.exec,
            });
        }
        Ok(BuiltPlugin::Action(Arc::new(SequenceAction {
            tag: spec.tag.clone(),
            steps: Arc::new(steps),
        })))
    }
}

pub fn register(registry: &mut PluginRegistry) {
    registry.register(Arc::new(SequenceFactory));
}
