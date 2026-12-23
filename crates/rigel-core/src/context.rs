use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Instant;

use ahash::AHashSet;
use rigel_proto::{DNSClass, Message, Query, RecordType, ResponseCode, decode_message};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Udp,
    Tcp,
    Dot,
    Doh,
    Doq,
}

impl Protocol {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Udp => "udp",
            Self::Tcp => "tcp",
            Self::Dot => "dot",
            Self::Doh => "doh",
            Self::Doq => "doq",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        Some(match raw.trim().to_ascii_lowercase().as_str() {
            "udp" => Self::Udp,
            "tcp" => Self::Tcp,
            "dot" | "tls" => Self::Dot,
            "doh" | "https" | "http" => Self::Doh,
            "doq" | "quic" => Self::Doq,
            _ => return None,
        })
    }

    #[inline]
    pub fn is_encrypted(self) -> bool {
        matches!(self, Self::Dot | Self::Doh | Self::Doq)
    }
}

/// Immutable inbound transport metadata captured at the listener edge.
#[derive(Debug, Clone)]
pub struct IngressMeta {
    pub listen_tag: Arc<str>,
    pub local_addr: SocketAddr,
    pub peer_addr: SocketAddr,
    pub protocol: Protocol,
    pub server_name: Option<Arc<str>>,
    pub url_path: Option<Arc<str>>,
    pub doh_headers: Arc<HashMap<String, String>>,
}

impl IngressMeta {
    pub fn simple(
        listen_tag: impl Into<Arc<str>>,
        peer_addr: SocketAddr,
        protocol: Protocol,
    ) -> Self {
        Self {
            listen_tag: listen_tag.into(),
            local_addr: SocketAddr::from(([0, 0, 0, 0], 53)),
            peer_addr: normalize_v4_mapped(peer_addr),
            protocol,
            server_name: None,
            url_path: None,
            doh_headers: Arc::new(HashMap::new()),
        }
    }

    #[inline]
    pub fn client_ip(&self) -> IpAddr {
        self.peer_addr.ip()
    }

    #[inline]
    pub fn is_ipv6(&self) -> bool {
        self.peer_addr.is_ipv6()
    }
}

pub fn normalize_v4_mapped(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) => {
            if let Some(v4) = v6.ip().to_ipv4_mapped() {
                SocketAddr::new(IpAddr::V4(v4), v6.port())
            } else {
                SocketAddr::V6(v6)
            }
        }
        other => other,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecStep {
    /// Continue to next instruction in current sequence.
    Next,
    /// Stop current sequence immediately (accept / short-circuit).
    Stop,
    /// Return control to caller sequence.
    Return,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TraceEvent {
    pub sequence: String,
    pub plugin: String,
    pub kind: String,
    pub detail: String,
    pub elapsed_us: u64,
}

/// Mutable per-query state shared across all Rule and Action atomic plugins.
#[derive(Debug, Clone)]
pub struct QueryContext {
    pub ingress: IngressMeta,
    pub request: Message,
    pub response: Option<Message>,
    /// Pre-encoded wire response from zero-AST cache fast path.
    pub wire_response: Option<Vec<u8>>,
    pub wire_rcode: Option<ResponseCode>,
    pub wire_answer_summary: Option<Arc<str>>,
    pub allow_wire_fastpath: bool,
    /// Precomputed normalized lowercase QNAME without trailing dot.
    pub qname_lower: Box<str>,
    pub qtype: Option<RecordType>,
    pub qclass: Option<DNSClass>,
    /// Set to `true` only when a client-dimension rule actually matches, preventing
    /// client-specific answers from polluting shared cache entries.
    pub client_scoped: bool,
    pub recursion_depth: u8,
    pub marks: AHashSet<u32>,
    pub cache_hit: bool,
    pub bypass_cache: bool,
    pub single_upstream_probe: bool,
    pub upstream_tag: Option<Arc<str>>,
    pub upstream_rtt_ms: Option<u32>,
    pub route_label: Option<String>,
    pub blocked: bool,
    pub trace_enabled: bool,
    pub trace: Vec<TraceEvent>,
    pub started_at: Instant,
}

impl QueryContext {
    pub fn new(ingress: IngressMeta, request: Message) -> Self {
        let (qname_lower, qtype, qclass) = extract_query_meta(&request);
        Self {
            ingress,
            request,
            response: None,
            wire_response: None,
            wire_rcode: None,
            wire_answer_summary: None,
            allow_wire_fastpath: false,
            qname_lower,
            qtype,
            qclass,
            client_scoped: false,
            recursion_depth: 0,
            marks: AHashSet::new(),
            cache_hit: false,
            bypass_cache: false,
            single_upstream_probe: false,
            upstream_tag: None,
            upstream_rtt_ms: None,
            route_label: None,
            blocked: false,
            trace_enabled: false,
            trace: Vec::new(),
            started_at: Instant::now(),
        }
    }

    pub fn fork_for_subquery(&self, request: Message) -> Self {
        let mut copy = Self::new(self.ingress.clone(), request);
        copy.marks = self.marks.clone();
        copy.bypass_cache = self.bypass_cache;
        copy.single_upstream_probe = self.single_upstream_probe;
        copy.client_scoped = self.client_scoped;
        copy.recursion_depth = self.recursion_depth;
        copy.trace_enabled = self.trace_enabled;
        copy.allow_wire_fastpath = false;
        copy
    }

    /// Re-sync cached QNAME/QTYPE/QCLASS metadata after mutating `ctx.request`.
    pub fn refresh_query_meta(&mut self) {
        let (qname_lower, qtype, qclass) = extract_query_meta(&self.request);
        self.qname_lower = qname_lower;
        self.qtype = qtype;
        self.qclass = qclass;
    }

    /// Merge the outcome of a speculative/fallback branch back into this context.
    pub fn merge_from_branch(&mut self, branch: QueryContext) {
        self.response = branch.response;
        self.wire_response = branch.wire_response;
        self.wire_rcode = branch.wire_rcode;
        self.wire_answer_summary = branch.wire_answer_summary;
        self.marks = branch.marks;
        self.cache_hit = branch.cache_hit;
        self.upstream_tag = branch.upstream_tag;
        self.upstream_rtt_ms = branch.upstream_rtt_ms;
        self.route_label = branch.route_label;
        self.blocked = branch.blocked;
        self.client_scoped |= branch.client_scoped;
        if self.trace_enabled {
            for ev in branch.trace {
                if self.trace.len() < 128 {
                    self.trace.push(ev);
                } else {
                    break;
                }
            }
        }
    }

    /// Lazily decode `wire_response` into `response` if an outer middleware inspects/mutates it.
    pub fn ensure_decoded_response(&mut self) -> Option<&mut Message> {
        if self.response.is_none()
            && let Some(wire) = self.wire_response.take()
            && let Ok(msg) = decode_message(&wire)
        {
            self.response = Some(msg);
        }
        self.response.as_mut()
    }

    /// Clear any cached wire representation when `self.response` is set or modified.
    #[inline]
    pub fn set_response(&mut self, response: Message) {
        self.wire_response = None;
        self.wire_rcode = None;
        self.wire_answer_summary = None;
        self.response = Some(response);
    }

    #[inline]
    pub fn has_response(&self) -> bool {
        self.response.is_some() || self.wire_response.is_some()
    }

    #[inline]
    pub fn effective_rcode(&self) -> ResponseCode {
        if let Some(resp) = &self.response {
            resp.response_code()
        } else if let Some(rc) = self.wire_rcode {
            rc
        } else {
            ResponseCode::NoError
        }
    }

    #[inline]
    pub fn first_query(&self) -> Option<&Query> {
        self.request.queries().first()
    }

    #[inline]
    pub fn qname_normalized(&self) -> &str {
        &self.qname_lower
    }

    #[inline]
    pub fn first_qname_normalized(&self) -> Option<String> {
        if self.qname_lower.is_empty() {
            None
        } else {
            Some(self.qname_lower.to_string())
        }
    }

    #[inline]
    pub fn first_qtype(&self) -> Option<RecordType> {
        self.qtype
    }

    #[inline]
    pub fn first_qclass(&self) -> Option<DNSClass> {
        self.qclass
    }

    pub fn record_trace(
        &mut self,
        sequence: impl Into<String>,
        plugin: impl Into<String>,
        kind: impl Into<String>,
        detail: impl Into<String>,
    ) {
        if self.trace_enabled && self.trace.len() < 128 {
            self.trace.push(TraceEvent {
                sequence: sequence.into(),
                plugin: plugin.into(),
                kind: kind.into(),
                detail: detail.into(),
                elapsed_us: self.started_at.elapsed().as_micros().min(u64::MAX as u128) as u64,
            });
        }
    }
}

fn extract_query_meta(request: &Message) -> (Box<str>, Option<RecordType>, Option<DNSClass>) {
    match request.queries().first() {
        Some(q) => (
            rigel_proto::normalize_domain(&q.name().to_ascii()).into_boxed_str(),
            Some(q.query_type()),
            Some(q.query_class()),
        ),
        None => (Box::from(""), None, None),
    }
}
