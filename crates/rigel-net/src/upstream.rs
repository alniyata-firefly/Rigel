use std::net::{IpAddr, SocketAddr, UdpSocket as StdUdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use dashmap::DashMap;
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper_util::rt::TokioIo;
use rigel_core::{Result, RigelError};
use rigel_proto::{
    Message, RecordType, ResponseCode, decode_message, encode_message, extract_ecs,
    is_matching_response, sanitize_upstream_response, set_ecs,
};
use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use socket2::{Domain, Protocol as SockProto, Socket, Type};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpSocket, UdpSocket};
use tokio::sync::{Mutex, Semaphore, mpsc, oneshot};
use tokio_rustls::TlsConnector;
use tracing::debug;
use url::Url;

use crate::tls::build_client_tls_config;

const MAX_DNS_WIRE_BYTES: usize = 65_535;
const DEFAULT_PER_UPSTREAM_INFLIGHT: usize = 512;
const MUX_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const MUX_MAX_LIFETIME: Duration = Duration::from_secs(300);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpstreamConfig {
    pub tag: String,
    pub addr: String,
    #[serde(default)]
    pub dial_addr: Option<String>,
    #[serde(default = "default_timeout_secs")]
    pub timeout_secs: u64,
    #[serde(default)]
    pub so_mark: Option<u32>,
}

fn default_timeout_secs() -> u64 {
    4
}

#[derive(Debug, Clone, Serialize)]
pub struct UpstreamMetricsSnapshot {
    pub tag: String,
    pub addr: String,
    pub so_mark: Option<u32>,
    pub queries: u64,
    pub successes: u64,
    pub errors: u64,
    pub timeouts: u64,
    pub avg_latency_ms: f64,
}

/// Persistent multiplexed TCP/DoT upstream connection with TXID demultiplexing.
struct MuxConn {
    tx: mpsc::Sender<Vec<u8>>,
    pending: Arc<DashMap<u16, oneshot::Sender<Result<Message>>>>,
    alive: Arc<AtomicBool>,
    created_at: Instant,
    next_id: AtomicU16,
}

impl MuxConn {
    fn is_usable(&self) -> bool {
        self.alive.load(Ordering::Acquire) && self.created_at.elapsed() < MUX_MAX_LIFETIME
    }

    fn alloc_txid(&self) -> u16 {
        // Mix CSPRNG offset with monotonic increment to avoid collision under concurrency.
        let base = self.next_id.fetch_add(1, Ordering::Relaxed);
        let salt = rand::random::<u16>() & 0xF000;
        let mut id = base ^ salt;
        for _ in 0..8 {
            if !self.pending.contains_key(&id) {
                return id;
            }
            id = id.wrapping_add(1);
        }
        rand::random::<u16>()
    }
}

struct MuxPool {
    target: SocketAddr,
    tls: Option<(String, TlsConnector)>,
    so_mark: Option<u32>,
    conn: Mutex<Option<Arc<MuxConn>>>,
}

impl std::fmt::Debug for MuxPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MuxPool")
            .field("target", &self.target)
            .field("tls", &self.tls.as_ref().map(|(s, _)| s))
            .finish()
    }
}

impl MuxPool {
    fn new(target: SocketAddr, tls: Option<(String, TlsConnector)>, so_mark: Option<u32>) -> Self {
        Self {
            target,
            tls,
            so_mark,
            conn: Mutex::new(None),
        }
    }

    async fn get_or_connect(&self) -> Result<Arc<MuxConn>> {
        let mut guard = self.conn.lock().await;
        if let Some(c) = guard.as_ref()
            && c.is_usable()
        {
            return Ok(c.clone());
        }
        let fresh = self.dial_new().await?;
        *guard = Some(fresh.clone());
        Ok(fresh)
    }

    async fn invalidate(&self, broken: &Arc<MuxConn>) {
        broken.alive.store(false, Ordering::Release);
        let mut guard = self.conn.lock().await;
        if let Some(cur) = guard.as_ref()
            && Arc::ptr_eq(cur, broken)
        {
            *guard = None;
        }
    }

    async fn dial_new(&self) -> Result<Arc<MuxConn>> {
        let tcp = connect_tcp_with_mark(self.target, self.so_mark).await?;
        if let Some((sni, connector)) = &self.tls {
            let server_name = ServerName::try_from(sni.clone())
                .map_err(|_| RigelError::Network(format!("invalid TLS SNI '{sni}'")))?;
            let tls_stream = connector
                .connect(server_name, tcp)
                .await
                .map_err(|e| RigelError::Network(format!("DoT handshake failed: {e}")))?;
            Ok(spawn_mux_conn(tls_stream))
        } else {
            Ok(spawn_mux_conn(tcp))
        }
    }

    /// Execute one DNS request over the multiplexed pool, retrying once on stale EOF.
    async fn query(&self, outbound: &Message) -> Result<(Message, u16)> {
        for attempt in 0..2 {
            let conn = self.get_or_connect().await?;
            let txid = conn.alloc_txid();
            let mut msg = outbound.clone();
            msg.set_id(txid);
            let wire = encode_message(&msg)?;

            let (resp_tx, resp_rx) = oneshot::channel();
            conn.pending.insert(txid, resp_tx);
            if conn.tx.send(wire).await.is_err() {
                conn.pending.remove(&txid);
                self.invalidate(&conn).await;
                if attempt == 0 {
                    continue;
                }
                return Err(RigelError::Network("multiplexed TCP/DoT writer closed".into()));
            }

            match resp_rx.await {
                Ok(Ok(resp)) => return Ok((resp, txid)),
                Ok(Err(err)) => {
                    self.invalidate(&conn).await;
                    if attempt == 0 {
                        continue;
                    }
                    return Err(err);
                }
                Err(_) => {
                    self.invalidate(&conn).await;
                    if attempt == 0 {
                        continue;
                    }
                    return Err(RigelError::Network(
                        "multiplexed TCP/DoT connection closed before reply".into(),
                    ));
                }
            }
        }
        Err(RigelError::Network("TCP/DoT pool retry exhausted".into()))
    }
}

fn spawn_mux_conn<S>(stream: S) -> Arc<MuxConn>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut reader, mut writer) = tokio::io::split(stream);
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(256);
    let pending: Arc<DashMap<u16, oneshot::Sender<Result<Message>>>> = Arc::new(DashMap::new());
    let alive = Arc::new(AtomicBool::new(true));

    let alive_w = alive.clone();
    let pending_w = pending.clone();
    tokio::spawn(async move {
        while let Ok(Some(wire)) = tokio::time::timeout(MUX_IDLE_TIMEOUT, rx.recv()).await {
            if wire.len() > u16::MAX as usize {
                continue;
            }
            let len = (wire.len() as u16).to_be_bytes();
            let res = tokio::time::timeout(Duration::from_secs(10), async {
                writer.write_all(&len).await?;
                writer.write_all(&wire).await?;
                writer.flush().await
            })
            .await;
            if res.is_err() || matches!(res, Ok(Err(_))) {
                break;
            }
        }
        alive_w.store(false, Ordering::Release);
        let _ = writer.shutdown().await;
        fail_all_pending(&pending_w, "upstream TCP/DoT writer closed");
    });

    let alive_r = alive.clone();
    let pending_r = pending.clone();
    tokio::spawn(async move {
        let mut len_buf = [0u8; 2];
        loop {
            match tokio::time::timeout(MUX_IDLE_TIMEOUT, reader.read_exact(&mut len_buf)).await {
                Ok(Ok(_)) => {}
                _ => break,
            }
            let n = u16::from_be_bytes(len_buf) as usize;
            if n < 12 {
                // Reject truncated < 12-byte DNS TCP frames cleanly.
                break;
            }
            let mut buf = vec![0u8; n];
            match tokio::time::timeout(Duration::from_secs(10), reader.read_exact(&mut buf)).await {
                Ok(Ok(_)) => {}
                _ => break,
            }
            match decode_message(&buf) {
                Ok(resp) => {
                    let id = resp.id();
                    if let Some((_, waiter)) = pending_r.remove(&id) {
                        let _ = waiter.send(Ok(resp));
                    } else {
                        // BIND 9 GL #6469: silently ignore late replies for already timed-out TXIDs
                        // without tearing down the healthy multiplexed connection.
                        debug!(txid = id, "ignoring late reply for timed-out TCP/DoT TXID");
                    }
                }
                Err(_) => break,
            }
        }
        alive_r.store(false, Ordering::Release);
        fail_all_pending(&pending_r, "upstream TCP/DoT reader EOF");
    });

    Arc::new(MuxConn {
        tx,
        pending,
        alive,
        created_at: Instant::now(),
        next_id: AtomicU16::new(rand::random()),
    })
}

fn fail_all_pending(pending: &DashMap<u16, oneshot::Sender<Result<Message>>>, reason: &str) {
    let keys: Vec<u16> = pending.iter().map(|kv| *kv.key()).collect();
    for k in keys {
        if let Some((_, tx)) = pending.remove(&k) {
            let _ = tx.send(Err(RigelError::Network(reason.to_string())));
        }
    }
}

/// Reusable persistent DoQ client endpoint + connection per upstream.
struct DoqPool {
    target: SocketAddr,
    server_name: String,
    endpoint: quinn::Endpoint,
    conn: Mutex<Option<quinn::Connection>>,
}

impl std::fmt::Debug for DoqPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DoqPool")
            .field("target", &self.target)
            .field("server_name", &self.server_name)
            .finish()
    }
}

impl DoqPool {
    fn build(
        target: SocketAddr,
        server_name: String,
        tls_cfg: Arc<rustls::ClientConfig>,
        so_mark: Option<u32>,
    ) -> Result<Self> {
        let std_udp = make_client_std_udp(target, so_mark)?;
        let mut endpoint = quinn::Endpoint::new(
            quinn::EndpointConfig::default(),
            None,
            std_udp,
            Arc::new(quinn::TokioRuntime),
        )
        .map_err(|e| RigelError::Network(format!("DoQ client endpoint failed: {e}")))?;

        let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls_cfg)
            .map_err(|e| RigelError::Network(format!("DoQ TLS config error: {e}")))?;
        let mut client_cfg = quinn::ClientConfig::new(Arc::new(quic_crypto));
        let mut transport = quinn::TransportConfig::default();
        transport.keep_alive_interval(Some(Duration::from_secs(15)));
        if let Ok(idle) = Duration::from_secs(60).try_into() {
            transport.max_idle_timeout(Some(idle));
        }
        client_cfg.transport_config(Arc::new(transport));
        endpoint.set_default_client_config(client_cfg);

        Ok(Self {
            target,
            server_name,
            endpoint,
            conn: Mutex::new(None),
        })
    }

    async fn get_or_connect(&self) -> Result<quinn::Connection> {
        let mut guard = self.conn.lock().await;
        if let Some(c) = guard.as_ref()
            && c.close_reason().is_none()
        {
            return Ok(c.clone());
        }
        let connecting = self
            .endpoint
            .connect(self.target, &self.server_name)
            .map_err(|e| RigelError::Network(format!("DoQ connect setup failed: {e}")))?;
        let conn = connecting
            .await
            .map_err(|e| RigelError::Network(format!("DoQ handshake failed: {e}")))?;
        *guard = Some(conn.clone());
        Ok(conn)
    }

    async fn invalidate(&self) {
        let mut guard = self.conn.lock().await;
        *guard = None;
    }

    async fn query(&self, wire: &[u8]) -> Result<Message> {
        for attempt in 0..2 {
            let conn = self.get_or_connect().await?;
            let res: Result<Message> = async {
                let (mut send, mut recv) = conn
                    .open_bi()
                    .await
                    .map_err(|e| RigelError::Network(format!("DoQ stream open failed: {e}")))?;
                let len = (wire.len() as u16).to_be_bytes();
                send.write_all(&len)
                    .await
                    .map_err(|e| RigelError::Network(e.to_string()))?;
                send.write_all(wire)
                    .await
                    .map_err(|e| RigelError::Network(e.to_string()))?;
                let _ = send.finish();

                let mut rlen = [0u8; 2];
                recv.read_exact(&mut rlen)
                    .await
                    .map_err(|e| RigelError::Network(e.to_string()))?;
                let n = u16::from_be_bytes(rlen) as usize;
                if n < 12 {
                    return Err(RigelError::Network("DoQ reply shorter than 12 bytes".into()));
                }
                let mut rbuf = vec![0u8; n];
                recv.read_exact(&mut rbuf)
                    .await
                    .map_err(|e| RigelError::Network(e.to_string()))?;
                decode_message(&rbuf).map_err(RigelError::from)
            }
            .await;

            match res {
                Ok(msg) => return Ok(msg),
                Err(err) => {
                    self.invalidate().await;
                    if attempt == 0 {
                        continue;
                    }
                    return Err(err);
                }
            }
        }
        Err(RigelError::Network("DoQ query failed".into()))
    }
}

enum TransportKind {
    Udp {
        target: SocketAddr,
        tcp_fallback: MuxPool,
    },
    Tcp {
        pool: MuxPool,
    },
    Dot {
        pool: MuxPool,
    },
    Doh {
        url: String,
        client: reqwest::Client,
        /// Optional SO_MARK direct HTTP/TLS connector for policy-routed DoH on Linux.
        marked_direct: Option<MarkedDohTarget>,
    },
    Doq {
        pool: DoqPool,
    },
}

#[derive(Clone)]
struct MarkedDohTarget {
    target: SocketAddr,
    is_https: bool,
    host_header: String,
    path_and_query: String,
    server_name: String,
    connector: TlsConnector,
}

impl std::fmt::Debug for TransportKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Udp { target, .. } => f.debug_struct("Udp").field("target", target).finish(),
            Self::Tcp { pool } => f.debug_struct("Tcp").field("pool", pool).finish(),
            Self::Dot { pool } => f.debug_struct("Dot").field("pool", pool).finish(),
            Self::Doh { url, .. } => f.debug_struct("Doh").field("url", url).finish(),
            Self::Doq { pool } => f.debug_struct("Doq").field("pool", pool).finish(),
        }
    }
}

#[derive(Debug)]
pub struct UpstreamTransport {
    pub tag: String,
    pub raw_addr: String,
    pub so_mark: Option<u32>,
    timeout: Duration,
    kind: TransportKind,
    per_upstream_sem: Arc<Semaphore>,
    global_sem: Option<Arc<Semaphore>>,
    queries: AtomicU64,
    successes: AtomicU64,
    errors: AtomicU64,
    timeouts: AtomicU64,
    latency_us_sum: AtomicU64,
}

impl UpstreamTransport {
    pub fn build(cfg: &UpstreamConfig) -> Result<Self> {
        Self::build_with_limits(cfg, None, &[])
    }

    pub fn build_with_limits(
        cfg: &UpstreamConfig,
        global_sem: Option<Arc<Semaphore>>,
        bootstrap_dns: &[String],
    ) -> Result<Self> {
        let addr = cfg.addr.trim();
        let timeout = Duration::from_secs(cfg.timeout_secs.clamp(1, 30));

        // Strict scheme whitelist (reject typo schemes like `dot://` or `socks5://`).
        if let Some((scheme, _)) = addr.split_once("://") {
            let s = scheme.to_ascii_lowercase();
            if !matches!(s.as_str(), "udp" | "tcp" | "tls" | "https" | "http" | "quic") {
                return Err(RigelError::Config(format!(
                    "upstream '{}' uses unsupported scheme '{}://'",
                    cfg.tag, scheme
                )));
            }
        }

        let kind = if addr.starts_with("https://") || addr.starts_with("http://") {
            let parsed = Url::parse(addr)
                .map_err(|e| RigelError::Config(format!("invalid DoH URL '{addr}': {e}")))?;
            let host = parsed
                .host_str()
                .ok_or_else(|| RigelError::Config(format!("DoH URL '{addr}' missing host")))?;
            let port = parsed.port_or_known_default().unwrap_or(443);

            let mut builder = reqwest::Client::builder()
                .connect_timeout(timeout.min(Duration::from_secs(5)))
                .timeout(timeout)
                .pool_idle_timeout(Duration::from_secs(60))
                .redirect(reqwest::redirect::Policy::none())
                .no_gzip()
                .no_brotli()
                .no_deflate()
                .use_rustls_tls();

            let mut resolved_target: Option<SocketAddr> = None;
            if let Some(dial) = cfg
                .dial_addr
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let sock = resolve_static_target(host, port, Some(dial))?;
                resolved_target = Some(sock);
                builder = builder.resolve(host, sock);
            } else if let Ok(ip) = host.trim_matches(['[', ']']).parse::<IpAddr>() {
                resolved_target = Some(SocketAddr::new(ip, port));
            } else if !bootstrap_dns.is_empty()
                && let Some(ip) = resolve_via_bootstrap_sync(host, bootstrap_dns)
            {
                let sock = SocketAddr::new(ip, port);
                resolved_target = Some(sock);
                builder = builder.resolve(host, sock);
            }

            let marked_direct = if cfg.so_mark.is_some()
                && let Some(target) = resolved_target
            {
                let path_and_query = match parsed.query() {
                    Some(q) => format!("{}?{}", parsed.path(), q),
                    None => parsed.path().to_string(),
                };
                let host_header = match parsed.port() {
                    Some(p) => format!("{host}:{p}"),
                    None => host.to_string(),
                };
                let tls = build_client_tls_config(vec![b"http/1.1".to_vec()]);
                Some(MarkedDohTarget {
                    target,
                    is_https: parsed.scheme() == "https",
                    host_header,
                    path_and_query,
                    server_name: host.to_string(),
                    connector: TlsConnector::from(tls),
                })
            } else {
                None
            };

            let client = builder
                .build()
                .map_err(|e| RigelError::Config(format!("failed to build DoH client: {e}")))?;
            TransportKind::Doh {
                url: addr.to_string(),
                client,
                marked_direct,
            }
        } else if let Some(rest) = addr.strip_prefix("tls://") {
            let (host, port) = split_host_port(rest, 853)?;
            let target = resolve_target_with_bootstrap(&host, port, cfg.dial_addr.as_deref(), bootstrap_dns)?;
            let tls = build_client_tls_config(vec![b"dot".to_vec()]);
            TransportKind::Dot {
                pool: MuxPool::new(target, Some((host, TlsConnector::from(tls))), cfg.so_mark),
            }
        } else if let Some(rest) = addr.strip_prefix("quic://") {
            let (host, port) = split_host_port(rest, 853)?;
            let target = resolve_target_with_bootstrap(&host, port, cfg.dial_addr.as_deref(), bootstrap_dns)?;
            let tls_cfg = build_client_tls_config(vec![b"doq".to_vec()]);
            let pool = DoqPool::build(target, host, tls_cfg, cfg.so_mark)?;
            TransportKind::Doq { pool }
        } else if let Some(rest) = addr.strip_prefix("tcp://") {
            let (host, port) = split_host_port(rest, 53)?;
            let target = resolve_target_with_bootstrap(&host, port, cfg.dial_addr.as_deref(), bootstrap_dns)?;
            TransportKind::Tcp {
                pool: MuxPool::new(target, None, cfg.so_mark),
            }
        } else {
            let rest = addr.strip_prefix("udp://").unwrap_or(addr);
            let (host, port) = split_host_port(rest, 53)?;
            let target = resolve_target_with_bootstrap(&host, port, cfg.dial_addr.as_deref(), bootstrap_dns)?;
            TransportKind::Udp {
                target,
                tcp_fallback: MuxPool::new(target, None, cfg.so_mark),
            }
        };

        Ok(Self {
            tag: cfg.tag.clone(),
            raw_addr: addr.to_string(),
            so_mark: cfg.so_mark,
            timeout,
            kind,
            per_upstream_sem: Arc::new(Semaphore::new(DEFAULT_PER_UPSTREAM_INFLIGHT)),
            global_sem,
            queries: AtomicU64::new(0),
            successes: AtomicU64::new(0),
            errors: AtomicU64::new(0),
            timeouts: AtomicU64::new(0),
            latency_us_sum: AtomicU64::new(0),
        })
    }

    pub fn metrics_snapshot(&self) -> UpstreamMetricsSnapshot {
        let succ = self.successes.load(Ordering::Relaxed);
        let avg_ms = if succ > 0 {
            (self.latency_us_sum.load(Ordering::Relaxed) as f64 / succ as f64) / 1000.0
        } else {
            0.0
        };
        UpstreamMetricsSnapshot {
            tag: self.tag.clone(),
            addr: self.raw_addr.clone(),
            so_mark: self.so_mark,
            queries: self.queries.load(Ordering::Relaxed),
            successes: succ,
            errors: self.errors.load(Ordering::Relaxed),
            timeouts: self.timeouts.load(Ordering::Relaxed),
            avg_latency_ms: avg_ms,
        }
    }

    pub async fn query(&self, request: &Message) -> Result<Message> {
        let _per_permit = self
            .per_upstream_sem
            .try_acquire()
            .map_err(|_| RigelError::Network(format!("upstream '{}' inflight limit reached", self.tag)))?;
        let _global_permit = if let Some(g) = &self.global_sem {
            Some(
                g.try_acquire()
                    .map_err(|_| RigelError::Network("global outbound inflight limit reached".into()))?,
            )
        } else {
            None
        };

        self.queries.fetch_add(1, Ordering::Relaxed);
        let start = Instant::now();
        let outcome = tokio::time::timeout(self.timeout, self.query_with_ecs_retry(request)).await;
        match outcome {
            Ok(Ok(resp)) => {
                self.successes.fetch_add(1, Ordering::Relaxed);
                self.latency_us_sum.fetch_add(
                    start.elapsed().as_micros().min(u64::MAX as u128) as u64,
                    Ordering::Relaxed,
                );
                Ok(resp)
            }
            Ok(Err(err)) => {
                self.errors.fetch_add(1, Ordering::Relaxed);
                Err(err)
            }
            Err(_) => {
                self.errors.fetch_add(1, Ordering::Relaxed);
                self.timeouts.fetch_add(1, Ordering::Relaxed);
                Err(RigelError::Network(format!(
                    "upstream '{}' timed out after {:?}",
                    self.tag, self.timeout
                )))
            }
        }
    }

    /// Retry once without ECS if an ECS-tagged query receives REFUSED/FORMERR.
    async fn query_with_ecs_retry(&self, request: &Message) -> Result<Message> {
        let resp = self.query_inner(request).await?;
        if extract_ecs(request).is_some()
            && matches!(
                resp.response_code(),
                ResponseCode::Refused | ResponseCode::FormErr
            )
        {
            let mut stripped = request.clone();
            set_ecs(&mut stripped, None);
            if let Ok(retry_resp) = self.query_inner(&stripped).await {
                return Ok(retry_resp);
            }
        }
        Ok(resp)
    }

    async fn query_inner(&self, request: &Message) -> Result<Message> {
        let orig_id = request.id();
        let mut outbound = request.clone();
        // RFC 9250 §4.2.1 & RFC 8484 §4.1: DoQ and DoH use Message ID 0;
        // UDP/TCP/DoT use CSPRNG TXID (mitigating BIND 9 CVE-2025-40780).
        let outbound_id = match self.kind {
            TransportKind::Doq { .. } | TransportKind::Doh { .. } => 0,
            _ => rand::random::<u16>(),
        };
        outbound.set_id(outbound_id);

        let is_any = outbound
            .queries()
            .first()
            .is_some_and(|q| q.query_type() == RecordType::ANY);

        let mut resp = match &self.kind {
            TransportKind::Udp {
                target,
                tcp_fallback,
            } => {
                // Outbound ANY queries always use TCP to prevent UDP amplification/truncation.
                if is_any {
                    let (r, txid) = tcp_fallback.query(&outbound).await?;
                    outbound.set_id(txid);
                    r
                } else {
                    self.query_udp_with_fallback(*target, tcp_fallback, &mut outbound)
                        .await?
                }
            }
            TransportKind::Tcp { pool } | TransportKind::Dot { pool } => {
                let (r, txid) = pool.query(&outbound).await?;
                outbound.set_id(txid);
                r
            }
            TransportKind::Doh {
                url,
                client,
                marked_direct,
            } => {
                let wire = encode_message(&outbound)?;
                if let Some(direct) = marked_direct {
                    self.query_doh_marked(direct, wire).await?
                } else {
                    self.query_doh_reqwest(url, client, wire).await?
                }
            }
            TransportKind::Doq { pool } => {
                let wire = encode_message(&outbound)?;
                pool.query(&wire).await?
            }
        };

        if !is_matching_response(&outbound, &resp) {
            return Err(RigelError::SpoofMismatch(format!(
                "upstream '{}' response failed TXID/Question/ECS validation",
                self.tag
            )));
        }

        // Strict RFC 5452 / BIND 9 / PowerDNS response sanitizer before returning to callers.
        sanitize_upstream_response(&mut resp, outbound.queries().first())?;

        resp.set_id(orig_id);
        Ok(resp)
    }

    async fn query_udp_with_fallback(
        &self,
        target: SocketAddr,
        tcp_fallback: &MuxPool,
        outbound: &mut Message,
    ) -> Result<Message> {
        let wire = encode_message(outbound)?;
        let sock = make_client_udp(target, self.so_mark)?;
        sock.connect(target).await?;
        sock.send(&wire).await?;

        let mut buf = vec![0u8; 8192];
        // Weak-network single resend after 1s if no reply yet.
        let recv_n = match tokio::time::timeout(Duration::from_secs(1), sock.recv(&mut buf)).await {
            Ok(Ok(n)) => n,
            Ok(Err(e)) => return Err(RigelError::Network(format!("UDP recv failed: {e}"))),
            Err(_) => {
                let _ = sock.send(&wire).await;
                sock.recv(&mut buf).await?
            }
        };

        let tcp_timeout = self.timeout.max(Duration::from_secs(2));
        match decode_message(&buf[..recv_n]) {
            Ok(resp) => {
                if !is_matching_response(outbound, &resp) {
                    // BIND 9 MismatchTCP: immediate TCP verification retry without counting as dead upstream.
                    debug!(upstream = %self.tag, "UDP mismatch detected; retrying over TCP");
                    match tokio::time::timeout(tcp_timeout, tcp_fallback.query(outbound)).await {
                        Ok(Ok((tcp_resp, txid))) => {
                            outbound.set_id(txid);
                            Ok(tcp_resp)
                        }
                        _ => Err(RigelError::SpoofMismatch(format!(
                            "upstream '{}' UDP response failed TXID/Question validation",
                            self.tag
                        ))),
                    }
                } else if resp.truncated() {
                    // RFC 1035 / 7766 automatic TCP fallback on validated TC=1 with independent timeout floor.
                    let (tcp_resp, txid) =
                        tokio::time::timeout(tcp_timeout, tcp_fallback.query(outbound))
                            .await
                            .map_err(|_| {
                                RigelError::Network(format!(
                                    "upstream '{}' TCP fallback timed out",
                                    self.tag
                                ))
                            })??;
                    outbound.set_id(txid);
                    Ok(tcp_resp)
                } else {
                    Ok(resp)
                }
            }
            Err(_) => {
                // Non-compliant oversized/corrupted UDP responder: retry once over TCP.
                let (tcp_resp, txid) =
                    tokio::time::timeout(tcp_timeout, tcp_fallback.query(outbound))
                        .await
                        .map_err(|_| {
                            RigelError::Network(format!(
                                "upstream '{}' TCP fallback timed out",
                                self.tag
                            ))
                        })??;
                outbound.set_id(txid);
                Ok(tcp_resp)
            }
        }
    }

    async fn query_doh_reqwest(
        &self,
        url: &str,
        client: &reqwest::Client,
        wire: Vec<u8>,
    ) -> Result<Message> {
        let mut resp = client
            .post(url)
            .header("content-type", "application/dns-message")
            .header("accept", "application/dns-message")
            .body(wire)
            .send()
            .await
            .map_err(|e| RigelError::Network(format!("DoH request failed: {e}")))?;
        if !resp.status().is_success() {
            return Err(RigelError::Network(format!(
                "DoH upstream '{}' HTTP {}",
                self.tag,
                resp.status()
            )));
        }
        let ctype = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if !ctype
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .eq_ignore_ascii_case("application/dns-message")
        {
            return Err(RigelError::Network(format!(
                "DoH upstream '{}' returned invalid Content-Type '{ctype}'",
                self.tag
            )));
        }
        // Stream body in bounded chunks capped at 65,535 bytes (prevent OOM from rogue DoH servers).
        let mut body = Vec::with_capacity(512);
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| RigelError::Network(format!("DoH body read failed: {e}")))?
        {
            if body.len() + chunk.len() > MAX_DNS_WIRE_BYTES {
                return Err(RigelError::Network(format!(
                    "DoH upstream '{}' response exceeded 65535 bytes",
                    self.tag
                )));
            }
            body.extend_from_slice(&chunk);
        }
        decode_message(&body).map_err(RigelError::from)
    }

    async fn query_doh_marked(
        &self,
        direct: &MarkedDohTarget,
        wire: Vec<u8>,
    ) -> Result<Message> {
        let tcp = connect_tcp_with_mark(direct.target, self.so_mark).await?;
        let req = hyper::Request::builder()
            .method(hyper::Method::POST)
            .uri(&direct.path_and_query)
            .header("host", &direct.host_header)
            .header("content-type", "application/dns-message")
            .header("accept", "application/dns-message")
            .header("content-length", wire.len().to_string())
            .body(Full::new(Bytes::from(wire)))
            .map_err(|e| RigelError::Network(format!("DoH request build failed: {e}")))?;

        let resp = if direct.is_https {
            let sni = ServerName::try_from(direct.server_name.clone())
                .map_err(|_| RigelError::Network(format!("invalid TLS SNI '{}'", direct.server_name)))?;
            let tls = direct
                .connector
                .connect(sni, tcp)
                .await
                .map_err(|e| RigelError::Network(format!("marked DoH TLS failed: {e}")))?;
            let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
                .await
                .map_err(|e| RigelError::Network(format!("marked DoH HTTP handshake failed: {e}")))?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            sender
                .send_request(req)
                .await
                .map_err(|e| RigelError::Network(format!("marked DoH send failed: {e}")))?
        } else {
            let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
                .await
                .map_err(|e| RigelError::Network(format!("marked DoH HTTP handshake failed: {e}")))?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            sender
                .send_request(req)
                .await
                .map_err(|e| RigelError::Network(format!("marked DoH send failed: {e}")))?
        };

        if !resp.status().is_success() {
            return Err(RigelError::Network(format!(
                "DoH upstream '{}' HTTP {}",
                self.tag,
                resp.status()
            )));
        }
        let ctype = resp
            .headers()
            .get(hyper::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if !ctype
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .eq_ignore_ascii_case("application/dns-message")
        {
            return Err(RigelError::Network(format!(
                "DoH upstream '{}' returned invalid Content-Type '{ctype}'",
                self.tag
            )));
        }
        let mut body_stream = resp.into_body();
        let mut body = Vec::with_capacity(512);
        while let Some(frame) = body_stream.frame().await {
            let frame = frame.map_err(|e| RigelError::Network(format!("DoH body read failed: {e}")))?;
            if let Ok(data) = frame.into_data() {
                if body.len() + data.len() > MAX_DNS_WIRE_BYTES {
                    return Err(RigelError::Network(format!(
                        "DoH upstream '{}' response exceeded 65535 bytes",
                        self.tag
                    )));
                }
                body.extend_from_slice(&data);
            }
        }
        decode_message(&body).map_err(RigelError::from)
    }
}

fn make_client_std_udp(target: SocketAddr, so_mark: Option<u32>) -> Result<StdUdpSocket> {
    let domain = if target.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let sock = Socket::new(domain, Type::DGRAM, Some(SockProto::UDP))?;
    #[cfg(target_os = "linux")]
    {
        if let Some(mark) = so_mark {
            sock.set_mark(mark)?;
        }
        use std::os::fd::AsRawFd;
        let fd = sock.as_raw_fd();
        let on: libc::c_int = 1;
        unsafe {
            if target.is_ipv6() {
                let _ = libc::setsockopt(
                    fd,
                    libc::IPPROTO_IPV6,
                    libc::IPV6_RECVERR,
                    (&on as *const libc::c_int).cast(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
            } else {
                let _ = libc::setsockopt(
                    fd,
                    libc::IPPROTO_IP,
                    libc::IP_RECVERR,
                    (&on as *const libc::c_int).cast(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = so_mark;

    let bind_addr = if target.is_ipv6() {
        SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 0], 0))
    } else {
        SocketAddr::from(([0, 0, 0, 0], 0))
    };
    sock.set_nonblocking(true)?;
    sock.bind(&bind_addr.into())?;
    Ok(sock.into())
}

fn make_client_udp(target: SocketAddr, so_mark: Option<u32>) -> Result<UdpSocket> {
    let std_sock = make_client_std_udp(target, so_mark)?;
    UdpSocket::from_std(std_sock).map_err(RigelError::from)
}

async fn connect_tcp_with_mark(
    target: SocketAddr,
    so_mark: Option<u32>,
) -> Result<tokio::net::TcpStream> {
    let sock = if target.is_ipv6() {
        TcpSocket::new_v6()?
    } else {
        TcpSocket::new_v4()?
    };
    #[cfg(target_os = "linux")]
    {
        let s2 = socket2::SockRef::from(&sock);
        if let Some(mark) = so_mark {
            s2.set_mark(mark)?;
        }
        // Enable IP_BIND_ADDRESS_NO_PORT to prevent ephemeral port exhaustion under load.
        use std::os::fd::AsRawFd;
        let on: libc::c_int = 1;
        unsafe {
            let _ = libc::setsockopt(
                sock.as_raw_fd(),
                libc::IPPROTO_IP,
                libc::IP_BIND_ADDRESS_NO_PORT,
                (&on as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = so_mark;

    let stream = sock.connect(target).await?;
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

fn split_host_port(raw: &str, default_port: u16) -> Result<(String, u16)> {
    if let Ok(sock) = raw.parse::<SocketAddr>() {
        return Ok((sock.ip().to_string(), sock.port()));
    }
    if let Ok(ip) = raw.trim_matches(['[', ']']).parse::<IpAddr>() {
        return Ok((ip.to_string(), default_port));
    }
    if let Some((h, p)) = raw.rsplit_once(':')
        && let Ok(port) = p.parse::<u16>()
    {
        return Ok((h.trim_matches(['[', ']']).to_string(), port));
    }
    Ok((raw.to_string(), default_port))
}

fn resolve_static_target(host: &str, port: u16, dial_addr: Option<&str>) -> Result<SocketAddr> {
    if let Some(dial) = dial_addr.map(str::trim).filter(|s| !s.is_empty()) {
        if let Ok(sock) = dial.parse::<SocketAddr>() {
            return Ok(sock);
        }
        let ip: IpAddr = dial
            .parse()
            .map_err(|_| RigelError::Config(format!("invalid dial_addr '{dial}'")))?;
        return Ok(SocketAddr::new(ip, port));
    }
    let ip: IpAddr = host.parse().map_err(|_| {
        RigelError::Config(format!(
            "upstream host '{host}' must be an IP, specify dial_addr, or configure server.bootstrap_dns"
        ))
    })?;
    Ok(SocketAddr::new(ip, port))
}

fn resolve_target_with_bootstrap(
    host: &str,
    port: u16,
    dial_addr: Option<&str>,
    bootstrap_dns: &[String],
) -> Result<SocketAddr> {
    if let Ok(sock) = resolve_static_target(host, port, dial_addr) {
        return Ok(sock);
    }
    if !bootstrap_dns.is_empty()
        && let Some(ip) = resolve_via_bootstrap_sync(host, bootstrap_dns)
    {
        return Ok(SocketAddr::new(ip, port));
    }
    Err(RigelError::Config(format!(
        "upstream host '{host}' could not be resolved (specify dial_addr or reachable server.bootstrap_dns)"
    )))
}

/// Lightweight synchronous DNS A/AAAA bootstrap lookup against configured IP-only bootstrap resolvers.
fn resolve_via_bootstrap_sync(host: &str, bootstrap_dns: &[String]) -> Option<IpAddr> {
    let qname = rigel_proto::Name::from_ascii(host).ok()?;
    for server in bootstrap_dns {
        let server_addr: SocketAddr = if let Ok(s) = server.trim().parse() {
            s
        } else if let Ok(ip) = server.trim().parse::<IpAddr>() {
            SocketAddr::new(ip, 53)
        } else {
            continue;
        };
        let bind_addr = if server_addr.is_ipv6() {
            SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 0], 0))
        } else {
            SocketAddr::from(([0, 0, 0, 0], 0))
        };
        let Ok(sock) = StdUdpSocket::bind(bind_addr) else {
            continue;
        };
        let _ = sock.set_read_timeout(Some(Duration::from_secs(2)));
        let _ = sock.set_write_timeout(Some(Duration::from_secs(2)));
        for qtype in [RecordType::A, RecordType::AAAA] {
            let mut msg = Message::new();
            msg.set_id(rand::random());
            msg.set_recursion_desired(true);
            msg.add_query(rigel_proto::Query::query(qname.clone(), qtype));
            let Ok(wire) = encode_message(&msg) else {
                continue;
            };
            if sock.send_to(&wire, server_addr).is_err() {
                continue;
            }
            let mut buf = [0u8; 4096];
            let Ok((n, _)) = sock.recv_from(&mut buf) else {
                continue;
            };
            let Ok(resp) = decode_message(&buf[..n]) else {
                continue;
            };
            if !is_matching_response(&msg, &resp) {
                continue;
            }
            if let Some(ip) = rigel_proto::extract_answer_ips(&resp).into_iter().next() {
                return Some(ip);
            }
        }
    }
    None
}
