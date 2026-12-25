use std::net::{IpAddr, SocketAddr, UdpSocket as StdUdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use bytes::Buf;
use dashmap::DashMap;
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use rigel_core::{Result, RigelError};
use rigel_proto::{
    Message, RecordType, ResponseCode, decode_message, encode_message, extract_ecs,
    is_matching_response, min_answer_ttl, sanitize_upstream_response, set_ecs,
};
use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use socket2::{Domain, Protocol as SockProto, Socket, Type};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream, UdpSocket};
use tokio::sync::{Mutex, Notify, Semaphore, mpsc, oneshot};
use tokio_rustls::TlsConnector;
use tracing::{debug, warn};
use url::Url;

use crate::tls::build_client_tls_config;

const MAX_DNS_WIRE_BYTES: usize = 65_535;
const DEFAULT_PER_UPSTREAM_INFLIGHT: usize = 512;
const MUX_MAX_LIFETIME: Duration = Duration::from_secs(300);
const DIRECT_DOH_H1_MAX_IDLE: usize = 16;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpstreamConfig {
    pub id: String,
    pub addr: String,
    #[serde(default)]
    pub dial_addr: Option<String>,
    #[serde(default = "default_timeout_secs")]
    pub timeout_secs: u64,
    #[serde(default)]
    pub so_mark: Option<u32>,
    #[serde(default)]
    pub dscp: Option<u8>,
    #[serde(default)]
    pub proxy: Option<String>,
    #[serde(default)]
    pub bind_interface: Option<String>,
    #[serde(default)]
    pub bind_ip: Option<String>,
    #[serde(default)]
    pub bind_ip_v6: Option<String>,
    #[serde(default = "default_max_inflight")]
    pub max_inflight: usize,
    #[serde(default = "default_idle_timeout_secs")]
    pub idle_timeout_secs: u64,
}

fn default_timeout_secs() -> u64 {
    4
}
fn default_max_inflight() -> usize {
    DEFAULT_PER_UPSTREAM_INFLIGHT
}
fn default_idle_timeout_secs() -> u64 {
    30
}

#[derive(Debug, Clone, Serialize)]
pub struct UpstreamMetricsSnapshot {
    pub id: String,
    pub addr: String,
    pub so_mark: Option<u32>,
    pub dscp: Option<u8>,
    pub proxy_configured: bool,
    pub bind_interface: Option<String>,
    pub bind_ip: Option<String>,
    pub queries: u64,
    pub successes: u64,
    pub errors: u64,
    pub timeouts: u64,
    pub avg_latency_ms: f64,
}

#[derive(Debug, Clone)]
enum ProxySpec {
    Socks5 {
        addr: SocketAddr,
        auth: Option<(String, String)>,
    },
    HttpConnect {
        addr: SocketAddr,
        auth_header: Option<String>,
    },
}

impl ProxySpec {
    fn parse(raw: &str, bootstrap_dns: &[String]) -> Result<Self> {
        let parsed = Url::parse(raw.trim())
            .map_err(|_| RigelError::Config("invalid upstream proxy URL syntax".into()))?;
        let scheme = parsed.scheme().to_ascii_lowercase();
        let host = parsed
            .host_str()
            .ok_or_else(|| RigelError::Config("upstream proxy URL missing host".into()))?;
        let default_port = match scheme.as_str() {
            "socks5" | "socks5h" => 1080,
            "http" => 8080,
            other => {
                return Err(RigelError::Config(format!(
                    "unsupported proxy scheme '{other}' (use socks5:// or http://)"
                )));
            }
        };
        let port = parsed.port().unwrap_or(default_port);
        let addr = resolve_target_with_bootstrap(host, port, None, bootstrap_dns)
            .map_err(|_| RigelError::Config(format!("failed to resolve proxy host '{host}'")))?;
        let user = parsed.username();
        let pass = parsed.password().unwrap_or("");
        match scheme.as_str() {
            "socks5" | "socks5h" => {
                let auth = if !user.is_empty() {
                    Some((user.to_string(), pass.to_string()))
                } else {
                    None
                };
                Ok(Self::Socks5 { addr, auth })
            }
            _ => {
                let auth_header = if !user.is_empty() {
                    let token = BASE64_STD.encode(format!("{user}:{pass}"));
                    Some(format!("Basic {token}"))
                } else {
                    None
                };
                Ok(Self::HttpConnect { addr, auth_header })
            }
        }
    }
}

#[derive(Debug, Clone, Default)]
struct EgressOpts {
    so_mark: Option<u32>,
    dscp: Option<u8>,
    bind_interface: Option<String>,
    bind_ip: Option<IpAddr>,
    bind_ip_v6: Option<IpAddr>,
    proxy: Option<ProxySpec>,
}

/// Dynamic target resolver supporting both static IPs and TTL-refreshed bootstrap hostnames.
#[derive(Debug)]
pub struct DynamicTarget {
    host: String,
    port: u16,
    bootstrap_dns: Vec<String>,
    addrs: ArcSwap<Vec<SocketAddr>>,
    is_dynamic: bool,
    ttl_secs: AtomicU64,
}

impl DynamicTarget {
    fn static_addr(host: String, addr: SocketAddr) -> Arc<Self> {
        Arc::new(Self {
            host,
            port: addr.port(),
            bootstrap_dns: Vec::new(),
            addrs: ArcSwap::from_pointee(vec![addr]),
            is_dynamic: false,
            ttl_secs: AtomicU64::new(3600),
        })
    }

    fn dynamic_bootstrap(
        host: String,
        port: u16,
        initial: Vec<SocketAddr>,
        initial_ttl: u64,
        bootstrap_dns: Vec<String>,
    ) -> Arc<Self> {
        Arc::new(Self {
            host,
            port,
            bootstrap_dns,
            addrs: ArcSwap::from_pointee(initial),
            is_dynamic: true,
            ttl_secs: AtomicU64::new(initial_ttl.clamp(60, 3600)),
        })
    }

    #[inline]
    fn current_addr(&self) -> SocketAddr {
        let list = self.addrs.load();
        list.first()
            .copied()
            .unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], self.port)))
    }

    fn spawn_refresher(self: &Arc<Self>, stop: Arc<Notify>, running: Arc<AtomicBool>) {
        if !self.is_dynamic || self.bootstrap_dns.is_empty() {
            return;
        }
        let me = self.clone();
        tokio::spawn(async move {
            while running.load(Ordering::Acquire) {
                let wait_secs = me.ttl_secs.load(Ordering::Relaxed).clamp(60, 3600);
                let sleep_for = Duration::from_secs((wait_secs * 9 / 10).max(30));
                tokio::select! {
                    _ = stop.notified() => break,
                    _ = tokio::time::sleep(sleep_for) => {}
                }
                if !running.load(Ordering::Acquire) {
                    break;
                }
                let host = me.host.clone();
                let port = me.port;
                let dns = me.bootstrap_dns.clone();
                let res = tokio::task::spawn_blocking(move || {
                    resolve_all_via_bootstrap_sync(&host, port, &dns)
                })
                .await;
                if let Ok(Some((addrs, ttl))) = res
                    && !addrs.is_empty()
                {
                    me.addrs.store(Arc::new(addrs));
                    me.ttl_secs.store(ttl.clamp(60, 3600), Ordering::Relaxed);
                } else {
                    debug!(host = %me.host, "dynamic bootstrap refresh failed; keeping previous addresses");
                }
            }
        });
    }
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
    target: Arc<DynamicTarget>,
    tls: Option<(String, TlsConnector)>,
    egress: EgressOpts,
    idle_timeout: Duration,
    conn: Mutex<Option<Arc<MuxConn>>>,
}

impl std::fmt::Debug for MuxPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MuxPool")
            .field("target", &self.target.current_addr())
            .field("tls", &self.tls.as_ref().map(|(s, _)| s))
            .finish()
    }
}

impl MuxPool {
    fn new(
        target: Arc<DynamicTarget>,
        tls: Option<(String, TlsConnector)>,
        egress: EgressOpts,
        idle_timeout: Duration,
    ) -> Self {
        Self {
            target,
            tls,
            egress,
            idle_timeout,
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
        let dest = self.target.current_addr();
        let tcp = dial_tcp_with_egress(dest, &self.target.host, &self.egress).await?;
        if let Some((sni, connector)) = &self.tls {
            let server_name = ServerName::try_from(sni.clone())
                .map_err(|_| RigelError::Network(format!("invalid TLS SNI '{sni}'")))?;
            let tls_stream = connector
                .connect(server_name, tcp)
                .await
                .map_err(|e| RigelError::Network(format!("DoT handshake failed: {e}")))?;
            Ok(spawn_mux_conn(tls_stream, self.idle_timeout))
        } else {
            Ok(spawn_mux_conn(tcp, self.idle_timeout))
        }
    }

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

fn spawn_mux_conn<S>(stream: S, idle_timeout: Duration) -> Arc<MuxConn>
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
        while let Ok(Some(wire)) = tokio::time::timeout(idle_timeout, rx.recv()).await {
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
            match tokio::time::timeout(idle_timeout, reader.read_exact(&mut len_buf)).await {
                Ok(Ok(_)) => {}
                _ => break,
            }
            let n = u16::from_be_bytes(len_buf) as usize;
            if n < 12 {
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

/// Persistent QUIC client pool shared by DoQ (`doq`) and DoH3 (`h3`).
struct QuicPool {
    target: Arc<DynamicTarget>,
    server_name: String,
    endpoint: quinn::Endpoint,
    conn: Mutex<Option<quinn::Connection>>,
}

impl std::fmt::Debug for QuicPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuicPool")
            .field("target", &self.target.current_addr())
            .field("server_name", &self.server_name)
            .finish()
    }
}

impl QuicPool {
    fn build(
        target: Arc<DynamicTarget>,
        server_name: String,
        tls_cfg: Arc<rustls::ClientConfig>,
        egress: &EgressOpts,
    ) -> Result<Self> {
        let std_udp = make_client_std_udp(target.current_addr(), egress)?;
        let mut endpoint = quinn::Endpoint::new(
            quinn::EndpointConfig::default(),
            None,
            std_udp,
            Arc::new(quinn::TokioRuntime),
        )
        .map_err(|e| RigelError::Network(format!("QUIC client endpoint failed: {e}")))?;

        let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls_cfg)
            .map_err(|e| RigelError::Network(format!("QUIC TLS config error: {e}")))?;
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
        let dest = self.target.current_addr();
        let connecting = self
            .endpoint
            .connect(dest, &self.server_name)
            .map_err(|e| RigelError::Network(format!("QUIC connect setup failed: {e}")))?;
        let conn = connecting
            .await
            .map_err(|e| RigelError::Network(format!("QUIC handshake failed: {e}")))?;
        *guard = Some(conn.clone());
        Ok(conn)
    }

    async fn invalidate(&self) {
        let mut guard = self.conn.lock().await;
        *guard = None;
    }

    async fn query_doq(&self, wire: &[u8]) -> Result<Message> {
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

    async fn query_doh3(&self, authority: &str, path_and_query: &str, wire: Vec<u8>) -> Result<Message> {
        for attempt in 0..2 {
            let conn = self.get_or_connect().await?;
            let payload = wire.clone();
            let res: Result<Message> = async {
                let (mut driver, mut send_req) =
                    h3::client::new(h3_quinn::Connection::new(conn))
                        .await
                        .map_err(|e| RigelError::Network(format!("DoH3 client init failed: {e}")))?;
                let driver_task = tokio::spawn(async move {
                    let _ = futures::future::poll_fn(|cx| driver.poll_close(cx)).await;
                });

                let uri = format!("https://{authority}{path_and_query}");
                let req = http::Request::builder()
                    .method(http::Method::POST)
                    .uri(&uri)
                    .header("content-type", "application/dns-message")
                    .header("accept", "application/dns-message")
                    .body(())
                    .map_err(|e| RigelError::Network(format!("DoH3 request build failed: {e}")))?;

                let mut stream = send_req
                    .send_request(req)
                    .await
                    .map_err(|e| RigelError::Network(format!("DoH3 send request failed: {e}")))?;
                stream
                    .send_data(Bytes::from(payload))
                    .await
                    .map_err(|e| RigelError::Network(format!("DoH3 send body failed: {e}")))?;
                stream
                    .finish()
                    .await
                    .map_err(|e| RigelError::Network(format!("DoH3 finish failed: {e}")))?;

                let resp = stream
                    .recv_response()
                    .await
                    .map_err(|e| RigelError::Network(format!("DoH3 recv response failed: {e}")))?;
                if !resp.status().is_success() {
                    driver_task.abort();
                    return Err(RigelError::Network(format!(
                        "DoH3 upstream HTTP {}",
                        resp.status()
                    )));
                }
                let mut body = Vec::with_capacity(512);
                while let Some(chunk) = stream
                    .recv_data()
                    .await
                    .map_err(|e| RigelError::Network(format!("DoH3 recv body failed: {e}")))?
                {
                    let slice = chunk.chunk();
                    if body.len() + slice.len() > MAX_DNS_WIRE_BYTES {
                        driver_task.abort();
                        return Err(RigelError::Network(
                            "DoH3 upstream response exceeded 65535 bytes".into(),
                        ));
                    }
                    body.extend_from_slice(slice);
                }
                driver_task.abort();
                decode_message(&body).map_err(RigelError::from)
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
        Err(RigelError::Network("DoH3 query failed".into()))
    }
}

struct H2Conn {
    sender: hyper::client::conn::http2::SendRequest<Full<Bytes>>,
    created_at: Instant,
}

impl H2Conn {
    fn is_usable(&self) -> bool {
        self.sender.is_ready() && self.created_at.elapsed() < MUX_MAX_LIFETIME
    }
}

struct H1Conn {
    sender: hyper::client::conn::http1::SendRequest<Full<Bytes>>,
    created_at: Instant,
    last_used: Instant,
}

impl H1Conn {
    fn is_usable(&self, idle_timeout: Duration) -> bool {
        self.sender.is_ready()
            && self.created_at.elapsed() < MUX_MAX_LIFETIME
            && self.last_used.elapsed() < idle_timeout
    }
}

enum DohDirectOutcome {
    Ok(Message),
    TransportErr(RigelError),
    AppErr(RigelError),
}

/// Persistent HTTP/2 (multiplexed) + HTTP/1.1 (keep-alive) pool for egress-bound DoH upstreams
/// (`dscp`, `so_mark`, `bind_interface`, `bind_ip`, or `proxy`).
struct DirectDohPool {
    target: Arc<DynamicTarget>,
    is_https: bool,
    host_header: String,
    path_and_query: String,
    h2_uri: String,
    server_name: String,
    connector: TlsConnector,
    egress: EgressOpts,
    idle_timeout: Duration,
    h2_conn: Mutex<Option<Arc<H2Conn>>>,
    h1_idle: Mutex<Vec<H1Conn>>,
    prefer_h1: AtomicBool,
}

impl DirectDohPool {
    async fn invalidate_h2(&self, broken: &Arc<H2Conn>) {
        let mut guard = self.h2_conn.lock().await;
        if let Some(cur) = guard.as_ref()
            && Arc::ptr_eq(cur, broken)
        {
            *guard = None;
        }
    }

    async fn pop_h1_idle(&self) -> Option<H1Conn> {
        let mut guard = self.h1_idle.lock().await;
        while let Some(c) = guard.pop() {
            if c.is_usable(self.idle_timeout) {
                return Some(c);
            }
        }
        None
    }

    async fn return_h1_idle(&self, mut conn: H1Conn) {
        conn.last_used = Instant::now();
        if !conn.is_usable(self.idle_timeout) {
            return;
        }
        let mut guard = self.h1_idle.lock().await;
        guard.retain(|c| c.is_usable(self.idle_timeout));
        if guard.len() < DIRECT_DOH_H1_MAX_IDLE {
            guard.push(conn);
        }
    }

    async fn decode_response(
        upstream_id: &str,
        resp: hyper::Response<hyper::body::Incoming>,
    ) -> (DohDirectOutcome, bool) {
        let server_close = resp.version() == hyper::Version::HTTP_10
            || resp
                .headers()
                .get(hyper::header::CONNECTION)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.to_ascii_lowercase().contains("close"));

        if !resp.status().is_success() {
            return (
                DohDirectOutcome::AppErr(RigelError::Network(format!(
                    "DoH upstream '{upstream_id}' HTTP {}",
                    resp.status()
                ))),
                false,
            );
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
            return (
                DohDirectOutcome::AppErr(RigelError::Network(format!(
                    "DoH upstream '{upstream_id}' returned invalid Content-Type '{ctype}'"
                ))),
                false,
            );
        }
        let mut body_stream = resp.into_body();
        let mut body = Vec::with_capacity(512);
        while let Some(frame) = body_stream.frame().await {
            let frame = match frame {
                Ok(f) => f,
                Err(e) => {
                    return (
                        DohDirectOutcome::TransportErr(RigelError::Network(format!(
                            "DoH body read failed: {e}"
                        ))),
                        false,
                    );
                }
            };
            if let Ok(data) = frame.into_data() {
                if body.len() + data.len() > MAX_DNS_WIRE_BYTES {
                    return (
                        DohDirectOutcome::AppErr(RigelError::Network(format!(
                            "DoH upstream '{upstream_id}' response exceeded 65535 bytes"
                        ))),
                        false,
                    );
                }
                body.extend_from_slice(&data);
            }
        }
        match decode_message(&body) {
            Ok(msg) => (DohDirectOutcome::Ok(msg), !server_close),
            Err(e) => (DohDirectOutcome::AppErr(e.into()), !server_close),
        }
    }

    async fn send_h2(
        &self,
        upstream_id: &str,
        conn: &Arc<H2Conn>,
        wire: Vec<u8>,
    ) -> DohDirectOutcome {
        let mut sender = conn.sender.clone();
        if let Err(e) = sender.ready().await {
            return DohDirectOutcome::TransportErr(RigelError::Network(format!(
                "direct DoH H2 not ready: {e}"
            )));
        }
        let req = match hyper::Request::builder()
            .method(hyper::Method::POST)
            .uri(&self.h2_uri)
            .header("content-type", "application/dns-message")
            .header("accept", "application/dns-message")
            .header("content-length", wire.len().to_string())
            .body(Full::new(Bytes::from(wire)))
        {
            Ok(r) => r,
            Err(e) => {
                return DohDirectOutcome::AppErr(RigelError::Network(format!(
                    "DoH request build failed: {e}"
                )));
            }
        };
        let resp = match sender.send_request(req).await {
            Ok(r) => r,
            Err(e) => {
                return DohDirectOutcome::TransportErr(RigelError::Network(format!(
                    "direct DoH H2 send failed: {e}"
                )));
            }
        };
        Self::decode_response(upstream_id, resp).await.0
    }

    async fn send_h1(
        &self,
        upstream_id: &str,
        conn: &mut H1Conn,
        wire: Vec<u8>,
    ) -> (DohDirectOutcome, bool) {
        if let Err(e) = conn.sender.ready().await {
            return (
                DohDirectOutcome::TransportErr(RigelError::Network(format!(
                    "direct DoH HTTP/1.1 not ready: {e}"
                ))),
                false,
            );
        }
        let req = match hyper::Request::builder()
            .method(hyper::Method::POST)
            .uri(&self.path_and_query)
            .header("host", &self.host_header)
            .header("connection", "keep-alive")
            .header("content-type", "application/dns-message")
            .header("accept", "application/dns-message")
            .header("content-length", wire.len().to_string())
            .body(Full::new(Bytes::from(wire)))
        {
            Ok(r) => r,
            Err(e) => {
                return (
                    DohDirectOutcome::AppErr(RigelError::Network(format!(
                        "DoH request build failed: {e}"
                    ))),
                    false,
                );
            }
        };
        let resp = match conn.sender.send_request(req).await {
            Ok(r) => r,
            Err(e) => {
                return (
                    DohDirectOutcome::TransportErr(RigelError::Network(format!(
                        "direct DoH send failed: {e}"
                    ))),
                    false,
                );
            }
        };
        Self::decode_response(upstream_id, resp).await
    }

    async fn query(&self, upstream_id: &str, wire: Vec<u8>) -> Result<Message> {
        for attempt in 0..2 {
            // Fast path 1: warm multiplexed HTTP/2 connection (zero TCP/TLS handshake).
            if self.is_https {
                let existing_h2 = {
                    let guard = self.h2_conn.lock().await;
                    guard.as_ref().filter(|c| c.is_usable()).cloned()
                };
                if let Some(c) = existing_h2 {
                    match self.send_h2(upstream_id, &c, wire.clone()).await {
                        DohDirectOutcome::Ok(msg) => return Ok(msg),
                        DohDirectOutcome::AppErr(e) => return Err(e),
                        DohDirectOutcome::TransportErr(e) => {
                            self.invalidate_h2(&c).await;
                            if attempt == 0 {
                                continue;
                            }
                            return Err(e);
                        }
                    }
                }
            }

            // Fast path 2: warm idle HTTP/1.1 keep-alive connection.
            if let Some(mut c) = self.pop_h1_idle().await {
                let (outcome, keep) = self.send_h1(upstream_id, &mut c, wire.clone()).await;
                if keep {
                    self.return_h1_idle(c).await;
                }
                match outcome {
                    DohDirectOutcome::Ok(msg) => return Ok(msg),
                    DohDirectOutcome::AppErr(e) => return Err(e),
                    DohDirectOutcome::TransportErr(e) => {
                        if attempt == 0 {
                            continue;
                        }
                        return Err(e);
                    }
                }
            }

            // Cold dial path.
            if self.is_https && !self.prefer_h1.load(Ordering::Relaxed) {
                // Serialize cold H2 connect so concurrent misses coalesce onto one TLS+H2 session.
                let mut guard = self.h2_conn.lock().await;
                if let Some(c) = guard.as_ref().filter(|c| c.is_usable()).cloned() {
                    drop(guard);
                    match self.send_h2(upstream_id, &c, wire.clone()).await {
                        DohDirectOutcome::Ok(msg) => return Ok(msg),
                        DohDirectOutcome::AppErr(e) => return Err(e),
                        DohDirectOutcome::TransportErr(e) => {
                            self.invalidate_h2(&c).await;
                            if attempt == 0 {
                                continue;
                            }
                            return Err(e);
                        }
                    }
                }

                let tcp = dial_tcp_with_egress(
                    self.target.current_addr(),
                    &self.server_name,
                    &self.egress,
                )
                .await?;
                let sni = ServerName::try_from(self.server_name.clone()).map_err(|_| {
                    RigelError::Network(format!("invalid TLS SNI '{}'", self.server_name))
                })?;
                let tls = self
                    .connector
                    .connect(sni, tcp)
                    .await
                    .map_err(|e| RigelError::Network(format!("direct DoH TLS failed: {e}")))?;

                let negotiated_h2 = tls.get_ref().1.alpn_protocol() == Some(b"h2".as_slice());
                if negotiated_h2 {
                    let mut h2_builder =
                        hyper::client::conn::http2::Builder::new(TokioExecutor::new());
                    h2_builder
                        .timer(TokioTimer::new())
                        .keep_alive_interval(Some(Duration::from_secs(20)))
                        .keep_alive_timeout(Duration::from_secs(10))
                        .keep_alive_while_idle(true);
                    let (sender, conn) = h2_builder
                        .handshake(TokioIo::new(tls))
                        .await
                        .map_err(|e| {
                            RigelError::Network(format!("direct DoH H2 handshake failed: {e}"))
                        })?;
                    tokio::spawn(async move {
                        let _ = conn.await;
                    });
                    let fresh = Arc::new(H2Conn {
                        sender,
                        created_at: Instant::now(),
                    });
                    *guard = Some(fresh.clone());
                    drop(guard);

                    match self.send_h2(upstream_id, &fresh, wire.clone()).await {
                        DohDirectOutcome::Ok(msg) => return Ok(msg),
                        DohDirectOutcome::AppErr(e) => return Err(e),
                        DohDirectOutcome::TransportErr(e) => {
                            self.invalidate_h2(&fresh).await;
                            if attempt == 0 {
                                continue;
                            }
                            return Err(e);
                        }
                    }
                } else {
                    self.prefer_h1.store(true, Ordering::Relaxed);
                    drop(guard);
                    let (sender, conn) =
                        hyper::client::conn::http1::handshake(TokioIo::new(tls))
                            .await
                            .map_err(|e| {
                                RigelError::Network(format!("direct DoH HTTP handshake failed: {e}"))
                            })?;
                    tokio::spawn(async move {
                        let _ = conn.await;
                    });
                    let now = Instant::now();
                    let mut h1 = H1Conn {
                        sender,
                        created_at: now,
                        last_used: now,
                    };
                    let (outcome, keep) = self.send_h1(upstream_id, &mut h1, wire.clone()).await;
                    if keep {
                        self.return_h1_idle(h1).await;
                    }
                    match outcome {
                        DohDirectOutcome::Ok(msg) => return Ok(msg),
                        DohDirectOutcome::AppErr(e) => return Err(e),
                        DohDirectOutcome::TransportErr(e) => return Err(e),
                    }
                }
            } else {
                let tcp = dial_tcp_with_egress(
                    self.target.current_addr(),
                    &self.server_name,
                    &self.egress,
                )
                .await?;
                let mut h1 = if self.is_https {
                    let sni = ServerName::try_from(self.server_name.clone()).map_err(|_| {
                        RigelError::Network(format!("invalid TLS SNI '{}'", self.server_name))
                    })?;
                    let tls = self
                        .connector
                        .connect(sni, tcp)
                        .await
                        .map_err(|e| RigelError::Network(format!("direct DoH TLS failed: {e}")))?;
                    let (sender, conn) =
                        hyper::client::conn::http1::handshake(TokioIo::new(tls))
                            .await
                            .map_err(|e| {
                                RigelError::Network(format!("direct DoH HTTP handshake failed: {e}"))
                            })?;
                    tokio::spawn(async move {
                        let _ = conn.await;
                    });
                    let now = Instant::now();
                    H1Conn {
                        sender,
                        created_at: now,
                        last_used: now,
                    }
                } else {
                    let (sender, conn) =
                        hyper::client::conn::http1::handshake(TokioIo::new(tcp))
                            .await
                            .map_err(|e| {
                                RigelError::Network(format!("direct DoH HTTP handshake failed: {e}"))
                            })?;
                    tokio::spawn(async move {
                        let _ = conn.await;
                    });
                    let now = Instant::now();
                    H1Conn {
                        sender,
                        created_at: now,
                        last_used: now,
                    }
                };
                let (outcome, keep) = self.send_h1(upstream_id, &mut h1, wire.clone()).await;
                if keep {
                    self.return_h1_idle(h1).await;
                }
                match outcome {
                    DohDirectOutcome::Ok(msg) => return Ok(msg),
                    DohDirectOutcome::AppErr(e) => return Err(e),
                    DohDirectOutcome::TransportErr(e) => return Err(e),
                }
            }
        }
        Err(RigelError::Network("direct DoH pool retry exhausted".into()))
    }
}

enum TransportKind {
    Udp {
        target: Arc<DynamicTarget>,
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
        /// Persistent H2/H1.1 pool used when `dscp`, `so_mark`, `bind_interface`, `bind_ip`, or `proxy` is configured.
        direct: Option<DirectDohPool>,
    },
    Doh3 {
        pool: QuicPool,
        authority: String,
        path_and_query: String,
    },
    Doq {
        pool: QuicPool,
    },
}

impl std::fmt::Debug for TransportKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Udp { target, .. } => f.debug_struct("Udp").field("target", &target.current_addr()).finish(),
            Self::Tcp { pool } => f.debug_struct("Tcp").field("pool", pool).finish(),
            Self::Dot { pool } => f.debug_struct("Dot").field("pool", pool).finish(),
            Self::Doh { url, .. } => f.debug_struct("Doh").field("url", url).finish(),
            Self::Doh3 { pool, .. } => f.debug_struct("Doh3").field("pool", pool).finish(),
            Self::Doq { pool } => f.debug_struct("Doq").field("pool", pool).finish(),
        }
    }
}

#[derive(Debug)]
pub struct UpstreamTransport {
    pub id: String,
    pub raw_addr: String,
    pub so_mark: Option<u32>,
    pub dscp: Option<u8>,
    pub bind_interface: Option<String>,
    pub bind_ip: Option<String>,
    pub proxy_configured: bool,
    egress: EgressOpts,
    timeout: Duration,
    kind: TransportKind,
    dynamic_target: Option<Arc<DynamicTarget>>,
    per_upstream_sem: Arc<Semaphore>,
    global_sem: Option<Arc<Semaphore>>,
    running: Arc<AtomicBool>,
    stop_notify: Arc<Notify>,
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
        let idle_timeout = Duration::from_secs(cfg.idle_timeout_secs.clamp(5, 300));
        let max_inflight = cfg.max_inflight.clamp(8, 8192);

        if let Some((scheme, _)) = addr.split_once("://") {
            let s = scheme.to_ascii_lowercase();
            if !matches!(s.as_str(), "udp" | "tcp" | "tls" | "https" | "http" | "h3" | "quic") {
                return Err(RigelError::Config(format!(
                    "upstream '{}' uses unsupported scheme '{}://'",
                    cfg.id, scheme
                )));
            }
        }

        if let Some(d) = cfg.dscp
            && d > 63
        {
            return Err(RigelError::Config(format!(
                "upstream '{}': dscp must be 0..=63, got {d}",
                cfg.id
            )));
        }
        let bind_ip = match cfg.bind_ip.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => Some(
                raw.parse::<IpAddr>()
                    .map_err(|_| RigelError::Config(format!("upstream '{}': invalid bind_ip '{raw}'", cfg.id)))?,
            ),
            None => None,
        };
        let bind_ip_v6 = match cfg.bind_ip_v6.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => Some(
                raw.parse::<IpAddr>()
                    .map_err(|_| RigelError::Config(format!("upstream '{}': invalid bind_ip_v6 '{raw}'", cfg.id)))?,
            ),
            None => None,
        };
        let proxy = match cfg.proxy.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => Some(ProxySpec::parse(raw, bootstrap_dns)?),
            None => None,
        };
        let bind_interface = cfg
            .bind_interface
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);

        let egress = EgressOpts {
            so_mark: cfg.so_mark,
            dscp: cfg.dscp,
            bind_interface: bind_interface.clone(),
            bind_ip,
            bind_ip_v6,
            proxy,
        };
        let needs_direct_tcp = egress.so_mark.is_some()
            || egress.dscp.is_some()
            || egress.bind_interface.is_some()
            || egress.bind_ip.is_some()
            || egress.bind_ip_v6.is_some()
            || egress.proxy.is_some();

        let mut dyn_target: Option<Arc<DynamicTarget>> = None;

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

            let target_opt = build_dynamic_target(host, port, cfg.dial_addr.as_deref(), bootstrap_dns).ok();
            if let Some(ref t) = target_opt {
                builder = builder.resolve(host, t.current_addr());
                dyn_target = Some(t.clone());
            }

            let direct = if needs_direct_tcp {
                let target = match target_opt {
                    Some(t) => t,
                    None if egress.proxy.is_some() => {
                        // When proxied, proxy resolves hostnames; placeholder addr never dialed directly.
                        DynamicTarget::static_addr(host.to_string(), SocketAddr::from(([0, 0, 0, 0], port)))
                    }
                    None => {
                        return Err(RigelError::Config(format!(
                            "upstream '{}' requires dial_addr or bootstrap_dns when using bind/so_mark",
                            cfg.id
                        )));
                    }
                };
                let path_and_query = match parsed.query() {
                    Some(q) => format!("{}?{}", parsed.path(), q),
                    None => parsed.path().to_string(),
                };
                let host_header = match parsed.port() {
                    Some(p) => format!("{host}:{p}"),
                    None => host.to_string(),
                };
                let h2_uri = format!("{}://{}{}", parsed.scheme(), host_header, path_and_query);
                let tls = build_client_tls_config(vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
                Some(DirectDohPool {
                    target,
                    is_https: parsed.scheme() == "https",
                    host_header,
                    path_and_query,
                    h2_uri,
                    server_name: host.to_string(),
                    connector: TlsConnector::from(tls),
                    egress: egress.clone(),
                    idle_timeout,
                    h2_conn: Mutex::new(None),
                    h1_idle: Mutex::new(Vec::new()),
                    prefer_h1: AtomicBool::new(false),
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
                direct,
            }
        } else if let Some(rest) = addr.strip_prefix("h3://") {
            let synthetic = format!("https://{rest}");
            let parsed = Url::parse(&synthetic)
                .map_err(|e| RigelError::Config(format!("invalid DoH3 URL '{addr}': {e}")))?;
            let host = parsed
                .host_str()
                .ok_or_else(|| RigelError::Config(format!("DoH3 URL '{addr}' missing host")))?;
            let port = parsed.port().unwrap_or(443);
            let target = build_dynamic_target(host, port, cfg.dial_addr.as_deref(), bootstrap_dns)?;
            dyn_target = Some(target.clone());
            let tls_cfg = build_client_tls_config(vec![b"h3".to_vec()]);
            let pool = QuicPool::build(target, host.to_string(), tls_cfg, &egress)?;
            let authority = match parsed.port() {
                Some(p) => format!("{host}:{p}"),
                None => host.to_string(),
            };
            let path_and_query = match parsed.query() {
                Some(q) => format!("{}?{}", parsed.path(), q),
                None => {
                    if parsed.path().is_empty() || parsed.path() == "/" {
                        "/dns-query".to_string()
                    } else {
                        parsed.path().to_string()
                    }
                }
            };
            TransportKind::Doh3 {
                pool,
                authority,
                path_and_query,
            }
        } else if let Some(rest) = addr.strip_prefix("tls://") {
            let (host, port) = split_host_port(rest, 853)?;
            let target = if egress.proxy.is_some() && cfg.dial_addr.is_none() {
                DynamicTarget::static_addr(host.clone(), SocketAddr::from(([0, 0, 0, 0], port)))
            } else {
                let t = build_dynamic_target(&host, port, cfg.dial_addr.as_deref(), bootstrap_dns)?;
                dyn_target = Some(t.clone());
                t
            };
            let tls = build_client_tls_config(vec![b"dot".to_vec()]);
            TransportKind::Dot {
                pool: MuxPool::new(target, Some((host, TlsConnector::from(tls))), egress.clone(), idle_timeout),
            }
        } else if let Some(rest) = addr.strip_prefix("quic://") {
            let (host, port) = split_host_port(rest, 853)?;
            let target = build_dynamic_target(&host, port, cfg.dial_addr.as_deref(), bootstrap_dns)?;
            dyn_target = Some(target.clone());
            let tls_cfg = build_client_tls_config(vec![b"doq".to_vec()]);
            let pool = QuicPool::build(target, host, tls_cfg, &egress)?;
            TransportKind::Doq { pool }
        } else if let Some(rest) = addr.strip_prefix("tcp://") {
            let (host, port) = split_host_port(rest, 53)?;
            let target = if egress.proxy.is_some() && cfg.dial_addr.is_none() {
                DynamicTarget::static_addr(host.clone(), SocketAddr::from(([0, 0, 0, 0], port)))
            } else {
                let t = build_dynamic_target(&host, port, cfg.dial_addr.as_deref(), bootstrap_dns)?;
                dyn_target = Some(t.clone());
                t
            };
            TransportKind::Tcp {
                pool: MuxPool::new(target, None, egress.clone(), idle_timeout),
            }
        } else {
            let rest = addr.strip_prefix("udp://").unwrap_or(addr);
            let (host, port) = split_host_port(rest, 53)?;
            let target = if egress.proxy.is_some() && cfg.dial_addr.is_none() {
                DynamicTarget::static_addr(host.clone(), SocketAddr::from(([0, 0, 0, 0], port)))
            } else {
                let t = build_dynamic_target(&host, port, cfg.dial_addr.as_deref(), bootstrap_dns)?;
                dyn_target = Some(t.clone());
                t
            };
            if egress.proxy.is_some() {
                // Proxied UDP upstreams tunnel cleanly over TCP through the configured proxy.
                TransportKind::Tcp {
                    pool: MuxPool::new(target, None, egress.clone(), idle_timeout),
                }
            } else {
                TransportKind::Udp {
                    target: target.clone(),
                    tcp_fallback: MuxPool::new(target, None, egress.clone(), idle_timeout),
                }
            }
        };

        Ok(Self {
            id: cfg.id.clone(),
            raw_addr: addr.to_string(),
            so_mark: cfg.so_mark,
            dscp: cfg.dscp,
            bind_interface,
            bind_ip: cfg.bind_ip.clone(),
            proxy_configured: egress.proxy.is_some(),
            egress,
            timeout,
            kind,
            dynamic_target: dyn_target,
            per_upstream_sem: Arc::new(Semaphore::new(max_inflight)),
            global_sem,
            running: Arc::new(AtomicBool::new(false)),
            stop_notify: Arc::new(Notify::new()),
            queries: AtomicU64::new(0),
            successes: AtomicU64::new(0),
            errors: AtomicU64::new(0),
            timeouts: AtomicU64::new(0),
            latency_us_sum: AtomicU64::new(0),
        })
    }

    pub fn start_background(&self) {
        if self.running.swap(true, Ordering::AcqRel) {
            return;
        }
        if let Some(ref target) = self.dynamic_target {
            target.spawn_refresher(self.stop_notify.clone(), self.running.clone());
        }
    }

    pub fn stop_background(&self) {
        self.running.store(false, Ordering::Release);
        self.stop_notify.notify_waiters();
    }

    pub fn metrics_snapshot(&self) -> UpstreamMetricsSnapshot {
        let succ = self.successes.load(Ordering::Relaxed);
        let avg_ms = if succ > 0 {
            (self.latency_us_sum.load(Ordering::Relaxed) as f64 / succ as f64) / 1000.0
        } else {
            0.0
        };
        UpstreamMetricsSnapshot {
            id: self.id.clone(),
            addr: self.raw_addr.clone(),
            so_mark: self.so_mark,
            dscp: self.dscp,
            proxy_configured: self.proxy_configured,
            bind_interface: self.bind_interface.clone(),
            bind_ip: self.bind_ip.clone(),
            queries: self.queries.load(Ordering::Relaxed),
            successes: succ,
            errors: self.errors.load(Ordering::Relaxed),
            timeouts: self.timeouts.load(Ordering::Relaxed),
            avg_latency_ms: avg_ms,
        }
    }

    pub async fn query(&self, request: &Message) -> Result<Message> {
        let _per_permit = self.per_upstream_sem.try_acquire().map_err(|_| {
            RigelError::Network(format!("upstream '{}' inflight limit reached", self.id))
        })?;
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
                    self.id, self.timeout
                )))
            }
        }
    }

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
        let outbound_id = match self.kind {
            TransportKind::Doq { .. } | TransportKind::Doh { .. } | TransportKind::Doh3 { .. } => 0,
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
                if is_any {
                    let (r, txid) = tcp_fallback.query(&outbound).await?;
                    outbound.set_id(txid);
                    r
                } else {
                    self.query_udp_with_fallback(target.current_addr(), tcp_fallback, &mut outbound)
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
                direct,
            } => {
                let wire = encode_message(&outbound)?;
                if let Some(d) = direct {
                    self.query_doh_direct(d, wire).await?
                } else {
                    self.query_doh_reqwest(url, client, wire).await?
                }
            }
            TransportKind::Doh3 {
                pool,
                authority,
                path_and_query,
            } => {
                let wire = encode_message(&outbound)?;
                pool.query_doh3(authority, path_and_query, wire).await?
            }
            TransportKind::Doq { pool } => {
                let wire = encode_message(&outbound)?;
                pool.query_doq(&wire).await?
            }
        };

        if !is_matching_response(&outbound, &resp) {
            return Err(RigelError::SpoofMismatch(format!(
                "upstream '{}' response failed TXID/Question/ECS validation",
                self.id
            )));
        }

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
        let sock = make_client_udp(target, &self.egress)?;
        sock.connect(target).await?;
        sock.send(&wire).await?;

        let mut buf = vec![0u8; 8192];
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
                    debug!(upstream = %self.id, "UDP mismatch detected; retrying over TCP");
                    match tokio::time::timeout(tcp_timeout, tcp_fallback.query(outbound)).await {
                        Ok(Ok((tcp_resp, txid))) => {
                            outbound.set_id(txid);
                            Ok(tcp_resp)
                        }
                        _ => Err(RigelError::SpoofMismatch(format!(
                            "upstream '{}' UDP response failed TXID/Question validation",
                            self.id
                        ))),
                    }
                } else if resp.truncated() {
                    let (tcp_resp, txid) =
                        tokio::time::timeout(tcp_timeout, tcp_fallback.query(outbound))
                            .await
                            .map_err(|_| {
                                RigelError::Network(format!(
                                    "upstream '{}' TCP fallback timed out",
                                    self.id
                                ))
                            })??;
                    outbound.set_id(txid);
                    Ok(tcp_resp)
                } else {
                    Ok(resp)
                }
            }
            Err(_) => {
                let (tcp_resp, txid) =
                    tokio::time::timeout(tcp_timeout, tcp_fallback.query(outbound))
                        .await
                        .map_err(|_| {
                            RigelError::Network(format!(
                                "upstream '{}' TCP fallback timed out",
                                self.id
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
                self.id,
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
                self.id
            )));
        }
        let mut body = Vec::with_capacity(512);
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| RigelError::Network(format!("DoH body read failed: {e}")))?
        {
            if body.len() + chunk.len() > MAX_DNS_WIRE_BYTES {
                return Err(RigelError::Network(format!(
                    "DoH upstream '{}' response exceeded 65535 bytes",
                    self.id
                )));
            }
            body.extend_from_slice(&chunk);
        }
        decode_message(&body).map_err(RigelError::from)
    }

    async fn query_doh_direct(
        &self,
        direct: &DirectDohPool,
        wire: Vec<u8>,
    ) -> Result<Message> {
        direct.query(&self.id, wire).await
    }
}

fn make_client_std_udp(target: SocketAddr, egress: &EgressOpts) -> Result<StdUdpSocket> {
    let domain = if target.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let sock = Socket::new(domain, Type::DGRAM, Some(SockProto::UDP))?;
    #[cfg(target_os = "linux")]
    {
        if let Some(mark) = egress.so_mark {
            sock.set_mark(mark)?;
        }
        if let Some(iface) = egress.bind_interface.as_deref() {
            sock.bind_device(Some(iface.as_bytes()))?;
        }
        use std::os::fd::AsRawFd;
        let fd = sock.as_raw_fd();
        let on: libc::c_int = 1;
        unsafe {
            if let Some(dscp) = egress.dscp {
                let tos: libc::c_int = ((dscp & 0x3F) as libc::c_int) << 2;
                if target.is_ipv6() {
                    let _ = libc::setsockopt(
                        fd,
                        libc::IPPROTO_IPV6,
                        libc::IPV6_TCLASS,
                        (&tos as *const libc::c_int).cast(),
                        std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                    );
                } else {
                    let _ = libc::setsockopt(
                        fd,
                        libc::IPPROTO_IP,
                        libc::IP_TOS,
                        (&tos as *const libc::c_int).cast(),
                        std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                    );
                }
            }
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

    let bind_addr = if target.is_ipv6() {
        let v6 = match (egress.bind_ip_v6, egress.bind_ip) {
            (Some(IpAddr::V6(ip)), _) => Some(ip),
            (_, Some(IpAddr::V6(ip))) => Some(ip),
            _ => None,
        };
        SocketAddr::new(IpAddr::V6(v6.unwrap_or(std::net::Ipv6Addr::UNSPECIFIED)), 0)
    } else {
        let v4 = match egress.bind_ip {
            Some(IpAddr::V4(ip)) => Some(ip),
            _ => None,
        };
        SocketAddr::new(IpAddr::V4(v4.unwrap_or(std::net::Ipv4Addr::UNSPECIFIED)), 0)
    };
    sock.set_nonblocking(true)?;
    sock.bind(&bind_addr.into())?;
    Ok(sock.into())
}

fn make_client_udp(target: SocketAddr, egress: &EgressOpts) -> Result<UdpSocket> {
    let std_sock = make_client_std_udp(target, egress)?;
    UdpSocket::from_std(std_sock).map_err(RigelError::from)
}

async fn connect_raw_tcp(target: SocketAddr, egress: &EgressOpts) -> Result<TcpStream> {
    let sock = if target.is_ipv6() {
        TcpSocket::new_v6()?
    } else {
        TcpSocket::new_v4()?
    };
    #[cfg(target_os = "linux")]
    {
        let s2 = socket2::SockRef::from(&sock);
        if let Some(mark) = egress.so_mark {
            s2.set_mark(mark)?;
        }
        if let Some(iface) = egress.bind_interface.as_deref() {
            s2.bind_device(Some(iface.as_bytes()))?;
        }
        use std::os::fd::AsRawFd;
        let fd = sock.as_raw_fd();
        let on: libc::c_int = 1;
        unsafe {
            if let Some(dscp) = egress.dscp {
                let tos: libc::c_int = ((dscp & 0x3F) as libc::c_int) << 2;
                if target.is_ipv6() {
                    let _ = libc::setsockopt(
                        fd,
                        libc::IPPROTO_IPV6,
                        libc::IPV6_TCLASS,
                        (&tos as *const libc::c_int).cast(),
                        std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                    );
                } else {
                    let _ = libc::setsockopt(
                        fd,
                        libc::IPPROTO_IP,
                        libc::IP_TOS,
                        (&tos as *const libc::c_int).cast(),
                        std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                    );
                }
            }
            let _ = libc::setsockopt(
                fd,
                libc::IPPROTO_IP,
                libc::IP_BIND_ADDRESS_NO_PORT,
                (&on as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }
    let chosen_bind = if target.is_ipv6() {
        match (egress.bind_ip_v6, egress.bind_ip) {
            (Some(IpAddr::V6(ip)), _) => Some(SocketAddr::new(IpAddr::V6(ip), 0)),
            (_, Some(IpAddr::V6(ip))) => Some(SocketAddr::new(IpAddr::V6(ip), 0)),
            _ => None,
        }
    } else {
        match egress.bind_ip {
            Some(IpAddr::V4(ip)) => Some(SocketAddr::new(IpAddr::V4(ip), 0)),
            _ => None,
        }
    };
    if let Some(addr) = chosen_bind {
        sock.bind(addr)?;
    }
    let stream = sock.connect(target).await?;
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

async fn dial_tcp_with_egress(
    target: SocketAddr,
    target_host: &str,
    egress: &EgressOpts,
) -> Result<TcpStream> {
    let Some(proxy) = &egress.proxy else {
        return connect_raw_tcp(target, egress).await;
    };

    match proxy {
        ProxySpec::Socks5 { addr, auth } => {
            let mut stream = connect_raw_tcp(*addr, egress).await?;
            // SOCKS5 Greeting (RFC 1928)
            if auth.is_some() {
                stream.write_all(&[0x05, 0x02, 0x00, 0x02]).await?;
            } else {
                stream.write_all(&[0x05, 0x01, 0x00]).await?;
            }
            let mut resp = [0u8; 2];
            stream.read_exact(&mut resp).await?;
            if resp[0] != 0x05 {
                return Err(RigelError::Network("SOCKS5 proxy version mismatch".into()));
            }
            if resp[1] == 0x02 {
                let (user, pass) = auth
                    .as_ref()
                    .ok_or_else(|| RigelError::Network("SOCKS5 proxy requires authentication".into()))?;
                let ub = user.as_bytes();
                let pb = pass.as_bytes();
                if ub.len() > 255 || pb.len() > 255 {
                    return Err(RigelError::Config("SOCKS5 credentials exceed 255 bytes".into()));
                }
                let mut auth_req = Vec::with_capacity(3 + ub.len() + pb.len());
                auth_req.push(0x01);
                auth_req.push(ub.len() as u8);
                auth_req.extend_from_slice(ub);
                auth_req.push(pb.len() as u8);
                auth_req.extend_from_slice(pb);
                stream.write_all(&auth_req).await?;
                let mut auth_resp = [0u8; 2];
                stream.read_exact(&mut auth_resp).await?;
                if auth_resp[1] != 0x00 {
                    return Err(RigelError::Network("SOCKS5 authentication rejected".into()));
                }
            } else if resp[1] != 0x00 {
                return Err(RigelError::Network("SOCKS5 proxy rejected auth method".into()));
            }

            // SOCKS5 CONNECT command
            let mut req = Vec::with_capacity(64);
            req.extend_from_slice(&[0x05, 0x01, 0x00]);
            if !target.ip().is_unspecified() {
                match target.ip() {
                    IpAddr::V4(v4) => {
                        req.push(0x01);
                        req.extend_from_slice(&v4.octets());
                    }
                    IpAddr::V6(v6) => {
                        req.push(0x04);
                        req.extend_from_slice(&v6.octets());
                    }
                }
            } else {
                let hb = target_host.as_bytes();
                if hb.len() > 255 {
                    return Err(RigelError::Network("SOCKS5 target hostname too long".into()));
                }
                req.push(0x03);
                req.push(hb.len() as u8);
                req.extend_from_slice(hb);
            }
            req.extend_from_slice(&target.port().to_be_bytes());
            stream.write_all(&req).await?;

            let mut head = [0u8; 4];
            stream.read_exact(&mut head).await?;
            if head[0] != 0x05 || head[1] != 0x00 {
                return Err(RigelError::Network(format!(
                    "SOCKS5 CONNECT failed with code {}",
                    head[1]
                )));
            }
            match head[3] {
                0x01 => {
                    let mut skip = [0u8; 6];
                    stream.read_exact(&mut skip).await?;
                }
                0x04 => {
                    let mut skip = [0u8; 18];
                    stream.read_exact(&mut skip).await?;
                }
                0x03 => {
                    let mut len = [0u8; 1];
                    stream.read_exact(&mut len).await?;
                    let mut skip = vec![0u8; len[0] as usize + 2];
                    stream.read_exact(&mut skip).await?;
                }
                _ => return Err(RigelError::Network("SOCKS5 invalid atyp".into())),
            }
            Ok(stream)
        }
        ProxySpec::HttpConnect { addr, auth_header } => {
            let mut stream = connect_raw_tcp(*addr, egress).await?;
            let dest_authority = if !target.ip().is_unspecified() {
                match target.ip() {
                    IpAddr::V6(v6) => format!("[{v6}]:{}", target.port()),
                    IpAddr::V4(v4) => format!("{v4}:{}", target.port()),
                }
            } else {
                format!("{target_host}:{}", target.port())
            };
            let mut req = format!(
                "CONNECT {dest_authority} HTTP/1.1\r\nHost: {dest_authority}\r\nProxy-Connection: keep-alive\r\n"
            );
            if let Some(auth) = auth_header {
                req.push_str(&format!("Proxy-Authorization: {auth}\r\n"));
            }
            req.push_str("\r\n");
            stream.write_all(req.as_bytes()).await?;

            let mut buf = Vec::with_capacity(256);
            let mut byte = [0u8; 1];
            while buf.len() < 4096 {
                stream.read_exact(&mut byte).await?;
                buf.push(byte[0]);
                if buf.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            let header_str = String::from_utf8_lossy(&buf);
            let status_ok = header_str
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .is_some_and(|code| code.starts_with('2'));
            if !status_ok {
                warn!("HTTP CONNECT proxy tunnel rejected");
                return Err(RigelError::Network("HTTP CONNECT proxy rejected tunnel".into()));
            }
            Ok(stream)
        }
    }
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
    let ip: IpAddr = host.trim_matches(['[', ']']).parse().map_err(|_| {
        RigelError::Config(format!(
            "upstream host '{host}' must be an IP, specify dial_addr, or configure server.bootstrap_dns"
        ))
    })?;
    Ok(SocketAddr::new(ip, port))
}

fn build_dynamic_target(
    host: &str,
    port: u16,
    dial_addr: Option<&str>,
    bootstrap_dns: &[String],
) -> Result<Arc<DynamicTarget>> {
    if let Ok(sock) = resolve_static_target(host, port, dial_addr) {
        return Ok(DynamicTarget::static_addr(host.to_string(), sock));
    }
    if !bootstrap_dns.is_empty()
        && let Some((addrs, ttl)) = resolve_all_via_bootstrap_sync(host, port, bootstrap_dns)
    {
        return Ok(DynamicTarget::dynamic_bootstrap(
            host.to_string(),
            port,
            addrs,
            ttl,
            bootstrap_dns.to_vec(),
        ));
    }
    Err(RigelError::Config(format!(
        "upstream host '{host}' could not be resolved (specify dial_addr or reachable server.bootstrap_dns)"
    )))
}

fn resolve_target_with_bootstrap(
    host: &str,
    port: u16,
    dial_addr: Option<&str>,
    bootstrap_dns: &[String],
) -> Result<SocketAddr> {
    Ok(build_dynamic_target(host, port, dial_addr, bootstrap_dns)?.current_addr())
}

fn resolve_all_via_bootstrap_sync(
    host: &str,
    port: u16,
    bootstrap_dns: &[String],
) -> Option<(Vec<SocketAddr>, u64)> {
    let qname = rigel_proto::parse_fqdn(host).ok()?;
    let mut addrs = Vec::new();
    let mut min_ttl = 3600u64;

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
            if let Some(ttl) = min_answer_ttl(&resp) {
                min_ttl = min_ttl.min((ttl as u64).max(60));
            }
            for ip in rigel_proto::extract_answer_ips(&resp) {
                let sa = SocketAddr::new(ip, port);
                if !addrs.contains(&sa) {
                    addrs.push(sa);
                }
            }
        }
        if !addrs.is_empty() {
            return Some((addrs, min_ttl));
        }
    }
    None
}

/// Perform an HTTP/HTTPS plain-text egress IP probe over a direct socket that honors
/// `dscp` (`IP_TOS` / `IPV6_TCLASS`), `so_mark`, `bind_interface`, `bind_ip`, and `bind_ip_v6`.
#[allow(clippy::too_many_arguments)]
pub async fn probe_http_egress_ip(
    url_str: &str,
    want_v6: bool,
    so_mark: Option<u32>,
    dscp: Option<u8>,
    bind_interface: Option<&str>,
    bind_ip: Option<&str>,
    bind_ip_v6: Option<&str>,
    bootstrap_dns: &[String],
) -> std::result::Result<IpAddr, String> {
    let parsed = Url::parse(url_str.trim()).map_err(|e| format!("invalid probe URL: {e}"))?;
    let is_https = match parsed.scheme() {
        "https" => true,
        "http" => false,
        other => return Err(format!("unsupported probe URL scheme '{other}'")),
    };
    let host = parsed
        .host_str()
        .ok_or_else(|| "probe URL missing host".to_string())?
        .trim_matches(['[', ']'])
        .to_string();
    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| "probe URL missing port".to_string())?;
    let path = match parsed.query() {
        Some(q) => format!("{}?{q}", parsed.path()),
        None => parsed.path().to_string(),
    };

    let target: SocketAddr = if let Ok(ip) = host.parse::<IpAddr>() {
        if ip.is_ipv6() != want_v6 {
            return Err(format!(
                "probe host IP '{ip}' does not match requested family ({})",
                if want_v6 { "IPv6" } else { "IPv4" }
            ));
        }
        SocketAddr::new(ip, port)
    } else {
        let mut resolved: Option<SocketAddr> = None;
        if !bootstrap_dns.is_empty() {
            let h = host.clone();
            let bs = bootstrap_dns.to_vec();
            if let Ok(Ok(Some((addrs, _)))) = tokio::time::timeout(
                Duration::from_secs(3),
                tokio::task::spawn_blocking(move || resolve_all_via_bootstrap_sync(&h, port, &bs)),
            )
            .await
            {
                resolved = addrs.into_iter().find(|sa| sa.is_ipv6() == want_v6);
            }
        }
        match resolved {
            Some(sa) => sa,
            None => {
                let lookup = tokio::time::timeout(
                    Duration::from_secs(3),
                    tokio::net::lookup_host((host.as_str(), port)),
                )
                .await
                .map_err(|_| "probe host DNS resolve timeout".to_string())?
                .map_err(|e| format!("probe host resolve failed: {e}"))?;
                lookup
                    .into_iter()
                    .find(|sa| sa.is_ipv6() == want_v6)
                    .ok_or_else(|| {
                        format!(
                            "probe host '{host}' has no {} address",
                            if want_v6 { "IPv6" } else { "IPv4" }
                        )
                    })?
            }
        }
    };

    let egress = EgressOpts {
        so_mark,
        dscp,
        bind_interface: bind_interface
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned),
        bind_ip: bind_ip.and_then(|s| s.trim().parse::<IpAddr>().ok()),
        bind_ip_v6: bind_ip_v6.and_then(|s| s.trim().parse::<IpAddr>().ok()),
        proxy: None,
    };

    let tcp = tokio::time::timeout(Duration::from_secs(3), connect_raw_tcp(target, &egress))
        .await
        .map_err(|_| "HTTP probe connect timeout".to_string())?
        .map_err(|e| format!("HTTP probe connect failed: {e}"))?;

    let host_hdr = if (is_https && port == 443) || (!is_https && port == 80) {
        if host.contains(':') {
            format!("[{host}]")
        } else {
            host.clone()
        }
    } else if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let req_bytes = format!(
        "GET {path} HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: Rigel/0.3\r\nAccept: text/plain, */*\r\nConnection: close\r\n\r\n"
    );

    let mut raw_resp = Vec::with_capacity(512);
    if is_https {
        let tls_cfg = build_client_tls_config(vec![b"http/1.1".to_vec()]);
        let server_name = ServerName::try_from(host.clone())
            .map_err(|_| format!("invalid TLS SNI '{host}'"))?;
        let connector = TlsConnector::from(tls_cfg);
        let mut tls_stream = tokio::time::timeout(
            Duration::from_secs(4),
            connector.connect(server_name, tcp),
        )
        .await
        .map_err(|_| "HTTPS probe TLS handshake timeout".to_string())?
        .map_err(|e| format!("HTTPS probe TLS handshake failed: {e}"))?;
        tls_stream
            .write_all(req_bytes.as_bytes())
            .await
            .map_err(|e| format!("HTTPS probe write failed: {e}"))?;
        let mut buf = [0u8; 512];
        let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
        loop {
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            if rem.is_zero() {
                break;
            }
            match tokio::time::timeout(rem, tls_stream.read(&mut buf)).await {
                Ok(Ok(0)) => break,
                Ok(Ok(n)) => {
                    if raw_resp.len() + n > 4096 {
                        return Err("probe HTTP response too large".into());
                    }
                    raw_resp.extend_from_slice(&buf[..n]);
                }
                Ok(Err(e)) => return Err(format!("HTTPS probe read failed: {e}")),
                Err(_) => return Err("HTTPS probe read timeout".into()),
            }
        }
    } else {
        let mut tcp = tcp;
        tcp.write_all(req_bytes.as_bytes())
            .await
            .map_err(|e| format!("HTTP probe write failed: {e}"))?;
        let mut buf = [0u8; 512];
        let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
        loop {
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            if rem.is_zero() {
                break;
            }
            match tokio::time::timeout(rem, tcp.read(&mut buf)).await {
                Ok(Ok(0)) => break,
                Ok(Ok(n)) => {
                    if raw_resp.len() + n > 4096 {
                        return Err("probe HTTP response too large".into());
                    }
                    raw_resp.extend_from_slice(&buf[..n]);
                }
                Ok(Err(e)) => return Err(format!("HTTP probe read failed: {e}")),
                Err(_) => return Err("HTTP probe read timeout".into()),
            }
        }
    }

    let text = String::from_utf8_lossy(&raw_resp);
    let (head, body) = text
        .split_once("\r\n\r\n")
        .or_else(|| text.split_once("\n\n"))
        .ok_or_else(|| "malformed HTTP probe response".to_string())?;
    let status_line = head.lines().next().unwrap_or("");
    let status_code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    if !(200..300).contains(&status_code) {
        return Err(format!("HTTP probe returned status {status_code}"));
    }
    let body_trimmed = if head.to_ascii_lowercase().contains("transfer-encoding: chunked") {
        // Parse first chunk line
        body.lines()
            .skip(1)
            .next()
            .unwrap_or("")
            .trim()
            .trim_matches('"')
    } else {
        body.trim().trim_matches('"')
    };
    body_trimmed
        .parse::<IpAddr>()
        .map_err(|_| format!("invalid IP in probe response: '{body_trimmed}'"))
}
