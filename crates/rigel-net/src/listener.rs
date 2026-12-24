use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr, TcpListener as StdTcpListener, UdpSocket as StdUdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, DefaultBodyLimit, Query as AxumQuery, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Buf;
use dashmap::DashMap;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto as hyper_auto;
use rigel_core::{
    DnsReply, IngressMeta, ListenerConfig, Protocol, Result, RigelError, RuntimeManager,
};
use rigel_proto::{
    IpPrefixTable, Message, ResponseCode, apply_edns_padding_468, build_minimal_header_response,
    canonicalize_ip, decode_query, encode_message, encode_udp_response, inspect_wire_header,
    min_record_ttl, skip_wire_name,
};
use socket2::{Domain, Protocol as SockProto, Socket, TcpKeepalive, Type};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{Mutex, Semaphore, mpsc, watch};
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;
use tracing::{debug, info, warn};

use crate::tls::{ReloadableServerTls, load_server_tls_config};

const TCP_MAX_CONN_LIFETIME: Duration = Duration::from_secs(300);
const TCP_WRITE_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_MAX_CONNS: usize = 1024;
const DEFAULT_MAX_CONNS_PER_IP: usize = 64;
const MAX_TCP_QUERIES_PER_CONN: usize = 4096;
const MAX_TLS_CONCURRENT_HANDSHAKES: usize = 64;
const DOQ_PROTOCOL_ERROR: u32 = 0x2;

struct RunningListener {
    config: ListenerConfig,
    shutdown_tx: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
    tls_holder: Option<Arc<ReloadableServerTls>>,
    quic_endpoints: Vec<(quinn::Endpoint, Arc<ReloadableServerTls>)>,
}

/// Staged listener synchronization result from Phase 1 of 2-phase hot reload.
pub struct PreparedListenerSync {
    desired: Vec<ListenerConfig>,
    prebound: HashMap<String, RunningListener>,
    to_stop: Vec<String>,
    to_rebind: Vec<ListenerConfig>,
}

#[derive(Debug, Default)]
struct PerIpLimiter {
    counts: DashMap<IpAddr, AtomicUsize>,
    max_per_ip: usize,
}

impl PerIpLimiter {
    fn new(max_per_ip: usize) -> Arc<Self> {
        Arc::new(Self {
            counts: DashMap::new(),
            max_per_ip: max_per_ip.max(1),
        })
    }

    fn try_acquire(self: &Arc<Self>, ip: IpAddr) -> Option<PerIpGuard> {
        let ip = canonicalize_ip(ip);
        let entry = self.counts.entry(ip).or_insert_with(|| AtomicUsize::new(0));
        let mut cur = entry.load(Ordering::Relaxed);
        loop {
            if cur >= self.max_per_ip {
                return None;
            }
            match entry.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Relaxed) {
                Ok(_) => {
                    return Some(PerIpGuard {
                        limiter: self.clone(),
                        ip,
                    });
                }
                Err(next) => cur = next,
            }
        }
    }
}

struct PerIpGuard {
    limiter: Arc<PerIpLimiter>,
    ip: IpAddr,
}

impl Drop for PerIpGuard {
    fn drop(&mut self) {
        let remove = if let Some(entry) = self.limiter.counts.get(&self.ip) {
            entry.fetch_sub(1, Ordering::AcqRel) <= 1
        } else {
            false
        };
        if remove {
            self.limiter
                .counts
                .remove_if(&self.ip, |_, v| v.load(Ordering::Acquire) == 0);
        }
    }
}

/// Manages persistent dual-stack DNS listeners decoupled from hot-reloaded runtimes.
pub struct ListenerHost {
    runtime: Arc<RuntimeManager>,
    running: Mutex<HashMap<String, RunningListener>>,
}

impl ListenerHost {
    pub fn new(runtime: Arc<RuntimeManager>) -> Self {
        Self {
            runtime,
            running: Mutex::new(HashMap::new()),
        }
    }

    /// Hot-reload TLS certificates for all DoT / DoH / DoH3 / DoQ listeners without disconnecting clients.
    pub async fn reload_tls_certs(&self) {
        let guard = self.running.lock().await;
        for (id, item) in guard.iter() {
            if let Some(holder) = &item.tls_holder {
                match holder.reload() {
                    Ok(()) => info!(listener = %id, "reloaded TLS certificate without disconnect"),
                    Err(e) => warn!(listener = %id, error = %e, "failed to reload TLS certificate"),
                }
            }
            for (ep, holder) in &item.quic_endpoints {
                if let Ok(()) = holder.reload()
                    && let Ok(qcfg) = build_quic_server_config(holder.current())
                {
                    ep.set_server_config(Some(qcfg));
                    info!(listener = %id, "reloaded QUIC/DoH3/DoQ TLS certificate without disconnect");
                }
            }
        }
    }

    pub async fn prepare_sync(&self, desired: &[ListenerConfig]) -> Result<PreparedListenerSync> {
        for cfg in desired {
            validate_listener_spec(cfg)?;
        }

        let guard = self.running.lock().await;
        let desired_map: HashMap<&str, &ListenerConfig> =
            desired.iter().map(|l| (l.id.as_str(), l)).collect();

        let to_stop: Vec<String> = guard
            .iter()
            .filter(|(id, r)| {
                desired_map
                    .get(id.as_str())
                    .is_none_or(|cfg| *cfg != &r.config)
            })
            .map(|(id, _)| id.clone())
            .collect();

        let stopping_binds: std::collections::HashSet<(Protocol, String)> = to_stop
            .iter()
            .filter_map(|id| guard.get(id))
            .map(|r| (r.config.protocol, r.config.listen.clone()))
            .collect();

        let mut prebound = HashMap::new();
        let mut to_rebind = Vec::new();

        for cfg in desired {
            if let Some(existing) = guard.get(&cfg.id)
                && &existing.config == cfg
            {
                continue;
            }
            if stopping_binds.contains(&(cfg.protocol, cfg.listen.clone())) {
                to_rebind.push(cfg.clone());
            } else {
                match spawn_listener(cfg.clone(), self.runtime.clone()).await {
                    Ok(started) => {
                        prebound.insert(cfg.id.clone(), started);
                    }
                    Err(err) => {
                        for (_, item) in prebound {
                            stop_running_listener(item).await;
                        }
                        return Err(err);
                    }
                }
            }
        }

        Ok(PreparedListenerSync {
            desired: desired.to_vec(),
            prebound,
            to_stop,
            to_rebind,
        })
    }

    pub async fn commit_sync(&self, mut prepared: PreparedListenerSync) -> Result<()> {
        let mut guard = self.running.lock().await;
        let mut stopped_old = Vec::new();

        for id in &prepared.to_stop {
            if let Some(old) = guard.remove(id) {
                let old_cfg = old.config.clone();
                stop_running_listener(old).await;
                info!(listener = %id, "stopped DNS listener");
                stopped_old.push(old_cfg);
            }
        }

        for (id, started) in prepared.prebound.drain() {
            guard.insert(id, started);
        }

        for cfg in prepared.to_rebind {
            match spawn_listener(cfg.clone(), self.runtime.clone()).await {
                Ok(started) => {
                    guard.insert(cfg.id.clone(), started);
                }
                Err(err) => {
                    warn!(listener = %cfg.id, error = %err, "failed to rebind listener; attempting rollback");
                    for old_cfg in stopped_old {
                        if !guard.contains_key(&old_cfg.id)
                            && let Ok(restored) =
                                spawn_listener(old_cfg.clone(), self.runtime.clone()).await
                        {
                            guard.insert(old_cfg.id, restored);
                        }
                    }
                    return Err(err);
                }
            }
        }

        let _ = prepared.desired;
        Ok(())
    }

    pub async fn abort_sync(&self, prepared: PreparedListenerSync) {
        for (_, item) in prepared.prebound {
            stop_running_listener(item).await;
        }
    }

    pub async fn sync(&self, desired: &[ListenerConfig]) -> Result<()> {
        let prepared = self.prepare_sync(desired).await?;
        self.commit_sync(prepared).await
    }

    pub async fn snapshots(&self) -> Vec<ListenerConfig> {
        let guard = self.running.lock().await;
        let mut items: Vec<ListenerConfig> = guard.values().map(|r| r.config.clone()).collect();
        items.sort_by(|a, b| a.id.cmp(&b.id));
        items
    }

    pub async fn stop_all(&self) {
        let mut guard = self.running.lock().await;
        for (id, item) in guard.drain() {
            stop_running_listener(item).await;
            info!(listener = %id, "stopped DNS listener");
        }
    }
}

async fn stop_running_listener(item: RunningListener) {
    let _ = item.shutdown_tx.send(true);
    for task in item.tasks {
        let _ = tokio::time::timeout(Duration::from_secs(3), task).await;
    }
}

fn build_quic_server_config(tls_cfg: Arc<rustls::ServerConfig>) -> Result<quinn::ServerConfig> {
    let quic_crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls_cfg)
        .map_err(|e| RigelError::Config(format!("QUIC TLS config error: {e}")))?;
    let mut transport_cfg = quinn::TransportConfig::default();
    transport_cfg.max_concurrent_uni_streams(4u32.into());
    transport_cfg.max_concurrent_bidi_streams(64u32.into());
    if let Ok(idle) = Duration::from_secs(30).try_into() {
        transport_cfg.max_idle_timeout(Some(idle));
    }
    let mut server_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_crypto));
    server_cfg.transport_config(Arc::new(transport_cfg));
    Ok(server_cfg)
}

fn validate_listener_spec(cfg: &ListenerConfig) -> Result<()> {
    let _ = parse_listen_addrs(&cfg.listen)?;
    if !cfg.trusted_proxies.is_empty() {
        let _ = IpPrefixTable::parse_strs(&cfg.trusted_proxies)
            .map_err(|e| RigelError::Config(format!("listener '{}' trusted_proxies: {e}", cfg.id)))?;
    }
    match cfg.protocol {
        Protocol::Dot => {
            let cert = cfg.tls_cert.as_deref().ok_or_else(|| {
                RigelError::Config(format!("DoT listener '{}' requires tls_cert", cfg.id))
            })?;
            let key = cfg.tls_key.as_deref().ok_or_else(|| {
                RigelError::Config(format!("DoT listener '{}' requires tls_key", cfg.id))
            })?;
            let _ = load_server_tls_config(cert, key, vec![b"dot".to_vec()])?;
        }
        Protocol::Doq => {
            let cert = cfg.tls_cert.as_deref().ok_or_else(|| {
                RigelError::Config(format!("DoQ listener '{}' requires tls_cert", cfg.id))
            })?;
            let key = cfg.tls_key.as_deref().ok_or_else(|| {
                RigelError::Config(format!("DoQ listener '{}' requires tls_key", cfg.id))
            })?;
            let tls_cfg = load_server_tls_config(cert, key, vec![b"doq".to_vec()])?;
            let _ = build_quic_server_config(tls_cfg)?;
        }
        Protocol::Doh3 => {
            let cert = cfg.tls_cert.as_deref().ok_or_else(|| {
                RigelError::Config(format!("DoH3 listener '{}' requires tls_cert", cfg.id))
            })?;
            let key = cfg.tls_key.as_deref().ok_or_else(|| {
                RigelError::Config(format!("DoH3 listener '{}' requires tls_key", cfg.id))
            })?;
            let tls_cfg = load_server_tls_config(cert, key, vec![b"h3".to_vec()])?;
            let _ = build_quic_server_config(tls_cfg)?;
        }
        Protocol::Doh => {
            if cfg.tls_cert.is_some() != cfg.tls_key.is_some() {
                return Err(RigelError::Config(format!(
                    "DoH listener '{}' must specify both tls_cert and tls_key or neither",
                    cfg.id
                )));
            }
            if let (Some(cert), Some(key)) = (cfg.tls_cert.as_deref(), cfg.tls_key.as_deref()) {
                let _ = load_server_tls_config(cert, key, vec![b"h2".to_vec(), b"http/1.1".to_vec()])?;
            }
        }
        Protocol::Udp | Protocol::Tcp => {}
    }
    Ok(())
}

pub fn parse_listen_addr(raw: &str) -> Result<SocketAddr> {
    let (addrs, _) = parse_listen_addrs(raw)?;
    addrs
        .into_iter()
        .next()
        .ok_or_else(|| RigelError::Config(format!("invalid listen address '{raw}'")))
}

pub fn parse_listen_addrs(raw: &str) -> Result<(Vec<SocketAddr>, bool)> {
    let trimmed = raw.trim();
    if let Some(port) = trimmed.strip_prefix(':') {
        let p: u16 = port
            .parse()
            .map_err(|_| RigelError::Config(format!("invalid listen port '{raw}'")))?;
        return Ok((
            vec![
                SocketAddr::from(([0, 0, 0, 0], p)),
                SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 0], p)),
            ],
            true,
        ));
    }
    let addr = trimmed
        .parse::<SocketAddr>()
        .map_err(|e| RigelError::Config(format!("invalid listen address '{raw}': {e}")))?;
    Ok((vec![addr], false))
}

fn is_ipv6_unsupported_io(err: &std::io::Error) -> bool {
    #[cfg(unix)]
    {
        matches!(
            err.raw_os_error(),
            Some(libc::EAFNOSUPPORT | libc::EADDRNOTAVAIL | libc::EPROTONOSUPPORT)
        )
    }
    #[cfg(not(unix))]
    {
        let _ = err;
        false
    }
}

fn bind_udp(addr: SocketAddr, reuse_port: bool, enable_pktinfo: bool) -> std::io::Result<UdpSocket> {
    let domain = if addr.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let sock = Socket::new(domain, Type::DGRAM, Some(SockProto::UDP))?;
    sock.set_reuse_address(true)?;
    #[cfg(unix)]
    if reuse_port && let Err(e) = sock.set_reuse_port(true) {
        debug!(%addr, error = %e, "SO_REUSEPORT unavailable; falling back to single worker");
    }
    #[cfg(not(unix))]
    let _ = reuse_port;

    let _ = sock.set_recv_buffer_size(2 * 1024 * 1024);
    let _ = sock.set_send_buffer_size(2 * 1024 * 1024);
    if addr.is_ipv6() {
        sock.set_only_v6(true)?;
    }

    #[cfg(target_os = "linux")]
    configure_linux_udp_socket(&sock, addr.is_ipv6(), enable_pktinfo);
    #[cfg(not(target_os = "linux"))]
    let _ = enable_pktinfo;

    sock.set_nonblocking(true)?;
    sock.bind(&addr.into())?;
    let std_sock: StdUdpSocket = sock.into();
    UdpSocket::from_std(std_sock)
}

#[cfg(target_os = "linux")]
fn configure_linux_udp_socket(sock: &Socket, is_v6: bool, enable_pktinfo: bool) {
    use std::os::fd::AsRawFd;
    let fd = sock.as_raw_fd();
    unsafe {
        if is_v6 {
            let dontfrag: libc::c_int = 1;
            let _ = libc::setsockopt(
                fd,
                libc::IPPROTO_IPV6,
                libc::IPV6_DONTFRAG,
                (&dontfrag as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
            if enable_pktinfo {
                let on: libc::c_int = 1;
                let _ = libc::setsockopt(
                    fd,
                    libc::IPPROTO_IPV6,
                    libc::IPV6_RECVPKTINFO,
                    (&on as *const libc::c_int).cast(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
            }
        } else {
            let omit: libc::c_int = libc::IP_PMTUDISC_OMIT;
            let _ = libc::setsockopt(
                fd,
                libc::IPPROTO_IP,
                libc::IP_MTU_DISCOVER,
                (&omit as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
            if enable_pktinfo {
                let on: libc::c_int = 1;
                let _ = libc::setsockopt(
                    fd,
                    libc::IPPROTO_IP,
                    libc::IP_PKTINFO,
                    (&on as *const libc::c_int).cast(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
            }
        }
    }
}

fn bind_tcp(addr: SocketAddr) -> std::io::Result<TcpListener> {
    let domain = if addr.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let sock = Socket::new(domain, Type::STREAM, Some(SockProto::TCP))?;
    sock.set_reuse_address(true)?;
    if addr.is_ipv6() {
        sock.set_only_v6(true)?;
    }
    sock.set_nonblocking(true)?;
    sock.bind(&addr.into())?;
    sock.listen(1024)?;
    let std_listener: StdTcpListener = sock.into();
    TcpListener::from_std(std_listener)
}

fn spawn_tls_mtime_watcher(
    listener_id: String,
    holder: Arc<ReloadableServerTls>,
    quic_endpoint: Option<quinn::Endpoint>,
    mut shutdown: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let interval = Duration::from_secs(30);
        loop {
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
                _ = tokio::time::sleep(interval) => {
                    match holder.reload_if_changed() {
                        Ok(true) => {
                            if let Some(ep) = &quic_endpoint
                                && let Ok(qcfg) = build_quic_server_config(holder.current())
                            {
                                ep.set_server_config(Some(qcfg));
                            }
                            info!(listener = %listener_id, "auto-reloaded updated TLS certificate on disk");
                        }
                        Ok(false) => {}
                        Err(e) => {
                            warn!(listener = %listener_id, error = %e, "auto TLS cert reload failed; keeping active cert");
                        }
                    }
                }
            }
        }
    })
}

async fn spawn_listener(
    cfg: ListenerConfig,
    runtime: Arc<RuntimeManager>,
) -> Result<RunningListener> {
    let (addrs, is_wildcard_port) = parse_listen_addrs(&cfg.listen)?;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let mut tasks = Vec::new();
    let mut tls_holder: Option<Arc<ReloadableServerTls>> = None;
    let mut quic_endpoints: Vec<(quinn::Endpoint, Arc<ReloadableServerTls>)> = Vec::new();

    let server_cfg = runtime.current().config.server.clone();
    let max_inflight = server_cfg.max_inflight_queries.max(64);
    let max_conns = cfg.max_conns.unwrap_or(DEFAULT_MAX_CONNS).max(16);
    let max_conns_per_ip = cfg
        .max_conns_per_ip
        .unwrap_or(DEFAULT_MAX_CONNS_PER_IP)
        .max(2);
    let tcp_idle = Duration::from_secs(
        cfg.tcp_idle_timeout_secs
            .unwrap_or(server_cfg.tcp_idle_timeout_secs)
            .clamp(5, 300),
    );
    let tcp_pipeline = cfg
        .max_tcp_pipeline_inflight
        .unwrap_or(server_cfg.max_tcp_pipeline_inflight)
        .clamp(4, 256);

    match cfg.protocol {
        Protocol::Udp => {
            let inflight_sem = Arc::new(Semaphore::new(max_inflight));
            let cpu_workers = std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(2)
                .clamp(1, 8);

            for addr in addrs {
                let workers = if addr.port() == 0 {
                    1
                } else {
                    cfg.udp_workers.unwrap_or(cpu_workers).clamp(1, 16)
                };
                let enable_pktinfo = cfg!(target_os = "linux") && addr.ip().is_unspecified();
                let mut bound_sockets = Vec::with_capacity(workers);
                for worker_idx in 0..workers {
                    match bind_udp(addr, workers > 1, enable_pktinfo) {
                        Ok(s) => bound_sockets.push(Arc::new(s)),
                        Err(e)
                            if is_wildcard_port
                                && addr.is_ipv6()
                                && worker_idx == 0
                                && is_ipv6_unsupported_io(&e) =>
                        {
                            warn!(listener = %cfg.id, %addr, error = %e, "IPv6 unavailable; continuing IPv4 only");
                            break;
                        }
                        Err(e) if worker_idx > 0 => {
                            warn!(listener = %cfg.id, %addr, worker = worker_idx, error = %e, "additional UDP worker bind failed");
                            break;
                        }
                        Err(e) => {
                            let _ = shutdown_tx.send(true);
                            return Err(RigelError::Network(format!("UDP bind {addr} failed: {e}")));
                        }
                    }
                }
                for (w_idx, socket) in bound_sockets.into_iter().enumerate() {
                    let local_addr = socket.local_addr().unwrap_or(addr);
                    if w_idx == 0 {
                        info!(id = %cfg.id, listen = %local_addr, workflow = %cfg.workflow, workers, "UDP listener active");
                    }
                    tasks.push(tokio::spawn(run_udp_loop(
                        socket,
                        local_addr,
                        enable_pktinfo,
                        cfg.clone(),
                        runtime.clone(),
                        inflight_sem.clone(),
                        shutdown_rx.clone(),
                    )));
                }
            }
        }
        Protocol::Tcp | Protocol::Dot => {
            let holder = if cfg.protocol == Protocol::Dot {
                let cert = cfg.tls_cert.as_deref().ok_or_else(|| {
                    RigelError::Config(format!("DoT listener '{}' requires tls_cert", cfg.id))
                })?;
                let key = cfg.tls_key.as_deref().ok_or_else(|| {
                    RigelError::Config(format!("DoT listener '{}' requires tls_key", cfg.id))
                })?;
                let h = Arc::new(ReloadableServerTls::load(
                    cert.to_string(),
                    key.to_string(),
                    vec![b"dot".to_vec()],
                )?);
                tasks.push(spawn_tls_mtime_watcher(
                    cfg.id.clone(),
                    h.clone(),
                    None,
                    shutdown_rx.clone(),
                ));
                tls_holder = Some(h.clone());
                Some(h)
            } else {
                None
            };
            let conn_limit = Arc::new(Semaphore::new(max_conns));
            let per_ip = PerIpLimiter::new(max_conns_per_ip);
            let tls_sem = Arc::new(Semaphore::new(MAX_TLS_CONCURRENT_HANDSHAKES));

            for addr in addrs {
                let listener = match bind_tcp(addr) {
                    Ok(l) => l,
                    Err(e) if is_wildcard_port && addr.is_ipv6() && is_ipv6_unsupported_io(&e) => {
                        warn!(listener = %cfg.id, %addr, error = %e, "IPv6 unavailable; continuing IPv4 only");
                        continue;
                    }
                    Err(e) => {
                        let _ = shutdown_tx.send(true);
                        return Err(RigelError::Network(format!("TCP bind {addr} failed: {e}")));
                    }
                };
                let local_addr = listener.local_addr().unwrap_or(addr);
                info!(id = %cfg.id, protocol = %cfg.protocol.as_str(), listen = %local_addr, workflow = %cfg.workflow, "TCP/DoT listener active");
                tasks.push(tokio::spawn(run_tcp_loop(
                    listener,
                    local_addr,
                    holder.clone(),
                    cfg.clone(),
                    runtime.clone(),
                    conn_limit.clone(),
                    per_ip.clone(),
                    tls_sem.clone(),
                    tcp_idle,
                    tcp_pipeline,
                    shutdown_rx.clone(),
                )));
            }
        }
        Protocol::Doh => {
            let holder = if let (Some(cert), Some(key)) =
                (cfg.tls_cert.as_deref(), cfg.tls_key.as_deref())
            {
                let h = Arc::new(ReloadableServerTls::load(
                    cert.to_string(),
                    key.to_string(),
                    vec![b"h2".to_vec(), b"http/1.1".to_vec()],
                )?);
                tasks.push(spawn_tls_mtime_watcher(
                    cfg.id.clone(),
                    h.clone(),
                    None,
                    shutdown_rx.clone(),
                ));
                tls_holder = Some(h.clone());
                Some(h)
            } else {
                None
            };
            let trusted_proxies = Arc::new(
                IpPrefixTable::parse_strs(&cfg.trusted_proxies).map_err(|e| {
                    RigelError::Config(format!("listener '{}' trusted_proxies: {e}", cfg.id))
                })?,
            );
            let conn_limit = Arc::new(Semaphore::new(max_conns));
            let per_ip = PerIpLimiter::new(max_conns_per_ip);
            let tls_sem = Arc::new(Semaphore::new(MAX_TLS_CONCURRENT_HANDSHAKES));

            for addr in addrs {
                let listener = match bind_tcp(addr) {
                    Ok(l) => l,
                    Err(e) if is_wildcard_port && addr.is_ipv6() && is_ipv6_unsupported_io(&e) => {
                        warn!(listener = %cfg.id, %addr, error = %e, "IPv6 unavailable; continuing IPv4 only");
                        continue;
                    }
                    Err(e) => {
                        let _ = shutdown_tx.send(true);
                        return Err(RigelError::Network(format!("DoH bind {addr} failed: {e}")));
                    }
                };
                let local_addr = listener.local_addr().unwrap_or(addr);
                info!(id = %cfg.id, listen = %local_addr, tls = holder.is_some(), workflow = %cfg.workflow, "DoH listener active");
                tasks.push(tokio::spawn(run_doh_loop(
                    listener,
                    local_addr,
                    holder.clone(),
                    trusted_proxies.clone(),
                    cfg.clone(),
                    runtime.clone(),
                    conn_limit.clone(),
                    per_ip.clone(),
                    tls_sem.clone(),
                    shutdown_rx.clone(),
                )));
            }
        }
        Protocol::Doq | Protocol::Doh3 => {
            let is_h3 = cfg.protocol == Protocol::Doh3;
            let alpn = if is_h3 {
                vec![b"h3".to_vec()]
            } else {
                vec![b"doq".to_vec()]
            };
            let cert = cfg.tls_cert.as_deref().ok_or_else(|| {
                RigelError::Config(format!("{} listener '{}' requires tls_cert", cfg.protocol.as_str(), cfg.id))
            })?;
            let key = cfg.tls_key.as_deref().ok_or_else(|| {
                RigelError::Config(format!("{} listener '{}' requires tls_key", cfg.protocol.as_str(), cfg.id))
            })?;
            let holder = Arc::new(ReloadableServerTls::load(
                cert.to_string(),
                key.to_string(),
                alpn,
            )?);
            let quic_server_cfg = build_quic_server_config(holder.current())?;
            let conn_limit = Arc::new(Semaphore::new(max_conns));
            let per_ip = PerIpLimiter::new(max_conns_per_ip);

            for addr in addrs {
                let udp = match bind_udp(addr, false, false) {
                    Ok(s) => s,
                    Err(e) if is_wildcard_port && addr.is_ipv6() && is_ipv6_unsupported_io(&e) => {
                        warn!(listener = %cfg.id, %addr, error = %e, "IPv6 unavailable; continuing IPv4 only");
                        continue;
                    }
                    Err(e) => {
                        let _ = shutdown_tx.send(true);
                        return Err(RigelError::Network(format!("QUIC bind {addr} failed: {e}")));
                    }
                };
                let std_udp = udp.into_std()?;
                let endpoint = quinn::Endpoint::new(
                    quinn::EndpointConfig::default(),
                    Some(quic_server_cfg.clone()),
                    std_udp,
                    Arc::new(quinn::TokioRuntime),
                )
                .map_err(|e| RigelError::Network(format!("QUIC endpoint failed: {e}")))?;
                let local_addr = endpoint.local_addr().unwrap_or(addr);
                quic_endpoints.push((endpoint.clone(), holder.clone()));
                tasks.push(spawn_tls_mtime_watcher(
                    cfg.id.clone(),
                    holder.clone(),
                    Some(endpoint.clone()),
                    shutdown_rx.clone(),
                ));
                if is_h3 {
                    info!(id = %cfg.id, listen = %local_addr, workflow = %cfg.workflow, "DoH3 listener active");
                    tasks.push(tokio::spawn(run_doh3_loop(
                        endpoint,
                        local_addr,
                        cfg.clone(),
                        runtime.clone(),
                        conn_limit.clone(),
                        per_ip.clone(),
                        shutdown_rx.clone(),
                    )));
                } else {
                    info!(id = %cfg.id, listen = %local_addr, workflow = %cfg.workflow, "DoQ listener active");
                    tasks.push(tokio::spawn(run_doq_loop(
                        endpoint,
                        local_addr,
                        cfg.clone(),
                        runtime.clone(),
                        conn_limit.clone(),
                        per_ip.clone(),
                        tcp_idle,
                        shutdown_rx.clone(),
                    )));
                }
            }
        }
    }

    if tasks.is_empty() {
        return Err(RigelError::Network(format!(
            "listener '{}' failed to bind any address for '{}'",
            cfg.id, cfg.listen
        )));
    }

    Ok(RunningListener {
        config: cfg,
        shutdown_tx,
        tasks,
        tls_holder,
        quic_endpoints,
    })
}

#[derive(Debug, Clone, Copy)]
enum PktInfo {
    None,
    #[cfg(target_os = "linux")]
    V4(libc::in_pktinfo),
    #[cfg(target_os = "linux")]
    V6(libc::in6_pktinfo),
}

async fn recv_udp_packet(
    socket: &UdpSocket,
    buf: &mut [u8],
    use_pktinfo: bool,
) -> std::io::Result<(usize, SocketAddr, PktInfo)> {
    #[cfg(target_os = "linux")]
    if use_pktinfo {
        return recv_udp_pktinfo_linux(socket, buf).await;
    }
    #[cfg(not(target_os = "linux"))]
    let _ = use_pktinfo;
    let (len, peer) = socket.recv_from(buf).await?;
    Ok((len, peer, PktInfo::None))
}

async fn send_udp_packet(
    socket: &UdpSocket,
    data: &[u8],
    peer: SocketAddr,
    pktinfo: PktInfo,
) -> std::io::Result<usize> {
    #[cfg(target_os = "linux")]
    if !matches!(pktinfo, PktInfo::None) {
        return send_udp_pktinfo_linux(socket, data, peer, pktinfo).await;
    }
    #[cfg(not(target_os = "linux"))]
    let _ = pktinfo;
    socket.send_to(data, peer).await
}

#[cfg(target_os = "linux")]
async fn recv_udp_pktinfo_linux(
    socket: &UdpSocket,
    buf: &mut [u8],
) -> std::io::Result<(usize, SocketAddr, PktInfo)> {
    use std::os::fd::AsRawFd;
    use tokio::io::Interest;

    socket
        .async_io(Interest::READABLE, || {
            let fd = socket.as_raw_fd();
            let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
            let mut iov = libc::iovec {
                iov_base: buf.as_mut_ptr().cast(),
                iov_len: buf.len(),
            };
            let mut cmsg_buf = [0u8; 128];
            let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
            msg.msg_name = (&mut storage as *mut libc::sockaddr_storage).cast();
            msg.msg_namelen = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = cmsg_buf.as_mut_ptr().cast();
            msg.msg_controllen = cmsg_buf.len();

            let n = unsafe { libc::recvmsg(fd, &mut msg, 0) };
            if n < 0 {
                return Err(std::io::Error::last_os_error());
            }

            let peer = sockaddr_to_std(&storage, msg.msg_namelen)?;
            let mut info = PktInfo::None;
            unsafe {
                let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
                while !cmsg.is_null() {
                    let level = (*cmsg).cmsg_level;
                    let ctype = (*cmsg).cmsg_type;
                    if level == libc::IPPROTO_IP && ctype == libc::IP_PKTINFO {
                        let ptr = libc::CMSG_DATA(cmsg) as *const libc::in_pktinfo;
                        info = PktInfo::V4(std::ptr::read_unaligned(ptr));
                        break;
                    }
                    if level == libc::IPPROTO_IPV6 && ctype == libc::IPV6_PKTINFO {
                        let ptr = libc::CMSG_DATA(cmsg) as *const libc::in6_pktinfo;
                        info = PktInfo::V6(std::ptr::read_unaligned(ptr));
                        break;
                    }
                    cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
                }
            }
            Ok((n as usize, peer, info))
        })
        .await
}

#[cfg(target_os = "linux")]
async fn send_udp_pktinfo_linux(
    socket: &UdpSocket,
    data: &[u8],
    peer: SocketAddr,
    pktinfo: PktInfo,
) -> std::io::Result<usize> {
    use std::os::fd::AsRawFd;
    use tokio::io::Interest;

    socket
        .async_io(Interest::WRITABLE, || {
            let fd = socket.as_raw_fd();
            let sock_addr = socket2::SockAddr::from(peer);
            let mut iov = libc::iovec {
                iov_base: data.as_ptr() as *mut libc::c_void,
                iov_len: data.len(),
            };
            let mut cmsg_buf = [0u8; 128];
            let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
            msg.msg_name = sock_addr.as_ptr() as *mut libc::c_void;
            msg.msg_namelen = sock_addr.len();
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;

            unsafe {
                match pktinfo {
                    PktInfo::V4(mut v4) if peer.is_ipv4() => {
                        v4.ipi_spec_dst = v4.ipi_addr;
                        let space = libc::CMSG_SPACE(std::mem::size_of::<libc::in_pktinfo>() as u32)
                            as usize;
                        msg.msg_control = cmsg_buf.as_mut_ptr().cast();
                        msg.msg_controllen = space;
                        let cmsg = libc::CMSG_FIRSTHDR(&msg);
                        (*cmsg).cmsg_level = libc::IPPROTO_IP;
                        (*cmsg).cmsg_type = libc::IP_PKTINFO;
                        (*cmsg).cmsg_len =
                            libc::CMSG_LEN(std::mem::size_of::<libc::in_pktinfo>() as u32) as usize;
                        std::ptr::write_unaligned(
                            libc::CMSG_DATA(cmsg) as *mut libc::in_pktinfo,
                            v4,
                        );
                    }
                    PktInfo::V6(v6) if peer.is_ipv6() => {
                        let space =
                            libc::CMSG_SPACE(std::mem::size_of::<libc::in6_pktinfo>() as u32)
                                as usize;
                        msg.msg_control = cmsg_buf.as_mut_ptr().cast();
                        msg.msg_controllen = space;
                        let cmsg = libc::CMSG_FIRSTHDR(&msg);
                        (*cmsg).cmsg_level = libc::IPPROTO_IPV6;
                        (*cmsg).cmsg_type = libc::IPV6_PKTINFO;
                        (*cmsg).cmsg_len =
                            libc::CMSG_LEN(std::mem::size_of::<libc::in6_pktinfo>() as u32)
                                as usize;
                        std::ptr::write_unaligned(
                            libc::CMSG_DATA(cmsg) as *mut libc::in6_pktinfo,
                            v6,
                        );
                    }
                    _ => {}
                }
            }

            let n = unsafe { libc::sendmsg(fd, &msg, 0) };
            if n < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(n as usize)
        })
        .await
}

#[cfg(target_os = "linux")]
fn sockaddr_to_std(
    storage: &libc::sockaddr_storage,
    len: libc::socklen_t,
) -> std::io::Result<SocketAddr> {
    match storage.ss_family as libc::c_int {
        libc::AF_INET if (len as usize) >= std::mem::size_of::<libc::sockaddr_in>() => {
            let sin = unsafe { &*(storage as *const libc::sockaddr_storage as *const libc::sockaddr_in) };
            let ip = std::net::Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
            let port = u16::from_be(sin.sin_port);
            Ok(SocketAddr::new(IpAddr::V4(ip), port))
        }
        libc::AF_INET6 if (len as usize) >= std::mem::size_of::<libc::sockaddr_in6>() => {
            let sin6 =
                unsafe { &*(storage as *const libc::sockaddr_storage as *const libc::sockaddr_in6) };
            let ip = std::net::Ipv6Addr::from(sin6.sin6_addr.s6_addr);
            let port = u16::from_be(sin6.sin6_port);
            Ok(SocketAddr::new(IpAddr::V6(ip), port))
        }
        _ => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "unsupported peer address family",
        )),
    }
}

async fn run_udp_loop(
    socket: Arc<UdpSocket>,
    local_addr: SocketAddr,
    use_pktinfo: bool,
    cfg: ListenerConfig,
    runtime: Arc<RuntimeManager>,
    inflight_sem: Arc<Semaphore>,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut buf = vec![0u8; 65_535];
    let listener_id: Arc<str> = Arc::from(cfg.id.as_str());
    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            recv = recv_udp_packet(&socket, &mut buf, use_pktinfo) => {
                let (len, peer, pktinfo) = match recv {
                    Ok(v) => v,
                    Err(e) => {
                        if is_fd_exhausted(&e) {
                            warn!(listener = %cfg.id, error = %e, "UDP recv fd limit hit; backing off");
                            tokio::time::sleep(Duration::from_millis(10)).await;
                        } else {
                            debug!(listener = %cfg.id, error = %e, "UDP recv error");
                        }
                        continue;
                    }
                };

                if peer.port() == 0 || len < 12 || len > rigel_proto::MAX_INCOMING_QUERY_BYTES {
                    continue;
                }
                let Some(hdr) = inspect_wire_header(&buf[..len]) else {
                    continue;
                };
                if hdr.qr {
                    continue;
                }
                let is_special_opcode = matches!(hdr.opcode, 4 | 5);
                if !is_special_opcode
                    && (hdr.tc || hdr.qdcount != 1 || hdr.ancount != 0 || hdr.nscount != 0)
                {
                    if let Some(reply) = build_minimal_header_response(&buf[..len], 1, false) {
                        let _ = send_udp_packet(&socket, &reply, peer, pktinfo).await;
                    }
                    continue;
                }

                let Ok(permit) = inflight_sem.clone().try_acquire_owned() else {
                    continue;
                };

                let packet = buf[..len].to_vec();
                let sock = socket.clone();
                let rt = runtime.current();
                let workflow = cfg.workflow.clone();
                let lid = listener_id.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let mut ingress = IngressMeta::simple(lid, peer, Protocol::Udp);
                    ingress.local_addr = local_addr;
                    if is_special_opcode {
                        if let Some(frames) = rt.engine.handle_special_wire(&packet, &ingress).await
                            && let Some(first) = frames.first()
                        {
                            let _ = send_udp_packet(&sock, first, peer, pktinfo).await;
                            return;
                        }
                        if let Some(reply) = build_minimal_header_response(&packet, 4, false) {
                            let _ = send_udp_packet(&sock, &reply, peer, pktinfo).await;
                        }
                        return;
                    }
                    let req = match decode_query(&packet) {
                        Ok(r) => r,
                        Err(_) => {
                            if let Some(reply) = build_minimal_header_response(&packet, 1, false) {
                                let _ = send_udp_packet(&sock, &reply, peer, pktinfo).await;
                            }
                            return;
                        }
                    };
                    match rt.handle_dns_reply(&workflow, ingress, req.clone(), true).await {
                        DnsReply::Wire { bytes, .. } => {
                            let _ = send_udp_packet(&sock, &bytes, peer, pktinfo).await;
                        }
                        DnsReply::Message(resp) => {
                            if let Ok(wire) = encode_udp_response(&req, &resp) {
                                let _ = send_udp_packet(&sock, &wire, peer, pktinfo).await;
                            }
                        }
                        DnsReply::Drop => {}
                    }
                });
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_tcp_loop(
    listener: TcpListener,
    local_addr: SocketAddr,
    tls: Option<Arc<ReloadableServerTls>>,
    cfg: ListenerConfig,
    runtime: Arc<RuntimeManager>,
    conn_limit: Arc<Semaphore>,
    per_ip: Arc<PerIpLimiter>,
    tls_sem: Arc<Semaphore>,
    tcp_idle: Duration,
    tcp_pipeline: usize,
    mut shutdown: watch::Receiver<bool>,
) {
    let listener_id: Arc<str> = Arc::from(cfg.id.as_str());
    let pad_encrypted = cfg.pad_encrypted.unwrap_or(true);
    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                let (stream, peer) = match accepted {
                    Ok(v) => v,
                    Err(e) => {
                        if is_fd_exhausted(&e) {
                            tokio::time::sleep(Duration::from_millis(10)).await;
                        } else if !is_transient_accept_err(&e) {
                            warn!(listener = %cfg.id, error = %e, "TCP accept error");
                        }
                        continue;
                    }
                };
                let Ok(permit) = conn_limit.clone().try_acquire_owned() else {
                    continue;
                };
                let Some(ip_guard) = per_ip.try_acquire(peer.ip()) else {
                    continue;
                };
                configure_tcp_stream(&stream);

                let tls = tls.clone();
                let tls_sem = tls_sem.clone();
                let rt = runtime.clone();
                let workflow = cfg.workflow.clone();
                let lid = listener_id.clone();
                let proto = cfg.protocol;
                tokio::spawn(async move {
                    let _permit = permit;
                    let _ip_guard = ip_guard;
                    if let Some(holder) = tls {
                        let Ok(Ok(hs_permit)) = tokio::time::timeout(
                            Duration::from_secs(5),
                            tls_sem.acquire_owned(),
                        )
                        .await
                        else {
                            return;
                        };
                        let acceptor = TlsAcceptor::from(holder.current());
                        let tls_stream = match tokio::time::timeout(
                            Duration::from_secs(10),
                            acceptor.accept(stream),
                        )
                        .await
                        {
                            Ok(Ok(s)) => s,
                            _ => return,
                        };
                        drop(hs_permit);
                        let sni = tls_stream.get_ref().1.server_name().map(Arc::<str>::from);
                        handle_dns_stream(
                            tls_stream,
                            local_addr,
                            peer,
                            lid,
                            workflow,
                            proto,
                            sni,
                            pad_encrypted,
                            tcp_idle,
                            tcp_pipeline,
                            rt,
                        )
                        .await;
                    } else {
                        handle_dns_stream(
                            stream,
                            local_addr,
                            peer,
                            lid,
                            workflow,
                            proto,
                            None,
                            false,
                            tcp_idle,
                            tcp_pipeline,
                            rt,
                        )
                        .await;
                    }
                });
            }
        }
    }
}

fn configure_tcp_stream(stream: &tokio::net::TcpStream) {
    let _ = stream.set_nodelay(true);
    let sock_ref = socket2::SockRef::from(stream);
    let ka = TcpKeepalive::new()
        .with_time(Duration::from_secs(30))
        .with_interval(Duration::from_secs(10));
    let _ = sock_ref.set_tcp_keepalive(&ka);
}

fn is_tcp_special_wire(payload: &[u8]) -> bool {
    if payload.len() < 12 || (payload[2] & 0x80) != 0 {
        return false;
    }
    let opcode = (payload[2] >> 3) & 0x0F;
    if matches!(opcode, 4 | 5) {
        return true;
    }
    if opcode == 0 && u16::from_be_bytes([payload[4], payload[5]]) >= 1 {
        if let Some(next) = skip_wire_name(payload, 12)
            && next + 2 <= payload.len()
        {
            let qtype = u16::from_be_bytes([payload[next], payload[next + 1]]);
            return qtype == 251 || qtype == 252;
        }
    }
    false
}

#[allow(clippy::too_many_arguments)]
async fn handle_dns_stream<S>(
    stream: S,
    local_addr: SocketAddr,
    peer: SocketAddr,
    listener_id: Arc<str>,
    workflow: String,
    protocol: Protocol,
    server_name: Option<Arc<str>>,
    pad_encrypted: bool,
    base_idle: Duration,
    pipeline_cap: usize,
    runtime: Arc<RuntimeManager>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut reader, mut writer) = tokio::io::split(stream);
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(pipeline_cap);
    let inflight = Arc::new(Semaphore::new(pipeline_cap));
    let deadline = Instant::now() + TCP_MAX_CONN_LIFETIME;

    let writer_task = tokio::spawn(async move {
        while let Some(wire) = rx.recv().await {
            if wire.len() > u16::MAX as usize {
                break;
            }
            let out_len = (wire.len() as u16).to_be_bytes();
            let write_fut = async {
                writer.write_all(&out_len).await?;
                writer.write_all(&wire).await?;
                writer.flush().await
            };
            if tokio::time::timeout(TCP_WRITE_TIMEOUT, write_fut)
                .await
                .is_err_and(|_| true)
            {
                break;
            }
        }
        let _ = tokio::time::timeout(Duration::from_secs(2), writer.shutdown()).await;
    });

    let mut idle_timeout = base_idle;
    let mut len_buf = [0u8; 2];

    for _ in 0..MAX_TCP_QUERIES_PER_CONN {
        let remaining_life = deadline.saturating_duration_since(Instant::now());
        if remaining_life.is_zero() {
            break;
        }
        let read_wait = idle_timeout.min(remaining_life);
        match tokio::time::timeout(read_wait, reader.read_exact(&mut len_buf)).await {
            Ok(Ok(_)) => {}
            _ => break,
        }
        let msg_len = u16::from_be_bytes(len_buf) as usize;
        if msg_len < 12 || msg_len > rigel_proto::MAX_INCOMING_QUERY_BYTES {
            break;
        }
        let mut payload = vec![0u8; msg_len];
        match tokio::time::timeout(base_idle, reader.read_exact(&mut payload)).await {
            Ok(Ok(_)) => {}
            _ => break,
        }
        if is_tcp_special_wire(&payload) {
            let Ok(permit) = inflight.clone().acquire_owned().await else {
                break;
            };
            let tx = tx.clone();
            let rt = runtime.current();
            let lid = listener_id.clone();
            let sni = server_name.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let mut ingress = IngressMeta::simple(lid, peer, protocol);
                ingress.local_addr = local_addr;
                ingress.server_name = sni;
                if let Some(frames) = rt.engine.handle_special_wire(&payload, &ingress).await {
                    for frame in frames {
                        if tx.send(frame).await.is_err() {
                            break;
                        }
                    }
                }
            });
            continue;
        }
        let Ok(req) = decode_query(&payload) else {
            if let Some(hdr) = inspect_wire_header(&payload)
                && !hdr.qr
                && let Some(err_wire) = build_minimal_header_response(&payload, 1, false)
            {
                let _ = tx.send(err_wire.to_vec()).await;
            }
            break;
        };

        if let Some(edns) = req.extensions() {
            for (code, opt) in edns.options().as_ref() {
                if u16::from(*code) == 11
                    && let rigel_proto::EdnsOption::Unknown(_, raw) = opt
                    && raw.len() == 2
                {
                    let deciseconds = u16::from_be_bytes([raw[0], raw[1]]) as u64;
                    let requested = Duration::from_millis(deciseconds.saturating_mul(100));
                    idle_timeout = requested.clamp(Duration::from_secs(2), base_idle);
                }
            }
        }

        let Ok(permit) = inflight.clone().acquire_owned().await else {
            break;
        };
        let tx = tx.clone();
        let rt = runtime.current();
        let workflow = workflow.clone();
        let lid = listener_id.clone();
        let sni = server_name.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let mut ingress = IngressMeta::simple(lid, peer, protocol);
            ingress.local_addr = local_addr;
            ingress.server_name = sni;
            let mut resp = rt.handle_dns(&workflow, ingress, req).await;
            if let Ok(wire) = encode_maybe_padded(&mut resp, pad_encrypted && protocol.is_encrypted())
            {
                let _ = tx.send(wire).await;
            }
        });
    }

    drop(tx);
    let _ = tokio::time::timeout(Duration::from_secs(5), writer_task).await;
}

#[derive(Clone)]
struct DohState {
    runtime: Arc<RuntimeManager>,
    listener_id: Arc<str>,
    local_addr: SocketAddr,
    url_path: Arc<str>,
    workflow: String,
    trusted_proxies: Arc<IpPrefixTable>,
    pad_encrypted: bool,
}

#[allow(clippy::too_many_arguments)]
async fn run_doh_loop(
    listener: TcpListener,
    local_addr: SocketAddr,
    tls: Option<Arc<ReloadableServerTls>>,
    trusted_proxies: Arc<IpPrefixTable>,
    cfg: ListenerConfig,
    runtime: Arc<RuntimeManager>,
    conn_limit: Arc<Semaphore>,
    per_ip: Arc<PerIpLimiter>,
    tls_sem: Arc<Semaphore>,
    mut shutdown: watch::Receiver<bool>,
) {
    let path = cfg
        .url_path
        .as_deref()
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .unwrap_or("/dns-query")
        .to_string();
    let pad_encrypted = tls.is_some() && cfg.pad_encrypted.unwrap_or(true);
    let state = DohState {
        runtime,
        listener_id: Arc::from(cfg.id.as_str()),
        local_addr,
        url_path: Arc::from(path.as_str()),
        workflow: cfg.workflow,
        trusted_proxies,
        pad_encrypted,
    };
    let router = Router::new()
        .route(&path, get(doh_get).post(doh_post))
        .layer(DefaultBodyLimit::max(8192))
        .with_state(state);

    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                let (stream, peer) = match accepted {
                    Ok(v) => v,
                    Err(e) => {
                        if is_fd_exhausted(&e) {
                            tokio::time::sleep(Duration::from_millis(10)).await;
                        } else if !is_transient_accept_err(&e) {
                            warn!(listener = %cfg.id, error = %e, "DoH accept error");
                        }
                        continue;
                    }
                };
                let Ok(permit) = conn_limit.clone().try_acquire_owned() else {
                    continue;
                };
                let Some(ip_guard) = per_ip.try_acquire(peer.ip()) else {
                    continue;
                };
                configure_tcp_stream(&stream);

                let tls = tls.clone();
                let tls_sem = tls_sem.clone();
                let router = router.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let _ip_guard = ip_guard;

                    let mut builder = hyper_auto::Builder::new(TokioExecutor::new());
                    builder
                        .http1()
                        .timer(TokioTimer::new())
                        .header_read_timeout(Duration::from_secs(10))
                        .keep_alive(true);
                    builder
                        .http2()
                        .timer(TokioTimer::new())
                        .max_concurrent_streams(64)
                        .keep_alive_interval(Some(Duration::from_secs(20)))
                        .keep_alive_timeout(Duration::from_secs(10));

                    let service = hyper::service::service_fn(
                        move |mut req: hyper::Request<hyper::body::Incoming>| {
                            let router = router.clone();
                            req.extensions_mut().insert(ConnectInfo(peer));
                            let req = req.map(axum::body::Body::new);
                            async move { tower::ServiceExt::oneshot(router, req).await }
                        },
                    );

                    if let Some(holder) = tls {
                        let Ok(Ok(hs_permit)) = tokio::time::timeout(
                            Duration::from_secs(5),
                            tls_sem.acquire_owned(),
                        )
                        .await
                        else {
                            return;
                        };
                        let acceptor = TlsAcceptor::from(holder.current());
                        let tls_stream = match tokio::time::timeout(
                            Duration::from_secs(10),
                            acceptor.accept(stream),
                        )
                        .await
                        {
                            Ok(Ok(s)) => s,
                            _ => return,
                        };
                        drop(hs_permit);
                        let io = TokioIo::new(tls_stream);
                        let _ = tokio::time::timeout(
                            TCP_MAX_CONN_LIFETIME,
                            builder.serve_connection(io, service),
                        )
                        .await;
                    } else {
                        let io = TokioIo::new(stream);
                        let _ = tokio::time::timeout(
                            TCP_MAX_CONN_LIFETIME,
                            builder.serve_connection(io, service),
                        )
                        .await;
                    }
                });
            }
        }
    }
}

fn accept_allows_dns_message(headers: &HeaderMap) -> bool {
    let vals: Vec<&str> = headers
        .get_all(header::ACCEPT)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect();
    if vals.is_empty() {
        return true;
    }
    for raw in vals {
        for part in raw.split(',') {
            let mime = part
                .split(';')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            if mime == "application/dns-message" || mime == "application/*" || mime == "*/*" {
                return true;
            }
        }
    }
    false
}

fn content_type_is_dns_message(headers: &HeaderMap) -> bool {
    let Some(raw) = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
    else {
        return false;
    };
    raw.split(';')
        .next()
        .unwrap_or("")
        .trim()
        .eq_ignore_ascii_case("application/dns-message")
}

async fn doh_get(
    State(state): State<DohState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    AxumQuery(params): AxumQuery<HashMap<String, String>>,
    body: Bytes,
) -> Response {
    if !body.is_empty() {
        return (StatusCode::BAD_REQUEST, "GET request must not include a body").into_response();
    }
    if !accept_allows_dns_message(&headers) {
        return (
            StatusCode::NOT_ACCEPTABLE,
            "Accept header must allow application/dns-message",
        )
            .into_response();
    }
    let Some(b64) = params.get("dns") else {
        return (StatusCode::BAD_REQUEST, "missing dns parameter").into_response();
    };
    if b64.is_empty() || b64.len() > 6144 {
        return (StatusCode::BAD_REQUEST, "dns parameter length out of bounds").into_response();
    }
    let Ok(wire) = URL_SAFE_NO_PAD.decode(b64.as_bytes()) else {
        return (StatusCode::BAD_REQUEST, "invalid base64url dns parameter").into_response();
    };
    doh_dispatch(state, peer, headers, &wire).await
}

async fn doh_post(
    State(state): State<DohState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !content_type_is_dns_message(&headers) {
        return (
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "Content-Type must be application/dns-message",
        )
            .into_response();
    }
    if !accept_allows_dns_message(&headers) {
        return (
            StatusCode::NOT_ACCEPTABLE,
            "Accept header must allow application/dns-message",
        )
            .into_response();
    }
    if body.len() < 12 || body.len() > rigel_proto::MAX_INCOMING_QUERY_BYTES {
        return (StatusCode::BAD_REQUEST, "invalid DNS body length").into_response();
    }
    doh_dispatch(state, peer, headers, &body).await
}

fn resolve_xff_client(
    peer: SocketAddr,
    headers: &HeaderMap,
    trusted_proxies: &IpPrefixTable,
) -> SocketAddr {
    if trusted_proxies.is_empty() || !trusted_proxies.contains(peer.ip()) {
        return peer;
    }
    let mut chain = Vec::new();
    for val in headers.get_all("x-forwarded-for") {
        if let Ok(s) = val.to_str() {
            for token in s.split(',') {
                if let Ok(ip) = token.trim().parse::<IpAddr>() {
                    chain.push(canonicalize_ip(ip));
                }
            }
        }
    }
    for ip in chain.into_iter().rev() {
        if !trusted_proxies.contains(ip) {
            return SocketAddr::new(ip, peer.port());
        }
    }
    peer
}

async fn doh_dispatch(
    state: DohState,
    peer: SocketAddr,
    headers: HeaderMap,
    wire: &[u8],
) -> Response {
    let Ok(req) = decode_query(wire) else {
        return (StatusCode::BAD_REQUEST, "malformed DNS query").into_response();
    };
    let mut header_map = HashMap::new();
    for (k, v) in &headers {
        if let Ok(val) = v.to_str() {
            let key = k.as_str().to_ascii_lowercase();
            header_map
                .entry(key)
                .and_modify(|existing: &mut String| {
                    existing.push_str(", ");
                    existing.push_str(val);
                })
                .or_insert_with(|| val.to_string());
        }
    }
    let client_peer = resolve_xff_client(peer, &headers, &state.trusted_proxies);

    let mut ingress = IngressMeta::simple(state.listener_id, client_peer, Protocol::Doh);
    ingress.local_addr = state.local_addr;
    ingress.server_name = header_map.get("host").map(|s| Arc::from(s.as_str()));
    ingress.url_path = Some(state.url_path);
    ingress.doh_headers = Arc::new(header_map);

    let mut resp: Message = state
        .runtime
        .current()
        .handle_dns(&state.workflow, ingress, req)
        .await;
    let cache_ctrl = if resp.response_code() == ResponseCode::NoError {
        let max_age = min_record_ttl(&resp).unwrap_or(0).min(86400);
        format!("max-age={max_age}")
    } else {
        "no-store".to_string()
    };
    match encode_maybe_padded(&mut resp, state.pad_encrypted) {
        Ok(bytes) => (
            StatusCode::OK,
            [
                (header::CONTENT_TYPE, "application/dns-message".to_string()),
                (header::CACHE_CONTROL, cache_ctrl),
            ],
            bytes,
        )
            .into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

async fn run_doh3_loop(
    endpoint: quinn::Endpoint,
    local_addr: SocketAddr,
    cfg: ListenerConfig,
    runtime: Arc<RuntimeManager>,
    conn_limit: Arc<Semaphore>,
    per_ip: Arc<PerIpLimiter>,
    mut shutdown: watch::Receiver<bool>,
) {
    let listener_id: Arc<str> = Arc::from(cfg.id.as_str());
    let expected_path = cfg
        .url_path
        .as_deref()
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .unwrap_or("/dns-query")
        .to_string();
    let pad_encrypted = cfg.pad_encrypted.unwrap_or(true);

    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    endpoint.close(0u32.into(), b"shutdown");
                    break;
                }
            }
            incoming = endpoint.accept() => {
                let Some(incoming) = incoming else { break };
                let Ok(permit) = conn_limit.clone().try_acquire_owned() else {
                    incoming.refuse();
                    continue;
                };
                let peer_ip = incoming.remote_address().ip();
                let Some(ip_guard) = per_ip.try_acquire(peer_ip) else {
                    incoming.refuse();
                    continue;
                };
                let rt = runtime.clone();
                let workflow = cfg.workflow.clone();
                let lid = listener_id.clone();
                let expected_path = expected_path.clone();

                tokio::spawn(async move {
                    let _permit = permit;
                    let _ip_guard = ip_guard;
                    let Ok(Ok(conn)) =
                        tokio::time::timeout(Duration::from_secs(10), incoming).await
                    else {
                        return;
                    };
                    let peer = conn.remote_address();
                    let sni: Option<Arc<str>> = conn
                        .handshake_data()
                        .and_then(|d| d.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
                        .and_then(|h| h.server_name)
                        .map(Arc::<str>::from);

                    let Ok(mut h3_conn) =
                        h3::server::Connection::new(h3_quinn::Connection::new(conn)).await
                    else {
                        return;
                    };

                    while let Ok(Some(resolver)) = h3_conn.accept().await {
                        let rt = rt.clone();
                        let workflow = workflow.clone();
                        let lid = lid.clone();
                        let sni = sni.clone();
                        let expected_path = expected_path.clone();
                        tokio::spawn(async move {
                            let Ok((req, mut stream)) = resolver.resolve_request().await else {
                                return;
                            };
                            let path = req.uri().path();
                            if path != expected_path {
                                let _ = send_h3_status(&mut stream, StatusCode::NOT_FOUND).await;
                                return;
                            }
                            let wire = match *req.method() {
                                http::Method::POST => {
                                    if !content_type_is_dns_message(req.headers()) {
                                        let _ = send_h3_status(&mut stream, StatusCode::UNSUPPORTED_MEDIA_TYPE).await;
                                        return;
                                    }
                                    let mut buf = Vec::with_capacity(512);
                                    while let Ok(Some(chunk)) = stream.recv_data().await {
                                        let slice = chunk.chunk();
                                        if buf.len() + slice.len() > rigel_proto::MAX_INCOMING_QUERY_BYTES {
                                            let _ = send_h3_status(&mut stream, StatusCode::PAYLOAD_TOO_LARGE).await;
                                            return;
                                        }
                                        buf.extend_from_slice(slice);
                                    }
                                    buf
                                }
                                http::Method::GET => {
                                    let Some(q) = req.uri().query() else {
                                        let _ = send_h3_status(&mut stream, StatusCode::BAD_REQUEST).await;
                                        return;
                                    };
                                    let dns_val = q.split('&').find_map(|pair| pair.strip_prefix("dns="));
                                    let Some(b64) = dns_val else {
                                        let _ = send_h3_status(&mut stream, StatusCode::BAD_REQUEST).await;
                                        return;
                                    };
                                    let Ok(decoded) = URL_SAFE_NO_PAD.decode(b64.as_bytes()) else {
                                        let _ = send_h3_status(&mut stream, StatusCode::BAD_REQUEST).await;
                                        return;
                                    };
                                    decoded
                                }
                                _ => {
                                    let _ = send_h3_status(&mut stream, StatusCode::METHOD_NOT_ALLOWED).await;
                                    return;
                                }
                            };

                            let Ok(dns_req) = decode_query(&wire) else {
                                let _ = send_h3_status(&mut stream, StatusCode::BAD_REQUEST).await;
                                return;
                            };
                            let mut ingress = IngressMeta::simple(lid, peer, Protocol::Doh3);
                            ingress.local_addr = local_addr;
                            ingress.server_name = sni;
                            ingress.url_path = Some(Arc::from(path));

                            let mut resp = rt.current().handle_dns(&workflow, ingress, dns_req).await;
                            let cache_ctrl = if resp.response_code() == ResponseCode::NoError {
                                let max_age = min_record_ttl(&resp).unwrap_or(0).min(86400);
                                format!("max-age={max_age}")
                            } else {
                                "no-store".to_string()
                            };
                            if let Ok(bytes) = encode_maybe_padded(&mut resp, pad_encrypted)
                                && let Ok(http_resp) = http::Response::builder()
                                    .status(StatusCode::OK)
                                    .header(header::CONTENT_TYPE, "application/dns-message")
                                    .header(header::CACHE_CONTROL, cache_ctrl)
                                    .body(())
                                && stream.send_response(http_resp).await.is_ok()
                            {
                                let _ = stream.send_data(Bytes::from(bytes)).await;
                                let _ = stream.finish().await;
                            }
                        });
                    }
                });
            }
        }
    }
}

async fn send_h3_status(
    stream: &mut h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
    status: StatusCode,
) -> std::result::Result<(), ()> {
    let resp = http::Response::builder()
        .status(status)
        .body(())
        .map_err(|_| ())?;
    stream.send_response(resp).await.map_err(|_| ())?;
    let _ = stream.finish().await;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn run_doq_loop(
    endpoint: quinn::Endpoint,
    local_addr: SocketAddr,
    cfg: ListenerConfig,
    runtime: Arc<RuntimeManager>,
    conn_limit: Arc<Semaphore>,
    per_ip: Arc<PerIpLimiter>,
    idle_timeout: Duration,
    mut shutdown: watch::Receiver<bool>,
) {
    let listener_id: Arc<str> = Arc::from(cfg.id.as_str());
    let pad_encrypted = cfg.pad_encrypted.unwrap_or(true);
    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    endpoint.close(0u32.into(), b"shutdown");
                    break;
                }
            }
            incoming = endpoint.accept() => {
                let Some(incoming) = incoming else { break };
                let Ok(permit) = conn_limit.clone().try_acquire_owned() else {
                    incoming.refuse();
                    continue;
                };
                let peer_ip = incoming.remote_address().ip();
                let Some(ip_guard) = per_ip.try_acquire(peer_ip) else {
                    incoming.refuse();
                    continue;
                };
                let rt = runtime.clone();
                let workflow = cfg.workflow.clone();
                let lid = listener_id.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let _ip_guard = ip_guard;
                    let Ok(Ok(conn)) =
                        tokio::time::timeout(Duration::from_secs(10), incoming).await
                    else {
                        return;
                    };
                    let peer = conn.remote_address();
                    let sni: Option<Arc<str>> = conn
                        .handshake_data()
                        .and_then(|d| d.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
                        .and_then(|h| h.server_name)
                        .map(Arc::<str>::from);

                    while let Ok(Ok((mut send, mut recv))) =
                        tokio::time::timeout(idle_timeout, conn.accept_bi()).await
                    {
                        let rt = rt.clone();
                        let workflow = workflow.clone();
                        let lid = lid.clone();
                        let sni = sni.clone();
                        let conn_clone = conn.clone();
                        tokio::spawn(async move {
                            let mut len_buf = [0u8; 2];
                            match tokio::time::timeout(
                                Duration::from_secs(10),
                                recv.read_exact(&mut len_buf),
                            )
                            .await
                            {
                                Ok(Ok(())) => {}
                                _ => return,
                            }
                            let len = u16::from_be_bytes(len_buf) as usize;
                            if len < 12 || len > rigel_proto::MAX_INCOMING_QUERY_BYTES {
                                let _ = send.reset(DOQ_PROTOCOL_ERROR.into());
                                return;
                            }
                            let mut payload = vec![0u8; len];
                            match tokio::time::timeout(
                                Duration::from_secs(10),
                                recv.read_exact(&mut payload),
                            )
                            .await
                            {
                                Ok(Ok(())) => {}
                                _ => return,
                            }
                            let mut extra = [0u8; 1];
                            if let Ok(Ok(Some(_))) =
                                tokio::time::timeout(Duration::from_millis(200), recv.read(&mut extra)).await
                            {
                                let _ = send.reset(DOQ_PROTOCOL_ERROR.into());
                                conn_clone.close(DOQ_PROTOCOL_ERROR.into(), b"trailing bytes");
                                return;
                            }

                            let Ok(req) = decode_query(&payload) else {
                                let _ = send.reset(DOQ_PROTOCOL_ERROR.into());
                                return;
                            };
                            if req.id() != 0 {
                                let _ = send.reset(DOQ_PROTOCOL_ERROR.into());
                                conn_clone.close(DOQ_PROTOCOL_ERROR.into(), b"nonzero message id");
                                return;
                            }

                            let mut ingress = IngressMeta::simple(lid, peer, Protocol::Doq);
                            ingress.local_addr = local_addr;
                            ingress.server_name = sni;
                            let mut resp = rt.current().handle_dns(&workflow, ingress, req).await;
                            if let Ok(wire) = encode_maybe_padded(&mut resp, pad_encrypted)
                                && wire.len() <= u16::MAX as usize
                            {
                                let _ = tokio::time::timeout(Duration::from_secs(10), async {
                                    let _ = send.write_all(&(wire.len() as u16).to_be_bytes()).await;
                                    let _ = send.write_all(&wire).await;
                                    let _ = send.finish();
                                })
                                .await;
                            }
                        });
                    }
                });
            }
        }
    }
}

fn encode_maybe_padded(
    resp: &mut Message,
    pad: bool,
) -> std::result::Result<Vec<u8>, rigel_proto::ProtoError> {
    let wire = encode_message(resp)?;
    if pad {
        apply_edns_padding_468(resp, wire.len());
        return encode_message(resp);
    }
    Ok(wire)
}

fn is_fd_exhausted(err: &std::io::Error) -> bool {
    #[cfg(unix)]
    {
        matches!(err.raw_os_error(), Some(libc::EMFILE | libc::ENFILE))
    }
    #[cfg(not(unix))]
    {
        let _ = err;
        false
    }
}

fn is_transient_accept_err(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::Interrupted
    )
}
