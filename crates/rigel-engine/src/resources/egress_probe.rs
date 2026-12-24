//! Global dual-stack Egress Probe resource (`egress_probes`):
//! - Probes each ISP WAN exit independently (IPv4 & IPv6) via `http(s)://` or `dns://host:port/qname`
//! - Honors `dscp` (`IP_TOS` / `IPV6_TCLASS`), `so_mark`, `bind_interface`, `bind_ip`, and `bind_ip_v6`
//! - Public-IP anti-pollution guard + multi-URL fallback + failure retention
//! - Shared across any `Query` (multi-probe fan-out + merge) or `Transform(ecs.mode="probe")` workflow node

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rigel_core::{EgressProbeConfig, ReloadStash, Result, RigelError};
use rigel_proto::{
    ClientSubnet, IpClass, Message, Query, RecordType, classify_ip, decode_message, encode_message,
    extract_answer_ips, mask_ip, parse_fqdn,
};
use serde::{Deserialize, Serialize};
use socket2::{Domain, Protocol as SockProto, Socket, Type};
use tokio::sync::Notify;
use tracing::{debug, info};

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EgressProbeStatus {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub dscp: Option<u8>,
    pub so_mark: Option<u32>,
    pub bind_interface: Option<String>,
    pub active_v4: Option<String>,
    pub active_v4_prefix: Option<u8>,
    pub active_v6: Option<String>,
    pub active_v6_prefix: Option<u8>,
    pub source: String,
    pub updated_at_unix: u64,
    pub revision: u64,
    pub last_error_v4: Option<String>,
    pub last_error_v6: Option<String>,
}

#[derive(Debug, Clone)]
struct LiveProbeState {
    v4: Option<ClientSubnet>,
    v6: Option<ClientSubnet>,
    status: EgressProbeStatus,
}

#[derive(Debug)]
pub struct EgressProbeResource {
    pub id: String,
    pub spec: EgressProbeConfig,
    bootstrap_dns: Vec<String>,
    fallback_v4: Option<ClientSubnet>,
    fallback_v6: Option<ClientSubnet>,
    live: RwLock<LiveProbeState>,
    running: Arc<AtomicBool>,
    stop_notify: Arc<Notify>,
}

fn parse_cidr_or_ip(raw: &str, default_prefix: u8, want_v6: bool) -> Result<ClientSubnet> {
    let s = raw.trim();
    let (ip_s, p_opt) = match s.split_once('/') {
        Some((a, b)) => {
            let p: u8 = b
                .parse()
                .map_err(|_| RigelError::Config(format!("invalid prefix '{b}' in '{raw}'")))?;
            (a, Some(p))
        }
        None => (s, None),
    };
    let ip: IpAddr = ip_s
        .parse()
        .map_err(|_| RigelError::Config(format!("invalid IP '{ip_s}' in '{raw}'")))?;
    if ip.is_ipv6() != want_v6 {
        return Err(RigelError::Config(format!(
            "IP '{raw}' does not match expected family ({})",
            if want_v6 { "IPv6" } else { "IPv4" }
        )));
    }
    let max_p = if want_v6 { 128 } else { 32 };
    let prefix = p_opt.unwrap_or(default_prefix).min(max_p);
    Ok(ClientSubnet::new(mask_ip(ip, prefix), prefix, 0))
}

impl EgressProbeResource {
    pub fn build(
        cfg: &EgressProbeConfig,
        bootstrap_dns: &[String],
        stash: &ReloadStash,
    ) -> Result<Self> {
        if let Some(d) = cfg.dscp
            && d > 63
        {
            return Err(RigelError::Config(format!(
                "egress_probe '{}': dscp must be 0..=63, got {d}",
                cfg.id
            )));
        }
        let fallback_v4 = match cfg
            .fallback_v4
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(s) => Some(parse_cidr_or_ip(s, cfg.v4_prefix, false)?),
            None => None,
        };
        let fallback_v6 = match cfg
            .fallback_v6
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(s) => Some(parse_cidr_or_ip(s, cfg.v6_prefix, true)?),
            None => None,
        };

        let mut init_v4 = fallback_v4;
        let mut init_v6 = fallback_v6;
        let mut source = if fallback_v4.is_some() || fallback_v6.is_some() {
            "fallback".to_string()
        } else {
            "none".to_string()
        };
        let mut updated_at_unix = 0u64;
        let mut revision = 0u64;

        if let Some(val) = stash.egress_probes.get(&cfg.id)
            && let Ok(prev) = serde_json::from_value::<EgressProbeStatus>(val.clone())
        {
            if let Some(ref v4s) = prev.active_v4
                && let Ok(ip) = v4s.parse::<IpAddr>()
                && ip.is_ipv4()
            {
                let p = prev.active_v4_prefix.unwrap_or(cfg.v4_prefix).min(32);
                init_v4 = Some(ClientSubnet::new(mask_ip(ip, p), p, 0));
            }
            if let Some(ref v6s) = prev.active_v6
                && let Ok(ip) = v6s.parse::<IpAddr>()
                && ip.is_ipv6()
            {
                let p = prev.active_v6_prefix.unwrap_or(cfg.v6_prefix).min(128);
                init_v6 = Some(ClientSubnet::new(mask_ip(ip, p), p, 0));
            }
            source = prev.source;
            updated_at_unix = prev.updated_at_unix;
            revision = prev.revision;
        }

        let status = EgressProbeStatus {
            id: cfg.id.clone(),
            name: if cfg.name.is_empty() {
                cfg.id.clone()
            } else {
                cfg.name.clone()
            },
            enabled: cfg.enabled,
            dscp: cfg.dscp,
            so_mark: cfg.so_mark,
            bind_interface: cfg.bind_interface.clone(),
            active_v4: init_v4.map(|c| c.addr().to_string()),
            active_v4_prefix: init_v4.map(|c| c.source_prefix()),
            active_v6: init_v6.map(|c| c.addr().to_string()),
            active_v6_prefix: init_v6.map(|c| c.source_prefix()),
            source,
            updated_at_unix,
            revision,
            last_error_v4: None,
            last_error_v6: None,
        };

        Ok(Self {
            id: cfg.id.clone(),
            spec: cfg.clone(),
            bootstrap_dns: bootstrap_dns.to_vec(),
            fallback_v4,
            fallback_v6,
            live: RwLock::new(LiveProbeState {
                v4: init_v4,
                v6: init_v6,
                status,
            }),
            running: Arc::new(AtomicBool::new(false)),
            stop_notify: Arc::new(Notify::new()),
        })
    }

    pub fn current_ecs_for(&self, qtype: Option<RecordType>) -> Option<ClientSubnet> {
        if !self.spec.enabled {
            return None;
        }
        let (v4, v6) = self
            .live
            .read()
            .ok()
            .map(|g| (g.v4.or(self.fallback_v4), g.v6.or(self.fallback_v6)))
            .unwrap_or((self.fallback_v4, self.fallback_v6));
        match qtype {
            Some(RecordType::AAAA) => v6.or(v4),
            Some(RecordType::A) => v4.or(v6),
            _ => v4.or(v6),
        }
    }

    pub fn status(&self) -> EgressProbeStatus {
        self.live
            .read()
            .map(|g| g.status.clone())
            .unwrap_or_else(|_| EgressProbeStatus {
                id: self.id.clone(),
                name: self.spec.name.clone(),
                enabled: self.spec.enabled,
                dscp: self.spec.dscp,
                so_mark: self.spec.so_mark,
                bind_interface: self.spec.bind_interface.clone(),
                active_v4: None,
                active_v4_prefix: None,
                active_v6: None,
                active_v6_prefix: None,
                source: "none".into(),
                updated_at_unix: 0,
                revision: 0,
                last_error_v4: None,
                last_error_v6: None,
            })
    }

    pub fn status_json(&self) -> serde_json::Value {
        serde_json::to_value(self.status()).unwrap_or(serde_json::Value::Null)
    }

    pub fn export_stash(&self) -> serde_json::Value {
        self.status_json()
    }

    pub fn set_override(&self, ipv4: Option<&str>, ipv6: Option<&str>) -> Result<EgressProbeStatus> {
        let new_v4 = match ipv4.map(str::trim).filter(|s| !s.is_empty()) {
            Some(s) => Some(parse_cidr_or_ip(s, self.spec.v4_prefix, false)?),
            None => None,
        };
        let new_v6 = match ipv6.map(str::trim).filter(|s| !s.is_empty()) {
            Some(s) => Some(parse_cidr_or_ip(s, self.spec.v6_prefix, true)?),
            None => None,
        };
        if new_v4.is_none() && new_v6.is_none() {
            return Err(RigelError::Config("provide ipv4 and/or ipv6".into()));
        }
        let mut g = self.live.write().unwrap_or_else(|e| e.into_inner());
        if let Some(c) = new_v4 {
            g.v4 = Some(c);
            g.status.active_v4 = Some(c.addr().to_string());
            g.status.active_v4_prefix = Some(c.source_prefix());
            g.status.last_error_v4 = None;
        }
        if let Some(c) = new_v6 {
            g.v6 = Some(c);
            g.status.active_v6 = Some(c.addr().to_string());
            g.status.active_v6_prefix = Some(c.source_prefix());
            g.status.last_error_v6 = None;
        }
        g.status.source = "override".into();
        g.status.updated_at_unix = unix_now();
        g.status.revision = g.status.revision.saturating_add(1);
        Ok(g.status.clone())
    }

    pub async fn trigger_refresh(&self) -> EgressProbeStatus {
        self.probe_once().await;
        self.status()
    }

    pub fn start_background(self: &Arc<Self>) {
        if !self.spec.enabled {
            return;
        }
        let has_probes = self.spec.probe_urls_v4.iter().any(|s| !s.trim().is_empty())
            || self.spec.probe_urls_v6.iter().any(|s| !s.trim().is_empty());
        if !has_probes || self.running.swap(true, Ordering::AcqRel) {
            return;
        }
        let me = self.clone();
        let interval = Duration::from_secs(self.spec.refresh_secs.clamp(30, 86_400));
        tokio::spawn(async move {
            me.probe_once().await;
            while me.running.load(Ordering::Acquire) {
                tokio::select! {
                    _ = me.stop_notify.notified() => break,
                    _ = tokio::time::sleep(interval) => {}
                }
                if !me.running.load(Ordering::Acquire) {
                    break;
                }
                me.probe_once().await;
            }
        });
    }

    pub fn stop_background(&self) {
        self.running.store(false, Ordering::Release);
        self.stop_notify.notify_waiters();
    }

    async fn probe_once(&self) {
        let v4_urls: Vec<String> = self
            .spec
            .probe_urls_v4
            .iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        let v6_urls: Vec<String> = self
            .spec
            .probe_urls_v6
            .iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();

        let (v4_res, v6_res) = tokio::join!(
            self.probe_family(&v4_urls, false),
            self.probe_family(&v6_urls, true),
        );

        let mut g = self.live.write().unwrap_or_else(|e| e.into_inner());
        let mut any_ok = false;

        if !v4_urls.is_empty() {
            match v4_res {
                Ok(ip) => {
                    let p = self.spec.v4_prefix.min(32);
                    let cs = ClientSubnet::new(mask_ip(ip, p), p, 0);
                    g.v4 = Some(cs);
                    g.status.active_v4 = Some(cs.addr().to_string());
                    g.status.active_v4_prefix = Some(p);
                    g.status.last_error_v4 = None;
                    any_ok = true;
                }
                Err(e) => {
                    g.status.last_error_v4 = Some(e);
                }
            }
        }

        if !v6_urls.is_empty() {
            match v6_res {
                Ok(ip) => {
                    let p = self.spec.v6_prefix.min(128);
                    let cs = ClientSubnet::new(mask_ip(ip, p), p, 0);
                    g.v6 = Some(cs);
                    g.status.active_v6 = Some(cs.addr().to_string());
                    g.status.active_v6_prefix = Some(p);
                    g.status.last_error_v6 = None;
                    any_ok = true;
                }
                Err(e) => {
                    g.status.last_error_v6 = Some(e);
                }
            }
        }

        if any_ok {
            g.status.source = "probe".into();
            g.status.updated_at_unix = unix_now();
            g.status.revision = g.status.revision.saturating_add(1);
            info!(
                probe = %self.id,
                v4 = ?g.status.active_v4,
                v6 = ?g.status.active_v6,
                dscp = ?self.spec.dscp,
                "egress probe updated dual-stack prefixes"
            );
        } else {
            debug!(
                probe = %self.id,
                err_v4 = ?g.status.last_error_v4,
                err_v6 = ?g.status.last_error_v6,
                "egress probe refresh retained previous prefixes"
            );
        }
    }

    async fn probe_family(&self, urls: &[String], want_v6: bool) -> std::result::Result<IpAddr, String> {
        if urls.is_empty() {
            return Err("no probe URLs configured".into());
        }
        let mut last_err = "probe failed".to_string();
        for url in urls {
            let res = if let Some(rest) = url.strip_prefix("dns://") {
                probe_via_dns(rest, &self.spec, want_v6).await
            } else {
                rigel_net::probe_http_egress_ip(
                    url,
                    want_v6,
                    self.spec.so_mark,
                    self.spec.dscp,
                    self.spec.bind_interface.as_deref(),
                    self.spec.bind_ip.as_deref(),
                    self.spec.bind_ip_v6.as_deref(),
                    &self.bootstrap_dns,
                )
                .await
            };
            match res {
                Ok(ip) => {
                    if ip.is_ipv6() != want_v6 {
                        last_err = format!("probe '{url}' returned wrong IP family: {ip}");
                        continue;
                    }
                    if classify_ip(ip) != IpClass::Public {
                        last_err = format!("probe '{url}' returned non-public IP: {ip}");
                        continue;
                    }
                    return Ok(ip);
                }
                Err(e) => last_err = e,
            }
        }
        Err(last_err)
    }
}

async fn probe_via_dns(
    rest: &str,
    spec: &EgressProbeConfig,
    want_v6: bool,
) -> std::result::Result<IpAddr, String> {
    let (host_port, qname_raw) = rest
        .split_once('/')
        .ok_or_else(|| "dns:// probe requires host:port/qname".to_string())?;
    let remote: SocketAddr = host_port
        .trim()
        .parse()
        .map_err(|_| format!("invalid dns:// probe server '{host_port}'"))?;
    let qname = parse_fqdn(qname_raw.trim()).map_err(|e| e.to_string())?;
    let qtype = if want_v6 { RecordType::AAAA } else { RecordType::A };

    let mut req = Message::new();
    req.set_id((unix_now_ms() & 0xFFFF) as u16);
    req.set_recursion_desired(true);
    req.add_query(Query::query(qname, qtype));
    let wire = encode_message(&req).map_err(|e| e.to_string())?;

    let domain = if remote.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let sock = Socket::new(domain, Type::DGRAM, Some(SockProto::UDP))
        .map_err(|e| format!("udp probe socket failed: {e}"))?;
    #[cfg(target_os = "linux")]
    {
        if let Some(iface) = spec
            .bind_interface
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            sock.bind_device(Some(iface.as_bytes()))
                .map_err(|e| format!("SO_BINDTODEVICE '{iface}' failed: {e}"))?;
        }
        if let Some(mark) = spec.so_mark {
            sock.set_mark(mark)
                .map_err(|e| format!("SO_MARK {mark} failed: {e}"))?;
        }
        if let Some(dscp) = spec.dscp {
            use std::os::fd::AsRawFd;
            let fd = sock.as_raw_fd();
            let tos: libc::c_int = ((dscp & 0x3F) as libc::c_int) << 2;
            unsafe {
                if remote.is_ipv6() {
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
        }
    }
    let bind_addr: SocketAddr = if remote.is_ipv6() {
        let ip = spec
            .bind_ip_v6
            .as_deref()
            .and_then(|s| s.trim().parse::<std::net::Ipv6Addr>().ok())
            .unwrap_or(std::net::Ipv6Addr::UNSPECIFIED);
        SocketAddr::from((ip, 0))
    } else {
        let ip = spec
            .bind_ip
            .as_deref()
            .and_then(|s| s.trim().parse::<std::net::Ipv4Addr>().ok())
            .unwrap_or(std::net::Ipv4Addr::UNSPECIFIED);
        SocketAddr::from((ip, 0))
    };
    sock.bind(&bind_addr.into())
        .map_err(|e| format!("udp probe bind failed: {e}"))?;
    sock.set_nonblocking(true)
        .map_err(|e| format!("udp probe nonblocking failed: {e}"))?;
    let std_sock: std::net::UdpSocket = sock.into();
    let udp = tokio::net::UdpSocket::from_std(std_sock)
        .map_err(|e| format!("tokio udp probe failed: {e}"))?;

    udp.send_to(&wire, remote)
        .await
        .map_err(|e| format!("dns probe send failed: {e}"))?;
    let mut buf = [0u8; 1500];
    let (n, _) = tokio::time::timeout(Duration::from_secs(3), udp.recv_from(&mut buf))
        .await
        .map_err(|_| "dns probe timeout".to_string())?
        .map_err(|e| format!("dns probe recv failed: {e}"))?;
    let msg = decode_message(&buf[..n]).map_err(|e| e.to_string())?;
    if let Some(ip) = extract_answer_ips(&msg).into_iter().next() {
        return Ok(ip);
    }
    for rec in msg.answers() {
        if let rigel_proto::RData::TXT(txt) = rec.data() {
            let s = txt.to_string();
            for token in s.split(|c: char| c.is_whitespace() || c == '"') {
                if let Ok(ip) = token.trim().parse::<IpAddr>() {
                    return Ok(ip);
                }
            }
        }
    }
    Err("dns probe response contained no IP address".into())
}
