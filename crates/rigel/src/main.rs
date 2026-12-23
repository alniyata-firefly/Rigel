use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use clap::{Parser, Subcommand};
use rigel_api::{ApiState, serve_api};
use rigel_core::{
    EngineBuilder, RingLogLayer, RuntimeManager, global_log_buffer, load_config_file,
    validate_config_graph,
};
use rigel_engine::RigelEngineBuilder;
use rigel_net::ListenerHost;
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

#[derive(Parser)]
#[command(name = "rigel", version, about = "Rigel Visual DAG DNS Engine")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Start the Rigel DNS server and embedded WebUI.
    Start {
        #[arg(short = 'c', long = "config")]
        config: PathBuf,
    },
    /// Validate configuration syntax, resources, conditions, and workflow DAGs.
    Check {
        #[arg(short = 'c', long = "config")]
        config: PathBuf,
    },
    /// Print build version.
    Version,
}

#[tokio::main]
async fn main() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let cli = Cli::parse();

    match cli.command {
        Commands::Version => {
            println!("rigel {}", env!("CARGO_PKG_VERSION"));
        }
        Commands::Check { config } => {
            let builder = RigelEngineBuilder;
            let result = load_config_file(&config).and_then(|(_raw, cfg)| {
                let report = validate_config_graph(&cfg)?;
                builder.dry_run_validate(&cfg, &report)?;
                Ok((cfg, report))
            });

            match result {
                Ok((cfg, report)) => {
                    println!(
                        "OK: version {}, {} listeners, {} workflows, {} upstreams, {} caches, {} rate_limits",
                        cfg.version,
                        cfg.listeners.len(),
                        cfg.workflows.len(),
                        cfg.resources.upstreams.len(),
                        cfg.resources.caches.len(),
                        cfg.resources.rate_limits.len(),
                    );
                    for wf in &report.workflows {
                        println!(
                            "  workflow '{}': {} nodes, {} edges (topo: {})",
                            wf.id,
                            wf.node_count,
                            wf.edge_count,
                            wf.topological_order.join(" -> ")
                        );
                    }
                    for w in &report.warnings {
                        eprintln!("WARNING: {w}");
                    }
                }
                Err(e) => {
                    eprintln!("Configuration error: {e}");
                    std::process::exit(1);
                }
            }
        }
        Commands::Start { config } => {
            let configured_level = load_config_file(&config)
                .ok()
                .map(|(_, cfg)| cfg.log.level)
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "info".to_string());

            let log_buffer = global_log_buffer();
            let env_filter = EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new(configured_level));
            tracing_subscriber::registry()
                .with(env_filter)
                .with(tracing_subscriber::fmt::layer().with_target(true))
                .with(RingLogLayer::new(log_buffer.clone()))
                .init();

            let builder: Arc<dyn EngineBuilder> = Arc::new(RigelEngineBuilder);
            let manager = match RuntimeManager::initialize(config.clone(), builder).await {
                Ok(m) => m,
                Err(e) => {
                    error!(error = %e, "failed to initialize Rigel runtime");
                    std::process::exit(1);
                }
            };

            let listeners = Arc::new(ListenerHost::new(manager.clone()));
            let initial_listeners = manager.current().config.listeners.clone();
            if let Err(e) = listeners.sync(&initial_listeners).await {
                error!(error = %e, "failed to bind initial DNS listeners");
                manager.shutdown().await;
                std::process::exit(1);
            }

            let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
            let api_handle = manager.current().config.api.as_ref().map(|api_cfg| {
                let listen = api_cfg.listen.clone();
                let state = ApiState::new(manager.clone(), listeners.clone(), log_buffer.clone());
                let rx = shutdown_rx.clone();
                tokio::spawn(async move {
                    if let Err(e) = serve_api(&listen, state, rx).await {
                        error!(error = %e, "control-plane API exited with error");
                    }
                })
            });

            #[cfg(unix)]
            spawn_sighup_reloader(manager.clone(), listeners.clone(), shutdown_rx.clone());

            #[cfg(unix)]
            spawn_systemd_watchdog(shutdown_rx.clone());

            sd_notify("READY=1\nSTATUS=Rigel DNS engine running");

            info!(
                version = env!("CARGO_PKG_VERSION"),
                config = %config.display(),
                "Rigel started"
            );

            wait_for_shutdown_signal().await;
            sd_notify("STOPPING=1\nSTATUS=Rigel draining");
            info!("shutdown signal received, draining Rigel");
            let _ = shutdown_tx.send(true);
            listeners.stop_all().await;
            manager.shutdown().await;
            if let Some(h) = api_handle {
                let _ = h.await;
            }
            info!("Rigel stopped cleanly");
        }
    }
}

/// Zero-dependency systemd `sd_notify(3)` sender over Unix datagram socket (`NOTIFY_SOCKET`).
fn sd_notify(state: &str) {
    #[cfg(unix)]
    {
        use std::os::unix::net::UnixDatagram;
        let Ok(sock_path) = std::env::var("NOTIFY_SOCKET") else {
            return;
        };
        if sock_path.is_empty() {
            return;
        }
        let Ok(sock) = UnixDatagram::unbound() else {
            return;
        };
        if let Some(abstract_name) = sock_path.strip_prefix('@') {
            #[cfg(target_os = "linux")]
            {
                use std::os::linux::net::SocketAddrExt;
                use std::os::unix::net::SocketAddr as UnixAddr;
                if let Ok(addr) = UnixAddr::from_abstract_name(abstract_name.as_bytes()) {
                    let _ = sock.send_to_addr(state.as_bytes(), &addr);
                }
            }
            #[cfg(not(target_os = "linux"))]
            let _ = abstract_name;
        } else {
            let _ = sock.send_to(state.as_bytes(), &sock_path);
        }
    }
    #[cfg(not(unix))]
    let _ = state;
}

#[cfg(unix)]
fn monotonic_usec() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a valid stack `timespec` pointer.
    unsafe {
        if libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) == 0 {
            return (ts.tv_sec as u64)
                .saturating_mul(1_000_000)
                .saturating_add((ts.tv_nsec as u64) / 1_000);
        }
    }
    0
}

#[cfg(unix)]
fn spawn_systemd_watchdog(mut shutdown: tokio::sync::watch::Receiver<bool>) {
    let Ok(raw_usec) = std::env::var("WATCHDOG_USEC") else {
        return;
    };
    let Ok(usec) = raw_usec.trim().parse::<u64>() else {
        return;
    };
    if usec < 200_000 {
        return;
    }
    let interval = Duration::from_micros((usec / 2).max(100_000));
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = shutdown.changed() => break,
                _ = ticker.tick() => {
                    sd_notify("WATCHDOG=1");
                }
            }
        }
    });
}

#[cfg(unix)]
fn spawn_sighup_reloader(
    manager: Arc<RuntimeManager>,
    listeners: Arc<ListenerHost>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    use tokio::signal::unix::{SignalKind, signal};
    tokio::spawn(async move {
        let Ok(mut sighup) = signal(SignalKind::hangup()) else {
            return;
        };
        loop {
            tokio::select! {
                _ = shutdown.changed() => break,
                res = sighup.recv() => {
                    if res.is_none() {
                        break;
                    }
                    info!("SIGHUP received, performing 2-phase hot reload");
                    sd_notify(&format!("RELOADING=1\nMONOTONIC_USEC={}", monotonic_usec()));
                    let _guard = manager.lock_reload().await;
                    let raw = match std::fs::read_to_string(manager.config_path()) {
                        Ok(s) => s,
                        Err(e) => {
                            warn!(error = %e, "SIGHUP reload failed to read config");
                            sd_notify("READY=1");
                            continue;
                        }
                    };
                    let prepared_rt = match manager.prepare_reload_locked(raw).await {
                        Ok(p) => p,
                        Err(e) => {
                            warn!(error = %e, "SIGHUP reload rejected invalid config");
                            sd_notify("READY=1");
                            continue;
                        }
                    };
                    let prepared_listeners = match listeners
                        .prepare_sync(&prepared_rt.runtime.config.listeners)
                        .await
                    {
                        Ok(p) => p,
                        Err(e) => {
                            warn!(error = %e, "SIGHUP reload listener bind check failed");
                            manager.abort_reload_locked(prepared_rt, &e.to_string()).await;
                            sd_notify("READY=1");
                            continue;
                        }
                    };
                    if let Err(e) = listeners.commit_sync(prepared_listeners).await {
                        warn!(error = %e, "SIGHUP reload listener commit failed");
                        manager.abort_reload_locked(prepared_rt, &e.to_string()).await;
                        sd_notify("READY=1");
                        continue;
                    }
                    listeners.reload_tls_certs().await;
                    let st = manager.commit_reload_locked(prepared_rt).await;
                    sd_notify("READY=1\nSTATUS=Rigel DNS engine running");
                    info!(version = %st.running_version, "SIGHUP hot reload complete");
                }
            }
        }
    });
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).expect("SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = sigterm.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
