use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

use clap::{Parser, Subcommand};
use rigel_api::{ApiState, serve_api};
use rigel_core::{
    ActionPlugin, BuiltPlugin, PluginInitCtx, ReloadStash, RingLogLayer, RulePlugin,
    RuntimeManager, global_log_buffer, load_config_file,
};
use rigel_net::ListenerHost;
use rigel_plugins::{build_default_registry, install_reload_extractors};
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

#[derive(Parser)]
#[command(name = "rigel", version, about = "Rigel Atomic DNS Engine")]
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
    /// Validate configuration syntax, plugin schemas, dry-run construction, and dependency graph.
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
            let registry = build_default_registry();
            let result = load_config_file(&config).and_then(|(_raw, cfg)| {
                let graph = registry.validate_graph(&cfg)?;
                // Dry-run construct every plugin to catch argument schema / file errors (`C08`).
                let spec_map: HashMap<&str, _> =
                    cfg.plugins.iter().map(|p| (p.tag.as_str(), p)).collect();
                let mut rules: HashMap<String, Arc<dyn RulePlugin>> = HashMap::new();
                let mut actions: HashMap<String, Arc<dyn ActionPlugin>> = HashMap::new();
                let stash = ReloadStash::default();
                for tag in &graph.init_order {
                    let spec = spec_map[tag.as_str()];
                    let factory = registry.get(&spec.plugin_type).unwrap();
                    let init_ctx = PluginInitCtx {
                        rules: &rules,
                        actions: &actions,
                        registry: &registry,
                        reload_stash: &stash,
                        server: &cfg.server,
                    };
                    match factory.build(spec, &init_ctx)? {
                        BuiltPlugin::Rule(r) => {
                            rules.insert(tag.clone(), r);
                        }
                        BuiltPlugin::Action(a) => {
                            actions.insert(tag.clone(), a);
                        }
                    }
                }
                Ok((cfg, graph))
            });

            match result {
                Ok((cfg, graph)) => {
                    println!(
                        "OK: {} listeners, {} plugins, init order: {}",
                        cfg.listeners.len(),
                        cfg.plugins.len(),
                        graph.init_order.join(" -> ")
                    );
                    for w in &graph.warnings {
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
            // Pre-read `log.level` from config file before initializing tracing (`D01`).
            // `RUST_LOG` environment variable still takes highest priority if set.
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

            let registry = Arc::new(build_default_registry());
            let manager = match RuntimeManager::initialize(config.clone(), registry).await {
                Ok(m) => m,
                Err(e) => {
                    error!(error = %e, "failed to initialize Rigel runtime");
                    std::process::exit(1);
                }
            };
            install_reload_extractors(&manager);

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

            // Spawn Unix SIGHUP zero-downtime hot reload listener (`D01`).
            #[cfg(unix)]
            spawn_sighup_reloader(manager.clone(), listeners.clone(), shutdown_rx.clone());

            info!(
                version = env!("CARGO_PKG_VERSION"),
                config = %config.display(),
                "Rigel started"
            );

            wait_for_shutdown_signal().await;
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
                    let _guard = manager.lock_reload().await;
                    let raw = match std::fs::read_to_string(manager.config_path()) {
                        Ok(s) => s,
                        Err(e) => {
                            warn!(error = %e, "SIGHUP reload failed to read config");
                            continue;
                        }
                    };
                    let prepared_rt = match manager.prepare_reload_locked(raw).await {
                        Ok(p) => p,
                        Err(e) => {
                            warn!(error = %e, "SIGHUP reload rejected invalid config");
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
                            continue;
                        }
                    };
                    if let Err(e) = listeners.commit_sync(prepared_listeners).await {
                        warn!(error = %e, "SIGHUP reload listener commit failed");
                        manager.abort_reload_locked(prepared_rt, &e.to_string()).await;
                        continue;
                    }
                    let st = manager.commit_reload_locked(prepared_rt).await;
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
