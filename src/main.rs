#![allow(linker_messages)]

use anyhow::{Context, Result, bail};

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

use tokio::sync::watch;

use iway::{config, server::ServerManager};
use std::path::PathBuf;
use std::sync::Arc;
use std::{cmp::max, env, io::ErrorKind, path::Path, time::Instant};
use tracing::{error, info};

use chrono::Local;
use tracing_appender::{
    non_blocking::WorkerGuard,
    rolling::{self, Rotation},
};
use tracing_subscriber::filter::{LevelFilter, Targets};
use tracing_subscriber::fmt::format::Writer;
use tracing_subscriber::fmt::time::FormatTime;
use tracing_subscriber::{Layer, fmt, layer::SubscriberExt, util::SubscriberInitExt};

fn parse_log_filter(raw: Option<&str>, default_level: LevelFilter) -> Targets {
    let Some(spec) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Targets::new().with_default(default_level);
    };
    spec.parse::<Targets>()
        .unwrap_or_else(|_| Targets::new().with_default(default_level))
}

fn parse_env_log_filter(default_level: LevelFilter) -> Targets {
    let raw = env::var("RUST_LOG").ok();
    parse_log_filter(raw.as_deref(), default_level)
}

fn init_logger() -> Option<WorkerGuard> {
    #[derive(Clone, Copy, Default)]
    struct LocalTime;

    impl FormatTime for LocalTime {
        fn format_time(&self, w: &mut Writer<'_>) -> std::fmt::Result {
            let ts = Local::now().format("%Y-%m-%d %H:%M:%S%:z");
            write!(w, "{ts}")
        }
    }

    let default_console_level = if cfg!(debug_assertions) {
        LevelFilter::DEBUG
    } else {
        LevelFilter::INFO
    };
    let console_filter = parse_env_log_filter(default_console_level);
    let file_filter = parse_env_log_filter(LevelFilter::INFO);

    // Ensure log directory exists. Allow overriding with IWAY_LOG_DIR, otherwise prefer
    // a `logs` folder next to the executable, falling back cleanly if read-only.
    let log_dir = env::var_os("IWAY_LOG_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| {
            std::env::current_exe().ok().map_or_else(
                || std::path::PathBuf::from("logs"),
                |mut p| {
                    p.pop();
                    p.push("logs");
                    p
                },
            )
        });

    let (file_layer, guard) = match std::fs::create_dir_all(&log_dir).and_then(|()| {
        rolling::Builder::new()
            .rotation(Rotation::DAILY)
            .filename_prefix("iway.log")
            .build(&log_dir)
            .map_err(std::io::Error::other)
    }) {
        Ok(file_appender) => {
            let (non_blocking_writer, guard) = tracing_appender::non_blocking(file_appender);
            let layer = fmt::layer()
                .with_writer(non_blocking_writer)
                .with_ansi(false)
                .with_target(false)
                .with_level(true)
                .with_line_number(true)
                .with_thread_names(true)
                .with_timer(LocalTime)
                .with_filter(file_filter);
            (Some(layer), Some(guard))
        }
        Err(e) => {
            eprintln!(
                "Warning: file logging disabled (could not open log directory {}): {e}",
                log_dir.display()
            );
            (None, None)
        }
    };

    let console_layer = fmt::layer()
        .with_target(false)
        .with_line_number(true)
        .pretty()
        .with_timer(LocalTime)
        .with_filter(console_filter);

    tracing_subscriber::registry()
        .with(console_layer)
        .with(file_layer)
        .init();

    guard
}

fn recommended_worker_threads(cpu_load_ratio: f64) -> usize {
    let cpus = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1);
    max(1, (cpus as f64 * cpu_load_ratio).round() as usize)
}

#[derive(Debug, PartialEq, Eq)]
enum CliAction {
    Run(PathBuf),
    Check(PathBuf),
    Version,
    Help,
}

fn parse_cli_args<I>(args: I) -> Result<CliAction>
where
    I: IntoIterator<Item = String>,
{
    let mut check_only = false;
    let mut config_path: Option<PathBuf> = None;

    for arg in args {
        match arg.as_str() {
            "-V" | "--version" => return Ok(CliAction::Version),
            "-h" | "--help" => return Ok(CliAction::Help),
            "-t" | "--check" | "--test-config" => check_only = true,
            flag if flag.starts_with('-') => {
                bail!("Unknown option '{flag}'. Run 'iway --help' for usage.");
            }
            path => {
                if config_path.is_some() {
                    bail!(
                        "Unexpected extra positional argument '{path}'. Run 'iway --help' for usage."
                    );
                }
                config_path = Some(PathBuf::from(path));
            }
        }
    }

    let path = config_path.unwrap_or_else(|| PathBuf::from("config.toml"));
    if check_only {
        Ok(CliAction::Check(path))
    } else {
        Ok(CliAction::Run(path))
    }
}

fn print_help() {
    println!(
        "iWay {} — High-performance TUIC v5 & Trojan proxy server\n\n\
         USAGE:\n    \
           iway [OPTIONS] [CONFIG_PATH]\n\n\
         ARGS:\n    \
           [CONFIG_PATH]    Path to TOML configuration file (default: config.toml)\n\n\
         OPTIONS:\n    \
           -t, --check      Validate configuration and TLS certificate/key files, then exit\n    \
           -V, --version    Print version and git commit\n    \
           -h, --help       Print this help message",
        iway::VERSION_WITH_COMMIT
    );
}

fn format_cert_expiry_status(expires: Option<u64>) -> String {
    let Some(ts) = expires else {
        return "unknown".to_string();
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    if ts <= now {
        format!("{ts} [WARNING: certificate expired]")
    } else {
        let days = (ts - now) / 86_400;
        format!("{ts} ({days}d remaining)")
    }
}

fn check_config_and_certs(path: &Path) -> Result<Vec<String>> {
    let config = config::Config::from_file(path)
        .with_context(|| format!("Failed to validate configuration from {}", path.display()))?;

    let mut summary = Vec::new();
    let mut enabled_servers = 0usize;

    if config.tuic().enabled() {
        enabled_servers += 1;
        let cert_path = Path::new(config.tuic().cert_path());
        let key_path = Path::new(config.tuic().key_path());
        let certs = iway::server::tls::load_certs(cert_path)
            .with_context(|| format!("[tuic] invalid cert_path {}", cert_path.display()))?;
        let key = iway::server::tls::load_key(key_path)
            .with_context(|| format!("[tuic] invalid key_path {}", key_path.display()))?;
        let expires = certs
            .first()
            .and_then(iway::server::tls::parse_cert_not_after_unix);
        let _ = iway::server::tls::build_certified_key(certs, key)
            .context("[tuic] failed to build TLS certified key")?;
        summary.push(format!(
            "TUIC v5: listen={}, users={}, udp_endpoints={}, cert_expires={}",
            config.tuic().server_addr(),
            config.tuic().users().len(),
            config.tuic().udp_endpoints(),
            format_cert_expiry_status(expires)
        ));
    }

    if config.trojan().enabled() {
        enabled_servers += 1;
        let cert_path = Path::new(config.trojan().cert_path());
        let key_path = Path::new(config.trojan().key_path());
        let certs = iway::server::tls::load_certs(cert_path)
            .with_context(|| format!("[trojan] invalid cert_path {}", cert_path.display()))?;
        let key = iway::server::tls::load_key(key_path)
            .with_context(|| format!("[trojan] invalid key_path {}", key_path.display()))?;
        let expires = certs
            .first()
            .and_then(iway::server::tls::parse_cert_not_after_unix);
        let _ = iway::server::tls::build_certified_key(certs, key)
            .context("[trojan] failed to build TLS certified key")?;
        summary.push(format!(
            "Trojan: listen={}, users={}, tcp_listeners={}, fallback={}, cert_expires={}",
            config.trojan().server_addr(),
            config.trojan().users().len(),
            config.trojan().tcp_listeners(),
            config.trojan().fallback_addr().unwrap_or("none"),
            format_cert_expiry_status(expires)
        ));
    }

    if config.monitor().enabled() {
        enabled_servers += 1;
        summary.push(format!(
            "Monitor: listen={}, auth={}, theme={}",
            config.monitor().listen_addr(),
            if config.monitor().auth_token().is_some() {
                "enabled"
            } else {
                "disabled"
            },
            config.monitor().theme()
        ));
    }

    if enabled_servers == 0 {
        bail!("Configuration is valid TOML, but no servers (tuic, trojan, monitor) are enabled");
    }

    summary.push(format!(
        "Security: auto_ban={}, block_private_outbound={}, blocked_cidrs={}",
        config.security().auto_ban_enabled(),
        config.security().block_private_outbound(),
        config.security().blocked_outbound_cidrs().len()
    ));

    Ok(summary)
}

fn main() -> std::process::ExitCode {
    let action = match parse_cli_args(env::args().skip(1)) {
        Ok(action) => action,
        Err(err) => {
            eprintln!("Error: {err}");
            return std::process::ExitCode::from(2);
        }
    };

    let config_path = match action {
        CliAction::Version => {
            println!("iway {}", iway::VERSION_WITH_COMMIT);
            return std::process::ExitCode::SUCCESS;
        }
        CliAction::Help => {
            print_help();
            return std::process::ExitCode::SUCCESS;
        }
        CliAction::Check(path) => match check_config_and_certs(&path) {
            Ok(lines) => {
                println!("Configuration OK ({})", path.display());
                for line in lines {
                    println!("  - {line}");
                }
                return std::process::ExitCode::SUCCESS;
            }
            Err(err) => {
                eprintln!("Configuration check failed: {err:#}");
                return std::process::ExitCode::FAILURE;
            }
        },
        CliAction::Run(path) => path,
    };

    let _log_guard = init_logger();
    info!(
        "Starting iWay v{} (commit {})",
        iway::VERSION,
        iway::GIT_COMMIT
    );

    let config = match load_config(&config_path) {
        Ok(config) => Arc::new(config),
        Err(error) => {
            error!("Application error: {}", error);
            return std::process::ExitCode::FAILURE;
        }
    };

    let num_threads = config
        .runtime()
        .worker_threads()
        .unwrap_or_else(|| recommended_worker_threads(1.0));
    if num_threads == 0 {
        error!("Runtime worker_threads must be greater than zero");
        return std::process::ExitCode::FAILURE;
    }
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(num_threads)
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            error!("Failed to build tokio runtime: {}", e);
            return std::process::ExitCode::FAILURE;
        }
    };

    if let Err(e) = runtime.block_on(async_main(config, config_path, num_threads)) {
        error!("Application error: {}", e);
        return std::process::ExitCode::FAILURE;
    }

    std::process::ExitCode::SUCCESS
}

// #[tokio::main(flavor = "multi_thread", worker_threads = 16)]
async fn async_main(
    config: Arc<config::Config>,
    config_path: PathBuf,
    worker_threads: usize,
) -> Result<()> {
    let start_time = Instant::now();

    let (shutdown_tx, shutdown_rx) = watch::channel(());
    let server_manager = Arc::new(ServerManager::new_with_config(
        Arc::clone(&config),
        Some(shutdown_rx.clone()),
    )?);
    server_manager.metrics().set_worker_threads(worker_threads);

    server_manager.init().await?;
    info!(
        "ServerManager: Servers initialized in {:?}",
        start_time.elapsed()
    );

    if let Err(e) = server_manager.start().await {
        let _ = shutdown_tx.send(());
        if let Err(stop_error) = server_manager.stop().await {
            error!(
                "Failed to stop servers after startup failure: {}",
                stop_error
            );
        }
        return Err(e);
    }
    info!(
        "ServerManager: Servers started in {:?}",
        start_time.elapsed()
    );

    // Background TLS certificate watcher: checks file mtimes periodically and hot-reloads on renewal.
    let (cert_interval_tx, mut cert_interval_rx) =
        watch::channel(config.security().cert_check_interval());
    let watcher_manager = Arc::clone(&server_manager);
    let mut watcher_shutdown = shutdown_rx;
    let cert_watcher = tokio::spawn(async move {
        let mut current_interval = *cert_interval_rx.borrow();
        let mut ticker = tokio::time::interval(current_interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        ticker.tick().await;
        loop {
            tokio::select! {
                biased;
                _ = watcher_shutdown.changed() => break,
                Ok(()) = cert_interval_rx.changed() => {
                    let updated = *cert_interval_rx.borrow();
                    if updated != current_interval {
                        current_interval = updated;
                        ticker = tokio::time::interval(current_interval);
                        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                        ticker.tick().await;
                    }
                }
                _ = ticker.tick() => {
                    watcher_manager.reload_certificates_if_changed().await;
                }
            }
        }
    });

    if let Err(error) = run_signal_loop(&server_manager, &config_path, &cert_interval_tx).await {
        let _ = shutdown_tx.send(());
        let _ = cert_watcher.await;
        if let Err(stop_error) = server_manager.stop().await {
            error!(
                "Failed to stop servers after signal setup failure: {}",
                stop_error
            );
        }
        return Err(error);
    }

    let stop_time = Instant::now();

    let _ = shutdown_tx.send(());
    let _ = cert_watcher.await;

    info!("Received shutdown signal, stopping servers...");
    server_manager.stop().await?;

    info!(
        "ServerManager: Servers stopped in {:?}",
        stop_time.elapsed()
    );

    Ok(())
}

fn load_config(path: &Path) -> Result<config::Config> {
    match config::Config::from_file(path) {
        Ok(config) => Ok(config),
        Err(error)
            if error.chain().any(|cause| {
                cause
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|io_error| io_error.kind() == ErrorKind::NotFound)
            }) =>
        {
            config::Config::default()
                .save_to_file(path)
                .with_context(|| {
                    format!(
                        "Failed to create default configuration at {}",
                        path.display()
                    )
                })?;
            bail!(
                "Configuration file {} was missing; a template was created. Configure it and restart",
                path.display()
            )
        }
        Err(error) => Err(error)
            .with_context(|| format!("Failed to load configuration from {}", path.display())),
    }
}

async fn run_signal_loop(
    server_manager: &ServerManager,
    config_path: &Path,
    cert_interval_tx: &watch::Sender<std::time::Duration>,
) -> Result<()> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        use tracing::warn;

        let mut sigterm =
            signal(SignalKind::terminate()).context("Failed to install SIGTERM handler")?;
        let mut sigint =
            signal(SignalKind::interrupt()).context("Failed to install SIGINT handler")?;
        let mut sighup =
            signal(SignalKind::hangup()).context("Failed to install SIGHUP handler")?;

        loop {
            tokio::select! {
                _ = sigterm.recv() => {
                    info!("Received SIGTERM signal, shutting down");
                    break;
                }
                _ = sigint.recv() => {
                    info!("Received SIGINT signal, shutting down");
                    break;
                }
                _ = sighup.recv() => {
                    info!("Received SIGHUP signal, reloading configuration from {}", config_path.display());
                    match config::Config::from_file(config_path) {
                        Ok(new_config) => {
                            if let Err(err) = server_manager.reload_config(&new_config).await {
                                warn!("Hot-reload failed (keeping previous configuration): {}", err);
                            } else {
                                let _ = cert_interval_tx
                                    .send(new_config.security().cert_check_interval());
                                info!("Configuration hot-reloaded successfully");
                            }
                        }
                        Err(err) => {
                            warn!(
                                "Failed to parse {} during SIGHUP reload (keeping previous configuration): {}",
                                config_path.display(),
                                err
                            );
                        }
                    }
                }
            }
        }
    }

    #[cfg(windows)]
    {
        let _ = (server_manager, config_path, cert_interval_tx);
        use tokio::signal::windows;

        let mut ctrl_c = windows::ctrl_c().context("Failed to install Ctrl+C handler")?;
        let mut ctrl_break =
            windows::ctrl_break().context("Failed to install Ctrl+Break handler")?;

        tokio::select! {
            _ = ctrl_c.recv() => info!("Received Ctrl+C signal, shutting down"),
            _ = ctrl_break.recv() => info!("Received Ctrl+Break signal, shutting down"),
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        path::PathBuf,
        sync::atomic::{AtomicUsize, Ordering},
    };

    fn temporary_config_path() -> PathBuf {
        static NEXT_TEMP_CONFIG: AtomicUsize = AtomicUsize::new(0);
        env::temp_dir().join(format!(
            "iway-{}-{}.toml",
            std::process::id(),
            NEXT_TEMP_CONFIG.fetch_add(1, Ordering::Relaxed)
        ))
    }

    #[test]
    fn missing_config_creates_template_at_requested_path_and_stops() {
        let path = temporary_config_path();

        let error = load_config(&path).unwrap_err();

        assert!(error.to_string().contains("template was created"));
        assert!(path.exists());
        assert!(config::Config::from_file(&path).is_ok());
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn malformed_config_is_not_overwritten() {
        let path = temporary_config_path();
        let malformed = "invalid = [";
        fs::write(&path, malformed).unwrap();

        assert!(load_config(&path).is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), malformed);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn cli_parses_flags_and_config_paths() {
        assert_eq!(
            parse_cli_args(Vec::<String>::new()).unwrap(),
            CliAction::Run(PathBuf::from("config.toml"))
        );
        assert_eq!(
            parse_cli_args(vec!["custom.toml".into()]).unwrap(),
            CliAction::Run(PathBuf::from("custom.toml"))
        );
        assert_eq!(
            parse_cli_args(vec!["--check".into(), "prod.toml".into()]).unwrap(),
            CliAction::Check(PathBuf::from("prod.toml"))
        );
        assert_eq!(
            parse_cli_args(vec!["-t".into()]).unwrap(),
            CliAction::Check(PathBuf::from("config.toml"))
        );
        assert_eq!(
            parse_cli_args(vec!["--version".into()]).unwrap(),
            CliAction::Version
        );
        assert_eq!(parse_cli_args(vec!["-h".into()]).unwrap(), CliAction::Help);
        assert!(parse_cli_args(vec!["--unknown".into()]).is_err());
    }

    #[test]
    fn check_config_and_certs_validates_repo_template() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let path = temporary_config_path();
        let cert_path = manifest_dir
            .join("server.crt")
            .display()
            .to_string()
            .replace('\\', "/");
        let key_path = manifest_dir
            .join("server.key")
            .display()
            .to_string()
            .replace('\\', "/");
        let cfg = format!(
            "[tuic]\nenabled = true\nserver_addr = \"127.0.0.1:0\"\ncert_path = \"{cert_path}\"\nkey_path = \"{key_path}\"\n",
        );
        fs::write(&path, cfg).unwrap();

        let summary = check_config_and_certs(&path).unwrap();
        assert!(summary.iter().any(|line| line.starts_with("TUIC v5:")));
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn log_filter_supports_bare_levels_and_per_target_directives() {
        let default_filter = parse_log_filter(None, LevelFilter::INFO);
        assert_eq!(default_filter.default_level(), Some(LevelFilter::INFO));

        let bare = parse_log_filter(Some("debug"), LevelFilter::INFO);
        assert_eq!(bare.default_level(), Some(LevelFilter::DEBUG));

        let compound = parse_log_filter(Some("warn,iway=debug,quinn=error"), LevelFilter::INFO);
        assert_eq!(compound.default_level(), Some(LevelFilter::WARN));
        assert!(compound.would_enable("iway::server", &tracing::Level::DEBUG));
        assert!(!compound.would_enable("quinn::connection", &tracing::Level::WARN));
        assert!(compound.would_enable("quinn::connection", &tracing::Level::ERROR));

        // Empty or malformed directives gracefully fall back to the default level.
        let empty = parse_log_filter(Some("   "), LevelFilter::INFO);
        assert_eq!(empty.default_level(), Some(LevelFilter::INFO));
        let invalid = parse_log_filter(Some("not=a=valid=level"), LevelFilter::WARN);
        assert_eq!(invalid.default_level(), Some(LevelFilter::WARN));
    }
}
