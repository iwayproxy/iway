use anyhow::{Context, Result, bail};

use tokio::sync::watch;

use iway::{config, server::ServerManager};
use std::path::PathBuf;
use std::sync::Arc;
use std::{cmp::max, env, io::ErrorKind, path::Path, time::Instant};
use tracing::{error, info, warn};

use chrono::Local;
use tracing_appender::{
    non_blocking::WorkerGuard,
    rolling::{self, Rotation},
};
use tracing_subscriber::filter::LevelFilter;
use tracing_subscriber::fmt::format::Writer;
use tracing_subscriber::fmt::time::FormatTime;
use tracing_subscriber::{Layer, fmt, layer::SubscriberExt, util::SubscriberInitExt};

fn parse_env_log_level(default_level: LevelFilter) -> LevelFilter {
    let Ok(raw) = env::var("RUST_LOG") else {
        return default_level;
    };

    raw.trim().parse::<LevelFilter>().unwrap_or(default_level)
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
    let console_level = parse_env_log_level(default_console_level);
    let file_level = parse_env_log_level(LevelFilter::INFO);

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
                .with_filter(file_level);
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
        .with_filter(console_level);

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

fn main() {
    if let Some(arg) = env::args().nth(1)
        && matches!(arg.as_str(), "-V" | "--version")
    {
        println!("iway {}", iway::VERSION_WITH_COMMIT);
        return;
    }

    let _log_guard = init_logger();
    info!(
        "Starting iWay v{} (commit {})",
        iway::VERSION,
        iway::GIT_COMMIT
    );

    let config_path = env::args()
        .nth(1)
        .unwrap_or_else(|| String::from("config.toml"));
    let config = match load_config(Path::new(&config_path)) {
        Ok(config) => Arc::new(config),
        Err(error) => {
            error!("Application error: {}", error);
            std::process::exit(1);
        }
    };

    let num_threads = config
        .runtime()
        .worker_threads()
        .unwrap_or_else(|| recommended_worker_threads(1.0));
    if num_threads == 0 {
        error!("Runtime worker_threads must be greater than zero");
        std::process::exit(1);
    }
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(num_threads)
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            error!("Failed to build tokio runtime: {}", e);
            std::process::exit(1);
        }
    };

    if let Err(e) = runtime.block_on(async_main(config, PathBuf::from(&config_path), num_threads)) {
        error!("Application error: {}", e);
        std::process::exit(1);
    }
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
    let cert_check_interval = config.security().cert_check_interval();
    let watcher_manager = Arc::clone(&server_manager);
    let mut watcher_shutdown = shutdown_rx;
    let cert_watcher = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(cert_check_interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        ticker.tick().await;
        loop {
            tokio::select! {
                biased;
                _ = watcher_shutdown.changed() => break,
                _ = ticker.tick() => {
                    watcher_manager.reload_certificates_if_changed().await;
                }
            }
        }
    });

    if let Err(error) = run_signal_loop(&server_manager, &config_path).await {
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

async fn run_signal_loop(server_manager: &ServerManager, config_path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};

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
        let _ = (server_manager, config_path);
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
}
