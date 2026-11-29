use anyhow::{Context, Result, bail};

use tokio::sync::watch;

use server::ServerManager;
use std::sync::Arc;
use std::{cmp::max, env, io::ErrorKind, path::Path, time::Instant};
use tracing::{error, info};

use chrono::Local;
use tracing_appender::rolling;
use tracing_subscriber::fmt::format::Writer;
use tracing_subscriber::fmt::time::FormatTime;
use tracing_subscriber::{Layer, fmt, layer::SubscriberExt, util::SubscriberInitExt};

mod authenticate;
mod config;
mod net;
mod processor;
mod protocol;
mod server;

fn init_logger() {
    #[derive(Clone, Copy, Default)]
    struct LocalTime;

    impl FormatTime for LocalTime {
        fn format_time(&self, w: &mut Writer<'_>) -> std::fmt::Result {
            let ts = Local::now().format("%Y-%m-%d %H:%M:%S%:z");
            write!(w, "{}", ts)
        }
    }

    // Ensure log directory exists. Prefer a `logs` folder next to the executable
    // so service/systemd runs with different working directories still write logs.
    let log_dir = std::env::current_exe()
        .ok()
        .map(|mut p| {
            p.pop();
            p.push("logs");
            p
        })
        .unwrap_or_else(|| std::path::PathBuf::from("logs"));

    if let Err(e) = std::fs::create_dir_all(&log_dir) {
        eprintln!("Failed to create log directory {:?}: {}", log_dir, e);
    }

    let file_appender = rolling::daily(log_dir, "iway.log");

    let file_layer = fmt::layer()
        .with_writer(file_appender)
        .with_ansi(false)
        .with_target(false)
        .with_level(true)
        .with_line_number(true)
        .with_thread_names(true)
        .with_timer(LocalTime)
        .with_filter(tracing_subscriber::filter::LevelFilter::INFO);

    #[cfg(debug_assertions)]
    let console_layer = fmt::layer()
        .with_target(false)
        .with_line_number(true)
        .pretty()
        .with_timer(LocalTime)
        .with_filter(tracing_subscriber::filter::LevelFilter::DEBUG);

    #[cfg(not(debug_assertions))]
    let console_layer = fmt::layer()
        .with_target(false)
        .with_line_number(true)
        .pretty()
        .with_timer(LocalTime)
        .with_filter(tracing_subscriber::filter::LevelFilter::INFO);
    tracing_subscriber::registry()
        .with(console_layer)
        .with(file_layer)
        .init();
}

fn recommended_worker_threads(cpu_load_ratio: f64) -> usize {
    let cpus = num_cpus::get();
    max(1, (cpus as f64 * cpu_load_ratio).round() as usize)
}

fn main() {
    init_logger();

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

    if let Err(e) = runtime.block_on(async_main(config)) {
        error!("Application error: {}", e);
        std::process::exit(1);
    }
}

// #[tokio::main(flavor = "multi_thread", worker_threads = 16)]
async fn async_main(config: Arc<config::Config>) -> Result<()> {
    let start_time = Instant::now();

    let (shutdown_tx, shutdown_rx) = watch::channel(());
    let server_manager = ServerManager::new_with_config(Arc::clone(&config), Some(shutdown_rx))?;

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

    let shutdown = setup_shutdown_signal();
    shutdown.await;

    let stop_time = Instant::now();

    let _ = shutdown_tx.send(());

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

async fn setup_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};

        let mut sigterm = match signal(SignalKind::terminate()) {
            Ok(s) => s,
            Err(e) => {
                error!("Failed to install SIGTERM handler: {}", e);
                return;
            }
        };
        let mut sigint = match signal(SignalKind::interrupt()) {
            Ok(s) => s,
            Err(e) => {
                error!("Failed to install SIGINT handler: {}", e);
                return;
            }
        };

        let _ = tokio::spawn(async move {
            tokio::select! {
                _ = sigterm.recv() => {
                    info!("Received SIGTERM signal, shutting down");
                }
                _ = sigint.recv() => {
                    info!("Received SIGINT signal, shutting down");
                }
            }
        })
        .await;
    }

    #[cfg(windows)]
    {
        use tokio::signal::windows;

        let mut ctrl_c = match windows::ctrl_c() {
            Ok(s) => s,
            Err(e) => {
                error!("Failed to install Ctrl+C handler: {}", e);
                return;
            }
        };
        let mut ctrl_break = match windows::ctrl_break() {
            Ok(s) => s,
            Err(e) => {
                error!("Failed to install Ctrl+Break handler: {}", e);
                return;
            }
        };

        let _ = tokio::spawn(async move {
            tokio::select! {
                _ = ctrl_c.recv() => {
                    info!("Received Ctrl+C signal, shutting down");
                }
                _ = ctrl_break.recv() => {
                    info!("Received Ctrl+Break signal, shutting down");
                }
            }
        })
        .await;
    }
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
