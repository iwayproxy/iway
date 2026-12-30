#![allow(linker_messages)]

use anyhow::{Context, Result, bail};

#[cfg(all(feature = "allocator", target_os = "windows"))]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[cfg(all(feature = "allocator", any(target_os = "linux", target_os = "macos")))]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

use iway::{
    common::run_dynamic_interval,
    config,
    server::{ServerManager, ServerOptions},
};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use std::{env, io::ErrorKind};
use tracing::{error, info};

use time::{OffsetDateTime, UtcOffset};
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
    match spec.parse::<Targets>() {
        Ok(targets) => targets,
        Err(err) => {
            eprintln!(
                "Warning: invalid RUST_LOG directive '{spec}' ({err}); falling back to {default_level}"
            );
            Targets::new().with_default(default_level)
        }
    }
}

fn format_offset_datetime(dt: OffsetDateTime, w: &mut impl std::fmt::Write) -> std::fmt::Result {
    let offset = dt.offset();
    let (offset_h, offset_m, _) = offset.as_hms();
    let sign = if offset.is_negative() { '-' } else { '+' };
    write!(
        w,
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}{}{:02}:{:02}",
        dt.year(),
        u8::from(dt.month()),
        dt.day(),
        dt.hour(),
        dt.minute(),
        dt.second(),
        sign,
        offset_h.unsigned_abs(),
        offset_m.unsigned_abs(),
    )
}

/// Hard per-day cap on local file log writes (256 MiB) so remote-triggerable or resource
/// exhaustion log storms cannot fill the host disk (`ENOSPC`).
const MAX_DAILY_LOG_BYTES: u64 = 256 * 1024 * 1024;

struct CappedDailyWriter<W> {
    inner: W,
    day: i64,
    written: u64,
    dropped_notice_written: bool,
}

impl<W> CappedDailyWriter<W> {
    fn new(inner: W) -> Self {
        Self {
            inner,
            day: OffsetDateTime::now_utc()
                .unix_timestamp()
                .div_euclid(86_400),
            written: 0,
            dropped_notice_written: false,
        }
    }
}

impl<W: std::io::Write> std::io::Write for CappedDailyWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let today = OffsetDateTime::now_utc()
            .unix_timestamp()
            .div_euclid(86_400);
        if today != self.day {
            self.day = today;
            self.written = 0;
            self.dropped_notice_written = false;
        }
        if self.written >= MAX_DAILY_LOG_BYTES {
            if !self.dropped_notice_written {
                self.dropped_notice_written = true;
                let _ = self.inner.write_all(
                    b"[iWay] Daily file log size limit (256 MiB) reached; suppressing further file logs until next day\n",
                );
            }
            return Ok(buf.len());
        }
        let n = self.inner.write(buf)?;
        self.written = self.written.saturating_add(n as u64);
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

fn create_log_dir_private(log_dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        let existed = log_dir.exists();
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(log_dir)?;
        if !existed {
            let _ = std::fs::set_permissions(log_dir, std::fs::Permissions::from_mode(0o700));
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(log_dir)
    }
}

fn init_logger() -> Option<WorkerGuard> {
    use std::io::IsTerminal;

    #[derive(Clone, Copy)]
    struct LocalTime {
        offset: UtcOffset,
    }

    impl FormatTime for LocalTime {
        fn format_time(&self, w: &mut Writer<'_>) -> std::fmt::Result {
            format_offset_datetime(OffsetDateTime::now_utc().to_offset(self.offset), w)
        }
    }

    // Capture the process local UTC offset while still single-threaded (before spawning
    // the non-blocking log writer or Tokio worker threads), falling back to UTC if unavailable.
    let local_time = LocalTime {
        offset: UtcOffset::current_local_offset().unwrap_or(UtcOffset::UTC),
    };

    let default_console_level = if cfg!(debug_assertions) {
        LevelFilter::DEBUG
    } else {
        LevelFilter::INFO
    };
    let rust_log = env::var("RUST_LOG").ok();
    let console_filter = parse_log_filter(rust_log.as_deref(), default_console_level);
    let file_filter = parse_log_filter(rust_log.as_deref(), LevelFilter::INFO);

    // Ensure log directory exists. Set `IWAY_LOG_DIR=none` (or empty) to disable file logging
    // (recommended in containers and systemd journald deployments).
    let raw_log_dir = env::var_os("IWAY_LOG_DIR");
    let disable_file_logging = raw_log_dir.as_deref().is_some_and(|v| {
        v.is_empty() || v.to_str().is_some_and(|s| s.eq_ignore_ascii_case("none"))
    });
    let (file_layer, guard) = if disable_file_logging {
        (None, None)
    } else {
        let log_dir = raw_log_dir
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

        match create_log_dir_private(&log_dir).and_then(|()| {
            rolling::Builder::new()
                .rotation(Rotation::DAILY)
                .filename_prefix("iway.log")
                .max_log_files(14)
                .build(&log_dir)
                .map_err(std::io::Error::other)
        }) {
            Ok(file_appender) => {
                let capped_writer = CappedDailyWriter::new(file_appender);
                let (non_blocking_writer, guard) = tracing_appender::non_blocking(capped_writer);
                let layer = fmt::layer()
                    .with_writer(non_blocking_writer)
                    .with_ansi(false)
                    .with_target(false)
                    .with_level(true)
                    .with_line_number(true)
                    .with_thread_names(true)
                    .with_timer(local_time)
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
        }
    };

    let registry = tracing_subscriber::registry().with(file_layer);
    if std::io::stdout().is_terminal() {
        let console_layer = fmt::layer()
            .with_target(false)
            .with_line_number(true)
            .pretty()
            .with_timer(local_time)
            .with_filter(console_filter);
        registry.with(console_layer).init();
    } else {
        let console_layer = fmt::layer()
            .with_target(false)
            .with_ansi(false)
            .with_line_number(true)
            .compact()
            .with_timer(local_time)
            .with_filter(console_filter);
        registry.with(console_layer).init();
    }

    guard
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
    let mut show_version = false;
    let mut show_help = false;
    let mut after_double_dash = false;
    let mut config_path: Option<PathBuf> = None;

    for arg in args {
        if !after_double_dash {
            match arg.as_str() {
                "--" => {
                    after_double_dash = true;
                    continue;
                }
                "-V" | "--version" => {
                    show_version = true;
                    continue;
                }
                "-h" | "--help" => {
                    show_help = true;
                    continue;
                }
                "-t" | "--check" | "--test-config" => {
                    check_only = true;
                    continue;
                }
                flag if flag.starts_with('-') => {
                    bail!("Unknown option '{flag}'. Run 'iway --help' for usage.");
                }
                _ => {}
            }
        }
        if config_path.is_some() {
            bail!("Unexpected extra positional argument '{arg}'. Run 'iway --help' for usage.");
        }
        config_path = Some(PathBuf::from(arg));
    }

    if show_help {
        return Ok(CliAction::Help);
    }
    if show_version {
        return Ok(CliAction::Version);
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

#[cfg(unix)]
fn warn_loose_secret_permissions(config_path: &Path, config: &config::Config) {
    use std::os::unix::fs::PermissionsExt;
    let check = |label: &str, p: &Path| {
        if let Ok(meta) = std::fs::metadata(p) {
            let mode = meta.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                tracing::warn!(
                    "[Security] {label} ({}) has overly permissive mode {mode:04o}; recommend chmod 600",
                    p.display()
                );
            }
        }
    };
    check("config file", config_path);
    if config.tuic().enabled() {
        check("[tuic].key_path", Path::new(config.tuic().key_path()));
    }
    if config.trojan().enabled() {
        check("[trojan].key_path", Path::new(config.trojan().key_path()));
    }
}

fn check_config_and_certs(path: &Path) -> Result<Vec<String>> {
    ServerManager::validate_config_and_certs(path)
}

fn run_server(config: Arc<config::Config>, config_path: PathBuf) -> Result<()> {
    let num_threads = config.runtime().worker_threads().unwrap_or_else(|| {
        std::thread::available_parallelism()
            .map(std::num::NonZeroUsize::get)
            .unwrap_or(1)
    });
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(num_threads)
        .thread_name("iway-worker")
        .event_interval(31)
        .enable_all()
        .build()
        .context("Failed to build tokio runtime")?;

    let pending_relaunch =
        runtime.block_on(async_main(config, config_path.clone(), num_threads))?;
    // Fully drop the Tokio runtime and all worker threads/sockets before spawning a
    // replacement process on Windows so ports are guaranteed released before bind.
    drop(runtime);

    #[cfg(all(windows, feature = "monitor"))]
    if let Some((exe_path, backup_path)) = pending_relaunch {
        info!("Launching updated binary {}", exe_path.display());
        match std::process::Command::new(&exe_path)
            .arg("--")
            .arg(&config_path)
            .spawn()
        {
            Ok(mut child) => {
                // Watch briefly for immediate startup crashes (e.g. bind/runtime error after
                // `--check`) so we can automatically roll back to the previous working binary.
                let mut crashed = None;
                for _ in 0..15 {
                    std::thread::sleep(std::time::Duration::from_millis(100));
                    match child.try_wait() {
                        Ok(Some(status)) => {
                            if !status.success() {
                                crashed = Some(status);
                            }
                            break;
                        }
                        Ok(None) => {}
                        Err(_) => break,
                    }
                }
                if let Some(status) = crashed {
                    error!(
                        "Updated binary {} exited immediately with {status}; rolling back from {}",
                        exe_path.display(),
                        backup_path.display()
                    );
                    if let Err(rb_err) = iway::updater::rollback_executable(&exe_path, &backup_path)
                    {
                        error!("Rollback failed: {rb_err:#}");
                    } else if let Err(spawn_err) = std::process::Command::new(&exe_path)
                        .arg("--")
                        .arg(&config_path)
                        .spawn()
                    {
                        error!("Failed to relaunch rolled-back binary: {spawn_err}");
                    }
                    anyhow::bail!("Updated binary exited prematurely with {status}");
                }
            }
            Err(err) => {
                error!(
                    "Failed to launch updated binary {} ({err}); rolling back from {}",
                    exe_path.display(),
                    backup_path.display()
                );
                if let Err(rb_err) = iway::updater::rollback_executable(&exe_path, &backup_path) {
                    error!("Rollback failed: {rb_err:#}");
                } else if let Err(spawn_err) = std::process::Command::new(&exe_path)
                    .arg("--")
                    .arg(&config_path)
                    .spawn()
                {
                    error!("Failed to relaunch rolled-back binary: {spawn_err}");
                }
                return Err(err).with_context(|| {
                    format!("Failed to launch updated binary {}", exe_path.display())
                });
            }
        }
    }
    #[cfg(not(all(windows, feature = "monitor")))]
    let _ = pending_relaunch;

    Ok(())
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

    let config = match load_config(&config_path) {
        Ok(cfg) => Arc::new(cfg),
        Err(e) => {
            eprintln!("Application error: {e:#}");
            return std::process::ExitCode::FAILURE;
        }
    };

    #[cfg(all(unix, feature = "monitor"))]
    let supervisor_disabled = env::var("IWAY_NO_SUPERVISOR")
        .ok()
        .is_some_and(|v| matches!(v.trim(), "1" | "true" | "TRUE" | "yes" | "YES"));
    #[cfg(all(unix, feature = "monitor"))]
    if config.monitor().enabled()
        && !supervisor_disabled
        && !iway::updater::supervisor::is_supervised_worker()
    {
        return iway::updater::supervisor::run_supervisor(
            &config_path,
            config.runtime().shutdown_grace_period(),
        );
    }

    let _log_guard = init_logger();
    info!(
        "Starting iWay v{} (commit {})",
        iway::VERSION,
        iway::GIT_COMMIT
    );
    #[cfg(unix)]
    warn_loose_secret_permissions(&config_path, &config);

    if let Err(e) = run_server(config, config_path) {
        error!("Application error: {e:#}");
        return std::process::ExitCode::FAILURE;
    }

    std::process::ExitCode::SUCCESS
}

/// Periodically checks TLS certificate/key file identities and hot-reloads on renewal.
fn spawn_cert_watcher(
    server_manager: Arc<ServerManager>,
    cert_interval_rx: watch::Receiver<Duration>,
    stop: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        run_dynamic_interval(cert_interval_rx, stop, || {
            let mgr = Arc::clone(&server_manager);
            async move {
                mgr.reload_certificates_if_changed().await;
            }
        })
        .await;
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StopReason {
    Shutdown,
    #[cfg(all(unix, feature = "monitor"))]
    UpgradeDrain,
}

async fn async_main(
    config: Arc<config::Config>,
    config_path: PathBuf,
    worker_threads: usize,
) -> Result<Option<(PathBuf, PathBuf)>> {
    let start_time = Instant::now();

    #[cfg(all(unix, feature = "monitor"))]
    let mut supervisor_bridge = iway::updater::supervisor::WorkerSupervisorBridge::from_env()?;

    #[cfg(all(windows, feature = "monitor"))]
    let (windows_relaunch, windows_upgrade_stop) = {
        iway::updater::cleanup_stale_update_files();
        // Retry once after 3s so `iway.exe.bak` is cleaned up once a parent process exits its
        // 1.5s startup-watch window and releases the mapped executable image on Windows.
        tokio::spawn(async {
            tokio::time::sleep(Duration::from_secs(3)).await;
            let _ = tokio::task::spawn_blocking(iway::updater::cleanup_stale_update_files).await;
        });
        (
            Arc::new(parking_lot::Mutex::new(None::<(PathBuf, PathBuf)>)),
            CancellationToken::new(),
        )
    };

    let options = {
        #[cfg(all(unix, feature = "monitor"))]
        {
            let handoff = supervisor_bridge.as_ref().map(|b| b.handoff_callback());
            let (quic_generation, quic_dual_gen_upgrade) =
                iway::updater::supervisor::worker_quic_generation_from_env();
            let updater = Arc::new(iway::updater::UpdateManager::new(
                Some(config_path.clone()),
                handoff,
            ));
            ServerOptions {
                allow_reuse_port: supervisor_bridge.is_some(),
                quic_generation,
                quic_dual_gen_upgrade,
                updater: Some(updater),
            }
        }
        #[cfg(all(windows, feature = "monitor"))]
        {
            let handoff = iway::updater::supervisor::windows_handoff_callback(
                Arc::clone(&windows_relaunch),
                windows_upgrade_stop.clone(),
            );
            let updater = Arc::new(iway::updater::UpdateManager::new(
                Some(config_path.clone()),
                Some(handoff),
            ));
            ServerOptions {
                allow_reuse_port: false,
                quic_generation: 0,
                quic_dual_gen_upgrade: false,
                updater: Some(updater),
            }
        }
        #[cfg(not(feature = "monitor"))]
        {
            ServerOptions::default()
        }
    };

    let (shutdown_tx, shutdown_rx) = watch::channel(());
    let server_manager = Arc::new(ServerManager::new_with_options(
        Arc::clone(&config),
        Some(shutdown_rx),
        options,
    )?);
    server_manager.metrics().set_worker_threads(worker_threads);
    #[cfg(all(unix, feature = "monitor"))]
    if let Some(bridge) = supervisor_bridge.as_ref() {
        bridge.attach_metrics(server_manager.metrics());
    }

    server_manager.init().await?;
    info!(
        "ServerManager: Servers initialized in {:?}",
        start_time.elapsed()
    );

    #[cfg(unix)]
    let (mut sigterm, mut sigint, mut sighup) = {
        use tokio::signal::unix::{SignalKind, signal};
        (
            signal(SignalKind::terminate()).context("Failed to install SIGTERM handler")?,
            signal(SignalKind::interrupt()).context("Failed to install SIGINT handler")?,
            signal(SignalKind::hangup()).context("Failed to install SIGHUP handler")?,
        )
    };

    let cert_watcher_stop = CancellationToken::new();
    let mut cert_watcher = None;
    #[cfg_attr(not(all(unix, feature = "monitor")), allow(unused_labels))]
    let run_result = 'run: {
        match server_manager.start().await {
            Ok(_) => {
                info!(
                    "ServerManager: Servers started in {:?}",
                    start_time.elapsed()
                );
                #[cfg(all(unix, feature = "monitor"))]
                let ready_res = if let Some(bridge) = supervisor_bridge.as_mut() {
                    bridge
                        .notify_ready()
                        .await
                        .map(|()| match bridge.take_receivers() {
                            Some((drain, solo)) => (Some(drain), Some(solo)),
                            None => (None, None),
                        })
                } else {
                    Ok((None, None))
                };
                #[cfg(all(unix, feature = "monitor"))]
                let (drain_rx, solo_rx) = match ready_res {
                    Ok(pair) => pair,
                    Err(err) => {
                        // Return through `run_result` so `server_manager.stop().await` still runs.
                        break 'run Err(err);
                    }
                };
                let (cert_interval_tx, cert_interval_rx) =
                    watch::channel(config.security().cert_check_interval());
                cert_watcher = Some(spawn_cert_watcher(
                    Arc::clone(&server_manager),
                    cert_interval_rx,
                    cert_watcher_stop.clone(),
                ));
                run_signal_loop(
                    &server_manager,
                    &config_path,
                    &cert_interval_tx,
                    #[cfg(unix)]
                    &mut sigterm,
                    #[cfg(unix)]
                    &mut sigint,
                    #[cfg(unix)]
                    &mut sighup,
                    #[cfg(all(unix, feature = "monitor"))]
                    drain_rx,
                    #[cfg(all(unix, feature = "monitor"))]
                    solo_rx,
                    #[cfg(all(windows, feature = "monitor"))]
                    windows_upgrade_stop,
                )
                .await
            }
            Err(err) => Err(err),
        }
    };

    let stop_time = Instant::now();
    cert_watcher_stop.cancel();
    if let Some(mut watcher) = cert_watcher
        && tokio::time::timeout(Duration::from_secs(2), &mut watcher)
            .await
            .is_err()
    {
        watcher.abort();
    }

    let stop_result = match &run_result {
        #[cfg(all(unix, feature = "monitor"))]
        Ok(StopReason::UpgradeDrain) => {
            let drain_timeout = config.runtime().upgrade_drain_timeout();
            info!(
                "Replacement worker is ready; draining active connections (max {:?})",
                drain_timeout
            );
            let hard_shutdown = server_manager.shutdown_token();
            let sig_guard = tokio::spawn(async move {
                tokio::select! {
                    _ = sigterm.recv() => {
                        info!("Received SIGTERM during upgrade drain; accelerating shutdown");
                        hard_shutdown.cancel();
                    }
                    _ = sigint.recv() => {
                        info!("Received SIGINT during upgrade drain; accelerating shutdown");
                        hard_shutdown.cancel();
                    }
                    _ = hard_shutdown.cancelled() => {}
                }
            });
            let drain_telemetry_stop = CancellationToken::new();
            let drain_telemetry_task = supervisor_bridge.take().map(|bridge| {
                let metrics = server_manager.metrics();
                let stop = drain_telemetry_stop.clone();
                tokio::spawn(async move {
                    bridge.run_drain_telemetry_loop(metrics, stop).await;
                })
            });
            let res = server_manager.drain_for_upgrade(drain_timeout).await;
            drain_telemetry_stop.cancel();
            if let Some(mut task) = drain_telemetry_task
                && tokio::time::timeout(Duration::from_secs(2), &mut task)
                    .await
                    .is_err()
            {
                task.abort();
            }
            let _ = shutdown_tx.send(());
            server_manager.shutdown_token().cancel();
            sig_guard.abort();
            let _ = sig_guard.await;
            res
        }
        Ok(StopReason::Shutdown) => {
            let _ = shutdown_tx.send(());
            server_manager.shutdown_token().cancel();
            info!("Received shutdown signal, stopping servers...");
            server_manager.stop().await
        }
        Err(_) => {
            let _ = shutdown_tx.send(());
            server_manager.shutdown_token().cancel();
            server_manager.stop().await
        }
    };

    if let Err(run_err) = run_result {
        if let Err(stop_err) = stop_result {
            error!("Failed to stop servers during cleanup: {stop_err:#}");
        }
        return Err(run_err);
    }
    stop_result?;

    info!(
        "ServerManager: Servers stopped in {:?}",
        stop_time.elapsed()
    );

    #[cfg(all(windows, feature = "monitor"))]
    {
        Ok(windows_relaunch.lock().take())
    }
    #[cfg(not(all(windows, feature = "monitor")))]
    {
        Ok(None)
    }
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
                .save_new_to_file(path)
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

#[allow(clippy::too_many_arguments)]
async fn run_signal_loop(
    server_manager: &ServerManager,
    config_path: &Path,
    cert_interval_tx: &watch::Sender<std::time::Duration>,
    #[cfg(unix)] sigterm: &mut tokio::signal::unix::Signal,
    #[cfg(unix)] sigint: &mut tokio::signal::unix::Signal,
    #[cfg(unix)] sighup: &mut tokio::signal::unix::Signal,
    #[cfg(all(unix, feature = "monitor"))] mut drain_rx: Option<tokio::sync::oneshot::Receiver<()>>,
    #[cfg(all(unix, feature = "monitor"))] mut solo_rx: Option<tokio::sync::mpsc::Receiver<()>>,
    #[cfg(all(windows, feature = "monitor"))] upgrade_stop: CancellationToken,
) -> Result<StopReason> {
    #[cfg(unix)]
    {
        use tracing::warn;

        let mut sighup_active = true;
        loop {
            #[cfg(feature = "monitor")]
            let drain_fut = async {
                match &mut drain_rx {
                    Some(rx) => rx.await.is_ok(),
                    None => std::future::pending().await,
                }
            };
            #[cfg(not(feature = "monitor"))]
            let drain_fut = std::future::pending::<bool>();

            #[cfg(feature = "monitor")]
            let solo_fut = async {
                match &mut solo_rx {
                    Some(rx) => rx.recv().await.is_some(),
                    None => std::future::pending().await,
                }
            };
            #[cfg(not(feature = "monitor"))]
            let solo_fut = std::future::pending::<bool>();

            tokio::select! {
                _ = sigterm.recv() => {
                    info!("Received SIGTERM signal, shutting down");
                    return Ok(StopReason::Shutdown);
                }
                _ = sigint.recv() => {
                    info!("Received SIGINT signal, shutting down");
                    return Ok(StopReason::Shutdown);
                }
                should_drain = drain_fut => {
                    #[cfg(feature = "monitor")]
                    {
                        if should_drain {
                            return Ok(StopReason::UpgradeDrain);
                        }
                        warn!(
                            "Supervisor IPC channel closed unexpectedly without DRAIN; shutting down worker to prevent split-brain"
                        );
                        return Ok(StopReason::Shutdown);
                    }
                    #[cfg(not(feature = "monitor"))]
                    {
                        let _ = should_drain;
                    }
                }
                solo_event = solo_fut => {
                    #[cfg(feature = "monitor")]
                    {
                        if solo_event {
                            server_manager.finalize_quic_solo().await;
                        } else {
                            solo_rx = None;
                        }
                    }
                    #[cfg(not(feature = "monitor"))]
                    {
                        let _ = solo_event;
                    }
                }
                sig = sighup.recv(), if sighup_active => {
                    if sig.is_none() {
                        sighup_active = false;
                        continue;
                    }
                    info!("Received SIGHUP signal, reloading configuration from {}", config_path.display());
                    let path = config_path.to_path_buf();
                    let reload_fut = async {
                        let load_res = tokio::task::spawn_blocking(move || config::Config::from_file(&path))
                            .await
                            .context("SIGHUP config reload task panicked")?;
                        match load_res {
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
                        Ok::<(), anyhow::Error>(())
                    };
                    tokio::select! {
                        biased;
                        _ = sigterm.recv() => {
                            info!("Received SIGTERM signal during reload, shutting down");
                            return Ok(StopReason::Shutdown);
                        }
                        _ = sigint.recv() => {
                            info!("Received SIGINT signal during reload, shutting down");
                            return Ok(StopReason::Shutdown);
                        }
                        res = reload_fut => {
                            res?;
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

        #[cfg(feature = "monitor")]
        let upgrade_fut = upgrade_stop.cancelled();
        #[cfg(not(feature = "monitor"))]
        let upgrade_fut = std::future::pending::<()>();

        tokio::select! {
            _ = ctrl_c.recv() => info!("Received Ctrl+C signal, shutting down"),
            _ = ctrl_break.recv() => info!("Received Ctrl+Break signal, shutting down"),
            _ = upgrade_fut => info!("Upgrade requested; shutting down before relaunching updated binary"),
        }
        Ok(StopReason::Shutdown)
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
        assert_eq!(
            parse_cli_args(vec!["--".into(), "-weird.toml".into()]).unwrap(),
            CliAction::Run(PathBuf::from("-weird.toml"))
        );
        assert!(parse_cli_args(vec!["--unknown".into()]).is_err());
        assert!(parse_cli_args(vec!["--version".into(), "--unknown".into()]).is_err());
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

    #[test]
    fn format_offset_datetime_matches_rfc3339_space_style() {
        let utc = time::Date::from_calendar_date(2026, time::Month::December, 25)
            .unwrap()
            .with_time(time::Time::from_hms(8, 16, 41).unwrap())
            .assume_utc();

        let format_with = |offset: UtcOffset| {
            let mut buf = String::new();
            format_offset_datetime(utc.to_offset(offset), &mut buf).unwrap();
            buf
        };

        assert_eq!(format_with(UtcOffset::UTC), "2026-12-25 08:16:41+00:00");
        assert_eq!(
            format_with(UtcOffset::from_hms(8, 0, 0).unwrap()),
            "2026-12-25 16:16:41+08:00"
        );
        assert_eq!(
            format_with(UtcOffset::from_hms(-5, -30, 0).unwrap()),
            "2026-12-25 02:46:41-05:30"
        );
        assert_eq!(
            format_with(UtcOffset::from_hms(0, -30, 0).unwrap()),
            "2026-12-25 07:46:41-00:30"
        );
    }
}
