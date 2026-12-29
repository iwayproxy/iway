use std::{
    net::SocketAddr,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use anyhow::{Context, Error, Result, bail};
#[cfg(feature = "monitor")]
use monitor::MonitorServer;
use tokio::sync::{Mutex, Semaphore, watch::Receiver};
use tokio::task::{JoinHandle, JoinSet};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};
use trojan::TrojanServer;
use tuic::TuicServer;

use crate::metrics::{ServerMetrics, UserLimits};
use crate::net::dns::DnsResolver;
use crate::runtime::AppContext;
use crate::server::tls::{TlsCertManager, cert_remaining_days};

#[cfg(feature = "monitor")]
mod monitor;
#[doc(hidden)]
pub mod resolver;
#[doc(hidden)]
pub mod tls;
mod trojan;
mod tuic;
#[doc(hidden)]
pub use crate::net::quic_udp::wrap_fast_quic_udp_socket;
#[doc(hidden)]
pub use tuic::{build_tuic_endpoint_config, build_tuic_transport_config};

/// Resolves the active `SO_REUSEPORT` shard count: uses `requested.max(1)` on Linux where the
/// kernel balances traffic across shards by 4-tuple hash, and falls back to `1` on other OSes.
fn resolve_reuse_port_shards(requested: usize, server_label: &str, shard_kind: &str) -> usize {
    let requested = requested.max(1);
    #[cfg(target_os = "linux")]
    {
        let _ = (server_label, shard_kind);
        requested
    }
    #[cfg(not(target_os = "linux"))]
    {
        if requested > 1 {
            tracing::warn!(
                "[{server_label}] SO_REUSEPORT multi-{shard_kind} sharding requires Linux kernel load-balancing; falling back to 1 {shard_kind}"
            );
        }
        1
    }
}

/// Optional runtime wiring for `ServerManager` (rolling-upgrade `SO_REUSEPORT` binding and
/// Monitor self-update integration).
#[derive(Default)]
pub struct ServerOptions {
    /// Enables `SO_REUSEPORT` even on single-shard listeners/endpoints so a newly spawned
    /// supervised worker can bind the same addresses before the previous worker drains.
    pub allow_reuse_port: bool,
    /// Alternating QUIC DCID generation bit (`0` or `1`) used with Linux `SO_ATTACH_REUSEPORT_CBPF`.
    pub quic_generation: u8,
    /// When `true` on Linux, attaches the dual-generation cBPF filter routing Long Header
    /// handshakes to this replacement worker while preserving old-gen 1-RTT QUIC streams.
    pub quic_dual_gen_upgrade: bool,
    #[cfg(feature = "monitor")]
    pub updater: Option<Arc<crate::updater::UpdateManager>>,
}

/// Binds `SO_REUSEPORT` shards for a server, resolving ephemeral `:0` ports on shard 0 so
/// subsequent shards share the exact same OS-assigned port.
pub(super) fn bind_reuse_port_shards<T, F>(
    requested: usize,
    addr: SocketAddr,
    force_reuse_port: bool,
    server_label: &str,
    shard_kind: &str,
    mut bind_one: F,
) -> Result<Vec<T>>
where
    F: FnMut(usize, SocketAddr, bool, usize) -> Result<(T, Option<SocketAddr>)>,
{
    let count = resolve_reuse_port_shards(requested, server_label, shard_kind);
    let reuse_port = count > 1 || force_reuse_port;
    let mut bind_addr = addr;
    let mut shards = Vec::with_capacity(count);
    for idx in 0..count {
        let (shard, resolved_addr) = bind_one(idx, bind_addr, reuse_port, count)?;
        if idx == 0
            && bind_addr.port() == 0
            && let Some(actual) = resolved_addr
        {
            bind_addr = actual;
        }
        shards.push(shard);
    }
    Ok(shards)
}

/// Pauses accepting while `slots` has 0 free permits so kernel backlogs absorb bursts without
/// hoarding permits across idle `accept()` calls on multi-shard `SO_REUSEPORT` listeners.
/// Returns `true` when ready to accept, or `false` if shutdown was signalled.
pub(super) async fn wait_for_connection_slot(
    slots: &Semaphore,
    connections: &mut JoinSet<()>,
    shutdown: &CancellationToken,
    server_label: &str,
) -> bool {
    while slots.available_permits() == 0 {
        tokio::select! {
            biased;
            _ = shutdown.cancelled() => return false,
            Some(result) = connections.join_next(), if !connections.is_empty() => {
                if let Err(error) = result {
                    debug!("[{server_label}] Connection task failed: {error}");
                }
            }
            permit = slots.acquire() => return permit.is_ok(),
        }
    }
    true
}

/// Waits up to `grace_period` for active connection tasks to finish, then aborts and reaps
/// any remaining tasks so shutdown always completes in bounded time.
pub(super) async fn drain_connections(
    connections: &mut JoinSet<()>,
    grace_period: Duration,
    server_label: &str,
) {
    let drain = async {
        while let Some(result) = connections.join_next().await {
            if let Err(error) = result {
                debug!("[{server_label}] Connection task failed during shutdown: {error}");
            }
        }
    };
    if tokio::time::timeout(grace_period, drain).await.is_err() {
        connections.abort_all();
        while connections.join_next().await.is_some() {}
        info!("[{server_label}] Aborted connections after shutdown grace period");
    }
}

/// Drains active connections up to `drain_timeout`, or cuts over immediately to `hard_grace`
/// if `hard_shutdown` is cancelled (e.g. `SIGTERM` received while draining an upgrade).
pub(super) async fn drain_connections_for_upgrade(
    connections: &mut JoinSet<()>,
    drain_timeout: Duration,
    hard_shutdown: &CancellationToken,
    hard_grace: Duration,
    server_label: &str,
) {
    let deadline = tokio::time::sleep(drain_timeout);
    tokio::pin!(deadline);
    loop {
        if connections.is_empty() {
            info!("[{server_label}] All active connections drained cleanly");
            return;
        }
        tokio::select! {
            biased;
            res = connections.join_next() => match res {
                Some(Ok(())) => {}
                Some(Err(error)) => {
                    debug!("[{server_label}] Connection task failed during upgrade drain: {error}");
                }
                None => {
                    info!("[{server_label}] All active connections drained cleanly");
                    return;
                }
            },
            _ = hard_shutdown.cancelled() => {
                drain_connections(connections, hard_grace, server_label).await;
                return;
            }
            _ = &mut deadline => {
                connections.abort_all();
                while connections.join_next().await.is_some() {}
                info!(
                    "[{server_label}] Aborted remaining connections after upgrade drain timeout ({drain_timeout:?})"
                );
                return;
            }
        }
    }
}

/// Awaits every handle in `handles` and returns the first error encountered (if any).
pub(super) async fn join_all_first_error<T>(
    handles: impl IntoIterator<Item = JoinHandle<Result<T, Error>>>,
    panic_context: &'static str,
) -> Result<(), Error> {
    let mut first_error = None;
    for handle in handles {
        let outcome = match handle.await {
            Ok(Ok(_)) => Ok(()),
            Ok(Err(err)) => Err(err),
            Err(err) => Err(Error::from(err).context(panic_context)),
        };
        if let Err(err) = outcome
            && first_error.is_none()
        {
            first_error = Some(err);
        }
    }
    match first_error {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

/// Typed staged hot-reload state returned by `ManagedServer::prepare_reload` and consumed
/// infallibly by `ManagedServer::commit_reload` (compile-time exhaustiveness, no `Any` downcasts).
enum StagedReload {
    Tuic(tuic::StagedTuicReload),
    Trojan(trojan::StagedTrojanReload),
    #[cfg(feature = "monitor")]
    Monitor(monitor::StagedMonitorReload),
    #[cfg(test)]
    Mock,
}

#[cfg(test)]
struct MockServer {
    name: &'static str,
    fail_init: bool,
    fail_start: bool,
    fail_stop: bool,
    stop_delay: Option<Duration>,
    status: ServerStatus,
}

/// Closed set of concrete server subsystems managed by `ServerManager`.
/// Static enum dispatch avoids `async-trait` future boxing and `Box<dyn Any>` reload downcasts.
enum ManagedServer {
    Tuic(Box<TuicServer>),
    Trojan(Box<TrojanServer>),
    #[cfg(feature = "monitor")]
    Monitor(Box<MonitorServer>),
    #[cfg(test)]
    Mock(MockServer),
}

impl ManagedServer {
    fn name(&self) -> &'static str {
        match self {
            Self::Tuic(s) => s.name(),
            Self::Trojan(s) => s.name(),
            #[cfg(feature = "monitor")]
            Self::Monitor(s) => s.name(),
            #[cfg(test)]
            Self::Mock(s) => s.name,
        }
    }

    async fn init(&mut self) -> Result<Instant, Error> {
        match self {
            Self::Tuic(s) => s.init().await,
            Self::Trojan(s) => s.init().await,
            #[cfg(feature = "monitor")]
            Self::Monitor(s) => s.init().await,
            #[cfg(test)]
            Self::Mock(s) => {
                if s.fail_init {
                    bail!("init failed");
                }
                let now = Instant::now();
                s.status = ServerStatus::Initialized(now);
                Ok(now)
            }
        }
    }

    async fn start(&mut self) -> Result<Instant, Error> {
        match self {
            Self::Tuic(s) => s.start().await,
            Self::Trojan(s) => s.start().await,
            #[cfg(feature = "monitor")]
            Self::Monitor(s) => s.start().await,
            #[cfg(test)]
            Self::Mock(s) => {
                if s.fail_start {
                    bail!("start failed");
                }
                let now = Instant::now();
                s.status = ServerStatus::Running(now);
                Ok(now)
            }
        }
    }

    async fn stop(&mut self) -> Result<Instant, Error> {
        match self {
            Self::Tuic(s) => s.stop().await,
            Self::Trojan(s) => s.stop().await,
            #[cfg(feature = "monitor")]
            Self::Monitor(s) => s.stop().await,
            #[cfg(test)]
            Self::Mock(s) => {
                if let Some(delay) = s.stop_delay {
                    tokio::time::sleep(delay).await;
                }
                if s.fail_stop {
                    bail!("stop failed");
                }
                let now = Instant::now();
                s.status = ServerStatus::Stopped(now);
                Ok(now)
            }
        }
    }

    async fn drain_for_upgrade(&mut self, drain_timeout: Duration) -> Result<Instant, Error> {
        match self {
            Self::Tuic(s) => s.drain_for_upgrade(drain_timeout).await,
            Self::Trojan(s) => s.drain_for_upgrade(drain_timeout).await,
            #[cfg(feature = "monitor")]
            Self::Monitor(s) => s.stop().await,
            #[cfg(test)]
            Self::Mock(_) => self.stop().await,
        }
    }

    fn finalize_quic_solo(&mut self) {
        if let Self::Tuic(s) = self {
            s.reattach_solo_cbpf();
        }
    }

    #[allow(dead_code)]
    fn status(&self) -> &ServerStatus {
        match self {
            Self::Tuic(s) => s.status(),
            Self::Trojan(s) => s.status(),
            #[cfg(feature = "monitor")]
            Self::Monitor(s) => s.status(),
            #[cfg(test)]
            Self::Mock(s) => &s.status,
        }
    }

    async fn prepare_reload(&self, config: &crate::config::Config) -> Result<StagedReload, Error> {
        match self {
            Self::Tuic(s) => s.prepare_reload(config).await.map(StagedReload::Tuic),
            Self::Trojan(s) => s.prepare_reload(config).await.map(StagedReload::Trojan),
            #[cfg(feature = "monitor")]
            Self::Monitor(s) => s.prepare_reload(config).await.map(StagedReload::Monitor),
            #[cfg(test)]
            Self::Mock(_) => Ok(StagedReload::Mock),
        }
    }

    fn commit_reload(&mut self, staged: StagedReload) {
        match (self, staged) {
            (Self::Tuic(s), StagedReload::Tuic(u)) => s.commit_reload(u),
            (Self::Trojan(s), StagedReload::Trojan(u)) => s.commit_reload(u),
            #[cfg(feature = "monitor")]
            (Self::Monitor(s), StagedReload::Monitor(u)) => s.commit_reload(u),
            #[cfg(test)]
            (Self::Mock(_), StagedReload::Mock) => {}
            _ => unreachable!(
                "ServerManager::reload_config zips each server with its own staged reload"
            ),
        }
    }

    async fn reload_cert_if_changed(&mut self) -> Result<bool, Error> {
        match self {
            Self::Tuic(s) => s.reload_cert_if_changed().await,
            Self::Trojan(s) => s.reload_cert_if_changed().await,
            #[cfg(feature = "monitor")]
            Self::Monitor(_) => Ok(false),
            #[cfg(test)]
            Self::Mock(_) => Ok(false),
        }
    }
}

pub struct ServerManager {
    servers: Vec<Arc<Mutex<ManagedServer>>>,
    app: Arc<AppContext>,
    /// Immutable config snapshot from startup used for restart-required diff warnings and
    /// determining which protocol servers are actually running.
    startup_config: Arc<crate::config::Config>,
    active_config: parking_lot::RwLock<Arc<crate::config::Config>>,
    control_lock: Mutex<()>,
    stopped: AtomicBool,
    shutdown: CancellationToken,
    shutdown_rx: Mutex<Option<Receiver<()>>>,
    shutdown_bridge: Mutex<Option<JoinHandle<()>>>,
}

fn format_cert_expiry_status(expires: Option<u64>) -> String {
    let Some(ts) = expires else {
        return "unknown".to_string();
    };
    match cert_remaining_days(ts) {
        None => format!("{ts} [WARNING: certificate expired]"),
        Some(days) => format!("{ts} ({days}d remaining)"),
    }
}

fn configure_user_limits(
    metrics: &ServerMetrics,
    running: &crate::config::Config,
    config: &crate::config::Config,
) {
    let mut entries = Vec::new();
    if running.tuic().enabled() {
        for user in config.tuic().users() {
            if let Ok(id) = uuid::Uuid::parse_str(user.uuid()) {
                entries.push((
                    id.to_string(),
                    UserLimits {
                        tuic_admin: user.is_admin(),
                        trojan_admin: false,
                        max_connections: user.max_connections(),
                        max_bytes_per_sec: user.max_bytes_per_sec(),
                    },
                ));
            }
        }
    }
    if running.trojan().enabled() {
        for user in config.trojan().users() {
            let id =
                crate::config::TrojanConfig::canonicalize_user_id(user.uuid(), user.password());
            entries.push((
                id,
                UserLimits {
                    tuic_admin: false,
                    trojan_admin: user.is_admin(),
                    max_connections: user.max_connections(),
                    max_bytes_per_sec: user.max_bytes_per_sec(),
                },
            ));
        }
    }
    metrics.users().configure_limits(entries);
}

impl ServerManager {
    /// Preflight check: parses and validates the config file, ensures at least one server is
    /// enabled, verifies TLS certificate/key pairs for enabled TLS servers, and returns a
    /// human-readable summary of each enabled subsystem.
    pub fn validate_config_and_certs(path: &Path) -> Result<Vec<String>> {
        let config = crate::config::Config::from_file(path)
            .with_context(|| format!("Failed to validate configuration from {}", path.display()))?;
        if !config.any_server_enabled() {
            bail!(
                "Configuration is valid TOML, but no servers (tuic, trojan, monitor) are enabled"
            );
        }

        let mut summary = Vec::new();

        if config.tuic().enabled() {
            let expires = TlsCertManager::validate_pair(
                Path::new(config.tuic().cert_path()),
                Path::new(config.tuic().key_path()),
            )
            .context("[tuic] invalid TLS certificate/key")?;
            summary.push(format!(
                "TUIC v5: listen={}, users={}, udp_endpoints={}, cert_expires={}",
                config.tuic().server_addr(),
                config.tuic().users().len(),
                config.tuic().udp_endpoints(),
                format_cert_expiry_status(expires)
            ));
        }

        if config.trojan().enabled() {
            let expires = TlsCertManager::validate_pair(
                Path::new(config.trojan().cert_path()),
                Path::new(config.trojan().key_path()),
            )
            .context("[trojan] invalid TLS certificate/key")?;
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
            #[cfg(not(feature = "monitor"))]
            bail!(
                "Monitor server is enabled in configuration, but this binary was compiled without the 'monitor' feature"
            );
            #[cfg(feature = "monitor")]
            summary.push(format!(
                "Monitor: listen={}, theme={}",
                config.monitor().listen_addr(),
                config.monitor().theme()
            ));
        }

        summary.push(format!(
            "Security: cert_check_interval={}s (local/private forwarding restricted to admin users)",
            config.security().cert_check_interval().as_secs(),
        ));

        let deprecated = config.deprecated_fields();
        if !deprecated.is_empty() {
            summary.push(format!(
                "WARNING: Deprecated config fields ignored ({}); local/private access is now controlled per user via admin = true",
                deprecated.join(", ")
            ));
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut check_perm = |label: &str, p: &Path| {
                if let Ok(meta) = std::fs::metadata(p) {
                    let mode = meta.permissions().mode() & 0o777;
                    if mode & 0o077 != 0 {
                        summary.push(format!(
                            "WARNING: {label} ({}) has overly permissive mode {mode:04o}; recommend chmod 600",
                            p.display()
                        ));
                    }
                }
            };
            check_perm("config file", path);
            if config.tuic().enabled() {
                check_perm("[tuic].key_path", Path::new(config.tuic().key_path()));
            }
            if config.trojan().enabled() {
                check_perm("[trojan].key_path", Path::new(config.trojan().key_path()));
            }
        }

        Ok(summary)
    }

    pub fn new_with_config(
        config: Arc<crate::config::Config>,
        shutdown_rx: Option<Receiver<()>>,
    ) -> Result<Self, Error> {
        Self::new_with_options(config, shutdown_rx, ServerOptions::default())
    }

    pub fn new_with_options(
        config: Arc<crate::config::Config>,
        shutdown_rx: Option<Receiver<()>>,
        options: ServerOptions,
    ) -> Result<Self, Error> {
        config.validate().context("Invalid configuration")?;
        if !config.any_server_enabled() {
            bail!("No servers are enabled");
        }

        let outbound_bind = config
            .outbound()
            .to_bind_config()
            .context("Failed to configure outbound socket binding")?;

        let shutdown = CancellationToken::new();
        let app = Arc::new(AppContext::from_runtime_config(config.runtime()));
        app.metrics()
            .set_detailed_tracking(cfg!(feature = "monitor") && config.monitor().enabled());
        let mut servers: Vec<Arc<Mutex<ManagedServer>>> = Vec::new();

        if config.tuic().enabled() {
            let server = TuicServer::new_with_config(
                Arc::clone(&config),
                shutdown.child_token(),
                Arc::clone(&app),
                options.allow_reuse_port,
                options.quic_generation,
                options.quic_dual_gen_upgrade,
            )
            .context("Failed to create TUIC server")?;
            servers.push(Arc::new(Mutex::new(ManagedServer::Tuic(Box::new(server)))));
        }

        if config.trojan().enabled() {
            let server = TrojanServer::new_with_config(
                Arc::clone(&config),
                shutdown.child_token(),
                Arc::clone(&app),
                options.allow_reuse_port,
            )
            .context("Failed to create Trojan server")?;
            servers.push(Arc::new(Mutex::new(ManagedServer::Trojan(Box::new(
                server,
            )))));
        }

        if config.monitor().enabled() {
            #[cfg(feature = "monitor")]
            {
                let server = MonitorServer::new_with_config(
                    Arc::clone(&config),
                    shutdown.child_token(),
                    Arc::clone(&app),
                    options.allow_reuse_port,
                    options.updater,
                )
                .context("Failed to create Monitor server")?;
                servers.push(Arc::new(Mutex::new(ManagedServer::Monitor(Box::new(
                    server,
                )))));
            }
            #[cfg(not(feature = "monitor"))]
            {
                bail!(
                    "Monitor server is enabled in configuration, but this binary was compiled without the 'monitor' feature"
                );
            }
        }

        // Only install runtime configuration after every server has been constructed cleanly.
        let deprecated = config.deprecated_fields();
        if !deprecated.is_empty() {
            warn!(
                "[Config] Ignoring deprecated configuration fields ({}); local/private access is now controlled per user via admin = true",
                deprecated.join(", ")
            );
        }
        app.install_outbound_bind(outbound_bind);
        configure_user_limits(app.metrics(), &config, &config);

        Ok(Self {
            servers,
            app,
            startup_config: Arc::clone(&config),
            active_config: parking_lot::RwLock::new(config),
            control_lock: Mutex::new(()),
            stopped: AtomicBool::new(false),
            shutdown,
            shutdown_rx: Mutex::new(shutdown_rx),
            shutdown_bridge: Mutex::new(None),
        })
    }

    pub fn context(&self) -> Arc<AppContext> {
        Arc::clone(&self.app)
    }

    pub fn metrics(&self) -> Arc<ServerMetrics> {
        Arc::clone(self.app.metrics())
    }

    pub fn dns(&self) -> Arc<DnsResolver> {
        Arc::clone(self.app.dns())
    }

    pub fn shutdown_token(&self) -> CancellationToken {
        self.shutdown.clone()
    }

    pub async fn reload_config(&self, config: &crate::config::Config) -> Result<(), Error> {
        let _control_guard = self.control_lock.lock().await;
        if self.stopped.load(Ordering::Acquire) {
            bail!("Cannot reload configuration after server shutdown");
        }
        crate::net::local_ip::refresh_if_due();
        config.validate().context("Invalid reload configuration")?;

        // Phase 1: Validate every candidate subsystem and stage all external resources
        // (certs/keys) once before mutating any live state.
        let outbound_bind = config
            .outbound()
            .to_bind_config()
            .context("Failed to validate outbound socket binding")?;

        let mut staged_updates = Vec::with_capacity(self.servers.len());
        for server in &self.servers {
            let server = server.lock().await;
            let name = server.name();
            let staged = server
                .prepare_reload(config)
                .await
                .with_context(|| format!("Failed to prepare reload for server {name}"))?;
            staged_updates.push(staged);
        }

        let deprecated = config.deprecated_fields();
        if !deprecated.is_empty() {
            warn!(
                "[Config] Hot-reload ignoring deprecated configuration fields ({}); local/private access is now controlled per user via admin = true",
                deprecated.join(", ")
            );
        }

        let restart_diffs = self.startup_config.restart_required_changes(config);
        if !restart_diffs.is_empty() {
            warn!(
                "Hot-reload ignored restart-only config change(s): {} (restart iWay to apply)",
                restart_diffs.join(", ")
            );
        }

        // Phase 2: Infallibly commit validated changes atomically across all servers FIRST so
        // removed credentials cannot pass authentication after `configure_user_limits` prunes
        // their `UserStats` entries.
        self.app.install_outbound_bind(outbound_bind);
        for (server, staged) in self.servers.iter().zip(staged_updates) {
            let mut server = server.lock().await;
            server.commit_reload(staged);
        }
        configure_user_limits(self.app.metrics(), &self.startup_config, config);
        *self.active_config.write() = Arc::new(config.clone());
        Ok(())
    }

    pub async fn reload_certificates_if_changed(&self) {
        crate::net::local_ip::refresh_if_due();
        let _control_guard = self.control_lock.lock().await;
        if self.stopped.load(Ordering::Acquire) {
            return;
        }
        for server in &self.servers {
            let mut server = server.lock().await;
            let name = server.name();
            match server.reload_cert_if_changed().await {
                Ok(true) => info!("Hot-reloaded TLS certificate for {name}"),
                Ok(false) => {}
                Err(err) => {
                    warn!("Failed to hot-reload TLS certificate for {name}: {err}");
                }
            }
        }
    }

    pub async fn init(&self) -> Result<Instant, Error> {
        for server in &self.servers {
            let mut server = server.lock().await;
            let name = server.name();
            server
                .init()
                .await
                .with_context(|| format!("Failed to initialize server {name}"))?;
            info!("Server {name} initialized successfully");
        }
        Ok(Instant::now())
    }

    pub async fn start(&self) -> Result<Instant, Error> {
        if let Some(mut rx) = self.shutdown_rx.lock().await.take() {
            let token = self.shutdown.clone();
            *self.shutdown_bridge.lock().await = Some(tokio::spawn(async move {
                tokio::select! {
                    biased;
                    _ = token.cancelled() => {}
                    _ = rx.changed() => {
                        token.cancel();
                    }
                }
            }));
        }

        // Spawn start tasks for each server and wait for them to complete
        let handles: Vec<_> = self
            .servers
            .iter()
            .map(|server| {
                let server = Arc::clone(server);
                tokio::spawn(async move {
                    let mut server = server.lock().await;
                    let name = server.name();
                    server
                        .start()
                        .await
                        .with_context(|| format!("Failed to start server {name}"))
                })
            })
            .collect();

        if let Err(err) = join_all_first_error(handles, "Server start task panicked").await {
            // Stop any sibling servers that already started so a partial startup failure
            // does not leave bound sockets or accept loops running.
            if let Err(stop_err) = self.stop().await {
                warn!("Cleanup after partial server start failure returned an error: {stop_err}");
            }
            return Err(err);
        }
        Ok(Instant::now())
    }

    pub async fn stop(&self) -> Result<Instant, Error> {
        // Mark stopped and cancel shutdown before acquiring `control_lock` so background
        // watchers exit promptly and no concurrent `reload_config` can commit after stop.
        self.stopped.store(true, Ordering::Release);
        self.shutdown.cancel();
        let _control_guard = self.control_lock.lock().await;
        if let Some(bridge) = self.shutdown_bridge.lock().await.take() {
            bridge.abort();
            let _ = bridge.await;
        }

        // Stop all servers concurrently so total shutdown latency is bounded by one
        // `shutdown_grace_period` instead of the sum across enabled servers.
        let handles: Vec<_> = self
            .servers
            .iter()
            .map(|server| {
                let server = Arc::clone(server);
                tokio::spawn(async move {
                    let mut server = server.lock().await;
                    let name = server.name();
                    let res = server
                        .stop()
                        .await
                        .with_context(|| format!("Failed to stop server {name}"));
                    if res.is_ok() {
                        info!("Server {name} stopped successfully");
                    }
                    res
                })
            })
            .collect();

        join_all_first_error(handles, "Server stop task panicked").await?;
        Ok(Instant::now())
    }

    /// Enters graceful upgrade-draining mode once a replacement worker is already serving:
    /// - Trojan stops accepting new TCP connections immediately while keeping all active TCP
    ///   streams alive until they close naturally (bounded by `drain_timeout` or `SIGTERM`).
    /// - TUIC v5 drains established 1-RTT QUIC connections without dropping on Linux with cBPF
    ///   (`SO_ATTACH_REUSEPORT_CBPF`); on other platforms it sends a graceful `CONNECTION_CLOSE`
    ///   so clients reconnect to the new worker immediately.
    /// - Monitor stops accepting and disconnects SSE so browser clients reconnect to the new
    ///   worker automatically.
    pub async fn drain_for_upgrade(&self, drain_timeout: Duration) -> Result<Instant, Error> {
        self.stopped.store(true, Ordering::Release);
        let _control_guard = self.control_lock.lock().await;
        if let Some(bridge) = self.shutdown_bridge.lock().await.take() {
            bridge.abort();
            let _ = bridge.await;
        }

        let handles: Vec<_> = self
            .servers
            .iter()
            .map(|server| {
                let server = Arc::clone(server);
                tokio::spawn(async move {
                    let mut server = server.lock().await;
                    let name = server.name();
                    let res = server
                        .drain_for_upgrade(drain_timeout)
                        .await
                        .with_context(|| format!("Failed to drain server {name} for upgrade"));
                    if res.is_ok() {
                        info!("Server {name} drained for upgrade successfully");
                    }
                    res
                })
            })
            .collect();

        join_all_first_error(handles, "Server upgrade drain task panicked").await?;
        self.shutdown.cancel();
        Ok(Instant::now())
    }

    /// Re-attaches the steady-state single-generation Linux QUIC cBPF filter once any draining
    /// predecessor worker has exited (or a failed upgrade rolled back).
    pub async fn finalize_quic_solo(&self) {
        for server in &self.servers {
            let mut server = server.lock().await;
            server.finalize_quic_solo();
        }
    }
}

#[derive(Debug, PartialEq)]
pub(crate) enum ServerStatus {
    Initializing(Instant),
    Initialized(Instant),
    Running(Instant),
    Stopped(Instant),
}

impl ServerStatus {
    pub fn ensure_initialized(&self) -> Result<(), Error> {
        match self {
            Self::Initialized(_) => Ok(()),
            Self::Initializing(_) => bail!("Server is still initializing"),
            Self::Running(_) => bail!("Server is already running"),
            Self::Stopped(stopped_at) => {
                bail!("Cannot start: server was stopped at {stopped_at:?}")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manager_with_servers(servers: Vec<Arc<Mutex<ManagedServer>>>) -> ServerManager {
        let default_cfg = Arc::new(crate::config::Config::default());
        ServerManager {
            servers,
            app: Arc::new(AppContext::new()),
            startup_config: Arc::clone(&default_cfg),
            active_config: parking_lot::RwLock::new(default_cfg),
            control_lock: Mutex::new(()),
            stopped: AtomicBool::new(false),
            shutdown: CancellationToken::new(),
            shutdown_rx: Mutex::new(None),
            shutdown_bridge: Mutex::new(None),
        }
    }

    fn manager_with(server: MockServer) -> ServerManager {
        manager_with_servers(vec![Arc::new(Mutex::new(ManagedServer::Mock(server)))])
    }

    fn test_server(fail_init: bool, fail_start: bool, fail_stop: bool) -> MockServer {
        MockServer {
            name: "test",
            fail_init,
            fail_start,
            fail_stop,
            stop_delay: None,
            status: ServerStatus::Initializing(Instant::now()),
        }
    }

    #[tokio::test]
    async fn init_returns_server_errors() {
        let manager = manager_with(test_server(true, false, false));

        let error = manager.init().await.unwrap_err();

        assert!(
            error
                .to_string()
                .contains("Failed to initialize server test")
        );
    }

    #[tokio::test]
    async fn start_returns_server_errors() {
        let manager = manager_with(test_server(false, true, false));

        let error = manager.start().await.unwrap_err();

        assert!(error.to_string().contains("Failed to start server test"));
    }

    #[tokio::test]
    async fn stop_returns_server_errors() {
        let manager = manager_with(test_server(false, false, true));

        let error = manager.stop().await.unwrap_err();

        assert!(error.to_string().contains("Failed to stop server test"));
    }

    #[test]
    fn construction_rejects_empty_configuration() {
        let error =
            ServerManager::new_with_config(Arc::new(crate::config::Config::default()), None)
                .err()
                .expect("an empty configuration should not create a server manager");

        assert!(error.to_string().contains("No servers are enabled"));
    }

    #[tokio::test]
    async fn stop_runs_servers_concurrently() {
        let servers: Vec<Arc<Mutex<ManagedServer>>> = ["s1", "s2", "s3"]
            .into_iter()
            .map(|name| {
                Arc::new(Mutex::new(ManagedServer::Mock(MockServer {
                    name,
                    fail_init: false,
                    fail_start: false,
                    fail_stop: false,
                    stop_delay: Some(std::time::Duration::from_millis(80)),
                    status: ServerStatus::Running(Instant::now()),
                })))
            })
            .collect();
        let manager = manager_with_servers(servers);

        let started = Instant::now();
        manager.stop().await.unwrap();
        let elapsed = started.elapsed();
        assert!(
            elapsed < std::time::Duration::from_millis(200),
            "expected concurrent stop of 3x80ms servers to finish in <200ms, took {elapsed:?}"
        );
    }

    #[test]
    fn server_managers_isolate_dns_and_metrics_instances() {
        let cfg: crate::config::Config = toml::from_str(
            r#"
[tuic]
enabled = true
server_addr = "127.0.0.1:0"
cert_path = "server.crt"
key_path = "server.key"
"#,
        )
        .unwrap();

        let mgr_a = ServerManager::new_with_config(Arc::new(cfg.clone()), None).unwrap();
        let mgr_b = ServerManager::new_with_config(Arc::new(cfg), None).unwrap();

        assert!(!Arc::ptr_eq(&mgr_a.dns(), &mgr_b.dns()));
        assert!(!Arc::ptr_eq(&mgr_a.metrics(), &mgr_b.metrics()));
    }

    #[test]
    fn construction_validates_config_before_creating_servers() {
        let invalid_cfg: crate::config::Config = toml::from_str(
            r#"
[tuic]
enabled = true
server_addr = "127.0.0.1:0"
cert_path = "server.crt"
key_path = "server.key"

[runtime]
max_tuic_connections = 0
"#,
        )
        .unwrap();

        let err = ServerManager::new_with_config(Arc::new(invalid_cfg), None)
            .err()
            .expect("invalid runtime config must be rejected");
        assert!(format!("{err:#}").contains("[runtime].max_tuic_connections"));
    }

    #[tokio::test]
    async fn tuic_stop_is_idempotent_before_start_and_when_called_twice() {
        let cfg: crate::config::Config = toml::from_str(
            r#"
[tuic]
enabled = true
server_addr = "127.0.0.1:0"
cert_path = "server.crt"
key_path = "server.key"
"#,
        )
        .unwrap();
        let manager = ServerManager::new_with_config(Arc::new(cfg), None).unwrap();
        // Stopping before init/start (e.g. cleanup after partial failure) must succeed cleanly.
        manager.stop().await.unwrap();
        manager.stop().await.unwrap();
    }

    #[tokio::test]
    async fn partial_start_failure_stops_already_started_siblings() {
        let ok_server = Arc::new(Mutex::new(ManagedServer::Mock(MockServer {
            name: "ok-sibling",
            fail_init: false,
            fail_start: false,
            fail_stop: false,
            stop_delay: None,
            status: ServerStatus::Initialized(Instant::now()),
        })));
        let failing_server = Arc::new(Mutex::new(ManagedServer::Mock(MockServer {
            name: "failing-sibling",
            fail_init: false,
            fail_start: true,
            fail_stop: false,
            stop_delay: None,
            status: ServerStatus::Initialized(Instant::now()),
        })));
        let manager = manager_with_servers(vec![Arc::clone(&ok_server), failing_server]);

        let err = manager.start().await.unwrap_err();
        assert!(
            err.to_string()
                .contains("Failed to start server failing-sibling")
        );
        assert!(
            matches!(ok_server.lock().await.status(), ServerStatus::Stopped(_)),
            "already-started sibling must be stopped on partial start failure"
        );
    }

    #[tokio::test]
    async fn reload_config_is_rejected_after_stop() {
        let cfg: crate::config::Config = toml::from_str(
            r#"
[tuic]
enabled = true
server_addr = "127.0.0.1:0"
cert_path = "server.crt"
key_path = "server.key"
"#,
        )
        .unwrap();
        let manager = ServerManager::new_with_config(Arc::new(cfg.clone()), None).unwrap();
        manager.stop().await.unwrap();

        let err = manager.reload_config(&cfg).await.unwrap_err();
        assert!(err.to_string().contains("after server shutdown"));
    }

    #[test]
    fn validate_config_and_certs_reports_deprecated_v49_fields_as_warning() {
        let dir = std::env::temp_dir().join(format!(
            "iway-check-deprecated-{}-{}",
            std::process::id(),
            crate::common::unix_now_secs()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.toml");
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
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
        let monitor_enabled = cfg!(feature = "monitor");
        std::fs::write(
            &path,
            format!(
                r#"
[tuic]
enabled = true
server_addr = "127.0.0.1:0"
cert_path = "{cert_path}"
key_path = "{key_path}"

[monitor]
enabled = {monitor_enabled}
listen_addr = "127.0.0.1:9090"
auth_token = "legacy-secret"

[security]
auto_ban_enabled = true
block_private_outbound = true

[outbound]
direct_cidrs = ["127.0.0.1/32"]
"#
            ),
        )
        .unwrap();

        let lines = ServerManager::validate_config_and_certs(&path).unwrap();
        assert!(
            lines.iter().any(|l| {
                l.contains("WARNING: Deprecated config fields ignored")
                    && l.contains("monitor.auth_token")
                    && l.contains("security.auto_ban_enabled")
                    && l.contains("outbound.direct_cidrs")
            }),
            "expected deprecated-fields warning in --check summary, got: {lines:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
