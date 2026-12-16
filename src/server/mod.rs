use std::{
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::{Context, Error, Result, bail};
use async_trait::async_trait;
use monitor::MonitorServer;
use tokio::sync::{Mutex, Semaphore, watch::Receiver};
use tokio::task::{JoinHandle, JoinSet};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info};
use trojan::TrojanServer;
use tuic::TuicServer;

use crate::metrics::ServerMetrics;

mod monitor;
pub mod resolver;
pub mod tls;
mod trojan;
pub mod trojan_fallback;
mod tuic;
pub use crate::net::quic_udp::wrap_fast_quic_udp_socket;
pub use tuic::{build_tuic_endpoint_config, build_tuic_transport_config};

pub(super) async fn wait_for_shutdown(shutdown_rx: &mut Option<Receiver<()>>) {
    if let Some(rx) = shutdown_rx {
        let _ = rx.changed().await;
    } else {
        std::future::pending::<()>().await;
    }
}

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

/// Binds `SO_REUSEPORT` shards for a server, resolving ephemeral `:0` ports on shard 0 so
/// subsequent shards share the exact same OS-assigned port.
pub(super) fn bind_reuse_port_shards<T, F>(
    requested: usize,
    addr: SocketAddr,
    server_label: &str,
    shard_kind: &str,
    mut bind_one: F,
) -> Result<Vec<T>>
where
    F: FnMut(usize, SocketAddr, bool, usize) -> Result<(T, Option<SocketAddr>)>,
{
    let count = resolve_reuse_port_shards(requested, server_label, shard_kind);
    let reuse_port = count > 1;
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
    shutdown_rx: &mut Option<Receiver<()>>,
    server_label: &str,
) -> bool {
    while slots.available_permits() == 0 {
        tokio::select! {
            biased;
            _ = shutdown.cancelled() => return false,
            _ = wait_for_shutdown(shutdown_rx) => {
                shutdown.cancel();
                return false;
            }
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

#[async_trait]
pub trait Server: Send + Sync {
    fn name(&self) -> &'static str;

    async fn init(&mut self) -> Result<Instant, Error>;

    async fn start(&mut self) -> Result<Instant, Error>;

    async fn stop(&mut self) -> Result<Instant, Error>;

    fn status(&self) -> &ServerStatus;

    async fn validate_reload(&self, _config: &crate::config::Config) -> Result<(), Error> {
        Ok(())
    }

    async fn reload_config(&mut self, _config: &crate::config::Config) -> Result<(), Error> {
        Ok(())
    }

    async fn reload_cert_if_changed(&mut self) -> Result<bool, Error> {
        Ok(false)
    }
}

pub struct ServerManager {
    servers: Vec<Arc<Mutex<dyn Server>>>,
    metrics: Arc<ServerMetrics>,
}

impl ServerManager {
    pub fn new_with_config(
        config: Arc<crate::config::Config>,
        shutdown_rx: Option<Receiver<()>>,
    ) -> Result<Self, Error> {
        let mut servers: Vec<Arc<Mutex<dyn Server>>> = Vec::new();
        let metrics = Arc::new(ServerMetrics::new());
        metrics.configure_security(config.security());
        crate::net::io_uring_engine::init(config.runtime().io_uring());
        crate::net::ktls::init(config.runtime().ktls());
        crate::net::acl::configure_outbound_acl(
            config.security().block_private_outbound(),
            config.security().blocked_outbound_cidrs(),
        )
        .context("Failed to configure outbound ACL")?;

        if config.tuic().enabled() {
            let server = TuicServer::new_with_config(
                Arc::clone(&config),
                shutdown_rx.clone(),
                Arc::clone(&metrics),
            )
            .context("Failed to create TUIC server")?;
            servers.push(Arc::new(Mutex::new(server)));
        }

        if config.trojan().enabled() {
            let server = TrojanServer::new_with_config(
                Arc::clone(&config),
                shutdown_rx.clone(),
                Arc::clone(&metrics),
            )
            .context("Failed to create Trojan server")?;
            servers.push(Arc::new(Mutex::new(server)));
        }

        if config.monitor().enabled() {
            let server = MonitorServer::new_with_config(
                Arc::clone(&config),
                shutdown_rx,
                Arc::clone(&metrics),
            )
            .context("Failed to create Monitor server")?;
            servers.push(Arc::new(Mutex::new(server)));
        }

        if servers.is_empty() {
            bail!("No servers are enabled");
        }

        Ok(Self { servers, metrics })
    }

    pub fn metrics(&self) -> Arc<ServerMetrics> {
        Arc::clone(&self.metrics)
    }

    pub async fn reload_config(&self, config: &crate::config::Config) -> Result<(), Error> {
        // Phase 1: Validate every candidate subsystem (ACL + all running servers) before
        // mutating any live state so partial failures leave the previous configuration intact.
        let acl = crate::net::acl::OutboundAcl::from_raw(
            config.security().block_private_outbound(),
            config.security().blocked_outbound_cidrs(),
        )
        .context("Failed to validate outbound ACL")?;

        for server in &self.servers {
            let server = server.lock().await;
            let name = server.name();
            server
                .validate_reload(config)
                .await
                .with_context(|| format!("Failed to validate reload for server {name}"))?;
        }

        // Phase 2: Commit validated changes atomically across ACL, security policy, and servers.
        crate::net::acl::install_outbound_acl(acl);
        self.metrics.configure_security(config.security());
        let mut first_error = None;
        for server in &self.servers {
            let mut server = server.lock().await;
            let name = server.name();
            if let Err(err) = server
                .reload_config(config)
                .await
                .with_context(|| format!("Failed to reload server {name}"))
                && first_error.is_none()
            {
                first_error = Some(err);
            }
        }
        if let Some(error) = first_error {
            return Err(error);
        }
        Ok(())
    }

    pub async fn reload_certificates_if_changed(&self) {
        for server in &self.servers {
            let mut server = server.lock().await;
            let name = server.name();
            match server.reload_cert_if_changed().await {
                Ok(true) => info!("Hot-reloaded TLS certificate for {name}"),
                Ok(false) => {}
                Err(err) => {
                    tracing::warn!("Failed to hot-reload TLS certificate for {name}: {err}");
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

        join_all_first_error(handles, "Server start task panicked").await?;
        Ok(Instant::now())
    }

    pub async fn stop(&self) -> Result<Instant, Error> {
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
}

#[derive(Debug, PartialEq)]
pub enum ServerStatus {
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
    use anyhow::anyhow;

    struct TestServer {
        fail_init: bool,
        fail_start: bool,
        fail_stop: bool,
        status: ServerStatus,
    }

    #[async_trait]
    impl Server for TestServer {
        fn name(&self) -> &'static str {
            "test"
        }

        async fn init(&mut self) -> Result<Instant, Error> {
            if self.fail_init {
                return Err(anyhow!("init failed"));
            }
            Ok(Instant::now())
        }

        async fn start(&mut self) -> Result<Instant, Error> {
            if self.fail_start {
                return Err(anyhow!("start failed"));
            }
            Ok(Instant::now())
        }

        async fn stop(&mut self) -> Result<Instant, Error> {
            if self.fail_stop {
                return Err(anyhow!("stop failed"));
            }
            Ok(Instant::now())
        }

        fn status(&self) -> &ServerStatus {
            &self.status
        }
    }

    fn manager_with(server: TestServer) -> ServerManager {
        ServerManager {
            servers: vec![Arc::new(Mutex::new(server))],
            metrics: Arc::new(ServerMetrics::new()),
        }
    }

    fn test_server(fail_init: bool, fail_start: bool, fail_stop: bool) -> TestServer {
        TestServer {
            fail_init,
            fail_start,
            fail_stop,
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
        struct SlowStopServer {
            name: &'static str,
            delay: std::time::Duration,
            status: ServerStatus,
        }

        #[async_trait]
        impl Server for SlowStopServer {
            fn name(&self) -> &'static str {
                self.name
            }
            async fn init(&mut self) -> Result<Instant, Error> {
                Ok(Instant::now())
            }
            async fn start(&mut self) -> Result<Instant, Error> {
                Ok(Instant::now())
            }
            async fn stop(&mut self) -> Result<Instant, Error> {
                tokio::time::sleep(self.delay).await;
                Ok(Instant::now())
            }
            fn status(&self) -> &ServerStatus {
                &self.status
            }
        }

        let servers: Vec<Arc<Mutex<dyn Server>>> = ["s1", "s2", "s3"]
            .into_iter()
            .map(|name| {
                Arc::new(Mutex::new(SlowStopServer {
                    name,
                    delay: std::time::Duration::from_millis(80),
                    status: ServerStatus::Running(Instant::now()),
                })) as Arc<Mutex<dyn Server>>
            })
            .collect();
        let manager = ServerManager {
            servers,
            metrics: Arc::new(ServerMetrics::new()),
        };

        let started = Instant::now();
        manager.stop().await.unwrap();
        let elapsed = started.elapsed();
        assert!(
            elapsed < std::time::Duration::from_millis(200),
            "expected concurrent stop of 3x80ms servers to finish in <200ms, took {elapsed:?}"
        );
    }
}
