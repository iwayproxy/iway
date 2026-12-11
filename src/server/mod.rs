use std::{collections::HashMap, sync::Arc, time::Instant};

use anyhow::{Context, Error, Result, bail};
use async_trait::async_trait;
use monitor::MonitorServer;
use tokio::sync::{Mutex, watch::Receiver};
use tracing::info;
use trojan::TrojanServer;
use tuic::TuicServer;

use crate::metrics::ServerMetrics;

mod monitor;
pub mod resolver;
pub mod tls;
mod trojan;
pub mod trojan_fallback;
mod tuic;
pub use tuic::{
    build_tuic_endpoint_config, build_tuic_transport_config, wrap_fast_quic_udp_socket,
};

pub(super) async fn wait_for_shutdown(shutdown_rx: &mut Option<Receiver<()>>) {
    if let Some(rx) = shutdown_rx {
        let _ = rx.changed().await;
    } else {
        std::future::pending::<()>().await;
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
    servers: HashMap<String, Arc<Mutex<dyn Server>>>,
    metrics: Arc<ServerMetrics>,
}

impl ServerManager {
    pub fn new_with_config(
        config: std::sync::Arc<crate::config::Config>,
        shutdown_rx: Option<Receiver<()>>,
    ) -> Result<Self, Error> {
        let mut servers: HashMap<String, Arc<Mutex<dyn Server>>> = HashMap::new();
        let metrics = Arc::new(ServerMetrics::new());
        metrics.configure_security(config.security());
        crate::net::io_uring_engine::init(config.runtime().io_uring());
        crate::net::ktls::init(config.runtime().ktls());
        crate::net::acl::configure_outbound_acl(
            config.security().block_private_outbound(),
            config.security().blocked_outbound_cidrs(),
        )
        .context("Failed to configure outbound ACL")?;

        let sr = shutdown_rx.as_ref().cloned();

        if config.tuic().enabled() {
            let tuic_server = TuicServer::new_with_config(
                std::sync::Arc::clone(&config),
                sr.clone(),
                Arc::clone(&metrics),
            )
            .context("Failed to create TUIC server")?;

            const TUIC_SERVER_NAME: &str = "Tuic";
            servers.insert(
                String::from(TUIC_SERVER_NAME),
                Arc::new(Mutex::new(tuic_server)),
            );
        }

        if config.trojan().enabled() {
            let trojan_server = TrojanServer::new_with_config(
                std::sync::Arc::clone(&config),
                sr.clone(),
                Arc::clone(&metrics),
            )
            .context("Failed to create Trojan server")?;

            const TROJAN_SERVER_NAME: &str = "Trojan";
            servers.insert(
                String::from(TROJAN_SERVER_NAME),
                Arc::new(Mutex::new(trojan_server)),
            );
        }

        if config.monitor().enabled() {
            let monitor_server = MonitorServer::new_with_config(
                std::sync::Arc::clone(&config),
                sr.clone(),
                Arc::clone(&metrics),
            )
            .context("Failed to create Monitor server")?;

            const MONITOR_SERVER_NAME: &str = "Monitor";
            servers.insert(
                String::from(MONITOR_SERVER_NAME),
                Arc::new(Mutex::new(monitor_server)),
            );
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
        crate::net::acl::OutboundAcl::from_raw(
            config.security().block_private_outbound(),
            config.security().blocked_outbound_cidrs(),
        )
        .context("Failed to validate outbound ACL")?;

        for (name, server) in &self.servers {
            let server = server.lock().await;
            server
                .validate_reload(config)
                .await
                .with_context(|| format!("Failed to validate reload for server {name}"))?;
        }

        // Phase 2: Commit validated changes atomically across ACL, security policy, and servers.
        crate::net::acl::configure_outbound_acl(
            config.security().block_private_outbound(),
            config.security().blocked_outbound_cidrs(),
        )
        .context("Failed to reload outbound ACL")?;
        self.metrics.configure_security(config.security());
        let mut first_error = None;
        for (name, server) in &self.servers {
            let mut server = server.lock().await;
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
        for (name, server) in &self.servers {
            let mut server = server.lock().await;
            match server.reload_cert_if_changed().await {
                Ok(true) => info!("Hot-reloaded TLS certificate for {}", name),
                Ok(false) => {}
                Err(err) => {
                    tracing::warn!("Failed to hot-reload TLS certificate for {}: {}", name, err);
                }
            }
        }
    }

    pub async fn init(&self) -> Result<Instant, Error> {
        for (name, server) in &self.servers {
            let mut server = server.lock().await;
            server
                .init()
                .await
                .with_context(|| format!("Failed to initialize server {name}"))?;
            info!("Server {} initialized successfully", server.name());
        }
        Ok(Instant::now())
    }

    pub async fn start(&self) -> Result<Instant, Error> {
        // Spawn start tasks for each server and wait for them to complete
        let mut handles = Vec::new();
        for server in self.servers.values() {
            let server = Arc::clone(server);
            let handle = tokio::spawn(async move {
                let mut server = server.lock().await;
                let name = server.name();
                server
                    .start()
                    .await
                    .with_context(|| format!("Failed to start server {name}"))
            });
            handles.push(handle);
        }

        let mut first_error = None;
        for handle in handles {
            match handle.await {
                Ok(Ok(_)) => {}
                Ok(Err(e)) => {
                    if first_error.is_none() {
                        first_error = Some(e);
                    }
                }
                Err(e) => {
                    if first_error.is_none() {
                        first_error = Some(Error::from(e).context("Server start task panicked"));
                    }
                }
            }
        }

        if let Some(error) = first_error {
            return Err(error);
        }

        Ok(Instant::now())
    }

    pub async fn stop(&self) -> Result<Instant, Error> {
        // Stop all servers concurrently so total shutdown latency is bounded by one
        // `shutdown_grace_period` instead of the sum across enabled servers.
        let mut handles = Vec::with_capacity(self.servers.len());
        for (name, server) in &self.servers {
            let name = name.clone();
            let server = Arc::clone(server);
            handles.push(tokio::spawn(async move {
                let mut server = server.lock().await;
                let res = server
                    .stop()
                    .await
                    .with_context(|| format!("Failed to stop server {name}"));
                if res.is_ok() {
                    info!("Server {} stopped successfully", name);
                }
                res
            }));
        }

        let mut first_error = None;
        for handle in handles {
            match handle.await {
                Ok(Ok(_)) => {}
                Ok(Err(e)) => {
                    if first_error.is_none() {
                        first_error = Some(e);
                    }
                }
                Err(e) => {
                    if first_error.is_none() {
                        first_error = Some(Error::from(e).context("Server stop task panicked"));
                    }
                }
            }
        }

        if let Some(error) = first_error {
            return Err(error);
        }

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
        let mut servers: HashMap<String, Arc<Mutex<dyn Server>>> = HashMap::new();
        servers.insert(server.name().to_string(), Arc::new(Mutex::new(server)));
        ServerManager {
            servers,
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

        let mut servers: HashMap<String, Arc<Mutex<dyn Server>>> = HashMap::new();
        for name in ["s1", "s2", "s3"] {
            servers.insert(
                name.to_string(),
                Arc::new(Mutex::new(SlowStopServer {
                    name,
                    delay: std::time::Duration::from_millis(80),
                    status: ServerStatus::Running(Instant::now()),
                })),
            );
        }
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
