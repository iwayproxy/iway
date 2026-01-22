use std::{collections::HashMap, sync::Arc, time::Instant};

use anyhow::Error;
use async_trait::async_trait;
use tokio::sync::{Mutex, watch::Receiver};
use tracing::{error, info};
use trojan::TrojanServer;
use tuic::TuicServer;

pub mod anytls;
mod resolver;
mod tls;
mod trojan;
pub mod trojan_fallback;
mod tuic;

#[async_trait]
pub trait Server: Send + Sync {
    fn name(&self) -> &'static str;

    async fn init(&mut self) -> Result<Instant, Error>;

    async fn start(&mut self) -> Result<Instant, Error>;

    async fn stop(&mut self) -> Result<Instant, Error>;

    async fn status(&mut self) -> Result<&ServerStatus, Error>;
}

pub struct ServerManager {
    servers: HashMap<String, Arc<Mutex<dyn Server>>>,
}

impl ServerManager {
    pub fn new_with_config(
        config: std::sync::Arc<crate::config::Config>,
        shutdown_rx: Option<Receiver<()>>,
    ) -> Self {
        let mut servers: HashMap<String, Arc<Mutex<dyn Server>>> = HashMap::new();

        let sr = shutdown_rx.as_ref().cloned();

        if config.tuic().enabled() {
            let tuic_server =
                match TuicServer::new_with_config(std::sync::Arc::clone(&config), sr.clone()) {
                    Ok(server) => server,
                    Err(e) => {
                        error!("Failed to create TuicServer: {}", e);
                        return Self { servers };
                    }
                };

            const TUIC_SERVER_NAME: &str = "Tuic";
            servers.insert(
                String::from(TUIC_SERVER_NAME),
                Arc::new(Mutex::new(tuic_server)),
            );
        }

        if config.trojan().enabled() {
            let trojan_server =
                match TrojanServer::new_with_config(std::sync::Arc::clone(&config), sr.clone()) {
                    Ok(server) => server,
                    Err(e) => {
                        error!("Failed to create TrojanServer: {}", e);
                        return Self { servers };
                    }
                };

            const TROJAN_SERVER_NAME: &str = "Trojan";
            servers.insert(
                String::from(TROJAN_SERVER_NAME),
                Arc::new(Mutex::new(trojan_server)),
            );
        }

        if config.anytls().enabled() {
            let anytls_server = match anytls::AnyTlsServer::new_with_config(
                std::sync::Arc::clone(&config),
                sr.clone(),
            ) {
                Ok(server) => server,
                Err(e) => {
                    error!("Failed to create AnyTlsServer: {}", e);
                    return Self { servers };
                }
            };

            const ANYTLS_SERVER_NAME: &str = "AnyTls";
            servers.insert(
                String::from(ANYTLS_SERVER_NAME),
                Arc::new(Mutex::new(anytls_server)),
            );
        }

        Self { servers }
    }

    pub async fn init(&self) -> Result<Instant, Error> {
        for server in self.servers.values() {
            let mut server = server.lock().await;

            match server.init().await {
                Ok(_) => {
                    info!("Server {} initialized successfully", &server.name());
                }
                Err(e) => {
                    error!("Failed to initialize server {}: {}", &server.name(), e);
                }
            }
        }
        Ok(Instant::now())
    }

    pub async fn start(&self) -> Result<Instant, Error> {
        // Spawn start tasks for each server and wait for them to complete
        let mut handles = Vec::new();
        for (_name, server) in self.servers.iter() {
            let server = Arc::clone(server);
            let handle = tokio::spawn(async move {
                let mut server = server.lock().await;
                server.start().await
            });
            handles.push(handle);
        }

        for handle in handles {
            match handle.await {
                Ok(Ok(_instant)) => {
                    // server started successfully
                }
                Ok(Err(e)) => {
                    error!("Failed to start server: {}", e);
                }
                Err(e) => {
                    error!("Server start task panicked: {}", e);
                }
            }
        }

        Ok(Instant::now())
    }

    pub async fn stop(&self) -> Result<Instant, Error> {
        for (name, server) in self.servers.iter() {
            let server = Arc::clone(server);
            let name = name.clone();
            let _handle = tokio::spawn({
                async move {
                    let mut server = server.lock().await;
                    match server.stop().await {
                        Ok(instant) => {
                            info!("Server {} stopped successfully", &name);
                            Ok(instant)
                        }
                        Err(e) => {
                            error!("Failed to stop server {}: {}", &name, e);
                            Err(e)
                        }
                    }
                }
            })
            .await;
        }

        Ok(Instant::now())
    }
}

#[derive(Debug, PartialEq)]
pub enum ServerStatus {
    Initializing(Instant),
    Running(Instant),
    Stopped(Instant),
}
