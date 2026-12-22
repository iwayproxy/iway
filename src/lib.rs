pub mod authenticate;
pub mod common;
pub mod config;
pub mod metrics;
pub mod net;
pub mod processor;
pub mod protocol;
pub mod runtime;
pub mod security;
pub mod server;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const GIT_COMMIT: &str = env!("IWAY_GIT_COMMIT");
pub const GIT_COMMIT_FULL: &str = env!("IWAY_GIT_COMMIT_FULL");
pub const VERSION_WITH_COMMIT: &str = concat!(
    env!("CARGO_PKG_VERSION"),
    " (",
    env!("IWAY_GIT_COMMIT"),
    ")"
);
