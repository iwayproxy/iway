pub mod config;
pub mod server;

// Crate-internal modules exported for integration tests, property tests, and Criterion
// benchmarks; not part of the stable public library API.
#[doc(hidden)]
pub mod authenticate;
#[doc(hidden)]
pub mod common;
#[doc(hidden)]
pub mod metrics;
#[doc(hidden)]
pub mod net;
#[doc(hidden)]
pub mod processor;
#[doc(hidden)]
pub mod protocol;
#[doc(hidden)]
pub mod runtime;
#[doc(hidden)]
pub mod security;
#[cfg(feature = "monitor")]
#[doc(hidden)]
pub mod updater;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const GIT_COMMIT: &str = env!("IWAY_GIT_COMMIT");
pub const GIT_COMMIT_FULL: &str = env!("IWAY_GIT_COMMIT_FULL");
pub const BUILD_TARGET: &str = env!("IWAY_BUILD_TARGET");
pub const VERSION_WITH_COMMIT: &str = concat!(
    env!("CARGO_PKG_VERSION"),
    " (",
    env!("IWAY_GIT_COMMIT"),
    ")"
);
