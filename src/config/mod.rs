macro_rules! config_getters {
    ($($kind:ident $name:ident -> $ret:ty;)*) => {
        $(config_getters!(@one $kind $name -> $ret);)*
    };
    (@one copy $name:ident -> $ret:ty) => {
        pub fn $name(&self) -> $ret {
            self.$name
        }
    };
    (@one ref $name:ident -> $ret:ty) => {
        pub fn $name(&self) -> $ret {
            &self.$name
        }
    };
    (@one secs $name:ident -> $ret:ty) => {
        pub fn $name(&self) -> $ret {
            std::time::Duration::from_secs(self.$name)
        }
    };
}

mod monitor;
mod outbound;
mod runtime;
mod security;
mod trojan;
mod tuic;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::SocketAddr;
use std::path::Path;
use zeroize::{ZeroizeOnDrop, Zeroizing};

pub use monitor::MonitorConfig;
pub use outbound::OutboundConfig;
pub use runtime::{RuntimeConfig, UdpSessionConfig};
pub use security::SecurityConfig;
pub use trojan::TrojanConfig;
pub(crate) use trojan::validate_fallback_not_self;
pub use tuic::{TuicConfig, TuicCongestionControl};

#[cfg(feature = "monitor")]
pub(crate) use monitor::{DEFAULT_MONITOR_THEME, VALID_MONITOR_THEMES};
pub(crate) use runtime::DEFAULT_MAX_REASSEMBLY_BYTES_PER_SESSION;
#[cfg(test)]
pub(crate) use runtime::DEFAULT_MAX_TASKS_PER_CONNECTION;
#[cfg(test)]
pub(crate) use security::DEFAULT_CERT_CHECK_INTERVAL_SECS;

pub(super) const DEFAULT_SERVER_ADDR: &str = "[::]:443";
pub(super) const DEFAULT_CERT_PATH: &str = "server.crt";
pub(super) const DEFAULT_KEY_PATH: &str = "server.key";

/// Marker deserialized from removed legacy configuration keys so older `config.toml` files
/// continue to load smoothly with a deprecation warning while `deny_unknown_fields` still
/// rejects genuine typos. Discards the value immediately without retaining secrets in memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct DeprecatedField;

impl<'de> serde::Deserialize<'de> for DeprecatedField {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let _ = serde::de::IgnoredAny::deserialize(deserializer)?;
        Ok(Self)
    }
}

/// String wrapper that redacts itself in `Debug` output and zeroizes its heap buffer on drop.
#[derive(Clone, Default, Serialize, Deserialize, ZeroizeOnDrop)]
#[serde(transparent)]
pub(super) struct SecretString(String);

impl SecretString {
    #[inline]
    pub(super) fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<&str> for SecretString {
    fn from(value: &str) -> Self {
        Self(value.to_string())
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("\"[REDACTED]\"")
    }
}

#[inline]
pub(super) fn trimmed_nonempty(opt: Option<&str>) -> Option<&str> {
    opt.map(str::trim).filter(|s| !s.is_empty())
}

#[inline]
pub(super) fn ensure_nonzero(name: &str, value: u64) -> Result<()> {
    if value == 0 {
        bail!("{name} must be greater than zero");
    }
    Ok(())
}

pub(super) fn ensure_all_nonzero(fields: &[(&str, u64)]) -> Result<()> {
    for &(name, value) in fields {
        ensure_nonzero(name, value)?;
    }
    Ok(())
}

pub(super) fn validate_tls_endpoint(
    section: &str,
    server_addr: &str,
    cert_path: &str,
    key_path: &str,
    shard_field: &str,
    shards: usize,
) -> Result<()> {
    server_addr
        .parse::<SocketAddr>()
        .with_context(|| format!("Invalid [{section}].server_addr"))?;
    if cert_path.trim().is_empty() {
        bail!("[{section}].cert_path must not be empty");
    }
    if key_path.trim().is_empty() {
        bail!("[{section}].key_path must not be empty");
    }
    if shards == 0 || shards > 64 {
        bail!("[{section}].{shard_field} must be between 1 and 64");
    }
    Ok(())
}

#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct UserConfig {
    uuid: String,
    password: SecretString,
    /// When `true`, allows this user to access local services (loopback, host-interface
    /// hairpinning, and private LAN/IMDS addresses). Defaults to `false`.
    #[serde(default)]
    admin: bool,
    /// Optional maximum concurrent connections allowed for this user (`None` = unlimited).
    #[serde(default)]
    max_connections: Option<usize>,
    /// Optional aggregate bandwidth cap in bytes/sec for this user (`None` = unlimited).
    #[serde(default)]
    max_bytes_per_sec: Option<u64>,
}

impl UserConfig {
    pub fn uuid(&self) -> &str {
        &self.uuid
    }

    pub fn password(&self) -> &str {
        self.password.as_str()
    }

    pub fn is_admin(&self) -> bool {
        self.admin
    }

    pub fn max_connections(&self) -> Option<usize> {
        self.max_connections
    }

    pub fn max_bytes_per_sec(&self) -> Option<u64> {
        self.max_bytes_per_sec
    }

    pub(super) fn validate_limits(&self, section: &str) -> Result<()> {
        if let Some(max_conns) = self.max_connections {
            ensure_nonzero(
                &format!("[{section}.users] ({}).max_connections", self.uuid),
                max_conns as u64,
            )?;
        }
        if let Some(max_bps) = self.max_bytes_per_sec
            && max_bps < 1024
        {
            bail!(
                "[{section}.users] ({}).max_bytes_per_sec must be >= 1024 bytes/s when set",
                self.uuid
            );
        }
        Ok(())
    }
}

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    trojan: TrojanConfig,
    tuic: TuicConfig,
    udp_session: UdpSessionConfig,
    runtime: RuntimeConfig,
    monitor: MonitorConfig,
    security: SecurityConfig,
    outbound: OutboundConfig,
}

impl Config {
    config_getters! {
        ref trojan -> &TrojanConfig;
        ref tuic -> &TuicConfig;
        ref udp_session -> &UdpSessionConfig;
        ref runtime -> &RuntimeConfig;
        ref monitor -> &MonitorConfig;
        ref security -> &SecurityConfig;
        ref outbound -> &OutboundConfig;
    }

    /// Lists any deprecated v4.9 security/monitor/outbound keys still present in this config
    /// so startup, `--check`, and `SIGHUP` can emit clear migration warnings without failing.
    pub fn deprecated_fields(&self) -> Vec<&'static str> {
        let mut out = Vec::new();
        self.monitor.collect_deprecated_fields(&mut out);
        self.security.collect_deprecated_fields(&mut out);
        self.outbound.collect_deprecated_fields(&mut out);
        out
    }

    pub fn from_file<P: AsRef<Path>>(path: P) -> Result<Self> {
        let content =
            Zeroizing::new(fs::read_to_string(path).context("Failed to read config file")?);
        let config: Self = toml::from_str(&content).context("Failed to parse config file")?;
        config.validate()?;
        Ok(config)
    }

    pub fn save_to_file<P: AsRef<Path>>(&self, path: P) -> Result<()> {
        use std::sync::atomic::{AtomicU64, Ordering};
        static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

        let dest = path.as_ref();
        let content =
            Zeroizing::new(toml::to_string_pretty(self).context("Failed to serialize config")?);
        let parent = dest
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_path = parent.join(format!(".iway-config-tmp-{}-{seq}", std::process::id()));

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts
            .open(&tmp_path)
            .with_context(|| format!("Failed to create temp config file {}", tmp_path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Err(err) = file.set_permissions(fs::Permissions::from_mode(0o600)) {
                drop(file);
                let _ = fs::remove_file(&tmp_path);
                return Err(err).context("Failed to set 0600 permissions on config file");
            }
        }
        if let Err(err) = file
            .write_all(content.as_bytes())
            .and_then(|()| file.sync_all())
        {
            drop(file);
            let _ = fs::remove_file(&tmp_path);
            return Err(err).context("Failed to write config file");
        }
        drop(file);
        if let Err(err) = fs::rename(&tmp_path, dest) {
            let _ = fs::remove_file(&tmp_path);
            return Err(err).with_context(|| {
                format!(
                    "Failed to atomically replace config file {}",
                    dest.display()
                )
            });
        }
        Ok(())
    }

    /// Creates a brand-new configuration file exclusively (`create_new(true)`, mode `0600` on
    /// Unix) so template generation cannot follow dangling symlinks or clobber a concurrently
    /// created config file.
    pub fn save_new_to_file<P: AsRef<Path>>(&self, path: P) -> Result<()> {
        let content =
            Zeroizing::new(toml::to_string_pretty(self).context("Failed to serialize config")?);
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts
            .open(path.as_ref())
            .context("Failed to create config file")?;
        file.write_all(content.as_bytes())
            .context("Failed to write config file")?;
        Ok(())
    }

    pub fn any_server_enabled(&self) -> bool {
        self.tuic.enabled() || self.trojan.enabled() || self.monitor.enabled()
    }

    pub fn validate(&self) -> Result<()> {
        self.trojan.validate()?;
        self.tuic.validate()?;
        self.monitor.validate()?;
        self.security.validate()?;
        self.outbound.validate()?;
        self.udp_session.validate()?;
        self.runtime.validate()?;
        Ok(())
    }

    /// Returns config keys that changed between `self` and `next` but require a full
    /// process restart to take effect (so SIGHUP hot-reload can warn operators explicitly).
    pub fn restart_required_changes(&self, next: &Self) -> Vec<&'static str> {
        let mut changed = Vec::new();
        self.tuic.diff_restart_required(&next.tuic, &mut changed);
        self.trojan
            .diff_restart_required(&next.trojan, &mut changed);
        self.monitor
            .diff_restart_required(&next.monitor, &mut changed);
        self.udp_session
            .diff_restart_required(&next.udp_session, &mut changed);
        self.runtime
            .diff_restart_required(&next.runtime, &mut changed);
        changed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn rejects_zero_udp_limits() {
        let mut config = Config::default();
        config.udp_session.max_sessions = 0;

        let error = config.validate().unwrap_err();
        assert!(error.to_string().contains("[udp_session].max_sessions"));
    }

    #[test]
    fn rejects_invalid_runtime_worker_count() {
        let mut config = Config::default();
        config.runtime.worker_threads = Some(0);

        let error = config.validate().unwrap_err();
        assert!(error.to_string().contains("[runtime].worker_threads"));
    }

    #[test]
    fn rejects_zero_connection_limits_and_timeouts() {
        let mut config = Config::default();
        config.runtime.max_tuic_connections = 0;

        assert!(
            config
                .validate()
                .unwrap_err()
                .to_string()
                .contains("[runtime].max_tuic_connections")
        );

        config.runtime.max_tuic_connections = 1;
        config.runtime.tcp_connect_timeout = 0;
        assert!(
            config
                .validate()
                .unwrap_err()
                .to_string()
                .contains("[runtime].tcp_connect_timeout")
        );
    }

    #[test]
    fn rejects_invalid_enabled_tuic_uuid() {
        let mut config = Config::default();
        config.tuic.enabled = true;
        config.tuic.users = vec![UserConfig {
            uuid: "not-a-uuid".to_string(),
            password: "password".into(),
            admin: false,
            max_connections: None,
            max_bytes_per_sec: None,
        }];

        let error = config.validate().unwrap_err();
        assert!(error.to_string().contains("Invalid TUIC user UUID"));
    }

    #[test]
    fn rejects_duplicate_tuic_uuids_and_redacts_password_debug() {
        let user = UserConfig {
            uuid: "e3f1c2b4a5d6478e9f0b1c2d3e4f5a6b".to_string(),
            password: "super-secret-password".into(),
            admin: false,
            max_connections: None,
            max_bytes_per_sec: None,
        };
        let debug_str = format!("{user:?}");
        assert!(!debug_str.contains("super-secret-password"));
        assert!(debug_str.contains("[REDACTED]"));

        let mut config = Config::default();
        config.tuic.enabled = true;
        config.tuic.users = vec![user.clone(), user];
        let error = config.validate().unwrap_err();
        assert!(error.to_string().contains("Duplicate TUIC user UUID"));
    }

    #[test]
    fn validates_monitor_config() {
        let mut config = Config::default();
        config.monitor.enabled = true;
        assert!(config.validate().is_ok());

        config.monitor.refresh_interval_ms = 50;
        assert!(
            config
                .validate()
                .unwrap_err()
                .to_string()
                .contains("[monitor].refresh_interval_ms")
        );

        config.monitor.refresh_interval_ms = 1000;
        config.monitor.theme = "daylight".to_string();
        assert!(config.validate().is_ok());

        config.monitor.theme = "mono".to_string();
        assert!(config.validate().is_ok());

        config.monitor.theme = "neon-invalid".to_string();
        assert!(
            config
                .validate()
                .unwrap_err()
                .to_string()
                .contains("[monitor].theme")
        );
    }

    #[test]
    fn allows_optional_trojan_fallback_addr() {
        let mut config = Config::default();
        config.trojan.enabled = true;
        config.trojan.fallback_addr = None;
        assert!(config.validate().is_ok());
        assert_eq!(config.trojan().fallback_addr(), None);

        config.trojan.fallback_addr = Some("  ".to_string());
        assert!(config.validate().is_ok());
        assert_eq!(config.trojan().fallback_addr(), None);

        config.trojan.fallback_addr = Some("127.0.0.1:8080".to_string());
        assert!(config.validate().is_ok());
        assert_eq!(config.trojan().fallback_addr(), Some("127.0.0.1:8080"));

        config.trojan.fallback_addr = Some("not-an-addr".to_string());
        assert!(
            config
                .validate()
                .unwrap_err()
                .to_string()
                .contains("[trojan].fallback_addr")
        );
    }

    #[test]
    fn repo_config_template_parses_and_validates() {
        let template_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("config.toml");
        let config = Config::from_file(&template_path).expect("config.toml should parse cleanly");
        assert!(
            config.deprecated_fields().is_empty(),
            "repo config.toml must not reference deprecated fields: {:?}",
            config.deprecated_fields()
        );
        assert!(config.tuic().enabled());
        assert_eq!(config.tuic().udp_endpoints(), 1);
        assert_eq!(
            config.security().cert_check_interval(),
            Duration::from_secs(DEFAULT_CERT_CHECK_INTERVAL_SECS)
        );
    }

    #[test]
    fn repo_config_template_and_readme_stay_synced_with_schema() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let config_text =
            std::fs::read_to_string(root.join("config.toml")).expect("read config.toml");
        let readme_text = std::fs::read_to_string(root.join("README.md")).expect("read README.md");

        // Every theme in VALID_MONITOR_THEMES must be documented as a distinct token inside
        // `[monitor]` in `config.toml` and backticked in `README.md`.
        let monitor_section = config_text
            .split("[monitor]")
            .nth(1)
            .and_then(|s| s.split("\n[").next())
            .expect("config.toml must contain a [monitor] section");
        for &theme in monitor::VALID_MONITOR_THEMES {
            let has_theme_token = monitor_section
                .split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-')
                .any(|tok| tok == theme);
            assert!(
                has_theme_token,
                "config.toml [monitor] section is missing theme `{theme}` from VALID_MONITOR_THEMES"
            );
            assert!(
                readme_text.contains(&format!("`{theme}`")),
                "README.md is missing [monitor].theme `` `{theme}` `` from VALID_MONITOR_THEMES"
            );
        }

        // Every top-level section and default-serialized key of `Config::default()` must appear
        // (either active or `# key =` commented) in `config.toml`.
        let default_toml = toml::Value::try_from(Config::default()).expect("serialize defaults");
        let table = default_toml.as_table().expect("root config is a table");
        for (section, value) in table {
            assert!(
                config_text.contains(&format!("[{section}]")),
                "config.toml is missing top-level section `[{section}]` from Config::default()"
            );
            if let Some(sub) = value.as_table() {
                for key in sub.keys() {
                    if key == "users" {
                        assert!(
                            config_text.contains(&format!("[[{section}.users]]")),
                            "config.toml is missing `[[{section}.users]]`"
                        );
                        continue;
                    }
                    let has_key = config_text.lines().any(|line| {
                        let trimmed = line.trim().trim_start_matches('#').trim_start();
                        trimmed.starts_with(&format!("{key} ="))
                            || trimmed.starts_with(&format!("{key}="))
                    });
                    assert!(
                        has_key,
                        "config.toml is missing field `{key}` under `[{section}]` (set or commented)"
                    );
                }
            }
        }
    }

    #[test]
    fn validates_tuic_udp_endpoints_bounds() {
        let mut config = Config::default();
        config.tuic.enabled = true;
        config.tuic.udp_endpoints = 0;
        assert!(
            config
                .validate()
                .unwrap_err()
                .to_string()
                .contains("[tuic].udp_endpoints")
        );

        config.tuic.udp_endpoints = 65;
        assert!(
            config
                .validate()
                .unwrap_err()
                .to_string()
                .contains("[tuic].udp_endpoints")
        );

        config.tuic.udp_endpoints = 4;
        assert!(config.validate().is_ok());
    }

    #[test]
    fn validates_trojan_tcp_listeners_bounds() {
        let mut config = Config::default();
        config.trojan.enabled = true;
        config.trojan.tcp_listeners = 0;
        assert!(
            config
                .validate()
                .unwrap_err()
                .to_string()
                .contains("[trojan].tcp_listeners")
        );

        config.trojan.tcp_listeners = 65;
        assert!(
            config
                .validate()
                .unwrap_err()
                .to_string()
                .contains("[trojan].tcp_listeners")
        );

        config.trojan.tcp_listeners = 4;
        assert!(config.validate().is_ok());
    }

    #[test]
    fn restart_required_changes_detects_static_fields_and_ignores_hot_reloadable_fields() {
        let base = Config::default();

        let mut hot_only = base.clone();
        hot_only.trojan.fallback_addr = Some("127.0.0.1:8080".to_string());
        hot_only.monitor.theme = "daylight".to_string();
        hot_only.monitor.refresh_interval_ms = 2000;
        hot_only.security.cert_check_interval_secs = 120;
        assert!(base.restart_required_changes(&hot_only).is_empty());

        let mut static_changed = base.clone();
        static_changed.tuic.enabled = true;
        static_changed.trojan.server_addr = "127.0.0.1:8443".to_string();
        static_changed.runtime.ktls = true;
        static_changed.udp_session.max_sessions = 2048;
        let diffs = base.restart_required_changes(&static_changed);
        assert_eq!(
            diffs,
            vec![
                "tuic.enabled",
                "trojan.server_addr",
                "udp_session.max_sessions",
                "runtime.ktls",
            ]
        );
    }

    #[test]
    fn parses_tuic_congestion_control_modes() {
        let default_cfg: Config = toml::from_str("").unwrap();
        assert_eq!(
            default_cfg.tuic().congestion_control(),
            TuicCongestionControl::Bbr
        );

        let cubic_cfg: Config = toml::from_str("[tuic]\ncongestion_control = \"cubic\"\n").unwrap();
        assert_eq!(
            cubic_cfg.tuic().congestion_control(),
            TuicCongestionControl::Cubic
        );

        let reno_cfg: Config =
            toml::from_str("[tuic]\ncongestion_control = \"new_reno\"\n").unwrap();
        assert_eq!(
            reno_cfg.tuic().congestion_control(),
            TuicCongestionControl::NewReno
        );

        assert!(toml::from_str::<Config>("[tuic]\ncongestion_control = \"invalid\"\n").is_err());
    }

    #[test]
    fn user_admin_defaults_false_and_rejects_unknown_fields() {
        let cfg: Config = toml::from_str(
            r#"
[tuic]
enabled = true
[[tuic.users]]
uuid = "e3f1c2b4a5d6478e9f0b1c2d3e4f5a6b"
password = "pw1"
admin = true
[[tuic.users]]
uuid = "e3f1c2b4a5d6478e9f0b1c2d3e4f5a88"
password = "pw2"
"#,
        )
        .unwrap();
        assert!(cfg.tuic().users()[0].is_admin());
        assert!(!cfg.tuic().users()[1].is_admin());

        // Genuine typos in unknown keys must still be rejected by `deny_unknown_fields`.
        assert!(toml::from_str::<Config>("[secrity]\ncert_check_interval_secs = 60\n").is_err());
        assert!(toml::from_str::<Config>("[runtime]\nworker_thread = 4\n").is_err());
        assert!(toml::from_str::<Config>("[udp_session]\nmax_session = 64\n").is_err());
        assert!(toml::from_str::<Config>("[trojan]\nfallback = \"127.0.0.1:80\"\n").is_err());
        assert!(
            toml::from_str::<Config>(
                "[[tuic.users]]\nuuid = \"a\"\npassword = \"b\"\nmax_conn = 5\n"
            )
            .is_err()
        );

        // Removed v4.9 keys are accepted smoothly for backward compatibility and reported
        // via `deprecated_fields()` so operators receive a migration warning without breakage.
        let legacy: Config = toml::from_str(
            r#"
[monitor]
auth_token = "old-secret"
allowed_hosts = ["monitor.example.com"]

[security]
auto_ban_enabled = true
max_failures = 20
window_secs = 300
ban_duration_secs = 900
whitelist = ["127.0.0.1"]
cert_check_interval_secs = 60
block_private_outbound = true
blocked_outbound_cidrs = ["169.254.169.254/32"]

[outbound]
blocked_domains = ["ads.example.com"]
direct_domains = ["ok.example.com"]
direct_cidrs = ["127.0.0.1/32"]
"#,
        )
        .unwrap();
        assert!(legacy.validate().is_ok());
        assert_eq!(
            legacy.deprecated_fields(),
            vec![
                "monitor.auth_token",
                "monitor.allowed_hosts",
                "security.auto_ban_enabled",
                "security.max_failures",
                "security.window_secs",
                "security.ban_duration_secs",
                "security.whitelist",
                "security.block_private_outbound",
                "security.blocked_outbound_cidrs",
                "outbound.blocked_domains",
                "outbound.direct_domains",
                "outbound.direct_cidrs",
            ]
        );
        // Fresh serialized configs must never emit deprecated fields.
        let serialized = toml::to_string_pretty(&Config::default()).unwrap();
        assert!(!serialized.contains("auth_token"));
        assert!(!serialized.contains("auto_ban_enabled"));
        assert!(!serialized.contains("direct_cidrs"));
    }

    #[test]
    fn save_new_to_file_is_exclusive_and_restricts_permissions() {
        let dir = std::env::temp_dir().join(format!(
            "iway-cfg-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.toml");

        Config::default().save_new_to_file(&path).unwrap();
        assert!(Config::default().save_new_to_file(&path).is_err());

        #[cfg(unix)]
        {
            use std::os::unix::fs::{PermissionsExt, symlink};
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);

            let dangling_target = dir.join("dangling_target.toml");
            let dangling_link = dir.join("dangling_link.toml");
            symlink(&dangling_target, &dangling_link).unwrap();
            assert!(Config::default().save_new_to_file(&dangling_link).is_err());
            assert!(!dangling_target.exists());
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn validates_outbound_config_and_per_user_limits() {
        let valid: Config = toml::from_str(
            r#"
[tuic]
enabled = true
[[tuic.users]]
uuid = "e3f1c2b4a5d6478e9f0b1c2d3e4f5a6b"
password = "pw"
admin = true
max_connections = 16
max_bytes_per_sec = 1048576

[outbound]
bind_v4 = "127.0.0.1"
bind_v6 = "::1"
bind_interface = "lo0"
"#,
        )
        .unwrap();
        assert!(valid.validate().is_ok());

        let bad_rate: Config = toml::from_str(
            r#"
[tuic]
enabled = true
[[tuic.users]]
uuid = "e3f1c2b4a5d6478e9f0b1c2d3e4f5a6b"
password = "pw"
max_bytes_per_sec = 512
"#,
        )
        .unwrap();
        assert!(bad_rate.validate().is_err());
    }

    #[test]
    fn rejects_duplicate_trojan_passwords_self_fallback_and_excessive_timeouts() {
        let dup_pw: Config = toml::from_str(
            r#"
[trojan]
enabled = true
server_addr = "127.0.0.1:443"
[[trojan.users]]
uuid = "u1"
password = "same"
[[trojan.users]]
uuid = "u2"
password = "same"
"#,
        )
        .unwrap();
        assert!(dup_pw.validate().is_err());

        let dup_uuid: Config = toml::from_str(
            r#"
[trojan]
enabled = true
server_addr = "127.0.0.1:443"
[[trojan.users]]
uuid = "e3f1c2b4a5d6478e9f0b1c2d3e4f5a6b"
password = "pw1"
admin = true
[[trojan.users]]
uuid = "E3F1C2B4-A5D6-478E-9F0B-1C2D3E4F5A6B"
password = "pw2"
admin = false
"#,
        )
        .unwrap();
        assert!(dup_uuid.validate().is_err());

        // Legacy v4.9 auth_token + non-loopback monitor listen_addr must fail closed.
        let exposed_legacy: Config = toml::from_str(
            r#"
[monitor]
enabled = true
listen_addr = "0.0.0.0:9090"
auth_token = "old-secret"
"#,
        )
        .unwrap();
        assert!(exposed_legacy.validate().is_err());

        // Loopback monitor + legacy auth_token upgrades smoothly with deprecation warning.
        let loopback_legacy: Config = toml::from_str(
            r#"
[monitor]
enabled = true
listen_addr = "127.0.0.1:9090"
auth_token = "old-secret"
"#,
        )
        .unwrap();
        assert!(loopback_legacy.validate().is_ok());
        assert_eq!(
            loopback_legacy.deprecated_fields(),
            vec!["monitor.auth_token"]
        );

        let self_fb: Config = toml::from_str(
            r#"
[trojan]
enabled = true
server_addr = "[::]:8443"
fallback_addr = "127.0.0.1:8443"
[[trojan.users]]
uuid = "u3"
password = "ok"
"#,
        )
        .unwrap();
        assert!(self_fb.validate().is_err());

        let huge_timeout: Config = toml::from_str(
            r#"
[runtime]
tcp_connect_timeout = 999999999
"#,
        )
        .unwrap();
        assert!(huge_timeout.validate().is_err());
    }
}
