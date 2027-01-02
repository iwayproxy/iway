//! Self-update manager for checking, verifying, and staging GitHub Releases, paired with
//! zero-downtime rolling handover via the optional lightweight Unix supervisor.

pub mod supervisor;

use std::cmp::Ordering;
use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering as AtomicOrdering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail};
use parking_lot::Mutex;
use reqwest::Url;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tracing::{info, warn};

const GITHUB_LATEST_RELEASE_URL: &str =
    "https://api.github.com/repos/iwayproxy/iway/releases/latest";
const ALLOWED_DOWNLOAD_HOSTS: &[&str] = &[
    "api.github.com",
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
];
const MAX_API_JSON_BYTES: usize = 256 * 1024;
const MAX_CHECKSUM_BYTES: usize = 4 * 1024;
const MAX_ARCHIVE_BYTES: usize = 100 * 1024 * 1024;
const MAX_EXTRACTED_BINARY_BYTES: u64 = 150 * 1024 * 1024;
#[cfg(unix)]
const MAX_DECOMPRESSED_ARCHIVE_BYTES: u64 = 256 * 1024 * 1024;
const MAX_ARCHIVE_ENTRIES: usize = 1024;
const HTTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const HTTP_CHECK_TIMEOUT: Duration = Duration::from_secs(20);
const HTTP_REQUEST_TIMEOUT: Duration = Duration::from_secs(120);
const PREFLIGHT_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemVer {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub pre: Option<String>,
}

impl SemVer {
    /// Parses a semantic version such as `v4.5.4`, `4.5.4`, or `4.5.4-rc.1`.
    pub fn parse(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        let without_v = trimmed
            .strip_prefix('v')
            .or_else(|| trimmed.strip_prefix('V'))
            .unwrap_or(trimmed);
        let without_build = without_v
            .split_once('+')
            .map_or(without_v, |(before, _)| before);
        let (core, pre) = match without_build.split_once('-') {
            Some((c, p)) if !p.is_empty() => (c, Some(p.to_string())),
            Some(_) => bail!("Invalid empty pre-release in version '{raw}'"),
            None => (without_build, None),
        };
        let mut parts = core.split('.');
        let major = parts
            .next()
            .ok_or_else(|| anyhow!("Missing major version in '{raw}'"))?
            .parse::<u64>()
            .with_context(|| format!("Invalid major version in '{raw}'"))?;
        let minor = parts
            .next()
            .ok_or_else(|| anyhow!("Missing minor version in '{raw}'"))?
            .parse::<u64>()
            .with_context(|| format!("Invalid minor version in '{raw}'"))?;
        let patch = parts
            .next()
            .ok_or_else(|| anyhow!("Missing patch version in '{raw}'"))?
            .parse::<u64>()
            .with_context(|| format!("Invalid patch version in '{raw}'"))?;
        if parts.next().is_some() {
            bail!("Unexpected extra version components in '{raw}'");
        }
        Ok(Self {
            major,
            minor,
            patch,
            pre,
        })
    }
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.major, self.minor, self.patch)
            .cmp(&(other.major, other.minor, other.patch))
            .then_with(|| match (&self.pre, &other.pre) {
                (None, None) => Ordering::Equal,
                (None, Some(_)) => Ordering::Greater,
                (Some(_), None) => Ordering::Less,
                (Some(a), Some(b)) => a.cmp(b),
            })
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdatePhase {
    Idle,
    Checking,
    Downloading,
    Verifying,
    Applying,
    Restarting,
    Failed,
}

#[derive(Debug, Clone, Serialize)]
pub struct UpdateStatusSnapshot {
    pub phase: UpdatePhase,
    pub current_version: String,
    pub build_target: String,
    pub latest_version: Option<String>,
    pub update_available: bool,
    pub release_url: Option<String>,
    pub asset_name: Option<String>,
    pub can_self_update: bool,
    pub message: String,
    pub checked_at_secs: Option<u64>,
}

#[derive(Debug, Clone)]
struct CheckedRelease {
    tag_name: String,
    version: String,
    html_url: String,
    archive_name: String,
    archive_url: String,
    checksum_url: String,
}

#[derive(Debug, Deserialize)]
struct GitHubRelease {
    tag_name: String,
    html_url: String,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
    #[serde(default)]
    assets: Vec<GitHubAsset>,
}

#[derive(Debug, Deserialize)]
struct GitHubAsset {
    name: String,
    browser_download_url: String,
}

/// Callback invoked once the new executable has been downloaded, verified, pre-flight checked,
/// and atomically placed at `exe_path` (with the old executable saved at `backup_path`).
/// Returns `Ok(())` once the new worker is confirmed ready and handoff has begun.
pub type UpgradeHandoffFn = Arc<
    dyn Fn(
            PathBuf,
            PathBuf,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send>>
        + Send
        + Sync,
>;

struct UpdateInner {
    phase: UpdatePhase,
    latest: Option<CheckedRelease>,
    update_available: bool,
    message: String,
    checked_at_secs: Option<u64>,
}

pub struct UpdateManager {
    current_version: String,
    build_target: String,
    exe_path: Option<PathBuf>,
    config_path: Option<PathBuf>,
    handoff: Option<UpgradeHandoffFn>,
    writable_cached: AtomicBool,
    in_progress: AtomicBool,
    apply_cancel: tokio_util::sync::CancellationToken,
    apply_task: Mutex<Option<tokio::task::JoinHandle<()>>>,
    inner: Mutex<UpdateInner>,
}

/// Resolves the canonical path to the running executable, preferring the supervisor-provided
/// `IWAY_EXE_PATH` so workers still know the target path even after a rollback unlinks their
/// original inode (`/proc/self/exe (deleted)` on Linux).
pub fn resolve_canonical_exe_path() -> Result<PathBuf> {
    if let Some(raw) = std::env::var_os(supervisor::EXE_PATH_ENV)
        && !raw.is_empty()
    {
        return Ok(PathBuf::from(raw));
    }
    std::env::current_exe()
        .context("Failed to locate current executable path")?
        .canonicalize()
        .context("Failed to canonicalize current executable path")
}

struct InProgressGuard<'a>(&'a AtomicBool);

impl Drop for InProgressGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, AtomicOrdering::Release);
    }
}

struct CheckInProgressGuard<'a> {
    in_progress: &'a AtomicBool,
    inner: &'a Mutex<UpdateInner>,
}

impl Drop for CheckInProgressGuard<'_> {
    fn drop(&mut self) {
        {
            let mut guard = self.inner.lock();
            if guard.phase == UpdatePhase::Checking {
                guard.phase = UpdatePhase::Idle;
                guard.message = "Update check cancelled".to_string();
            }
        }
        self.in_progress.store(false, AtomicOrdering::Release);
    }
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Validates that `raw_url` uses HTTPS on an allowlisted GitHub host with no embedded userinfo.
pub fn validate_download_url(raw_url: &str) -> Result<Url> {
    let url = Url::parse(raw_url).with_context(|| format!("Invalid URL '{raw_url}'"))?;
    if url.scheme() != "https" {
        bail!("Refusing non-HTTPS update URL: {raw_url}");
    }
    if !url.username().is_empty() || url.password().is_some() {
        bail!("Refusing update URL with embedded credentials");
    }
    let host = url
        .host_str()
        .ok_or_else(|| anyhow!("Update URL is missing a host"))?;
    let host_lower = host.to_ascii_lowercase();
    if !ALLOWED_DOWNLOAD_HOSTS.contains(&host_lower.as_str()) {
        bail!("Refusing update URL on untrusted host '{host}'");
    }
    Ok(url)
}

fn build_http_client(request_timeout: Duration) -> Result<reqwest::Client> {
    // Ensure rustls has aws-lc-rs installed as its default crypto provider so `reqwest`
    // (`rustls-tls-webpki-roots-no-provider`) never panics or pulls in `ring`.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let redirect_policy = reqwest::redirect::Policy::custom(|attempt| {
        if attempt.previous().len() >= 5 {
            return attempt.error("Too many redirects while downloading update");
        }
        match validate_download_url(attempt.url().as_str()) {
            Ok(_) => attempt.follow(),
            Err(err) => attempt.error(err.to_string()),
        }
    });

    reqwest::Client::builder()
        .user_agent(format!("iway/{}", crate::VERSION))
        .connect_timeout(HTTP_CONNECT_TIMEOUT)
        .timeout(request_timeout)
        .redirect(redirect_policy)
        .https_only(true)
        .build()
        .context("Failed to construct HTTPS update client")
}

/// Expected archive filename for a given Rust target triple and git tag.
pub fn expected_archive_name(target: &str, tag: &str) -> String {
    match target {
        "x86_64-unknown-linux-gnu" => format!("iway-linux-amd64-{tag}.tar.gz"),
        "aarch64-unknown-linux-gnu" => format!("iway-linux-arm64-{tag}.tar.gz"),
        _ if target.contains("windows") => format!("iway-{target}-{tag}.zip"),
        _ => format!("iway-{target}-{tag}.tar.gz"),
    }
}

/// Parses a `.sha256sum` file (GNU `sha256sum`, macOS `shasum -a 256`, or PowerShell
/// `Get-FileHash`) and returns the 32-byte digest after validating the expected filename.
pub fn parse_sha256sum(content: &str, expected_filename: &str) -> Result<[u8; 32]> {
    let content = content.strip_prefix('\u{feff}').unwrap_or(content);
    let lines: Vec<&str> = content
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect();
    let single_line = lines.len() == 1;
    for line in lines {
        let mut parts = line.split_whitespace();
        let Some(hex_str) = parts.next() else {
            continue;
        };
        if let Some(file_part) = parts.next() {
            let cleaned = file_part.trim_start_matches('*');
            let base = Path::new(cleaned)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(cleaned);
            if base != expected_filename {
                continue;
            }
            return decode_sha256_hex(hex_str);
        } else if single_line {
            return decode_sha256_hex(hex_str);
        }
    }
    bail!("No matching SHA-256 entry for '{expected_filename}'")
}

fn decode_sha256_hex(hex_str: &str) -> Result<[u8; 32]> {
    if hex_str.len() != 64 {
        bail!(
            "Invalid SHA-256 digest length: expected 64 hex chars, got {}",
            hex_str.len()
        );
    }
    let bytes = hex_str.as_bytes();
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

#[inline]
fn hex_nibble(b: u8) -> Result<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => bail!("Invalid hex character in SHA-256 checksum"),
    }
}

fn is_safe_archive_binary_path(path: &Path, expected_name: &str) -> bool {
    let mut normal_components = Vec::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(seg) => normal_components.push(seg),
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return false,
        }
    }
    normal_components.len() == 1 && normal_components[0] == expected_name
}

/// Extracts only the `iway` (Unix) or `iway.exe` (Windows) regular binary file from a verified
/// release archive into `dest_path`, enforcing strict path-traversal, entry-count, and size caps.
pub fn extract_binary_from_archive(archive_path: &Path, dest_path: &Path) -> Result<()> {
    let file = File::open(archive_path)
        .with_context(|| format!("Failed to open archive {}", archive_path.display()))?;
    extract_binary_from_file(file, dest_path)
}

fn extract_binary_from_file(file: File, dest_path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use flate2::read::GzDecoder;
        use std::os::unix::fs::OpenOptionsExt;

        let decoder = GzDecoder::new(file).take(MAX_DECOMPRESSED_ARCHIVE_BYTES);
        let mut archive = tar::Archive::new(decoder);

        for (entry_idx, entry_res) in archive
            .entries()
            .context("Failed to read tar entries")?
            .enumerate()
        {
            if entry_idx >= MAX_ARCHIVE_ENTRIES {
                bail!("Release archive exceeds maximum entry count ({MAX_ARCHIVE_ENTRIES})");
            }
            let entry = entry_res.context("Failed to read tar entry")?;
            if !entry.header().entry_type().is_file() {
                continue;
            }
            let entry_path = entry.path().context("Invalid tar entry path")?;
            if !is_safe_archive_binary_path(&entry_path, "iway") {
                continue;
            }
            if entry.size() > MAX_EXTRACTED_BINARY_BYTES {
                bail!("Extracted binary exceeds size cap ({MAX_EXTRACTED_BINARY_BYTES} bytes)");
            }

            let mut out = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o755)
                .open(dest_path)
                .with_context(|| {
                    format!("Failed to create staged binary at {}", dest_path.display())
                })?;

            let mut limited = entry.take(MAX_EXTRACTED_BINARY_BYTES + 1);
            let copied = std::io::copy(&mut limited, &mut out)
                .context("Failed to extract binary from tar.gz archive")?;
            if copied == 0 || copied > MAX_EXTRACTED_BINARY_BYTES {
                let _ = fs::remove_file(dest_path);
                bail!("Invalid extracted binary size ({copied} bytes)");
            }
            out.sync_all()
                .context("Failed to flush staged binary to disk")?;
            return Ok(());
        }
        bail!("Release archive did not contain an 'iway' executable entry")
    }

    #[cfg(windows)]
    {
        extract_binary_from_zip_file(file, dest_path)
    }
}

#[cfg(windows)]
fn extract_binary_from_zip_file(file: File, dest_path: &Path) -> Result<()> {
    let mut archive = zip::ZipArchive::new(file).context("Failed to parse zip release archive")?;
    if archive.len() > MAX_ARCHIVE_ENTRIES {
        bail!("Release zip archive exceeds maximum entry count ({MAX_ARCHIVE_ENTRIES})");
    }

    for i in 0..archive.len() {
        let entry = archive.by_index(i).context("Failed to read zip entry")?;
        if !entry.is_file() {
            continue;
        }
        let Some(enclosed) = entry.enclosed_name() else {
            continue;
        };
        if !is_safe_archive_binary_path(&enclosed, "iway.exe") {
            continue;
        }
        if entry.size() > MAX_EXTRACTED_BINARY_BYTES {
            bail!("Extracted binary exceeds size cap ({MAX_EXTRACTED_BINARY_BYTES} bytes)");
        }

        let mut out = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(dest_path)
            .with_context(|| {
                format!("Failed to create staged binary at {}", dest_path.display())
            })?;

        let mut limited = entry.take(MAX_EXTRACTED_BINARY_BYTES + 1);
        let copied = std::io::copy(&mut limited, &mut out)
            .context("Failed to extract binary from zip archive")?;
        if copied == 0 || copied > MAX_EXTRACTED_BINARY_BYTES {
            let _ = fs::remove_file(dest_path);
            bail!("Invalid extracted binary size ({copied} bytes)");
        }
        out.sync_all()
            .context("Failed to flush staged binary to disk")?;
        return Ok(());
    }
    bail!("Release zip archive did not contain an 'iway.exe' executable entry")
}

const MAX_PREFLIGHT_OUTPUT_BYTES: u64 = 64 * 1024;

/// Runs `bin` with `args`, capturing bounded stdout/stderr and killing the child process
/// if it exceeds `deadline` so no orphan process or blocking worker thread can leak.
fn run_bounded_command(
    bin: &Path,
    args: &[&OsStr],
    deadline: Instant,
) -> Result<(ExitStatus, Vec<u8>, Vec<u8>)> {
    let mut child = Command::new(bin)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("Failed to spawn {}", bin.display()))?;

    let stdout_handle = child.stdout.take().map(|pipe| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = pipe.take(MAX_PREFLIGHT_OUTPUT_BYTES).read_to_end(&mut buf);
            buf
        })
    });
    let stderr_handle = child.stderr.take().map(|pipe| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = pipe.take(MAX_PREFLIGHT_OUTPUT_BYTES).read_to_end(&mut buf);
            buf
        })
    });

    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    if let Some(h) = stdout_handle {
                        let _ = h.join();
                    }
                    if let Some(h) = stderr_handle {
                        let _ = h.join();
                    }
                    bail!("Staged binary pre-flight command timed out");
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                if let Some(h) = stdout_handle {
                    let _ = h.join();
                }
                if let Some(h) = stderr_handle {
                    let _ = h.join();
                }
                return Err(err).context("Failed waiting for staged binary pre-flight command");
            }
        }
    };

    let stdout = stdout_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    let stderr = stderr_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    Ok((status, stdout, stderr))
}

/// Validates a staged binary before installation by running `--version` and (when available)
/// `--check <config_path>` with a bounded deadline that actively kills hung child processes.
async fn preflight_validate_binary(staged_bin: &Path, config_path: Option<&Path>) -> Result<()> {
    let bin = staged_bin.to_path_buf();
    let cfg = config_path.map(Path::to_path_buf);

    tokio::task::spawn_blocking(move || -> Result<()> {
        let deadline = Instant::now() + PREFLIGHT_TIMEOUT;
        let (ver_status, ver_stdout, _) =
            run_bounded_command(&bin, &[OsStr::new("--version")], deadline)
                .with_context(|| format!("Failed to execute {} --version", bin.display()))?;
        if !ver_status.success() {
            bail!("Staged binary --version failed with status {}", ver_status);
        }
        let stdout = String::from_utf8_lossy(&ver_stdout);
        if !stdout.trim().starts_with("iway ") {
            bail!(
                "Unexpected --version output from staged binary: {}",
                stdout.trim()
            );
        }

        if let Some(cfg_path) = cfg {
            let (chk_status, _, chk_stderr) = run_bounded_command(
                &bin,
                &[
                    OsStr::new("--check"),
                    OsStr::new("--"),
                    cfg_path.as_os_str(),
                ],
                deadline,
            )
            .with_context(|| {
                format!(
                    "Failed to execute {} --check {}",
                    bin.display(),
                    cfg_path.display()
                )
            })?;
            if !chk_status.success() {
                let stderr = String::from_utf8_lossy(&chk_stderr);
                bail!(
                    "Staged binary failed --check {}: {}",
                    cfg_path.display(),
                    stderr.trim()
                );
            }
        }
        Ok(())
    })
    .await
    .context("Staged binary pre-flight validation task panicked")?
}

/// Atomically replaces `exe_path` with `staged_path`, saving the previous executable to
/// `backup_path` in the same directory for instant rollback.
pub fn replace_executable_atomically(
    exe_path: &Path,
    staged_path: &Path,
    backup_path: &Path,
) -> Result<()> {
    let _ = fs::remove_file(backup_path);

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;

        // Write backup to a freshly created exclusive temp file (never following any pre-existing
        // symlink at `backup_path`), then atomically rename into `backup_path`.
        static BACKUP_SEQ: AtomicU64 = AtomicU64::new(0);
        let seq = BACKUP_SEQ.fetch_add(1, AtomicOrdering::Relaxed);
        let tmp_bak =
            backup_path.with_file_name(format!(".iway-update-bak-{}-{seq}", std::process::id()));
        let mut src = File::open(exe_path)
            .with_context(|| format!("Failed to open current binary {}", exe_path.display()))?;
        let src_perms = src.metadata().ok().map(|m| m.permissions());
        let mut dst = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o700)
            .open(&tmp_bak)
            .with_context(|| {
                format!(
                    "Failed to create temporary backup file {}",
                    tmp_bak.display()
                )
            })?;
        if let Err(err) = std::io::copy(&mut src, &mut dst).and_then(|_| dst.sync_all()) {
            drop(dst);
            let _ = fs::remove_file(&tmp_bak);
            return Err(err).with_context(|| {
                format!(
                    "Failed to back up current binary {} to {}",
                    exe_path.display(),
                    backup_path.display()
                )
            });
        }
        if let Some(perms) = src_perms {
            let _ = dst.set_permissions(perms);
        }
        drop(dst);
        if let Err(err) = fs::rename(&tmp_bak, backup_path) {
            let _ = fs::remove_file(&tmp_bak);
            return Err(err).with_context(|| {
                format!(
                    "Failed to finalize backup {} from {}",
                    backup_path.display(),
                    tmp_bak.display()
                )
            });
        }
        if let Err(err) = fs::rename(staged_path, exe_path) {
            let _ = fs::remove_file(backup_path);
            return Err(err).with_context(|| {
                format!(
                    "Failed to atomically replace {} with {}",
                    exe_path.display(),
                    staged_path.display()
                )
            });
        }
        Ok(())
    }

    #[cfg(windows)]
    {
        fs::rename(exe_path, backup_path).with_context(|| {
            format!(
                "Failed to move running binary {} to {}",
                exe_path.display(),
                backup_path.display()
            )
        })?;
        if let Err(err) = fs::rename(staged_path, exe_path) {
            let _ = fs::rename(backup_path, exe_path);
            return Err(err).with_context(|| {
                format!(
                    "Failed to move staged binary {} into {}",
                    staged_path.display(),
                    exe_path.display()
                )
            });
        }
        Ok(())
    }
}

/// Restores `backup_path` back onto `exe_path` after a failed upgrade attempt.
pub fn rollback_executable(exe_path: &Path, backup_path: &Path) -> Result<()> {
    if !backup_path.exists() {
        bail!("Backup executable {} does not exist", backup_path.display());
    }
    #[cfg(unix)]
    {
        fs::rename(backup_path, exe_path).with_context(|| {
            format!(
                "Failed to restore backup {} to {}",
                backup_path.display(),
                exe_path.display()
            )
        })
    }
    #[cfg(windows)]
    {
        let mut failed_name = exe_path
            .file_name()
            .map(std::ffi::OsString::from)
            .unwrap_or_else(|| std::ffi::OsString::from("iway.exe"));
        failed_name.push(".failed");
        let failed = exe_path.with_file_name(failed_name);
        let _ = fs::remove_file(&failed);
        if exe_path.exists() {
            let _ = fs::rename(exe_path, &failed);
        }
        let res = fs::rename(backup_path, exe_path).with_context(|| {
            format!(
                "Failed to restore backup {} to {}",
                backup_path.display(),
                exe_path.display()
            )
        });
        let _ = fs::remove_file(&failed);
        res
    }
}

/// Removes stale staging or backup artifacts left behind in the canonical executable's directory.
pub fn cleanup_stale_update_files() {
    let Some(exe) = resolve_canonical_exe_path()
        .ok()
        .or_else(|| std::env::current_exe().ok())
    else {
        return;
    };
    let Some(dir) = exe.parent() else {
        return;
    };
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        if name.starts_with(".iway-update-")
            || name == ".iway.bak"
            || name == "iway.exe.bak"
            || name == "iway.exe.failed"
            || name == "iway.failed"
        {
            let _ = fs::remove_file(entry.path());
        }
    }
}

fn can_write_dir(dir: &Path) -> bool {
    static PROBE_SEQ: AtomicU64 = AtomicU64::new(0);
    let seq = PROBE_SEQ.fetch_add(1, AtomicOrdering::Relaxed);
    let probe = dir.join(format!(".iway-update-probe-{}-{seq}", std::process::id()));
    match OpenOptions::new().write(true).create_new(true).open(&probe) {
        Ok(_) => {
            let _ = fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

async fn download_bounded_bytes(
    client: &reqwest::Client,
    url: &str,
    max_bytes: usize,
) -> Result<Vec<u8>> {
    let validated = validate_download_url(url)?;
    let mut resp = client
        .get(validated)
        .header(reqwest::header::ACCEPT, "application/vnd.github+json")
        .send()
        .await
        .with_context(|| format!("HTTPS request failed for {url}"))?
        .error_for_status()
        .with_context(|| format!("HTTP error response from {url}"))?;

    if let Some(len) = resp.content_length()
        && len > max_bytes as u64
    {
        bail!("Response from {url} exceeds size limit ({len} > {max_bytes} bytes)");
    }

    let mut out = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .context("Error reading HTTPS response body")?
    {
        if out.len().saturating_add(chunk.len()) > max_bytes {
            bail!("Response from {url} exceeded size limit ({max_bytes} bytes)");
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

async fn download_archive_and_hash(
    client: &reqwest::Client,
    url: &str,
    dest_path: &Path,
) -> Result<(File, [u8; 32])> {
    let validated = validate_download_url(url)?;
    let mut resp = client
        .get(validated)
        .send()
        .await
        .with_context(|| format!("Failed to download release archive from {url}"))?
        .error_for_status()
        .with_context(|| format!("HTTP error downloading release archive from {url}"))?;

    if let Some(len) = resp.content_length()
        && len > MAX_ARCHIVE_BYTES as u64
    {
        bail!("Release archive exceeds size limit ({len} > {MAX_ARCHIVE_BYTES} bytes)");
    }

    let (chunk_tx, mut chunk_rx) = tokio::sync::mpsc::channel::<Option<bytes::Bytes>>(16);
    let writer_path = dest_path.to_path_buf();
    let writer_handle = tokio::task::spawn_blocking(move || -> Result<(File, [u8; 32])> {
        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&writer_path).with_context(|| {
            format!(
                "Failed to create temporary archive {}",
                writer_path.display()
            )
        })?;
        let mut hasher = Sha256::new();
        let mut completed = false;
        while let Some(item) = chunk_rx.blocking_recv() {
            match item {
                Some(chunk) => {
                    hasher.update(&chunk);
                    if let Err(err) = file.write_all(&chunk) {
                        drop(file);
                        let _ = fs::remove_file(&writer_path);
                        return Err(err).context("Failed to write release archive chunk to disk");
                    }
                }
                None => {
                    completed = true;
                    break;
                }
            }
        }
        if !completed {
            drop(file);
            let _ = fs::remove_file(&writer_path);
            bail!("Release archive download aborted before completion");
        }
        if let Err(err) = file.sync_all() {
            drop(file);
            let _ = fs::remove_file(&writer_path);
            return Err(err).context("Failed to flush downloaded release archive");
        }
        if let Err(err) = file.seek(SeekFrom::Start(0)) {
            drop(file);
            let _ = fs::remove_file(&writer_path);
            return Err(err).context("Failed to rewind downloaded release archive");
        }
        Ok((file, hasher.finalize().into()))
    });

    let mut total: usize = 0;
    while let Some(chunk_res) = resp.chunk().await.transpose() {
        let chunk = match chunk_res {
            Ok(c) => c,
            Err(err) => {
                drop(chunk_tx);
                let _ = writer_handle.await;
                return Err(err).context("Error while streaming release archive");
            }
        };
        total = total.saturating_add(chunk.len());
        if total > MAX_ARCHIVE_BYTES {
            drop(chunk_tx);
            let _ = writer_handle.await;
            bail!("Release archive exceeded size limit ({MAX_ARCHIVE_BYTES} bytes)");
        }
        if chunk_tx.send(Some(chunk)).await.is_err() {
            return writer_handle
                .await
                .context("Archive writer task panicked")?;
        }
    }
    let _ = chunk_tx.send(None).await;
    drop(chunk_tx);
    writer_handle
        .await
        .context("Archive writer task panicked")?
}

impl UpdateManager {
    pub fn new(config_path: Option<PathBuf>, handoff: Option<UpgradeHandoffFn>) -> Self {
        let exe_path = resolve_canonical_exe_path().ok();
        let initial_writable = handoff.is_some()
            && exe_path
                .as_deref()
                .and_then(|p| p.parent().map(can_write_dir))
                .unwrap_or(false);
        Self {
            current_version: crate::VERSION.to_string(),
            build_target: crate::BUILD_TARGET.to_string(),
            exe_path,
            config_path,
            handoff,
            writable_cached: AtomicBool::new(initial_writable),
            in_progress: AtomicBool::new(false),
            apply_cancel: tokio_util::sync::CancellationToken::new(),
            apply_task: Mutex::new(None),
            inner: Mutex::new(UpdateInner {
                phase: UpdatePhase::Idle,
                latest: None,
                update_available: false,
                message: "Idle".to_string(),
                checked_at_secs: None,
            }),
        }
    }

    /// Cancels any in-flight background self-update task and waits up to `grace` for it
    /// to finish cleanup or rollback before returning.
    pub async fn cancel_and_wait(&self, grace: Duration) {
        self.apply_cancel.cancel();
        let handle = self.apply_task.lock().take();
        if let Some(mut handle) = handle {
            tokio::select! {
                biased;
                _ = &mut handle => {}
                _ = tokio::time::sleep(grace) => {
                    handle.abort();
                    let _ = handle.await;
                    warn!("[Updater] Aborted in-flight update task after shutdown grace period");
                }
            }
        }
    }

    fn resolved_exe_path(&self) -> Result<PathBuf> {
        if let Some(ref p) = self.exe_path {
            return Ok(p.clone());
        }
        resolve_canonical_exe_path()
    }

    async fn refresh_writable(&self) -> bool {
        if self.handoff.is_none() {
            self.writable_cached.store(false, AtomicOrdering::Release);
            return false;
        }
        let exe = self.exe_path.clone();
        let ok = tokio::task::spawn_blocking(move || {
            exe.or_else(|| resolve_canonical_exe_path().ok())
                .and_then(|p| p.parent().map(can_write_dir))
                .unwrap_or(false)
        })
        .await
        .unwrap_or(false);
        self.writable_cached.store(ok, AtomicOrdering::Release);
        ok
    }

    /// Returns cached writability without performing synchronous filesystem probes on async
    /// worker threads (refreshed at startup and in `spawn_blocking` during check/apply).
    pub fn can_self_update(&self) -> bool {
        self.handoff.is_some() && self.writable_cached.load(AtomicOrdering::Acquire)
    }

    pub fn status_snapshot(&self) -> UpdateStatusSnapshot {
        let (phase, latest_version, update_available, release_url, asset_name, message, checked_at) = {
            let guard = self.inner.lock();
            (
                guard.phase,
                guard.latest.as_ref().map(|r| r.version.clone()),
                guard.update_available,
                guard.latest.as_ref().map(|r| r.html_url.clone()),
                guard.latest.as_ref().map(|r| r.archive_name.clone()),
                guard.message.clone(),
                guard.checked_at_secs,
            )
        };
        UpdateStatusSnapshot {
            phase,
            current_version: self.current_version.clone(),
            build_target: self.build_target.clone(),
            latest_version,
            update_available,
            release_url,
            asset_name,
            can_self_update: self.can_self_update(),
            message,
            checked_at_secs: checked_at,
        }
    }

    fn set_phase(&self, phase: UpdatePhase, message: impl Into<String>) {
        let mut guard = self.inner.lock();
        guard.phase = phase;
        guard.message = message.into();
    }

    /// Queries GitHub Releases for the latest stable release matching `BUILD_TARGET`.
    pub async fn check_latest(&self) -> Result<UpdateStatusSnapshot> {
        if self.handoff.is_some() {
            let exe = self.exe_path.clone();
            if let Ok(ok) = tokio::task::spawn_blocking(move || {
                exe.or_else(|| resolve_canonical_exe_path().ok())
                    .and_then(|p| p.parent().map(can_write_dir))
                    .unwrap_or(false)
            })
            .await
            {
                self.writable_cached.store(ok, AtomicOrdering::Release);
            }
        }
        if self
            .in_progress
            .compare_exchange(false, true, AtomicOrdering::AcqRel, AtomicOrdering::Acquire)
            .is_err()
        {
            bail!("Another update operation is already in progress");
        }
        let _guard = CheckInProgressGuard {
            in_progress: &self.in_progress,
            inner: &self.inner,
        };
        self.set_phase(UpdatePhase::Checking, "Checking GitHub Releases…");

        let res = self.check_latest_inner().await;
        match res {
            Ok(()) => Ok(self.status_snapshot()),
            Err(err) => {
                self.set_phase(UpdatePhase::Failed, format!("{err:#}"));
                Err(err)
            }
        }
    }

    async fn check_latest_inner(&self) -> Result<()> {
        let client = build_http_client(HTTP_CHECK_TIMEOUT)?;
        let body = download_bounded_bytes(&client, GITHUB_LATEST_RELEASE_URL, MAX_API_JSON_BYTES)
            .await
            .context("Failed to query GitHub latest release")?;
        let release: GitHubRelease =
            serde_json::from_slice(&body).context("Failed to parse GitHub release JSON")?;
        if release.draft || release.prerelease {
            bail!(
                "Latest GitHub release {} is draft/prerelease",
                release.tag_name
            );
        }

        let current = SemVer::parse(&self.current_version)?;
        let latest_ver = SemVer::parse(&release.tag_name)?;
        let latest_clean = release
            .tag_name
            .trim()
            .trim_start_matches(['v', 'V'])
            .to_string();
        let update_available = latest_ver > current;

        let archive_name = expected_archive_name(&self.build_target, &release.tag_name);
        let checksum_name = format!("{archive_name}.sha256sum");

        let archive_asset = release.assets.iter().find(|a| a.name == archive_name);
        let checksum_asset = release.assets.iter().find(|a| a.name == checksum_name);

        let now = unix_now_secs();
        let mut guard = self.inner.lock();
        guard.checked_at_secs = Some(now);
        guard.phase = UpdatePhase::Idle;

        if !update_available {
            guard.update_available = false;
            guard.latest = Some(CheckedRelease {
                tag_name: release.tag_name,
                version: latest_clean.clone(),
                html_url: release.html_url,
                archive_name,
                archive_url: String::new(),
                checksum_url: String::new(),
            });
            guard.message = format!("Already on latest version (v{})", self.current_version);
            return Ok(());
        }

        let (Some(archive), Some(checksum)) = (archive_asset, checksum_asset) else {
            guard.update_available = false;
            guard.latest = Some(CheckedRelease {
                tag_name: release.tag_name.clone(),
                version: latest_clean,
                html_url: release.html_url,
                archive_name: archive_name.clone(),
                archive_url: String::new(),
                checksum_url: String::new(),
            });
            guard.message = format!(
                "Release {} found, but no prebuilt asset '{}' + checksum for this platform",
                release.tag_name, archive_name
            );
            return Ok(());
        };

        validate_download_url(&archive.browser_download_url)?;
        validate_download_url(&checksum.browser_download_url)?;

        guard.update_available = true;
        guard.latest = Some(CheckedRelease {
            tag_name: release.tag_name,
            version: latest_clean.clone(),
            html_url: release.html_url,
            archive_name,
            archive_url: archive.browser_download_url.clone(),
            checksum_url: checksum.browser_download_url.clone(),
        });
        guard.message = format!("Update available: v{latest_clean}");
        Ok(())
    }

    /// Starts applying the previously checked update in a background task.
    /// Returns immediately once accepted; progress is observable via `status_snapshot()`.
    pub async fn start_apply(self: &Arc<Self>) -> Result<UpdateStatusSnapshot> {
        let Some(handoff) = self.handoff.clone() else {
            bail!(
                "Self-update is unavailable in standalone mode (requires supervised monitor startup)"
            );
        };
        if !self.refresh_writable().await {
            bail!("Executable directory is not writable by the current user");
        }

        let target_release = {
            let guard = self.inner.lock();
            if !guard.update_available {
                bail!("No newer release available; run Check Update first");
            }
            let Some(rel) = guard.latest.clone() else {
                bail!("No release metadata cached; run Check Update first");
            };
            if rel.archive_url.is_empty() || rel.checksum_url.is_empty() {
                bail!("Cached release has no downloadable asset for this platform");
            }
            rel
        };

        if self.apply_cancel.is_cancelled() {
            bail!("Server is shutting down; refusing to start self-update");
        }
        if self
            .in_progress
            .compare_exchange(false, true, AtomicOrdering::AcqRel, AtomicOrdering::Acquire)
            .is_err()
        {
            bail!("An update operation is already in progress");
        }

        self.set_phase(
            UpdatePhase::Downloading,
            format!("Downloading {}…", target_release.archive_name),
        );
        let snap = self.status_snapshot();

        let mgr = Arc::clone(self);
        let cancel = self.apply_cancel.clone();
        let handle = tokio::spawn(async move {
            let _guard = InProgressGuard(&mgr.in_progress);
            if let Err(err) = mgr.apply_inner(target_release, handoff, cancel).await {
                warn!("[Updater] Update failed: {err:#}");
                mgr.set_phase(UpdatePhase::Failed, format!("{err:#}"));
            }
            *mgr.apply_task.lock() = None;
        });
        *self.apply_task.lock() = Some(handle);

        Ok(snap)
    }

    async fn apply_inner(
        &self,
        release: CheckedRelease,
        handoff: UpgradeHandoffFn,
        cancel: tokio_util::sync::CancellationToken,
    ) -> Result<()> {
        let exe_path = self.resolved_exe_path()?;
        let exe_dir = exe_path
            .parent()
            .ok_or_else(|| anyhow!("Executable path has no parent directory"))?;

        let nonce = format!("{}-{}", std::process::id(), unix_now_secs());
        let tmp_archive = exe_dir.join(format!(".iway-update-{nonce}.archive"));
        let tmp_binary = exe_dir.join(format!(".iway-update-{nonce}.bin"));
        let backup_path = if cfg!(windows) {
            exe_dir.join("iway.exe.bak")
        } else {
            exe_dir.join(".iway.bak")
        };

        struct CleanupFiles(Vec<PathBuf>);
        impl Drop for CleanupFiles {
            fn drop(&mut self) {
                for p in &self.0 {
                    let _ = fs::remove_file(p);
                }
            }
        }
        let _cleanup = CleanupFiles(vec![tmp_archive.clone(), tmp_binary.clone()]);

        let client = build_http_client(HTTP_REQUEST_TIMEOUT)?;

        info!(
            "[Updater] Downloading {} ({})",
            release.archive_name, release.tag_name
        );
        let checksum_bytes =
            download_bounded_bytes(&client, &release.checksum_url, MAX_CHECKSUM_BYTES)
                .await
                .context("Failed to download .sha256sum")?;
        let checksum_text =
            String::from_utf8(checksum_bytes).context(".sha256sum file is not valid UTF-8")?;
        let expected_sha256 = parse_sha256sum(&checksum_text, &release.archive_name)?;

        let (archive_file, actual_sha256) =
            download_archive_and_hash(&client, &release.archive_url, &tmp_archive).await?;

        self.set_phase(UpdatePhase::Verifying, "Verifying SHA-256 checksum…");
        if !bool::from(actual_sha256.ct_eq(&expected_sha256)) {
            drop(archive_file);
            bail!(
                "SHA-256 checksum mismatch for {} (archive rejected)",
                release.archive_name
            );
        }

        self.set_phase(
            UpdatePhase::Verifying,
            "Extracting and running pre-flight checks…",
        );
        let bin_path = tmp_binary.clone();
        tokio::task::spawn_blocking(move || extract_binary_from_file(archive_file, &bin_path))
            .await
            .context("Archive extraction task panicked")??;

        preflight_validate_binary(&tmp_binary, self.config_path.as_deref()).await?;

        if cancel.is_cancelled() {
            let _ = fs::remove_file(&tmp_archive);
            let _ = fs::remove_file(&tmp_binary);
            bail!("Update cancelled during server shutdown");
        }

        self.set_phase(
            UpdatePhase::Applying,
            format!("Installing v{} atomically…", release.version),
        );
        {
            let exe = exe_path.clone();
            let bin = tmp_binary.clone();
            let bak = backup_path.clone();
            tokio::task::spawn_blocking(move || replace_executable_atomically(&exe, &bin, &bak))
                .await
                .context("Binary replacement task panicked")??;
        }

        self.set_phase(
            UpdatePhase::Restarting,
            format!(
                "Starting v{} and draining active connections…",
                release.version
            ),
        );
        info!(
            "[Updater] Installed v{}; requesting zero-downtime worker handoff",
            release.version
        );

        let handoff_res = tokio::select! {
            biased;
            _ = cancel.cancelled() => Err(anyhow!("Update cancelled before worker handoff completed")),
            res = handoff(exe_path.clone(), backup_path.clone()) => res,
        };
        if let Err(err) = handoff_res {
            let exe = exe_path.clone();
            let bak = backup_path.clone();
            let _ = tokio::task::spawn_blocking(move || {
                if bak.exists() {
                    let _ = rollback_executable(&exe, &bak);
                }
            })
            .await;
            return Err(err)
                .context("New version failed to start (rolled back to previous binary)");
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semver_parsing_and_ordering_work() {
        let v1 = SemVer::parse("v4.5.4").unwrap();
        let v2 = SemVer::parse("4.5.5").unwrap();
        let v3 = SemVer::parse("v4.6.0-rc.1").unwrap();
        let v4 = SemVer::parse("v4.6.0").unwrap();
        let v5 = SemVer::parse("5.0.0+meta").unwrap();

        assert!(v1 < v2);
        assert!(v2 < v3);
        assert!(v3 < v4);
        assert!(v4 < v5);
        assert_eq!(SemVer::parse("4.5.4").unwrap(), v1);

        assert!(SemVer::parse("not-a-version").is_err());
        assert!(SemVer::parse("4.5").is_err());
        assert!(SemVer::parse("4.5.4.1").is_err());
        assert!(SemVer::parse("4.5.4-").is_err());
    }

    #[test]
    fn url_validation_allows_github_https_and_rejects_untrusted() {
        assert!(validate_download_url(GITHUB_LATEST_RELEASE_URL).is_ok());
        assert!(
            validate_download_url(
                "https://github.com/iwayproxy/iway/releases/download/v4.5.4/iway.tar.gz"
            )
            .is_ok()
        );
        assert!(
            validate_download_url("https://objects.githubusercontent.com/github-production/foo")
                .is_ok()
        );

        assert!(validate_download_url("http://github.com/iwayproxy/iway").is_err());
        assert!(validate_download_url("https://evil.example.com/iway.tar.gz").is_err());
        assert!(validate_download_url("https://user:pass@github.com/iway.tar.gz").is_err());
        assert!(validate_download_url("file:///etc/passwd").is_err());
    }

    #[test]
    fn parse_sha256sum_handles_gnu_macos_and_powershell_formats() {
        let hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let expected = decode_sha256_hex(hex).unwrap();

        let gnu = format!("{hex}  iway-x86_64-unknown-linux-gnu-v4.5.4.tar.gz\n");
        assert_eq!(
            parse_sha256sum(&gnu, "iway-x86_64-unknown-linux-gnu-v4.5.4.tar.gz").unwrap(),
            expected
        );

        let ps = format!(
            "\u{feff}{}  iway-x86_64-pc-windows-msvc-v4.5.4.zip\r\n",
            hex.to_uppercase()
        );
        assert_eq!(
            parse_sha256sum(&ps, "iway-x86_64-pc-windows-msvc-v4.5.4.zip").unwrap(),
            expected
        );

        // Wrong filename or bad hex must fail.
        assert!(parse_sha256sum(&gnu, "other-file.tar.gz").is_err());
        assert!(parse_sha256sum("deadbeef  iway.tar.gz\n", "iway.tar.gz").is_err());
    }

    #[test]
    fn safe_archive_path_rejects_traversal_and_nested_paths() {
        assert!(is_safe_archive_binary_path(Path::new("iway"), "iway"));
        assert!(is_safe_archive_binary_path(Path::new("./iway"), "iway"));
        assert!(!is_safe_archive_binary_path(Path::new("../iway"), "iway"));
        assert!(!is_safe_archive_binary_path(
            Path::new("/usr/bin/iway"),
            "iway"
        ));
        assert!(!is_safe_archive_binary_path(Path::new("dir/iway"), "iway"));
        assert!(!is_safe_archive_binary_path(Path::new("README.md"), "iway"));
    }

    #[cfg(unix)]
    #[test]
    fn extract_binary_and_atomic_replace_with_rollback_work() {
        use flate2::Compression;
        use flate2::write::GzEncoder;

        let dir = std::env::temp_dir().join(format!(
            "iway-updater-test-{}-{}",
            std::process::id(),
            unix_now_secs()
        ));
        fs::create_dir_all(&dir).unwrap();

        let archive_path = dir.join("release.tar.gz");
        {
            let tar_gz = File::create(&archive_path).unwrap();
            let enc = GzEncoder::new(tar_gz, Compression::default());
            let mut builder = tar::Builder::new(enc);

            let mut hdr = tar::Header::new_gnu();
            let payload = b"#!/bin/sh\necho new-binary\n";
            hdr.set_size(payload.len() as u64);
            hdr.set_mode(0o755);
            hdr.set_cksum();
            builder.append_data(&mut hdr, "iway", &payload[..]).unwrap();

            let mut readme_hdr = tar::Header::new_gnu();
            let readme = b"readme";
            readme_hdr.set_size(readme.len() as u64);
            readme_hdr.set_mode(0o644);
            readme_hdr.set_cksum();
            builder
                .append_data(&mut readme_hdr, "README.md", &readme[..])
                .unwrap();
            builder.finish().unwrap();
        }

        let staged = dir.join("iway.staged");
        extract_binary_from_archive(&archive_path, &staged).unwrap();
        assert_eq!(fs::read(&staged).unwrap(), b"#!/bin/sh\necho new-binary\n");

        let live = dir.join("iway");
        let backup = dir.join(".iway.bak");
        fs::write(&live, b"old-binary").unwrap();

        replace_executable_atomically(&live, &staged, &backup).unwrap();
        assert_eq!(fs::read(&live).unwrap(), b"#!/bin/sh\necho new-binary\n");
        assert_eq!(fs::read(&backup).unwrap(), b"old-binary");

        rollback_executable(&live, &backup).unwrap();
        assert_eq!(fs::read(&live).unwrap(), b"old-binary");
        assert!(!backup.exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn extract_zip_binary_ignores_unsafe_entries_and_replaces_with_rollback() {
        let dir = std::env::temp_dir().join(format!(
            "iway-zip-updater-test-{}-{}",
            std::process::id(),
            unix_now_secs()
        ));
        fs::create_dir_all(&dir).unwrap();

        let zip_path = dir.join("release.zip");
        {
            let file = File::create(&zip_path).unwrap();
            let mut zw = zip::ZipWriter::new(file);
            let opts = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Stored);
            zw.start_file("../iway.exe", opts).unwrap();
            zw.write_all(b"evil-traversal").unwrap();
            zw.start_file("subdir/iway.exe", opts).unwrap();
            zw.write_all(b"nested-ignored").unwrap();
            zw.start_file("iway.exe", opts).unwrap();
            zw.write_all(b"MZ-valid-windows-binary").unwrap();
            zw.finish().unwrap();
        }

        let staged = dir.join("iway.exe.staged");
        extract_binary_from_archive(&zip_path, &staged).unwrap();
        assert_eq!(fs::read(&staged).unwrap(), b"MZ-valid-windows-binary");

        let live = dir.join("iway.exe");
        let backup = dir.join("iway.exe.bak");
        fs::write(&live, b"MZ-old-binary").unwrap();
        replace_executable_atomically(&live, &staged, &backup).unwrap();
        assert_eq!(fs::read(&live).unwrap(), b"MZ-valid-windows-binary");
        assert_eq!(fs::read(&backup).unwrap(), b"MZ-old-binary");

        rollback_executable(&live, &backup).unwrap();
        assert_eq!(fs::read(&live).unwrap(), b"MZ-old-binary");
        assert!(!backup.exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn expected_archive_name_matches_release_workflow_conventions() {
        assert_eq!(
            expected_archive_name("x86_64-unknown-linux-gnu", "v4.12.14"),
            "iway-linux-amd64-v4.12.14.tar.gz"
        );
        assert_eq!(
            expected_archive_name("aarch64-unknown-linux-gnu", "v4.12.14"),
            "iway-linux-arm64-v4.12.14.tar.gz"
        );
        assert_eq!(
            expected_archive_name("aarch64-apple-darwin", "v4.5.4"),
            "iway-aarch64-apple-darwin-v4.5.4.tar.gz"
        );
        assert_eq!(
            expected_archive_name("x86_64-pc-windows-msvc", "v4.5.4"),
            "iway-x86_64-pc-windows-msvc-v4.5.4.zip"
        );
    }

    #[test]
    fn can_write_dir_is_safe_under_concurrent_probes() {
        let dir = std::env::temp_dir().join(format!(
            "iway-probe-race-{}-{}",
            std::process::id(),
            unix_now_secs()
        ));
        fs::create_dir_all(&dir).unwrap();

        let handles: Vec<_> = (0..8)
            .map(|_| {
                let d = dir.clone();
                std::thread::spawn(move || {
                    for _ in 0..16 {
                        assert!(can_write_dir(&d));
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn run_bounded_command_kills_hung_child_on_timeout() {
        let start = Instant::now();
        let err = run_bounded_command(
            Path::new("/bin/sleep"),
            &[OsStr::new("10")],
            start + Duration::from_millis(120),
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("timed out"),
            "expected timeout error, got: {err:#}"
        );
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "hung child was not killed promptly"
        );
    }
}
