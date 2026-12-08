use std::time::Instant;

use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct ProcessHealthSnapshot {
    pub rss_bytes: Option<u64>,
    pub open_fds: Option<usize>,
    pub fd_limit: Option<u64>,
}

pub(super) struct CachedProcessHealth {
    pub(super) sampled_at: Instant,
    pub(super) snapshot: ProcessHealthSnapshot,
}

pub(super) fn collect_process_health() -> ProcessHealthSnapshot {
    #[cfg(target_os = "linux")]
    {
        let rss_bytes = std::fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|s| {
                s.lines().find_map(|line| {
                    let rest = line.strip_prefix("VmRSS:")?.trim();
                    let kb: u64 = rest.split_whitespace().next()?.parse().ok()?;
                    Some(kb.saturating_mul(1024))
                })
            });
        let open_fds = std::fs::read_dir("/proc/self/fd")
            .ok()
            .map(|iter| iter.count());
        let fd_limit = std::fs::read_to_string("/proc/self/limits")
            .ok()
            .and_then(|s| {
                s.lines().find_map(|line| {
                    let rest = line.strip_prefix("Max open files")?.trim();
                    rest.split_whitespace().next()?.parse::<u64>().ok()
                })
            });
        ProcessHealthSnapshot {
            rss_bytes,
            open_fds,
            fd_limit,
        }
    }

    #[cfg(target_os = "macos")]
    {
        let open_fds = std::fs::read_dir("/dev/fd").ok().map(|iter| iter.count());
        let rss_bytes = std::process::Command::new("ps")
            .args(["-o", "rss=", "-p", &std::process::id().to_string()])
            .output()
            .ok()
            .filter(|out| out.status.success())
            .and_then(|out| {
                let s = String::from_utf8_lossy(&out.stdout);
                s.trim()
                    .parse::<u64>()
                    .ok()
                    .map(|kb| kb.saturating_mul(1024))
            });
        ProcessHealthSnapshot {
            rss_bytes,
            open_fds,
            fd_limit: None,
        }
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        ProcessHealthSnapshot {
            rss_bytes: None,
            open_fds: None,
            fd_limit: None,
        }
    }
}
