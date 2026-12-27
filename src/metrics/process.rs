use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use parking_lot::Mutex;
use serde::Serialize;

use crate::common::{coarse_elapsed_ms, coarse_now_ns};

#[derive(Debug, Clone, Serialize)]
pub struct ProcessHealthSnapshot {
    pub rss_bytes: Option<u64>,
    pub open_fds: Option<usize>,
    pub fd_limit: Option<u64>,
}

const NONE_SENTINEL: u64 = u64::MAX;

pub(super) struct ProcessHealthCache {
    epoch_ns: u64,
    /// Milliseconds since `epoch_ns` when the cached snapshot expires (`0` = never sampled).
    valid_until_ms: AtomicU64,
    rss_bytes: AtomicU64,
    open_fds: AtomicU64,
    fd_limit: AtomicU64,
    refresh_in_flight: AtomicBool,
    refresh_lock: Mutex<()>,
}

impl ProcessHealthCache {
    const REFRESH_TTL_MS: u64 = 10_000;

    pub(super) fn new() -> Self {
        Self {
            epoch_ns: coarse_now_ns(),
            valid_until_ms: AtomicU64::new(0),
            rss_bytes: AtomicU64::new(NONE_SENTINEL),
            open_fds: AtomicU64::new(NONE_SENTINEL),
            fd_limit: AtomicU64::new(NONE_SENTINEL),
            refresh_in_flight: AtomicBool::new(false),
            refresh_lock: Mutex::new(()),
        }
    }

    #[inline]
    fn decode_opt_u64(raw: u64) -> Option<u64> {
        (raw != NONE_SENTINEL).then_some(raw)
    }

    #[inline]
    fn read_cached(&self) -> ProcessHealthSnapshot {
        ProcessHealthSnapshot {
            rss_bytes: Self::decode_opt_u64(self.rss_bytes.load(Ordering::Relaxed)),
            open_fds: Self::decode_opt_u64(self.open_fds.load(Ordering::Relaxed))
                .map(|v| v as usize),
            fd_limit: Self::decode_opt_u64(self.fd_limit.load(Ordering::Relaxed)),
        }
    }

    #[inline(always)]
    pub(super) fn snapshot_coarse(self: &Arc<Self>, now_ns: u64) -> ProcessHealthSnapshot {
        let now_ms = coarse_elapsed_ms(self.epoch_ns, now_ns);
        let valid_until = self.valid_until_ms.load(Ordering::Acquire);
        if valid_until != 0 && now_ms < valid_until {
            return self.read_cached();
        }
        // Populate the initial sample synchronously once (`valid_until == 0`) so the very first
        // `/metrics` scrape is never empty; subsequent TTL refreshes inside a Tokio runtime run
        // on `spawn_blocking` so high-FD `/proc/self/fd` scans never stall async proxy workers.
        if valid_until != 0
            && let Ok(handle) = tokio::runtime::Handle::try_current()
        {
            if self
                .refresh_in_flight
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                let cache = Arc::clone(self);
                handle.spawn_blocking(move || {
                    struct ResetFlag<'a>(&'a AtomicBool);
                    impl Drop for ResetFlag<'_> {
                        fn drop(&mut self) {
                            self.0.store(false, Ordering::Release);
                        }
                    }
                    let _reset = ResetFlag(&cache.refresh_in_flight);
                    let _ = cache.refresh_slow(now_ms);
                });
            }
            return self.read_cached();
        }
        self.refresh_slow(now_ms)
    }

    #[cold]
    #[inline(never)]
    fn refresh_slow(&self, now_ms: u64) -> ProcessHealthSnapshot {
        let _guard = self.refresh_lock.lock();
        let valid_until = self.valid_until_ms.load(Ordering::Acquire);
        if valid_until != 0 && now_ms < valid_until {
            return self.read_cached();
        }
        let snapshot = collect_process_health();
        self.rss_bytes.store(
            snapshot.rss_bytes.unwrap_or(NONE_SENTINEL),
            Ordering::Relaxed,
        );
        self.open_fds.store(
            snapshot.open_fds.map_or(NONE_SENTINEL, |v| v as u64),
            Ordering::Relaxed,
        );
        self.fd_limit.store(
            snapshot.fd_limit.unwrap_or(NONE_SENTINEL),
            Ordering::Relaxed,
        );
        self.valid_until_ms.store(
            now_ms.saturating_add(Self::REFRESH_TTL_MS).max(1),
            Ordering::Release,
        );
        snapshot
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn count_open_fds(dir: &str) -> Option<usize> {
    // Subtract 1 for the directory reader FD opened by `read_dir`.
    std::fs::read_dir(dir)
        .ok()
        .map(|iter| iter.count().saturating_sub(1))
}

fn collect_process_health() -> ProcessHealthSnapshot {
    #[cfg(target_os = "linux")]
    {
        // Fast single-line `/proc/self/statm` avoids scanning all of `/proc/self/status`.
        let rss_bytes = std::fs::read_to_string("/proc/self/statm")
            .ok()
            .and_then(|s| {
                let pages: u64 = s.split_whitespace().nth(1)?.parse().ok()?;
                // SAFETY: `sysconf(_SC_PAGESIZE)` is thread-safe and has no preconditions.
                let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
                if page_size > 0 {
                    Some(pages.saturating_mul(page_size as u64))
                } else {
                    None
                }
            });
        let open_fds = count_open_fds("/proc/self/fd");
        let fd_limit = {
            let mut rl = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            // SAFETY: Valid pointer to initialized `rlimit` struct.
            let ret = unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) };
            if ret == 0 && rl.rlim_cur != libc::RLIM_INFINITY {
                #[allow(clippy::unnecessary_cast)]
                Some(rl.rlim_cur as u64)
            } else {
                None
            }
        };
        ProcessHealthSnapshot {
            rss_bytes,
            open_fds,
            fd_limit,
        }
    }

    #[cfg(target_os = "macos")]
    {
        // Direct Mach `task_info(MACH_TASK_BASIC_INFO)` + `getrlimit(RLIMIT_NOFILE)` avoids
        // fork/exec of `ps` on a Tokio async worker thread (~1 µs vs ~5 ms).
        #[repr(C)]
        struct MachTaskBasicInfo {
            virtual_size: u64,
            resident_size: u64,
            resident_size_max: u64,
            user_time: [i32; 2],
            system_time: [i32; 2],
            policy: i32,
            suspend_count: i32,
        }
        const MACH_TASK_BASIC_INFO: i32 = 20;

        unsafe extern "C" {
            fn task_info(
                target_task: u32,
                flavor: i32,
                task_info_out: *mut i32,
                task_info_out_cnt: *mut u32,
            ) -> i32;
        }

        let rss_bytes = {
            let mut info = std::mem::MaybeUninit::<MachTaskBasicInfo>::zeroed();
            let mut count =
                (std::mem::size_of::<MachTaskBasicInfo>() / std::mem::size_of::<u32>()) as u32;
            // SAFETY: `info` matches XNU `mach_task_basic_info` (48 bytes = 12 `natural_t` words)
            // and `libc::mach_task_self()` returns the current process's Mach task port.
            #[allow(deprecated)]
            let kr = unsafe {
                task_info(
                    libc::mach_task_self(),
                    MACH_TASK_BASIC_INFO,
                    info.as_mut_ptr().cast::<i32>(),
                    &mut count,
                )
            };
            if kr == 0 {
                // SAFETY: `task_info` returned `KERN_SUCCESS (0)` and initialized `info`.
                Some(unsafe { info.assume_init() }.resident_size)
            } else {
                None
            }
        };

        let open_fds = count_open_fds("/dev/fd");
        let fd_limit = {
            let mut rl = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            // SAFETY: Valid pointer to `libc::rlimit`.
            let ret = unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) };
            if ret == 0 && rl.rlim_cur < libc::RLIM_INFINITY {
                Some(rl.rlim_cur)
            } else {
                None
            }
        };

        ProcessHealthSnapshot {
            rss_bytes,
            open_fds,
            fd_limit,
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

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod tests {
    use super::*;

    #[test]
    fn collects_nonzero_rss_and_open_fds_without_spawning_subprocess() {
        let health = collect_process_health();
        assert!(
            health.rss_bytes.is_some_and(|b| b >= 64 * 1024),
            "expected realistic RSS bytes, got {:?}",
            health.rss_bytes
        );
        assert!(
            health.open_fds.is_some_and(|n| n >= 3),
            "expected at least stdio fds, got {:?}",
            health.open_fds
        );
        assert!(
            health.fd_limit.is_some_and(|l| l >= 64),
            "expected realistic fd_limit, got {:?}",
            health.fd_limit
        );
    }
}
