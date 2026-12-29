//! Transparent lightweight process supervisor for zero-downtime rolling upgrades.
//!
//! - On **Unix** (Linux/macOS): when `[monitor].enabled = true`, the initial `iway` process runs
//!   a tiny single-threaded supervisor (no Tokio runtime) that keeps `systemd`'s `MainPID` stable,
//!   forwards `SIGTERM`/`SIGINT`/`SIGHUP` to the active worker, and orchestrates rolling
//!   `READY` / `DRAIN` / rollback handoffs over an anonymous inherited `socketpair(AF_UNIX)`.
//! - On **Windows**: self-update replaces the binary via `.bak` rename and triggers a clean
//!   restart by spawning the updated binary and signalling the current process to shut down.

pub const SUPERVISOR_FD_ENV: &str = "IWAY_SUPERVISOR_FD";
pub const SUPERVISED_MODE_ENV: &str = "IWAY_SUPERVISED";
pub const QUIC_GEN_ENV: &str = "IWAY_QUIC_GEN";
pub const QUIC_UPGRADE_ENV: &str = "IWAY_QUIC_UPGRADE";
pub const QUIC_OLD_SHARDS_ENV: &str = "IWAY_QUIC_OLD_SHARDS";
pub const EXE_PATH_ENV: &str = "IWAY_EXE_PATH";
pub const SUPERVISOR_METRICS_IPC_ENV: &str = "IWAY_SUPERVISOR_METRICS_IPC";

/// Returns `true` when this process is running as a worker spawned by the iWay supervisor.
pub fn is_supervised_worker() -> bool {
    std::env::var_os(SUPERVISED_MODE_ENV).is_some()
}

/// Returns `(quic_generation, quic_dual_gen_upgrade)` assigned by the supervisor for this worker.
pub fn worker_quic_generation_from_env() -> (u8, bool) {
    let generation = std::env::var(QUIC_GEN_ENV)
        .ok()
        .and_then(|v| v.trim().parse::<u8>().ok())
        .unwrap_or(0)
        & 1;
    let dual = std::env::var(QUIC_UPGRADE_ENV)
        .ok()
        .is_some_and(|v| v.trim() == "1");
    (generation, dual)
}

#[cfg(unix)]
mod unix_imp {
    use super::{
        EXE_PATH_ENV, QUIC_GEN_ENV, QUIC_OLD_SHARDS_ENV, QUIC_UPGRADE_ENV, SUPERVISED_MODE_ENV,
        SUPERVISOR_FD_ENV, SUPERVISOR_METRICS_IPC_ENV,
    };
    use crate::updater::{UpgradeHandoffFn, cleanup_stale_update_files, rollback_executable};
    use anyhow::{Context, Result, anyhow, bail};
    use std::io::{BufRead, BufReader, Write};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::os::unix::net::UnixStream as StdUnixStream;
    use std::path::Path;
    use std::process::{Child, Command, ExitCode};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
    use std::time::{Duration, Instant};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
    use tokio::net::UnixStream as TokioUnixStream;
    use tokio::sync::{Mutex, oneshot};

    const NEW_WORKER_READY_TIMEOUT: Duration = Duration::from_secs(30);
    const MIN_SHUTDOWN_WAIT_TIMEOUT: Duration = Duration::from_secs(15);
    const SHUTDOWN_WAIT_SLACK: Duration = Duration::from_secs(10);
    const MAX_METRICS_IPC_LINE_BYTES: usize = 4 * 1024 * 1024;

    struct DrainingWorker {
        pid: u32,
        child: Child,
        ipc_reader: Option<BufReader<StdUnixStream>>,
        partial_line: Vec<u8>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum ReadyOutcome {
        Ready,
        ShutdownRequested,
    }

    static SIGNAL_PIPE_WRITE_FD: AtomicI32 = AtomicI32::new(-1);
    static SUPERVISOR_FD_ADOPTED: AtomicBool = AtomicBool::new(false);

    #[inline]
    fn errno_ptr() -> *mut libc::c_int {
        #[cfg(target_os = "linux")]
        {
            // SAFETY: `__errno_location` returns the valid thread-local `errno` pointer.
            unsafe { libc::__errno_location() }
        }
        #[cfg(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "dragonfly"
        ))]
        {
            // SAFETY: `__error` returns the valid thread-local `errno` pointer.
            unsafe { libc::__error() }
        }
        #[cfg(any(target_os = "netbsd", target_os = "openbsd"))]
        {
            // SAFETY: `__errno` returns the valid thread-local `errno` pointer.
            unsafe { libc::__errno() }
        }
    }

    extern "C" fn handle_unix_signal(sig: libc::c_int) {
        let fd = SIGNAL_PIPE_WRITE_FD.load(Ordering::Relaxed);
        if fd >= 0 {
            // SAFETY: Saving and restoring thread-local `errno` prevents a full-pipe `EAGAIN`
            // from clobbering `errno` observed by interrupted syscalls (`poll`/`waitpid`).
            let saved_errno = unsafe { *errno_ptr() };
            let byte = (sig & 0xFF) as u8;
            // SAFETY: `write(2)` is async-signal-safe per POSIX.1-2008; best-effort non-blocking
            // 1-byte wake into the supervisor's self-pipe.
            let _ = unsafe { libc::write(fd, (&byte as *const u8).cast(), 1) };
            // SAFETY: Restoring previously captured `errno` before returning from signal handler.
            unsafe {
                *errno_ptr() = saved_errno;
            }
        }
    }

    fn set_cloexec(fd: RawFd, enable: bool) -> Result<()> {
        // SAFETY: `fd` is an open file descriptor owned by this process.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        if flags < 0 {
            return Err(std::io::Error::last_os_error()).context("fcntl(F_GETFD) failed");
        }
        let next = if enable {
            flags | libc::FD_CLOEXEC
        } else {
            flags & !libc::FD_CLOEXEC
        };
        // SAFETY: setting FD_CLOEXEC on a valid file descriptor.
        if unsafe { libc::fcntl(fd, libc::F_SETFD, next) } < 0 {
            return Err(std::io::Error::last_os_error()).context("fcntl(F_SETFD) failed");
        }
        Ok(())
    }

    fn set_nonblocking(fd: RawFd) -> Result<()> {
        // SAFETY: `fd` is an open file descriptor owned by this process.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0 {
            return Err(std::io::Error::last_os_error()).context("fcntl(F_GETFL) failed");
        }
        // SAFETY: setting O_NONBLOCK on a valid file descriptor.
        if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
            return Err(std::io::Error::last_os_error()).context("fcntl(F_SETFL) failed");
        }
        Ok(())
    }

    fn validate_unix_stream_fd(fd: RawFd) -> Result<()> {
        let mut sock_type: libc::c_int = 0;
        let mut opt_len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: `getsockopt` writes at most `opt_len` bytes into `sock_type`.
        if unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_TYPE,
                (&mut sock_type as *mut libc::c_int).cast(),
                &mut opt_len,
            )
        } < 0
        {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("{SUPERVISOR_FD_ENV}={fd} is not a valid socket"));
        }
        if sock_type != libc::SOCK_STREAM {
            bail!("{SUPERVISOR_FD_ENV}={fd} is not a SOCK_STREAM socket");
        }
        // SAFETY: `sockaddr_storage` is POD and zero-initialized before passing to `getsockname`.
        let mut addr: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let mut addr_len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        // SAFETY: `getsockname` populates up to `addr_len` bytes of `addr`.
        if unsafe {
            libc::getsockname(
                fd,
                (&mut addr as *mut libc::sockaddr_storage).cast::<libc::sockaddr>(),
                &mut addr_len,
            )
        } < 0
        {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("getsockname failed for {SUPERVISOR_FD_ENV}={fd}"));
        }
        if addr.ss_family as libc::c_int != libc::AF_UNIX {
            bail!("{SUPERVISOR_FD_ENV}={fd} is not an AF_UNIX socket");
        }
        Ok(())
    }

    fn create_signal_pipe() -> Result<(OwnedFd, OwnedFd)> {
        let mut fds = [0 as RawFd; 2];
        // SAFETY: `pipe` initializes both elements of `fds` on success.
        if unsafe { libc::pipe(fds.as_mut_ptr()) } < 0 {
            return Err(std::io::Error::last_os_error()).context("pipe() failed");
        }
        // SAFETY: `fds[0]` and `fds[1]` are freshly created open descriptors.
        let read_fd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        let write_fd = unsafe { OwnedFd::from_raw_fd(fds[1]) };
        set_cloexec(read_fd.as_raw_fd(), true)?;
        set_cloexec(write_fd.as_raw_fd(), true)?;
        set_nonblocking(read_fd.as_raw_fd())?;
        set_nonblocking(write_fd.as_raw_fd())?;
        Ok((read_fd, write_fd))
    }

    fn install_signal_handlers(write_fd: RawFd) -> Result<()> {
        SIGNAL_PIPE_WRITE_FD.store(write_fd, Ordering::Release);
        for sig in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP, libc::SIGCHLD] {
            // SAFETY: `sigaction` is a POD C struct; zeroing initializes `sa_mask` cleanly.
            let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
            action.sa_sigaction = handle_unix_signal as *const () as usize;
            action.sa_flags = libc::SA_RESTART;
            // SAFETY: installing async-signal-safe `handle_unix_signal` for standard POSIX signals.
            if unsafe { libc::sigaction(sig, &action, std::ptr::null_mut()) } < 0 {
                return Err(std::io::Error::last_os_error())
                    .with_context(|| format!("sigaction({sig}) failed"));
            }
        }
        Ok(())
    }

    fn create_ipc_socketpair() -> Result<(StdUnixStream, OwnedFd)> {
        let mut fds = [0 as RawFd; 2];
        // SAFETY: `socketpair` initializes both elements of `fds` on success.
        if unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, fds.as_mut_ptr()) } < 0 {
            return Err(std::io::Error::last_os_error()).context("socketpair() failed");
        }
        // SAFETY: `fds[0]` and `fds[1]` are freshly created open sockets.
        let parent_fd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        let child_fd = unsafe { OwnedFd::from_raw_fd(fds[1]) };
        // Parent end must NOT leak into child; child end MUST survive `exec`.
        set_cloexec(parent_fd.as_raw_fd(), true)?;
        set_cloexec(child_fd.as_raw_fd(), false)?;
        let parent_stream = StdUnixStream::from(parent_fd);
        Ok((parent_stream, child_fd))
    }

    struct ManagedWorker {
        child: Child,
        ipc_reader: BufReader<StdUnixStream>,
        ipc_writer: StdUnixStream,
    }

    impl ManagedWorker {
        fn pid(&self) -> i32 {
            self.child.id() as i32
        }

        fn send_signal(&self, sig: libc::c_int) {
            let pid = self.pid();
            if pid > 0 {
                // SAFETY: sending a signal to our direct child process.
                unsafe {
                    libc::kill(pid, sig);
                }
            }
        }

        fn send_line(&mut self, line: &str) -> Result<()> {
            self.ipc_writer.write_all(line.as_bytes())?;
            self.ipc_writer.write_all(b"\n")?;
            self.ipc_writer.flush()?;
            Ok(())
        }
    }

    fn spawn_worker(
        exe_path: &Path,
        config_path: &Path,
        quic_gen: u8,
        dual_gen_upgrade: bool,
        old_quic_shards: Option<usize>,
    ) -> Result<ManagedWorker> {
        let (parent_stream, child_fd) = create_ipc_socketpair()?;
        let child_raw_fd = child_fd.as_raw_fd();

        let mut cmd = Command::new(exe_path);
        cmd.arg("--")
            .arg(config_path)
            .env(SUPERVISED_MODE_ENV, "1")
            .env(SUPERVISOR_FD_ENV, child_raw_fd.to_string())
            .env(EXE_PATH_ENV, exe_path)
            .env(QUIC_GEN_ENV, (quic_gen & 1).to_string());
        if dual_gen_upgrade {
            cmd.env(QUIC_UPGRADE_ENV, "1");
            if let Some(old_shards) = old_quic_shards {
                cmd.env(QUIC_OLD_SHARDS_ENV, old_shards.to_string());
            }
        } else {
            cmd.env_remove(QUIC_UPGRADE_ENV);
            cmd.env_remove(QUIC_OLD_SHARDS_ENV);
        }
        cmd.env(SUPERVISOR_METRICS_IPC_ENV, "1");
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::process::CommandExt;
            // SAFETY: `getpid(2)` is always safe.
            let parent_pid = unsafe { libc::getpid() };
            // SAFETY: `pre_exec` runs between `fork` and `exec` and only invokes async-signal-safe
            // syscalls (`prctl`, `getppid`) to ensure the worker receives `SIGTERM` if the
            // supervisor crashes or is killed with `SIGKILL` (preventing SO_REUSEPORT split-brain).
            unsafe {
                cmd.pre_exec(move || {
                    if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    if libc::getppid() != parent_pid {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::BrokenPipe,
                            "supervisor exited before worker exec",
                        ));
                    }
                    Ok(())
                });
            }
        }
        let child = cmd
            .spawn()
            .with_context(|| format!("Failed to spawn iWay worker {}", exe_path.display()))?;

        // Close our copy of the child's end immediately after spawn.
        drop(child_fd);

        let writer = parent_stream
            .try_clone()
            .context("Failed to clone supervisor IPC socket")?;
        Ok(ManagedWorker {
            child,
            ipc_reader: BufReader::new(parent_stream),
            ipc_writer: writer,
        })
    }

    /// Waits for a freshly spawned worker to report `READY\n`, returning early if the supervisor
    /// receives `SIGTERM`/`SIGINT` (preserving `SIGHUP` in `pending_sighup`), or returning an
    /// error if the worker exits prematurely or times out.
    fn wait_for_worker_ready(
        worker: &mut ManagedWorker,
        sig_read_fd: RawFd,
        timeout: Duration,
        pending_sighup: &mut bool,
    ) -> Result<ReadyOutcome> {
        let deadline = Instant::now() + timeout;
        let ipc_fd = worker.ipc_reader.get_ref().as_raw_fd();

        loop {
            if let Some(status) = worker
                .child
                .try_wait()
                .context("Failed to poll child worker status")?
            {
                bail!("New worker exited prematurely with status {status}");
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                bail!("Timed out waiting for new worker READY signal ({timeout:?})");
            }
            let wait_ms = remaining.as_millis().min(250) as libc::c_int;
            let mut pfds = [
                libc::pollfd {
                    fd: sig_read_fd,
                    events: libc::POLLIN,
                    revents: 0,
                },
                libc::pollfd {
                    fd: ipc_fd,
                    events: libc::POLLIN,
                    revents: 0,
                },
            ];
            // SAFETY: `pfds` is a valid 2-element stack array.
            let ret = unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, wait_ms) };
            if ret < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err).context("poll() failed while awaiting worker READY");
            }
            if pfds[0].revents & libc::POLLIN != 0 {
                let sigs = drain_signal_pipe(sig_read_fd);
                if sigs.contains(&libc::SIGHUP) {
                    *pending_sighup = true;
                }
                if sigs
                    .iter()
                    .any(|&s| s == libc::SIGTERM || s == libc::SIGINT)
                {
                    return Ok(ReadyOutcome::ShutdownRequested);
                }
            }
            if pfds[1].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
                let mut line = String::new();
                let n = worker
                    .ipc_reader
                    .read_line(&mut line)
                    .context("Failed to read READY line from new worker")?;
                if n == 0 {
                    let status = worker.child.wait().ok();
                    bail!("New worker closed IPC channel before READY (status={status:?})");
                }
                let trimmed = line.trim();
                if trimmed == "READY" {
                    return Ok(ReadyOutcome::Ready);
                }
                bail!("Unexpected startup message from new worker: '{trimmed}'");
            }
        }
    }

    fn drain_signal_pipe(fd: RawFd) -> Vec<libc::c_int> {
        let mut out = Vec::new();
        let mut buf = [0u8; 64];
        loop {
            // SAFETY: non-blocking read into a stack buffer.
            let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
            if n <= 0 {
                break;
            }
            for &b in &buf[..n as usize] {
                out.push(b as libc::c_int);
            }
        }
        out
    }

    /// Non-blockingly drains any complete `METRICS_DELTA ` lines from a draining worker's IPC
    /// socket and forwards them to the currently active worker.
    fn pump_draining_worker_ipc(worker: &mut DrainingWorker, active: Option<&mut ManagedWorker>) {
        let Some(reader) = worker.ipc_reader.as_mut() else {
            return;
        };
        let mut active = active;
        loop {
            match reader.read_until(b'\n', &mut worker.partial_line) {
                Ok(0) => {
                    worker.ipc_reader = None;
                    worker.partial_line.clear();
                    break;
                }
                Ok(_) => {
                    if !worker.partial_line.ends_with(b"\n") {
                        if worker.partial_line.len() > MAX_METRICS_IPC_LINE_BYTES {
                            worker.partial_line.clear();
                            worker.ipc_reader = None;
                        }
                        break;
                    }
                    if worker.partial_line.len() <= MAX_METRICS_IPC_LINE_BYTES
                        && let Ok(line) = std::str::from_utf8(&worker.partial_line)
                    {
                        let trimmed = line.trim();
                        if trimmed.starts_with("METRICS_DELTA ")
                            && let Some(act) = active.as_deref_mut()
                        {
                            let _ = act.send_line(trimmed);
                        }
                    }
                    worker.partial_line.clear();
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    if worker.partial_line.len() > MAX_METRICS_IPC_LINE_BYTES {
                        worker.partial_line.clear();
                        worker.ipc_reader = None;
                    }
                    break;
                }
                Err(_) => {
                    worker.ipc_reader = None;
                    worker.partial_line.clear();
                    break;
                }
            }
        }
    }

    fn reap_draining_children(
        draining: &mut Vec<DrainingWorker>,
        mut active: Option<&mut ManagedWorker>,
    ) {
        draining.retain_mut(|worker| match worker.child.try_wait() {
            Ok(Some(_)) | Err(_) => {
                pump_draining_worker_ipc(worker, active.as_deref_mut());
                if let Some(act) = active.as_deref_mut() {
                    let _ = act.send_line(&format!("METRICS_DRAIN_CLEAR {}", worker.pid));
                }
                false
            }
            Ok(None) => true,
        });
    }

    fn terminate_draining_children(draining: &mut Vec<DrainingWorker>, wait_timeout: Duration) {
        if draining.is_empty() {
            return;
        }
        for worker in draining.iter() {
            let pid = worker.child.id() as i32;
            if pid > 0 {
                // SAFETY: forwarding SIGTERM to our direct draining child.
                unsafe {
                    libc::kill(pid, libc::SIGTERM);
                }
            }
        }
        let deadline = Instant::now() + wait_timeout;
        while Instant::now() < deadline {
            reap_draining_children(draining, None);
            if draining.is_empty() {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        for worker in draining.iter_mut() {
            let _ = worker.child.kill();
            let _ = worker.child.wait();
        }
        draining.clear();
    }

    fn shutdown_all_children(
        active: &mut ManagedWorker,
        draining: &mut Vec<DrainingWorker>,
        wait_timeout: Duration,
    ) {
        active.send_signal(libc::SIGTERM);
        for worker in draining.iter() {
            let pid = worker.child.id() as i32;
            if pid > 0 {
                // SAFETY: forwarding SIGTERM to our direct draining child.
                unsafe {
                    libc::kill(pid, libc::SIGTERM);
                }
            }
        }
        let deadline = Instant::now() + wait_timeout;
        let mut active_done = false;
        while Instant::now() < deadline {
            if !active_done && matches!(active.child.try_wait(), Ok(Some(_)) | Err(_)) {
                active_done = true;
            }
            reap_draining_children(draining, None);
            if active_done && draining.is_empty() {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        if !active_done {
            let _ = active.child.kill();
            let _ = active.child.wait();
        }
        for worker in draining.iter_mut() {
            let _ = worker.child.kill();
            let _ = worker.child.wait();
        }
        draining.clear();
    }

    /// Runs the lightweight single-threaded Unix supervisor loop.
    pub fn run_supervisor(config_path: &Path, shutdown_grace_period: Duration) -> ExitCode {
        cleanup_stale_update_files();
        let shutdown_wait = shutdown_grace_period
            .saturating_add(SHUTDOWN_WAIT_SLACK)
            .max(MIN_SHUTDOWN_WAIT_TIMEOUT);

        let exe_path = match std::env::current_exe().and_then(|p| p.canonicalize()) {
            Ok(p) => p,
            Err(err) => {
                eprintln!("[Supervisor] Failed to locate current executable: {err}");
                return ExitCode::FAILURE;
            }
        };

        let (sig_read_fd, sig_write_fd) = match create_signal_pipe() {
            Ok(pair) => pair,
            Err(err) => {
                eprintln!("[Supervisor] Failed to create signal pipe: {err:#}");
                return ExitCode::FAILURE;
            }
        };
        if let Err(err) = install_signal_handlers(sig_write_fd.as_raw_fd()) {
            eprintln!("[Supervisor] Failed to install signal handlers: {err:#}");
            return ExitCode::FAILURE;
        }

        let mut active_quic_gen: u8 = 0;
        let mut active_quic_shards: usize = crate::config::Config::from_file(config_path)
            .map(|c| c.tuic().udp_endpoints())
            .unwrap_or(1);
        let mut active = match spawn_worker(&exe_path, config_path, active_quic_gen, false, None) {
            Ok(w) => w,
            Err(err) => {
                eprintln!("[Supervisor] Failed to start initial worker: {err:#}");
                return ExitCode::FAILURE;
            }
        };

        let mut pending_sighup = false;
        match wait_for_worker_ready(
            &mut active,
            sig_read_fd.as_raw_fd(),
            NEW_WORKER_READY_TIMEOUT,
            &mut pending_sighup,
        ) {
            Ok(ReadyOutcome::Ready) => {
                if pending_sighup {
                    active.send_signal(libc::SIGHUP);
                    pending_sighup = false;
                }
            }
            Ok(ReadyOutcome::ShutdownRequested) => {
                let mut empty = Vec::new();
                shutdown_all_children(&mut active, &mut empty, shutdown_wait);
                SIGNAL_PIPE_WRITE_FD.store(-1, Ordering::Release);
                return ExitCode::SUCCESS;
            }
            Err(err) => {
                eprintln!("[Supervisor] Initial worker failed to become ready: {err:#}");
                let code = active
                    .child
                    .try_wait()
                    .ok()
                    .flatten()
                    .and_then(|s| s.code())
                    .unwrap_or(1);
                let _ = active.child.kill();
                let _ = active.child.wait();
                SIGNAL_PIPE_WRITE_FD.store(-1, Ordering::Release);
                return ExitCode::from(code.clamp(1, 255) as u8);
            }
        }

        let mut draining: Vec<DrainingWorker> = Vec::new();
        let mut pending_solo_notify = false;
        let mut pending_metrics_seed: Option<String> = None;
        let exit_code = loop {
            let had_draining = !draining.is_empty();
            reap_draining_children(&mut draining, Some(&mut active));
            if (had_draining || pending_solo_notify) && draining.is_empty() {
                let _ = active.send_line("SOLO");
                pending_solo_notify = false;
            }
            if let Ok(Some(status)) = active.child.try_wait() {
                let code = status.code().unwrap_or(1);
                terminate_draining_children(&mut draining, shutdown_wait);
                break if status.success() {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::from(code.clamp(1, 255) as u8)
                };
            }

            let ipc_fd = active.ipc_reader.get_ref().as_raw_fd();
            let mut pfds = Vec::with_capacity(2 + draining.len());
            pfds.push(libc::pollfd {
                fd: sig_read_fd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            });
            pfds.push(libc::pollfd {
                fd: ipc_fd,
                events: libc::POLLIN,
                revents: 0,
            });
            let mut draining_poll_indices = Vec::with_capacity(draining.len());
            for (idx, worker) in draining.iter().enumerate() {
                if let Some(reader) = worker.ipc_reader.as_ref() {
                    pfds.push(libc::pollfd {
                        fd: reader.get_ref().as_raw_fd(),
                        events: libc::POLLIN,
                        revents: 0,
                    });
                    draining_poll_indices.push(idx);
                }
            }
            let has_buffered_ipc = !active.ipc_reader.buffer().is_empty();
            let poll_timeout_ms = if has_buffered_ipc { 0 } else { 500 };
            // SAFETY: `pfds` is a valid contiguous buffer of `pfds.len()` `pollfd` entries.
            let ret = unsafe {
                libc::poll(
                    pfds.as_mut_ptr(),
                    pfds.len() as libc::nfds_t,
                    poll_timeout_ms,
                )
            };
            if ret < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                eprintln!("[Supervisor] poll() failed: {err}");
                shutdown_all_children(&mut active, &mut draining, shutdown_wait);
                break ExitCode::FAILURE;
            }

            if pfds[0].revents & libc::POLLIN != 0 {
                let sigs = drain_signal_pipe(sig_read_fd.as_raw_fd());
                let mut should_stop = false;
                for sig in sigs {
                    match sig {
                        libc::SIGTERM | libc::SIGINT => should_stop = true,
                        libc::SIGHUP => active.send_signal(libc::SIGHUP),
                        libc::SIGCHLD => reap_draining_children(&mut draining, Some(&mut active)),
                        _ => {}
                    }
                }
                if should_stop {
                    shutdown_all_children(&mut active, &mut draining, shutdown_wait);
                    break ExitCode::SUCCESS;
                }
            }

            for (poll_slot, &drain_idx) in draining_poll_indices.iter().enumerate() {
                if pfds[2 + poll_slot].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0
                    && let Some(worker) = draining.get_mut(drain_idx)
                {
                    pump_draining_worker_ipc(worker, Some(&mut active));
                }
            }

            if has_buffered_ipc
                || pfds[1].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0
            {
                let mut line = String::new();
                match active.ipc_reader.read_line(&mut line) {
                    Ok(0) => {
                        // Active worker closed IPC; wait for exit on next loop iteration.
                        std::thread::sleep(Duration::from_millis(50));
                    }
                    Ok(_) => {
                        let trimmed = line.trim();
                        if trimmed.starts_with("METRICS_SEED ") {
                            if trimmed.len() <= MAX_METRICS_IPC_LINE_BYTES {
                                pending_metrics_seed = Some(trimmed.to_owned());
                            }
                        } else if trimmed == "UPGRADE" || trimmed.starts_with("UPGRADE ") {
                            let backup_path = exe_path.with_file_name(".iway.bak");
                            if !draining.is_empty() {
                                pending_metrics_seed = None;
                                if backup_path.exists() {
                                    let _ = rollback_executable(&exe_path, &backup_path);
                                }
                                let _ = active.send_line(
                                    "UPGRADE_ERR Another upgrade is still draining; wait for the previous worker to finish draining",
                                );
                                continue;
                            }
                            let next_gen = active_quic_gen ^ 1;
                            match spawn_worker(
                                &exe_path,
                                config_path,
                                next_gen,
                                true,
                                Some(active_quic_shards),
                            ) {
                                Ok(mut next_worker) => {
                                    match wait_for_worker_ready(
                                        &mut next_worker,
                                        sig_read_fd.as_raw_fd(),
                                        NEW_WORKER_READY_TIMEOUT,
                                        &mut pending_sighup,
                                    ) {
                                        Ok(ReadyOutcome::Ready) => {
                                            let _ = std::fs::remove_file(&backup_path);
                                            if let Some(seed_line) = pending_metrics_seed.take() {
                                                let _ = next_worker.send_line(&seed_line);
                                            }
                                            let _ = active.send_line("DRAIN");
                                            let old = std::mem::replace(&mut active, next_worker);
                                            active_quic_gen = next_gen;
                                            active_quic_shards =
                                                crate::config::Config::from_file(config_path)
                                                    .map(|c| c.tuic().udp_endpoints())
                                                    .unwrap_or(active_quic_shards);
                                            let old_pid = old.child.id();
                                            let old_reader = if set_nonblocking(
                                                old.ipc_reader.get_ref().as_raw_fd(),
                                            )
                                            .is_ok()
                                            {
                                                Some(old.ipc_reader)
                                            } else {
                                                None
                                            };
                                            draining.push(DrainingWorker {
                                                pid: old_pid,
                                                child: old.child,
                                                ipc_reader: old_reader,
                                                partial_line: Vec::new(),
                                            });
                                            pending_solo_notify = true;
                                            if pending_sighup {
                                                active.send_signal(libc::SIGHUP);
                                                pending_sighup = false;
                                            }
                                        }
                                        Ok(ReadyOutcome::ShutdownRequested) => {
                                            let _ = next_worker.child.kill();
                                            let _ = next_worker.child.wait();
                                            if backup_path.exists() {
                                                let _ =
                                                    rollback_executable(&exe_path, &backup_path);
                                            }
                                            shutdown_all_children(
                                                &mut active,
                                                &mut draining,
                                                shutdown_wait,
                                            );
                                            break ExitCode::SUCCESS;
                                        }
                                        Err(err) => {
                                            pending_metrics_seed = None;
                                            let _ = next_worker.child.kill();
                                            let _ = next_worker.child.wait();
                                            if backup_path.exists() {
                                                let _ =
                                                    rollback_executable(&exe_path, &backup_path);
                                            }
                                            let _ = active.send_line("SOLO");
                                            let msg = err.to_string().replace('\n', " ");
                                            let _ = active.send_line(&format!("UPGRADE_ERR {msg}"));
                                            if pending_sighup {
                                                active.send_signal(libc::SIGHUP);
                                                pending_sighup = false;
                                            }
                                        }
                                    }
                                }
                                Err(err) => {
                                    pending_metrics_seed = None;
                                    if backup_path.exists() {
                                        let _ = rollback_executable(&exe_path, &backup_path);
                                    }
                                    let msg = err.to_string().replace('\n', " ");
                                    let _ = active.send_line(&format!("UPGRADE_ERR {msg}"));
                                }
                            }
                        }
                    }
                    Err(_) => {
                        std::thread::sleep(Duration::from_millis(50));
                    }
                }
            }
        };

        SIGNAL_PIPE_WRITE_FD.store(-1, Ordering::Release);
        drop(sig_write_fd);
        drop(sig_read_fd);
        exit_code
    }

    #[derive(Default)]
    struct MetricsBridgeState {
        metrics: Option<Arc<crate::metrics::ServerMetrics>>,
        buffered_seed: Option<crate::metrics::handoff::MetricsHandoff>,
        drain_tracker: Option<crate::metrics::handoff::DrainDeltaTracker>,
    }

    /// Worker-side handle to the supervisor IPC socket.
    pub struct WorkerSupervisorBridge {
        writer: Arc<Mutex<tokio::net::unix::OwnedWriteHalf>>,
        pending_reply: Arc<Mutex<Option<oneshot::Sender<Result<()>>>>>,
        metrics_state: Arc<parking_lot::Mutex<MetricsBridgeState>>,
        metrics_ipc_supported: bool,
        drain_rx: Option<oneshot::Receiver<()>>,
        solo_rx: Option<tokio::sync::mpsc::Receiver<()>>,
    }

    impl WorkerSupervisorBridge {
        /// Adopts the inherited `IWAY_SUPERVISOR_FD` socketpair end if present.
        pub fn from_env() -> Result<Option<Self>> {
            let Some(raw) = std::env::var(SUPERVISOR_FD_ENV).ok() else {
                return Ok(None);
            };
            let fd: RawFd = raw
                .trim()
                .parse()
                .with_context(|| format!("Invalid {SUPERVISOR_FD_ENV}='{raw}'"))?;
            if fd <= 2 {
                bail!("Invalid {SUPERVISOR_FD_ENV} ({fd}): must not be negative or stdio fd");
            }
            if SUPERVISOR_FD_ADOPTED
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
            {
                bail!("{SUPERVISOR_FD_ENV} has already been adopted in this process");
            }
            // Validate that `fd` is an open AF_UNIX SOCK_STREAM descriptor before taking
            // ownership so a tampered env var cannot adopt an arbitrary file descriptor.
            validate_unix_stream_fd(fd)?;
            // Prevent pre-flight child processes (`--version` / `--check`) from inheriting the IPC fd.
            set_cloexec(fd, true)?;
            // SAFETY: `fd` is validated as an open AF_UNIX SOCK_STREAM descriptor inherited from
            // our parent supervisor and adopted at most once via `SUPERVISOR_FD_ADOPTED`.
            let owned = unsafe { OwnedFd::from_raw_fd(fd) };
            let std_stream = StdUnixStream::from(owned);
            let metrics_ipc_supported = std::env::var(SUPERVISOR_METRICS_IPC_ENV)
                .ok()
                .is_some_and(|v| v.trim() == "1");
            Self::from_std_stream(std_stream, metrics_ipc_supported).map(Some)
        }

        fn from_std_stream(std_stream: StdUnixStream, metrics_ipc_supported: bool) -> Result<Self> {
            set_nonblocking(std_stream.as_raw_fd())?;
            let tokio_stream = TokioUnixStream::from_std(std_stream)
                .context("Failed to register supervisor IPC socket with Tokio")?;
            let (read_half, write_half) = tokio_stream.into_split();

            let pending_reply: Arc<Mutex<Option<oneshot::Sender<Result<()>>>>> =
                Arc::new(Mutex::new(None));
            let metrics_state = Arc::new(parking_lot::Mutex::new(MetricsBridgeState::default()));
            let (drain_tx, drain_rx) = oneshot::channel();
            let (solo_tx, solo_rx) = tokio::sync::mpsc::channel(4);

            let reader_pending = Arc::clone(&pending_reply);
            let reader_metrics = Arc::clone(&metrics_state);
            tokio::spawn(async move {
                let mut reader = tokio::io::BufReader::new(read_half);
                let mut line = String::new();
                let mut drain_tx = Some(drain_tx);
                loop {
                    line.clear();
                    match reader.read_line(&mut line).await {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {
                            let trimmed = line.trim();
                            if trimmed == "DRAIN" {
                                if let Some(tx) = reader_pending.lock().await.take() {
                                    let _ = tx.send(Ok(()));
                                }
                                if let Some(tx) = drain_tx.take() {
                                    let _ = tx.send(());
                                }
                                break;
                            } else if trimmed == "SOLO" {
                                let _ = solo_tx.try_send(());
                            } else if let Some(err_msg) = trimmed.strip_prefix("UPGRADE_ERR ")
                                && let Some(tx) = reader_pending.lock().await.take()
                            {
                                let _ = tx.send(Err(anyhow!("{err_msg}")));
                            } else if let Some(json) = trimmed.strip_prefix("METRICS_SEED ") {
                                if let Ok(seed) = serde_json::from_str::<
                                    crate::metrics::handoff::MetricsHandoff,
                                >(json)
                                {
                                    let metrics_and_seed = {
                                        let mut st = reader_metrics.lock();
                                        if let Some(m) = st.metrics.as_ref() {
                                            Some((Arc::clone(m), seed))
                                        } else {
                                            st.buffered_seed = Some(seed);
                                            None
                                        }
                                    };
                                    if let Some((m, seed)) = metrics_and_seed {
                                        m.import_handoff(seed);
                                    }
                                }
                            } else if let Some(json) = trimmed.strip_prefix("METRICS_DELTA ") {
                                if let Ok(delta) = serde_json::from_str::<
                                    crate::metrics::handoff::DrainMetricsDelta,
                                >(json)
                                {
                                    let metrics =
                                        reader_metrics.lock().metrics.as_ref().map(Arc::clone);
                                    if let Some(m) = metrics {
                                        m.apply_drain_delta(delta);
                                    }
                                }
                            } else if let Some(pid_str) =
                                trimmed.strip_prefix("METRICS_DRAIN_CLEAR ")
                                && let Ok(pid) = pid_str.trim().parse::<u32>()
                            {
                                let metrics =
                                    reader_metrics.lock().metrics.as_ref().map(Arc::clone);
                                if let Some(m) = metrics {
                                    m.clear_drain_overlay(pid);
                                }
                            }
                        }
                    }
                }
            });

            Ok(Self {
                writer: Arc::new(Mutex::new(write_half)),
                pending_reply,
                metrics_state,
                metrics_ipc_supported,
                drain_rx: Some(drain_rx),
                solo_rx: Some(solo_rx),
            })
        }

        /// Attaches this worker's `ServerMetrics` instance so incoming `METRICS_SEED` /
        /// `METRICS_DELTA` messages are applied automatically and outgoing upgrades export state.
        pub fn attach_metrics(&self, metrics: Arc<crate::metrics::ServerMetrics>) {
            let buffered = {
                let mut st = self.metrics_state.lock();
                st.metrics = Some(Arc::clone(&metrics));
                st.buffered_seed.take()
            };
            if let Some(seed) = buffered {
                metrics.import_handoff(seed);
            }
        }

        /// Signals to the supervisor that this worker has bound all listeners and started serving.
        pub async fn notify_ready(&self) -> Result<()> {
            let mut w = self.writer.lock().await;
            w.write_all(b"READY\n").await?;
            w.flush().await?;
            Ok(())
        }

        /// Builds the `UpgradeHandoffFn` callback used by `UpdateManager` to ask the supervisor
        /// to launch the newly installed binary and roll back on failure.
        pub fn handoff_callback(&self) -> UpgradeHandoffFn {
            let writer = Arc::clone(&self.writer);
            let pending = Arc::clone(&self.pending_reply);
            let metrics_state = Arc::clone(&self.metrics_state);
            let metrics_ipc_supported = self.metrics_ipc_supported;
            Arc::new(move |_exe_path, backup_path| {
                let writer = Arc::clone(&writer);
                let pending = Arc::clone(&pending);
                let metrics_state = Arc::clone(&metrics_state);
                Box::pin(async move {
                    let (tx, rx) = oneshot::channel();
                    {
                        let mut slot = pending.lock().await;
                        if slot.is_some() {
                            bail!("An upgrade handoff is already awaiting supervisor confirmation");
                        }
                        *slot = Some(tx);
                    }
                    // Only emit `METRICS_SEED` when the parent supervisor advertised metrics IPC
                    // support (`IWAY_SUPERVISOR_METRICS_IPC=1`). Older (`<= v4.11.0`) supervisors
                    // poll without checking `BufReader::buffer().is_empty()`, so pipelining
                    // `METRICS_SEED` ahead of `UPGRADE` would strand `UPGRADE` in userspace.
                    let seed_line = if metrics_ipc_supported {
                        let metrics = metrics_state.lock().metrics.as_ref().map(Arc::clone);
                        metrics.and_then(|m| {
                            let (seed, tracker) = m.export_handoff();
                            metrics_state.lock().drain_tracker = Some(tracker);
                            serde_json::to_string(&seed)
                                .ok()
                                .filter(|s| s.len() + 14 <= MAX_METRICS_IPC_LINE_BYTES)
                                .map(|json| format!("METRICS_SEED {json}\n"))
                        })
                    } else {
                        None
                    };
                    // Keep sending the backup path argument for backward compatibility with
                    // long-lived `<= v4.7.3` parent supervisors (which never restart during
                    // rolling upgrades and match `strip_prefix("UPGRADE ")`). New supervisors
                    // accept `UPGRADE ...` and derive `.iway.bak` locally.
                    let cmd = format!("UPGRADE {}\n", backup_path.display());
                    {
                        let mut w = writer.lock().await;
                        if let Some(seed) = seed_line
                            && let Err(err) = w.write_all(seed.as_bytes()).await
                        {
                            let _ = pending.lock().await.take();
                            metrics_state.lock().drain_tracker = None;
                            return Err(err).context("Failed to send METRICS_SEED to supervisor");
                        }
                        if let Err(err) = w.write_all(cmd.as_bytes()).await {
                            let _ = pending.lock().await.take();
                            metrics_state.lock().drain_tracker = None;
                            return Err(err)
                                .context("Failed to send UPGRADE command to supervisor");
                        }
                        if let Err(err) = w.flush().await {
                            let _ = pending.lock().await.take();
                            metrics_state.lock().drain_tracker = None;
                            return Err(err).context("Failed to flush UPGRADE command");
                        }
                    }
                    let outcome = match tokio::time::timeout(Duration::from_secs(45), rx).await {
                        Ok(Ok(res)) => res,
                        Ok(Err(_)) => Err(anyhow!(
                            "Supervisor closed IPC channel during upgrade handoff"
                        )),
                        Err(_) => {
                            let _ = pending.lock().await.take();
                            Err(anyhow!(
                                "Timed out waiting for supervisor upgrade confirmation"
                            ))
                        }
                    };
                    if outcome.is_err() {
                        metrics_state.lock().drain_tracker = None;
                    }
                    outcome
                })
            })
        }

        /// Streams 1-second incremental `METRICS_DELTA` updates (plus one final flush once
        /// `stop` fires after `drain_for_upgrade` completes) so traffic on draining connections
        /// remains visible in the replacement worker's Monitor and zero bytes are lost on exit.
        pub async fn run_drain_telemetry_loop(
            &self,
            metrics: Arc<crate::metrics::ServerMetrics>,
            stop: tokio_util::sync::CancellationToken,
        ) {
            if !self.metrics_ipc_supported {
                return;
            }
            let mut tracker = self
                .metrics_state
                .lock()
                .drain_tracker
                .take()
                .unwrap_or_else(|| metrics.export_handoff().1);
            let pid = std::process::id();
            let mut ticker = crate::common::make_skip_interval(Duration::from_secs(1));

            loop {
                tokio::select! {
                    biased;
                    _ = stop.cancelled() => break,
                    _ = ticker.tick() => {
                        let delta = tracker.next_delta(&metrics, pid, false);
                        if self.send_drain_delta(&delta).await.is_err() {
                            return;
                        }
                    }
                }
            }

            let final_delta = tracker.next_delta(&metrics, pid, true);
            let _ = self.send_drain_delta(&final_delta).await;
        }

        async fn send_drain_delta(
            &self,
            delta: &crate::metrics::handoff::DrainMetricsDelta,
        ) -> Result<()> {
            let json = serde_json::to_string(delta)?;
            if json.len() + 15 > MAX_METRICS_IPC_LINE_BYTES {
                return Ok(());
            }
            let line = format!("METRICS_DELTA {json}\n");
            let mut w = self.writer.lock().await;
            w.write_all(line.as_bytes()).await?;
            w.flush().await?;
            Ok(())
        }

        /// Takes the `DRAIN` and `SOLO` receivers while keeping the bridge handle alive for
        /// sending `METRICS_DELTA` updates during `UpgradeDrain`.
        pub fn take_receivers(
            &mut self,
        ) -> Option<(oneshot::Receiver<()>, tokio::sync::mpsc::Receiver<()>)> {
            Some((self.drain_rx.take()?, self.solo_rx.take()?))
        }

        /// Takes the `DRAIN` and `SOLO` receivers driven by the supervisor IPC reader task.
        pub fn into_receivers(
            mut self,
        ) -> (oneshot::Receiver<()>, tokio::sync::mpsc::Receiver<()>) {
            self.take_receivers().expect("receivers only taken once")
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::path::PathBuf;

        #[tokio::test]
        async fn worker_supervisor_ipc_handles_ready_solo_upgrade_err_and_drain() {
            let (parent_stream, child_fd) = create_ipc_socketpair().unwrap();
            set_nonblocking(parent_stream.as_raw_fd()).unwrap();
            let parent_tokio = TokioUnixStream::from_std(parent_stream).unwrap();
            let (parent_read_half, mut parent_writer) = parent_tokio.into_split();
            let mut parent_reader = tokio::io::BufReader::new(parent_read_half);

            let child_stream = StdUnixStream::from(child_fd);
            let bridge = WorkerSupervisorBridge::from_std_stream(child_stream, false).unwrap();
            let handoff = bridge.handoff_callback();

            // 1. Worker sends READY\n.
            bridge.notify_ready().await.unwrap();
            let mut line = String::new();
            tokio::time::timeout(Duration::from_secs(2), parent_reader.read_line(&mut line))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(line.trim(), "READY");

            let (drain_rx, mut solo_rx) = bridge.into_receivers();

            // 2. Supervisor sends SOLO\n -> worker receives solo notification.
            parent_writer.write_all(b"SOLO\n").await.unwrap();
            parent_writer.flush().await.unwrap();
            tokio::time::timeout(Duration::from_secs(2), solo_rx.recv())
                .await
                .expect("timed out waiting for SOLO")
                .expect("SOLO channel closed unexpectedly");

            // 3. First upgrade attempt receives UPGRADE_ERR -> handoff returns Err and recovers.
            let h1 = Arc::clone(&handoff);
            let err_task = tokio::spawn(async move {
                h1(PathBuf::from("/tmp/iway"), PathBuf::from("/tmp/.iway.bak")).await
            });
            line.clear();
            tokio::time::timeout(Duration::from_secs(2), parent_reader.read_line(&mut line))
                .await
                .unwrap()
                .unwrap();
            assert!(line.trim().starts_with("UPGRADE "));
            parent_writer
                .write_all(b"UPGRADE_ERR new worker failed readiness\n")
                .await
                .unwrap();
            parent_writer.flush().await.unwrap();
            let err = tokio::time::timeout(Duration::from_secs(2), err_task)
                .await
                .unwrap()
                .unwrap()
                .unwrap_err();
            assert!(err.to_string().contains("new worker failed readiness"));

            // 4. Retry upgrade attempt receives DRAIN -> both handoff and drain_rx complete Ok.
            let ok_task = tokio::spawn(async move {
                handoff(PathBuf::from("/tmp/iway"), PathBuf::from("/tmp/.iway.bak")).await
            });
            line.clear();
            tokio::time::timeout(Duration::from_secs(2), parent_reader.read_line(&mut line))
                .await
                .unwrap()
                .unwrap();
            assert!(line.trim().starts_with("UPGRADE "));
            parent_writer.write_all(b"DRAIN\n").await.unwrap();
            parent_writer.flush().await.unwrap();
            tokio::time::timeout(Duration::from_secs(2), ok_task)
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            tokio::time::timeout(Duration::from_secs(2), drain_rx)
                .await
                .unwrap()
                .unwrap();
        }

        #[tokio::test]
        async fn worker_supervisor_ipc_relays_metrics_seed_and_drain_deltas() {
            let (old_parent, old_child_fd) = create_ipc_socketpair().unwrap();
            set_nonblocking(old_parent.as_raw_fd()).unwrap();
            let (old_p_read, mut old_p_write) =
                TokioUnixStream::from_std(old_parent).unwrap().into_split();
            let mut old_p_reader = tokio::io::BufReader::new(old_p_read);

            let (new_parent, new_child_fd) = create_ipc_socketpair().unwrap();
            set_nonblocking(new_parent.as_raw_fd()).unwrap();
            let (_new_p_read, mut new_p_write) =
                TokioUnixStream::from_std(new_parent).unwrap().into_split();

            let old_metrics = Arc::new(crate::metrics::ServerMetrics::new());
            old_metrics.tuic.bytes_tx.add(1024);
            old_metrics.tuic.bytes_rx.add(2048);
            let old_bridge =
                WorkerSupervisorBridge::from_std_stream(StdUnixStream::from(old_child_fd), true)
                    .unwrap();
            old_bridge.attach_metrics(Arc::clone(&old_metrics));

            let new_metrics = Arc::new(crate::metrics::ServerMetrics::new());
            let new_bridge =
                WorkerSupervisorBridge::from_std_stream(StdUnixStream::from(new_child_fd), true)
                    .unwrap();
            new_bridge.attach_metrics(Arc::clone(&new_metrics));

            // 1. Old worker initiates upgrade -> sends METRICS_SEED then UPGRADE.
            let handoff = old_bridge.handoff_callback();
            let upg_task = tokio::spawn(async move {
                handoff(PathBuf::from("/tmp/iway"), PathBuf::from("/tmp/.iway.bak")).await
            });

            let mut seed_line = String::new();
            tokio::time::timeout(
                Duration::from_secs(2),
                old_p_reader.read_line(&mut seed_line),
            )
            .await
            .unwrap()
            .unwrap();
            assert!(seed_line.starts_with("METRICS_SEED "));

            let mut upg_line = String::new();
            tokio::time::timeout(
                Duration::from_secs(2),
                old_p_reader.read_line(&mut upg_line),
            )
            .await
            .unwrap()
            .unwrap();
            assert!(upg_line.starts_with("UPGRADE "));

            // Supervisor forwards METRICS_SEED to new worker and sends DRAIN to old worker.
            new_p_write.write_all(seed_line.as_bytes()).await.unwrap();
            new_p_write.flush().await.unwrap();
            old_p_write.write_all(b"DRAIN\n").await.unwrap();
            old_p_write.flush().await.unwrap();
            tokio::time::timeout(Duration::from_secs(2), upg_task)
                .await
                .unwrap()
                .unwrap()
                .unwrap();

            // 2. Old worker transfers more bytes during drain and emits final METRICS_DELTA.
            old_metrics.tuic.bytes_rx.add(4096);
            let stop = tokio_util::sync::CancellationToken::new();
            stop.cancel();
            old_bridge
                .run_drain_telemetry_loop(Arc::clone(&old_metrics), stop)
                .await;

            let mut delta_line = String::new();
            tokio::time::timeout(
                Duration::from_secs(2),
                old_p_reader.read_line(&mut delta_line),
            )
            .await
            .unwrap()
            .unwrap();
            assert!(delta_line.starts_with("METRICS_DELTA "));

            new_p_write.write_all(delta_line.as_bytes()).await.unwrap();
            new_p_write.flush().await.unwrap();

            // Wait briefly for new worker's async IPC reader to apply seed + delta.
            tokio::time::timeout(Duration::from_secs(2), async {
                loop {
                    let s = new_metrics.snapshot();
                    if s.total_bytes_tx == 1024 && s.total_bytes_rx == 6144 {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("new worker should reflect exact seed + drain delta totals");
        }

        #[tokio::test]
        async fn legacy_supervisor_bridge_skips_metrics_seed_and_drain_deltas() {
            let (parent_stream, child_fd) = create_ipc_socketpair().unwrap();
            set_nonblocking(parent_stream.as_raw_fd()).unwrap();
            let (p_read, mut p_write) = TokioUnixStream::from_std(parent_stream)
                .unwrap()
                .into_split();
            let mut p_reader = tokio::io::BufReader::new(p_read);

            let metrics = Arc::new(crate::metrics::ServerMetrics::new());
            metrics.tuic.bytes_rx.add(4096);
            let bridge =
                WorkerSupervisorBridge::from_std_stream(StdUnixStream::from(child_fd), false)
                    .unwrap();
            bridge.attach_metrics(Arc::clone(&metrics));

            let handoff = bridge.handoff_callback();
            let upg_task = tokio::spawn(async move {
                handoff(PathBuf::from("/tmp/iway"), PathBuf::from("/tmp/.iway.bak")).await
            });

            // First and only line sent to an older (`<= v4.11.0`) supervisor must be `UPGRADE ...`
            // so `UPGRADE` can never be stranded behind `METRICS_SEED` in the old `BufReader`.
            let mut line = String::new();
            tokio::time::timeout(Duration::from_secs(2), p_reader.read_line(&mut line))
                .await
                .unwrap()
                .unwrap();
            assert!(
                line.starts_with("UPGRADE "),
                "expected UPGRADE directly without METRICS_SEED, got: {line:?}"
            );

            p_write.write_all(b"DRAIN\n").await.unwrap();
            p_write.flush().await.unwrap();
            tokio::time::timeout(Duration::from_secs(2), upg_task)
                .await
                .unwrap()
                .unwrap()
                .unwrap();

            // `run_drain_telemetry_loop` must return immediately without writing `METRICS_DELTA`.
            let stop = tokio_util::sync::CancellationToken::new();
            tokio::time::timeout(
                Duration::from_secs(1),
                bridge.run_drain_telemetry_loop(metrics, stop),
            )
            .await
            .expect("legacy supervisor bridge should skip drain telemetry loop immediately");
        }

        #[test]
        fn sync_bufreader_and_nonblocking_drain_pump_handle_pipelined_and_split_utf8() {
            // 1. Verify sync `BufReader<StdUnixStream>` detects pipelined `UPGRADE` after
            //    `METRICS_SEED` via `!reader.buffer().is_empty()`.
            let (parent_stream, child_fd) = create_ipc_socketpair().unwrap();
            let mut child_writer = StdUnixStream::from(child_fd);
            child_writer
                .write_all(b"METRICS_SEED {\"ok\":true}\nUPGRADE /tmp/.iway.bak\n")
                .unwrap();
            child_writer.flush().unwrap();

            let mut reader = BufReader::new(parent_stream);
            let mut first = String::new();
            reader.read_line(&mut first).unwrap();
            assert_eq!(first.trim(), "METRICS_SEED {\"ok\":true}");
            assert!(
                !reader.buffer().is_empty(),
                "second pipelined line should sit in BufReader's userspace buffer"
            );
            let mut second = String::new();
            reader.read_line(&mut second).unwrap();
            assert_eq!(second.trim(), "UPGRADE /tmp/.iway.bak");

            // 2. Verify `pump_draining_worker_ipc` handles a `METRICS_DELTA` line containing
            //    multi-byte UTF-8 split mid-codepoint across `WouldBlock`.
            let (drain_parent, drain_child_fd) = create_ipc_socketpair().unwrap();
            set_nonblocking(drain_parent.as_raw_fd()).unwrap();
            let mut drain_writer = StdUnixStream::from(drain_child_fd);

            let (active_parent, active_child_fd) = create_ipc_socketpair().unwrap();
            let mut active_child_reader = BufReader::new(StdUnixStream::from(active_child_fd));
            let active_writer = active_parent.try_clone().unwrap();
            let mut active = ManagedWorker {
                child: Command::new("true").spawn().unwrap(),
                ipc_reader: BufReader::new(active_parent),
                ipc_writer: active_writer,
            };
            let mut draining = DrainingWorker {
                pid: 9999,
                child: Command::new("true").spawn().unwrap(),
                ipc_reader: Some(BufReader::new(drain_parent)),
                partial_line: Vec::new(),
            };

            // '中' is 3 UTF-8 bytes `[0xE4, 0xB8, 0xAD]`; split right after the first byte.
            let full_line = "METRICS_DELTA {\"detail\":\"中文连接\"}\n".as_bytes();
            let split_at = full_line
                .iter()
                .position(|&b| b == 0xE4)
                .expect("UTF-8 lead byte")
                + 1;
            drain_writer.write_all(&full_line[..split_at]).unwrap();
            drain_writer.flush().unwrap();
            pump_draining_worker_ipc(&mut draining, Some(&mut active));
            assert_eq!(draining.partial_line.len(), split_at);

            drain_writer.write_all(&full_line[split_at..]).unwrap();
            drain_writer.flush().unwrap();
            pump_draining_worker_ipc(&mut draining, Some(&mut active));
            assert!(draining.partial_line.is_empty());

            let mut forwarded = String::new();
            active_child_reader.read_line(&mut forwarded).unwrap();
            assert_eq!(forwarded, "METRICS_DELTA {\"detail\":\"中文连接\"}\n");

            let _ = active.child.wait();
            let _ = draining.child.wait();
        }
    }
}

#[cfg(unix)]
pub use unix_imp::{WorkerSupervisorBridge, run_supervisor};

#[cfg(windows)]
mod windows_imp {
    use crate::updater::UpgradeHandoffFn;
    use parking_lot::Mutex;
    use std::path::PathBuf;
    use std::sync::Arc;
    use tokio_util::sync::CancellationToken;

    /// On Windows, records the newly installed executable path and its backup path for relaunch
    /// (with rollback on spawn failure) after the Tokio runtime shuts down and releases sockets.
    pub fn windows_handoff_callback(
        pending_relaunch: Arc<Mutex<Option<(PathBuf, PathBuf)>>>,
        shutdown: CancellationToken,
    ) -> UpgradeHandoffFn {
        Arc::new(move |exe_path, backup_path| {
            let pending_relaunch = Arc::clone(&pending_relaunch);
            let shutdown = shutdown.clone();
            Box::pin(async move {
                *pending_relaunch.lock() = Some((exe_path, backup_path));
                shutdown.cancel();
                Ok(())
            })
        })
    }
}

#[cfg(windows)]
pub use windows_imp::windows_handoff_callback;
