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
        SUPERVISOR_FD_ENV,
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

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum ReadyOutcome {
        Ready,
        ShutdownRequested,
    }

    static SIGNAL_PIPE_WRITE_FD: AtomicI32 = AtomicI32::new(-1);
    static SUPERVISOR_FD_ADOPTED: AtomicBool = AtomicBool::new(false);

    #[inline]
    unsafe fn errno_ptr() -> *mut libc::c_int {
        #[cfg(target_os = "linux")]
        {
            unsafe { libc::__errno_location() }
        }
        #[cfg(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "dragonfly"
        ))]
        {
            unsafe { libc::__error() }
        }
        #[cfg(any(target_os = "netbsd", target_os = "openbsd"))]
        {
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

    fn reap_draining_children(draining: &mut Vec<Child>) {
        draining.retain_mut(|child| match child.try_wait() {
            Ok(Some(_)) => false,
            Ok(None) => true,
            Err(_) => false,
        });
    }

    fn terminate_draining_children(draining: &mut Vec<Child>, wait_timeout: Duration) {
        if draining.is_empty() {
            return;
        }
        for child in draining.iter() {
            let pid = child.id() as i32;
            if pid > 0 {
                // SAFETY: forwarding SIGTERM to our direct draining child.
                unsafe {
                    libc::kill(pid, libc::SIGTERM);
                }
            }
        }
        let deadline = Instant::now() + wait_timeout;
        while Instant::now() < deadline {
            reap_draining_children(draining);
            if draining.is_empty() {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        for child in draining.iter_mut() {
            let _ = child.kill();
            let _ = child.wait();
        }
        draining.clear();
    }

    fn shutdown_all_children(
        active: &mut ManagedWorker,
        draining: &mut Vec<Child>,
        wait_timeout: Duration,
    ) {
        active.send_signal(libc::SIGTERM);
        for child in draining.iter() {
            let pid = child.id() as i32;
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
            reap_draining_children(draining);
            if active_done && draining.is_empty() {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        if !active_done {
            let _ = active.child.kill();
            let _ = active.child.wait();
        }
        for child in draining.iter_mut() {
            let _ = child.kill();
            let _ = child.wait();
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

        let mut draining: Vec<Child> = Vec::new();
        let mut pending_solo_notify = false;
        let exit_code = loop {
            let had_draining = !draining.is_empty();
            reap_draining_children(&mut draining);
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
            let mut pfds = [
                libc::pollfd {
                    fd: sig_read_fd.as_raw_fd(),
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
            let ret = unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, 500) };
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
                        libc::SIGCHLD => reap_draining_children(&mut draining),
                        _ => {}
                    }
                }
                if should_stop {
                    shutdown_all_children(&mut active, &mut draining, shutdown_wait);
                    break ExitCode::SUCCESS;
                }
            }

            if pfds[1].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
                let mut line = String::new();
                match active.ipc_reader.read_line(&mut line) {
                    Ok(0) => {
                        // Active worker closed IPC; wait for exit on next loop iteration.
                        std::thread::sleep(Duration::from_millis(50));
                    }
                    Ok(_) => {
                        let trimmed = line.trim();
                        if trimmed == "UPGRADE" || trimmed.starts_with("UPGRADE ") {
                            let backup_path = exe_path.with_file_name(".iway.bak");
                            if !draining.is_empty() {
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
                                            let _ = active.send_line("DRAIN");
                                            let old = std::mem::replace(&mut active, next_worker);
                                            active_quic_gen = next_gen;
                                            active_quic_shards =
                                                crate::config::Config::from_file(config_path)
                                                    .map(|c| c.tuic().udp_endpoints())
                                                    .unwrap_or(active_quic_shards);
                                            draining.push(old.child);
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

    /// Worker-side handle to the supervisor IPC socket.
    pub struct WorkerSupervisorBridge {
        writer: Arc<Mutex<tokio::net::unix::OwnedWriteHalf>>,
        pending_reply: Arc<Mutex<Option<oneshot::Sender<Result<()>>>>>,
        drain_rx: oneshot::Receiver<()>,
        solo_rx: tokio::sync::mpsc::Receiver<()>,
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
            Self::from_std_stream(std_stream).map(Some)
        }

        fn from_std_stream(std_stream: StdUnixStream) -> Result<Self> {
            set_nonblocking(std_stream.as_raw_fd())?;
            let tokio_stream = TokioUnixStream::from_std(std_stream)
                .context("Failed to register supervisor IPC socket with Tokio")?;
            let (read_half, write_half) = tokio_stream.into_split();

            let pending_reply: Arc<Mutex<Option<oneshot::Sender<Result<()>>>>> =
                Arc::new(Mutex::new(None));
            let (drain_tx, drain_rx) = oneshot::channel();
            let (solo_tx, solo_rx) = tokio::sync::mpsc::channel(4);

            let reader_pending = Arc::clone(&pending_reply);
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
                            }
                        }
                    }
                }
            });

            Ok(Self {
                writer: Arc::new(Mutex::new(write_half)),
                pending_reply,
                drain_rx,
                solo_rx,
            })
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
            Arc::new(move |_exe_path, backup_path| {
                let writer = Arc::clone(&writer);
                let pending = Arc::clone(&pending);
                Box::pin(async move {
                    let (tx, rx) = oneshot::channel();
                    {
                        let mut slot = pending.lock().await;
                        if slot.is_some() {
                            bail!("An upgrade handoff is already awaiting supervisor confirmation");
                        }
                        *slot = Some(tx);
                    }
                    // Keep sending the backup path argument for backward compatibility with
                    // long-lived `<= v4.7.3` parent supervisors (which never restart during
                    // rolling upgrades and match `strip_prefix("UPGRADE ")`). New supervisors
                    // accept `UPGRADE ...` and derive `.iway.bak` locally.
                    let cmd = format!("UPGRADE {}\n", backup_path.display());
                    {
                        let mut w = writer.lock().await;
                        if let Err(err) = w.write_all(cmd.as_bytes()).await {
                            let _ = pending.lock().await.take();
                            return Err(err)
                                .context("Failed to send UPGRADE command to supervisor");
                        }
                        if let Err(err) = w.flush().await {
                            let _ = pending.lock().await.take();
                            return Err(err).context("Failed to flush UPGRADE command");
                        }
                    }
                    match tokio::time::timeout(Duration::from_secs(45), rx).await {
                        Ok(Ok(res)) => res,
                        Ok(Err(_)) => bail!("Supervisor closed IPC channel during upgrade handoff"),
                        Err(_) => {
                            let _ = pending.lock().await.take();
                            bail!("Timed out waiting for supervisor upgrade confirmation")
                        }
                    }
                })
            })
        }

        /// Takes the `DRAIN` and `SOLO` receivers driven by the supervisor IPC reader task.
        pub fn into_receivers(self) -> (oneshot::Receiver<()>, tokio::sync::mpsc::Receiver<()>) {
            (self.drain_rx, self.solo_rx)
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
            let bridge = WorkerSupervisorBridge::from_std_stream(child_stream).unwrap();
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
