# iway Engineering Standards

## 1. Engineering Philosophy

This project follows professional systems engineering standards.

All code MUST prioritize:

1. Correctness
2. Security
3. Simplicity
4. Maintainability
5. Performance
6. Extensibility

Follow these principles:

- Clean Code
- SOLID
- DRY
- KISS
- YAGNI
- Separation of Concerns
- High Cohesion and Low Coupling

Do not apply these principles mechanically. Engineering judgment takes precedence over pattern compliance.

The simplest design that correctly solves the problem is preferred.

Every additional abstraction, dependency, indirection, and layer must have a clear justification.

## 2. Understand Before Changing

Before implementing any change:

- Inspect the existing project structure.
- Read relevant source files and module definitions.
- Understand existing data flow and dependency relationships.
- Identify existing abstractions and reusable components.
- Check existing tests and error-handling conventions.
- Understand the performance implications of the affected code.

Never assume the architecture based solely on filenames.

Do not redesign unrelated components.

Preserve existing architectural decisions unless there is a concrete reason to change them.

For complex changes, explain the design and implementation plan before proceeding.

### Mandatory Pre-Edit Global Impact Analysis

Before editing code, never patch only the local symptom. Trace the full impact graph across all 5 dimensions first:

1. **Full Call Graph & Sibling Paths**: Search the entire repository for every caller, constructor/initializer, and symmetric sibling path (Trojan ↔ TUIC, TCP ↔ UDP, FastTLS ↔ kTLS, `sendmmsg` ↔ `io_uring`, default ↔ `--no-default-features`). If the same invariant is duplicated in two or more places, consolidate it into one type or function instead of patching each copy separately.
2. **Concurrency, Lifecycle & Cancellation**: Trace what happens when the affected code is split across concurrent read/write tasks (`tokio::io::split`), interrupted by `SIGHUP` hot-reload, rolling-upgrade `drain`, or `CancellationToken`, or torn down on `Drop`/thread exit. Verify lock ordering, waker ownership, and permit/gauge release on every error and early-return branch.
3. **Cross-Dimensional Side Effects (Correctness ↔ Security ↔ Performance ↔ Compatibility)**:
   - Hot-path struct/function changes: check struct size growth, copies, allocations, locks/atomics, and syscalls before editing, and re-benchmark affected `hot_paths` groups afterward.
   - Security/ACL/limit changes: trace legitimate operator topologies (proxied Monitor access, dual-stack addresses, existing `config.toml`, older-supervisor rolling upgrades) so hardening does not break valid traffic.
   - Throughput/buffer/congestion tuning: evaluate queueing delay, jitter, and backpressure together with throughput.
4. **Platform & Feature Matrix**: Audit every `#[cfg(target_os = "linux")]`, `#[cfg(windows)]`, `#[cfg(unix)]`, and `#[cfg(feature = "monitor")]` / `--no-default-features` branch in the touched files and their callers—not only the host OS.
5. **Confirm Before High-Impact Edits**: For changes touching the data plane (`src/net/`, `src/processor/`, `src/protocol/`), concurrency state machines, or security/config semantics, present the global impact analysis and change plan to the user for confirmation before editing.

## 3. Clean Code Requirements

### Naming

- Use precise, meaningful, domain-specific names.
- Avoid ambiguous names and unnecessary abbreviations.
- Names must communicate intent.
- Boolean values should clearly express a condition.
- Types, functions, variables, and modules must follow Rust naming conventions.

### Functions

- Each function should have one clear responsibility.
- Keep control flow straightforward.
- Prefer early returns over deeply nested conditions.
- Avoid excessive parameters.
- Avoid hidden side effects.
- Separate decision-making from execution when it improves clarity.
- Do not split simple logic into excessive tiny functions.

### Modules

- Each module must have a clear responsibility.
- Maintain high cohesion and low coupling.
- Keep implementation details private by default.
- Expose only necessary public interfaces.
- Avoid circular dependencies.
- Avoid creating modules solely to satisfy arbitrary file-size limits.

### Abstraction

- Prefer composition and explicit dependencies.
- Avoid premature generalization.
- Do not introduce unnecessary traits, generics, macros, wrappers, or indirection.
- Abstract only when there is a real shared concept or a meaningful architectural boundary.
- Avoid duplicate business logic.
- Do not sacrifice readability for superficial code reuse.

### Comments and Documentation

- Code should communicate intent without excessive comments.
- Explain why, invariants, constraints, and non-obvious decisions.
- Document public APIs and important architectural contracts.
- Remove obsolete and misleading comments.
- Never use comments to compensate for unclear code.

## 4. Rust Engineering Standards

### Ownership and Borrowing

- Design ownership boundaries deliberately.
- Prefer borrowing when ownership transfer is unnecessary.
- Avoid unnecessary Clone and allocation.
- Do not introduce Arc, Rc, Box, or Mutex without a clear ownership or concurrency requirement.
- Avoid unnecessary lifetime complexity.
- Make resource ownership and release behavior explicit.

### Type Design

- Use types to represent domain concepts and enforce invariants.
- Prefer explicit state representations.
- Use enums for mutually exclusive states.
- Avoid primitive obsession where domain types improve correctness.
- Keep public APIs minimal and predictable.

### Error Handling

- Use Result for recoverable failures.
- Use ? for straightforward error propagation.
- Define meaningful error types.
- Preserve error context and error sources.
- Never silently discard errors.
- Avoid converting all errors into String.
- Do not use panic or unwrap for normal runtime failure paths.
- Use expect only when an invariant is genuinely guaranteed and document why.

### Traits and Generics

- Introduce traits only for meaningful behavioral abstractions.
- Avoid unnecessary trait hierarchies.
- Avoid generic designs that make the implementation harder to understand.
- Keep trait boundaries stable and focused.
- Prefer concrete types when dynamic abstraction is not required.

### Unsafe Rust

- Avoid unsafe unless there is a clear technical justification.
- Keep unsafe blocks as small as possible.
- Document the safety invariants for every unsafe block with an explicit `// SAFETY:` comment.
- Any function with caller-upheld soundness preconditions MUST be marked `unsafe fn` with a `# Safety` doc section; never hide unsafe preconditions behind a safe wrapper.
- Never construct `&T` or `&mut T` to uninitialized memory (`MaybeUninit<T>`); operate through raw pointers (`as_mut_ptr`) until initialized.
- Never hold an `UnsafeCell` borrow across arbitrary callbacks (`FnOnce`/`FnMut`) or `.await` points.
- Prefer `libc` crate constants and declarations over hand-rolled `unsafe extern "C"` blocks or hardcoded platform errno/clock magic numbers.
- Check pointer validity, aliasing, alignment, initialization, and lifetime requirements.
- Do not use unsafe merely to bypass borrow checker restrictions.
- Prefer safe alternatives unless measurable requirements justify otherwise.

## 5. Async and Concurrency Standards

- Make asynchronous control flow explicit.
- Understand task ownership and cancellation behavior.
- Avoid holding synchronous locks across await points.
- Minimize lock contention and critical-section duration.
- Avoid unnecessary task spawning.
- Avoid unbounded task and queue growth.
- Define backpressure behavior.
- Ensure resources are released correctly on cancellation and errors.
- Avoid shared mutable state unless necessary.
- Make Send and Sync requirements explicit.
- Handle shutdown and task lifecycle deliberately.
- When driving line-delimited IPC or protocol readers with `libc::poll()`/`epoll` around a userspace `BufReader`, check `!reader.buffer().is_empty()` before blocking in `poll()` (or drain to `WouldBlock` on non-blocking sockets) so prefetched pipelined messages are never stranded in userspace buffers.
- Never retain strong `Arc`/session handles that own active metric guards or concurrency permits in per-loop local caches across idle expiry or close signals; store `Weak` references so expired or dissociated sessions release gauges and FDs immediately.

## 6. Networking and Performance Standards

This is a performance-sensitive networking project.

Pay particular attention to:

### Data Path

- Keep hot paths simple and predictable.
- Avoid unnecessary memory copies.
- Avoid unnecessary heap allocations.
- Minimize serialization and deserialization overhead.
- Avoid excessive abstraction and dynamic dispatch in performance-critical paths.
- Avoid unnecessary locking.
- Prefer efficient buffer management.
- Avoid speculative fallback lookups or cache-mutating probes on steady-state packet hot paths; trigger fallback resolution lazily only on an actual send/connect error, and group batched UDP sends via `UdpSendTarget::same_batch_as` + `BatchRetryAction` (`plan_retries`) rather than hand-rolling family splits or partial-error retries.
- Flush coalesced/batched byte counters (e.g. `BatchedByteCounter`) immediately before parking on async reads so idle or keep-alive streams do not leave buffered bytes unaccounted while keeping bulk bursts zero-overhead.
- Account packet and byte counters only after send/write calls succeed.
- Preserve protocol correctness.

### Network Resource Management

- Handle partial reads and writes correctly.
- Handle connection closure and cancellation.
- Handle timeouts and backpressure.
- Avoid resource leaks.
- Handle malformed and adversarial input safely.
- Define UDP packet and stream lifecycle explicitly.
- With edge-triggered readiness (`EPOLLET` / Tokio `try_io`), disambiguate `WouldBlock` before mutating readiness or stall state: never clear `READABLE` when a `splice` pipe is full, and never stall upstream reads when `buffered > 0` without first checking pipe write space (e.g. non-blocking `poll(POLLOUT, 0)`).
- For kernel-offload data planes (`io_uring`, `kTLS`, `splice`), enforce explicit drop ordering (close ring/submissions before freeing referenced buffers), bounded submission queues, explicit handling of protocol control records (e.g. TLS 1.3 `KeyUpdate`, `SOL_TLS` alerts), and verification of active offload state (e.g. `TCP_ULP` / kTLS active) before issuing TLS-only syscalls like `send_close_notify` or `splice`.
- Custom direct-syscall fast paths wrapping a transport library (e.g. `FastQuicUdpSocket` over `quinn-udp`) must preserve protocol metadata (`ECN`, `src_ip`) and delegate unexpected syscall errors (such as `EIO`/`EINVAL` on GSO) back to the wrapped stack so automatic capability downgrade remains intact.
- For thread-local buffer/FD pools, document per-thread memory/FD upper bounds and enforce minimum capacity thresholds on release so small buffers cannot pollute bulk pools.

### Performance Engineering

- Never assume an optimization is beneficial without evidence.
- Identify bottlenecks before optimizing.
- Prefer benchmarks and profiling over intuition.
- Do not compromise correctness for speculative performance gains.
- When tuning congestion control, pacing, ACK cadence, or socket/datagram buffer sizes (e.g. QUIC BBR), evaluate throughput together with tail latency/jitter—never ship single-metric tuning that degrades jitter stability or stalls interactive traffic.
- Document non-obvious performance trade-offs.

## 7. Security and Reliability

- Treat all external input as untrusted.
- Validate protocol input and enforce resource limits.
- Enforce strict, independent resource limits for unauthenticated connections (buffered stream/datagram data, queued TLS control responses, HTTP headers/bodies) before authentication completes.
- Account for reserved/pre-allocated buffer capacity—not only received payload bytes—when enforcing memory caps against amplification attacks.
- Avoid unbounded memory and task consumption.
- Avoid accidental information disclosure in logs.
- Protect sensitive data and credentials: wrap plaintext secrets and config buffers in `Zeroizing`, avoid unnecessary secret cloning during validation, and create generated config files with `create_new(true)` and `0600` permissions on Unix.
- Scope authorization privileges (such as `admin` local/private-network access) per authenticating protocol rather than globally by bare user ID/UUID so shared identifiers across protocols cannot escalate privileges.
- Keep access-control models minimal and explicit (avoid overlapping ad-hoc header/token/CIDR rules that lock out legitimate proxied Monitor access); when enforcing `deny_unknown_fields`, explicitly accept-and-warn on recently removed legacy config fields for a migration window instead of hard-failing existing deployments on upgrade.
- In bounded observability/client tables, exempt entries with active connections from eviction and never flood-shed terminal byte accounting (`ClosedBytes`) so scanner floods cannot erase active client traffic.
- For zero-downtime rolling upgrades where a long-lived parent supervisor outlives worker upgrades, keep IPC extensions backward-compatible with older supervisors (never block worker startup waiting for new supervisor messages), anchor transferred rate/history baselines to prevent fake throughput spikes, and advance monotonic ID counters past imported IDs so consecutive upgrades never collide.
- Handle malformed packets and unexpected peer behavior.
- Consider denial-of-service implications.
- Ensure error paths do not leave resources or state inconsistent.

## 8. Dependencies and Project Consistency

- Prefer existing dependencies and internal components.
- Do not introduce a new dependency without a concrete justification.
- Consider dependency maintenance, security, size, and performance.
- Do not duplicate existing functionality.
- Preserve existing naming and directory conventions.
- Avoid unrelated formatting or dependency changes.
- Do not modify generated files unless required.
- Treat `--no-default-features` (headless mode without `monitor`) as a first-class build target; optional observability features should not leave avoidable hot-path allocations, atomic updates, or locking when disabled or compiled out.
- Run security and maintenance audits (`cargo deny`, `cargo audit`) regularly and proactively upgrade or replace vulnerable or unmaintained dependencies rather than deferring advisories.
- Keep `src/lib.rs` exports minimal; distinguish stable public APIs from crate-internal or test/bench-only helpers.
- In CI/release matrices where multiple targets share one runner OS, isolate cache keys, artifact names, and archive filenames by explicit target triple (`matrix.target`) rather than `runner.os` or `uname -m`, and avoid assuming emulation/Rosetta for non-native smoke tests.

## 9. Testing and Verification

Every meaningful change must be verified.

Depending on the affected code, consider:

- Unit tests
- Integration tests
- Regression tests
- Boundary-condition tests
- Error-path tests
- Concurrency tests
- Protocol compatibility tests
- Performance benchmarks

Do not weaken or remove existing tests simply to make the implementation pass.

Do not claim a test passed unless it was actually executed successfully.

Use the existing project configuration to determine valid commands and feature combinations.

Run applicable checks for this project's feature matrix, including:

- `cargo fmt --all -- --check`
- `python3 scripts/check_invariants.py`
- `cargo clippy --all-targets --all-features -- -D warnings`
- `cargo clippy --all-targets --no-default-features -- -D warnings`
- `cargo test --all-targets`
- `cargo test --no-default-features`
- `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps`
- `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --no-default-features`
- `cargo run -- --check config.toml`
- `cargo deny check licenses sources bans` (when `cargo-deny` is installed)
- `cargo audit` (when `cargo-audit` is installed)

Any new platform-specific data plane (e.g. `#[cfg(target_os = "linux")]`) or `unsafe` abstraction MUST include targeted unit or regression tests covering both normal and boundary/error paths.

Do not blindly enable every Cargo feature if the project has incompatible feature combinations.

If verification cannot be completed, explain exactly what was not verified and why.

## 10. Refactoring Rules

- Preserve externally observable behavior unless explicitly requested otherwise.
- Keep refactoring scope focused.
- Avoid mixing unrelated refactoring with feature implementation.
- Remove obsolete code only when its removal is justified.
- Avoid speculative cleanup.
- Preserve compatibility where required.
- Explain breaking changes and migration requirements.

## 11. Mandatory Self-Review

Before completing a task, review the actual changes.

Check:

1. Is the implementation correct?
2. Is the design unnecessarily complicated?
3. Are responsibilities clearly separated?
4. Are names meaningful?
5. Is there duplicated logic?
6. Are ownership and lifetimes appropriate?
7. Are errors propagated correctly?
8. Are async cancellation and concurrency handled safely?
9. Are resource limits and security considered?
10. Are performance-critical paths efficient?
11. Are tests sufficient?
12. Have unrelated files or behaviors been changed?
13. Could graceful shutdown leave detached background tasks behind?
14. Are lock-free caches and concurrent tables immune to torn reads and stale-generation misses under concurrent refresh/eviction?
15. When editing non-host `#[cfg(target_os = ...)]` code, have non-host imports, casts, and struct initializers been audited against `-D warnings`?
16. Do rolling-upgrade IPC or config-schema changes remain backward-compatible with an already-running older supervisor and existing operator `config.toml` files?
17. Do batched metrics, strong session caches, or bounded-table evictions risk losing, double-counting, or leaking active gauges/bytes?

Fix identified problems before reporting completion.

## 12. Completion Report

At the end of each implementation task, report:

- What was implemented.
- Which files and modules were changed.
- Important design decisions.
- Tests and checks actually executed.
- Verification results.
- Remaining risks or unresolved issues.

Never claim completeness without evidence.

## 13. Non-Negotiable Rules

- Correctness over cleverness.
- Simplicity over unnecessary abstraction.
- Explicit behavior over hidden side effects.
- Safe resource management over convenience.
- Evidence-based optimization over guesswork.
- Consistency with the existing architecture over personal preference.
- Long-term maintainability over short-term implementation speed.

When requirements conflict, explain the trade-off instead of silently choosing a compromise.

## 14. Rule Enforcement Table

Every recurring mistake class must be enforced at the highest level that works (architecture -> types/lints -> tests -> judgment call). When a rule is repeated without enforcement, promote it to a higher level in the same change; drop a rule once its mistake can no longer happen.

| Rule | Enforced By | Level |
| --- | --- | --- |
| Split dual-stack UDP batches by original IP family & socket | `UdpSendTarget::same_batch_as` (`src/net/udp.rs`) + `udp_send_target_splits_dual_stack_ipv4_and_ipv6_batches` | 1–2 (Architecture/Types) |
| Isolate mid-batch UDP errors without dropping tail packets or misdirecting retries | `BatchRetryAction` + `BatchSendOutcome::plan_retries` / `OwnedBatchSendOutcome::plan_retries` (`src/net/udp_batch.rs`, `src/net/io_uring_engine.rs`) | 1–2 (Architecture/Types) |
| Empty Linux `io_uring` `BatchOutcome` stays synced with struct fields | `#[derive(Default)]` + `BatchOutcome::default()` (`src/net/io_uring_engine.rs`) | 2 (Types) |
| Never call `LocalKey::with` (thread-teardown panic risk) | `clippy.toml` `disallowed-methods` (`cargo clippy --all-targets`) | 2 (Lint / CI) |
| Never match both `libc::EAGAIN` and `libc::EWOULDBLOCK` on Linux | `scripts/check_invariants.py` (`linux-errno-alias`, local & CI) | 2 (Lint / CI) |
| Never call `BytesMut::split_off(0)` on reusable slabs | `scripts/check_invariants.py` (`bytesmut-split-off-zero`) + `encode_socket_packets_into_reuses_remaining_slab_capacity_when_empty` | 2–3 (Lint / Test) |
| Gate Linux `monitor` telemetry with `all(target_os = "linux", feature = "monitor")` | `scripts/check_invariants.py` (`linux-monitor-cfg-gate`) + Linux headless CI Clippy | 2 (Lint / CI) |
| Scope OS-specific `tests/*.rs` imports to matching `#[cfg(...)]` | `scripts/check_invariants.py` (`tests-cfg-scoped-imports`) + 3-OS CI Clippy | 2 (Lint / CI) |
| Do not half-close HTTP/1.1 client stream before reading response in tests | `scripts/check_invariants.py` (`http1-premature-half-close`) + Windows CI E2E | 2 (Lint / CI) |
| Tune UDP echo socket buffers in large burst tests (Windows 64 KiB `SO_RCVBUF`) | `scripts/check_invariants.py` (`windows-udp-burst-buf`) + Windows CI | 2 (Lint / CI) |
| Line-level invariant exceptions must carry reason, expiry, and human approval | `scripts/check_invariants.py` (`expired-invariant-allow`) | 2 (Lint / CI) |
| Keep `config.toml` and `README.md` synced with `Config::default()` and `VALID_MONITOR_THEMES` | `repo_config_template_parses_and_validates` + `repo_config_template_and_readme_stay_synced_with_schema` (`src/config/mod.rs`) | 3 (Test) |
| Isolate `admin` privileges per protocol for shared UUIDs | `UserLimits` separate `tuic_admin`/`trojan_admin` flags + `admin_flags_stay_isolated_per_protocol_for_shared_uuid` | 2–3 (Types / Test) |
| Keep headless `--no-default-features` lean and warning-free | Headless `ShardedCounter` collapse + `headless_server_metrics_avoids_sharded_counter_bloat` + CI `--no-default-features` matrix | 1–3 (Arch / Test / CI) |
| Preserve BBR throughput + queueing jitter stability together | `tuic_bbr_*` jitter/loss tests (`src/net/quic_cc.rs`) + `benches/hot_paths.rs` | 3 (Test / Bench) |
| Preserve rolling-upgrade supervisor IPC backward compatibility & monotonic metrics | `close_seq` tracking + `worker_supervisor_ipc_*` & `drain_delta_tracker_*` tests (`src/metrics/handoff.rs`, `src/updater/supervisor.rs`) | 2–3 (Types / Test) |
| Avoid speculative hot-path optimization or unnecessary abstraction | Engineering judgment during design & review | 4 (Judgment call) |
