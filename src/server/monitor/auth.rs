use std::collections::VecDeque;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderValue, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use dashmap::{DashMap, mapref::entry::Entry};
use parking_lot::Mutex;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tracing::warn;
use zeroize::Zeroize;

use crate::common::FxBuildHasher;

use super::MonitorState;

pub(super) const MONITOR_AUTH_MAX_FAILURES: usize = 10;
const MONITOR_AUTH_WINDOW: Duration = Duration::from_secs(300);
const MONITOR_AUTH_LOCKOUT: Duration = Duration::from_secs(300);
const MAX_TRACKED_AUTH_IPS: usize = 1024;
const AUTH_PRUNE_INTERVAL: Duration = Duration::from_secs(5);
const AUTH_RATE_SHARDS: usize = 4;

/// Pre-hashed monitor auth token stored as a zeroized-on-drop SHA-256 digest.
/// Avoids retaining plaintext credentials in heap memory and halves per-request
/// SHA-256 hashing during constant-time authorization checks.
pub(super) struct MonitorAuthToken {
    sha256: [u8; 32],
}

impl MonitorAuthToken {
    pub(super) fn from_bytes(bytes: &[u8]) -> Self {
        Self {
            sha256: Sha256::digest(bytes).into(),
        }
    }

    #[inline]
    pub(super) fn matches(&self, candidate: &[u8]) -> bool {
        let digest = Sha256::digest(candidate);
        bool::from(digest.ct_eq(&self.sha256))
    }

    #[inline]
    pub(super) fn ct_eq_token(&self, other: &Self) -> bool {
        bool::from(self.sha256.ct_eq(&other.sha256))
    }
}

impl fmt::Debug for MonitorAuthToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl Drop for MonitorAuthToken {
    fn drop(&mut self) {
        self.sha256.zeroize();
    }
}

struct AuthRateState {
    failures: VecDeque<Instant>,
    locked_until: Option<Instant>,
}

pub(super) struct AuthRateLimiter {
    entries: DashMap<IpAddr, AuthRateState, FxBuildHasher>,
    entry_count: AtomicUsize,
    last_prune: Mutex<Option<Instant>>,
}

impl AuthRateLimiter {
    pub(super) fn new() -> Self {
        Self {
            entries: DashMap::with_hasher_and_shard_amount(FxBuildHasher, AUTH_RATE_SHARDS),
            entry_count: AtomicUsize::new(0),
            last_prune: Mutex::new(None),
        }
    }

    fn locked_retry_after(&self, ip: IpAddr, now: Instant) -> Option<u64> {
        if self.entry_count.load(Ordering::Acquire) == 0 {
            return None;
        }
        let entry = self.entries.get(&ip)?;
        let until = entry.locked_until?;
        (until > now).then(|| until.saturating_duration_since(now).as_secs().max(1))
    }

    fn clear(&self, ip: IpAddr) {
        if self.entry_count.load(Ordering::Acquire) == 0 {
            return;
        }
        if self.entries.remove(&ip).is_some() {
            self.entry_count.fetch_sub(1, Ordering::AcqRel);
        }
    }

    fn record_failure(&self, ip: IpAddr, now: Instant) {
        if self.entry_count.load(Ordering::Acquire) >= MAX_TRACKED_AUTH_IPS
            && !self.entries.contains_key(&ip)
        {
            // Throttle full-table expired-entry sweeps to at most once per 5s so sustained
            // unique-IP auth floods never trigger O(N) scans on every single request.
            let should_prune = {
                let mut last = self.last_prune.lock();
                if last.is_none_or(|t| now.saturating_duration_since(t) >= AUTH_PRUNE_INTERVAL) {
                    *last = Some(now);
                    true
                } else {
                    false
                }
            };
            if should_prune {
                let mut removed = 0usize;
                self.entries.retain(|_, st| {
                    let keep = st.locked_until.is_some_and(|u| u > now)
                        || st.failures.back().is_some_and(|t| {
                            now.saturating_duration_since(*t) < MONITOR_AUTH_WINDOW
                        });
                    if !keep {
                        removed += 1;
                    }
                    keep
                });
                if removed > 0 {
                    self.entry_count.fetch_sub(removed, Ordering::AcqRel);
                }
            }
            // If still at capacity under an IP-flood attack, batch-evict the ~5% oldest unlocked
            // entries with the fewest failures instead of failing open for new brute-force IPs.
            if self.entry_count.load(Ordering::Acquire) >= MAX_TRACKED_AUTH_IPS {
                let evicted =
                    crate::common::evict_batch_by_key(&self.entries, MAX_TRACKED_AUTH_IPS, |st| {
                        let is_locked = st.locked_until.is_some_and(|u| u > now);
                        (is_locked, st.failures.len(), st.failures.back().copied())
                    });
                if evicted > 0 {
                    self.entry_count.fetch_sub(evicted, Ordering::AcqRel);
                }
            }
        }

        let mut entry = match self.entries.entry(ip) {
            Entry::Occupied(entry) => entry.into_ref(),
            Entry::Vacant(slot) => {
                self.entry_count.fetch_add(1, Ordering::AcqRel);
                slot.insert(AuthRateState {
                    failures: VecDeque::new(),
                    locked_until: None,
                })
            }
        };
        while entry
            .failures
            .front()
            .is_some_and(|t| now.saturating_duration_since(*t) >= MONITOR_AUTH_WINDOW)
        {
            entry.failures.pop_front();
        }
        entry.failures.push_back(now);
        if entry.failures.len() >= MONITOR_AUTH_MAX_FAILURES {
            entry.locked_until = Some(now + MONITOR_AUTH_LOCKOUT);
            warn!(
                "[Monitor] Rate-limiting monitor auth from {} after {} failed attempts",
                ip,
                entry.failures.len()
            );
        }
    }
}

pub(super) async fn auth_and_headers(
    State(state): State<MonitorState>,
    request: Request,
    next: Next,
) -> Response {
    let mut response = match check_auth_and_origin(&state, &request) {
        Ok(()) => next.run(request).await,
        Err(rejected) => rejected,
    };
    apply_security_headers(response.headers_mut());
    response
}

fn is_loopback_host_header(host: &str) -> bool {
    let trimmed = host.trim();
    if trimmed.is_empty() {
        return false;
    }
    let bare = if let Some(rest) = trimmed.strip_prefix('[') {
        // IPv6 literal with optional `:port`, e.g. `[::1]` or `[::1]:9090`.
        let Some((inside, after)) = rest.split_once(']') else {
            return false;
        };
        if !after.is_empty() && !after.starts_with(':') {
            return false;
        }
        inside
    } else if let Some((h, port)) = trimmed.rsplit_once(':') {
        if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        h
    } else {
        trimmed
    };
    bare.eq_ignore_ascii_case("localhost")
        || bare
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.to_canonical().is_loopback())
}

fn check_auth_and_origin(state: &MonitorState, request: &Request) -> Result<(), Response> {
    if matches!(
        *request.method(),
        Method::POST | Method::PUT | Method::DELETE | Method::PATCH
    ) && !passes_same_origin_check(request.headers())
    {
        return Err((
            StatusCode::FORBIDDEN,
            [(header::CONNECTION, "close")],
            "Cross-origin request rejected",
        )
            .into_response());
    }

    let token_guard = state.auth_token.load();
    let Some(expected) = token_guard.as_deref() else {
        // Without `auth_token`, restrict loopback listeners to loopback `Host` headers to block
        // browser DNS rebinding attacks (`http://evil.example:9090` resolving to `127.0.0.1`).
        if state.loopback_listener {
            let host_ok = request
                .headers()
                .get(header::HOST)
                .and_then(|v| v.to_str().ok())
                .is_some_and(is_loopback_host_header);
            if !host_ok {
                return Err((
                    StatusCode::FORBIDDEN,
                    [(header::CONNECTION, "close")],
                    "Non-loopback Host header rejected without auth_token (DNS rebinding protection)",
                )
                    .into_response());
            }
        }
        return Ok(());
    };

    let client_ip = request
        .extensions()
        .get::<ConnectInfo<super::MonitorPeerAddr>>()
        .map(|ci| ci.0.0.ip().to_canonical())
        .or_else(|| {
            request
                .extensions()
                .get::<ConnectInfo<SocketAddr>>()
                .map(|ci| ci.0.ip().to_canonical())
        });
    let now = Instant::now();

    if let Some(ip) = client_ip
        && let Some(retry_after) = state.auth_rate.locked_retry_after(ip, now)
    {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            [
                (header::RETRY_AFTER, retry_after.to_string()),
                (header::CONNECTION, "close".to_string()),
            ],
            "Too many failed authentication attempts",
        )
            .into_response());
    }

    let authorized = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|header_val| verify_authorization_header(header_val, expected));

    if !authorized {
        if let Some(ip) = client_ip {
            state.auth_rate.record_failure(ip, now);
        }
        return Err((
            StatusCode::UNAUTHORIZED,
            [
                (header::WWW_AUTHENTICATE, "Basic realm=\"iWay Monitor\""),
                (header::CONNECTION, "close"),
            ],
            "Unauthorized",
        )
            .into_response());
    }

    if let Some(ip) = client_ip {
        state.auth_rate.clear(ip);
    }
    Ok(())
}

fn apply_security_headers(headers: &mut axum::http::HeaderMap) {
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src 'self' data:",
        ),
    );
}

fn passes_same_origin_check(headers: &axum::http::HeaderMap) -> bool {
    if let Some(site) = headers.get("sec-fetch-site").and_then(|v| v.to_str().ok()) {
        let site = site.trim();
        if site.eq_ignore_ascii_case("cross-site") {
            return false;
        }
        if site.eq_ignore_ascii_case("same-origin") || site.eq_ignore_ascii_case("none") {
            return true;
        }
    }
    if let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
        let (origin_scheme, rest) = if let Some(r) = origin.strip_prefix("https://") {
            ("https", r)
        } else if let Some(r) = origin.strip_prefix("http://") {
            ("http", r)
        } else {
            return false;
        };
        let origin_host = rest.split('/').next().unwrap_or("").trim();
        if origin_host.is_empty() {
            return false;
        }
        let forwarded_proto = headers
            .get("x-forwarded-proto")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(',').next())
            .map(str::trim);
        if let Some(proto) = forwarded_proto
            && !origin_scheme.eq_ignore_ascii_case(proto)
        {
            return false;
        }
        let host_match = headers
            .get(header::HOST)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|h| origin_host.eq_ignore_ascii_case(h.trim()));
        // Only trust `X-Forwarded-Host` when paired with `X-Forwarded-Proto` (standard reverse
        // proxy header pair) so standalone HTTP deployments do not accept spoofed forwarded hosts.
        let forwarded_match = forwarded_proto.is_some()
            && headers
                .get("x-forwarded-host")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.split(',').next())
                .is_some_and(|fh| origin_host.eq_ignore_ascii_case(fh.trim()));
        if !host_match && !forwarded_match {
            return false;
        }
    }
    true
}

fn verify_authorization_header(header_value: &str, expected: &MonitorAuthToken) -> bool {
    let Some((scheme, rest)) = header_value.trim_start().split_once(' ') else {
        return false;
    };
    let rest = rest.trim();

    if scheme.eq_ignore_ascii_case("bearer") {
        return expected.matches(rest.as_bytes());
    }

    if scheme.eq_ignore_ascii_case("basic")
        && let Some(decoded) = decode_base64(rest.as_bytes())
        && let Some(colon_pos) = decoded.iter().position(|&b| b == b':')
    {
        let password = &decoded[colon_pos + 1..];
        return expected.matches(password);
    }

    false
}

fn decode_base64(input: &[u8]) -> Option<Vec<u8>> {
    if input.is_empty() {
        return None;
    }

    let (chunks, remainder) = input.as_chunks::<4>();
    if !remainder.is_empty() {
        return None;
    }

    let mut out = Vec::with_capacity(chunks.len() * 3);
    let last_idx = chunks.len() - 1;
    for (chunk_idx, chunk) in chunks.iter().enumerate() {
        let mut vals = [0u8; 4];
        let mut pad = 0usize;
        for (i, &b) in chunk.iter().enumerate() {
            if b == b'=' {
                // RFC 4648 §3.5: padding is only valid in the final 4-byte quantum at indices 2..=3.
                if chunk_idx != last_idx || i < 2 {
                    return None;
                }
                pad += 1;
                vals[i] = 0;
            } else {
                if pad > 0 {
                    return None;
                }
                vals[i] = match b {
                    b'A'..=b'Z' => b - b'A',
                    b'a'..=b'z' => b - b'a' + 26,
                    b'0'..=b'9' => b - b'0' + 52,
                    b'+' => 62,
                    b'/' => 63,
                    _ => return None,
                };
            }
        }

        out.push((vals[0] << 2) | (vals[1] >> 4));
        if pad < 2 {
            out.push((vals[1] << 4) | (vals[2] >> 2));
        }
        if pad < 1 {
            out.push((vals[2] << 6) | vals[3]);
        }
    }

    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn verifies_bearer_and_basic_authorization() {
        let secret = MonitorAuthToken::from_bytes(b"top-secret");
        assert!(verify_authorization_header("Bearer top-secret", &secret));
        assert!(!verify_authorization_header("Bearer wrong", &secret));
        // base64("admin:top-secret") == "YWRtaW46dG9wLXNlY3JldA=="
        assert!(verify_authorization_header(
            "Basic YWRtaW46dG9wLXNlY3JldA==",
            &secret
        ));
        assert!(!verify_authorization_header(
            "Basic YWRtaW46d3Jvbmc=",
            &secret
        ));
    }

    #[test]
    fn basic_auth_base64_rejects_mid_stream_padding_and_malformed_quanta() {
        let secret = MonitorAuthToken::from_bytes(b"secret");
        let empty = MonitorAuthToken::from_bytes(b"");
        assert!(!verify_authorization_header(
            "Basic QQ==OnNlY3JldA==",
            &secret
        ));
        assert!(!verify_authorization_header("Basic ==AA", &empty));
        assert!(!verify_authorization_header("Basic Q=AA", &empty));
        assert!(verify_authorization_header(
            "Basic dXNlcjpzZWNyZXQ=",
            &secret
        ));
        assert!(verify_authorization_header("bearer secret", &secret));
        assert!(verify_authorization_header(
            "basic dXNlcjpzZWNyZXQ=",
            &secret
        ));
    }

    #[test]
    fn auth_rate_limiter_bounds_table_preserves_locks_and_throttles_prunes() {
        let limiter = AuthRateLimiter::new();
        let t0 = Instant::now();
        let locked_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1));
        for _ in 0..MONITOR_AUTH_MAX_FAILURES {
            limiter.record_failure(locked_ip, t0);
        }
        assert!(limiter.locked_retry_after(locked_ip, t0).is_some());

        // Flood with unique IPs within 1s: table stays bounded, locked IP is preserved,
        // and prune timestamp only advances once per AUTH_PRUNE_INTERVAL.
        for i in 0..(MAX_TRACKED_AUTH_IPS + 200) {
            let ip = IpAddr::V4(Ipv4Addr::from(0xC6_33_00_00u32 + i as u32));
            limiter.record_failure(ip, t0 + Duration::from_millis(100));
            assert!(limiter.entries.len() <= MAX_TRACKED_AUTH_IPS);
        }
        assert!(
            limiter
                .locked_retry_after(locked_ip, t0 + Duration::from_secs(1))
                .is_some(),
            "locked attacker IP must survive batch eviction of 1-failure noise IPs"
        );
        let first_prune = *limiter.last_prune.lock();
        assert_eq!(first_prune, Some(t0 + Duration::from_millis(100)));

        // Top back up to MAX_TRACKED_AUTH_IPS at t0 + 100ms, then advance past both
        // MONITOR_AUTH_WINDOW and AUTH_PRUNE_INTERVAL so the next overflow sweeps all stale IPs.
        let mut next_ip = 0xC6_33_80_00u32;
        while limiter.entries.len() < MAX_TRACKED_AUTH_IPS {
            limiter.record_failure(
                IpAddr::V4(Ipv4Addr::from(next_ip)),
                t0 + Duration::from_millis(100),
            );
            next_ip += 1;
        }
        let t_later = t0 + MONITOR_AUTH_WINDOW + AUTH_PRUNE_INTERVAL + Duration::from_secs(1);
        let fresh_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 250));
        limiter.record_failure(fresh_ip, t_later);
        assert_eq!(limiter.entries.len(), 1);
        assert_eq!(limiter.entry_count.load(Ordering::Acquire), 1);
        assert_eq!(*limiter.last_prune.lock(), Some(t_later));

        limiter.clear(fresh_ip);
        assert_eq!(limiter.entries.len(), 0);
        assert_eq!(limiter.entry_count.load(Ordering::Acquire), 0);
    }
}
