use std::collections::VecDeque;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderValue, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use dashmap::DashMap;
use parking_lot::Mutex;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tracing::warn;

use super::MonitorState;

pub(super) const MONITOR_AUTH_MAX_FAILURES: usize = 10;
const MONITOR_AUTH_WINDOW: Duration = Duration::from_secs(300);
const MONITOR_AUTH_LOCKOUT: Duration = Duration::from_secs(300);
const MAX_TRACKED_AUTH_IPS: usize = 1024;
const AUTH_PRUNE_INTERVAL: Duration = Duration::from_secs(5);

struct AuthRateState {
    failures: VecDeque<Instant>,
    locked_until: Option<Instant>,
}

pub(super) struct AuthRateLimiter {
    entries: DashMap<IpAddr, AuthRateState>,
    last_prune: Mutex<Option<Instant>>,
}

impl AuthRateLimiter {
    pub(super) fn new() -> Self {
        Self {
            entries: DashMap::new(),
            last_prune: Mutex::new(None),
        }
    }

    fn locked_retry_after(&self, ip: IpAddr, now: Instant) -> Option<u64> {
        let entry = self.entries.get(&ip)?;
        let until = entry.locked_until?;
        (until > now).then(|| until.saturating_duration_since(now).as_secs().max(1))
    }

    fn clear(&self, ip: IpAddr) {
        self.entries.remove(&ip);
    }

    fn record_failure(&self, ip: IpAddr, now: Instant) {
        if self.entries.len() >= MAX_TRACKED_AUTH_IPS && !self.entries.contains_key(&ip) {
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
                self.entries.retain(|_, st| {
                    st.locked_until.is_some_and(|u| u > now)
                        || st.failures.back().is_some_and(|t| {
                            now.saturating_duration_since(*t) < MONITOR_AUTH_WINDOW
                        })
                });
            }
            // If still at capacity under an IP-flood attack, batch-evict the ~5% oldest unlocked
            // entries with the fewest failures instead of failing open for new brute-force IPs.
            if self.entries.len() >= MAX_TRACKED_AUTH_IPS {
                crate::net::util::evict_batch_by_key(&self.entries, MAX_TRACKED_AUTH_IPS, |st| {
                    let is_locked = st.locked_until.is_some_and(|u| u > now);
                    (is_locked, st.failures.len(), st.failures.back().copied())
                });
            }
        }

        let mut entry = self.entries.entry(ip).or_insert_with(|| AuthRateState {
            failures: VecDeque::new(),
            locked_until: None,
        });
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

fn check_auth_and_origin(state: &MonitorState, request: &Request) -> Result<(), Response> {
    if matches!(
        *request.method(),
        Method::POST | Method::PUT | Method::DELETE | Method::PATCH
    ) && !passes_same_origin_check(request.headers())
    {
        return Err((StatusCode::FORBIDDEN, "Cross-origin request rejected").into_response());
    }

    let token_guard = state.auth_token.load();
    let Some(expected) = token_guard.as_deref() else {
        return Ok(());
    };

    let client_ip = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip().to_canonical());
    let now = Instant::now();

    if let Some(ip) = client_ip
        && let Some(retry_after) = state.auth_rate.locked_retry_after(ip, now)
    {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            [(header::RETRY_AFTER, retry_after.to_string())],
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
            [(header::WWW_AUTHENTICATE, "Basic realm=\"iWay Monitor\"")],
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
        let origin_host = origin
            .strip_prefix("http://")
            .or_else(|| origin.strip_prefix("https://"))
            .unwrap_or(origin)
            .split('/')
            .next()
            .unwrap_or("")
            .trim();
        let forwarded_match = headers
            .get("x-forwarded-host")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(',').next())
            .is_some_and(|fh| origin_host.eq_ignore_ascii_case(fh.trim()));
        let host_match = headers
            .get(header::HOST)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|h| origin_host.eq_ignore_ascii_case(h.trim()));
        if !forwarded_match && !host_match {
            return false;
        }
    }
    true
}

fn verify_authorization_header(header_value: &str, expected: &[u8]) -> bool {
    let Some((scheme, rest)) = header_value.trim_start().split_once(' ') else {
        return false;
    };
    let rest = rest.trim();

    if scheme.eq_ignore_ascii_case("bearer") {
        return ct_eq_bytes(rest.as_bytes(), expected);
    }

    if scheme.eq_ignore_ascii_case("basic")
        && let Some(decoded) = decode_base64(rest.as_bytes())
        && let Some(colon_pos) = decoded.iter().position(|&b| b == b':')
    {
        let password = &decoded[colon_pos + 1..];
        return ct_eq_bytes(password, expected);
    }

    false
}

/// Constant-time comparison using fixed-length SHA-256 digests so token length is never leaked.
fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    let ha = Sha256::digest(a);
    let hb = Sha256::digest(b);
    bool::from(ha.ct_eq(&hb))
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
        let secret = b"top-secret";
        assert!(verify_authorization_header("Bearer top-secret", secret));
        assert!(!verify_authorization_header("Bearer wrong", secret));
        // base64("admin:top-secret") == "YWRtaW46dG9wLXNlY3JldA=="
        assert!(verify_authorization_header(
            "Basic YWRtaW46dG9wLXNlY3JldA==",
            secret
        ));
        assert!(!verify_authorization_header(
            "Basic YWRtaW46d3Jvbmc=",
            secret
        ));
    }

    #[test]
    fn basic_auth_base64_rejects_mid_stream_padding_and_malformed_quanta() {
        assert!(!verify_authorization_header(
            "Basic QQ==OnNlY3JldA==",
            b"secret"
        ));
        assert!(!verify_authorization_header("Basic ==AA", b""));
        assert!(!verify_authorization_header("Basic Q=AA", b""));
        assert!(verify_authorization_header(
            "Basic dXNlcjpzZWNyZXQ=",
            b"secret"
        ));
        assert!(verify_authorization_header("bearer secret", b"secret"));
        assert!(verify_authorization_header(
            "basic dXNlcjpzZWNyZXQ=",
            b"secret"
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
        assert_eq!(*limiter.last_prune.lock(), Some(t_later));
    }
}
