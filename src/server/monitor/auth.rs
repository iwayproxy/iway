use std::collections::VecDeque;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use subtle::ConstantTimeEq;
use tracing::warn;

use super::MonitorState;

pub(super) const MONITOR_AUTH_MAX_FAILURES: usize = 10;
const MONITOR_AUTH_WINDOW: Duration = Duration::from_secs(300);
const MONITOR_AUTH_LOCKOUT: Duration = Duration::from_secs(300);
const MAX_TRACKED_AUTH_IPS: usize = 1024;

pub(super) struct AuthRateState {
    failures: VecDeque<Instant>,
    locked_until: Option<Instant>,
}

pub(super) async fn auth_and_headers(
    State(state): State<MonitorState>,
    request: Request,
    next: Next,
) -> Response {
    let token_guard = state.auth_token.load();
    if let Some(expected) = token_guard.as_ref().as_deref() {
        let client_ip = request
            .extensions()
            .get::<ConnectInfo<SocketAddr>>()
            .map(|ci| ci.0.ip().to_canonical());
        let now = Instant::now();

        if let Some(ip) = client_ip
            && let Some(entry) = state.auth_rate.get(&ip)
            && let Some(until) = entry.locked_until
            && until > now
        {
            let retry_after = until.saturating_duration_since(now).as_secs().max(1);
            let mut resp = (
                StatusCode::TOO_MANY_REQUESTS,
                "Too many failed authentication attempts",
            )
                .into_response();
            if let Ok(val) = HeaderValue::from_str(&retry_after.to_string()) {
                resp.headers_mut().insert(header::RETRY_AFTER, val);
            }
            apply_security_headers(resp.headers_mut());
            return resp;
        }

        let authorized = request
            .headers()
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|header_val| verify_authorization_header(header_val, expected));

        if !authorized {
            if let Some(ip) = client_ip {
                record_auth_failure(&state.auth_rate, ip, now);
            }
            let mut resp = (StatusCode::UNAUTHORIZED, "Unauthorized").into_response();
            resp.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                HeaderValue::from_static("Basic realm=\"iWay Monitor\""),
            );
            apply_security_headers(resp.headers_mut());
            return resp;
        }

        if let Some(ip) = client_ip {
            state.auth_rate.remove(&ip);
        }
    }

    let mut response = next.run(request).await;
    apply_security_headers(response.headers_mut());
    response
}

fn record_auth_failure(
    auth_rate: &dashmap::DashMap<IpAddr, AuthRateState>,
    ip: IpAddr,
    now: Instant,
) {
    if auth_rate.len() >= MAX_TRACKED_AUTH_IPS && !auth_rate.contains_key(&ip) {
        auth_rate.retain(|_, st| {
            st.locked_until.is_some_and(|u| u > now)
                || st
                    .failures
                    .back()
                    .is_some_and(|t| now.saturating_duration_since(*t) < MONITOR_AUTH_WINDOW)
        });
        if auth_rate.len() >= MAX_TRACKED_AUTH_IPS {
            return;
        }
    }

    let mut entry = auth_rate.entry(ip).or_insert_with(|| AuthRateState {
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

pub(super) fn verify_authorization_header(header_value: &str, expected: &[u8]) -> bool {
    if let Some(token) = header_value.strip_prefix("Bearer ") {
        return ct_eq_bytes(token.trim().as_bytes(), expected);
    }

    if let Some(encoded) = header_value.strip_prefix("Basic ")
        && let Some(decoded) = decode_base64(encoded.trim().as_bytes())
        && let Some(colon_pos) = decoded.iter().position(|&b| b == b':')
    {
        let password = &decoded[colon_pos + 1..];
        return ct_eq_bytes(password, expected);
    }

    false
}

fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    bool::from(a.ct_eq(b))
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
