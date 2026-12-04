//! Lightweight, dependency-free in-memory rate limiter for sensitive endpoints.
//!
//! Uses fixed-window counters per key with a bounded map capacity so rotating
//! keys cannot exhaust memory.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

const MAX_KEYS: usize = 10_000;

/// Configured rate limits for sensitive endpoints.
#[derive(Debug, Clone, Copy)]
pub struct RateLimits {
    /// Max `/setup/start` attempts per window.
    pub setup_start: (u32, Duration),
    /// Max `/setup/verify` attempts per window.
    pub setup_verify: (u32, Duration),
    /// Max `/auth/otp/request` attempts per email per window.
    pub otp_request_per_email: (u32, Duration),
    /// Max `/auth/otp/request` attempts globally per window.
    pub otp_request_global: (u32, Duration),
    /// Max `/auth/otp/verify` attempts per email per window.
    pub otp_verify_per_email: (u32, Duration),
    /// Max `/auth/passkey/start` attempts per email per window.
    pub passkey_start_per_email: (u32, Duration),
    /// Max `POST /v1/deploys` requests per (project, environment) per window.
    pub deploy_per_target: (u32, Duration),
    /// Max `POST /v1/webhooks/github` requests globally per window.
    pub github_webhook: (u32, Duration),
}

impl Default for RateLimits {
    fn default() -> Self {
        let ten_min = Duration::from_secs(600);
        let one_min = Duration::from_secs(60);
        Self {
            setup_start: (10, ten_min),
            setup_verify: (10, ten_min),
            otp_request_per_email: (5, ten_min),
            otp_request_global: (30, ten_min),
            otp_verify_per_email: (15, ten_min),
            passkey_start_per_email: (20, ten_min),
            deploy_per_target: (30, one_min),
            github_webhook: (60, one_min),
        }
    }
}

struct Window {
    count: u32,
    reset_at: Instant,
}

/// Thread-safe, bounded-memory fixed-window rate limiter.
pub struct RateLimiter {
    max_keys: usize,
    windows: Mutex<HashMap<String, Window>>,
}

impl Default for RateLimiter {
    fn default() -> Self {
        Self::new()
    }
}

impl RateLimiter {
    pub fn new() -> Self {
        Self::with_capacity(MAX_KEYS)
    }

    pub fn with_capacity(max_keys: usize) -> Self {
        Self {
            max_keys: max_keys.max(1),
            windows: Mutex::new(HashMap::new()),
        }
    }

    /// Consumes one unit for `key` under `(limit, window)`.
    /// Returns `Ok(())` if allowed, or `Err(retry_after)` if the limit is exceeded.
    pub fn check(&self, key: &str, (limit, window): (u32, Duration)) -> Result<(), Duration> {
        self.check_at(key, limit, window, Instant::now())
    }

    /// Deterministic version of [`Self::check`] for unit tests.
    pub fn check_at(
        &self,
        key: &str,
        limit: u32,
        window: Duration,
        now: Instant,
    ) -> Result<(), Duration> {
        if limit == 0 {
            return Err(window);
        }
        let mut map = self.windows.lock().unwrap_or_else(|e| e.into_inner());

        if let Some(entry) = map.get_mut(key) {
            if now >= entry.reset_at {
                entry.count = 1;
                entry.reset_at = now + window;
                return Ok(());
            }
            if entry.count >= limit {
                return Err(entry.reset_at.saturating_duration_since(now));
            }
            entry.count += 1;
            return Ok(());
        }

        if map.len() >= self.max_keys {
            map.retain(|_, v| v.reset_at > now);
            if map.len() >= self.max_keys
                && let Some(oldest_key) = map
                    .iter()
                    .min_by_key(|(_, v)| v.reset_at)
                    .map(|(k, _)| k.clone())
            {
                map.remove(&oldest_key);
            }
        }

        map.insert(
            key.to_owned(),
            Window {
                count: 1,
                reset_at: now + window,
            },
        );
        Ok(())
    }
}

/// Converts a `Duration` into a `Retry-After` header value in whole seconds (minimum 1).
pub fn retry_after_secs(d: Duration) -> u64 {
    d.as_secs().max(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_limit_and_resets_after_window() {
        let limiter = RateLimiter::new();
        let t0 = Instant::now();
        let win = Duration::from_secs(60);

        assert!(limiter.check_at("k", 2, win, t0).is_ok());
        assert!(
            limiter
                .check_at("k", 2, win, t0 + Duration::from_secs(10))
                .is_ok()
        );

        let err = limiter
            .check_at("k", 2, win, t0 + Duration::from_secs(15))
            .expect_err("third request must be denied");
        assert_eq!(err, Duration::from_secs(45));

        // After the window expires, the counter resets.
        assert!(limiter.check_at("k", 2, win, t0 + win).is_ok());
    }

    #[test]
    fn keys_are_independent() {
        let limiter = RateLimiter::new();
        let t0 = Instant::now();
        let win = Duration::from_secs(60);

        assert!(limiter.check_at("a", 1, win, t0).is_ok());
        assert!(limiter.check_at("a", 1, win, t0).is_err());
        assert!(limiter.check_at("b", 1, win, t0).is_ok());
    }

    #[test]
    fn evicts_entries_when_capacity_reached() {
        let limiter = RateLimiter::with_capacity(2);
        let t0 = Instant::now();
        let win = Duration::from_secs(60);

        assert!(limiter.check_at("k1", 5, win, t0).is_ok());
        assert!(
            limiter
                .check_at("k2", 5, win, t0 + Duration::from_secs(1))
                .is_ok()
        );
        // Adding k3 evicts the oldest key (k1) without exceeding capacity.
        assert!(
            limiter
                .check_at("k3", 5, win, t0 + Duration::from_secs(2))
                .is_ok()
        );
        let map = limiter.windows.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(map.len(), 2);
        assert!(!map.contains_key("k1"));
        assert!(map.contains_key("k2"));
        assert!(map.contains_key("k3"));
    }
}
