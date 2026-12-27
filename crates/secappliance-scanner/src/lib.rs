//! Bounded concurrency + global rate limiting shared by every outbound
//! connection attempt (mirrors Python utils/rate_limit.py semantics).

use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{Mutex, Semaphore};

/// Token-bucket style limiter: at most `rate` acquisitions per second,
/// paced evenly. rate <= 0 means unlimited (returns a no-op limiter).
#[derive(Clone)]
pub struct RateLimiter {
    inner: Option<Arc<Mutex<tokio::time::Instant>>>,
    spacing: Duration,
}

impl RateLimiter {
    pub fn new(rate: f64) -> Self {
        if rate <= 0.0 {
            Self {
                inner: None,
                spacing: Duration::ZERO,
            }
        } else {
            Self {
                inner: Some(Arc::new(Mutex::new(
                    tokio::time::Instant::now() + Duration::from_secs_f64(1.0 / rate),
                ))),
                spacing: Duration::from_secs_f64(1.0 / rate),
            }
        }
    }
    pub async fn acquire(&self) {
        let Some(inner) = &self.inner else { return };
        let scheduled = {
            let mut next = inner.lock().await;
            let slot = (*next).max(tokio::time::Instant::now());
            *next = slot + self.spacing;
            slot
        };
        tokio::time::sleep_until(scheduled).await;
    }
    pub fn is_limited(&self) -> bool {
        self.inner.is_some()
    }
}

pub fn bounded_semaphore(n: usize) -> Arc<Semaphore> {
    Arc::new(Semaphore::new(n.max(1)))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn unlimited_is_noop_and_limited_paces() {
        RateLimiter::new(0.0).acquire().await;
        let lim = RateLimiter::new(50.0);
        let start = tokio::time::Instant::now();
        for _ in 0..5 {
            lim.acquire().await;
        }
        assert!(
            start.elapsed() >= Duration::from_millis(60),
            "5 paced acquires at 50/s take >=80ms-ish"
        );
    }
}
