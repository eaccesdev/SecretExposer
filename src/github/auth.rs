use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::sync::RwLock;

/// A pool of GitHub Personal Access Tokens with round-robin + rate-aware selection.
#[derive(Clone)]
pub struct PatPool {
    inner: Arc<PatPoolInner>,
}

struct PatPoolInner {
    pats: Vec<PatEntry>,
    next_idx: AtomicUsize,
}

struct PatEntry {
    token: String,
    remaining: RwLock<u32>,
    reset_at: RwLock<u64>, // Unix timestamp
}

impl PatPool {
    /// Create a pool from a list of PAT strings.
    pub fn new(tokens: Vec<String>) -> Self {
        let pats = tokens
            .into_iter()
            .map(|token| PatEntry {
                token,
                remaining: RwLock::new(30),
                reset_at: RwLock::new(0),
            })
            .collect();

        Self {
            inner: Arc::new(PatPoolInner {
                pats,
                next_idx: AtomicUsize::new(0),
            }),
        }
    }

    /// Get the number of PATs in the pool.
    pub fn len(&self) -> usize {
        self.inner.pats.len()
    }

    pub fn is_empty(&self) -> bool {
        self.inner.pats.is_empty()
    }

    /// Pick the next PAT to use. Prefers the one with the most remaining quota.
    /// If all are exhausted, sleeps until the earliest reset time.
    pub async fn next(&self) -> Option<&str> {
        if self.inner.pats.is_empty() {
            return None;
        }

        // Fast path: round-robin (for when rate limits haven't been hit)
        let idx = self.inner.next_idx.fetch_add(1, Ordering::Relaxed) % self.inner.pats.len();
        let entry = &self.inner.pats[idx];

        let remaining = *entry.remaining.read().await;
        if remaining > 0 {
            return Some(&entry.token);
        }

        // Slow path: find the PAT with the most remaining quota
        let mut best_idx = 0;
        let mut best_remaining = 0u32;
        let mut earliest_reset = u64::MAX;

        for (i, pat) in self.inner.pats.iter().enumerate() {
            let r = *pat.remaining.read().await;
            let reset = *pat.reset_at.read().await;

            if r > best_remaining {
                best_remaining = r;
                best_idx = i;
            }
            if reset < earliest_reset {
                earliest_reset = reset;
            }
        }

        if best_remaining > 0 {
            return Some(&self.inner.pats[best_idx].token);
        }

        // All PATs exhausted — sleep until the earliest reset
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();

        if earliest_reset > now {
            let sleep_secs = earliest_reset - now + 1;
            tracing::warn!("All GitHub PATs exhausted. Sleeping {sleep_secs}s until reset...");
            tokio::time::sleep(std::time::Duration::from_secs(sleep_secs)).await;
        }

        // After sleeping, reset remaining counters
        for pat in &self.inner.pats {
            *pat.remaining.write().await = 30;
        }

        let idx = self.inner.next_idx.fetch_add(1, Ordering::Relaxed) % self.inner.pats.len();
        Some(&self.inner.pats[idx].token)
    }

    /// Update rate limit info for a PAT after receiving response headers.
    pub async fn update_limits(&self, token: &str, remaining: u32, reset_at: u64) {
        for pat in &self.inner.pats {
            if pat.token == token {
                *pat.remaining.write().await = remaining;
                *pat.reset_at.write().await = reset_at;
                return;
            }
        }
    }
}
