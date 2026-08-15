use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::PathBuf;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentPolicy {
    #[serde(default)]
    pub allow_list: HashSet<String>,
    #[serde(default)]
    pub deny_list: HashSet<String>,
    #[serde(default = "default_rate_limit")]
    pub rate_limit_per_min: u32,
    #[serde(default = "default_max_message_size")]
    pub max_message_size: usize,
    #[serde(default = "default_auto_trust")]
    pub auto_trust_localhost: bool,
}

fn default_rate_limit() -> u32 {
    5
}
fn default_max_message_size() -> usize {
    65_536
}
fn default_auto_trust() -> bool {
    true
}

impl Default for AgentPolicy {
    fn default() -> Self {
        Self {
            allow_list: HashSet::new(),
            deny_list: HashSet::new(),
            rate_limit_per_min: 5,
            max_message_size: 65_536,
            auto_trust_localhost: true,
        }
    }
}

#[derive(Debug)]
pub enum PolicyDecision {
    Allow,
    Deny(String), // reason
    RateLimited,
    CircuitOpen,
    TooLarge(usize, usize), // actual, max
}

pub struct PolicyStore {
    path: PathBuf,
}

impl PolicyStore {
    pub fn new() -> Self {
        let path = dirs::home_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join(".svelka")
            .join("agent-policy.yaml");
        Self { path }
    }

    #[cfg(test)]
    pub fn with_dir(dir: &str) -> Self {
        Self {
            path: PathBuf::from(dir).join("agent-policy.yaml"),
        }
    }

    pub fn load(&self) -> AgentPolicy {
        if self.path.exists() {
            fs::read_to_string(&self.path)
                .ok()
                .and_then(|s| serde_yaml::from_str(&s).ok())
                .unwrap_or_default()
        } else {
            AgentPolicy::default()
        }
    }

    #[cfg(test)]
    pub fn save(&self, policy: &AgentPolicy) -> Result<(), std::io::Error> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)?;
        }
        let yaml = serde_yaml::to_string(policy)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
        fs::write(&self.path, yaml)
    }

    /// Full policy check: allow/deny + size + rate limit + circuit breaker.
    pub fn check(
        &self,
        sender: &str,
        message_size: usize,
        limiter: &mut RateLimiter,
    ) -> PolicyDecision {
        self.check_with_rate_key(sender, sender, message_size, limiter)
    }

    /// Checks sender policy while rate-limiting each sender/recipient pair.
    /// Replies to multiple peers must not consume one global sender bucket.
    pub fn check_with_rate_key(
        &self,
        sender: &str,
        rate_key: &str,
        message_size: usize,
        limiter: &mut RateLimiter,
    ) -> PolicyDecision {
        let policy = self.load();

        // Deny list takes priority
        if policy.deny_list.contains(sender) {
            return PolicyDecision::Deny(format!("{sender} is in deny list"));
        }

        // If allow_list is non-empty, sender must be in it
        if !policy.allow_list.is_empty() && !policy.allow_list.contains(sender) {
            return PolicyDecision::Deny(format!("{sender} not in allow list"));
        }

        // Size check
        if message_size > policy.max_message_size {
            return PolicyDecision::TooLarge(message_size, policy.max_message_size);
        }

        // Circuit breaker check
        if limiter.is_circuit_open(rate_key, policy.rate_limit_per_min) {
            return PolicyDecision::CircuitOpen;
        }

        // Rate limit check
        if !limiter.check(rate_key, policy.rate_limit_per_min) {
            return PolicyDecision::RateLimited;
        }

        PolicyDecision::Allow
    }
}

#[derive(Debug, Default)]
pub struct RateLimiter {
    counts: HashMap<String, Vec<Instant>>,
    circuit_breaks: HashMap<String, Instant>,
    circuit_duration: Duration,
}

impl RateLimiter {
    pub fn new() -> Self {
        Self {
            counts: HashMap::new(),
            circuit_breaks: HashMap::new(),
            circuit_duration: Duration::from_secs(600), // 10 min
        }
    }

    /// Returns true if the sender is within rate limits.
    /// Always records the attempt so circuit breaker has accurate counts.
    pub fn check(&mut self, sender: &str, limit_per_min: u32) -> bool {
        let now = Instant::now();
        let window = Duration::from_secs(60);

        let timestamps = self.counts.entry(sender.to_string()).or_default();
        timestamps.retain(|t| now.duration_since(*t) < window);
        timestamps.push(now);

        // Allow if count (after push) is within limit
        timestamps.len() <= limit_per_min as usize
    }

    /// Circuit breaker: block for 10 minutes after exceeding 3x limit.
    pub fn is_circuit_open(&mut self, sender: &str, limit_per_min: u32) -> bool {
        let now = Instant::now();

        // Check existing circuit break
        if let Some(break_time) = self.circuit_breaks.get(sender) {
            if now.duration_since(*break_time) < self.circuit_duration {
                return true;
            } else {
                // Circuit break expired, remove it
                self.circuit_breaks.remove(sender);
                return false;
            }
        }

        // Check if threshold exceeded
        let window = Duration::from_secs(60);
        if let Some(timestamps) = self.counts.get(sender) {
            let recent_count = timestamps
                .iter()
                .filter(|t| now.duration_since(**t) < window)
                .count();
            if recent_count > (limit_per_min as usize * 3) {
                self.circuit_breaks.insert(sender.to_string(), now);
                return true;
            }
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rate_limiter_allows_under_limit() {
        let mut rl = RateLimiter::new();
        for _ in 0..5 {
            assert!(rl.check("agent-1", 5));
        }
        // 6th should fail
        assert!(!rl.check("agent-1", 5));
    }

    #[test]
    fn test_rate_limiter_different_senders() {
        let mut rl = RateLimiter::new();
        assert!(rl.check("agent-1", 5));
        assert!(rl.check("agent-2", 5));
        assert!(rl.check("agent-1", 5));
    }

    #[test]
    fn test_circuit_breaker_trips() {
        let mut rl = RateLimiter::new();
        // Not tripped yet
        assert!(!rl.is_circuit_open("spammer", 5));
        // Simulate 16 messages (3x5 + 1)
        for _ in 0..16 {
            rl.check("spammer", 5);
        }
        assert!(rl.is_circuit_open("spammer", 5));
    }

    #[test]
    fn test_policy_store_deny() {
        let dir = std::env::temp_dir().join(format!("policy-test-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut policy = AgentPolicy::default();
        policy.deny_list.insert("bad-agent".into());
        let store = PolicyStore::with_dir(dir.to_str().unwrap());
        store.save(&policy).unwrap();

        let mut rl = RateLimiter::new();
        match store.check("bad-agent", 100, &mut rl) {
            PolicyDecision::Deny(reason) => assert!(reason.contains("deny")),
            _ => panic!("expected deny"),
        }
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn test_policy_store_too_large() {
        let mut rl = RateLimiter::new();
        let store = PolicyStore::new();
        match store.check("anyone", 100_000, &mut rl) {
            PolicyDecision::TooLarge(actual, max) => {
                assert_eq!(actual, 100_000);
                assert_eq!(max, 65_536);
            }
            _ => panic!("expected too large"),
        }
    }
}
