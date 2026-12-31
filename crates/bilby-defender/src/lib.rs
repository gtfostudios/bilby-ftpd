//! `bilby-defender` — Adaptive brute-force & DoS ban engine, byte-rate bandwidth throttler,
//! and FTP-bounce/SSRF guard. Powered by zero-dep `bilby-net` primitives.

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use bilby_net::cidr::{normalize_ip, CidrSet};
use bilby_net::ratelimit::{GcraLimiter, RateLimitDecision};
use bilby_net::ssrf::is_private_or_reserved;
use serde::{Deserialize, Serialize};

/// Snapshot of a currently banned host exposed by the admin API.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BannedHost {
    pub ip: String,
    pub score: u32,
    pub ban_remaining_secs: u64,
    pub offenses: u32,
}

#[derive(Debug, Clone)]
struct HostState {
    score: u32,
    window_start: Instant,
    banned_until: Option<Instant>,
    offenses: u32,
}

/// Configuration for the OOM-bounded adaptive `Defender`.
#[derive(Debug, Clone)]
pub struct DefenderPolicy {
    pub ban_threshold: u32,
    pub observation_window: Duration,
    pub base_ban_duration: Duration,
    pub max_tracked_ips: usize,
    pub exempt: CidrSet,
}

impl Default for DefenderPolicy {
    fn default() -> Self {
        Self {
            ban_threshold: 5,
            observation_window: Duration::from_secs(900),
            base_ban_duration: Duration::from_secs(1800),
            max_tracked_ips: 16_384,
            exempt: CidrSet::new().with_loopback_guard(),
        }
    }
}

/// OOM-bounded adaptive brute-force/DoS ban engine with IPv4-mapped IPv6 normalization
/// and exponential backoff on repeat offenses.
#[derive(Debug)]
pub struct Defender {
    policy: DefenderPolicy,
    hosts: Mutex<HashMap<IpAddr, HostState>>,
}

impl Defender {
    #[must_use]
    pub fn new(policy: DefenderPolicy) -> Self {
        let cap = policy.max_tracked_ips.clamp(64, 262_144);
        Self {
            policy: DefenderPolicy {
                max_tracked_ips: cap,
                ..policy
            },
            hosts: Mutex::new(HashMap::with_capacity(cap.min(256))),
        }
    }

    /// Returns `true` if `ip` is currently banned.
    #[must_use]
    pub fn is_banned(&self, ip: IpAddr) -> bool {
        let norm = normalize_ip(ip);
        if self.policy.exempt.contains(norm) {
            return false;
        }
        let now = Instant::now();
        let Ok(map) = self.hosts.lock() else {
            return false;
        };
        map.get(&norm)
            .and_then(|st| st.banned_until)
            .is_some_and(|until| until > now)
    }

    /// Record a failed auth or hostile protocol event with weight `points` (e.g. `1` for bad
    /// password, `3` for protocol abuse). Returns `true` if this event triggered or extended a ban.
    pub fn record_violation(&self, ip: IpAddr, points: u32) -> bool {
        let norm = normalize_ip(ip);
        if self.policy.exempt.contains(norm) || points == 0 {
            return false;
        }
        let now = Instant::now();
        let Ok(mut map) = self.hosts.lock() else {
            return false;
        };

        // OOM guard: prune expired entries before inserting a new IP.
        if !map.contains_key(&norm) && map.len() >= self.policy.max_tracked_ips {
            map.retain(|_, st| {
                st.banned_until.is_some_and(|u| u > now)
                    || now.duration_since(st.window_start) < self.policy.observation_window
            });
            if map.len() >= self.policy.max_tracked_ips {
                if let Some(evict) = map
                    .iter()
                    .min_by_key(|(_, st)| st.window_start)
                    .map(|(k, _)| *k)
                {
                    map.remove(&evict);
                }
            }
        }

        let entry = map.entry(norm).or_insert(HostState {
            score: 0,
            window_start: now,
            banned_until: None,
            offenses: 0,
        });

        if now.duration_since(entry.window_start) >= self.policy.observation_window
            && !entry.banned_until.is_some_and(|u| u > now)
        {
            entry.score = 0;
            entry.window_start = now;
        }

        entry.score = entry.score.saturating_add(points);
        if entry.score >= self.policy.ban_threshold {
            entry.offenses = entry.offenses.saturating_add(1);
            // Exponential backoff capped at 8x base_ban_duration.
            let mult = 1u32
                .checked_shl(entry.offenses.saturating_sub(1).min(3))
                .unwrap_or(8);
            let dur = self.policy.base_ban_duration.saturating_mul(mult);
            entry.banned_until = Some(now + dur);
            return true;
        }
        false
    }

    /// Manually unban an IP (used by `/api/v2/defender/hosts/{id}` and CLI).
    pub fn unban(&self, ip: IpAddr) -> bool {
        let norm = normalize_ip(ip);
        let Ok(mut map) = self.hosts.lock() else {
            return false;
        };
        map.remove(&norm).is_some()
    }

    /// List all currently banned hosts.
    #[must_use]
    pub fn list_banned_hosts(&self) -> Vec<BannedHost> {
        let now = Instant::now();
        let Ok(map) = self.hosts.lock() else {
            return Vec::new();
        };
        map.iter()
            .filter_map(|(ip, st)| {
                let until = st.banned_until?;
                if until <= now {
                    return None;
                }
                Some(BannedHost {
                    ip: ip.to_string(),
                    score: st.score,
                    ban_remaining_secs: until.duration_since(now).as_secs(),
                    offenses: st.offenses,
                })
            })
            .collect()
    }
}

/// Per-user byte-rate bandwidth throttler built on `bilby-net::ratelimit::GcraLimiter::check_n`.
#[derive(Debug)]
pub struct BandwidthLimiter {
    limiter: GcraLimiter<String>,
}

impl BandwidthLimiter {
    /// Create a per-user bandwidth limiter allowing `bytes_per_sec` sustained with `burst_bytes` burst.
    #[must_use]
    pub fn new(bytes_per_sec: u64, burst_bytes: u32, max_tracked_users: usize) -> Self {
        Self {
            limiter: GcraLimiter::new(bytes_per_sec as f64, burst_bytes, max_tracked_users),
        }
    }

    /// Check whether `username` may transfer a chunk of `chunk_bytes`.
    #[must_use]
    pub fn check_chunk(&self, username: &str, chunk_bytes: u32) -> RateLimitDecision {
        self.limiter.check_n(username.to_owned(), chunk_bytes)
    }
}

/// Validate an FTP active-mode (`PORT`/`EPRT`) target IP against the control-channel peer.
/// Blocks both FTP-bounce (third-party IP) and SSRF targeting private/bogon ranges unless
/// the control connection itself originates from the exact same peer IP.
#[must_use]
pub fn is_safe_active_data_target(
    control_peer: IpAddr,
    requested_target: IpAddr,
    allow_private_same_peer: bool,
) -> bool {
    let peer = normalize_ip(control_peer);
    let target = normalize_ip(requested_target);
    if peer != target {
        return false;
    }
    if !allow_private_same_peer && is_private_or_reserved(target) {
        return false;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn blocks_ftp_bounce_and_bogon_ssrf() {
        let public_a = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
        let public_b = IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9));
        let doc_reserved = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
        let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);

        assert!(is_safe_active_data_target(public_a, public_a, false));
        assert!(!is_safe_active_data_target(public_a, public_b, false));
        assert!(!is_safe_active_data_target(public_a, loopback, false));
        assert!(!is_safe_active_data_target(
            doc_reserved,
            doc_reserved,
            false
        ));
        assert!(!is_safe_active_data_target(loopback, loopback, false));
        assert!(is_safe_active_data_target(loopback, loopback, true));
    }

    #[test]
    fn defender_bans_normalizes_ipv6_mapped_and_unbans() {
        let defender = Defender::new(DefenderPolicy {
            ban_threshold: 3,
            ..Default::default()
        });
        let v4 = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42));
        let v6_mapped = IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0xcb00, 0x712a));

        assert!(!defender.record_violation(v4, 1));
        assert!(!defender.record_violation(v6_mapped, 1));
        assert!(defender.record_violation(v4, 1));
        assert!(defender.is_banned(v4));
        assert!(defender.is_banned(v6_mapped));
        assert_eq!(defender.list_banned_hosts().len(), 1);

        assert!(defender.unban(v6_mapped));
        assert!(!defender.is_banned(v4));
    }

    #[test]
    fn bandwidth_limiter_enforces_byte_budget() {
        let bw = BandwidthLimiter::new(10_000, 16_384, 64);
        assert!(bw.check_chunk("alice", 8_192).is_allowed());
        assert!(bw.check_chunk("alice", 8_192).is_allowed());
        assert!(!bw.check_chunk("alice", 8_192).is_allowed());
    }
}
