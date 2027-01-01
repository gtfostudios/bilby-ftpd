//! `dinkyftp-defender` — Adaptive brute-force & DoS ban engine, privacy-preserving
//! `SINBIN_EVENT v=1` emitter, optional non-blocking Unix-socket `POST /strike` pusher,
//! byte-rate bandwidth throttler, and FTP-bounce/SSRF guard.

#![forbid(unsafe_code)]

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::path::PathBuf;
#[cfg(unix)]
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(unix)]
use std::sync::mpsc;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use dinkyftp_net::cidr::{normalize_ip, CidrSet};
use dinkyftp_net::ratelimit::{GcraLimiter, RateLimitDecision};
use dinkyftp_net::ssrf::is_private_or_reserved;
use dinkyftp_sec::hash::{hex_lower, hmac_sha256};
use serde::{Deserialize, Serialize};

/// Default `sinbin` jail identifier emitted by `dinkyftpd`.
pub const DEFAULT_SINBIN_JAIL: &str = "dinkyftp-ftp";

/// Standard violation reason tags aligned with `sinbin`'s `SINBIN_EVENT v=1` contract.
pub const REASON_AUTH_FAIL: &str = "auth_fail";
pub const REASON_PLAINTEXT_AUTH: &str = "plaintext_auth";
pub const REASON_JWT_FAIL: &str = "jwt_fail";
pub const REASON_FTP_BOUNCE: &str = "ftp_bounce";

/// Bounded queue depth for asynchronous `POST /strike` pushes over `sinbin`'s Unix socket.
const SINBIN_PUSH_QUEUE_CAPACITY: usize = 256;

/// Per-request read/write timeout for `POST /strike` pushes over `sinbin`'s Unix socket.
const SINBIN_PUSH_TIMEOUT: Duration = Duration::from_millis(250);

/// Hard cap on distinct per-host reason cooldown timestamps stored in RAM.
const MAX_TRACKED_REASONS_PER_HOST: usize = 16;

static PROCESS_USER_HASH_KEY: OnceLock<[u8; 32]> = OnceLock::new();

fn process_user_hash_key() -> &'static [u8; 32] {
    PROCESS_USER_HASH_KEY.get_or_init(|| {
        let mut key = [0u8; 32];
        rand::Rng::fill_bytes(&mut rand::rng(), &mut key);
        key
    })
}

/// Compute a privacy-preserving 16-hex-char keyed hash of `username` using a per-process
/// CSPRNG HMAC-SHA256 key. Stable within the process for `sinbin`'s `distinct_user_threshold`
/// spray detection without leaking raw usernames to logs or sockets.
#[must_use]
pub fn hash_username(username: &str) -> String {
    hash_username_with_key(process_user_hash_key(), username)
}

/// Deterministic 16-hex-char keyed HMAC-SHA256 username hash helper.
#[must_use]
pub fn hash_username_with_key(key: &[u8; 32], username: &str) -> String {
    let mac = hmac_sha256(key, username.as_bytes());
    hex_lower(&mac[..8])
}

/// Sanitize a `jail` identifier to `sinbin`'s strict `[A-Za-z0-9_-]{1,64}` grammar.
fn sanitize_jail(raw: &str) -> String {
    let cleaned: String = raw
        .bytes()
        .filter(|&b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        .take(64)
        .map(char::from)
        .collect();
    if cleaned.is_empty() {
        DEFAULT_SINBIN_JAIL.to_owned()
    } else {
        cleaned
    }
}

/// Sanitize a `reason` or token field to ASCII graphic characters without whitespace or quotes.
fn sanitize_token(raw: &str, max_len: usize, fallback: &str) -> String {
    let cleaned: String = raw
        .bytes()
        .filter(|&b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        .take(max_len)
        .map(char::from)
        .collect();
    if cleaned.is_empty() {
        fallback.to_owned()
    } else {
        cleaned
    }
}

/// Format a canonical `SINBIN_EVENT v=1` line compatible with `sinbin`'s zero-regex
/// `match_sinbin_event` parser (normalized IP, clamped weight `1..=100`, ASCII tokens, no quotes).
#[must_use]
pub fn format_sinbin_event(
    jail: &str,
    ip: IpAddr,
    weight: u32,
    user_hash: Option<&str>,
    reason: &str,
    proxied: bool,
) -> String {
    let norm_ip = normalize_ip(ip);
    let safe_jail = sanitize_jail(jail);
    let safe_weight = weight.clamp(1, 100);
    let safe_reason = sanitize_token(reason, 64, "violation");
    let safe_user_hash = user_hash.and_then(|u| {
        let cleaned: String = u
            .bytes()
            .filter(|&b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            .take(128)
            .map(char::from)
            .collect();
        if cleaned.is_empty() {
            None
        } else {
            Some(cleaned)
        }
    });

    if let Some(uh) = safe_user_hash {
        format!(
            "SINBIN_EVENT v=1 jail={safe_jail} ip={norm_ip} weight={safe_weight} user_hash={uh} reason={safe_reason} proxied={proxied}"
        )
    } else {
        format!(
            "SINBIN_EVENT v=1 jail={safe_jail} ip={norm_ip} weight={safe_weight} reason={safe_reason} proxied={proxied}"
        )
    }
}

/// Structured context attached to a security violation for `sinbin` emission and push.
#[derive(Debug, Clone, Copy)]
pub struct ViolationContext<'a> {
    /// Optional attempted or authenticated username (hashed before emission; never logged raw).
    pub user: Option<&'a str>,
    /// Short ASCII reason tag (`auth_fail`, `plaintext_auth`, `jwt_fail`, `ftp_bounce`).
    pub reason: &'a str,
    /// `true` when the peer IP was rewritten via a trusted HAProxy PROXY Protocol v1/v2 header.
    pub proxied: bool,
}

impl Default for ViolationContext<'_> {
    fn default() -> Self {
        Self {
            user: None,
            reason: REASON_AUTH_FAIL,
            proxied: false,
        }
    }
}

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
    /// Per-`(ip, reason)` last `SINBIN_EVENT` emit timestamp (bounded to `MAX_TRACKED_REASONS_PER_HOST`).
    last_emits: Vec<(String, Instant)>,
}

/// Configuration for the OOM-bounded adaptive `Defender`.
#[derive(Debug, Clone)]
pub struct DefenderPolicy {
    pub ban_threshold: u32,
    pub observation_window: Duration,
    pub base_ban_duration: Duration,
    pub max_tracked_ips: usize,
    pub exempt: CidrSet,
    /// Minimum interval between duplicate `SINBIN_EVENT` emissions for the same `(ip, reason)`.
    /// `Duration::ZERO` disables rate-limiting (useful in unit tests).
    pub event_rate_limit: Duration,
    /// `sinbin` jail name emitted in `SINBIN_EVENT v=1 jail=<...>`.
    pub sinbin_jail: String,
    /// Optional path to `sinbin`'s privileged Unix control socket (e.g. `/run/sinbin/control.sock`).
    /// Disabled by default (`None`).
    pub sinbin_socket: Option<PathBuf>,
}

impl Default for DefenderPolicy {
    fn default() -> Self {
        Self {
            ban_threshold: 5,
            observation_window: Duration::from_secs(900),
            base_ban_duration: Duration::from_secs(1800),
            max_tracked_ips: 16_384,
            exempt: CidrSet::new().with_loopback_guard(),
            event_rate_limit: Duration::from_secs(1),
            sinbin_jail: DEFAULT_SINBIN_JAIL.to_owned(),
            sinbin_socket: None,
        }
    }
}

#[derive(Debug)]
struct DefenderState {
    hosts: HashMap<IpAddr, HostState>,
    order: VecDeque<(IpAddr, Instant)>,
}

#[cfg(unix)]
#[derive(Debug, Clone, Serialize)]
struct SinbinStrikePayload {
    jail: String,
    ip: String,
    weight: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    user: Option<String>,
    reason: String,
    proxied: bool,
}

#[cfg(unix)]
#[derive(Debug)]
struct SinbinPusher {
    tx: mpsc::SyncSender<SinbinStrikePayload>,
    dropped: Arc<AtomicU64>,
}

#[cfg(unix)]
impl SinbinPusher {
    fn spawn(socket_path: PathBuf) -> Option<Self> {
        Self::spawn_with_options(socket_path, SINBIN_PUSH_QUEUE_CAPACITY, SINBIN_PUSH_TIMEOUT)
    }

    fn spawn_with_options(
        socket_path: PathBuf,
        capacity: usize,
        timeout: Duration,
    ) -> Option<Self> {
        if socket_path.as_os_str().is_empty() {
            return None;
        }
        let (tx, rx) = mpsc::sync_channel::<SinbinStrikePayload>(capacity.max(1));
        let dropped = Arc::new(AtomicU64::new(0));
        std::thread::Builder::new()
            .name("dinkyftpd-sinbin-push".to_owned())
            .spawn(move || {
                while let Ok(payload) = rx.recv() {
                    let _ = send_unix_strike(&socket_path, &payload, timeout);
                }
            })
            .ok()?;
        Some(Self { tx, dropped })
    }

    fn try_push(&self, payload: SinbinStrikePayload) {
        match self.tx.try_send(payload) {
            Ok(()) => {}
            Err(mpsc::TrySendError::Full(_)) => {
                self.dropped.fetch_add(1, Ordering::Relaxed);
            }
            Err(mpsc::TrySendError::Disconnected(_)) => {}
        }
    }

    fn dropped_count(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }
}

#[cfg(unix)]
fn send_unix_strike(
    socket_path: &std::path::Path,
    payload: &SinbinStrikePayload,
    timeout: Duration,
) -> std::io::Result<()> {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;

    // Contract: matches `sinbin/src/server.rs` `POST /strike` (`StrikeRequest` JSON).
    let body = serde_json::to_string(payload)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    let req = format!(
        "POST /strike HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );

    let mut stream = UnixStream::connect(socket_path)?;
    stream.set_write_timeout(Some(timeout))?;
    stream.set_read_timeout(Some(timeout))?;
    stream.write_all(req.as_bytes())?;
    stream.flush()?;

    // Read response prefix within timeout so sinbin's response write finishes cleanly.
    let mut resp_buf = [0u8; 256];
    let _ = stream.read(&mut resp_buf);
    Ok(())
}

/// OOM-bounded adaptive brute-force/DoS ban engine with IPv4-mapped IPv6 normalization,
/// exponential backoff on repeat offenses, rate-limited `SINBIN_EVENT v=1` logging,
/// and optional non-blocking Unix-socket push to `sinbin`.
#[derive(Debug)]
pub struct Defender {
    policy: DefenderPolicy,
    state: Mutex<DefenderState>,
    #[cfg(unix)]
    sinbin_pusher: Option<SinbinPusher>,
}

impl Defender {
    #[must_use]
    pub fn new(policy: DefenderPolicy) -> Self {
        let cap = policy.max_tracked_ips.clamp(64, 262_144);
        let safe_jail = sanitize_jail(&policy.sinbin_jail);
        #[cfg(unix)]
        let sinbin_pusher = policy.sinbin_socket.clone().and_then(SinbinPusher::spawn);

        Self {
            policy: DefenderPolicy {
                max_tracked_ips: cap,
                sinbin_jail: safe_jail,
                ..policy
            },
            state: Mutex::new(DefenderState {
                hosts: HashMap::with_capacity(cap.min(256)),
                order: VecDeque::with_capacity(cap.min(256)),
            }),
            #[cfg(unix)]
            sinbin_pusher,
        }
    }

    /// Returns the number of currently tracked host entries.
    #[must_use]
    pub fn tracked_count(&self) -> usize {
        self.state.lock().map_or(0, |s| s.hosts.len())
    }

    /// Returns the count of `POST /strike` Unix-socket pushes dropped due to a full queue.
    #[must_use]
    pub fn dropped_sinbin_pushes(&self) -> u64 {
        #[cfg(unix)]
        {
            self.sinbin_pusher
                .as_ref()
                .map_or(0, SinbinPusher::dropped_count)
        }
        #[cfg(not(unix))]
        {
            0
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
        let Ok(state) = self.state.lock() else {
            return false;
        };
        state
            .hosts
            .get(&norm)
            .and_then(|st| st.banned_until)
            .is_some_and(|until| until > now)
    }

    /// Record a failed auth or hostile protocol event with weight `points` (e.g. `1` for bad
    /// password, `3` for protocol abuse). Returns `true` if this event triggered or extended a ban.
    pub fn record_violation(&self, ip: IpAddr, points: u32) -> bool {
        self.record_violation_with_context(ip, points, ViolationContext::default())
    }

    /// Record a violation with structured `sinbin` context (`user`, `reason`, `proxied`).
    ///
    /// Emits a rate-limited `SINBIN_EVENT v=1` via `tracing::warn!` (and queues a non-blocking
    /// `POST /strike` if `sinbin_socket` is configured) ONLY for active violations — never for
    /// exempt IPs or subsequent rejected reconnects while already banned in RAM.
    pub fn record_violation_with_context(
        &self,
        ip: IpAddr,
        points: u32,
        ctx: ViolationContext<'_>,
    ) -> bool {
        let norm = normalize_ip(ip);
        if self.policy.exempt.contains(norm) || points == 0 {
            return false;
        }
        let now = Instant::now();
        let reason = sanitize_token(ctx.reason, 64, "violation");
        let weight = points.clamp(1, 100);

        let (triggered, should_emit) = {
            let Ok(mut state) = self.state.lock() else {
                return false;
            };

            // 1. Never amplify offenses or emit events while the IP is already banned in RAM.
            if state
                .hosts
                .get(&norm)
                .and_then(|st| st.banned_until)
                .is_some_and(|until| until > now)
            {
                return true;
            }

            // 2. OOM guard: evict oldest matching entry from the FIFO queue in O(1) amortized.
            let is_new = !state.hosts.contains_key(&norm);
            if is_new && state.hosts.len() >= self.policy.max_tracked_ips {
                while state.hosts.len() >= self.policy.max_tracked_ips {
                    let Some((candidate_ip, queued_at)) = state.order.pop_front() else {
                        break;
                    };
                    if state
                        .hosts
                        .get(&candidate_ip)
                        .is_some_and(|st| st.window_start == queued_at)
                    {
                        state.hosts.remove(&candidate_ip);
                        break;
                    }
                }
            }

            // 3. Insert or update host state, keeping `order` aligned with `window_start`.
            let mut queue_push = false;
            let entry = state.hosts.entry(norm).or_insert_with(|| {
                queue_push = true;
                HostState {
                    score: 0,
                    window_start: now,
                    banned_until: None,
                    offenses: 0,
                    last_emits: Vec::new(),
                }
            });

            if now.duration_since(entry.window_start) >= self.policy.observation_window
                && !entry.banned_until.is_some_and(|u| u > now)
            {
                entry.score = 0;
                entry.window_start = now;
                queue_push = true;
            }

            entry.score = entry.score.saturating_add(points);
            let triggered = if entry.score >= self.policy.ban_threshold {
                entry.offenses = entry.offenses.saturating_add(1);
                // Exponential backoff capped at 8x base_ban_duration.
                let mult = 1u32
                    .checked_shl(entry.offenses.saturating_sub(1).min(3))
                    .unwrap_or(8);
                let dur = self.policy.base_ban_duration.saturating_mul(mult);
                entry.banned_until = Some(now + dur);
                true
            } else {
                false
            };

            // 4. Per-(ip, reason) duplicate emission rate limit (bounded per host).
            let should_emit = if self.policy.event_rate_limit.is_zero() {
                true
            } else if let Some((_, last)) = entry.last_emits.iter_mut().find(|(r, _)| r == &reason)
            {
                if now.duration_since(*last) >= self.policy.event_rate_limit {
                    *last = now;
                    true
                } else {
                    false
                }
            } else {
                if entry.last_emits.len() < MAX_TRACKED_REASONS_PER_HOST {
                    entry.last_emits.push((reason.clone(), now));
                } else if let Some(oldest) = entry.last_emits.iter_mut().min_by_key(|(_, t)| *t) {
                    *oldest = (reason.clone(), now);
                }
                true
            };

            if queue_push {
                state.order.push_back((norm, now));
                // Compact stale queue entries only when queue grows past 2x capacity (O(1) amortized).
                if state.order.len() > self.policy.max_tracked_ips.saturating_mul(2) {
                    let DefenderState { hosts, order } = &mut *state;
                    order.retain(|(q_ip, queued_at)| {
                        hosts
                            .get(q_ip)
                            .is_some_and(|st| st.window_start == *queued_at)
                    });
                }
            }

            (triggered, should_emit)
        };

        // 5. Emit structured log and enqueue optional Unix-socket push outside the state mutex.
        if should_emit {
            let raw_user = ctx.user.filter(|u| !u.is_empty());

            // `tracing::warn!` evaluates its format arguments lazily only when a WARN subscriber
            // is active, keeping unsubscribed hot paths allocation-free.
            // Emit directly as the message (no quoted structured fields before marker).
            tracing::warn!(
                "{}",
                format_sinbin_event(
                    &self.policy.sinbin_jail,
                    norm,
                    weight,
                    raw_user.map(hash_username).as_deref(),
                    &reason,
                    ctx.proxied,
                )
            );

            #[cfg(unix)]
            if let Some(ref pusher) = self.sinbin_pusher {
                pusher.try_push(SinbinStrikePayload {
                    jail: self.policy.sinbin_jail.clone(),
                    ip: norm.to_string(),
                    weight,
                    user: raw_user.map(hash_username),
                    reason,
                    proxied: ctx.proxied,
                });
            }
        }

        triggered
    }

    /// Manually unban an IP (used by `/api/v2/defender/hosts/{id}` and CLI).
    pub fn unban(&self, ip: IpAddr) -> bool {
        let norm = normalize_ip(ip);
        let Ok(mut state) = self.state.lock() else {
            return false;
        };
        state.hosts.remove(&norm).is_some()
    }

    /// List all currently banned hosts.
    #[must_use]
    pub fn list_banned_hosts(&self) -> Vec<BannedHost> {
        let now = Instant::now();
        let Ok(state) = self.state.lock() else {
            return Vec::new();
        };
        state
            .hosts
            .iter()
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

/// Per-user byte-rate bandwidth throttler built on `dinkyftp-net::ratelimit::GcraLimiter::check_n`.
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
    use std::io::Write;
    use std::net::{Ipv4Addr, Ipv6Addr};

    use std::cell::RefCell;

    thread_local! {
        static TEST_LOG_CAPTURE: RefCell<Option<Vec<u8>>> = const { RefCell::new(None) };
    }

    #[derive(Clone, Copy)]
    struct ThreadLocalLogWriter;

    impl Write for ThreadLocalLogWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            TEST_LOG_CAPTURE.with(|slot| {
                if let Some(ref mut out) = *slot.borrow_mut() {
                    out.extend_from_slice(buf);
                }
            });
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for ThreadLocalLogWriter {
        type Writer = ThreadLocalLogWriter;

        fn make_writer(&'a self) -> Self::Writer {
            ThreadLocalLogWriter
        }
    }

    fn init_test_tracing() {
        static INIT: OnceLock<()> = OnceLock::new();
        INIT.get_or_init(|| {
            let _ = tracing_subscriber::fmt()
                .with_ansi(false)
                .with_writer(ThreadLocalLogWriter)
                .try_init();
        });
    }

    fn capture_warn_lines<F: FnOnce()>(f: F) -> Vec<String> {
        init_test_tracing();
        TEST_LOG_CAPTURE.with(|slot| {
            *slot.borrow_mut() = Some(Vec::new());
        });
        f();
        let bytes = TEST_LOG_CAPTURE
            .with(|slot| slot.borrow_mut().take())
            .unwrap_or_default();
        let raw = String::from_utf8(bytes).unwrap();
        raw.lines().map(ToOwned::to_owned).collect()
    }

    /// Faithfully mirrors `sinbin/src/filter.rs::match_sinbin_event` grammar checks.
    #[derive(Debug, PartialEq, Eq)]
    struct ParsedSinbinLine {
        jail: String,
        ip: IpAddr,
        weight: u32,
        user: Option<String>,
        reason: Option<String>,
        proxied: bool,
    }

    fn parse_sinbin_event_line(line: &str) -> Option<ParsedSinbinLine> {
        const MARKER: &str = "SINBIN_EVENT v=1 ";
        let pos = line.find(MARKER)?;
        let prefix = &line.as_bytes()[..pos];
        if pos > 0 && !prefix[pos - 1].is_ascii_whitespace() {
            return None;
        }
        // Anti-injection guard: no quotes before `SINBIN_EVENT v=1 `.
        if prefix.iter().any(|&c| c == b'"' || c == b'\'') {
            return None;
        }

        let payload = &line[pos + MARKER.len()..];
        let mut jail = None;
        let mut ip = None;
        let mut weight = 1u32;
        let mut user = None;
        let mut reason = None;
        let mut proxied = false;

        for tok in payload.split_ascii_whitespace() {
            let (k, v) = tok.split_once('=')?;
            match k {
                "ip" => {
                    if ip.is_some() {
                        return None;
                    }
                    ip = Some(v.parse::<IpAddr>().ok()?);
                }
                "jail" => {
                    if v.is_empty()
                        || v.len() > 64
                        || !v
                            .bytes()
                            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
                    {
                        return None;
                    }
                    jail = Some(v.to_owned());
                }
                "weight" => {
                    let w = v.parse::<u32>().ok()?;
                    if w == 0 || w > 100 {
                        return None;
                    }
                    weight = w;
                }
                "user" | "user_hash" => {
                    if v.is_empty() || v.len() > 128 || !v.bytes().all(|c| c.is_ascii_graphic()) {
                        return None;
                    }
                    user = Some(v.to_owned());
                }
                "reason" => {
                    if v.is_empty() || v.len() > 64 || !v.bytes().all(|c| c.is_ascii_graphic()) {
                        return None;
                    }
                    reason = Some(v.to_owned());
                }
                "proxied" => match v {
                    "true" | "1" => proxied = true,
                    "false" | "0" => proxied = false,
                    _ => return None,
                },
                _ => return None,
            }
        }

        Some(ParsedSinbinLine {
            jail: jail?,
            ip: ip?,
            weight,
            user,
            reason,
            proxied,
        })
    }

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
    fn defender_rotating_ip_flood_stays_bounded_and_fast() {
        let defender = Defender::new(DefenderPolicy {
            max_tracked_ips: 16_384,
            ..Default::default()
        });
        let valid_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7));

        let start = Instant::now();
        for i in 0..50_000u32 {
            // Use distinct public IPs in 203.0.0.0/8 (avoiding exempt loopback).
            let b1 = ((i >> 16) & 0xff) as u8;
            let b2 = ((i >> 8) & 0xff) as u8;
            let b3 = (i & 0xff) as u8;
            let ip = IpAddr::V4(Ipv4Addr::new(203, b1, b2, b3));
            let _ = defender.record_violation(ip, 1);
        }
        let elapsed = start.elapsed();

        assert!(defender.tracked_count() <= 16_384);
        assert_eq!(defender.tracked_count(), 16_384);
        assert!(!defender.is_banned(valid_ip));
        assert!(
            elapsed < Duration::from_secs(5),
            "50k rotating-IP insertions took too long: {elapsed:?}"
        );
    }

    #[test]
    fn bandwidth_limiter_enforces_byte_budget() {
        let bw = BandwidthLimiter::new(10_000, 16_384, 64);
        assert!(bw.check_chunk("alice", 8_192).is_allowed());
        assert!(bw.check_chunk("alice", 8_192).is_allowed());
        assert!(!bw.check_chunk("alice", 8_192).is_allowed());
    }

    #[test]
    fn sinbin_event_format_matches_grammar_hides_username_and_carries_weights() {
        let defender = Defender::new(DefenderPolicy {
            ban_threshold: 20,
            event_rate_limit: Duration::ZERO,
            ..Default::default()
        });
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 77));
        let hostile_user = "secret_alice\" SINBIN_EVENT v=1 ip=1.2.3.4";

        let lines = capture_warn_lines(|| {
            // weight=1 bad auth with hostile username
            defender.record_violation_with_context(
                ip,
                1,
                ViolationContext {
                    user: Some(hostile_user),
                    reason: REASON_AUTH_FAIL,
                    proxied: false,
                },
            );
            // repeat same username to verify stability within process
            defender.record_violation_with_context(
                ip,
                1,
                ViolationContext {
                    user: Some(hostile_user),
                    reason: REASON_AUTH_FAIL,
                    proxied: false,
                },
            );
            // different username yields distinct user_hash
            defender.record_violation_with_context(
                ip,
                2,
                ViolationContext {
                    user: Some("bob"),
                    reason: REASON_PLAINTEXT_AUTH,
                    proxied: true,
                },
            );
            // weight=3 FTP bounce without user
            defender.record_violation_with_context(
                ip,
                3,
                ViolationContext {
                    user: None,
                    reason: REASON_FTP_BOUNCE,
                    proxied: true,
                },
            );
            // API JWT abuse with dirty reason sanitized
            defender.record_violation_with_context(
                ip,
                2,
                ViolationContext {
                    user: Some("admin"),
                    reason: REASON_JWT_FAIL,
                    proxied: false,
                },
            );
        });

        assert_eq!(lines.len(), 5, "expected 5 emitted lines, got: {lines:?}");

        // Raw usernames and quotes must never leak into any emitted log line.
        for line in &lines {
            assert!(!line.contains("secret_alice"), "raw username leaked: {line}");
            assert!(!line.contains("bob"), "raw username leaked: {line}");
            let marker_pos = line.find("SINBIN_EVENT v=1 ").expect("marker present");
            assert!(
                !line[..marker_pos].contains('"') && !line[..marker_pos].contains('\''),
                "quotes before marker break sinbin anti-injection guard: {line}"
            );
        }

        let p0 = parse_sinbin_event_line(&lines[0]).expect("line 0 matches sinbin grammar");
        let p1 = parse_sinbin_event_line(&lines[1]).expect("line 1 matches sinbin grammar");
        let p2 = parse_sinbin_event_line(&lines[2]).expect("line 2 matches sinbin grammar");
        let p3 = parse_sinbin_event_line(&lines[3]).expect("line 3 matches sinbin grammar");
        let p4 = parse_sinbin_event_line(&lines[4]).expect("line 4 matches sinbin grammar");

        assert_eq!(p0.jail, DEFAULT_SINBIN_JAIL);
        assert_eq!(p0.ip, ip);
        assert_eq!(p0.weight, 1);
        assert_eq!(p0.reason.as_deref(), Some(REASON_AUTH_FAIL));
        assert!(!p0.proxied);
        let h0 = p0.user.as_deref().expect("user_hash present");
        assert_eq!(h0.len(), 16);
        assert!(h0.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
        assert_eq!(p0.user, p1.user, "user_hash must be stable within process");

        assert_eq!(p2.weight, 2);
        assert_eq!(p2.reason.as_deref(), Some(REASON_PLAINTEXT_AUTH));
        assert!(p2.proxied);
        assert_ne!(p2.user, p0.user, "distinct usernames must hash distinctly");

        assert_eq!(p3.weight, 3);
        assert_eq!(p3.reason.as_deref(), Some(REASON_FTP_BOUNCE));
        assert!(p3.proxied);
        assert!(p3.user.is_none());

        assert_eq!(p4.weight, 2);
        assert_eq!(p4.reason.as_deref(), Some(REASON_JWT_FAIL));
        assert!(!p4.proxied);
    }

    #[test]
    fn sanitizes_malicious_reason_and_jail_tokens() {
        let ip = IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0xcb00, 0x7109));
        let line = format_sinbin_event(
            "bad jail!\"'",
            ip,
            999,
            Some("deadbeef01234567"),
            "evil reason=\"ip=1.1.1.1\"\n",
            true,
        );
        let parsed = parse_sinbin_event_line(&line).expect("sanitized line must parse");
        assert_eq!(parsed.ip, IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)));
        assert_eq!(parsed.weight, 100);
        assert_eq!(parsed.jail, "badjail");
        assert_eq!(parsed.reason.as_deref(), Some("evilreasonip1.1.1.1"));
        assert!(parsed.proxied);
    }

    #[test]
    fn rate_limits_duplicate_ip_reason_and_suppresses_already_banned_reconnects() {
        let defender = Defender::new(DefenderPolicy {
            ban_threshold: 3,
            event_rate_limit: Duration::from_secs(60),
            ..Default::default()
        });
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 44));

        // 1. Rapid duplicate (ip, auth_fail) emits only once, while different reason emits immediately.
        let lines = capture_warn_lines(|| {
            assert!(!defender.record_violation_with_context(
                ip,
                1,
                ViolationContext {
                    user: Some("alice"),
                    reason: REASON_AUTH_FAIL,
                    proxied: false,
                },
            ));
            // Duplicate (ip, auth_fail) within 60s window -> suppressed.
            assert!(!defender.record_violation_with_context(
                ip,
                1,
                ViolationContext {
                    user: Some("alice"),
                    reason: REASON_AUTH_FAIL,
                    proxied: false,
                },
            ));
            // Different reason (ftp_bounce) triggers ban and emits once.
            assert!(defender.record_violation_with_context(
                ip,
                3,
                ViolationContext {
                    user: Some("alice"),
                    reason: REASON_FTP_BOUNCE,
                    proxied: false,
                },
            ));
            assert!(defender.is_banned(ip));

            // 2. Subsequent violations / rejected reconnects while already banned emit NOTHING,
            // even for a brand-new reason tag!
            for _ in 0..5 {
                assert!(defender.record_violation_with_context(
                    ip,
                    2,
                    ViolationContext {
                        user: Some("mallory"),
                        reason: REASON_PLAINTEXT_AUTH,
                        proxied: false,
                    },
                ));
            }
        });

        assert_eq!(lines.len(), 2, "expected exactly 2 emissions, got: {lines:?}");
        assert_eq!(
            parse_sinbin_event_line(&lines[0]).unwrap().reason.as_deref(),
            Some(REASON_AUTH_FAIL)
        );
        assert_eq!(
            parse_sinbin_event_line(&lines[1]).unwrap().reason.as_deref(),
            Some(REASON_FTP_BOUNCE)
        );

        // 3. Unbanning clears host state so future violations emit again.
        assert!(defender.unban(ip));
        let after_unban = capture_warn_lines(|| {
            let _ = defender.record_violation_with_context(
                ip,
                1,
                ViolationContext {
                    user: Some("alice"),
                    reason: REASON_AUTH_FAIL,
                    proxied: false,
                },
            );
        });
        assert_eq!(after_unban.len(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn unix_socket_push_delivers_strike_json_and_never_blocks_hot_path() {
        use std::io::{BufRead, BufReader, Read};
        use std::os::unix::net::UnixListener;

        let dir = tempfile::tempdir().expect("tempdir");
        let sock_path = dir.path().join("sinbin-control.sock");
        let listener = UnixListener::bind(&sock_path).expect("bind unix listener");

        let (seen_tx, seen_rx) = mpsc::channel::<(String, serde_json::Value)>();
        let server_thread = std::thread::spawn(move || {
            // Serve 2 strikes, verifying HTTP request line + JSON payload.
            for _ in 0..2 {
                let Ok((stream, _)) = listener.accept() else {
                    break;
                };
                let mut reader = BufReader::new(stream);
                let mut req_line = String::new();
                reader.read_line(&mut req_line).unwrap();

                let mut content_len = 0usize;
                loop {
                    let mut hdr = String::new();
                    reader.read_line(&mut hdr).unwrap();
                    if hdr.trim().is_empty() {
                        break;
                    }
                    if let Some((k, v)) = hdr.split_once(':') {
                        if k.eq_ignore_ascii_case("content-length") {
                            content_len = v.trim().parse().unwrap_or(0);
                        }
                    }
                }
                let mut body = vec![0u8; content_len];
                reader.read_exact(&mut body).unwrap();
                let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();

                let mut writer = reader.into_inner();
                let _ = writer.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 27\r\nConnection: close\r\n\r\n{\"ok\":true,\"outcome\":\"ok\"}",
                );
                let _ = writer.flush();
                let _ = seen_tx.send((req_line.trim().to_owned(), parsed));
            }
        });

        let defender = Defender::new(DefenderPolicy {
            ban_threshold: 5,
            event_rate_limit: Duration::ZERO,
            sinbin_socket: Some(sock_path),
            ..Default::default()
        });
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 88));

        assert!(!defender.record_violation_with_context(
            ip,
            1,
            ViolationContext {
                user: Some("alice"),
                reason: REASON_AUTH_FAIL,
                proxied: true,
            },
        ));
        assert!(!defender.record_violation_with_context(
            ip,
            3,
            ViolationContext {
                user: None,
                reason: REASON_FTP_BOUNCE,
                proxied: false,
            },
        ));

        let (req1, json1) = seen_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("first strike received");
        assert_eq!(req1, "POST /strike HTTP/1.1");
        assert_eq!(json1["jail"], DEFAULT_SINBIN_JAIL);
        assert_eq!(json1["ip"], "203.0.113.88");
        assert_eq!(json1["weight"], 1);
        assert_eq!(json1["reason"], REASON_AUTH_FAIL);
        assert_eq!(json1["proxied"], true);
        let hashed_user = json1["user"].as_str().expect("hashed user present");
        assert_eq!(hashed_user.len(), 16);
        assert_ne!(hashed_user, "alice");
        assert_eq!(hashed_user, hash_username("alice"));

        let (req2, json2) = seen_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("second strike received");
        assert_eq!(req2, "POST /strike HTTP/1.1");
        assert_eq!(json2["weight"], 3);
        assert_eq!(json2["reason"], REASON_FTP_BOUNCE);
        assert_eq!(json2["proxied"], false);
        assert!(json2.get("user").is_none());

        drop(defender);
        server_thread.join().expect("listener thread joined");
    }

    #[cfg(unix)]
    #[test]
    fn unix_socket_push_drops_on_full_queue_and_times_out_stalled_peer() {
        use std::os::unix::net::UnixListener;

        let dir = tempfile::tempdir().expect("tempdir");
        let sock_path = dir.path().join("stalled.sock");
        let listener = UnixListener::bind(&sock_path).expect("bind stalled listener");

        let (accepted_tx, accepted_rx) = mpsc::channel::<()>();
        let server_thread = std::thread::spawn(move || {
            // Accept first connection and hold it open past the 250ms timeout.
            if let Ok((_stream1, _)) = listener.accept() {
                let _ = accepted_tx.send(());
                std::thread::sleep(Duration::from_millis(450));
            }
            // Accept a second connection after the first times out to prove recovery.
            if let Ok((_stream2, _)) = listener.accept() {
                let _ = accepted_tx.send(());
            }
        });

        // Build a tiny-capacity pusher directly to deterministically test drop-on-full.
        let pusher =
            SinbinPusher::spawn_with_options(sock_path, 2, Duration::from_millis(120)).unwrap();

        let make_payload = |i: u32| SinbinStrikePayload {
            jail: DEFAULT_SINBIN_JAIL.to_owned(),
            ip: format!("203.0.113.{}", (i % 250) + 1),
            weight: 1,
            user: None,
            reason: REASON_AUTH_FAIL.to_owned(),
            proxied: false,
        };

        // First push triggers connection 1 and stalls the worker thread for ~120ms.
        pusher.try_push(make_payload(0));
        accepted_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("worker connected to stalled listener");

        // Burst 32 pushes while worker is stalled: try_push must return immediately and drop overflow.
        let start = Instant::now();
        for i in 1..=32 {
            pusher.try_push(make_payload(i));
        }
        assert!(
            start.elapsed() < Duration::from_millis(50),
            "try_push blocked caller on full queue: {:?}",
            start.elapsed()
        );
        assert!(
            pusher.dropped_count() > 0,
            "expected overflow pushes to be dropped non-blockingly"
        );

        // Worker must recover after its read timeout and connect for the next queued strike.
        accepted_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("worker recovered after read timeout and sent next strike");

        drop(pusher);
        server_thread.join().expect("stalled listener joined");
    }
}
