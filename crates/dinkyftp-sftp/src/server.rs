//! Async SSH2 SFTP server powered by `russh`, wiring `dinkyftp-core::auth`, `dinkyftp-defender`,
//! `dinkyftp-vfs`, and our clean-room `SftpSession` directly over `channel.into_stream()`.

#![forbid(unsafe_code)]

use std::borrow::Cow;
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use dinkyftp_core::acl::Permissions;
use dinkyftp_core::auth::{verify_password, verify_public_key};
use dinkyftp_core::config::{ServerConfig, UserConfig};
use dinkyftp_core::store::UserDirectory;
use dinkyftp_defender::{BandwidthLimiter, Defender, ViolationContext, REASON_AUTH_FAIL};
use dinkyftp_net::cidr::CidrSet;
use dinkyftp_net::proxy::{
    parse_proxy_header, ProxyCommand, ProxyParseResult, MAX_PROXY_V2_HEADER_LEN,
};
use dinkyftp_net::ratelimit::RateLimitDecision;
use dinkyftp_vfs::{QuotaTracker, VirtualFs, VirtualMount};
use russh::keys::{Algorithm, PrivateKey};
use russh::server::{Auth, ChannelOpenHandle, Msg, Session, VerifiedPublicKey};
use russh::{cipher, kex, Channel, ChannelId, Preferred};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

const PROXY_HEADER_TIMEOUT: Duration = Duration::from_secs(5);

/// Stream wrapper that drains leftover bytes buffered while parsing a PROXY header
/// before forwarding subsequent reads directly to the underlying socket.
struct PrefixedStream<S> {
    prefix: Vec<u8>,
    pos: usize,
    inner: S,
}

impl<S> PrefixedStream<S> {
    fn new(inner: S, prefix: Vec<u8>) -> Self {
        Self {
            prefix,
            pos: 0,
            inner,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pos < self.prefix.len() {
            let remaining = &self.prefix[self.pos..];
            let to_copy = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..to_copy]);
            self.pos += to_copy;
            if self.pos == self.prefix.len() {
                self.prefix = Vec::new();
                self.pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

async fn read_proxy_header_from_stream(
    mut stream: TcpStream,
    raw_peer_ip: IpAddr,
    timeout: Duration,
) -> io::Result<(PrefixedStream<TcpStream>, IpAddr, bool)> {
    let mut buf = Vec::with_capacity(128);
    let mut chunk = [0u8; 512];

    let parsed = tokio::time::timeout(timeout, async {
        loop {
            if !buf.is_empty() {
                match parse_proxy_header(&buf) {
                    Ok(ProxyParseResult::Complete { header, consumed }) => {
                        let leftover = buf.split_off(consumed);
                        let effective_ip = header.effective_client_ip(raw_peer_ip);
                        let proxied =
                            header.command == ProxyCommand::Proxy && header.src_addr.is_some();
                        return Ok((effective_ip, proxied, leftover));
                    }
                    Ok(ProxyParseResult::Incomplete { .. }) => {}
                    Err(e) => {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("invalid PROXY header: {e}"),
                        ));
                    }
                }
            }
            if buf.len() >= MAX_PROXY_V2_HEADER_LEN {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "PROXY header exceeded maximum length",
                ));
            }
            let max_read = chunk.len().min(MAX_PROXY_V2_HEADER_LEN - buf.len());
            let n = stream.read(&mut chunk[..max_read]).await?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "connection closed before PROXY header completed",
                ));
            }
            buf.extend_from_slice(&chunk[..n]);
        }
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "PROXY header read timed out"))??;

    Ok((PrefixedStream::new(stream, parsed.2), parsed.0, parsed.1))
}

use crate::session::SftpSession;
use crate::wire::{
    decode_request_frame, encode_response_into, SftpRequest, SftpResponse, StatusCode,
    MAX_PACKET_LEN,
};

/// RAII guard tracking live SSH/SFTP connections even on abrupt disconnect or panic.
struct ActiveConnectionGuard {
    counter: Arc<AtomicUsize>,
}

impl ActiveConnectionGuard {
    fn acquire(counter: Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::Relaxed);
        Self { counter }
    }
}

impl Drop for ActiveConnectionGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Per-session upload/download byte-rate throttle backed by `dinkyftp_defender::BandwidthLimiter`.
#[derive(Clone)]
pub struct SftpBandwidthThrottle {
    username: String,
    upload: Option<(Arc<BandwidthLimiter>, u32)>,
    download: Option<(Arc<BandwidthLimiter>, u32)>,
}

impl SftpBandwidthThrottle {
    /// Build a throttle from a user's configured KiB/s limits (`0` = unlimited).
    #[must_use]
    pub fn from_user(user: &UserConfig) -> Option<Self> {
        let mk_limiter = |kbps: u32| {
            let bytes_per_sec = u64::from(kbps).saturating_mul(1024);
            let burst = bytes_per_sec.clamp(1, u32::MAX as u64) as u32;
            (
                Arc::new(BandwidthLimiter::new(bytes_per_sec, burst, 64)),
                burst,
            )
        };
        let upload = (user.quota.upload_bandwidth_kbps > 0)
            .then(|| mk_limiter(user.quota.upload_bandwidth_kbps));
        let download = (user.quota.download_bandwidth_kbps > 0)
            .then(|| mk_limiter(user.quota.download_bandwidth_kbps));
        if upload.is_none() && download.is_none() {
            return None;
        }
        Some(Self {
            username: user.username.clone(),
            upload,
            download,
        })
    }

    async fn throttle_upload(&self, bytes: usize) {
        if let Some((ref limiter, burst)) = self.upload {
            wait_for_budget(limiter, burst, &self.username, bytes).await;
        }
    }

    async fn throttle_download(&self, bytes: usize) {
        if let Some((ref limiter, burst)) = self.download {
            wait_for_budget(limiter, burst, &self.username, bytes).await;
        }
    }
}

async fn wait_for_budget(limiter: &BandwidthLimiter, burst: u32, username: &str, mut bytes: usize) {
    let max_step = burst.max(1) as usize;
    while bytes > 0 {
        // Slice chunks larger than burst so GCRA never loops forever on a single oversized frame.
        let step = bytes.min(max_step);
        let step_u32 = step.min(u32::MAX as usize) as u32;
        loop {
            match limiter.check_chunk(username, step_u32) {
                RateLimitDecision::Allowed => break,
                RateLimitDecision::Limited { retry_after } => {
                    tokio::time::sleep(retry_after.max(Duration::from_millis(1))).await;
                }
            }
        }
        bytes -= step;
    }
}

/// Shared runtime state for the SFTP server.
#[derive(Clone)]
pub struct SftpServerState {
    pub config: Arc<ServerConfig>,
    pub users: Arc<UserDirectory>,
    pub defender: Arc<Defender>,
    trusted_proxies: Arc<CidrSet>,
    active_connections: Arc<AtomicUsize>,
}

impl SftpServerState {
    #[must_use]
    pub fn new(
        config: Arc<ServerConfig>,
        users: Arc<UserDirectory>,
        defender: Arc<Defender>,
    ) -> Self {
        // Fail closed to empty CIDR set on invalid entries; daemon startup validates strictly.
        let trusted_proxies =
            Arc::new(CidrSet::from_entries(&config.trusted_proxy_cidrs).unwrap_or_default());
        Self {
            config,
            users,
            defender,
            trusted_proxies,
            active_connections: Arc::new(AtomicUsize::new(0)),
        }
    }

    /// Override the trusted reverse-proxy CIDR set permitted to send PROXY Protocol headers.
    #[must_use]
    pub fn with_trusted_proxies(mut self, cidrs: Arc<CidrSet>) -> Self {
        self.trusted_proxies = cidrs;
        self
    }

    /// Attach a shared active-connection counter (used by daemon metrics/health endpoints).
    #[must_use]
    pub fn with_active_connections(mut self, counter: Arc<AtomicUsize>) -> Self {
        self.active_connections = counter;
        self
    }

    /// Current live SSH/SFTP connection count.
    #[must_use]
    pub fn active_connections(&self) -> usize {
        self.active_connections.load(Ordering::Relaxed)
    }

    fn find_user(&self, username: &str) -> Option<UserConfig> {
        self.users.get_user(username)
    }

    fn build_vfs(&self, user: &UserConfig) -> io::Result<VirtualFs> {
        let base_perms = Permissions::from_tokens(user.permissions.iter().map(String::as_str));
        let mut mounts = Vec::with_capacity(user.virtual_folders.len());
        for vf in &user.virtual_folders {
            let perms = Permissions::from_tokens(vf.permissions.iter().map(String::as_str));
            mounts.push(VirtualMount::new(
                &vf.virtual_path,
                &vf.physical_path,
                perms,
            )?);
        }
        let acl_rules = user.compile_acl_rules()?;
        let quota = QuotaTracker::new(user.quota.clone(), 0, 0);
        VirtualFs::new(&user.home_dir, base_perms, mounts, acl_rules, quota)
    }
}

/// Top-level `russh::server::Server` factory.
#[derive(Clone)]
pub struct DinkyFTPDSftpServer {
    state: SftpServerState,
}

impl DinkyFTPDSftpServer {
    #[must_use]
    pub fn new(state: SftpServerState) -> Self {
        Self { state }
    }

    /// Build a hardened `russh::server::Config` with Ed25519 host key (loaded from disk if
    /// present, otherwise generated ephemerally for testing).
    ///
    /// # Errors
    /// Returns an `io::Error` if an existing host key fails to load or key generation fails.
    pub fn build_ssh_config(&self) -> io::Result<Arc<russh::server::Config>> {
        let key_path = &self.state.config.sftp.host_key_path;
        let host_key = if key_path.exists() {
            PrivateKey::read_openssh_file(key_path).map_err(io::Error::other)?
        } else {
            PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).map_err(io::Error::other)?
        };

        let mut cfg = russh::server::Config::default();
        cfg.auth_rejection_time = Duration::from_secs(2);
        cfg.auth_rejection_time_initial = Some(Duration::from_millis(250));
        cfg.inactivity_timeout = Some(Duration::from_secs(
            self.state.config.sftp.idle_timeout_secs.max(30),
        ));
        // Prioritize hybrid post-quantum KEX (mlkem768x25519-sha256 for OpenSSH 10+,
        // sntrup761x25519-sha512@openssh.com for OpenSSH 9.x) + Terrapin strict-KEX
        // (CVE-2023-48795) + hardware-accelerated AES-GCM (ARMv8 AES-CE / x86 AES-NI).
        cfg.preferred = Preferred {
            kex: Cow::Borrowed(&[
                kex::MLKEM768X25519_SHA256,
                kex::SNTRUP761X25519_SHA512_OPENSSH,
                kex::CURVE25519,
                kex::EXTENSION_OPENSSH_STRICT_KEX_AS_SERVER,
            ]),
            cipher: Cow::Borrowed(&[
                cipher::AES_256_GCM,
                cipher::AES_128_GCM,
                cipher::CHACHA20_POLY1305,
            ]),
            ..Preferred::default()
        };
        // 4 MiB SSH2 channel window (sweet spot for BOTH OpenSSH sftp and 64-deep x 255 KiB
        // pipelined SFTP clients without triggering OpenSSH >= 8.9 window-adjust stalls).
        cfg.window_size = 4 * 1024 * 1024;
        cfg.maximum_packet_size = 32_768;
        cfg.nodelay = true;
        cfg.keys = vec![host_key];
        Ok(Arc::new(cfg))
    }

    /// Run the SFTP server on an already-bound `TcpListener` (useful for both production and
    /// ephemeral-port integration tests).
    ///
    /// # Errors
    /// Returns an `io::Error` if SSH configuration or listener execution fails.
    pub async fn run_on_socket(self, listener: TcpListener) -> io::Result<()> {
        let ssh_cfg = self.build_ssh_config()?;
        loop {
            let (tcp_stream, raw_peer) = listener.accept().await?;
            let srv = self.clone();
            let cfg = Arc::clone(&ssh_cfg);
            let trusted = Arc::clone(&srv.state.trusted_proxies);
            tokio::spawn(async move {
                // Only parse PROXY headers from explicitly configured trusted proxies.
                if trusted.contains(raw_peer.ip()) {
                    let Ok((stream, effective_ip, proxied)) = read_proxy_header_from_stream(
                        tcp_stream,
                        raw_peer.ip(),
                        PROXY_HEADER_TIMEOUT,
                    )
                    .await
                    else {
                        return;
                    };
                    if srv.state.defender.is_banned(effective_ip) {
                        return;
                    }
                    let handler = srv.new_handler(effective_ip, proxied);
                    let _ = russh::server::run_stream(cfg, stream, handler).await;
                } else {
                    if srv.state.defender.is_banned(raw_peer.ip()) {
                        return;
                    }
                    let handler = srv.new_handler(raw_peer.ip(), false);
                    let _ = russh::server::run_stream(cfg, tcp_stream, handler).await;
                }
            });
        }
    }

    fn new_handler(&self, peer_ip: IpAddr, proxied: bool) -> SshConnectionHandler {
        let conn_guard =
            ActiveConnectionGuard::acquire(Arc::clone(&self.state.active_connections));
        SshConnectionHandler {
            state: self.state.clone(),
            peer_ip,
            proxied,
            authed_user: None,
            auth_failures: 0,
            channels: HashMap::new(),
            _conn_guard: conn_guard,
        }
    }
}

impl russh::server::Server for DinkyFTPDSftpServer {
    type Handler = SshConnectionHandler;

    fn new_client(&mut self, peer_addr: Option<SocketAddr>) -> Self::Handler {
        let peer_ip = peer_addr
            .map(|a| a.ip())
            .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
        self.new_handler(peer_ip, false)
    }
}

/// Per-connection SSH2 handler gating auth via `Defender` + `dinkyftp-core::auth` and serving only
/// the `"sftp"` subsystem (no shell/exec surface!).
pub struct SshConnectionHandler {
    state: SftpServerState,
    peer_ip: IpAddr,
    proxied: bool,
    authed_user: Option<UserConfig>,
    auth_failures: u32,
    channels: HashMap<ChannelId, Channel<Msg>>,
    _conn_guard: ActiveConnectionGuard,
}

impl SshConnectionHandler {
    fn max_auth_tries_exceeded(&self) -> bool {
        let limit = self.state.config.sftp.max_auth_tries;
        limit > 0 && self.auth_failures >= limit
    }
}

impl russh::server::Handler for SshConnectionHandler {
    type Error = russh::Error;

    async fn auth_password(&mut self, username: &str, password: &str) -> Result<Auth, Self::Error> {
        if self.state.defender.is_banned(self.peer_ip) || self.max_auth_tries_exceeded() {
            return Ok(Auth::reject());
        }
        if let Some(user) = self.state.find_user(username) {
            if verify_password(&user, self.peer_ip, password).is_ok() {
                self.authed_user = Some(user);
                return Ok(Auth::Accept);
            }
        }
        self.auth_failures = self.auth_failures.saturating_add(1);
        self.state.defender.record_violation_with_context(
            self.peer_ip,
            1,
            ViolationContext {
                user: Some(username),
                reason: REASON_AUTH_FAIL,
                proxied: self.proxied,
            },
        );
        Ok(Auth::reject())
    }

    async fn auth_publickey(
        &mut self,
        username: &str,
        key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        if self.state.defender.is_banned(self.peer_ip) || self.max_auth_tries_exceeded() {
            return Ok(Auth::reject());
        }
        if let Some(user) = self.state.find_user(username) {
            if let Ok(openssh_blob) = key.public_key.to_openssh() {
                if verify_public_key(&user, self.peer_ip, &openssh_blob).is_ok() {
                    self.authed_user = Some(user);
                    return Ok(Auth::Accept);
                }
            }
        }
        self.auth_failures = self.auth_failures.saturating_add(1);
        self.state.defender.record_violation_with_context(
            self.peer_ip,
            1,
            ViolationContext {
                user: Some(username),
                reason: REASON_AUTH_FAIL,
                proxied: self.proxied,
            },
        );
        Ok(Auth::reject())
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.channels.insert(channel.id(), channel);
        reply.accept().await;
        Ok(())
    }

    async fn channel_eof(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.close(channel)?;
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        channel_id: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if name != "sftp" {
            session.channel_failure(channel_id)?;
            return Ok(());
        }
        let Some(user) = self.authed_user.clone() else {
            session.channel_failure(channel_id)?;
            return Ok(());
        };
        let Some(channel) = self.channels.remove(&channel_id) else {
            session.channel_failure(channel_id)?;
            return Ok(());
        };
        let Ok(vfs) = self.state.build_vfs(&user) else {
            session.channel_failure(channel_id)?;
            return Ok(());
        };

        session.channel_success(channel_id)?;
        let throttle = SftpBandwidthThrottle::from_user(&user);
        let stream = channel.into_stream();
        tokio::spawn(async move {
            let mut sftp = SftpSession::new(vfs);
            let _ = serve_sftp_stream_with_throttle(stream, &mut sftp, throttle.as_ref()).await;
        });
        Ok(())
    }
}

/// Decoupled pipelined SFTP v3 stream loop: splits `stream` into independent reader and
/// bounded-channel writer tasks with amortized batch flushing (flushes once per queued burst
/// instead of stalling on every packet). Strictly enforces `MAX_PACKET_LEN`.
///
/// # Errors
/// Returns an `io::Error` on unexpected I/O failure (clean EOF returns `Ok(())`).
pub async fn serve_sftp_stream<S>(stream: S, session: &mut SftpSession) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    serve_sftp_stream_with_throttle(stream, session, None).await
}

/// Same as [`serve_sftp_stream`] with optional per-user upload/download bandwidth throttling.
///
/// # Errors
/// Returns an `io::Error` on unexpected I/O failure (clean EOF returns `Ok(())`).
pub async fn serve_sftp_stream_with_throttle<S>(
    stream: S,
    session: &mut SftpSession,
    throttle: Option<&SftpBandwidthThrottle>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let (mut reader, mut writer) = tokio::io::split(stream);
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(64);

    // Writer task: drains all immediately available replies before issuing a single flush().
    let writer_task = tokio::spawn(async move {
        while let Some(first) = rx.recv().await {
            writer.write_all(&first).await?;
            while let Ok(next) = rx.try_recv() {
                writer.write_all(&next).await?;
            }
            writer.flush().await?;
        }
        Ok::<(), io::Error>(())
    });

    // Reader/dispatch loop: reuses `in_frame` across the session; encodes replies into `tx`.
    let mut len_buf = [0u8; 4];
    let mut in_frame = Vec::with_capacity(64 * 1024);

    let read_res: io::Result<()> = loop {
        match reader.read_exact(&mut len_buf).await {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => break Ok(()),
            Err(e) => break Err(e),
        }

        let payload_len = u32::from_be_bytes(len_buf) as usize;
        if payload_len == 0 || payload_len > MAX_PACKET_LEN {
            break Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "SFTP frame length out of bounds",
            ));
        }

        in_frame.resize(4 + payload_len, 0);
        in_frame[..4].copy_from_slice(&len_buf);
        if let Err(e) = reader.read_exact(&mut in_frame[4..]).await {
            break Err(e);
        }

        let resp = match decode_request_frame(&in_frame) {
            Ok(req) => {
                if let (Some(t), SftpRequest::Write { ref data, .. }) = (throttle, &req) {
                    t.throttle_upload(data.len()).await;
                }
                let resp = session.handle_request(req);
                if let (Some(t), SftpResponse::Data { ref data, .. }) = (throttle, &resp) {
                    t.throttle_download(data.len()).await;
                }
                resp
            }
            Err(_) => SftpResponse::Status {
                id: 0,
                code: StatusCode::BadMessage,
                message: "malformed SFTP request".to_owned(),
            },
        };

        let mut out_frame = Vec::with_capacity(64);
        encode_response_into(&resp, &mut out_frame);
        if tx.send(out_frame).await.is_err() {
            break Ok(());
        }
    };

    drop(tx);
    let write_res = writer_task
        .await
        .map_err(|e| io::Error::other(e.to_string()))?;
    read_res?;
    write_res
}

#[cfg(test)]
mod tests {
    use super::*;
    use dinkyftp_core::config::AclRuleConfig;
    use dinkyftp_defender::DefenderPolicy;
    use russh::server::{Handler, Server};
    use std::path::PathBuf;

    fn make_state(max_auth_tries: u32, users: Vec<UserConfig>) -> (SftpServerState, Arc<AtomicUsize>) {
        let mut cfg = ServerConfig::default();
        cfg.sftp.max_auth_tries = max_auth_tries;
        let defender = Arc::new(Defender::new(DefenderPolicy {
            ban_threshold: 100,
            ..Default::default()
        }));
        let counter = Arc::new(AtomicUsize::new(0));
        let state = SftpServerState::new(
            Arc::new(cfg),
            Arc::new(UserDirectory::from_users(users)),
            defender,
        )
        .with_active_connections(Arc::clone(&counter));
        (state, counter)
    }

    fn test_user(home: PathBuf) -> UserConfig {
        UserConfig {
            username: "alice".to_owned(),
            enabled: true,
            home_dir: home,
            // Precomputed SHA-256 hex for "s3cret" to avoid adding dinkyftp-sec to dinkyftp-sftp.
            password_hash: Some(
                "sha256$1ec1c26b50d5d3c58d9583181af8076655fe00756bf7285940ba3670f99fcba0"
                    .to_owned(),
            ),
            public_keys: vec![],
            permissions: vec!["*".to_owned()],
            allowed_cidrs: vec![],
            denied_cidrs: vec![],
            virtual_folders: vec![],
            acl_rules: vec![AclRuleConfig {
                pattern: "/secret/*".to_owned(),
                allow: vec![],
                deny: vec!["download".to_owned()],
            }],
            quota: Default::default(),
        }
    }

    #[test]
    fn active_connections_guard_increments_and_decrements_on_drop() {
        let (state, counter) = make_state(3, vec![]);
        let mut server = DinkyFTPDSftpServer::new(state);

        assert_eq!(counter.load(Ordering::Relaxed), 0);
        let h1 = server.new_client(None);
        assert_eq!(counter.load(Ordering::Relaxed), 1);
        let h2 = server.new_client(None);
        assert_eq!(counter.load(Ordering::Relaxed), 2);
        drop(h1);
        assert_eq!(counter.load(Ordering::Relaxed), 1);
        drop(h2);
        assert_eq!(counter.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn enforces_max_auth_tries_per_connection() {
        let dir = tempfile::tempdir().unwrap();
        let (state, _counter) = make_state(2, vec![test_user(dir.path().to_path_buf())]);
        let mut server = DinkyFTPDSftpServer::new(state);
        let mut handler = server.new_client(None);

        let r1 = handler.auth_password("alice", "wrong1").await.unwrap();
        assert!(!matches!(r1, Auth::Accept));
        let r2 = handler.auth_password("alice", "wrong2").await.unwrap();
        assert!(!matches!(r2, Auth::Accept));
        // Even a correct password must be rejected once max_auth_tries is reached.
        let r3 = handler.auth_password("alice", "s3cret").await.unwrap();
        assert!(!matches!(r3, Auth::Accept));
    }

    #[tokio::test]
    async fn bandwidth_throttle_delays_over_burst_chunks() {
        let dir = tempfile::tempdir().unwrap();
        let mut user = test_user(dir.path().to_path_buf());
        // 1 KiB/s with 1 KiB burst: first 1 KiB passes immediately, next 512 B waits ~500 ms.
        user.quota.upload_bandwidth_kbps = 1;
        let throttle = SftpBandwidthThrottle::from_user(&user).expect("throttle enabled");

        let start = tokio::time::Instant::now();
        throttle.throttle_upload(1024).await;
        throttle.throttle_upload(512).await;
        let elapsed = start.elapsed();
        assert!(
            elapsed >= Duration::from_millis(200),
            "expected throttle delay, got {elapsed:?}"
        );
    }
}
