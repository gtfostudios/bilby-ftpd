//! Async Tokio FTPS server over `tokio-rustls` (TLS 1.3 + Explicit/Implicit FTPS).
//! Enforces strict passive-mode peer-IP equality (blocks `PASV` data-channel hijacking)
//! and atomic uploads on `STOR`.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use dinkyftp_core::acl::Permissions;
use dinkyftp_core::config::ServerConfig;
use dinkyftp_core::store::UserDirectory;
use dinkyftp_defender::{BandwidthLimiter, Defender};
use dinkyftp_net::cidr::{normalize_ip, CidrSet};
use dinkyftp_net::proxy::{
    parse_proxy_header, ProxyCommand, ProxyParseResult, MAX_PROXY_V2_HEADER_LEN,
};
use dinkyftp_net::ratelimit::RateLimitDecision;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::ServerSessionMemoryCache;
use rustls::HandshakeKind;
use tokio::io::{
    AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt,
    BufReader as AsyncBufReader, ReadBuf,
};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;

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

use crate::protocol::{
    format_epsv_reply, format_mlsx_entry, format_pasv_reply, parse_command_line, FtpReply,
    MAX_CONTROL_LINE_LEN,
};
use crate::session::{DataProtection, DataTransferOp, FtpControlSession, SessionAction};

/// Load a `rustls::ServerConfig` from PEM certificate chain + private key files.
///
/// # Errors
/// Returns an `io::Error` if the PEM files cannot be read or contain invalid TLS material.
pub fn load_tls_acceptor(cert_path: &Path, key_path: &Path) -> io::Result<TlsAcceptor> {
    let cert_file = File::open(cert_path)?;
    let mut cert_reader = BufReader::new(cert_file);
    let certs: Vec<CertificateDer<'static>> =
        rustls_pemfile::certs(&mut cert_reader).collect::<Result<_, _>>()?;
    if certs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "no certificates found in TLS cert file",
        ));
    }

    let key_file = File::open(key_path)?;
    let mut key_reader = BufReader::new(key_file);
    let key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut key_reader)?
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "no private key found"))?;

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut server_cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(io::Error::other)?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(io::Error::other)?;
    // Explicitly enable both stateful session storage (TLS 1.2/1.3) and stateless session tickets
    // so FTPS data channels can resume the control channel's TLS session reliably.
    server_cfg.session_storage = ServerSessionMemoryCache::new(1024);
    server_cfg.ticketer = rustls::crypto::aws_lc_rs::Ticketer::new().map_err(io::Error::other)?;
    server_cfg.send_tls13_tickets = 4;
    Ok(TlsAcceptor::from(Arc::new(server_cfg)))
}

/// RAII guard that tracks live FTPS connections in a shared `AtomicUsize`.
struct ActiveConnGuard(Arc<AtomicUsize>);

impl ActiveConnGuard {
    fn acquire(counter: Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::Relaxed);
        Self(counter)
    }
}

impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Async FTPS server accepting Explicit (`AUTH TLS`) or Implicit TLS connections.
#[derive(Clone)]
pub struct DinkyFTPDFtpsServer {
    config: Arc<ServerConfig>,
    users: Arc<UserDirectory>,
    defender: Arc<Defender>,
    tls: Option<TlsAcceptor>,
    implicit_tls: bool,
    trusted_proxies: Arc<CidrSet>,
    active_connections: Arc<AtomicUsize>,
}

impl DinkyFTPDFtpsServer {
    #[must_use]
    pub fn new(
        config: Arc<ServerConfig>,
        users: Arc<UserDirectory>,
        defender: Arc<Defender>,
        tls: Option<TlsAcceptor>,
        implicit_tls: bool,
    ) -> Self {
        // Fail closed to empty CIDR set on invalid entries; daemon startup validates strictly.
        let trusted_proxies =
            Arc::new(CidrSet::from_entries(&config.trusted_proxy_cidrs).unwrap_or_default());
        Self {
            config,
            users,
            defender,
            tls,
            implicit_tls,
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

    /// Share an external active-connection counter with the admin API `/metrics` and SFTP server.
    #[must_use]
    pub fn with_active_connections(mut self, counter: Arc<AtomicUsize>) -> Self {
        self.active_connections = counter;
        self
    }

    /// Run the accept loop on an already-bound `TcpListener`.
    ///
    /// # Errors
    /// Returns an `io::Error` if accepting connections fails fatally.
    pub async fn run_on_socket(self, listener: TcpListener) -> io::Result<()> {
        loop {
            let (stream, peer) = listener.accept().await?;
            let server = self.clone();
            tokio::spawn(async move {
                let _guard = ActiveConnGuard::acquire(Arc::clone(&server.active_connections));
                let _ = server.handle_connection(stream, peer.ip()).await;
            });
        }
    }

    async fn handle_connection(self, stream: TcpStream, raw_peer_ip: IpAddr) -> io::Result<()> {
        let local_ip = stream
            .local_addr()
            .map(|a| a.ip())
            .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));

        // Only parse PROXY headers from explicitly configured trusted proxies.
        if self.trusted_proxies.contains(raw_peer_ip) {
            let (prefixed, peer_ip, proxied) =
                read_proxy_header_from_stream(stream, raw_peer_ip, PROXY_HEADER_TIMEOUT).await?;
            if self.defender.is_banned(peer_ip) {
                return Ok(());
            }
            return self
                .serve_control_stream(prefixed, peer_ip, proxied, local_ip)
                .await;
        }

        if self.defender.is_banned(raw_peer_ip) {
            return Ok(());
        }
        self.serve_control_stream(stream, raw_peer_ip, false, local_ip)
            .await
    }

    async fn serve_control_stream<S>(
        self,
        stream: S,
        peer_ip: IpAddr,
        proxied: bool,
        local_ip: IpAddr,
    ) -> io::Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        if self.implicit_tls {
            let Some(ref acceptor) = self.tls else {
                return Ok(());
            };
            let mut tls_stream = acceptor.accept(stream).await?;
            write_reply(&mut tls_stream, &FtpReply::single(220, "dinkyftpd ready.")).await?;
            let session =
                FtpControlSession::new(self.config, self.users, self.defender, peer_ip, true)
                    .with_proxied(proxied);
            run_control_loop(tls_stream, session, self.tls, self.trusted_proxies, local_ip).await
        } else {
            let session =
                FtpControlSession::new(self.config, self.users, self.defender, peer_ip, false)
                    .with_proxied(proxied);
            run_plain_or_upgrade_loop(stream, session, self.tls, self.trusted_proxies, local_ip)
                .await
        }
    }
}

async fn run_plain_or_upgrade_loop<S>(
    mut stream: S,
    mut session: FtpControlSession,
    tls: Option<TlsAcceptor>,
    trusted_proxies: Arc<CidrSet>,
    local_ip: IpAddr,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    write_reply(&mut stream, &FtpReply::single(220, "dinkyftpd ready.")).await?;
    let mut reader = AsyncBufReader::new(stream);
    let mut pending_pasv: Option<TcpListener> = None;

    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).await?;
        if n == 0 {
            return Ok(());
        }
        if line.len() > MAX_CONTROL_LINE_LEN {
            write_reply(reader.get_mut(), &FtpReply::single(500, "Line too long.")).await?;
            return Ok(());
        }

        let action = match parse_command_line(&line) {
            Ok(cmd) => session.handle_command(cmd),
            Err(_) => SessionAction::Reply(FtpReply::single(500, "Syntax error.")),
        };

        match action {
            SessionAction::Reply(reply) => write_reply(reader.get_mut(), &reply).await?,
            SessionAction::Close(reply) => {
                write_reply(reader.get_mut(), &reply).await?;
                return Ok(());
            }
            SessionAction::UpgradeTls(reply) => {
                let Some(ref acceptor) = tls else {
                    write_reply(
                        reader.get_mut(),
                        &FtpReply::single(431, "TLS not configured."),
                    )
                    .await?;
                    continue;
                };
                write_reply(reader.get_mut(), &reply).await?;
                let inner = reader.into_inner();
                let tls_stream = acceptor.accept(inner).await?;
                session.mark_tls_active();
                return run_control_loop(tls_stream, session, tls, trusted_proxies, local_ip).await;
            }
            SessionAction::OpenPassive { extended } => {
                let (listener, port) =
                    bind_passive_listener(local_ip, session.config().ftps.passive_port_range)?;
                pending_pasv = Some(listener);
                let reply = if extended {
                    format_epsv_reply(port)
                } else {
                    match local_ip {
                        IpAddr::V4(v4) => format_pasv_reply(v4, port),
                        IpAddr::V6(_) => format_epsv_reply(port),
                    }
                };
                write_reply(reader.get_mut(), &reply).await?;
            }
            SessionAction::DataTransfer(op) => {
                execute_data_transfer(
                    reader.get_mut(),
                    &mut session,
                    &mut pending_pasv,
                    &tls,
                    &trusted_proxies,
                    op,
                )
                .await?;
            }
        }
    }
}

async fn run_control_loop<S>(
    mut stream: S,
    mut session: FtpControlSession,
    tls: Option<TlsAcceptor>,
    trusted_proxies: Arc<CidrSet>,
    local_ip: IpAddr,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut reader = AsyncBufReader::new(&mut stream);
    let mut pending_pasv: Option<TcpListener> = None;

    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).await?;
        if n == 0 {
            return Ok(());
        }
        if line.len() > MAX_CONTROL_LINE_LEN {
            write_reply(reader.get_mut(), &FtpReply::single(500, "Line too long.")).await?;
            return Ok(());
        }

        let action = match parse_command_line(&line) {
            Ok(cmd) => session.handle_command(cmd),
            Err(_) => SessionAction::Reply(FtpReply::single(500, "Syntax error.")),
        };

        match action {
            SessionAction::Reply(reply) => write_reply(reader.get_mut(), &reply).await?,
            SessionAction::Close(reply) => {
                write_reply(reader.get_mut(), &reply).await?;
                return Ok(());
            }
            SessionAction::UpgradeTls(_) => {
                write_reply(
                    reader.get_mut(),
                    &FtpReply::single(503, "TLS already active."),
                )
                .await?;
            }
            SessionAction::OpenPassive { extended } => {
                let (listener, port) =
                    bind_passive_listener(local_ip, session.config().ftps.passive_port_range)?;
                pending_pasv = Some(listener);
                let reply = if extended {
                    format_epsv_reply(port)
                } else {
                    match local_ip {
                        IpAddr::V4(v4) => format_pasv_reply(v4, port),
                        IpAddr::V6(_) => format_epsv_reply(port),
                    }
                };
                write_reply(reader.get_mut(), &reply).await?;
            }
            SessionAction::DataTransfer(op) => {
                execute_data_transfer(
                    reader.get_mut(),
                    &mut session,
                    &mut pending_pasv,
                    &tls,
                    &trusted_proxies,
                    op,
                )
                .await?;
            }
        }
    }
}

/// Bind a passive-mode TCP listener within `range = (min, max)`.
/// Allows ephemeral port `0` only when `min == 0 && max == 0`; otherwise scans linearly with
/// wraparound from a pseudo-random start offset to spread allocations across the range.
///
/// # Errors
/// Returns an `io::Error` if `min > max`, binding port `0` fails, or every port in the range
/// is already in use or cannot be bound.
pub fn bind_passive_listener(local_ip: IpAddr, range: (u16, u16)) -> io::Result<(TcpListener, u16)> {
    static PASV_NONCE: AtomicU64 = AtomicU64::new(0);

    let (min, max) = range;
    if min == 0 && max == 0 {
        let std_listener = dinkyftp_net::tune::bind_tuned_listener(
            std::net::SocketAddr::new(local_ip, 0),
            4 * 1024 * 1024,
            128,
        )?;
        std_listener.set_nonblocking(true)?;
        let listener = TcpListener::from_std(std_listener)?;
        let port = listener.local_addr()?.port();
        return Ok((listener, port));
    }

    if min > max {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid passive_port_range ({min}, {max}): min > max"),
        ));
    }

    let span = u32::from(max) - u32::from(min) + 1;
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos() as u64)
        .unwrap_or(0);
    let nonce = PASV_NONCE.fetch_add(1, Ordering::Relaxed);
    let start = (nanos.wrapping_add(nonce.wrapping_mul(2_654_435_761)) % u64::from(span)) as u32;

    for offset in 0..span {
        let port = (u32::from(min) + (start + offset) % span) as u16;
        if let Ok(std_listener) = dinkyftp_net::tune::bind_tuned_listener(
            std::net::SocketAddr::new(local_ip, port),
            4 * 1024 * 1024,
            128,
        ) {
            std_listener.set_nonblocking(true)?;
            let listener = TcpListener::from_std(std_listener)?;
            let bound_port = listener.local_addr()?.port();
            return Ok((listener, bound_port));
        }
    }

    Err(io::Error::new(
        io::ErrorKind::AddrInUse,
        format!("all ports in passive_port_range {min}..={max} are in use"),
    ))
}

async fn execute_data_transfer<W: AsyncWrite + Unpin>(
    ctrl: &mut W,
    session: &mut FtpControlSession,
    pending_pasv: &mut Option<TcpListener>,
    tls: &Option<TlsAcceptor>,
    trusted_proxies: &Arc<CidrSet>,
    op: DataTransferOp,
) -> io::Result<()> {
    let Some(listener) = pending_pasv.take() else {
        return write_reply(ctrl, &FtpReply::single(425, "Use PASV or EPSV first.")).await;
    };

    write_reply(ctrl, &FtpReply::single(150, "Opening data connection.")).await?;

    let accept_res = tokio::time::timeout(Duration::from_secs(15), listener.accept()).await;
    let (data_tcp, data_peer) = match accept_res {
        Ok(Ok(pair)) => pair,
        _ => return write_reply(ctrl, &FtpReply::single(425, "Data connection timed out.")).await,
    };

    let (mut data_stream, effective_data_ip) = if trusted_proxies.contains(data_peer.ip()) {
        match read_proxy_header_from_stream(data_tcp, data_peer.ip(), PROXY_HEADER_TIMEOUT).await {
            Ok((stream, ip, _proxied)) => (stream, ip),
            Err(_) => {
                return write_reply(
                    ctrl,
                    &FtpReply::single(425, "Invalid PROXY header on data connection."),
                )
                .await;
            }
        }
    } else {
        (PrefixedStream::new(data_tcp, Vec::new()), data_peer.ip())
    };

    // Security invariant: data peer IP MUST match control peer IP (blocks PASV hijacking).
    if normalize_ip(effective_data_ip) != normalize_ip(session.peer_ip()) {
        return write_reply(
            ctrl,
            &FtpReply::single(425, "Data connection peer mismatch."),
        )
        .await;
    }

    let result = if session.data_protection() == DataProtection::Private {
        let Some(ref acceptor) = tls else {
            return write_reply(
                ctrl,
                &FtpReply::single(425, "TLS unavailable for data channel."),
            )
            .await;
        };
        match acceptor.accept(data_stream).await {
            Ok(mut tls_data) => {
                if session.config().ftps.require_tls_session_resumption
                    && tls_data.get_ref().1.handshake_kind() != Some(HandshakeKind::Resumed)
                {
                    return write_reply(
                        ctrl,
                        &FtpReply::single(
                            425,
                            "TLS session resumption required on data channel.",
                        ),
                    )
                    .await;
                }
                run_data_op(&mut tls_data, session, op).await
            }
            Err(_) => Err(io::Error::other("TLS handshake failed on data channel")),
        }
    } else {
        run_data_op(&mut data_stream, session, op).await
    };

    match result {
        Ok(()) => write_reply(ctrl, &FtpReply::single(226, "Transfer complete.")).await,
        Err(e) => write_reply(ctrl, &FtpReply::single(550, e.to_string())).await,
    }
}

async fn run_data_op<S: AsyncRead + AsyncWrite + Unpin>(
    data: &mut S,
    session: &mut FtpControlSession,
    op: DataTransferOp,
) -> io::Result<()> {
    match op {
        DataTransferOp::List {
            virtual_path,
            mlsd,
            names_only,
        } => {
            let vfs = session
                .vfs()
                .ok_or_else(|| io::Error::other("not logged in"))?;
            let phys = vfs
                .resolve_existing(&virtual_path, Permissions::LIST)
                .map_err(|_| {
                    io::Error::new(io::ErrorKind::PermissionDenied, "permission denied")
                })?;
            let mut entries: BTreeMap<String, fs::Metadata> = BTreeMap::new();
            for item in fs::read_dir(&phys)?.flatten() {
                let name = item.file_name().to_string_lossy().into_owned();
                if name.starts_with(".dinkyftpd-stage.") {
                    continue;
                }
                if let Ok(meta) = item.metadata() {
                    entries.insert(name, meta);
                }
            }
            for (mount_name, mount_root) in vfs.virtual_mount_children(&virtual_path) {
                if let Ok(meta) = fs::metadata(&mount_root) {
                    entries.insert(mount_name, meta);
                }
            }
            for (name, meta) in entries {
                let line = if mlsd {
                    format!("{}\r\n", format_mlsx_entry(&name, &meta))
                } else if names_only {
                    format!("{name}\r\n")
                } else {
                    let kind = if meta.is_dir() { 'd' } else { '-' };
                    format!(
                        "{kind}rwxr-xr-x 1 dinkyftpd dinkyftpd {:>10} Jan  1 00:00 {name}\r\n",
                        meta.len()
                    )
                };
                data.write_all(line.as_bytes()).await?;
            }
            data.shutdown().await?;
            Ok(())
        }
        DataTransferOp::Retr {
            virtual_path,
            offset,
        } => {
            let vfs = session
                .vfs()
                .ok_or_else(|| io::Error::other("not logged in"))?;
            let phys = vfs
                .resolve_existing(&virtual_path, Permissions::READ)
                .map_err(|_| {
                    io::Error::new(io::ErrorKind::PermissionDenied, "permission denied")
                })?;
            let mut file = File::open(phys)?;
            if offset > 0 {
                file.seek(SeekFrom::Start(offset))?;
            }
            // Heap-allocate the 64 KiB streaming buffer so it never bloats the async future frame
            // (production Tokio workers use 512 KiB thread stacks).
            let mut buf = vec![0u8; 64 * 1024];
            let username = session.authed_username().unwrap_or("").to_owned();
            loop {
                let n = file.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                throttle_bytes(session.download_limiter(), &username, n).await;
                data.write_all(&buf[..n]).await?;
            }
            data.shutdown().await?;
            Ok(())
        }
        DataTransferOp::Stor { virtual_path } => {
            // Stream in fixed 64 KiB chunks into a hidden sibling temp file -> fsync -> atomic
            // rename so multi-GB FTPS uploads use constant ~64 KiB RAM (never buffered in memory).
            let (final_path, eff_perms) = {
                let vfs = session
                    .vfs()
                    .ok_or_else(|| io::Error::other("not logged in"))?;
                vfs.resolve_target(&virtual_path, Permissions::WRITE)
                    .map_err(|_| io::Error::new(io::ErrorKind::PermissionDenied, "upload denied"))?
            };
            let existed = final_path.exists();
            if existed && !eff_perms.contains(Permissions::OVERWRITE) {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "overwrite denied",
                ));
            }
            let parent = final_path
                .parent()
                .ok_or_else(|| io::Error::other("invalid target parent"))?;
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let temp_path = parent.join(format!(".dinkyftpd-stage.ftp.{}.{nanos}", std::process::id()));
            let file = OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&temp_path)?;
            let mut writer = BufWriter::with_capacity(128 * 1024, file);
            // Heap-allocate the 64 KiB streaming buffer so it never bloats the async future frame
            // (production Tokio workers use 512 KiB thread stacks).
            let mut buf = vec![0u8; 64 * 1024];
            let mut total_bytes = 0u64;
            let username = session.authed_username().unwrap_or("").to_owned();

            let stream_res: io::Result<()> = async {
                loop {
                    let n = data.read(&mut buf).await?;
                    if n == 0 {
                        break;
                    }
                    throttle_bytes(session.upload_limiter(), &username, n).await;
                    total_bytes = total_bytes.saturating_add(n as u64);
                    if let Some(vfs) = session.vfs() {
                        vfs.quota
                            .check_add(total_bytes, u64::from(!existed))
                            .map_err(|_| io::Error::other("quota exceeded"))?;
                    }
                    writer.write_all(&buf[..n])?;
                }
                writer.flush()?;
                writer.get_ref().sync_all()?;
                Ok(())
            }
            .await;

            if let Err(e) = stream_res {
                let _ = fs::remove_file(&temp_path);
                return Err(e);
            }
            if let Err(e) = fs::rename(&temp_path, &final_path) {
                let _ = fs::remove_file(&temp_path);
                return Err(e);
            }
            if let Some(vfs) = session.vfs_mut() {
                vfs.quota.record_add(total_bytes, u64::from(!existed));
            }
            Ok(())
        }
    }
}

async fn throttle_bytes(limiter: Option<&BandwidthLimiter>, username: &str, bytes: usize) {
    let Some(limiter) = limiter else {
        return;
    };
    let n = u32::try_from(bytes).unwrap_or(u32::MAX);
    while let RateLimitDecision::Limited { retry_after } = limiter.check_chunk(username, n) {
        if retry_after.is_zero() {
            tokio::task::yield_now().await;
        } else {
            tokio::time::sleep(retry_after).await;
        }
    }
}

async fn write_reply<W: AsyncWrite + Unpin>(w: &mut W, reply: &FtpReply) -> io::Result<()> {
    w.write_all(reply.to_wire().as_bytes()).await?;
    w.flush().await
}
