//! Clean pipelined SFTP v3 client built on `russh::client` and `dinkyftp_sftp::wire` constants.
//! Supports Ed25519 pubkey auth, metadata ops (`stat`, `readdir`, 4 KiB atomic `put`), and
//! 64-deep × 255 KiB pipelined sequential upload/download with byte-exact integrity checks.

use std::borrow::Cow;
use std::collections::VecDeque;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use dinkyftp_sftp::wire::{
    write_bytes, write_string, write_u32, write_u64, PacketReader, MAX_IO_LEN, MAX_PACKET_LEN,
    SFTP_PROTOCOL_VERSION, SSH_FXF_CREAT, SSH_FXF_READ, SSH_FXF_TRUNC, SSH_FXF_WRITE,
    SSH_FXP_ATTRS, SSH_FXP_CLOSE, SSH_FXP_DATA, SSH_FXP_HANDLE, SSH_FXP_INIT, SSH_FXP_NAME,
    SSH_FXP_OPEN, SSH_FXP_OPENDIR, SSH_FXP_READ, SSH_FXP_READDIR, SSH_FXP_STAT, SSH_FXP_STATUS,
    SSH_FXP_VERSION, SSH_FXP_WRITE,
};
use russh::keys::{PrivateKey, PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh::{cipher, kex, Preferred};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Number of simultaneous in-flight SFTP READ/WRITE frames for streaming throughput.
pub const PIPELINE_DEPTH: usize = 64;
/// Chunk size matching `dinkyftp-sftp`'s advertised `limits@openssh.com` `max_read_len`/`max_write_len`.
pub const STREAM_CHUNK_LEN: usize = MAX_IO_LEN as usize;

struct AcceptAllHostKeys;

impl russh::client::Handler for AcceptAllHostKeys {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        _server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

fn build_client_config() -> Arc<russh::client::Config> {
    let mut cfg = russh::client::Config::default();
    cfg.preferred = Preferred {
        kex: Cow::Borrowed(&[
            kex::MLKEM768X25519_SHA256,
            kex::SNTRUP761X25519_SHA512_OPENSSH,
            kex::CURVE25519,
        ]),
        cipher: Cow::Borrowed(&[
            cipher::AES_256_GCM,
            cipher::AES_128_GCM,
            cipher::CHACHA20_POLY1305,
        ]),
        ..Preferred::default()
    };
    cfg.window_size = 4 * 1024 * 1024;
    cfg.maximum_packet_size = 32_768;
    cfg.nodelay = true;
    cfg.inactivity_timeout = Some(Duration::from_secs(300));
    Arc::new(cfg)
}

/// Authenticated SFTP v3 client session over an active `russh` SSH2 channel.
pub struct SftpClient {
    _ssh: russh::client::Handle<AcceptAllHostKeys>,
    stream: russh::ChannelStream<russh::client::Msg>,
    next_id: u32,
    read_buf: Vec<u8>,
}

impl SftpClient {
    /// Connect to `addr`, authenticate with an Ed25519 key, open the `sftp` subsystem, and
    /// complete `SSH_FXP_INIT` / `SSH_FXP_VERSION`.
    pub async fn connect_pubkey(
        addr: SocketAddr,
        user: &str,
        key: Arc<PrivateKey>,
    ) -> io::Result<Self> {
        let mut ssh = russh::client::connect(build_client_config(), addr, AcceptAllHostKeys)
            .await
            .map_err(|e| io::Error::other(format!("ssh connect failed: {e}")))?;
        let auth = ssh
            .authenticate_publickey(user, PrivateKeyWithHashAlg::new(key, None))
            .await
            .map_err(|e| io::Error::other(format!("ssh pubkey auth failed: {e}")))?;
        if !auth.success() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "ssh pubkey auth rejected",
            ));
        }

        let channel = ssh
            .channel_open_session()
            .await
            .map_err(|e| io::Error::other(format!("open session failed: {e}")))?;
        channel
            .request_subsystem(true, "sftp")
            .await
            .map_err(|e| io::Error::other(format!("subsystem sftp failed: {e}")))?;

        let mut client = Self {
            _ssh: ssh,
            stream: channel.into_stream(),
            next_id: 1,
            read_buf: Vec::with_capacity(STREAM_CHUNK_LEN + 64),
        };
        client.handshake().await?;
        Ok(client)
    }

    /// Perform a single failed password auth attempt (used by live Defender flood tests).
    pub async fn try_bad_password_auth(
        addr: SocketAddr,
        user: &str,
        password: &str,
    ) -> io::Result<bool> {
        let mut ssh = russh::client::connect(build_client_config(), addr, AcceptAllHostKeys)
            .await
            .map_err(|e| io::Error::other(format!("ssh connect failed: {e}")))?;
        let auth = ssh
            .authenticate_password(user, password)
            .await
            .map_err(|e| io::Error::other(format!("ssh password auth error: {e}")))?;
        Ok(auth.success())
    }

    fn alloc_id(&mut self) -> u32 {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(1);
        id
    }

    async fn handshake(&mut self) -> io::Result<()> {
        let mut body = Vec::with_capacity(5);
        body.push(SSH_FXP_INIT);
        write_u32(&mut body, SFTP_PROTOCOL_VERSION);
        write_frame(&mut self.stream, &body).await?;
        self.stream.flush().await?;

        let resp = read_frame(&mut self.stream, &mut self.read_buf).await?;
        if resp.first().copied() != Some(SSH_FXP_VERSION) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "expected SSH_FXP_VERSION",
            ));
        }
        Ok(())
    }

    /// Issue `SSH_FXP_STAT` and verify `SSH_FXP_ATTRS`.
    pub async fn stat(&mut self, path: &str) -> io::Result<u64> {
        let id = self.alloc_id();
        let mut body = Vec::with_capacity(path.len() + 16);
        body.push(SSH_FXP_STAT);
        write_u32(&mut body, id);
        write_string(&mut body, path);
        write_frame(&mut self.stream, &body).await?;
        self.stream.flush().await?;

        let resp = read_frame(&mut self.stream, &mut self.read_buf).await?;
        match resp.first().copied() {
            Some(SSH_FXP_ATTRS) => {
                let mut r = PacketReader::new(&resp[1..]);
                let _rid = r.read_u32().map_err(wire_err)?;
                let attrs = r.read_attrs().map_err(wire_err)?;
                Ok(attrs.size.unwrap_or(0))
            }
            Some(SSH_FXP_STATUS) => Err(status_err(&resp[1..])),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected stat reply",
            )),
        }
    }

    /// Perform `OPENDIR` -> drain `READDIR` until EOF -> `CLOSE`.
    pub async fn readdir_count(&mut self, path: &str) -> io::Result<usize> {
        let id = self.alloc_id();
        let mut body = Vec::with_capacity(path.len() + 16);
        body.push(SSH_FXP_OPENDIR);
        write_u32(&mut body, id);
        write_string(&mut body, path);
        write_frame(&mut self.stream, &body).await?;
        self.stream.flush().await?;

        let handle = self.expect_handle().await?;
        let mut total = 0usize;
        loop {
            let rid = self.alloc_id();
            body.clear();
            body.push(SSH_FXP_READDIR);
            write_u32(&mut body, rid);
            write_bytes(&mut body, &handle);
            write_frame(&mut self.stream, &body).await?;
            self.stream.flush().await?;

            let resp = read_frame(&mut self.stream, &mut self.read_buf).await?;
            match resp.first().copied() {
                Some(SSH_FXP_NAME) => {
                    let mut r = PacketReader::new(&resp[1..]);
                    let _ = r.read_u32().map_err(wire_err)?;
                    let count = r.read_u32().map_err(wire_err)? as usize;
                    total += count;
                }
                Some(SSH_FXP_STATUS) => {
                    let code = status_code(&resp[1..]);
                    if code == 1 {
                        break;
                    }
                    return Err(status_err(&resp[1..]));
                }
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "unexpected readdir reply",
                    ));
                }
            }
        }
        self.close(&handle).await?;
        Ok(total)
    }

    /// Write a small file in one atomic `OPEN` + `WRITE` + `CLOSE` cycle.
    pub async fn put_bytes(&mut self, path: &str, data: &[u8]) -> io::Result<()> {
        let handle = self
            .open(path, SSH_FXF_WRITE | SSH_FXF_CREAT | SSH_FXF_TRUNC)
            .await?;
        let wid = self.alloc_id();
        let mut body = Vec::with_capacity(data.len() + 32);
        body.push(SSH_FXP_WRITE);
        write_u32(&mut body, wid);
        write_bytes(&mut body, &handle);
        write_u64(&mut body, 0);
        write_bytes(&mut body, data);
        write_frame(&mut self.stream, &body).await?;
        self.stream.flush().await?;
        self.expect_ok().await?;
        self.close(&handle).await
    }

    /// Upload `total_bytes` of deterministic payload using a `PIPELINE_DEPTH`-deep pipelined
    /// `SSH_FXP_WRITE` loop (`255 KiB` chunks). Splits the SSH stream into reader/writer halves
    /// so writes never stall waiting on ACKs.
    pub async fn upload_pipelined_deterministic(
        &mut self,
        path: &str,
        total_bytes: u64,
    ) -> io::Result<u64> {
        let handle = self
            .open(path, SSH_FXF_WRITE | SSH_FXF_CREAT | SSH_FXF_TRUNC)
            .await?;
        let mut next_id = self.next_id;
        let (mut rd, mut wr) = tokio::io::split(&mut self.stream);
        let handle_rd = handle.clone();

        let writer_fut = async move {
            let mut offset = 0u64;
            let mut frame = Vec::with_capacity(STREAM_CHUNK_LEN + 64);
            let mut chunk = vec![0u8; STREAM_CHUNK_LEN];
            while offset < total_bytes {
                let len = (total_bytes - offset).min(STREAM_CHUNK_LEN as u64) as usize;
                fill_deterministic_chunk(&mut chunk[..len], offset);
                let id = next_id;
                next_id = next_id.wrapping_add(1).max(1);

                frame.clear();
                frame.extend_from_slice(&[0u8; 4]);
                frame.push(SSH_FXP_WRITE);
                write_u32(&mut frame, id);
                write_bytes(&mut frame, &handle);
                write_u64(&mut frame, offset);
                write_bytes(&mut frame, &chunk[..len]);
                let body_len = (frame.len() - 4) as u32;
                frame[..4].copy_from_slice(&body_len.to_be_bytes());

                wr.write_all(&frame).await?;
                offset += len as u64;
            }
            wr.flush().await?;
            Ok::<u32, io::Error>(next_id)
        };

        let expected_acks = total_bytes.div_ceil(STREAM_CHUNK_LEN as u64);
        let mut in_buf = Vec::with_capacity(256);
        let reader_fut = async move {
            let mut acked = 0u64;
            while acked < expected_acks {
                let resp = read_frame(&mut rd, &mut in_buf).await?;
                if resp.first().copied() != Some(SSH_FXP_STATUS) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "expected SSH_FXP_STATUS during pipelined upload",
                    ));
                }
                let code = status_code(&resp[1..]);
                if code != 0 {
                    return Err(status_err(&resp[1..]));
                }
                acked += 1;
            }
            Ok::<u64, io::Error>(acked)
        };

        // Run writer and reader concurrently over split halves; throttle via natural SSH window.
        let (final_id, _acked) = tokio::time::timeout(
            Duration::from_secs(120),
            async { tokio::try_join!(writer_fut, reader_fut) },
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SFTP pipelined upload timed out"))??;
        self.next_id = final_id;
        self.close(&handle_rd).await?;
        Ok(total_bytes)
    }

    /// Download `expected_bytes` using a `PIPELINE_DEPTH`-deep pipelined `SSH_FXP_READ` loop
    /// and verify every byte matches the deterministic offset pattern.
    pub async fn download_pipelined_verify(
        &mut self,
        path: &str,
        expected_bytes: u64,
    ) -> io::Result<u64> {
        let handle = self.open(path, SSH_FXF_READ).await?;
        let mut next_id = self.next_id;
        // True PIPELINE_DEPTH in-flight cap: prevents writer_fut from flooding thousands of
        // READ requests into the SSH channel before responses drain.
        let (tx_req, mut rx_req) = tokio::sync::mpsc::channel::<(u32, u64, usize)>(PIPELINE_DEPTH);
        let inflight = Arc::new(tokio::sync::Semaphore::new(PIPELINE_DEPTH));
        let inflight_w = Arc::clone(&inflight);
        let inflight_r = Arc::clone(&inflight);
        let sent_dbg = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let rx_dbg = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let sent_dbg_w = Arc::clone(&sent_dbg);
        let rx_dbg_r = Arc::clone(&rx_dbg);
        let handle_close = handle.clone();
        let (mut rd, mut wr) = tokio::io::split(&mut self.stream);

        let writer_fut = async move {
            let mut offset = 0u64;
            let mut frame = Vec::with_capacity(64);
            while offset < expected_bytes {
                let Ok(permit) = inflight_w.acquire().await else {
                    break;
                };
                permit.forget();
                let len = (expected_bytes - offset).min(STREAM_CHUNK_LEN as u64) as usize;
                let id = next_id;
                next_id = next_id.wrapping_add(1).max(1);

                if tx_req.send((id, offset, len)).await.is_err() {
                    break;
                }
                frame.clear();
                frame.extend_from_slice(&[0u8; 4]);
                frame.push(SSH_FXP_READ);
                write_u32(&mut frame, id);
                write_bytes(&mut frame, &handle);
                write_u64(&mut frame, offset);
                write_u32(&mut frame, len as u32);
                let body_len = (frame.len() - 4) as u32;
                frame[..4].copy_from_slice(&body_len.to_be_bytes());
                wr.write_all(&frame).await?;
                offset += len as u64;
                sent_dbg_w.store(offset, std::sync::atomic::Ordering::Relaxed);
            }
            wr.flush().await?;
            drop(tx_req);
            Ok::<u32, io::Error>(next_id)
        };

        let mut in_buf = Vec::with_capacity(STREAM_CHUNK_LEN + 64);
        let mut verify_buf = vec![0u8; STREAM_CHUNK_LEN];
        let reader_fut = async move {
            let mut pending: VecDeque<(u32, u64, usize)> = VecDeque::with_capacity(PIPELINE_DEPTH);
            let mut received = 0u64;
            while received < expected_bytes {
                if pending.is_empty() {
                    if let Some(item) = rx_req.recv().await {
                        pending.push_back(item);
                    }
                }
                while pending.len() < PIPELINE_DEPTH {
                    match rx_req.try_recv() {
                        Ok(item) => pending.push_back(item),
                        Err(_) => break,
                    }
                }
                let (exp_id, offset, exp_len) = pending.pop_front().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::UnexpectedEof, "missing queued read request")
                })?;

                let resp = read_frame(&mut rd, &mut in_buf).await?;
                inflight_r.add_permits(1);
                match resp.first().copied() {
                    Some(SSH_FXP_DATA) => {
                        let mut r = PacketReader::new(&resp[1..]);
                        let rid = r.read_u32().map_err(wire_err)?;
                        if rid != exp_id {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("out-of-order SFTP read id {rid} != {exp_id}"),
                            ));
                        }
                        let data_len = r.read_u32().map_err(wire_err)? as usize;
                        let data = &r.remaining()[..data_len.min(r.remaining().len())];
                        if data.len() != exp_len {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("short SFTP read {} != {}", data.len(), exp_len),
                            ));
                        }
                        fill_deterministic_chunk(&mut verify_buf[..data.len()], offset);
                        if data != &verify_buf[..data.len()] {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("SFTP data integrity mismatch at offset {offset}"),
                            ));
                        }
                        received += data.len() as u64;
                        rx_dbg_r.store(received, std::sync::atomic::Ordering::Relaxed);
                    }
                    Some(SSH_FXP_STATUS) => return Err(status_err(&resp[1..])),
                    _ => {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "unexpected reply during pipelined download",
                        ));
                    }
                }
            }
            Ok::<u64, io::Error>(received)
        };

        let (final_id, total_rx) = tokio::time::timeout(
            Duration::from_secs(20),
            async { tokio::try_join!(writer_fut, reader_fut) },
        )
        .await
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                format!(
                    "SFTP pipelined download timed out (sent={}, rx={}, expected={})",
                    sent_dbg.load(std::sync::atomic::Ordering::Relaxed),
                    rx_dbg.load(std::sync::atomic::Ordering::Relaxed),
                    expected_bytes
                ),
            )
        })??;
        self.next_id = final_id;
        self.close(&handle_close).await?;
        Ok(total_rx)
    }

    async fn open(&mut self, path: &str, pflags: u32) -> io::Result<Vec<u8>> {
        let id = self.alloc_id();
        let mut body = Vec::with_capacity(path.len() + 24);
        body.push(SSH_FXP_OPEN);
        write_u32(&mut body, id);
        write_string(&mut body, path);
        write_u32(&mut body, pflags);
        write_u32(&mut body, 0); // empty ATTRS flags
        write_frame(&mut self.stream, &body).await?;
        self.stream.flush().await?;
        self.expect_handle().await
    }

    async fn close(&mut self, handle: &[u8]) -> io::Result<()> {
        let id = self.alloc_id();
        let mut body = Vec::with_capacity(handle.len() + 12);
        body.push(SSH_FXP_CLOSE);
        write_u32(&mut body, id);
        write_bytes(&mut body, handle);
        write_frame(&mut self.stream, &body).await?;
        self.stream.flush().await?;
        self.expect_ok().await
    }

    async fn expect_handle(&mut self) -> io::Result<Vec<u8>> {
        let resp = read_frame(&mut self.stream, &mut self.read_buf).await?;
        match resp.first().copied() {
            Some(SSH_FXP_HANDLE) => {
                let mut r = PacketReader::new(&resp[1..]);
                let _rid = r.read_u32().map_err(wire_err)?;
                r.read_bytes().map_err(wire_err)
            }
            Some(SSH_FXP_STATUS) => Err(status_err(&resp[1..])),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "expected SSH_FXP_HANDLE",
            )),
        }
    }

    async fn expect_ok(&mut self) -> io::Result<()> {
        let resp = read_frame(&mut self.stream, &mut self.read_buf).await?;
        if resp.first().copied() != Some(SSH_FXP_STATUS) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "expected SSH_FXP_STATUS",
            ));
        }
        let code = status_code(&resp[1..]);
        if code == 0 {
            Ok(())
        } else {
            Err(status_err(&resp[1..]))
        }
    }
}

/// Fill `buf` with a fast deterministic, chunk-boundary-invariant byte pattern keyed by
/// exact stream offset so 1 GiB transfers verify end-to-end across arbitrary TLS/SSH splits.
#[inline]
pub fn fill_deterministic_chunk(buf: &mut [u8], base_offset: u64) {
    let mut i = 0usize;
    let len = buf.len();
    // Handle leading unaligned bytes before the next 8-byte boundary.
    while i < len && !(base_offset + i as u64).is_multiple_of(8) {
        let pos = base_offset + i as u64;
        buf[i] = pattern_byte_at(pos);
        i += 1;
    }
    while i + 8 <= len {
        let pos = base_offset + i as u64;
        let word = pattern_word_at(pos);
        buf[i..i + 8].copy_from_slice(&word.to_le_bytes());
        i += 8;
    }
    while i < len {
        let pos = base_offset + i as u64;
        buf[i] = pattern_byte_at(pos);
        i += 1;
    }
}

#[inline]
fn pattern_word_at(aligned_pos: u64) -> u64 {
    let mut x = aligned_pos.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    x ^= x >> 30;
    x
}

#[inline]
fn pattern_byte_at(pos: u64) -> u8 {
    let word = pattern_word_at(pos & !7);
    word.to_le_bytes()[(pos & 7) as usize]
}

async fn write_frame<W: AsyncWrite + Unpin>(w: &mut W, body: &[u8]) -> io::Result<()> {
    let len = (body.len() as u32).to_be_bytes();
    w.write_all(&len).await?;
    w.write_all(body).await
}

async fn read_frame<'a, R: AsyncRead + Unpin>(
    r: &mut R,
    buf: &'a mut Vec<u8>,
) -> io::Result<&'a [u8]> {
    let mut len_buf = [0u8; 4];
    r.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_PACKET_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("SFTP response length {len} out of bounds"),
        ));
    }
    buf.resize(len, 0);
    r.read_exact(buf).await?;
    Ok(buf.as_slice())
}

fn status_code(payload: &[u8]) -> u32 {
    let mut r = PacketReader::new(payload);
    let _rid = r.read_u32().ok();
    r.read_u32().unwrap_or(4)
}

fn status_err(payload: &[u8]) -> io::Error {
    let mut r = PacketReader::new(payload);
    let _rid = r.read_u32().ok();
    let code = r.read_u32().unwrap_or(4);
    let msg = r.read_string().unwrap_or_else(|_| "unknown".to_owned());
    io::Error::other(format!("SFTP status {code}: {msg}"))
}

fn wire_err(e: dinkyftp_sftp::wire::WireError) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e.to_string())
}

#[cfg(test)]
mod tests {
    use super::fill_deterministic_chunk;

    #[test]
    fn deterministic_pattern_is_chunk_boundary_invariant() {
        let mut full = vec![0u8; 4096];
        fill_deterministic_chunk(&mut full, 0);

        let mut split = vec![0u8; 4096];
        let mut off = 0usize;
        for step in [3, 13, 17, 1, 7, 129, 511, 4096] {
            if off >= split.len() {
                break;
            }
            let end = (off + step).min(split.len());
            fill_deterministic_chunk(&mut split[off..end], off as u64);
            off = end;
        }
        assert_eq!(full, split);
    }
}
