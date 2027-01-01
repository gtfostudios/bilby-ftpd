//! Real Explicit FTPS TLS 1.3 client over `tokio-rustls` verifying the server's ephemeral
//! self-signed certificate via `rustls::RootCertStore` (zero `dangerous()` bypass).

use std::fs::File;
use std::io::{self, BufReader};
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::Arc;

use rustls::pki_types::{CertificateDer, ServerName};
use rustls::RootCertStore;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader as AsyncBufReader};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

use crate::sftp_client::fill_deterministic_chunk;

const FTPS_CHUNK_LEN: usize = 64 * 1024;

/// Build a TLS 1.3-only `TlsConnector` trusting the ephemeral benchmark certificate.
pub fn build_ftps_connector(cert_path: &Path) -> io::Result<TlsConnector> {
    let cert_file = File::open(cert_path)?;
    let mut reader = BufReader::new(cert_file);
    let certs: Vec<CertificateDer<'static>> =
        rustls_pemfile::certs(&mut reader).collect::<Result<_, _>>()?;
    let mut roots = RootCertStore::empty();
    for cert in certs {
        roots.add(cert).map_err(io::Error::other)?;
    }

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(io::Error::other)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(TlsConnector::from(Arc::new(cfg)))
}

/// Authenticated Explicit FTPS TLS 1.3 control session.
pub struct FtpsClient {
    ctrl: AsyncBufReader<TlsStream<TcpStream>>,
    connector: TlsConnector,
    peer_ip: IpAddr,
    server_name: ServerName<'static>,
    tls_version: String,
}

impl FtpsClient {
    /// Connect, negotiate `AUTH TLS` (TLS 1.3), authenticate, and set `PBSZ 0` / `PROT P` / `TYPE I`.
    pub async fn connect_and_login(
        addr: SocketAddr,
        connector: TlsConnector,
        user: &str,
        pass: &str,
    ) -> io::Result<Self> {
        let tcp = TcpStream::connect(addr).await?;
        tcp.set_nodelay(true)?;
        let mut plain = AsyncBufReader::new(tcp);

        expect_code(&mut plain, 220).await?;
        send_cmd(&mut plain, "AUTH TLS").await?;
        expect_code(&mut plain, 234).await?;

        let server_name = ServerName::from(addr.ip()).to_owned();
        let tls_stream = connector
            .connect(server_name.clone(), plain.into_inner())
            .await?;
        let proto = tls_stream
            .get_ref()
            .1
            .protocol_version()
            .map(|v| format!("{v:?}"))
            .unwrap_or_else(|| "unknown".to_owned());

        let mut client = Self {
            ctrl: AsyncBufReader::new(tls_stream),
            connector,
            peer_ip: addr.ip(),
            server_name,
            tls_version: proto,
        };

        client.cmd_expect(&format!("USER {user}"), 331).await?;
        client.cmd_expect(&format!("PASS {pass}"), 230).await?;
        client.cmd_expect("PBSZ 0", 200).await?;
        client.cmd_expect("PROT P", 200).await?;
        client.cmd_expect("TYPE I", 200).await?;
        Ok(client)
    }

    #[must_use]
    pub fn tls_version(&self) -> &str {
        &self.tls_version
    }

    /// Perform a single Explicit FTPS TLS 1.3 bad login attempt (for Defender live flood tests).
    pub async fn try_bad_login(
        addr: SocketAddr,
        connector: TlsConnector,
        user: &str,
        pass: &str,
    ) -> io::Result<u16> {
        let tcp = TcpStream::connect(addr).await?;
        tcp.set_nodelay(true)?;
        let mut plain = AsyncBufReader::new(tcp);
        expect_code(&mut plain, 220).await?;
        send_cmd(&mut plain, "AUTH TLS").await?;
        expect_code(&mut plain, 234).await?;
        let server_name = ServerName::from(addr.ip()).to_owned();
        let mut tls = AsyncBufReader::new(connector.connect(server_name, plain.into_inner()).await?);
        send_cmd(&mut tls, &format!("USER {user}")).await?;
        let _ = read_reply_code(&mut tls).await?;
        send_cmd(&mut tls, &format!("PASS {pass}")).await?;
        let code = read_reply_code(&mut tls).await?;
        let _ = send_cmd(&mut tls, "QUIT").await;
        Ok(code)
    }

    /// Upload `total_bytes` of deterministic payload via `EPSV` + `STOR` over TLS 1.3 data channel.
    pub async fn upload_deterministic(&mut self, remote_name: &str, total_bytes: u64) -> io::Result<u64> {
        let data_port = self.open_epsv().await?;
        let data_addr = SocketAddr::new(self.peer_ip, data_port);
        send_cmd(&mut self.ctrl, &format!("STOR {remote_name}")).await?;

        let tcp = TcpStream::connect(data_addr).await?;
        tcp.set_nodelay(true)?;
        expect_code(&mut self.ctrl, 150).await?;

        let mut tls_data = self
            .connector
            .connect(self.server_name.clone(), tcp)
            .await?;

        let mut offset = 0u64;
        let mut chunk = vec![0u8; FTPS_CHUNK_LEN];
        while offset < total_bytes {
            let len = (total_bytes - offset).min(FTPS_CHUNK_LEN as u64) as usize;
            fill_deterministic_chunk(&mut chunk[..len], offset);
            tls_data.write_all(&chunk[..len]).await?;
            offset += len as u64;
        }
        tls_data.flush().await?;
        tls_data.shutdown().await?;
        // Drain server close_notify before dropping TCP so the kernel never sends RST
        // while the server's TLS read loop is still completing the final record.
        let mut drain = [0u8; 64];
        let _ = tokio::time::timeout(std::time::Duration::from_secs(30), async {
            loop {
                match tls_data.read(&mut drain).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => continue,
                }
            }
        })
        .await;
        drop(tls_data);

        expect_code(&mut self.ctrl, 226).await?;
        Ok(total_bytes)
    }

    /// Download `expected_bytes` via `EPSV` + `RETR` over TLS 1.3 and verify every byte.
    pub async fn download_verify(&mut self, remote_name: &str, expected_bytes: u64) -> io::Result<u64> {
        let data_port = self.open_epsv().await?;
        let data_addr = SocketAddr::new(self.peer_ip, data_port);
        send_cmd(&mut self.ctrl, &format!("RETR {remote_name}")).await?;

        let tcp = TcpStream::connect(data_addr).await?;
        tcp.set_nodelay(true)?;
        expect_code(&mut self.ctrl, 150).await?;

        let mut tls_data = self
            .connector
            .connect(self.server_name.clone(), tcp)
            .await?;

        let mut buf = vec![0u8; FTPS_CHUNK_LEN];
        let mut verify = vec![0u8; FTPS_CHUNK_LEN];
        let mut offset = 0u64;
        loop {
            let n = tls_data.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            fill_deterministic_chunk(&mut verify[..n], offset);
            if buf[..n] != verify[..n] {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("FTPS data integrity mismatch at offset {offset}"),
                ));
            }
            offset += n as u64;
        }
        if offset != expected_bytes {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!("FTPS short download {offset} != {expected_bytes}"),
            ));
        }
        expect_code(&mut self.ctrl, 226).await?;
        Ok(offset)
    }

    pub async fn quit(&mut self) -> io::Result<()> {
        let _ = send_cmd(&mut self.ctrl, "QUIT").await;
        let _ = read_reply_code(&mut self.ctrl).await;
        Ok(())
    }

    async fn open_epsv(&mut self) -> io::Result<u16> {
        send_cmd(&mut self.ctrl, "EPSV").await?;
        let (code, line) = read_reply(&mut self.ctrl).await?;
        if code != 229 {
            return Err(io::Error::other(format!("EPSV failed ({code}): {line}")));
        }
        // Parse RFC 2428 reply: `229 Entering Extended Passive Mode (|||PORT|).`
        let start = line
            .find("(|||")
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "malformed EPSV reply"))?
            + 4;
        let end = line[start..]
            .find("|)")
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "malformed EPSV port"))?
            + start;
        line[start..end]
            .parse::<u16>()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid EPSV port"))
    }

    async fn cmd_expect(&mut self, cmd: &str, expected: u16) -> io::Result<()> {
        send_cmd(&mut self.ctrl, cmd).await?;
        expect_code(&mut self.ctrl, expected).await
    }
}

async fn send_cmd<S: AsyncReadExt + AsyncWriteExt + Unpin>(
    stream: &mut AsyncBufReader<S>,
    cmd: &str,
) -> io::Result<()> {
    let inner = stream.get_mut();
    inner.write_all(cmd.as_bytes()).await?;
    inner.write_all(b"\r\n").await?;
    inner.flush().await
}

async fn expect_code<S: AsyncBufReadExt + Unpin>(stream: &mut S, expected: u16) -> io::Result<()> {
    let (code, line) = read_reply(stream).await?;
    if code != expected {
        return Err(io::Error::other(format!(
            "unexpected FTP reply {code} (expected {expected}): {line}"
        )));
    }
    Ok(())
}

async fn read_reply_code<S: AsyncBufReadExt + Unpin>(stream: &mut S) -> io::Result<u16> {
    Ok(read_reply(stream).await?.0)
}

async fn read_reply<S: AsyncBufReadExt + Unpin>(stream: &mut S) -> io::Result<(u16, String)> {
    let mut line = String::new();
    let n = stream.read_line(&mut line).await?;
    if n == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "control connection closed",
        ));
    }
    let code: u16 = line
        .get(..3)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, format!("bad FTP reply: {line}")))?;
    // Consume multi-line continuation if 4th char is '-'.
    if line.as_bytes().get(3) == Some(&b'-') {
        let prefix = format!("{code} ");
        loop {
            let mut next = String::new();
            if stream.read_line(&mut next).await? == 0 {
                break;
            }
            if next.starts_with(&prefix) {
                line = next;
                break;
            }
        }
    }
    Ok((code, line.trim_end().to_owned()))
}
