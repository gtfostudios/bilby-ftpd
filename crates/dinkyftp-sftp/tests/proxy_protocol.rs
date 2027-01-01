//! Live loopback integration tests for HAProxy PROXY Protocol v1 & v2 on `DinkyFTPDSftpServer`.

#![forbid(unsafe_code)]

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

use dinkyftp_core::config::{ServerConfig, UserConfig};
use dinkyftp_core::store::UserDirectory;
use dinkyftp_defender::{Defender, DefenderPolicy};
use dinkyftp_net::cidr::CidrSet;
use dinkyftp_net::proxy::PROXY_V2_SIGNATURE;
use dinkyftp_sftp::server::{DinkyFTPDSftpServer, SftpServerState};
use russh::client;
use russh::keys::PublicKeyOrCertificate;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

struct AcceptAllHostKey;

impl client::Handler for AcceptAllHostKey {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        _server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

fn build_v2_ipv4_proxy(src: [u8; 4], dst: [u8; 4], src_port: u16, dst_port: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + 12);
    out.extend_from_slice(PROXY_V2_SIGNATURE);
    out.push(0x21); // version 2, PROXY
    out.push(0x11); // AF_INET, STREAM
    out.extend_from_slice(&12u16.to_be_bytes());
    out.extend_from_slice(&src);
    out.extend_from_slice(&dst);
    out.extend_from_slice(&src_port.to_be_bytes());
    out.extend_from_slice(&dst_port.to_be_bytes());
    out
}

fn build_v2_local() -> Vec<u8> {
    let mut out = Vec::with_capacity(16);
    out.extend_from_slice(PROXY_V2_SIGNATURE);
    out.push(0x20); // version 2, LOCAL
    out.push(0x00); // UNSPEC
    out.extend_from_slice(&0u16.to_be_bytes());
    out
}

fn make_user(home: std::path::PathBuf, allowed_cidrs: Vec<String>) -> UserConfig {
    UserConfig {
        username: "alice".to_owned(),
        enabled: true,
        home_dir: home,
        // SHA-256 hex for "s3cret"
        password_hash: Some(
            "sha256$1ec1c26b50d5d3c58d9583181af8076655fe00756bf7285940ba3670f99fcba0".to_owned(),
        ),
        public_keys: vec![],
        permissions: vec!["*".to_owned()],
        allowed_cidrs,
        denied_cidrs: vec![],
        virtual_folders: vec![],
        acl_rules: vec![],
        quota: Default::default(),
    }
}

async fn spawn_sftp(
    user: UserConfig,
    trusted_proxies: Vec<String>,
    defender_exempt: Vec<String>,
) -> (std::net::SocketAddr, Arc<Defender>, tokio::task::JoinHandle<()>) {
    let mut cfg = ServerConfig {
        trusted_proxy_cidrs: trusted_proxies,
        ..Default::default()
    };
    cfg.sftp.max_auth_tries = 3;
    cfg.users.push(user);
    let cfg = Arc::new(cfg);
    let users = Arc::new(UserDirectory::from_users(cfg.users.clone()));
    let exempt = CidrSet::from_entries(&defender_exempt).unwrap();
    let defender = Arc::new(Defender::new(DefenderPolicy {
        ban_threshold: 2,
        exempt,
        ..Default::default()
    }));
    let state = SftpServerState::new(cfg, users, Arc::clone(&defender));
    let server = DinkyFTPDSftpServer::new(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let _ = server.run_on_socket(listener).await;
    });
    (addr, defender, task)
}

async fn ssh_password_auth_with_prefix(
    addr: std::net::SocketAddr,
    prefix: &[u8],
    user: &str,
    pass: &str,
) -> Result<bool, russh::Error> {
    let mut tcp = TcpStream::connect(addr).await?;
    if !prefix.is_empty() {
        tcp.write_all(prefix).await?;
        tcp.flush().await?;
    }
    let mut cfg = client::Config::default();
    cfg.inactivity_timeout = Some(Duration::from_secs(5));
    let client_cfg = Arc::new(cfg);
    let mut handle = client::connect_stream(client_cfg, tcp, AcceptAllHostKey).await?;
    let res = handle.authenticate_password(user, pass).await?;
    Ok(res.success())
}

#[tokio::test]
async fn sftp_trusted_proxy_v1_enforces_real_client_cidr_and_defender_ban() {
    let dir = tempfile::tempdir().unwrap();
    // Only 203.0.113.0/24 is allowed; 127.0.0.1 is NOT in allowed_cidrs.
    let user = make_user(dir.path().to_path_buf(), vec!["203.0.113.0/24".to_owned()]);
    let (addr, defender, task) = spawn_sftp(
        user,
        vec!["127.0.0.1/32".to_owned()],
        vec!["127.0.0.1/32".to_owned()],
    )
    .await;

    // 1. Valid client IP from allowed CIDR succeeds.
    let v1_ok = b"PROXY TCP4 203.0.113.10 127.0.0.1 40001 2222\r\n";
    let ok = ssh_password_auth_with_prefix(addr, v1_ok, "alice", "s3cret")
        .await
        .expect("SSH auth should complete");
    assert!(ok, "expected allowed_cidrs match for real client IP 203.0.113.10");

    // 2. Client IP outside allowed CIDR is rejected.
    let v1_denied = b"PROXY TCP4 198.51.100.5 127.0.0.1 40002 2222\r\n";
    let denied = ssh_password_auth_with_prefix(addr, v1_denied, "alice", "s3cret")
        .await
        .expect("SSH handshake should complete");
    assert!(!denied, "expected allowed_cidrs rejection for 198.51.100.5");

    // 3. Repeated bad passwords ban the REAL client IP (198.51.100.9), NOT 127.0.0.1.
    let v1_bad = b"PROXY TCP4 198.51.100.9 127.0.0.1 40003 2222\r\n";
    let real_bad_ip: IpAddr = "198.51.100.9".parse().unwrap();
    let _ = ssh_password_auth_with_prefix(addr, v1_bad, "alice", "wrong1").await;
    let _ = ssh_password_auth_with_prefix(addr, v1_bad, "alice", "wrong2").await;
    assert!(
        defender.is_banned(real_bad_ip),
        "expected Defender to ban real client IP {real_bad_ip}"
    );
    assert!(!defender.is_banned(IpAddr::V4(Ipv4Addr::LOCALHOST)));

    task.abort();
}

#[tokio::test]
async fn sftp_trusted_proxy_v2_and_local_fallback() {
    let dir = tempfile::tempdir().unwrap();
    // Allow 203.0.113.50/32 AND 127.0.0.1/32 (so LOCAL falls back to 127.0.0.1 and passes).
    let user = make_user(
        dir.path().to_path_buf(),
        vec!["203.0.113.50/32".to_owned(), "127.0.0.1/32".to_owned()],
    );
    let (addr, _defender, task) = spawn_sftp(
        user,
        vec!["127.0.0.1/32".to_owned()],
        vec!["127.0.0.1/32".to_owned()],
    )
    .await;

    // 1. PROXY v2 carrying allowed client IP succeeds.
    let v2_ok = build_v2_ipv4_proxy([203, 0, 113, 50], [127, 0, 0, 1], 50001, 2222);
    assert!(
        ssh_password_auth_with_prefix(addr, &v2_ok, "alice", "s3cret")
            .await
            .unwrap()
    );

    // 2. PROXY v2 carrying disallowed client IP is rejected.
    let v2_bad = build_v2_ipv4_proxy([198, 51, 100, 77], [127, 0, 0, 1], 50002, 2222);
    assert!(
        !ssh_password_auth_with_prefix(addr, &v2_bad, "alice", "s3cret")
            .await
            .unwrap()
    );

    // 3. PROXY v2 LOCAL falls back to 127.0.0.1, which is in allowed_cidrs.
    let v2_local = build_v2_local();
    assert!(
        ssh_password_auth_with_prefix(addr, &v2_local, "alice", "s3cret")
            .await
            .unwrap()
    );

    task.abort();
}

#[tokio::test]
async fn sftp_untrusted_peer_cannot_spoof_proxy_header() {
    let dir = tempfile::tempdir().unwrap();
    let user = make_user(dir.path().to_path_buf(), vec!["203.0.113.0/24".to_owned()]);
    // trusted_proxy_cidrs is EMPTY: PROXY Protocol disabled.
    let (addr, _defender, task) = spawn_sftp(user, vec![], vec![]).await;

    let forged = b"PROXY TCP4 203.0.113.10 127.0.0.1 40001 2222\r\n";
    let res = ssh_password_auth_with_prefix(addr, forged, "alice", "s3cret").await;
    assert!(
        res.is_err(),
        "forged PROXY header from untrusted peer must fail SSH handshake"
    );

    task.abort();
}

#[tokio::test]
async fn sftp_trusted_proxy_malformed_header_closes_connection_cleanly() {
    let dir = tempfile::tempdir().unwrap();
    let user = make_user(dir.path().to_path_buf(), vec![]);
    let (addr, _defender, task) =
        spawn_sftp(user, vec!["127.0.0.1/32".to_owned()], vec![]).await;

    let mut tcp = TcpStream::connect(addr).await.unwrap();
    tcp.write_all(b"NOT-A-PROXY-HEADER\r\n").await.unwrap();
    tcp.flush().await.unwrap();

    let mut buf = [0u8; 64];
    let n = tokio::time::timeout(Duration::from_secs(2), tcp.read(&mut buf))
        .await
        .expect("server must close malformed PROXY connection promptly")
        .unwrap_or(0);
    assert_eq!(n, 0, "expected clean EOF on malformed PROXY header");

    task.abort();
}

#[cfg(unix)]
#[tokio::test]
async fn sftp_proxy_auth_fail_pushes_proxied_strike_and_skips_banned_reconnects() {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::os::unix::net::UnixListener;
    use std::sync::mpsc;

    let dir = tempfile::tempdir().unwrap();
    let sock_path = dir.path().join("sinbin.sock");
    let unix_listener = UnixListener::bind(&sock_path).unwrap();
    unix_listener.set_nonblocking(false).unwrap();

    let (tx, rx) = mpsc::channel::<serde_json::Value>();
    let unix_thread = std::thread::spawn(move || {
        while let Ok((stream, _)) = unix_listener.accept() {
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                continue;
            }
            let mut content_len = 0usize;
            loop {
                let mut hdr = String::new();
                if reader.read_line(&mut hdr).unwrap_or(0) == 0 || hdr.trim().is_empty() {
                    break;
                }
                if let Some((k, v)) = hdr.split_once(':') {
                    if k.eq_ignore_ascii_case("content-length") {
                        content_len = v.trim().parse().unwrap_or(0);
                    }
                }
            }
            let mut body = vec![0u8; content_len];
            if reader.read_exact(&mut body).is_ok() {
                if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&body) {
                    let _ = tx.send(val);
                }
            }
            let mut writer = reader.into_inner();
            let _ = writer.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}",
            );
            let _ = writer.flush();
        }
    });

    let user = make_user(dir.path().to_path_buf(), vec![]);
    let mut cfg = ServerConfig {
        trusted_proxy_cidrs: vec!["127.0.0.1/32".to_owned()],
        ..Default::default()
    };
    cfg.sftp.max_auth_tries = 3;
    cfg.users.push(user);
    let cfg = Arc::new(cfg);
    let users = Arc::new(UserDirectory::from_users(cfg.users.clone()));
    let defender = Arc::new(Defender::new(DefenderPolicy {
        ban_threshold: 1,
        event_rate_limit: Duration::ZERO,
        exempt: CidrSet::from_entries(&["127.0.0.1/32".to_owned()]).unwrap(),
        sinbin_socket: Some(sock_path.clone()),
        ..Default::default()
    }));
    let state = SftpServerState::new(cfg, users, Arc::clone(&defender));
    let server = DinkyFTPDSftpServer::new(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let _ = server.run_on_socket(listener).await;
    });

    let v1_bad = b"PROXY TCP4 198.51.100.88 127.0.0.1 40100 2222\r\n";
    let _ = ssh_password_auth_with_prefix(addr, v1_bad, "spray_user", "wrong").await;
    assert!(defender.is_banned("198.51.100.88".parse().unwrap()));

    let strike = rx
        .recv_timeout(Duration::from_secs(2))
        .expect("expected proxied SFTP strike over Unix socket");
    assert_eq!(strike["jail"], "dinkyftp-ftp");
    assert_eq!(strike["ip"], "198.51.100.88");
    assert_eq!(strike["weight"], 1);
    assert_eq!(strike["reason"], "auth_fail");
    assert_eq!(strike["proxied"], true);
    assert_eq!(
        strike["user"].as_str(),
        Some(dinkyftp_defender::hash_username("spray_user").as_str())
    );

    // Subsequent reconnect while banned must be dropped with ZERO extra strikes.
    let _ = ssh_password_auth_with_prefix(addr, v1_bad, "spray_user", "wrong").await;
    assert!(
        rx.recv_timeout(Duration::from_millis(200)).is_err(),
        "already-banned reconnect must not emit or push additional strikes"
    );

    task.abort();
    drop(unix_thread);
}
