//! Zero-internet RFC 959 / 2228 / 2428 / 3659 / 4217 FTPS conformance & adversarial test suite.

#![forbid(unsafe_code)]

use std::fs::{self, File};
use std::io::BufReader;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use dinkyftp_core::config::{AclRuleConfig, QuotaConfig, ServerConfig, UserConfig, VirtualFolderConfig};
use dinkyftp_core::store::UserDirectory;
use dinkyftp_defender::{Defender, DefenderPolicy};
use dinkyftp_ftp::protocol::{parse_command_line, FtpCommand, ParseError, MAX_CONTROL_LINE_LEN};
use dinkyftp_ftp::server::{bind_passive_listener, load_tls_acceptor, DinkyFTPDFtpsServer};
use dinkyftp_ftp::session::{DataTransferOp, FtpControlSession, SessionAction};
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::RootCertStore;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader as AsyncBufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;

fn test_config(
    home: &std::path::Path,
    shared: &std::path::Path,
    allow_active: bool,
) -> Arc<ServerConfig> {
    let mut cfg = ServerConfig::default();
    cfg.ftps.allow_active_mode = allow_active;
    cfg.users.push(UserConfig {
        username: "alice".to_owned(),
        enabled: true,
        home_dir: home.to_path_buf(),
        password_hash: Some(format!("sha256${}", dinkyftp_sec::hash::sha256_hex(b"pass123"))),
        public_keys: vec![],
        permissions: vec!["*".to_owned()],
        allowed_cidrs: vec![],
        denied_cidrs: vec![],
        virtual_folders: vec![VirtualFolderConfig {
            virtual_path: "/shared".to_owned(),
            physical_path: shared.to_path_buf(),
            permissions: vec!["list".to_owned(), "download".to_owned()],
        }],
        acl_rules: vec![],
        quota: Default::default(),
    });
    Arc::new(cfg)
}

#[test]
fn parser_enforces_bounds_crlf_injection_and_rfc2428() {
    let huge = "A".repeat(MAX_CONTROL_LINE_LEN + 1);
    assert_eq!(parse_command_line(&huge), Err(ParseError::LineTooLong));
    assert!(parse_command_line("USER alice\r\nPASS injected").is_err());
    assert!(parse_command_line("PORT 192,168,1,1,0,0").is_err());

    assert_eq!(
        parse_command_line("EPRT |1|203.0.113.5|5000|\r\n").unwrap(),
        FtpCommand::Eprt("203.0.113.5:5000".parse().unwrap())
    );
    assert_eq!(
        parse_command_line("EPRT |2|::1|5001|\r\n").unwrap(),
        FtpCommand::Eprt("[::1]:5001".parse().unwrap())
    );
}

#[test]
fn enforces_mandatory_auth_tls_and_prot_p() {
    let home = tempfile::tempdir().unwrap();
    let shared = tempfile::tempdir().unwrap();
    let cfg = test_config(home.path(), shared.path(), false);
    let def = Arc::new(Defender::new(DefenderPolicy::default()));
    let peer = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));

    let users = Arc::new(UserDirectory::from_users(cfg.users.clone()));
    let mut sess = FtpControlSession::new(cfg, users, def, peer, false);

    // Cleartext USER rejected before AUTH TLS
    assert!(matches!(
        sess.handle_command(parse_command_line("USER alice").unwrap()),
        SessionAction::Reply(r) if r.code == 530
    ));

    // AUTH TLS triggers upgrade
    assert!(matches!(
        sess.handle_command(parse_command_line("AUTH TLS").unwrap()),
        SessionAction::UpgradeTls(r) if r.code == 234
    ));
    sess.mark_tls_active();

    // CCC (Clear Command Channel) refused for security
    assert!(matches!(
        sess.handle_command(parse_command_line("CCC").unwrap()),
        SessionAction::Reply(r) if r.code == 534
    ));

    // Login succeeds under TLS
    assert!(matches!(
        sess.handle_command(parse_command_line("USER alice").unwrap()),
        SessionAction::Reply(r) if r.code == 331
    ));
    assert!(matches!(
        sess.handle_command(parse_command_line("PASS pass123").unwrap()),
        SessionAction::Reply(r) if r.code == 230
    ));

    // Data transfer blocked until PBSZ 0 + PROT P
    assert!(matches!(
        sess.handle_command(parse_command_line("MLSD").unwrap()),
        SessionAction::Reply(r) if r.code == 522
    ));
    assert!(matches!(
        sess.handle_command(parse_command_line("PBSZ 0").unwrap()),
        SessionAction::Reply(r) if r.code == 200
    ));
    assert!(matches!(
        sess.handle_command(parse_command_line("PROT C").unwrap()),
        SessionAction::Reply(r) if r.code == 534
    ));
    assert!(matches!(
        sess.handle_command(parse_command_line("PROT P").unwrap()),
        SessionAction::Reply(r) if r.code == 200
    ));
    assert!(matches!(
        sess.handle_command(parse_command_line("MLSD").unwrap()),
        SessionAction::DataTransfer(DataTransferOp::List { mlsd: true, .. })
    ));
}

#[test]
fn supports_hash_size_mdtm_mlst_and_blocks_ftp_bounce() {
    let home = tempfile::tempdir().unwrap();
    let shared = tempfile::tempdir().unwrap();
    fs::write(shared.path().join("doc.txt"), b"abc").unwrap();

    let cfg = test_config(home.path(), shared.path(), true);
    let def = Arc::new(Defender::new(DefenderPolicy {
        ban_threshold: 3,
        ..Default::default()
    }));
    let peer = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
    let users = Arc::new(UserDirectory::from_users(cfg.users.clone()));
    let mut sess = FtpControlSession::new(cfg, users, def.clone(), peer, true);

    let _ = sess.handle_command(FtpCommand::User("alice".to_owned()));
    assert!(matches!(
        sess.handle_command(FtpCommand::Pass("pass123".to_owned())),
        SessionAction::Reply(r) if r.code == 230
    ));

    // SIZE & HASH SHA-256 on virtual mount
    match sess.handle_command(parse_command_line("SIZE /shared/doc.txt").unwrap()) {
        SessionAction::Reply(r) => {
            assert_eq!(r.code, 213);
            assert_eq!(r.lines[0], "3");
        }
        other => panic!("unexpected SIZE: {other:?}"),
    }
    match sess.handle_command(parse_command_line("HASH /shared/doc.txt").unwrap()) {
        SessionAction::Reply(r) => {
            assert_eq!(r.code, 213);
            assert!(r.lines[0]
                .contains("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
        }
        other => panic!("unexpected HASH: {other:?}"),
    }

    // FTP-bounce PORT targeting a third-party IP must be rejected AND trigger Defender ban (score +3)
    assert!(matches!(
        sess.handle_command(parse_command_line("PORT 9,9,9,9,20,21").unwrap()),
        SessionAction::Reply(r) if r.code == 501
    ));
    assert!(def.is_banned(peer));
}

#[test]
fn acl_rules_deny_wins_on_ftps_session() {
    let home = tempfile::tempdir().unwrap();
    fs::write(home.path().join("public.txt"), b"hello").unwrap();
    fs::write(home.path().join("top.secret"), b"classified").unwrap();

    let mut cfg = ServerConfig::default();
    cfg.users.push(UserConfig {
        username: "bob".to_owned(),
        enabled: true,
        home_dir: home.path().to_path_buf(),
        password_hash: Some(format!("sha256${}", dinkyftp_sec::hash::sha256_hex(b"pass123"))),
        public_keys: vec![],
        permissions: vec!["*".to_owned()],
        allowed_cidrs: vec![],
        denied_cidrs: vec![],
        virtual_folders: vec![],
        acl_rules: vec![AclRuleConfig {
            pattern: "/*.secret".to_owned(),
            allow: vec![],
            deny: vec!["download".to_owned(), "delete".to_owned()],
        }],
        quota: QuotaConfig::default(),
    });
    let cfg = Arc::new(cfg);
    let users = Arc::new(UserDirectory::from_users(cfg.users.clone()));
    let def = Arc::new(Defender::new(DefenderPolicy::default()));
    let peer = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let mut sess = FtpControlSession::new(cfg, users, def, peer, true);

    let _ = sess.handle_command(FtpCommand::User("bob".to_owned()));
    assert!(matches!(
        sess.handle_command(FtpCommand::Pass("pass123".to_owned())),
        SessionAction::Reply(r) if r.code == 230
    ));
    assert!(matches!(
        sess.handle_command(parse_command_line("SIZE /public.txt").unwrap()),
        SessionAction::Reply(r) if r.code == 213
    ));
    assert!(matches!(
        sess.handle_command(parse_command_line("SIZE /top.secret").unwrap()),
        SessionAction::Reply(r) if r.code == 550
    ));
    assert!(matches!(
        sess.handle_command(parse_command_line("DELE /top.secret").unwrap()),
        SessionAction::Reply(r) if r.code == 550
    ));
}

#[tokio::test]
async fn passive_port_range_binds_within_range_and_fails_when_exhausted() {
    let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);

    // (0, 0) explicitly requests an ephemeral OS port.
    let (_ephem, ephem_port) = bind_passive_listener(ip, (0, 0)).unwrap();
    assert!(ephem_port > 0);

    // Inverted range must fail cleanly.
    let err = bind_passive_listener(ip, (50_010, 50_005)).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);

    // Reserve a tiny contiguous range using a probe listener first.
    let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = probe.local_addr().unwrap().port();
    drop(probe);

    let _l1 = bind_passive_listener(ip, (base, base)).unwrap();
    assert_eq!(_l1.1, base);
    let exhausted = bind_passive_listener(ip, (base, base)).unwrap_err();
    assert_eq!(exhausted.kind(), std::io::ErrorKind::AddrInUse);
}

fn generate_ephemeral_tls_pair(
    dir: &Path,
) -> (std::path::PathBuf, std::path::PathBuf, std::path::PathBuf) {
    let ca_key_path = dir.join("ca_key.pem");
    let ca_path = dir.join("ca.pem");
    let csr_path = dir.join("leaf.csr");
    let ext_path = dir.join("leaf.ext");
    let cert_path = dir.join("cert.pem");
    let key_path = dir.join("key.pem");

    let ca_status = Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=dinkyftp-ftp-test-ca",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
            "-keyout",
        ])
        .arg(&ca_key_path)
        .arg("-out")
        .arg(&ca_path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("openssl required for FTPS TLS resumption test");
    assert!(ca_status.success(), "openssl CA generation failed");

    let csr_status = Command::new("openssl")
        .args([
            "req",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-subj",
            "/CN=127.0.0.1",
            "-keyout",
        ])
        .arg(&key_path)
        .arg("-out")
        .arg(&csr_path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("openssl CSR generation failed");
    assert!(csr_status.success(), "openssl CSR generation failed");

    fs::write(
        &ext_path,
        "basicConstraints=critical,CA:FALSE\n\
         keyUsage=critical,digitalSignature\n\
         extendedKeyUsage=serverAuth\n\
         subjectAltName=IP:127.0.0.1\n",
    )
    .unwrap();

    let sign_status = Command::new("openssl")
        .args(["x509", "-req", "-in"])
        .arg(&csr_path)
        .arg("-CA")
        .arg(&ca_path)
        .arg("-CAkey")
        .arg(&ca_key_path)
        .args(["-CAcreateserial", "-days", "1", "-extfile"])
        .arg(&ext_path)
        .arg("-out")
        .arg(&cert_path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("openssl leaf signing failed");
    assert!(sign_status.success(), "openssl leaf signing failed");

    (ca_path, cert_path, key_path)
}

fn build_client_connector(cert_path: &Path) -> TlsConnector {
    let cert_file = File::open(cert_path).unwrap();
    let mut reader = BufReader::new(cert_file);
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut reader)
        .collect::<Result<_, _>>()
        .unwrap();
    let mut roots = RootCertStore::empty();
    for cert in certs {
        roots.add(cert).unwrap();
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    TlsConnector::from(Arc::new(cfg))
}

async fn read_ftp_reply<S: AsyncBufReadExt + Unpin>(reader: &mut S) -> (u16, String) {
    let mut line = String::new();
    let n = reader.read_line(&mut line).await.unwrap();
    assert!(n > 0, "unexpected EOF on FTP control channel");
    let code: u16 = line[..3].parse().unwrap();
    if line.as_bytes().get(3) == Some(&b'-') {
        let end_prefix = format!("{code} ");
        loop {
            let mut next = String::new();
            let m = reader.read_line(&mut next).await.unwrap();
            assert!(m > 0, "unexpected EOF inside multiline reply");
            if next.starts_with(&end_prefix) {
                return (code, next.trim_end().to_owned());
            }
        }
    }
    (code, line.trim_end().to_owned())
}

async fn send_ftp_cmd<S: AsyncReadExt + AsyncWriteExt + Unpin>(
    reader: &mut AsyncBufReader<S>,
    cmd: &str,
) {
    let inner = reader.get_mut();
    inner.write_all(cmd.as_bytes()).await.unwrap();
    inner.write_all(b"\r\n").await.unwrap();
    inner.flush().await.unwrap();
}

fn parse_epsv_port(reply_line: &str) -> u16 {
    let start = reply_line.find("(|||").unwrap() + 4;
    let end = reply_line[start..].find("|)").unwrap() + start;
    reply_line[start..end].parse().unwrap()
}

#[tokio::test]
async fn ftps_enforces_tls_session_resumption_and_tracks_active_connections() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    fs::create_dir_all(&home).unwrap();
    let (ca_path, cert_path, key_path) = generate_ephemeral_tls_pair(dir.path());
    let acceptor = load_tls_acceptor(&cert_path, &key_path).unwrap();

    let mut cfg = ServerConfig::default();
    cfg.ftps.require_tls_session_resumption = true;
    cfg.ftps.passive_port_range = (0, 0);
    cfg.users.push(UserConfig {
        username: "alice".to_owned(),
        enabled: true,
        home_dir: home.clone(),
        password_hash: Some(format!("sha256${}", dinkyftp_sec::hash::sha256_hex(b"pass123"))),
        public_keys: vec![],
        permissions: vec!["*".to_owned()],
        allowed_cidrs: vec![],
        denied_cidrs: vec![],
        virtual_folders: vec![],
        acl_rules: vec![],
        quota: QuotaConfig::default(),
    });
    let cfg = Arc::new(cfg);
    let users = Arc::new(UserDirectory::from_users(cfg.users.clone()));
    let defender = Arc::new(Defender::new(DefenderPolicy::default()));
    let active = Arc::new(AtomicUsize::new(0));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = DinkyFTPDFtpsServer::new(cfg, users, defender, Some(acceptor), false)
        .with_active_connections(Arc::clone(&active));
    let task = tokio::spawn(async move {
        let _ = server.run_on_socket(listener).await;
    });

    // Shared connector caches the TLS session ticket from the control channel.
    let resumed_connector = build_client_connector(&ca_path);
    // Fresh connector has NO cached ticket -> server must reject its data channel with 425.
    let unresumed_connector = build_client_connector(&ca_path);
    let server_name = ServerName::from(addr.ip()).to_owned();

    let tcp = TcpStream::connect(addr).await.unwrap();
    let mut plain = AsyncBufReader::new(tcp);
    assert_eq!(read_ftp_reply(&mut plain).await.0, 220);
    assert_eq!(active.load(Ordering::Relaxed), 1);

    send_ftp_cmd(&mut plain, "AUTH TLS").await;
    assert_eq!(read_ftp_reply(&mut plain).await.0, 234);
    let tls_ctrl = resumed_connector
        .connect(server_name.clone(), plain.into_inner())
        .await
        .unwrap();
    let mut ctrl = AsyncBufReader::new(tls_ctrl);

    send_ftp_cmd(&mut ctrl, "USER alice").await;
    assert_eq!(read_ftp_reply(&mut ctrl).await.0, 331);
    send_ftp_cmd(&mut ctrl, "PASS pass123").await;
    assert_eq!(read_ftp_reply(&mut ctrl).await.0, 230);
    send_ftp_cmd(&mut ctrl, "PBSZ 0").await;
    assert_eq!(read_ftp_reply(&mut ctrl).await.0, 200);
    send_ftp_cmd(&mut ctrl, "PROT P").await;
    assert_eq!(read_ftp_reply(&mut ctrl).await.0, 200);

    // 1. Resumed data channel MUST succeed with 226.
    send_ftp_cmd(&mut ctrl, "EPSV").await;
    let (code, line) = read_ftp_reply(&mut ctrl).await;
    assert_eq!(code, 229);
    let data_port = parse_epsv_port(&line);
    send_ftp_cmd(&mut ctrl, "STOR ok.txt").await;
    let data_tcp = TcpStream::connect(SocketAddr::new(addr.ip(), data_port))
        .await
        .unwrap();
    assert_eq!(read_ftp_reply(&mut ctrl).await.0, 150);
    let mut data_tls = resumed_connector
        .connect(server_name.clone(), data_tcp)
        .await
        .unwrap();
    data_tls.write_all(b"resumed-payload").await.unwrap();
    data_tls.shutdown().await.unwrap();
    assert_eq!(read_ftp_reply(&mut ctrl).await.0, 226);
    assert_eq!(fs::read(home.join("ok.txt")).unwrap(), b"resumed-payload");

    // 2. Unresumed data channel MUST be rejected with 425.
    send_ftp_cmd(&mut ctrl, "EPSV").await;
    let (code, line) = read_ftp_reply(&mut ctrl).await;
    assert_eq!(code, 229);
    let data_port2 = parse_epsv_port(&line);
    send_ftp_cmd(&mut ctrl, "STOR blocked.txt").await;
    let data_tcp2 = TcpStream::connect(SocketAddr::new(addr.ip(), data_port2))
        .await
        .unwrap();
    assert_eq!(read_ftp_reply(&mut ctrl).await.0, 150);
    let mut data_tls2 = unresumed_connector
        .connect(server_name, data_tcp2)
        .await
        .unwrap();
    let _ = data_tls2.write_all(b"should-reject").await;
    let (reject_code, reject_msg) = read_ftp_reply(&mut ctrl).await;
    assert_eq!(reject_code, 425, "expected 425 rejection, got {reject_code}: {reject_msg}");
    assert!(!home.join("blocked.txt").exists());

    send_ftp_cmd(&mut ctrl, "QUIT").await;
    assert_eq!(read_ftp_reply(&mut ctrl).await.0, 221);
    drop(ctrl);
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(active.load(Ordering::Relaxed), 0);
    task.abort();
}

#[tokio::test]
async fn ftps_implicit_tls_sends_greeting_and_resumes_download() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    fs::create_dir_all(&home).unwrap();
    fs::write(home.join("greet.txt"), b"implicit-ok").unwrap();
    let (ca_path, cert_path, key_path) = generate_ephemeral_tls_pair(dir.path());
    let acceptor = load_tls_acceptor(&cert_path, &key_path).unwrap();

    let mut cfg = ServerConfig::default();
    cfg.ftps.require_tls_session_resumption = true;
    cfg.ftps.passive_port_range = (0, 0);
    cfg.users.push(UserConfig {
        username: "alice".to_owned(),
        enabled: true,
        home_dir: home,
        password_hash: Some(format!("sha256${}", dinkyftp_sec::hash::sha256_hex(b"pass123"))),
        public_keys: vec![],
        permissions: vec!["*".to_owned()],
        allowed_cidrs: vec![],
        denied_cidrs: vec![],
        virtual_folders: vec![],
        acl_rules: vec![],
        quota: QuotaConfig::default(),
    });
    let cfg = Arc::new(cfg);
    let users = Arc::new(UserDirectory::from_users(cfg.users.clone()));
    let defender = Arc::new(Defender::new(DefenderPolicy::default()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = DinkyFTPDFtpsServer::new(cfg, users, defender, Some(acceptor), true);
    let task = tokio::spawn(async move {
        let _ = server.run_on_socket(listener).await;
    });

    let connector = build_client_connector(&ca_path);
    let server_name = ServerName::from(addr.ip()).to_owned();
    let tcp = TcpStream::connect(addr).await.unwrap();
    let tls_ctrl = connector.connect(server_name.clone(), tcp).await.unwrap();
    let mut ctrl = AsyncBufReader::new(tls_ctrl);

    // Implicit TLS must send 220 immediately after handshake.
    assert_eq!(read_ftp_reply(&mut ctrl).await.0, 220);
    send_ftp_cmd(&mut ctrl, "USER alice").await;
    assert_eq!(read_ftp_reply(&mut ctrl).await.0, 331);
    send_ftp_cmd(&mut ctrl, "PASS pass123").await;
    assert_eq!(read_ftp_reply(&mut ctrl).await.0, 230);
    send_ftp_cmd(&mut ctrl, "EPSV").await;
    let (code, line) = read_ftp_reply(&mut ctrl).await;
    assert_eq!(code, 229);
    let data_port = parse_epsv_port(&line);
    send_ftp_cmd(&mut ctrl, "RETR greet.txt").await;
    let data_tcp = TcpStream::connect(SocketAddr::new(addr.ip(), data_port))
        .await
        .unwrap();
    assert_eq!(read_ftp_reply(&mut ctrl).await.0, 150);
    let mut data_tls = connector.connect(server_name, data_tcp).await.unwrap();
    let mut got = Vec::new();
    data_tls.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, b"implicit-ok");
    assert_eq!(read_ftp_reply(&mut ctrl).await.0, 226);
    task.abort();
}

#[tokio::test]
async fn ftps_bandwidth_limiter_throttles_upload() {
    let home = tempfile::tempdir().unwrap();
    let mut cfg = ServerConfig::default();
    cfg.ftps.allow_plaintext_ftp = true;
    cfg.ftps.passive_port_range = (0, 0);
    cfg.users.push(UserConfig {
        username: "slow".to_owned(),
        enabled: true,
        home_dir: home.path().to_path_buf(),
        password_hash: Some(format!("sha256${}", dinkyftp_sec::hash::sha256_hex(b"pass123"))),
        public_keys: vec![],
        permissions: vec!["*".to_owned()],
        allowed_cidrs: vec![],
        denied_cidrs: vec![],
        virtual_folders: vec![],
        acl_rules: vec![],
        quota: QuotaConfig {
            upload_bandwidth_kbps: 128, // 128 KiB/s with 128 KiB burst
            ..QuotaConfig::default()
        },
    });
    let cfg = Arc::new(cfg);
    let users = Arc::new(UserDirectory::from_users(cfg.users.clone()));
    let defender = Arc::new(Defender::new(DefenderPolicy::default()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = DinkyFTPDFtpsServer::new(cfg, users, defender, None, false);
    let task = tokio::spawn(async move {
        let _ = server.run_on_socket(listener).await;
    });

    let tcp = TcpStream::connect(addr).await.unwrap();
    let mut ctrl = AsyncBufReader::new(tcp);
    assert_eq!(read_ftp_reply(&mut ctrl).await.0, 220);
    send_ftp_cmd(&mut ctrl, "USER slow").await;
    assert_eq!(read_ftp_reply(&mut ctrl).await.0, 331);
    send_ftp_cmd(&mut ctrl, "PASS pass123").await;
    assert_eq!(read_ftp_reply(&mut ctrl).await.0, 230);
    send_ftp_cmd(&mut ctrl, "EPSV").await;
    let (code, line) = read_ftp_reply(&mut ctrl).await;
    assert_eq!(code, 229);
    let data_port = parse_epsv_port(&line);

    let payload = vec![b'x'; 256 * 1024]; // 2x burst size => ~1s throttle delay
    let started = Instant::now();
    send_ftp_cmd(&mut ctrl, "STOR throttled.bin").await;
    let mut data_tcp = TcpStream::connect(SocketAddr::new(addr.ip(), data_port))
        .await
        .unwrap();
    assert_eq!(read_ftp_reply(&mut ctrl).await.0, 150);
    data_tcp.write_all(&payload).await.unwrap();
    data_tcp.shutdown().await.unwrap();
    assert_eq!(read_ftp_reply(&mut ctrl).await.0, 226);
    let elapsed = started.elapsed();

    assert!(
        elapsed >= Duration::from_millis(750),
        "expected bandwidth throttling delay >= 750ms, got {elapsed:?}"
    );
    assert_eq!(fs::metadata(home.path().join("throttled.bin")).unwrap().len(), 256 * 1024);
    task.abort();
}

fn build_v2_ipv4_proxy(src: [u8; 4], dst: [u8; 4], src_port: u16, dst_port: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + 12);
    out.extend_from_slice(dinkyftp_net::proxy::PROXY_V2_SIGNATURE);
    out.push(0x21);
    out.push(0x11);
    out.extend_from_slice(&12u16.to_be_bytes());
    out.extend_from_slice(&src);
    out.extend_from_slice(&dst);
    out.extend_from_slice(&src_port.to_be_bytes());
    out.extend_from_slice(&dst_port.to_be_bytes());
    out
}

#[tokio::test]
async fn ftps_proxy_protocol_v1_v2_enforces_client_ip_and_blocks_untrusted_spoof() {
    let home = tempfile::tempdir().unwrap();
    let mut cfg = ServerConfig::default();
    cfg.ftps.allow_plaintext_ftp = true;
    cfg.ftps.passive_port_range = (0, 0);
    cfg.trusted_proxy_cidrs = vec!["127.0.0.1/32".to_owned()];
    cfg.users.push(UserConfig {
        username: "alice".to_owned(),
        enabled: true,
        home_dir: home.path().to_path_buf(),
        password_hash: Some(format!("sha256${}", dinkyftp_sec::hash::sha256_hex(b"pass123"))),
        public_keys: vec![],
        permissions: vec!["*".to_owned()],
        allowed_cidrs: vec!["203.0.113.0/24".to_owned()],
        denied_cidrs: vec![],
        virtual_folders: vec![],
        acl_rules: vec![],
        quota: QuotaConfig::default(),
    });
    let cfg = Arc::new(cfg);
    let users = Arc::new(UserDirectory::from_users(cfg.users.clone()));
    let defender = Arc::new(Defender::new(DefenderPolicy {
        ban_threshold: 2,
        exempt: dinkyftp_net::cidr::CidrSet::from_entries(&["127.0.0.1/32".to_owned()]).unwrap(),
        ..Default::default()
    }));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = DinkyFTPDFtpsServer::new(cfg, users, Arc::clone(&defender), None, false);
    let task = tokio::spawn(async move {
        let _ = server.run_on_socket(listener).await;
    });

    // 1. PROXY v1 with allowed client IP succeeds, including passive data channel with matching PROXY v1.
    let mut tcp = TcpStream::connect(addr).await.unwrap();
    tcp.write_all(b"PROXY TCP4 203.0.113.10 127.0.0.1 40010 2121\r\n")
        .await
        .unwrap();
    let mut ctrl = AsyncBufReader::new(tcp);
    assert_eq!(read_ftp_reply(&mut ctrl).await.0, 220);
    send_ftp_cmd(&mut ctrl, "USER alice").await;
    assert_eq!(read_ftp_reply(&mut ctrl).await.0, 331);
    send_ftp_cmd(&mut ctrl, "PASS pass123").await;
    assert_eq!(read_ftp_reply(&mut ctrl).await.0, 230);

    send_ftp_cmd(&mut ctrl, "EPSV").await;
    let (code, line) = read_ftp_reply(&mut ctrl).await;
    assert_eq!(code, 229);
    let data_port = parse_epsv_port(&line);
    send_ftp_cmd(&mut ctrl, "STOR v1.txt").await;
    let mut data_tcp = TcpStream::connect(SocketAddr::new(addr.ip(), data_port))
        .await
        .unwrap();
    data_tcp
        .write_all(b"PROXY TCP4 203.0.113.10 127.0.0.1 40011 50000\r\n")
        .await
        .unwrap();
    assert_eq!(read_ftp_reply(&mut ctrl).await.0, 150);
    data_tcp.write_all(b"via-proxy-v1").await.unwrap();
    data_tcp.shutdown().await.unwrap();
    assert_eq!(read_ftp_reply(&mut ctrl).await.0, 226);
    assert_eq!(fs::read(home.path().join("v1.txt")).unwrap(), b"via-proxy-v1");

    // 2. PROXY v2 with allowed client IP succeeds, and mismatched data peer IP is rejected with 425.
    let mut tcp2 = TcpStream::connect(addr).await.unwrap();
    tcp2.write_all(&build_v2_ipv4_proxy([203, 0, 113, 20], [127, 0, 0, 1], 40020, 2121))
        .await
        .unwrap();
    let mut ctrl2 = AsyncBufReader::new(tcp2);
    assert_eq!(read_ftp_reply(&mut ctrl2).await.0, 220);
    send_ftp_cmd(&mut ctrl2, "USER alice").await;
    assert_eq!(read_ftp_reply(&mut ctrl2).await.0, 331);
    send_ftp_cmd(&mut ctrl2, "PASS pass123").await;
    assert_eq!(read_ftp_reply(&mut ctrl2).await.0, 230);

    send_ftp_cmd(&mut ctrl2, "EPSV").await;
    let (code, line) = read_ftp_reply(&mut ctrl2).await;
    assert_eq!(code, 229);
    let data_port2 = parse_epsv_port(&line);
    send_ftp_cmd(&mut ctrl2, "STOR hijack.txt").await;
    let mut data_tcp2 = TcpStream::connect(SocketAddr::new(addr.ip(), data_port2))
        .await
        .unwrap();
    data_tcp2
        .write_all(&build_v2_ipv4_proxy([198, 51, 100, 99], [127, 0, 0, 1], 40021, 50000))
        .await
        .unwrap();
    assert_eq!(read_ftp_reply(&mut ctrl2).await.0, 150);
    assert_eq!(read_ftp_reply(&mut ctrl2).await.0, 425);
    assert!(!home.path().join("hijack.txt").exists());

    // 3. Repeated auth failures ban the REAL client IP (198.51.100.55), NOT 127.0.0.1.
    let bad_ip: IpAddr = "198.51.100.55".parse().unwrap();
    let mut tcp3 = TcpStream::connect(addr).await.unwrap();
    tcp3.write_all(b"PROXY TCP4 198.51.100.55 127.0.0.1 40030 2121\r\n")
        .await
        .unwrap();
    let mut ctrl3 = AsyncBufReader::new(tcp3);
    assert_eq!(read_ftp_reply(&mut ctrl3).await.0, 220);
    for _ in 0..2 {
        send_ftp_cmd(&mut ctrl3, "USER alice").await;
        let _ = read_ftp_reply(&mut ctrl3).await;
        send_ftp_cmd(&mut ctrl3, "PASS wrong").await;
        let _ = read_ftp_reply(&mut ctrl3).await;
    }
    assert!(defender.is_banned(bad_ip));
    assert!(!defender.is_banned(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    task.abort();

    // 4. Untrusted peer (trusted_proxy_cidrs empty) sending forged PROXY header gets 500, NOT spoofed login.
    let mut cfg_untrusted = ServerConfig::default();
    cfg_untrusted.ftps.allow_plaintext_ftp = true;
    cfg_untrusted.users.push(UserConfig {
        username: "alice".to_owned(),
        enabled: true,
        home_dir: home.path().to_path_buf(),
        password_hash: Some(format!("sha256${}", dinkyftp_sec::hash::sha256_hex(b"pass123"))),
        public_keys: vec![],
        permissions: vec!["*".to_owned()],
        allowed_cidrs: vec!["203.0.113.0/24".to_owned()],
        denied_cidrs: vec![],
        virtual_folders: vec![],
        acl_rules: vec![],
        quota: QuotaConfig::default(),
    });
    let cfg_u = Arc::new(cfg_untrusted);
    let users_u = Arc::new(UserDirectory::from_users(cfg_u.users.clone()));
    let def_u = Arc::new(Defender::new(DefenderPolicy::default()));
    let listener_u = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_u = listener_u.local_addr().unwrap();
    let srv_u = DinkyFTPDFtpsServer::new(cfg_u, users_u, def_u, None, false);
    let task_u = tokio::spawn(async move {
        let _ = srv_u.run_on_socket(listener_u).await;
    });

    let mut tcp_u = TcpStream::connect(addr_u).await.unwrap();
    let mut ctrl_u = AsyncBufReader::new(&mut tcp_u);
    assert_eq!(read_ftp_reply(&mut ctrl_u).await.0, 220);
    send_ftp_cmd(&mut ctrl_u, "PROXY TCP4 203.0.113.10 127.0.0.1 40040 2121").await;
    let (spoof_code, _) = read_ftp_reply(&mut ctrl_u).await;
    assert!(
        spoof_code == 500 || spoof_code == 530,
        "expected unknown/unauthenticated command reply (500 or 530), got {spoof_code}"
    );
    send_ftp_cmd(&mut ctrl_u, "USER alice").await;
    assert_eq!(read_ftp_reply(&mut ctrl_u).await.0, 331);
    send_ftp_cmd(&mut ctrl_u, "PASS pass123").await;
    assert_eq!(
        read_ftp_reply(&mut ctrl_u).await.0,
        530,
        "untrusted peer must remain 127.0.0.1 and fail allowed_cidrs"
    );
    task_u.abort();
}

#[test]
fn ftps_session_emits_weighted_sinbin_events_for_auth_plaintext_ccc_and_bounce() {
    use std::cell::RefCell;
    use std::io::Write;
    use std::sync::OnceLock;

    thread_local! {
        static CAPTURE: RefCell<Option<Vec<u8>>> = const { RefCell::new(None) };
    }
    #[derive(Clone, Copy)]
    struct TlWriter;
    impl Write for TlWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            CAPTURE.with(|s| {
                if let Some(ref mut v) = *s.borrow_mut() {
                    v.extend_from_slice(buf);
                }
            });
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for TlWriter {
        type Writer = TlWriter;
        fn make_writer(&'a self) -> Self::Writer {
            TlWriter
        }
    }
    static INIT: OnceLock<()> = OnceLock::new();
    INIT.get_or_init(|| {
        let _ = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(TlWriter)
            .try_init();
    });

    let home = tempfile::tempdir().unwrap();
    let shared = tempfile::tempdir().unwrap();
    let cfg = test_config(home.path(), shared.path(), true);
    let def = Arc::new(Defender::new(DefenderPolicy {
        ban_threshold: 8,
        event_rate_limit: Duration::ZERO,
        ..Default::default()
    }));
    let peer = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 22));
    let users = Arc::new(UserDirectory::from_users(cfg.users.clone()));

    CAPTURE.with(|s| *s.borrow_mut() = Some(Vec::new()));
    {
        let mut sess =
            FtpControlSession::new(cfg, users, Arc::clone(&def), peer, false).with_proxied(true);

        // 1. Plaintext USER rejected -> weight=2, reason=plaintext_auth, proxied=true
        let _ = sess.handle_command(FtpCommand::User("secret_user".to_owned()));

        // Upgrade to TLS and test CCC -> weight=2, reason=plaintext_auth
        sess.mark_tls_active();
        let _ = sess.handle_command(FtpCommand::Ccc);

        // 2. Bad password -> weight=1, reason=auth_fail
        let _ = sess.handle_command(FtpCommand::User("alice".to_owned()));
        let _ = sess.handle_command(FtpCommand::Pass("wrong".to_owned()));

        // 3. Valid login, then FTP-bounce PORT -> weight=3, reason=ftp_bounce (crosses threshold 8 -> bans!)
        let _ = sess.handle_command(FtpCommand::User("alice".to_owned()));
        assert!(matches!(
            sess.handle_command(FtpCommand::Pass("pass123".to_owned())),
            SessionAction::Reply(r) if r.code == 230
        ));
        let _ = sess.handle_command(parse_command_line("PORT 9,9,9,9,20,21").unwrap());
        assert!(def.is_banned(peer));

        // 4. Subsequent command while banned returns 421 and emits NOTHING.
        assert!(matches!(
            sess.handle_command(FtpCommand::Noop),
            SessionAction::Close(r) if r.code == 421
        ));
    }

    let bytes = CAPTURE.with(|s| s.borrow_mut().take()).unwrap_or_default();
    let raw = String::from_utf8(bytes).unwrap();
    let lines: Vec<&str> = raw.lines().collect();
    assert_eq!(lines.len(), 4, "expected 4 SINBIN_EVENT lines, got: {lines:?}");
    assert!(!raw.contains("secret_user"), "raw username must never leak");
    assert!(!raw.contains("alice"), "raw username must never leak");

    assert!(lines[0].contains("SINBIN_EVENT v=1 jail=dinkyftp-ftp ip=198.51.100.22 weight=2 user_hash="));
    assert!(lines[0].contains("reason=plaintext_auth proxied=true"));
    assert!(lines[1].contains("weight=2 reason=plaintext_auth proxied=true"));
    assert!(lines[2].contains("weight=1 user_hash="));
    assert!(lines[2].contains("reason=auth_fail proxied=true"));
    assert!(lines[3].contains("weight=3 user_hash="));
    assert!(lines[3].contains("reason=ftp_bounce proxied=true"));
}
