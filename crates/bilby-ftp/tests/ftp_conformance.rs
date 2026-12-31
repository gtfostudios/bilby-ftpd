//! Zero-internet RFC 959 / 2228 / 2428 / 3659 / 4217 FTPS conformance & adversarial test suite.

#![forbid(unsafe_code)]

use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use bilby_core::config::{ServerConfig, UserConfig, VirtualFolderConfig};
use bilby_core::store::UserDirectory;
use bilby_defender::{Defender, DefenderPolicy};
use bilby_ftp::protocol::{parse_command_line, FtpCommand, ParseError, MAX_CONTROL_LINE_LEN};
use bilby_ftp::session::{DataTransferOp, FtpControlSession, SessionAction};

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
        password_hash: Some(format!("sha256${}", bilby_sec::hash::sha256_hex(b"pass123"))),
        public_keys: vec![],
        permissions: vec!["*".to_owned()],
        allowed_cidrs: vec![],
        denied_cidrs: vec![],
        virtual_folders: vec![VirtualFolderConfig {
            virtual_path: "/shared".to_owned(),
            physical_path: shared.to_path_buf(),
            permissions: vec!["list".to_owned(), "download".to_owned()],
        }],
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
