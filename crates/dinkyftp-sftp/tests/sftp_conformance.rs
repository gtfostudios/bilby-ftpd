//! Zero-internet SFTP v3 (`draft-ietf-secsh-filexfer-02`) conformance & adversarial test suite.

#![forbid(unsafe_code)]

use std::fs;

use dinkyftp_core::acl::Permissions;
use dinkyftp_core::config::QuotaConfig;
use dinkyftp_sftp::session::SftpSession;
use dinkyftp_sftp::wire::{
    decode_request_frame, encode_response_frame, write_bytes, write_string, write_u32, write_u64,
    FileAttrs, PacketReader, SftpRequest, SftpResponse, StatusCode, WireError, MAX_OPEN_HANDLES,
    MAX_PACKET_LEN, SFTP_PROTOCOL_VERSION, SSH_FXF_CREAT, SSH_FXF_READ, SSH_FXF_TRUNC,
    SSH_FXF_WRITE, SSH_FXP_INIT,
};
use dinkyftp_vfs::{QuotaTracker, VirtualFs, VirtualMount};

fn build_session(home: &std::path::Path, shared: &std::path::Path, max_bytes: u64) -> SftpSession {
    let mount = VirtualMount::new("/shared", shared, Permissions::READ_ONLY).unwrap();
    let quota = QuotaTracker::new(
        QuotaConfig {
            max_bytes,
            max_files: 0,
            ..Default::default()
        },
        0,
        0,
    );
    let vfs = VirtualFs::new(home, Permissions::ALL, vec![mount], vec![], quota).unwrap();
    SftpSession::new(vfs)
}

#[test]
fn wire_rejects_oversized_and_truncated_frames() {
    // Oversized length prefix (> 256 KiB)
    let mut huge = Vec::new();
    write_u32(&mut huge, (MAX_PACKET_LEN + 1) as u32);
    assert!(matches!(
        decode_request_frame(&huge),
        Err(WireError::PacketTooLarge(_))
    ));

    // Truncated INIT frame
    let mut trunc = Vec::new();
    write_u32(&mut trunc, 5);
    trunc.push(SSH_FXP_INIT);
    trunc.extend_from_slice(&[0, 0]);
    assert_eq!(decode_request_frame(&trunc), Err(WireError::Truncated));

    // Valid INIT frame round-trip
    let mut valid = Vec::new();
    write_u32(&mut valid, 5);
    valid.push(SSH_FXP_INIT);
    write_u32(&mut valid, 3);
    assert_eq!(
        decode_request_frame(&valid).unwrap(),
        SftpRequest::Init { version: 3 }
    );
}

#[test]
fn full_sftp_v3_lifecycle_and_openssh_extensions() {
    let home = tempfile::tempdir().unwrap();
    let shared = tempfile::tempdir().unwrap();
    fs::write(shared.path().join("guide.txt"), b"hello-dinkyftpd").unwrap();

    let mut sess = build_session(home.path(), shared.path(), 1024);

    // 1. INIT -> VERSION 3 with OpenSSH extensions
    let resp = sess.handle_request(SftpRequest::Init { version: 3 });
    match &resp {
        SftpResponse::Version {
            version,
            extensions,
        } => {
            assert_eq!(*version, SFTP_PROTOCOL_VERSION);
            assert!(extensions
                .iter()
                .any(|(k, v)| k == "posix-rename@openssh.com" && v == "1"));
            assert!(extensions
                .iter()
                .any(|(k, v)| k == "hardlink@openssh.com" && v == "1"));
            assert!(extensions
                .iter()
                .any(|(k, v)| k == "statvfs@openssh.com" && v == "2"));
            assert!(extensions.iter().any(|(k, _)| k == "limits@openssh.com"));
            assert!(extensions.iter().any(|(k, _)| k == "fsync@openssh.com"));
            assert!(extensions.iter().any(|(k, _)| k == "copy-data"));
        }
        other => panic!("unexpected INIT response: {other:?}"),
    }
    assert!(!encode_response_frame(&resp).is_empty());

    // 2. REALPATH normalizes virtual paths and never leaks physical host directory
    match sess.handle_request(SftpRequest::RealPath {
        id: 1,
        path: "/../../etc/passwd".to_owned(),
    }) {
        SftpResponse::Name { entries, .. } => {
            assert_eq!(entries[0].filename, "/etc/passwd");
            assert!(!entries[0]
                .filename
                .contains(&home.path().display().to_string()));
        }
        other => panic!("unexpected REALPATH response: {other:?}"),
    }

    // 3. OPENDIR("/") injects virtual mount "shared"
    let dir_handle = match sess.handle_request(SftpRequest::OpenDir {
        id: 2,
        path: "/".to_owned(),
    }) {
        SftpResponse::Handle { handle, .. } => handle,
        other => panic!("unexpected OPENDIR response: {other:?}"),
    };
    match sess.handle_request(SftpRequest::ReadDir {
        id: 3,
        handle: dir_handle.clone(),
    }) {
        SftpResponse::Name { entries, .. } => {
            assert!(entries.iter().any(|e| e.filename == "shared"));
        }
        other => panic!("unexpected READDIR response: {other:?}"),
    }
    assert!(matches!(
        sess.handle_request(SftpRequest::ReadDir {
            id: 4,
            handle: dir_handle.clone(),
        }),
        SftpResponse::Status {
            code: StatusCode::Eof,
            ..
        }
    ));
    let _ = sess.handle_request(SftpRequest::Close {
        id: 5,
        handle: dir_handle,
    });

    // 4. Atomic upload: file must NOT appear until CLOSE
    let wh = match sess.handle_request(SftpRequest::Open {
        id: 6,
        filename: "/upload.bin".to_owned(),
        pflags: SSH_FXF_WRITE | SSH_FXF_CREAT | SSH_FXF_TRUNC,
        attrs: FileAttrs::default(),
    }) {
        SftpResponse::Handle { handle, .. } => handle,
        other => panic!("unexpected OPEN write response: {other:?}"),
    };
    assert!(matches!(
        sess.handle_request(SftpRequest::Write {
            id: 7,
            handle: wh.clone(),
            offset: 0,
            data: b"atomic-payload".to_vec(),
        }),
        SftpResponse::Status {
            code: StatusCode::Ok,
            ..
        }
    ));
    assert!(!home.path().join("upload.bin").exists());

    // fsync@openssh.com succeeds on open write handle
    let mut fsync_payload = Vec::new();
    write_bytes(&mut fsync_payload, &wh);
    assert!(matches!(
        sess.handle_request(SftpRequest::Extended {
            id: 8,
            request: "fsync@openssh.com".to_owned(),
            payload: fsync_payload,
        }),
        SftpResponse::Status {
            code: StatusCode::Ok,
            ..
        }
    ));

    // CLOSE commits atomically
    assert!(matches!(
        sess.handle_request(SftpRequest::Close { id: 9, handle: wh }),
        SftpResponse::Status {
            code: StatusCode::Ok,
            ..
        }
    ));
    assert_eq!(
        fs::read(home.path().join("upload.bin")).unwrap(),
        b"atomic-payload"
    );

    // 5. Server-side copy-data from /shared/guide.txt -> /copied.txt
    let rh = match sess.handle_request(SftpRequest::Open {
        id: 10,
        filename: "/shared/guide.txt".to_owned(),
        pflags: SSH_FXF_READ,
        attrs: FileAttrs::default(),
    }) {
        SftpResponse::Handle { handle, .. } => handle,
        other => panic!("open read failed: {other:?}"),
    };
    let wh2 = match sess.handle_request(SftpRequest::Open {
        id: 11,
        filename: "/copied.txt".to_owned(),
        pflags: SSH_FXF_WRITE | SSH_FXF_CREAT | SSH_FXF_TRUNC,
        attrs: FileAttrs::default(),
    }) {
        SftpResponse::Handle { handle, .. } => handle,
        other => panic!("open write2 failed: {other:?}"),
    };
    let mut copy_payload = Vec::new();
    write_bytes(&mut copy_payload, &rh);
    write_u64(&mut copy_payload, 0);
    write_u64(&mut copy_payload, 0);
    write_bytes(&mut copy_payload, &wh2);
    write_u64(&mut copy_payload, 0);
    assert!(matches!(
        sess.handle_request(SftpRequest::Extended {
            id: 12,
            request: "copy-data".to_owned(),
            payload: copy_payload,
        }),
        SftpResponse::Status {
            code: StatusCode::Ok,
            ..
        }
    ));
    let _ = sess.handle_request(SftpRequest::Close { id: 13, handle: rh });
    let _ = sess.handle_request(SftpRequest::Close {
        id: 14,
        handle: wh2,
    });
    assert_eq!(
        fs::read(home.path().join("copied.txt")).unwrap(),
        b"hello-dinkyftpd"
    );

    // 6. Standard RENAME refuses overwrite, while posix-rename@openssh.com overwrites atomically
    assert!(matches!(
        sess.handle_request(SftpRequest::Rename {
            id: 15,
            old_path: "/copied.txt".to_owned(),
            new_path: "/upload.bin".to_owned(),
        }),
        SftpResponse::Status {
            code: StatusCode::Failure,
            ..
        }
    ));
    let mut posix_payload = Vec::new();
    write_string(&mut posix_payload, "/copied.txt");
    write_string(&mut posix_payload, "/upload.bin");
    assert!(matches!(
        sess.handle_request(SftpRequest::Extended {
            id: 16,
            request: "posix-rename@openssh.com".to_owned(),
            payload: posix_payload,
        }),
        SftpResponse::Status {
            code: StatusCode::Ok,
            ..
        }
    ));
    assert_eq!(
        fs::read(home.path().join("upload.bin")).unwrap(),
        b"hello-dinkyftpd"
    );

    // 7. limits@openssh.com returns exact advertised limits
    match sess.handle_request(SftpRequest::Extended {
        id: 17,
        request: "limits@openssh.com".to_owned(),
        payload: vec![],
    }) {
        SftpResponse::ExtendedReply { payload, .. } => {
            let mut r = PacketReader::new(&payload);
            assert_eq!(r.read_u64().unwrap(), MAX_PACKET_LEN as u64);
            assert!(r.read_u64().unwrap() > 0);
            assert!(r.read_u64().unwrap() > 0);
            assert_eq!(r.read_u64().unwrap(), MAX_OPEN_HANDLES);
        }
        other => panic!("unexpected limits reply: {other:?}"),
    }
}

#[test]
fn adversarial_handle_exhaustion_quota_and_readonly_mount() {
    let home = tempfile::tempdir().unwrap();
    let shared = tempfile::tempdir().unwrap();
    fs::write(shared.path().join("ro.txt"), b"immutable").unwrap();

    let mut sess = build_session(home.path(), shared.path(), 8);

    // Writing to read-only virtual mount must be denied
    assert!(matches!(
        sess.handle_request(SftpRequest::Open {
            id: 1,
            filename: "/shared/pwn.txt".to_owned(),
            pflags: SSH_FXF_WRITE | SSH_FXF_CREAT,
            attrs: FileAttrs::default(),
        }),
        SftpResponse::Status {
            code: StatusCode::PermissionDenied,
            ..
        }
    ));

    // Handle exhaustion DoS cap: opening 65 handles must fail on the 65th
    for i in 0..MAX_OPEN_HANDLES {
        let resp = sess.handle_request(SftpRequest::Open {
            id: (i + 10) as u32,
            filename: "/shared/ro.txt".to_owned(),
            pflags: SSH_FXF_READ,
            attrs: FileAttrs::default(),
        });
        assert!(matches!(resp, SftpResponse::Handle { .. }));
    }
    assert_eq!(sess.open_handle_count(), MAX_OPEN_HANDLES as usize);
    let over = sess.handle_request(SftpRequest::Open {
        id: 999,
        filename: "/shared/ro.txt".to_owned(),
        pflags: SSH_FXF_READ,
        attrs: FileAttrs::default(),
    });
    assert!(matches!(
        over,
        SftpResponse::Status {
            code: StatusCode::Failure,
            ..
        }
    ));
}

#[test]
fn toml_acl_rules_enforce_deny_wins_in_sftp() {
    let home = tempfile::tempdir().unwrap();
    let secret_dir = home.path().join("private");
    fs::create_dir_all(&secret_dir).unwrap();
    fs::write(home.path().join("public.txt"), b"ok").unwrap();
    fs::write(secret_dir.join("keys.pem"), b"top-secret").unwrap();

    let cfg = dinkyftp_core::config::ServerConfig::from_toml_str(&format!(
        r#"
[[users]]
username = "alice"
home_dir = "{}"
permissions = ["*"]

[[users.acl_rules]]
pattern = "/private/*"
allow = ["list"]
deny = ["download", "delete"]
"#,
        home.path().to_string_lossy().replace('\\', "/")
    ))
    .expect("parse TOML with acl_rules");

    let user = &cfg.users[0];
    let acl_rules = user.compile_acl_rules().expect("compile acl_rules");
    let base_perms = Permissions::from_tokens(user.permissions.iter().map(String::as_str));
    let quota = QuotaTracker::new(user.quota.clone(), 0, 0);
    let vfs = VirtualFs::new(&user.home_dir, base_perms, vec![], acl_rules, quota).unwrap();
    let mut sess = SftpSession::new(vfs);

    // Public file remains readable.
    let ok_open = sess.handle_request(SftpRequest::Open {
        id: 1,
        filename: "/public.txt".to_owned(),
        pflags: SSH_FXF_READ,
        attrs: FileAttrs::default(),
    });
    assert!(matches!(ok_open, SftpResponse::Handle { .. }));

    // /private/keys.pem download and delete are denied despite base permissions = ["*"].
    let denied_open = sess.handle_request(SftpRequest::Open {
        id: 2,
        filename: "/private/keys.pem".to_owned(),
        pflags: SSH_FXF_READ,
        attrs: FileAttrs::default(),
    });
    assert!(matches!(
        denied_open,
        SftpResponse::Status {
            code: StatusCode::PermissionDenied,
            ..
        }
    ));
    let denied_rm = sess.handle_request(SftpRequest::Remove {
        id: 3,
        filename: "/private/keys.pem".to_owned(),
    });
    assert!(matches!(
        denied_rm,
        SftpResponse::Status {
            code: StatusCode::PermissionDenied,
            ..
        }
    ));
}

#[test]
fn openssh_hardlink_and_statvfs_extensions() {
    let home = tempfile::tempdir().unwrap();
    let shared = tempfile::tempdir().unwrap();
    fs::write(home.path().join("orig.txt"), b"hardlink-body").unwrap();
    fs::create_dir(home.path().join("subdir")).unwrap();
    fs::write(shared.path().join("ro.txt"), b"shared-body").unwrap();

    let mut sess = build_session(home.path(), shared.path(), 1024);

    // 1. hardlink@openssh.com round-trip succeeds.
    let mut hl_payload = Vec::new();
    write_string(&mut hl_payload, "/orig.txt");
    write_string(&mut hl_payload, "/linked.txt");
    assert!(matches!(
        sess.handle_request(SftpRequest::Extended {
            id: 20,
            request: "hardlink@openssh.com".to_owned(),
            payload: hl_payload.clone(),
        }),
        SftpResponse::Status {
            code: StatusCode::Ok,
            ..
        }
    ));
    assert_eq!(
        fs::read(home.path().join("linked.txt")).unwrap(),
        b"hardlink-body"
    );

    // Duplicate target fails cleanly.
    assert!(matches!(
        sess.handle_request(SftpRequest::Extended {
            id: 21,
            request: "hardlink@openssh.com".to_owned(),
            payload: hl_payload,
        }),
        SftpResponse::Status {
            code: StatusCode::Failure,
            ..
        }
    ));

    // Directory source fails.
    let mut dir_payload = Vec::new();
    write_string(&mut dir_payload, "/subdir");
    write_string(&mut dir_payload, "/subdir_link");
    assert!(matches!(
        sess.handle_request(SftpRequest::Extended {
            id: 22,
            request: "hardlink@openssh.com".to_owned(),
            payload: dir_payload,
        }),
        SftpResponse::Status {
            code: StatusCode::Failure,
            ..
        }
    ));

    // Cross-mount hardlink fails.
    let mut xmount_payload = Vec::new();
    write_string(&mut xmount_payload, "/shared/ro.txt");
    write_string(&mut xmount_payload, "/from_shared.txt");
    assert!(matches!(
        sess.handle_request(SftpRequest::Extended {
            id: 23,
            request: "hardlink@openssh.com".to_owned(),
            payload: xmount_payload,
        }),
        SftpResponse::Status {
            code: StatusCode::Failure,
            ..
        }
    ));

    // Malformed payload returns BadMessage.
    assert!(matches!(
        sess.handle_request(SftpRequest::Extended {
            id: 24,
            request: "hardlink@openssh.com".to_owned(),
            payload: vec![0, 0],
        }),
        SftpResponse::Status {
            code: StatusCode::BadMessage,
            ..
        }
    ));

    // 2. statvfs@openssh.com returns 88-byte (11 x u64) ExtendedReply on Unix.
    let mut sv_payload = Vec::new();
    write_string(&mut sv_payload, "/");
    let sv_resp = sess.handle_request(SftpRequest::Extended {
        id: 25,
        request: "statvfs@openssh.com".to_owned(),
        payload: sv_payload,
    });
    #[cfg(unix)]
    match sv_resp {
        SftpResponse::ExtendedReply { id: 25, payload } => {
            assert_eq!(payload.len(), 88);
            let mut r = PacketReader::new(&payload);
            let f_bsize = r.read_u64().unwrap();
            let f_frsize = r.read_u64().unwrap();
            let _f_blocks = r.read_u64().unwrap();
            let _f_bfree = r.read_u64().unwrap();
            let _f_bavail = r.read_u64().unwrap();
            let _f_files = r.read_u64().unwrap();
            let _f_ffree = r.read_u64().unwrap();
            let _f_favail = r.read_u64().unwrap();
            let _f_fsid = r.read_u64().unwrap();
            let _f_flag = r.read_u64().unwrap();
            let f_namemax = r.read_u64().unwrap();
            assert!(f_bsize > 0);
            assert!(f_frsize > 0);
            assert!(f_namemax > 0);
            assert!(r.remaining().is_empty());
        }
        other => panic!("unexpected statvfs reply: {other:?}"),
    }
    #[cfg(not(unix))]
    assert!(matches!(
        sv_resp,
        SftpResponse::Status {
            code: StatusCode::OpUnsupported,
            ..
        }
    ));

    // Malformed statvfs payload returns BadMessage.
    assert!(matches!(
        sess.handle_request(SftpRequest::Extended {
            id: 26,
            request: "statvfs@openssh.com".to_owned(),
            payload: vec![],
        }),
        SftpResponse::Status {
            code: StatusCode::BadMessage,
            ..
        }
    ));
}
