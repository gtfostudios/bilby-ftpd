//! Stateful FTP/FTPS control-channel session engine implementing RFC 959, 2228, 2428, 2640,
//! 3659, and 4217 backed by `dinkyftp-core`, `dinkyftp-defender`, and `dinkyftp-vfs`.

#![forbid(unsafe_code)]

use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use dinkyftp_core::acl::Permissions;
use dinkyftp_core::auth::verify_password;
use dinkyftp_core::config::{ServerConfig, UserConfig};
use dinkyftp_core::store::UserDirectory;
use dinkyftp_defender::{
    is_safe_active_data_target, BandwidthLimiter, Defender, ViolationContext, REASON_AUTH_FAIL,
    REASON_FTP_BOUNCE, REASON_PLAINTEXT_AUTH,
};
use dinkyftp_vfs::{QuotaTracker, VfsError, VirtualFs, VirtualMount};
use dinkyftp_sec::hash::HashAlgorithm;

use crate::protocol::{format_mlsx_entry, format_utc_yyyymmddhhmmss, FtpCommand, FtpReply};

/// Data channel protection level (RFC 2228 / 4217).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DataProtection {
    Clear,
    Private,
}

/// Side-effect requested by the control state machine for the async transport layer to execute.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionAction {
    /// Reply only; stay on control loop.
    Reply(FtpReply),
    /// Send reply (`234`), then immediately upgrade control connection to TLS 1.3 (`rustls`).
    UpgradeTls(FtpReply),
    /// Open passive data listener and reply with `227`/`229`.
    OpenPassive { extended: bool },
    /// Execute a data-channel transfer using the already-prepared passive/active endpoint.
    DataTransfer(DataTransferOp),
    /// Send reply (`221`) and close connection cleanly.
    Close(FtpReply),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DataTransferOp {
    List {
        virtual_path: String,
        mlsd: bool,
        names_only: bool,
    },
    Retr {
        virtual_path: String,
        offset: u64,
    },
    Stor {
        virtual_path: String,
    },
}

/// Stateful per-connection FTP/FTPS control-channel state machine.
pub struct FtpControlSession {
    config: Arc<ServerConfig>,
    users: Arc<UserDirectory>,
    defender: Arc<Defender>,
    peer_ip: IpAddr,
    proxied: bool,
    tls_active: bool,
    pbsz_set: bool,
    data_prot: DataProtection,
    pending_user: Option<String>,
    authed_user: Option<UserConfig>,
    upload_limiter: Option<BandwidthLimiter>,
    download_limiter: Option<BandwidthLimiter>,
    vfs: Option<VirtualFs>,
    cwd: String,
    rename_from: Option<String>,
    rest_offset: u64,
    hash_algo: HashAlgorithm,
    active_target: Option<SocketAddr>,
}

impl FtpControlSession {
    #[must_use]
    pub fn new(
        config: Arc<ServerConfig>,
        users: Arc<UserDirectory>,
        defender: Arc<Defender>,
        peer_ip: IpAddr,
        tls_active: bool,
    ) -> Self {
        Self {
            config,
            users,
            defender,
            peer_ip,
            proxied: false,
            tls_active,
            pbsz_set: false,
            data_prot: if tls_active {
                DataProtection::Private
            } else {
                DataProtection::Clear
            },
            pending_user: None,
            authed_user: None,
            upload_limiter: None,
            download_limiter: None,
            vfs: None,
            cwd: "/".to_owned(),
            rename_from: None,
            rest_offset: 0,
            hash_algo: HashAlgorithm::Sha256,
            active_target: None,
        }
    }

    #[must_use]
    pub fn with_proxied(mut self, proxied: bool) -> Self {
        self.proxied = proxied;
        self
    }

    #[must_use]
    pub const fn is_proxied(&self) -> bool {
        self.proxied
    }

    pub fn mark_tls_active(&mut self) {
        self.tls_active = true;
    }

    #[must_use]
    pub const fn is_tls_active(&self) -> bool {
        self.tls_active
    }

    #[must_use]
    pub const fn data_protection(&self) -> DataProtection {
        self.data_prot
    }

    #[must_use]
    pub const fn peer_ip(&self) -> IpAddr {
        self.peer_ip
    }

    #[must_use]
    pub fn config(&self) -> &ServerConfig {
        &self.config
    }

    #[must_use]
    pub fn authed_username(&self) -> Option<&str> {
        self.authed_user.as_ref().map(|u| u.username.as_str())
    }

    #[must_use]
    pub fn upload_limiter(&self) -> Option<&BandwidthLimiter> {
        self.upload_limiter.as_ref()
    }

    #[must_use]
    pub fn download_limiter(&self) -> Option<&BandwidthLimiter> {
        self.download_limiter.as_ref()
    }

    #[must_use]
    pub fn vfs_mut(&mut self) -> Option<&mut VirtualFs> {
        self.vfs.as_mut()
    }

    #[must_use]
    pub fn vfs(&self) -> Option<&VirtualFs> {
        self.vfs.as_ref()
    }

    #[must_use]
    pub fn active_target(&self) -> Option<SocketAddr> {
        self.active_target
    }

    /// Resolve a relative or absolute FTP path against the session's `cwd`.
    #[must_use]
    pub fn resolve_virtual(&self, arg: &str) -> String {
        if arg.starts_with('/') {
            arg.to_owned()
        } else if self.cwd == "/" {
            format!("/{arg}")
        } else {
            format!("{}/{arg}", self.cwd)
        }
    }

    /// Process a parsed `FtpCommand` and return the `SessionAction` for the transport layer.
    pub fn handle_command(&mut self, cmd: FtpCommand) -> SessionAction {
        if self.defender.is_banned(self.peer_ip) {
            return SessionAction::Close(FtpReply::single(421, "Service not available."));
        }

        match cmd {
            FtpCommand::Quit => SessionAction::Close(FtpReply::single(221, "Goodbye.")),
            FtpCommand::Noop => SessionAction::Reply(FtpReply::single(200, "NOOP ok.")),
            FtpCommand::Syst => SessionAction::Reply(FtpReply::single(215, "UNIX Type: L8")),
            FtpCommand::Feat => SessionAction::Reply(FtpReply::multiline(
                211,
                vec![
                    "Features:".to_owned(),
                    "AUTH TLS".to_owned(),
                    "PBSZ".to_owned(),
                    "PROT".to_owned(),
                    "EPSV".to_owned(),
                    "PASV".to_owned(),
                    "UTF8".to_owned(),
                    "SIZE".to_owned(),
                    "MDTM".to_owned(),
                    "REST STREAM".to_owned(),
                    "MLST type*;size*;modify*;".to_owned(),
                    "HASH SHA-256*;SHA-512;SHA-1;MD5;BLAKE3".to_owned(),
                    "End".to_owned(),
                ],
            )),
            FtpCommand::Auth(mech) => {
                if self.tls_active {
                    return SessionAction::Reply(FtpReply::single(503, "TLS already active."));
                }
                if mech == "TLS" || mech == "TLS-C" {
                    SessionAction::UpgradeTls(FtpReply::single(234, "Proceed with negotiation."))
                } else {
                    SessionAction::Reply(FtpReply::single(504, "Unsupported AUTH mechanism."))
                }
            }
            FtpCommand::Ccc => {
                self.defender.record_violation_with_context(
                    self.peer_ip,
                    2,
                    ViolationContext {
                        user: self.authed_username().or(self.pending_user.as_deref()),
                        reason: REASON_PLAINTEXT_AUTH,
                        proxied: self.proxied,
                    },
                );
                SessionAction::Reply(FtpReply::single(
                    534,
                    "Clear command channel disabled for security.",
                ))
            }
            FtpCommand::Pbsz(sz) => {
                if !self.tls_active {
                    return SessionAction::Reply(FtpReply::single(503, "Use AUTH TLS first."));
                }
                if sz != 0 {
                    return SessionAction::Reply(FtpReply::single(501, "PBSZ must be 0 for TLS."));
                }
                self.pbsz_set = true;
                SessionAction::Reply(FtpReply::single(200, "PBSZ=0"))
            }
            FtpCommand::Prot(level) => {
                if !self.tls_active || !self.pbsz_set {
                    return SessionAction::Reply(FtpReply::single(
                        503,
                        "Use AUTH TLS and PBSZ 0 first.",
                    ));
                }
                match level.as_str() {
                    "P" => {
                        self.data_prot = DataProtection::Private;
                        SessionAction::Reply(FtpReply::single(
                            200,
                            "Protection level set to Private.",
                        ))
                    }
                    "C" if self.config.ftps.allow_plaintext_ftp => {
                        self.data_prot = DataProtection::Clear;
                        SessionAction::Reply(FtpReply::single(
                            200,
                            "Protection level set to Clear.",
                        ))
                    }
                    "C" => SessionAction::Reply(FtpReply::single(
                        534,
                        "Cleartext data channel prohibited; use PROT P.",
                    )),
                    _ => {
                        SessionAction::Reply(FtpReply::single(536, "Unsupported protection level."))
                    }
                }
            }
            FtpCommand::Opts(arg) => self.handle_opts(&arg),
            FtpCommand::User(username) => {
                if !self.tls_active && !self.config.ftps.allow_plaintext_ftp {
                    self.defender.record_violation_with_context(
                        self.peer_ip,
                        2,
                        ViolationContext {
                            user: Some(&username),
                            reason: REASON_PLAINTEXT_AUTH,
                            proxied: self.proxied,
                        },
                    );
                    return SessionAction::Reply(FtpReply::single(
                        530,
                        "TLS required before authentication; issue AUTH TLS first.",
                    ));
                }
                self.pending_user = Some(username);
                self.authed_user = None;
                self.upload_limiter = None;
                self.download_limiter = None;
                self.vfs = None;
                SessionAction::Reply(FtpReply::single(331, "Please specify the password."))
            }
            FtpCommand::Pass(password) => self.handle_pass(&password),
            FtpCommand::Rein => {
                self.pending_user = None;
                self.authed_user = None;
                self.upload_limiter = None;
                self.download_limiter = None;
                self.vfs = None;
                self.cwd = "/".to_owned();
                self.rename_from = None;
                self.rest_offset = 0;
                SessionAction::Reply(FtpReply::single(220, "Service ready for new user."))
            }
            other => {
                if self.vfs.is_none() {
                    return SessionAction::Reply(FtpReply::single(530, "Not logged in."));
                }
                self.handle_authed(other)
            }
        }
    }

    fn handle_opts(&mut self, arg: &str) -> SessionAction {
        let upper = arg.trim().to_ascii_uppercase();
        if upper == "UTF8 ON" || upper == "UTF8" {
            return SessionAction::Reply(FtpReply::single(200, "UTF8 mode enabled."));
        }
        if let Some(algo_name) = upper.strip_prefix("HASH ") {
            if let Some(algo) = HashAlgorithm::from_name(algo_name) {
                self.hash_algo = algo;
                return SessionAction::Reply(FtpReply::single(
                    200,
                    format!("HASH algorithm set to {}", algo.as_rfc_str()),
                ));
            }
            return SessionAction::Reply(FtpReply::single(501, "Unsupported HASH algorithm."));
        }
        SessionAction::Reply(FtpReply::single(501, "Option not understood."))
    }

    fn handle_pass(&mut self, password: &str) -> SessionAction {
        if !self.tls_active && !self.config.ftps.allow_plaintext_ftp {
            self.defender.record_violation_with_context(
                self.peer_ip,
                2,
                ViolationContext {
                    user: self.pending_user.as_deref(),
                    reason: REASON_PLAINTEXT_AUTH,
                    proxied: self.proxied,
                },
            );
            return SessionAction::Reply(FtpReply::single(
                530,
                "TLS required before authentication.",
            ));
        }
        let Some(username) = self.pending_user.take() else {
            return SessionAction::Reply(FtpReply::single(503, "Login with USER first."));
        };

        if let Some(user) = self.users.get_user(&username) {
            if verify_password(&user, self.peer_ip, password).is_ok() {
                if let Ok(vfs) = build_vfs_for_user(&user) {
                    self.upload_limiter = build_bandwidth_limiter(user.quota.upload_bandwidth_kbps);
                    self.download_limiter =
                        build_bandwidth_limiter(user.quota.download_bandwidth_kbps);
                    self.authed_user = Some(user);
                    self.vfs = Some(vfs);
                    self.cwd = "/".to_owned();
                    return SessionAction::Reply(FtpReply::single(230, "Login successful."));
                }
            }
        }
        self.defender.record_violation_with_context(
            self.peer_ip,
            1,
            ViolationContext {
                user: Some(&username),
                reason: REASON_AUTH_FAIL,
                proxied: self.proxied,
            },
        );
        SessionAction::Reply(FtpReply::single(530, "Login incorrect."))
    }

    fn require_protected_data(&self) -> Option<FtpReply> {
        if self.tls_active && self.data_prot != DataProtection::Private {
            return Some(FtpReply::single(
                522,
                "Data connection must be encrypted; issue PBSZ 0 and PROT P.",
            ));
        }
        None
    }

    fn handle_authed(&mut self, cmd: FtpCommand) -> SessionAction {
        match cmd {
            FtpCommand::Type(t) => match t.as_str() {
                "I" | "A" | "A N" => {
                    SessionAction::Reply(FtpReply::single(200, format!("Type set to {t}.")))
                }
                _ => SessionAction::Reply(FtpReply::single(504, "Unsupported TYPE.")),
            },
            FtpCommand::Mode(m) if m == "S" => {
                SessionAction::Reply(FtpReply::single(200, "Mode set to S."))
            }
            FtpCommand::Stru(s) if s == "F" => {
                SessionAction::Reply(FtpReply::single(200, "Structure set to F."))
            }
            FtpCommand::Pwd => SessionAction::Reply(FtpReply::single(
                257,
                format!("\"{}\" is the current directory.", self.cwd),
            )),
            FtpCommand::Cwd(target) => {
                let candidate = self.resolve_virtual(&target);
                let vfs = self.vfs.as_ref().expect("authed");
                match vfs.resolve_existing(&candidate, Permissions::LIST) {
                    Ok(phys) if phys.is_dir() => {
                        if let Ok(norm) = vfs.normalize_virtual_path(&candidate) {
                            self.cwd = norm;
                        }
                        SessionAction::Reply(FtpReply::single(
                            250,
                            "Directory successfully changed.",
                        ))
                    }
                    _ => SessionAction::Reply(FtpReply::single(550, "Failed to change directory.")),
                }
            }
            FtpCommand::Cdup => {
                if self.cwd != "/" {
                    if let Some((parent, _)) = self.cwd.rsplit_once('/') {
                        self.cwd = if parent.is_empty() {
                            "/".to_owned()
                        } else {
                            parent.to_owned()
                        };
                    }
                }
                SessionAction::Reply(FtpReply::single(250, "Directory successfully changed."))
            }
            FtpCommand::Pasv => SessionAction::OpenPassive { extended: false },
            FtpCommand::Epsv(_) => SessionAction::OpenPassive { extended: true },
            FtpCommand::Port(addr) | FtpCommand::Eprt(addr) => {
                if !self.config.ftps.allow_active_mode {
                    return SessionAction::Reply(FtpReply::single(
                        502,
                        "Active mode disabled for security; use PASV or EPSV.",
                    ));
                }
                if !is_safe_active_data_target(self.peer_ip, addr.ip(), false) {
                    self.defender.record_violation_with_context(
                        self.peer_ip,
                        3,
                        ViolationContext {
                            user: self.authed_username(),
                            reason: REASON_FTP_BOUNCE,
                            proxied: self.proxied,
                        },
                    );
                    return SessionAction::Reply(FtpReply::single(
                        501,
                        "Illegal active data address rejected.",
                    ));
                }
                self.active_target = Some(addr);
                SessionAction::Reply(FtpReply::single(200, "Active data endpoint accepted."))
            }
            FtpCommand::Size(arg) => {
                let path = self.resolve_virtual(&arg);
                let vfs = self.vfs.as_ref().expect("authed");
                match vfs.resolve_existing(&path, Permissions::READ) {
                    Ok(phys) => match fs::metadata(phys) {
                        Ok(m) if m.is_file() => {
                            SessionAction::Reply(FtpReply::single(213, m.len().to_string()))
                        }
                        _ => SessionAction::Reply(FtpReply::single(550, "Not a regular file.")),
                    },
                    Err(e) => SessionAction::Reply(vfs_err_to_reply(e)),
                }
            }
            FtpCommand::Mdtm(arg) => {
                let path = self.resolve_virtual(&arg);
                let vfs = self.vfs.as_ref().expect("authed");
                match vfs.resolve_existing(&path, Permissions::READ) {
                    Ok(phys) => match fs::metadata(phys)
                        .and_then(|m| m.modified())
                        .ok()
                        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    {
                        Some(d) => SessionAction::Reply(FtpReply::single(
                            213,
                            format_utc_yyyymmddhhmmss(d.as_secs()),
                        )),
                        None => {
                            SessionAction::Reply(FtpReply::single(550, "Unable to read mtime."))
                        }
                    },
                    Err(e) => SessionAction::Reply(vfs_err_to_reply(e)),
                }
            }
            FtpCommand::Mlst(arg) => {
                let target = arg.as_deref().unwrap_or(&self.cwd);
                let path = self.resolve_virtual(target);
                let vfs = self.vfs.as_ref().expect("authed");
                match vfs.resolve_existing(&path, Permissions::LIST) {
                    Ok(phys) => match fs::metadata(phys) {
                        Ok(meta) => SessionAction::Reply(FtpReply::multiline(
                            250,
                            vec![
                                format!("Listing {path}"),
                                format_mlsx_entry(&path, &meta),
                                "End".to_owned(),
                            ],
                        )),
                        Err(_) => SessionAction::Reply(FtpReply::single(550, "Stat failed.")),
                    },
                    Err(e) => SessionAction::Reply(vfs_err_to_reply(e)),
                }
            }
            FtpCommand::Hash(arg) => self.handle_hash(self.hash_algo, &arg),
            FtpCommand::XHash(algo, arg) => self.handle_hash(algo, &arg),
            FtpCommand::Rest(offset) => {
                self.rest_offset = offset;
                SessionAction::Reply(FtpReply::single(
                    350,
                    format!("Restarting at {offset}. Send STORE or RETRIEVE."),
                ))
            }
            FtpCommand::List(arg) => {
                if let Some(err) = self.require_protected_data() {
                    return SessionAction::Reply(err);
                }
                let path = arg
                    .map(|a| self.resolve_virtual(&a))
                    .unwrap_or_else(|| self.cwd.clone());
                SessionAction::DataTransfer(DataTransferOp::List {
                    virtual_path: path,
                    mlsd: false,
                    names_only: false,
                })
            }
            FtpCommand::Nlst(arg) => {
                if let Some(err) = self.require_protected_data() {
                    return SessionAction::Reply(err);
                }
                let path = arg
                    .map(|a| self.resolve_virtual(&a))
                    .unwrap_or_else(|| self.cwd.clone());
                SessionAction::DataTransfer(DataTransferOp::List {
                    virtual_path: path,
                    mlsd: false,
                    names_only: true,
                })
            }
            FtpCommand::Mlsd(arg) => {
                if let Some(err) = self.require_protected_data() {
                    return SessionAction::Reply(err);
                }
                let path = arg
                    .map(|a| self.resolve_virtual(&a))
                    .unwrap_or_else(|| self.cwd.clone());
                SessionAction::DataTransfer(DataTransferOp::List {
                    virtual_path: path,
                    mlsd: true,
                    names_only: false,
                })
            }
            FtpCommand::Retr(arg) => {
                if let Some(err) = self.require_protected_data() {
                    return SessionAction::Reply(err);
                }
                let offset = std::mem::take(&mut self.rest_offset);
                let path = self.resolve_virtual(&arg);
                SessionAction::DataTransfer(DataTransferOp::Retr {
                    virtual_path: path,
                    offset,
                })
            }
            FtpCommand::Stor(arg) => {
                if let Some(err) = self.require_protected_data() {
                    return SessionAction::Reply(err);
                }
                self.rest_offset = 0;
                let path = self.resolve_virtual(&arg);
                SessionAction::DataTransfer(DataTransferOp::Stor { virtual_path: path })
            }
            FtpCommand::Dele(arg) => {
                let path = self.resolve_virtual(&arg);
                match self.vfs.as_mut().expect("authed").remove_file(&path) {
                    Ok(()) => SessionAction::Reply(FtpReply::single(250, "File deleted.")),
                    Err(e) => SessionAction::Reply(vfs_err_to_reply(e)),
                }
            }
            FtpCommand::Mkd(arg) => {
                let path = self.resolve_virtual(&arg);
                match self.vfs.as_ref().expect("authed").create_dir(&path) {
                    Ok(_) => {
                        SessionAction::Reply(FtpReply::single(257, format!("\"{path}\" created.")))
                    }
                    Err(e) => SessionAction::Reply(vfs_err_to_reply(e)),
                }
            }
            FtpCommand::Rmd(arg) => {
                let path = self.resolve_virtual(&arg);
                match self.vfs.as_ref().expect("authed").remove_dir(&path) {
                    Ok(()) => SessionAction::Reply(FtpReply::single(250, "Directory removed.")),
                    Err(e) => SessionAction::Reply(vfs_err_to_reply(e)),
                }
            }
            FtpCommand::Rnfr(arg) => {
                let path = self.resolve_virtual(&arg);
                match self
                    .vfs
                    .as_ref()
                    .expect("authed")
                    .resolve_existing(&path, Permissions::RENAME)
                {
                    Ok(_) => {
                        self.rename_from = Some(path);
                        SessionAction::Reply(FtpReply::single(350, "Ready for RNTO."))
                    }
                    Err(e) => SessionAction::Reply(vfs_err_to_reply(e)),
                }
            }
            FtpCommand::Rnto(arg) => {
                let Some(src) = self.rename_from.take() else {
                    return SessionAction::Reply(FtpReply::single(503, "RNFR required first."));
                };
                let dst = self.resolve_virtual(&arg);
                match self.vfs.as_ref().expect("authed").rename(&src, &dst, false) {
                    Ok(()) => SessionAction::Reply(FtpReply::single(250, "Rename successful.")),
                    Err(e) => SessionAction::Reply(vfs_err_to_reply(e)),
                }
            }
            _ => SessionAction::Reply(FtpReply::single(502, "Command not implemented.")),
        }
    }

    fn handle_hash(&self, algo: HashAlgorithm, arg: &str) -> SessionAction {
        let path = self.resolve_virtual(arg);
        let vfs = self.vfs.as_ref().expect("authed");
        match vfs.hash_file(&path, algo) {
            Ok(hex) => SessionAction::Reply(FtpReply::single(
                213,
                format!("{} 0-0 {hex} {path}", algo.as_rfc_str()),
            )),
            Err(e) => SessionAction::Reply(vfs_err_to_reply(e)),
        }
    }
}

/// Build a per-user `BandwidthLimiter` from a KiB/s limit (`0` = unlimited).
/// Burst is floored at 64 KiB so a single streaming chunk never deadlocks the GCRA bucket.
fn build_bandwidth_limiter(kbps: u32) -> Option<BandwidthLimiter> {
    if kbps == 0 {
        return None;
    }
    let bytes_per_sec = u64::from(kbps).saturating_mul(1024);
    let burst_bytes = (bytes_per_sec.min(u64::from(u32::MAX)) as u32).max(64 * 1024);
    Some(BandwidthLimiter::new(bytes_per_sec, burst_bytes, 64))
}

fn build_vfs_for_user(user: &UserConfig) -> std::io::Result<VirtualFs> {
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

fn vfs_err_to_reply(err: VfsError) -> FtpReply {
    match err {
        VfsError::PermissionDenied { .. } | VfsError::Path(_) => {
            FtpReply::single(550, "Permission denied.")
        }
        VfsError::QuotaExceeded { reason } => FtpReply::single(552, reason),
        VfsError::AlreadyExists(_) => FtpReply::single(550, "File already exists."),
        VfsError::Io(_) => FtpReply::single(550, "Requested action not taken."),
    }
}
