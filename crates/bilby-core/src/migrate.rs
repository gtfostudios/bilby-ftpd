//! Clean-room configuration and user converter for `bilby-ftpd migrate`.
//! Supports SFTPGo, ProFTPD, Pure-FTPd, OpenSSH `sshd_config`, and unFTP.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};

use serde::Serialize;
use serde_json::Value;

use crate::config::{QuotaConfig, ServerConfig, UserConfig, VirtualFolderConfig};

/// Supported source server formats for configuration/user migration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceFormat {
    Auto,
    SftpGo,
    ProFtpd,
    PureFtpd,
    OpenSsh,
    UnFtp,
}

impl SourceFormat {
    /// Parse a CLI format flag string.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" => Some(Self::Auto),
            "sftpgo" => Some(Self::SftpGo),
            "proftpd" => Some(Self::ProFtpd),
            "pure-ftpd" | "pureftpd" => Some(Self::PureFtpd),
            "openssh" | "sshd" => Some(Self::OpenSsh),
            "unftp" | "libunftp" => Some(Self::UnFtp),
            _ => None,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::SftpGo => "sftpgo",
            Self::ProFtpd => "proftpd",
            Self::PureFtpd => "pure-ftpd",
            Self::OpenSsh => "openssh",
            Self::UnFtp => "unftp",
        }
    }
}

/// Summary of a completed migration run (emitted by `--report-json`).
#[derive(Debug, Clone, Default, Serialize)]
pub struct MigrationReport {
    pub detected_format: String,
    pub migrated_users: usize,
    pub merged_existing_users: usize,
    pub migrated_folders: usize,
    pub warnings: Vec<String>,
}

/// Converted `ServerConfig` paired with its migration report.
#[derive(Debug, Clone)]
pub struct MigrationOutput {
    pub config: ServerConfig,
    pub report: MigrationReport,
}

#[derive(Debug, Serialize)]
struct UsersFileDoc<'a> {
    users: &'a [UserConfig],
}

/// Detect the source server format from config text and optional filename hint.
#[must_use]
pub fn detect_format(config_text: &str, path: Option<&Path>) -> SourceFormat {
    if let Some(name) = path
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        .map(str::to_ascii_lowercase)
    {
        if name.contains("sftpgo") {
            return SourceFormat::SftpGo;
        }
        if name.contains("proftpd") {
            return SourceFormat::ProFtpd;
        }
        if name.contains("pure-ftpd") || name.contains("pureftpd") {
            return SourceFormat::PureFtpd;
        }
        if name.contains("sshd_config") || name.contains("openssh") {
            return SourceFormat::OpenSsh;
        }
        if name.contains("unftp") {
            return SourceFormat::UnFtp;
        }
    }

    let trimmed = config_text.trim_start();
    if trimmed.starts_with('{')
        && (config_text.contains("\"sftpd\"")
            || config_text.contains("\"data_provider\"")
            || config_text.contains("\"ftpd\""))
    {
        return SourceFormat::SftpGo;
    }
    if config_text.contains("UNFTP_") {
        return SourceFormat::UnFtp;
    }
    if config_text.contains("ChrootEveryone")
        || config_text.contains("PassivePortRange")
        || config_text.contains("PureDB")
    {
        return SourceFormat::PureFtpd;
    }
    if config_text.contains("PassivePorts")
        || config_text.contains("DefaultRoot")
        || config_text.contains("TLSRSACertificateFile")
    {
        return SourceFormat::ProFtpd;
    }
    if config_text.contains("Subsystem")
        || config_text.contains("ChrootDirectory")
        || config_text.contains("Match User")
    {
        return SourceFormat::OpenSsh;
    }
    SourceFormat::SftpGo
}

/// Convert a source configuration (and optional user/data file) into a `bilby-ftpd` `ServerConfig`.
///
/// # Errors
/// Returns an error string on malformed input JSON or unparseable configuration directives.
pub fn migrate_from_str(
    format: SourceFormat,
    config_text: &str,
    data_text: Option<&str>,
    config_path: Option<&Path>,
) -> Result<MigrationOutput, String> {
    let resolved = if format == SourceFormat::Auto {
        detect_format(config_text, config_path)
    } else {
        format
    };

    let mut out = match resolved {
        SourceFormat::SftpGo => migrate_sftpgo(config_text, data_text)?,
        SourceFormat::ProFtpd => migrate_proftpd(config_text, data_text),
        SourceFormat::PureFtpd => migrate_pureftpd(config_text, data_text),
        SourceFormat::OpenSsh => migrate_openssh(config_text, data_text),
        SourceFormat::UnFtp => migrate_unftp(config_text, data_text)?,
        SourceFormat::Auto => unreachable!(),
    };
    out.report.detected_format = resolved.as_str().to_owned();
    out.report.migrated_users = out.config.users.len();
    Ok(out)
}

/// Merge existing `bilby-ftpd` users into `migrated` without clobbering active credentials.
/// Returns the number of existing users preserved or merged.
pub fn merge_existing_users(migrated: &mut Vec<UserConfig>, existing: Vec<UserConfig>) -> usize {
    let mut touched = 0usize;
    for ex in existing {
        if let Some(m) = migrated.iter_mut().find(|u| u.username == ex.username) {
            let migrated_is_placeholder =
                !m.enabled && m.password_hash.is_none() && m.public_keys.is_empty();
            if migrated_is_placeholder {
                let extra_keys = std::mem::take(&mut m.public_keys);
                let extra_allow = std::mem::take(&mut m.allowed_cidrs);
                let extra_deny = std::mem::take(&mut m.denied_cidrs);
                let extra_vfs = std::mem::take(&mut m.virtual_folders);
                *m = ex;
                dedup_extend(&mut m.public_keys, extra_keys);
                dedup_extend(&mut m.allowed_cidrs, extra_allow);
                dedup_extend(&mut m.denied_cidrs, extra_deny);
                merge_virtual_folders(&mut m.virtual_folders, extra_vfs);
            } else {
                if m.password_hash.is_none() {
                    m.password_hash = ex.password_hash;
                }
                dedup_extend(&mut m.public_keys, ex.public_keys);
                dedup_extend(&mut m.allowed_cidrs, ex.allowed_cidrs);
                dedup_extend(&mut m.denied_cidrs, ex.denied_cidrs);
                merge_virtual_folders(&mut m.virtual_folders, ex.virtual_folders);
            }
            touched += 1;
        } else {
            migrated.push(ex);
            touched += 1;
        }
    }
    migrated.sort_by(|a, b| a.username.cmp(&b.username));
    touched
}

/// Render `ServerConfig` into TOML, optionally splitting users out into a dedicated `users.toml`.
///
/// # Errors
/// Returns an error string if TOML serialization fails.
pub fn render_split_toml(
    cfg: &ServerConfig,
    users_file_path: Option<&Path>,
) -> Result<(String, Option<String>), String> {
    let mut main_cfg = cfg.clone();
    let users_toml = if let Some(path) = users_file_path {
        main_cfg.users_file = Some(path.to_path_buf());
        let doc = UsersFileDoc { users: &cfg.users };
        main_cfg.users.clear();
        Some(toml::to_string_pretty(&doc).map_err(|e| format!("users TOML encode error: {e}"))?)
    } else {
        None
    };
    let cfg_toml =
        toml::to_string_pretty(&main_cfg).map_err(|e| format!("config TOML encode error: {e}"))?;
    Ok((cfg_toml, users_toml))
}

fn is_supported_hash(hash: &str) -> bool {
    hash.starts_with("$argon2id$")
        || hash.starts_with("$apr1$")
        || hash.starts_with("{SHA}")
        || hash.starts_with("sha256$")
}

fn filter_password_hash(
    username: &str,
    raw: Option<&str>,
    warnings: &mut Vec<String>,
) -> Option<String> {
    let h = raw?.trim();
    if h.is_empty() || h == "*" || h == "!" || h == "x" {
        return None;
    }
    if is_supported_hash(h) {
        Some(h.to_owned())
    } else {
        warnings.push(format!(
            "user '{username}': unsupported password hash format dropped (reset with `bilby-ftpd hash-password`)"
        ));
        None
    }
}

fn format_bind(addr: &str, port: u16) -> String {
    let trimmed = addr.trim();
    if trimmed.is_empty() {
        format!("0.0.0.0:{port}")
    } else if trimmed.contains(':') && !trimmed.starts_with('[') {
        format!("[{trimmed}]:{port}")
    } else {
        format!("{trimmed}:{port}")
    }
}

fn dedup_extend(dst: &mut Vec<String>, items: Vec<String>) {
    let mut seen: HashSet<String> = dst.iter().cloned().collect();
    for item in items {
        let trimmed = item.trim();
        if !trimmed.is_empty() && seen.insert(trimmed.to_owned()) {
            dst.push(trimmed.to_owned());
        }
    }
}

fn merge_virtual_folders(dst: &mut Vec<VirtualFolderConfig>, extras: Vec<VirtualFolderConfig>) {
    for vf in extras {
        if !dst.iter().any(|e| e.virtual_path == vf.virtual_path) {
            dst.push(vf);
        }
    }
}

fn normalize_home(raw: &str) -> PathBuf {
    let cleaned = raw.trim();
    // Strip Pure-FTPd chroot marker `/./` (e.g. `/srv/ftp/alice/./` -> `/srv/ftp/alice`).
    let stripped = cleaned
        .split_once("/./")
        .map(|(prefix, _)| prefix)
        .unwrap_or(cleaned)
        .trim_end_matches('/');
    if stripped.is_empty() {
        PathBuf::from("/")
    } else {
        PathBuf::from(stripped)
    }
}

fn migrate_sftpgo(config_text: &str, data_text: Option<&str>) -> Result<MigrationOutput, String> {
    let doc: Value = serde_json::from_str(config_text)
        .map_err(|e| format!("invalid SFTPGo config JSON: {e}"))?;
    let mut cfg = ServerConfig::default();
    let mut warnings = Vec::new();

    // 1. SFTP listener
    if let Some(sftpd) = doc.get("sftpd") {
        let bindings = sftpd
            .get("bindings")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        if let Some(b) = bindings.first() {
            let port = b.get("port").and_then(Value::as_u64).unwrap_or(2222) as u16;
            let addr = b.get("address").and_then(Value::as_str).unwrap_or("");
            cfg.sftp.enabled = port > 0;
            if port > 0 {
                cfg.sftp.bind_addr = format_bind(addr, port);
            }
        } else {
            cfg.sftp.enabled = false;
        }
        if let Some(tries) = sftpd.get("max_auth_tries").and_then(Value::as_u64) {
            if tries > 0 {
                cfg.sftp.max_auth_tries = tries as u32;
            }
        }
        if let Some(idle_min) = sftpd.get("idle_timeout").and_then(Value::as_u64) {
            if idle_min > 0 {
                cfg.sftp.idle_timeout_secs = idle_min.saturating_mul(60);
            }
        }
        if let Some(hk) = sftpd
            .get("host_keys")
            .and_then(Value::as_array)
            .and_then(|arr| arr.first())
            .and_then(Value::as_str)
        {
            if !hk.trim().is_empty() {
                cfg.sftp.host_key_path = PathBuf::from(hk.trim());
            }
        }
    }

    // 2. FTPS listener (plaintext FTP always stays disabled)
    cfg.ftps.allow_plaintext_ftp = false;
    if let Some(ftpd) = doc.get("ftpd") {
        let bindings = ftpd
            .get("bindings")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        if let Some(b) = bindings.first() {
            let port = b.get("port").and_then(Value::as_u64).unwrap_or(2121) as u16;
            let addr = b.get("address").and_then(Value::as_str).unwrap_or("");
            let tls_mode = b.get("tls_mode").and_then(Value::as_u64).unwrap_or(1);
            cfg.ftps.enabled = port > 0;
            if port > 0 {
                cfg.ftps.bind_addr = format_bind(addr, port);
            }
            if tls_mode == 0 {
                warnings.push(
                    "SFTPGo ftpd had tls_mode=0 (plaintext); forced allow_plaintext_ftp=false"
                        .to_owned(),
                );
            } else if tls_mode == 2 {
                cfg.ftps.implicit_tls_port = Some(port);
            }
        } else {
            cfg.ftps.enabled = false;
        }
        if let Some(pr) = ftpd.get("passive_port_range") {
            let start = pr.get("start").and_then(Value::as_u64).unwrap_or(50_000) as u16;
            let end = pr.get("end").and_then(Value::as_u64).unwrap_or(50_100) as u16;
            if start > 0 && end >= start {
                cfg.ftps.passive_port_range = (start, end);
            }
        }
    } else {
        cfg.ftps.enabled = false;
    }

    // 3. Admin API listener
    if let Some(httpd) = doc.get("httpd") {
        let bindings = httpd
            .get("bindings")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        if let Some(b) = bindings.first() {
            let port = b.get("port").and_then(Value::as_u64).unwrap_or(8090) as u16;
            let addr = b
                .get("address")
                .and_then(Value::as_str)
                .unwrap_or("127.0.0.1");
            cfg.api.enabled = port > 0;
            cfg.api.legacy_v2_compat = true;
            if port > 0 {
                cfg.api.bind_addr = format_bind(addr, port);
            }
        }
    }

    // 4. Defender policy
    if let Some(def) = doc.get("defender") {
        if let Some(en) = def.get("enabled").and_then(Value::as_bool) {
            cfg.defender.enabled = en;
        }
        if let Some(t) = def.get("threshold").and_then(Value::as_u64) {
            if t > 0 {
                cfg.defender.ban_threshold = t as u32;
            }
        }
        if let Some(win_min) = def.get("observation_time").and_then(Value::as_u64) {
            if win_min > 0 {
                cfg.defender.observation_window_secs = win_min.saturating_mul(60);
            }
        }
        if let Some(ban_min) = def.get("ban_time").and_then(Value::as_u64) {
            if ban_min > 0 {
                cfg.defender.ban_duration_secs = ban_min.saturating_mul(60);
            }
        }
    }

    // Warn on unsupported WebDAV bindings
    if doc
        .get("webdavd")
        .and_then(|w| w.get("bindings"))
        .and_then(Value::as_array)
        .is_some_and(|arr| !arr.is_empty())
    {
        warnings.push(
            "SFTPGo webdavd bindings detected; WebDAV is not served by bilby-ftpd".to_owned(),
        );
    }

    // 5. Optional dumpdata JSON (users + folders)
    let mut migrated_folders = 0usize;
    if let Some(raw_data) = data_text.filter(|s| !s.trim().is_empty()) {
        let data: Value = serde_json::from_str(raw_data)
            .map_err(|e| format!("invalid SFTPGo dumpdata JSON: {e}"))?;
        let mut folder_map: BTreeMap<String, PathBuf> = BTreeMap::new();
        if let Some(folders) = data.get("folders").and_then(Value::as_array) {
            for f in folders {
                let name = f.get("name").and_then(Value::as_str).unwrap_or("").trim();
                let mapped = f
                    .get("mapped_path")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim();
                if !name.is_empty() && !mapped.is_empty() {
                    folder_map.insert(name.to_owned(), PathBuf::from(mapped));
                    migrated_folders += 1;
                }
            }
        }
        if let Some(users) = data.get("users").and_then(Value::as_array) {
            for u in users {
                let username = u
                    .get("username")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim();
                if username.is_empty() {
                    continue;
                }
                let home = u
                    .get("home_dir")
                    .and_then(Value::as_str)
                    .unwrap_or("/")
                    .trim();
                let enabled = u.get("status").and_then(Value::as_i64).unwrap_or(0) == 1;
                let password_hash = filter_password_hash(
                    username,
                    u.get("password").and_then(Value::as_str),
                    &mut warnings,
                );
                let public_keys: Vec<String> = u
                    .get("public_keys")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(ToOwned::to_owned)
                            .collect()
                    })
                    .unwrap_or_default();
                let perms_obj = u.get("permissions").and_then(Value::as_object);
                let root_perms = perms_obj
                    .and_then(|m| m.get("/"))
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .map(ToOwned::to_owned)
                            .collect::<Vec<_>>()
                    })
                    .filter(|v| !v.is_empty())
                    .unwrap_or_else(|| vec!["list".to_owned()]);
                let mut vfs = Vec::new();
                if let Some(arr) = u.get("virtual_folders").and_then(Value::as_array) {
                    for vf in arr {
                        let vp = vf
                            .get("virtual_path")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .trim();
                        if vp.is_empty() {
                            continue;
                        }
                        let inline = vf
                            .get("mapped_path")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .trim();
                        let fname = vf.get("name").and_then(Value::as_str).unwrap_or("").trim();
                        let phys = if !inline.is_empty() {
                            Some(PathBuf::from(inline))
                        } else {
                            folder_map.get(fname).cloned()
                        };
                        let Some(physical_path) = phys else {
                            warnings.push(format!(
                                "user '{username}': virtual folder '{vp}' skipped (missing mapped_path)"
                            ));
                            continue;
                        };
                        let permissions = perms_obj
                            .and_then(|m| m.get(vp))
                            .and_then(Value::as_array)
                            .map(|a| {
                                a.iter()
                                    .filter_map(Value::as_str)
                                    .map(ToOwned::to_owned)
                                    .collect::<Vec<_>>()
                            })
                            .filter(|v| !v.is_empty())
                            .unwrap_or_else(|| vec!["list".to_owned(), "download".to_owned()]);
                        vfs.push(VirtualFolderConfig {
                            virtual_path: vp.to_owned(),
                            physical_path,
                            permissions,
                        });
                    }
                }
                let filters = u.get("filters");
                let allowed_cidrs = filters
                    .and_then(|f| f.get("allowed_ip"))
                    .and_then(Value::as_array)
                    .map(|a| {
                        a.iter()
                            .filter_map(Value::as_str)
                            .map(ToOwned::to_owned)
                            .collect()
                    })
                    .unwrap_or_default();
                let denied_cidrs = filters
                    .and_then(|f| f.get("denied_ip"))
                    .and_then(Value::as_array)
                    .map(|a| {
                        a.iter()
                            .filter_map(Value::as_str)
                            .map(ToOwned::to_owned)
                            .collect()
                    })
                    .unwrap_or_default();
                let quota = QuotaConfig {
                    max_bytes: u.get("quota_size").and_then(Value::as_u64).unwrap_or(0),
                    max_files: u.get("quota_files").and_then(Value::as_u64).unwrap_or(0),
                    upload_bandwidth_kbps: u
                        .get("upload_bandwidth")
                        .and_then(Value::as_u64)
                        .unwrap_or(0) as u32,
                    download_bandwidth_kbps: u
                        .get("download_bandwidth")
                        .and_then(Value::as_u64)
                        .unwrap_or(0) as u32,
                };
                cfg.users.push(UserConfig {
                    username: username.to_owned(),
                    enabled,
                    home_dir: PathBuf::from(home),
                    password_hash,
                    public_keys,
                    permissions: root_perms,
                    allowed_cidrs,
                    denied_cidrs,
                    virtual_folders: vfs,
                    acl_rules: vec![],
                    quota,
                });
            }
        }
    }

    Ok(MigrationOutput {
        config: cfg,
        report: MigrationReport {
            migrated_folders,
            warnings,
            ..Default::default()
        },
    })
}

fn migrate_proftpd(config_text: &str, data_text: Option<&str>) -> MigrationOutput {
    let mut cfg = ServerConfig::default();
    cfg.sftp.enabled = false;
    cfg.ftps.enabled = true;
    cfg.ftps.allow_plaintext_ftp = false;

    let mut warnings = Vec::new();
    let mut host = "0.0.0.0".to_owned();
    let mut port = 21u16;

    for raw in config_text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(key) = parts.next() else {
            continue;
        };
        let rest: Vec<&str> = parts.collect();
        match key.to_ascii_lowercase().as_str() {
            "port" => {
                if let Some(p) = rest.first().and_then(|v| v.parse::<u16>().ok()) {
                    port = p;
                }
            }
            "defaultaddress" => {
                if let Some(a) = rest.first() {
                    host = (*a).to_owned();
                }
            }
            "passiveports" => {
                if let (Some(Ok(lo)), Some(Ok(hi))) = (
                    rest.first().map(|v| v.parse::<u16>()),
                    rest.get(1).map(|v| v.parse::<u16>()),
                ) {
                    cfg.ftps.passive_port_range = (lo, hi);
                }
            }
            "maxloginattempts" => {
                if let Some(Ok(n)) = rest.first().map(|v| v.parse::<u32>()) {
                    cfg.defender.ban_threshold = n;
                }
            }
            "timeoutidle" => {
                if let Some(Ok(secs)) = rest.first().map(|v| v.parse::<u64>()) {
                    cfg.sftp.idle_timeout_secs = secs;
                }
            }
            "tlsrsacertificatefile" => {
                if let Some(p) = rest.first() {
                    cfg.ftps.tls_cert_path = PathBuf::from(p.trim_matches('"'));
                }
            }
            "tlsrsacertificatekeyfile" => {
                if let Some(p) = rest.first() {
                    cfg.ftps.tls_key_path = PathBuf::from(p.trim_matches('"'));
                }
            }
            "tlsrequired" => {
                if rest.first().is_some_and(|v| v.eq_ignore_ascii_case("off")) {
                    warnings.push(
                        "ProFTPD TLSRequired off detected; forced allow_plaintext_ftp=false"
                            .to_owned(),
                    );
                }
            }
            "defaultroot" => {}
            "authuserfile" if data_text.is_none() => {
                warnings.push(format!(
                    "ProFTPD AuthUserFile referenced ({}); pass via --data to import users",
                    rest.join(" ")
                ));
            }
            _ => {}
        }
    }
    cfg.ftps.bind_addr = format_bind(&host, port);

    if let Some(raw_users) = data_text {
        for raw in raw_users.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let fields: Vec<&str> = line.split(':').collect();
            if fields.len() < 6 {
                warnings.push(format!("skipped malformed ProFTPD user line: '{line}'"));
                continue;
            }
            let username = fields[0].trim();
            let password_hash = filter_password_hash(username, Some(fields[1]), &mut warnings);
            cfg.users.push(UserConfig {
                username: username.to_owned(),
                enabled: true,
                home_dir: normalize_home(fields[5]),
                password_hash,
                public_keys: vec![],
                permissions: vec!["*".to_owned()],
                allowed_cidrs: vec![],
                denied_cidrs: vec![],
                virtual_folders: vec![],
                acl_rules: vec![],
                quota: QuotaConfig::default(),
            });
        }
    }

    MigrationOutput {
        config: cfg,
        report: MigrationReport {
            warnings,
            ..Default::default()
        },
    }
}

fn migrate_pureftpd(config_text: &str, data_text: Option<&str>) -> MigrationOutput {
    let mut cfg = ServerConfig::default();
    cfg.sftp.enabled = false;
    cfg.ftps.enabled = true;
    cfg.ftps.allow_plaintext_ftp = false;
    let mut warnings = Vec::new();

    for raw in config_text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(key) = parts.next() else {
            continue;
        };
        let rest: Vec<&str> = parts.collect();
        match key.to_ascii_lowercase().as_str() {
            "bind" => {
                if let Some(val) = rest.first() {
                    if let Some((addr, port_s)) = val.split_once(',') {
                        if let Ok(port) = port_s.parse::<u16>() {
                            cfg.ftps.bind_addr = format_bind(addr, port);
                        }
                    } else {
                        cfg.ftps.bind_addr = (*val).to_owned();
                    }
                }
            }
            "passiveportrange" => {
                if let (Some(Ok(lo)), Some(Ok(hi))) = (
                    rest.first().map(|v| v.parse::<u16>()),
                    rest.get(1).map(|v| v.parse::<u16>()),
                ) {
                    cfg.ftps.passive_port_range = (lo, hi);
                }
            }
            "tls" => {
                if let Some(mode) = rest.first() {
                    if mode == &"0" || mode == &"1" {
                        warnings.push(
                            "Pure-FTPd TLS mode allows plaintext; forced allow_plaintext_ftp=false"
                                .to_owned(),
                        );
                    }
                }
            }
            "certfile" => {
                if let Some(p) = rest.first() {
                    cfg.ftps.tls_cert_path = PathBuf::from(p);
                    cfg.ftps.tls_key_path = PathBuf::from(p);
                }
            }
            "maxidletime" => {
                if let Some(Ok(mins)) = rest.first().map(|v| v.parse::<u64>()) {
                    cfg.sftp.idle_timeout_secs = mins.saturating_mul(60);
                }
            }
            _ => {}
        }
    }

    if let Some(raw_users) = data_text {
        for raw in raw_users.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let fields: Vec<&str> = line.split(':').collect();
            if fields.len() < 6 {
                warnings.push(format!("skipped malformed Pure-FTPd user line: '{line}'"));
                continue;
            }
            let username = fields[0].trim();
            let password_hash = filter_password_hash(username, Some(fields[1]), &mut warnings);
            let ul_bw = fields
                .get(6)
                .and_then(|v| v.parse::<u32>().ok())
                .unwrap_or(0);
            let dl_bw = fields
                .get(7)
                .and_then(|v| v.parse::<u32>().ok())
                .unwrap_or(0);
            let max_files = fields
                .get(11)
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(0);
            let max_bytes = fields
                .get(12)
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(0);
            let allowed_cidrs = split_csv(fields.get(13).copied().unwrap_or(""));
            let denied_cidrs = split_csv(fields.get(14).copied().unwrap_or(""));
            cfg.users.push(UserConfig {
                username: username.to_owned(),
                enabled: true,
                home_dir: normalize_home(fields[5]),
                password_hash,
                public_keys: vec![],
                permissions: vec!["*".to_owned()],
                allowed_cidrs,
                denied_cidrs,
                virtual_folders: vec![],
                acl_rules: vec![],
                quota: QuotaConfig {
                    max_bytes,
                    max_files,
                    upload_bandwidth_kbps: ul_bw,
                    download_bandwidth_kbps: dl_bw,
                },
            });
        }
    }

    MigrationOutput {
        config: cfg,
        report: MigrationReport {
            warnings,
            ..Default::default()
        },
    }
}

fn split_csv(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

fn migrate_openssh(config_text: &str, data_text: Option<&str>) -> MigrationOutput {
    let mut cfg = ServerConfig::default();
    cfg.sftp.enabled = true;
    cfg.ftps.enabled = false;
    cfg.ftps.allow_plaintext_ftp = false;

    let mut warnings = Vec::new();
    let mut listen_addr = "0.0.0.0".to_owned();
    let mut port = 22u16;
    let mut active_match_users: Vec<String> = Vec::new();

    for raw in config_text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(key) = parts.next() else {
            continue;
        };
        let rest: Vec<&str> = parts.collect();
        match key.to_ascii_lowercase().as_str() {
            "port" if active_match_users.is_empty() => {
                if let Some(Ok(p)) = rest.first().map(|v| v.parse::<u16>()) {
                    port = p;
                }
            }
            "listenaddress" if active_match_users.is_empty() => {
                if let Some(a) = rest.first() {
                    listen_addr = (*a).to_owned();
                }
            }
            "hostkey" => {
                if let Some(p) = rest.first() {
                    cfg.sftp.host_key_path = PathBuf::from(p);
                }
            }
            "maxauthtries" => {
                if let Some(Ok(n)) = rest.first().map(|v| v.parse::<u32>()) {
                    cfg.sftp.max_auth_tries = n;
                }
            }
            "clientaliveinterval" => {
                if let Some(Ok(secs)) = rest.first().map(|v| v.parse::<u64>()) {
                    if secs > 0 {
                        cfg.sftp.idle_timeout_secs = secs;
                    }
                }
            }
            "match" => {
                active_match_users.clear();
                if rest.first().is_some_and(|t| t.eq_ignore_ascii_case("user")) {
                    if let Some(list) = rest.get(1) {
                        active_match_users = split_csv(list);
                    }
                }
            }
            "chrootdirectory" if !active_match_users.is_empty() => {
                let dir_tpl = rest.join(" ");
                for uname in &active_match_users {
                    let home = dir_tpl.replace("%u", uname);
                    if let Some(u) = cfg.users.iter_mut().find(|u| u.username == *uname) {
                        u.home_dir = PathBuf::from(home);
                    } else {
                        cfg.users.push(UserConfig {
                            username: uname.clone(),
                            enabled: true,
                            home_dir: PathBuf::from(home),
                            password_hash: None,
                            public_keys: vec![],
                            permissions: vec!["*".to_owned()],
                            allowed_cidrs: vec![],
                            denied_cidrs: vec![],
                            virtual_folders: vec![],
                            acl_rules: vec![],
                            quota: QuotaConfig::default(),
                        });
                    }
                }
            }
            _ => {}
        }
    }
    cfg.sftp.bind_addr = format_bind(&listen_addr, port);

    if let Some(keys_text) = data_text {
        let mut shared_keys = Vec::new();
        for raw in keys_text.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some((uname, key_line)) = line.split_once(':') {
                let trimmed_key = key_line.trim();
                if trimmed_key.starts_with("ssh-") || trimmed_key.starts_with("ecdsa-") {
                    if let Some(u) = cfg.users.iter_mut().find(|u| u.username == uname.trim()) {
                        u.public_keys.push(trimmed_key.to_owned());
                    } else {
                        warnings.push(format!(
                            "authorized key for unknown Match User '{}' skipped",
                            uname.trim()
                        ));
                    }
                    continue;
                }
            }
            shared_keys.push(line.to_owned());
        }
        if !shared_keys.is_empty() {
            for u in &mut cfg.users {
                dedup_extend(&mut u.public_keys, shared_keys.clone());
            }
        }
    }

    MigrationOutput {
        config: cfg,
        report: MigrationReport {
            warnings,
            ..Default::default()
        },
    }
}

fn migrate_unftp(config_text: &str, data_text: Option<&str>) -> Result<MigrationOutput, String> {
    let mut cfg = ServerConfig::default();
    cfg.sftp.enabled = false;
    cfg.ftps.enabled = true;
    cfg.ftps.allow_plaintext_ftp = false;
    let mut warnings = Vec::new();

    for raw in config_text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim().to_ascii_uppercase();
        let val = v.trim().trim_matches('"').trim_matches('\'');
        match key.as_str() {
            "UNFTP_BIND_ADDRESS" => cfg.ftps.bind_addr = val.to_owned(),
            "UNFTP_PASSIVE_PORTS" => {
                if let Some((lo_s, hi_s)) = val.split_once('-') {
                    if let (Ok(lo), Ok(hi)) =
                        (lo_s.trim().parse::<u16>(), hi_s.trim().parse::<u16>())
                    {
                        cfg.ftps.passive_port_range = (lo, hi);
                    }
                }
            }
            "UNFTP_FTPS_CERTS_FILE" => cfg.ftps.tls_cert_path = PathBuf::from(val),
            "UNFTP_FTPS_KEY_FILE" => cfg.ftps.tls_key_path = PathBuf::from(val),
            "UNFTP_IDLE_SESSION_TIMEOUT" => {
                if let Ok(secs) = val.parse::<u64>() {
                    cfg.sftp.idle_timeout_secs = secs;
                }
            }
            _ => {}
        }
    }

    if let Some(raw_data) = data_text.filter(|s| !s.trim().is_empty()) {
        let trimmed = raw_data.trim_start();
        if trimmed.starts_with('[') || trimmed.starts_with('{') {
            let doc: Value = serde_json::from_str(trimmed)
                .map_err(|e| format!("invalid unFTP users JSON: {e}"))?;
            let arr = if let Some(list) = doc.as_array() {
                list.clone()
            } else if let Some(list) = doc.get("users").and_then(Value::as_array) {
                list.clone()
            } else {
                vec![doc]
            };
            for u in arr {
                let username = u
                    .get("username")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim();
                if username.is_empty() {
                    continue;
                }
                let home = u
                    .get("home")
                    .or_else(|| u.get("home_dir"))
                    .and_then(Value::as_str)
                    .unwrap_or("/");
                let pw = filter_password_hash(
                    username,
                    u.get("password")
                        .or_else(|| u.get("password_hash"))
                        .and_then(Value::as_str),
                    &mut warnings,
                );
                cfg.users.push(UserConfig {
                    username: username.to_owned(),
                    enabled: true,
                    home_dir: normalize_home(home),
                    password_hash: pw,
                    public_keys: vec![],
                    permissions: vec!["*".to_owned()],
                    allowed_cidrs: vec![],
                    denied_cidrs: vec![],
                    virtual_folders: vec![],
                    acl_rules: vec![],
                    quota: QuotaConfig::default(),
                });
            }
        } else {
            for line in raw_data.lines() {
                let l = line.trim();
                if l.is_empty() || l.starts_with('#') {
                    continue;
                }
                if let Some((u, h)) = l.split_once(':') {
                    let username = u.trim();
                    let pw = filter_password_hash(username, Some(h.trim()), &mut warnings);
                    cfg.users.push(UserConfig {
                        username: username.to_owned(),
                        enabled: true,
                        home_dir: PathBuf::from(format!("/srv/ftp/{username}")),
                        password_hash: pw,
                        public_keys: vec![],
                        permissions: vec!["*".to_owned()],
                        allowed_cidrs: vec![],
                        denied_cidrs: vec![],
                        virtual_folders: vec![],
                        acl_rules: vec![],
                        quota: QuotaConfig::default(),
                    });
                }
            }
        }
    }

    Ok(MigrationOutput {
        config: cfg,
        report: MigrationReport {
            warnings,
            ..Default::default()
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn migrates_sftpgo_and_drops_bcrypt_with_warning() {
        let cfg = r#"{
            "sftpd": {"bindings": [{"port": 2222, "address": ""}], "max_auth_tries": 4, "idle_timeout": 10},
            "ftpd": {"bindings": [{"port": 2121, "address": "", "tls_mode": 0, "passive_port_range": {"start": 50000, "end": 50050}}]},
            "httpd": {"bindings": [{"port": 8090, "address": "127.0.0.1"}]},
            "webdavd": {"bindings": [{"port": 8091}]},
            "defender": {"enabled": true, "threshold": 6, "observation_time": 10, "ban_time": 20}
        }"#;
        let data = r#"{
            "folders": [{"name": "docs", "mapped_path": "/srv/docs"}],
            "users": [{
                "username": "alice",
                "status": 1,
                "home_dir": "/srv/homes/alice",
                "password": "$2a$10$unsupportedbcrypthashplaceholder",
                "public_keys": ["ssh-ed25519 AAAAC3Nza alice@dev"],
                "permissions": {"/": ["list"], "/docs": ["list", "download"]},
                "virtual_folders": [{"name": "docs", "virtual_path": "/docs"}],
                "filters": {"allowed_ip": ["10.0.0.0/8"]},
                "quota_size": 1024
            }]
        }"#;
        let out = migrate_from_str(SourceFormat::Auto, cfg, Some(data), None).unwrap();
        assert_eq!(out.report.detected_format, "sftpgo");
        assert_eq!(out.config.sftp.bind_addr, "0.0.0.0:2222");
        assert_eq!(out.config.sftp.max_auth_tries, 4);
        assert_eq!(out.config.sftp.idle_timeout_secs, 600);
        assert!(!out.config.ftps.allow_plaintext_ftp);
        assert_eq!(out.config.defender.ban_threshold, 6);
        assert_eq!(out.report.migrated_folders, 1);
        assert_eq!(out.config.users[0].password_hash, None);
        assert_eq!(
            out.config.users[0].virtual_folders[0].physical_path,
            PathBuf::from("/srv/docs")
        );
        assert!(out
            .report
            .warnings
            .iter()
            .any(|w| w.contains("unsupported password hash")));
        assert!(out.report.warnings.iter().any(|w| w.contains("webdavd")));

        let (main_toml, users_toml) =
            render_split_toml(&out.config, Some(Path::new("/etc/bilby-ftpd/users.toml"))).unwrap();
        assert!(ServerConfig::from_toml_str(&main_toml).is_ok());
        assert!(users_toml.unwrap().contains("alice"));
    }

    #[test]
    fn migrates_proftpd_pureftpd_openssh_and_unftp() {
        let pro = "Port 2121\nPassivePorts 50100 50200\nTLSRequired off\nMaxLoginAttempts 3\n";
        let pro_users = "bob:$apr1$abc$def:1001:1001:Bob:/srv/bob:/bin/false\n";
        let pro_out = migrate_from_str(SourceFormat::Auto, pro, Some(pro_users), None).unwrap();
        assert_eq!(pro_out.report.detected_format, "proftpd");
        assert!(!pro_out.config.ftps.allow_plaintext_ftp);
        assert_eq!(pro_out.config.ftps.passive_port_range, (50100, 50200));
        assert_eq!(
            pro_out.config.users[0].password_hash.as_deref(),
            Some("$apr1$abc$def")
        );

        let pure = "Bind 127.0.0.1,2121\nPassivePortRange 40000 40010\nChrootEveryone yes\nTLS 2\n";
        let pure_users =
            "carol:{SHA}abc:1002:1002::/srv/carol/./:100:200:0:0:2:50:10000:10.0.0.0/8:\n";
        let pure_out = migrate_from_str(SourceFormat::Auto, pure, Some(pure_users), None).unwrap();
        assert_eq!(pure_out.report.detected_format, "pure-ftpd");
        assert_eq!(
            pure_out.config.users[0].home_dir,
            PathBuf::from("/srv/carol")
        );
        assert_eq!(pure_out.config.users[0].quota.max_bytes, 10000);
        assert_eq!(pure_out.config.users[0].allowed_cidrs, vec!["10.0.0.0/8"]);

        let sshd = "Port 2222\nMaxAuthTries 2\nSubsystem sftp internal-sftp\nMatch User dave\n  ChrootDirectory /srv/sftp/%u\n";
        let keys = "dave: ssh-ed25519 AAAAC3Nza dave@box\n";
        let ssh_out = migrate_from_str(SourceFormat::Auto, sshd, Some(keys), None).unwrap();
        assert_eq!(ssh_out.report.detected_format, "openssh");
        assert!(ssh_out.config.sftp.enabled && !ssh_out.config.ftps.enabled);
        assert_eq!(
            ssh_out.config.users[0].home_dir,
            PathBuf::from("/srv/sftp/dave")
        );
        assert_eq!(ssh_out.config.users[0].public_keys.len(), 1);

        let unftp = "UNFTP_BIND_ADDRESS=0.0.0.0:2121\nUNFTP_PASSIVE_PORTS=50000-50020\n";
        let unftp_users = r#"[{"username":"eve","home":"/srv/eve","password":"sha256$deadbeef"}]"#;
        let unftp_out =
            migrate_from_str(SourceFormat::Auto, unftp, Some(unftp_users), None).unwrap();
        assert_eq!(unftp_out.report.detected_format, "unftp");
        assert_eq!(unftp_out.config.ftps.passive_port_range, (50000, 50020));
        assert_eq!(unftp_out.config.users[0].username, "eve");
    }

    #[test]
    fn merge_existing_users_preserves_active_credentials_over_disabled_placeholder() {
        let mut migrated = vec![UserConfig {
            username: "alice".to_owned(),
            enabled: false,
            home_dir: PathBuf::from("/old/alice"),
            password_hash: None,
            public_keys: vec![],
            permissions: vec!["list".to_owned()],
            allowed_cidrs: vec!["10.0.0.0/8".to_owned()],
            denied_cidrs: vec![],
            virtual_folders: vec![],
            acl_rules: vec![],
            quota: QuotaConfig::default(),
        }];
        let existing = vec![UserConfig {
            username: "alice".to_owned(),
            enabled: true,
            home_dir: PathBuf::from("/home/alice"),
            password_hash: Some("$argon2id$keep".to_owned()),
            public_keys: vec!["ssh-ed25519 AAAAC3NzaKeep alice@box".to_owned()],
            permissions: vec!["*".to_owned()],
            allowed_cidrs: vec!["127.0.0.1/32".to_owned()],
            denied_cidrs: vec![],
            virtual_folders: vec![],
            acl_rules: vec![],
            quota: QuotaConfig::default(),
        }];
        let count = merge_existing_users(&mut migrated, existing);
        assert_eq!(count, 1);
        assert!(migrated[0].enabled);
        assert_eq!(migrated[0].password_hash.as_deref(), Some("$argon2id$keep"));
        assert_eq!(migrated[0].permissions, vec!["*"]);
        assert_eq!(
            migrated[0].allowed_cidrs,
            vec!["127.0.0.1/32", "10.0.0.0/8"]
        );
    }
}
