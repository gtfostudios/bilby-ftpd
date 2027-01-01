//! Strongly-typed TOML configuration schema for `bilby-ftpd`.
//! Security-first defaults: SFTP on, FTPS TLS 1.3 on with session resumption, plaintext FTP off.

#![forbid(unsafe_code)]

use std::io;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::acl::{CompiledAclRule, Permissions};

/// Top-level daemon configuration.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ServerConfig {
    pub sftp: SftpConfig,
    pub ftps: FtpsConfig,
    pub defender: DefenderConfig,
    pub api: ApiConfig,
    /// Optional external shared users TOML file (enables syncing one `users.toml` across a fleet).
    pub users_file: Option<PathBuf>,
    /// CIDRs of trusted reverse proxies allowed to send HAProxy PROXY Protocol v1/v2 headers.
    /// Empty by default (PROXY Protocol disabled so untrusted peers cannot spoof client IPs).
    pub trusted_proxy_cidrs: Vec<String>,
    pub users: Vec<UserConfig>,
}

#[derive(Debug, Default, Deserialize)]
struct SharedUsersFile {
    #[serde(default)]
    users: Vec<UserConfig>,
}

impl ServerConfig {
    /// Parse a TOML configuration string with secure defaults.
    ///
    /// # Errors
    /// Returns a `toml::de::Error` on malformed TOML.
    pub fn from_toml_str(input: &str) -> Result<Self, toml::de::Error> {
        toml::from_str(input)
    }

    /// Load a TOML configuration file and merge any referenced `users_file` entries.
    ///
    /// # Errors
    /// Returns an `io::Error` if either file cannot be read or fails TOML parsing.
    pub fn load_from_file(path: &std::path::Path) -> std::io::Result<Self> {
        let raw = std::fs::read_to_string(path)?;
        let mut cfg = Self::from_toml_str(&raw).map_err(std::io::Error::other)?;
        if let Some(ref uf) = cfg.users_file {
            if uf.exists() {
                let u_raw = std::fs::read_to_string(uf)?;
                let shared: SharedUsersFile =
                    toml::from_str(&u_raw).map_err(std::io::Error::other)?;
                for u in shared.users {
                    if !cfg
                        .users
                        .iter()
                        .any(|existing| existing.username == u.username)
                    {
                        cfg.users.push(u);
                    }
                }
            }
        }
        Ok(cfg)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SftpConfig {
    pub enabled: bool,
    pub bind_addr: String,
    pub host_key_path: PathBuf,
    pub max_auth_tries: u32,
    pub idle_timeout_secs: u64,
}

impl Default for SftpConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            bind_addr: "0.0.0.0:2222".to_owned(),
            host_key_path: PathBuf::from("/etc/bilby-ftpd/ssh_host_ed25519_key"),
            max_auth_tries: 3,
            idle_timeout_secs: 300,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct FtpsConfig {
    pub enabled: bool,
    pub bind_addr: String,
    pub implicit_tls_port: Option<u16>,
    pub allow_plaintext_ftp: bool,
    pub require_tls_session_resumption: bool,
    pub allow_active_mode: bool,
    pub passive_port_range: (u16, u16),
    pub tls_cert_path: PathBuf,
    pub tls_key_path: PathBuf,
}

impl Default for FtpsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            bind_addr: "0.0.0.0:2121".to_owned(),
            implicit_tls_port: None,
            allow_plaintext_ftp: false,
            require_tls_session_resumption: true,
            allow_active_mode: false,
            passive_port_range: (50_000, 50_100),
            tls_cert_path: PathBuf::from("/etc/bilby-ftpd/tls_cert.pem"),
            tls_key_path: PathBuf::from("/etc/bilby-ftpd/tls_key.pem"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DefenderConfig {
    pub enabled: bool,
    pub ban_threshold: u32,
    pub observation_window_secs: u64,
    pub ban_duration_secs: u64,
    pub max_tracked_ips: usize,
    pub exempt_cidrs: Vec<String>,
    /// Optional path to `sinbin`'s privileged Unix control socket (e.g. `/run/sinbin/control.sock`).
    /// Disabled by default (`None`); when set, Defender pushes strikes asynchronously via a
    /// bounded non-blocking queue without stalling hot FTP/SFTP paths.
    pub sinbin_socket: Option<PathBuf>,
    /// Minimum cooldown in seconds between duplicate `SINBIN_EVENT` emissions per `(ip, reason)`.
    pub event_rate_limit_secs: u64,
}

impl Default for DefenderConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            ban_threshold: 5,
            observation_window_secs: 900,
            ban_duration_secs: 1800,
            max_tracked_ips: 16_384,
            exempt_cidrs: vec!["127.0.0.1/8".to_owned(), "::1/128".to_owned()],
            sinbin_socket: None,
            event_rate_limit_secs: 1,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ApiConfig {
    pub enabled: bool,
    pub bind_addr: String,
    /// Enables the isolated legacy `/api/v2` HTTP compatibility layer alongside native `/api/v1`.
    #[serde(alias = "sftpgo_v2_compat")]
    pub legacy_v2_compat: bool,
}

impl Default for ApiConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            bind_addr: "127.0.0.1:8090".to_owned(),
            legacy_v2_compat: true,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct QuotaConfig {
    /// Maximum total bytes allowed (`0` = unlimited).
    pub max_bytes: u64,
    /// Maximum total file count allowed (`0` = unlimited).
    pub max_files: u64,
    /// Maximum upload throughput in KiB/s (`0` = unlimited).
    pub upload_bandwidth_kbps: u32,
    /// Maximum download throughput in KiB/s (`0` = unlimited).
    pub download_bandwidth_kbps: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VirtualFolderConfig {
    pub virtual_path: String,
    pub physical_path: PathBuf,
    #[serde(default = "default_read_only_tokens")]
    pub permissions: Vec<String>,
}

fn default_read_only_tokens() -> Vec<String> {
    vec!["list".to_owned(), "download".to_owned()]
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct AclRuleConfig {
    pub pattern: String,
    pub allow: Vec<String>,
    pub deny: Vec<String>,
}

impl AclRuleConfig {
    /// Compile this TOML ACL rule into a linear-time `O(n)` matcher.
    ///
    /// # Errors
    /// Returns an `io::Error` (`InvalidInput`) if the glob pattern is invalid or exceeds limits.
    pub fn compile(&self) -> io::Result<CompiledAclRule> {
        let allow = Permissions::from_tokens(self.allow.iter().map(String::as_str));
        let deny = Permissions::from_tokens(self.deny.iter().map(String::as_str));
        CompiledAclRule::new(&self.pattern, allow, deny)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserConfig {
    pub username: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub home_dir: PathBuf,
    #[serde(default)]
    pub password_hash: Option<String>,
    #[serde(default)]
    pub public_keys: Vec<String>,
    #[serde(default = "default_read_only_tokens")]
    pub permissions: Vec<String>,
    #[serde(default)]
    pub allowed_cidrs: Vec<String>,
    #[serde(default)]
    pub denied_cidrs: Vec<String>,
    #[serde(default)]
    pub virtual_folders: Vec<VirtualFolderConfig>,
    #[serde(default)]
    pub acl_rules: Vec<AclRuleConfig>,
    #[serde(default)]
    pub quota: QuotaConfig,
}

impl UserConfig {
    /// Compile all configured per-path ACL rules for this user.
    ///
    /// # Errors
    /// Returns an `io::Error` (`InvalidInput`) if any rule pattern fails compilation.
    pub fn compile_acl_rules(&self) -> io::Result<Vec<CompiledAclRule>> {
        self.acl_rules.iter().map(AclRuleConfig::compile).collect()
    }
}

const fn default_true() -> bool {
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_minimal_toml_with_secure_defaults() {
        let cfg = ServerConfig::from_toml_str(
            r#"
[sftp]
bind_addr = "127.0.0.1:2222"
"#,
        )
        .expect("parse toml");
        assert!(cfg.sftp.enabled);
        assert!(cfg.ftps.enabled);
        assert!(!cfg.ftps.allow_plaintext_ftp);
        assert!(cfg.ftps.require_tls_session_resumption);
        assert!(!cfg.ftps.allow_active_mode);
        assert!(cfg.defender.enabled);
        assert!(cfg.defender.sinbin_socket.is_none());
        assert_eq!(cfg.defender.event_rate_limit_secs, 1);

        let with_sock = ServerConfig::from_toml_str(
            r#"
[defender]
sinbin_socket = "/run/sinbin/control.sock"
event_rate_limit_secs = 5
"#,
        )
        .expect("parse defender sinbin_socket");
        assert_eq!(
            with_sock.defender.sinbin_socket,
            Some(PathBuf::from("/run/sinbin/control.sock"))
        );
        assert_eq!(with_sock.defender.event_rate_limit_secs, 5);
    }
}
