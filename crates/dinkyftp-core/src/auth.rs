//! Constant-time credential & IP-ACL authentication built on `dinkyftp-sec` and `dinkyftp-net`.

#![forbid(unsafe_code)]

use std::net::IpAddr;

use dinkyftp_net::cidr::{normalize_ip, CidrSet};
use dinkyftp_sec::auth::{hash_argon2id, verify_argon2id, verify_passfile_hash};
use dinkyftp_sec::ct::ct_eq_str;

use crate::config::UserConfig;

/// Outcome of an authentication attempt (intentionally opaque to clients to prevent enumeration).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthResult {
    Authenticated,
    Denied,
}

impl AuthResult {
    #[must_use]
    pub const fn is_ok(self) -> bool {
        matches!(self, Self::Authenticated)
    }
}

/// Checks whether `peer_ip` is permitted by `user`'s `denied_cidrs` and `allowed_cidrs`.
/// Deny rules always take precedence; empty `allowed_cidrs` permits any non-denied IP.
#[must_use]
pub fn is_ip_allowed_for_user(user: &UserConfig, peer_ip: IpAddr) -> bool {
    let ip = normalize_ip(peer_ip);
    if !user.denied_cidrs.is_empty() {
        let refs: Vec<&str> = user.denied_cidrs.iter().map(String::as_str).collect();
        if let Ok(deny_set) = CidrSet::from_entries(&refs) {
            if deny_set.contains(ip) {
                return false;
            }
        } else {
            // Fail closed on malformed CIDR rule.
            return false;
        }
    }
    if !user.allowed_cidrs.is_empty() {
        let refs: Vec<&str> = user.allowed_cidrs.iter().map(String::as_str).collect();
        match CidrSet::from_entries(&refs) {
            Ok(allow_set) => return allow_set.contains(ip),
            Err(_) => return false,
        }
    }
    true
}

/// Hash a plaintext password into a salted OWASP Argon2id PHC string (`$argon2id$...`).
///
/// # Errors
/// Returns an error string if Argon2id hashing fails.
pub fn hash_password(plaintext: &str) -> Result<String, String> {
    hash_argon2id(plaintext)
}

/// Verify a password against `user.password_hash` using `dinkyftp-sec` constant-time verifiers
/// (`$argon2id$`, `$apr1$`, `{SHA}`, and `sha256$<hex>`).
#[must_use]
pub fn verify_password(user: &UserConfig, peer_ip: IpAddr, candidate_password: &str) -> AuthResult {
    if !user.enabled || !is_ip_allowed_for_user(user, peer_ip) {
        return AuthResult::Denied;
    }
    let Some(stored) = user.password_hash.as_deref() else {
        return AuthResult::Denied;
    };
    if stored.starts_with("$argon2id$") {
        return if verify_argon2id(candidate_password, stored) {
            AuthResult::Authenticated
        } else {
            AuthResult::Denied
        };
    }
    if let Some(expected_hex) = stored.strip_prefix("sha256$") {
        let actual_hex = dinkyftp_sec::hash::sha256_hex(candidate_password.as_bytes());
        return if ct_eq_str(&actual_hex, expected_hex) {
            AuthResult::Authenticated
        } else {
            AuthResult::Denied
        };
    }
    if verify_passfile_hash(candidate_password, stored) {
        AuthResult::Authenticated
    } else {
        AuthResult::Denied
    }
}

/// Verify an authorized SSH public key line (key-type + base64 blob) in constant time.
#[must_use]
pub fn verify_public_key(
    user: &UserConfig,
    peer_ip: IpAddr,
    presented_key_blob: &str,
) -> AuthResult {
    if !user.enabled || !is_ip_allowed_for_user(user, peer_ip) {
        return AuthResult::Denied;
    }
    let presented = presented_key_blob.trim();
    if presented.is_empty() {
        return AuthResult::Denied;
    }
    for stored in &user.public_keys {
        // Compare `<key-type> <base64>` ignoring optional trailing comment.
        let normalized_stored = stored
            .split_whitespace()
            .take(2)
            .collect::<Vec<_>>()
            .join(" ");
        if !normalized_stored.is_empty() && ct_eq_str(&normalized_stored, presented) {
            return AuthResult::Authenticated;
        }
    }
    AuthResult::Denied
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use std::path::PathBuf;

    fn sample_user() -> UserConfig {
        UserConfig {
            username: "alice".to_owned(),
            enabled: true,
            home_dir: PathBuf::from("/tmp/alice"),
            password_hash: Some(format!("sha256${}", dinkyftp_sec::hash::sha256_hex(b"s3cret"))),
            public_keys: vec!["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey alice@host".to_owned()],
            permissions: vec!["*".to_owned()],
            allowed_cidrs: vec!["10.0.0.0/8".to_owned()],
            denied_cidrs: vec!["10.0.0.99/32".to_owned()],
            virtual_folders: vec![],
            acl_rules: vec![],
            quota: Default::default(),
        }
    }

    #[test]
    fn enforces_password_pubkey_and_cidr_rules() {
        let user = sample_user();
        let allowed_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5));
        let denied_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 99));
        let outside_ip = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));

        assert!(verify_password(&user, allowed_ip, "s3cret").is_ok());
        assert!(!verify_password(&user, allowed_ip, "wrong").is_ok());
        assert!(!verify_password(&user, denied_ip, "s3cret").is_ok());
        assert!(!verify_password(&user, outside_ip, "s3cret").is_ok());

        assert!(verify_public_key(
            &user,
            allowed_ip,
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey"
        )
        .is_ok());
        assert!(!verify_public_key(
            &user,
            denied_ip,
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey"
        )
        .is_ok());
    }
}
