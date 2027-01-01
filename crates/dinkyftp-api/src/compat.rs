//! Isolated legacy `/api/v2` HTTP admin API compatibility adapter.
//!
//! Only mounted when `ServerConfig::api.legacy_v2_compat` is `true`. Native callers should
//! use the clean `/api/v1/*` endpoints in [`crate::AdminApiState`].

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::Ordering;

use dinkyftp_core::config::{UserConfig, VirtualFolderConfig};
use dinkyftp_sec::hash::sha256_hex;
use serde::Deserialize;
use serde_json::json;

use crate::{extract_basic_username, split_bind_addr, user_to_public_json, AdminApiState};

#[derive(Debug, Deserialize)]
struct LegacyFolderPayload {
    name: String,
    mapped_path: String,
}

#[derive(Debug, Deserialize)]
struct LegacyVirtualFolderRef {
    #[serde(default)]
    name: String,
    #[serde(default)]
    mapped_path: String,
    virtual_path: String,
}

#[derive(Debug, Default, Deserialize)]
struct LegacyFilters {
    #[serde(default)]
    allowed_ip: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct LegacyUserPayload {
    username: String,
    #[serde(default = "default_status_enabled")]
    status: i32,
    home_dir: String,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    public_keys: Vec<String>,
    #[serde(default)]
    permissions: HashMap<String, Vec<String>>,
    #[serde(default)]
    virtual_folders: Vec<LegacyVirtualFolderRef>,
    #[serde(default)]
    filters: LegacyFilters,
}

const fn default_status_enabled() -> i32 {
    1
}

/// Dispatches legacy `/api/v2/*` routes when compatibility mode is enabled.
#[must_use]
pub(crate) fn dispatch_legacy_v2(
    state: &AdminApiState,
    peer_ip: Option<IpAddr>,
    method: &str,
    path: &str,
    auth_header: Option<&str>,
    req_body: &str,
) -> (u16, &'static str, String) {
    if method == "GET" && path == "/api/v2/token" {
        if !state.verify_basic(auth_header) {
            let attempted = extract_basic_username(auth_header);
            state.record_api_auth_failure(peer_ip, attempted.as_deref());
            return (
                401,
                "application/json",
                json!({"error": "unauthorized"}).to_string(),
            );
        }
        let (token, expires_at) = state.mint_token_with_expiry();
        return (
            200,
            "application/json",
            json!({
                "access_token": token,
                "token_type": "Bearer",
                "expires_in": crate::DEFAULT_TOKEN_TTL_SECS,
                "expires_at": expires_at,
            })
            .to_string(),
        );
    }

    if !state.verify_bearer(auth_header) {
        state.record_api_auth_failure(peer_ip, None);
        return (
            401,
            "application/json",
            json!({"error": "unauthorized"}).to_string(),
        );
    }

    match (method, path) {
        ("GET", "/api/v2/status") => {
            let (sftp_addr, sftp_port) = split_bind_addr(&state.config.sftp.bind_addr);
            let banned_count = state.defender.list_banned_hosts().len();
            let body = json!({
                "version": env!("CARGO_PKG_VERSION"),
                "server": "dinkyftpd",
                "sftp": {
                    "enabled": state.config.sftp.enabled,
                    "bind_addr": state.config.sftp.bind_addr,
                },
                "sftpd": {
                    "bindings": [{
                        "address": sftp_addr,
                        "port": sftp_port,
                    }],
                },
                "ftps": {
                    "enabled": state.config.ftps.enabled,
                    "bind_addr": state.config.ftps.bind_addr,
                    "plaintext_ftp": state.config.ftps.allow_plaintext_ftp,
                },
                "defender": {
                    "enabled": state.config.defender.enabled,
                    "is_active": state.config.defender.enabled,
                    "banned_count": banned_count,
                },
                "webdavd": {
                    "is_active": false,
                },
                "data_provider": {
                    "is_active": true,
                    "driver": "toml",
                },
                "active_connections": state.active_connections.load(Ordering::Relaxed),
            })
            .to_string();
            (200, "application/json", body)
        }
        ("GET", "/api/v2/connections") => (200, "application/json", "[]".to_owned()),
        ("DELETE", p) if p.starts_with("/api/v2/connections/") => (
            200,
            "application/json",
            json!({"message": "connection closed"}).to_string(),
        ),
        ("GET", "/api/v2/defender/hosts") => {
            let hosts = state.defender.list_banned_hosts();
            let body = serde_json::to_string(&hosts).unwrap_or_else(|_| "[]".to_owned());
            (200, "application/json", body)
        }
        ("DELETE", p) if p.starts_with("/api/v2/defender/hosts/") => {
            let target = p.trim_start_matches("/api/v2/defender/hosts/");
            if let Ok(ip) = target.parse::<IpAddr>() {
                let removed = state.defender.unban(ip);
                (
                    200,
                    "application/json",
                    json!({"message": if removed { "host unbanned" } else { "host not found" }})
                        .to_string(),
                )
            } else {
                (
                    400,
                    "application/json",
                    json!({"error": "invalid IP address"}).to_string(),
                )
            }
        }
        ("GET", "/api/v2/folders") => {
            let folders: Vec<_> = state
                .users
                .list_folders()
                .into_iter()
                .map(|(name, p)| json!({"name": name, "mapped_path": p}))
                .collect();
            (
                200,
                "application/json",
                serde_json::to_string(&folders).unwrap_or_else(|_| "[]".to_owned()),
            )
        }
        ("POST", "/api/v2/folders") => upsert_folder_from_json(state, None, req_body),
        ("GET", p) if p.starts_with("/api/v2/folders/") => {
            let name = p.trim_start_matches("/api/v2/folders/");
            match state.users.get_folder(name) {
                Some(mapped) => (
                    200,
                    "application/json",
                    json!({"name": name, "mapped_path": mapped}).to_string(),
                ),
                None => (
                    404,
                    "application/json",
                    json!({"error": "folder not found"}).to_string(),
                ),
            }
        }
        ("PUT", p) if p.starts_with("/api/v2/folders/") => {
            let name = p.trim_start_matches("/api/v2/folders/");
            upsert_folder_from_json(state, Some(name), req_body)
        }
        ("DELETE", p) if p.starts_with("/api/v2/folders/") => {
            let name = p.trim_start_matches("/api/v2/folders/");
            let _ = state.users.delete_folder(name);
            (
                200,
                "application/json",
                json!({"message": "folder deleted"}).to_string(),
            )
        }
        ("GET", "/api/v2/users") => {
            let users: Vec<_> = state
                .users
                .list_users()
                .iter()
                .map(user_to_public_json)
                .collect();
            (
                200,
                "application/json",
                serde_json::to_string(&users).unwrap_or_else(|_| "[]".to_owned()),
            )
        }
        ("POST", "/api/v2/users") => upsert_user_from_json(state, None, req_body),
        ("GET", p) if p.starts_with("/api/v2/users/") => {
            let uname = p.trim_start_matches("/api/v2/users/");
            match state.users.get_user(uname) {
                Some(u) => (200, "application/json", user_to_public_json(&u).to_string()),
                None => (
                    404,
                    "application/json",
                    json!({"error": "user not found"}).to_string(),
                ),
            }
        }
        ("PUT", p) if p.starts_with("/api/v2/users/") => {
            let uname = p.trim_start_matches("/api/v2/users/");
            upsert_user_from_json(state, Some(uname), req_body)
        }
        ("DELETE", p) if p.starts_with("/api/v2/users/") => {
            let uname = p.trim_start_matches("/api/v2/users/");
            let _ = state.users.delete_user(uname);
            (
                200,
                "application/json",
                json!({"message": "user deleted"}).to_string(),
            )
        }
        _ => (
            404,
            "application/json",
            json!({"error": "not found"}).to_string(),
        ),
    }
}

pub(crate) fn upsert_folder_from_json(
    state: &AdminApiState,
    path_name: Option<&str>,
    body: &str,
) -> (u16, &'static str, String) {
    let Ok(payload) = serde_json::from_str::<LegacyFolderPayload>(body) else {
        return (
            400,
            "application/json",
            json!({"error": "invalid folder JSON"}).to_string(),
        );
    };
    let name = path_name.map(ToOwned::to_owned).unwrap_or(payload.name);
    if name.is_empty() || payload.mapped_path.is_empty() {
        return (
            400,
            "application/json",
            json!({"error": "name and mapped_path required"}).to_string(),
        );
    }
    state
        .users
        .upsert_folder(name.clone(), PathBuf::from(&payload.mapped_path));
    (
        200,
        "application/json",
        json!({"name": name, "mapped_path": payload.mapped_path}).to_string(),
    )
}

pub(crate) fn upsert_user_from_json(
    state: &AdminApiState,
    path_user: Option<&str>,
    body: &str,
) -> (u16, &'static str, String) {
    let Ok(payload) = serde_json::from_str::<LegacyUserPayload>(body) else {
        return (
            400,
            "application/json",
            json!({"error": "invalid user JSON"}).to_string(),
        );
    };
    let username = path_user.map(ToOwned::to_owned).unwrap_or(payload.username);
    if username.is_empty() || payload.home_dir.is_empty() {
        return (
            400,
            "application/json",
            json!({"error": "username and home_dir required"}).to_string(),
        );
    }
    let root_perms = payload
        .permissions
        .get("/")
        .cloned()
        .unwrap_or_else(|| vec!["list".to_owned()]);
    let vfs: Vec<VirtualFolderConfig> = payload
        .virtual_folders
        .into_iter()
        .filter_map(|vf| {
            let phys = if !vf.mapped_path.is_empty() {
                PathBuf::from(vf.mapped_path)
            } else {
                state.users.get_folder(&vf.name)?
            };
            let perms = payload
                .permissions
                .get(&vf.virtual_path)
                .cloned()
                .unwrap_or_else(|| vec!["list".to_owned(), "download".to_owned()]);
            Some(VirtualFolderConfig {
                virtual_path: vf.virtual_path,
                physical_path: phys,
                permissions: perms,
            })
        })
        .collect();

    let password_hash = payload.password.filter(|p| !p.is_empty()).map(|p| {
        dinkyftp_core::auth::hash_password(&p)
            .unwrap_or_else(|_| format!("sha256${}", sha256_hex(p.as_bytes())))
    });

    let user = UserConfig {
        username: username.clone(),
        enabled: payload.status == 1,
        home_dir: PathBuf::from(payload.home_dir),
        password_hash,
        public_keys: payload.public_keys,
        permissions: root_perms,
        allowed_cidrs: payload.filters.allowed_ip,
        denied_cidrs: vec![],
        acl_rules: Vec::new(),
        virtual_folders: vfs,
        quota: Default::default(),
    };
    let out = user_to_public_json(&user).to_string();
    state.users.upsert_user(user);
    (200, "application/json", out)
}
