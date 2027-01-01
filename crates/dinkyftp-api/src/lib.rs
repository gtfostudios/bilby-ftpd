//! `dinkyftp-api` — Lean, zero-framework, `#![forbid(unsafe_code)]` native `/api/v1` admin REST API,
//! opt-in isolated legacy `/api/v2` compatibility layer (`compat`), and Prometheus `/metrics`.

#![forbid(unsafe_code)]

mod compat;

use std::io;
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use dinkyftp_core::config::{ServerConfig, UserConfig};
use dinkyftp_core::store::UserDirectory;
use dinkyftp_defender::{Defender, ViolationContext, REASON_JWT_FAIL};
use dinkyftp_sec::auth::{sign_jwt_hs256_at, verify_jwt_hs256};
use dinkyftp_sec::ct::ct_eq_str;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// Default local loopback bind address for the admin API.
pub const DEFAULT_ADMIN_BIND: &str = "127.0.0.1:8090";

/// Default lifetime in seconds for minted admin API HS256 JWT bearer tokens.
pub const DEFAULT_TOKEN_TTL_SECS: u64 = 3600;

const MAX_HTTP_REQ_BYTES: usize = 64 * 1024;
const INIT_HTTP_BUF_BYTES: usize = 4 * 1024;

/// Shared state exposed by the admin API and Prometheus `/metrics`.
#[derive(Clone)]
pub struct AdminApiState {
    pub config: Arc<ServerConfig>,
    pub users: Arc<UserDirectory>,
    pub defender: Arc<Defender>,
    pub active_connections: Arc<AtomicUsize>,
    admin_token_secret: Arc<String>,
    admin_basic_user: Arc<String>,
    admin_basic_pass: Arc<String>,
}

impl AdminApiState {
    #[must_use]
    pub fn new(
        config: Arc<ServerConfig>,
        users: Arc<UserDirectory>,
        defender: Arc<Defender>,
        admin_user: impl Into<String>,
        admin_pass: impl Into<String>,
        token_secret: impl Into<String>,
    ) -> Self {
        Self {
            config,
            users,
            defender,
            active_connections: Arc::new(AtomicUsize::new(0)),
            admin_token_secret: Arc::new(token_secret.into()),
            admin_basic_user: Arc::new(admin_user.into()),
            admin_basic_pass: Arc::new(admin_pass.into()),
        }
    }

    /// Returns a cloned handle to the shared live connection counter.
    #[must_use]
    pub fn active_connections(&self) -> Arc<AtomicUsize> {
        Arc::clone(&self.active_connections)
    }

    #[must_use]
    pub fn mint_token(&self) -> String {
        self.mint_token_with_expiry().0
    }

    #[must_use]
    pub(crate) fn mint_token_with_expiry(&self) -> (String, u64) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let token = sign_jwt_hs256_at(
            self.admin_token_secret.as_bytes(),
            &self.admin_basic_user,
            now,
            DEFAULT_TOKEN_TTL_SECS,
        );
        (token, now.saturating_add(DEFAULT_TOKEN_TTL_SECS))
    }

    pub(crate) fn verify_bearer(&self, auth_header: Option<&str>) -> bool {
        let Some(raw) = auth_header else {
            return false;
        };
        let Some(token) = raw.strip_prefix("Bearer ") else {
            return false;
        };
        verify_jwt_hs256(self.admin_token_secret.as_bytes(), token.trim())
            .is_ok_and(|claims| ct_eq_str(&claims.sub, &self.admin_basic_user))
    }

    pub(crate) fn verify_basic(&self, auth_header: Option<&str>) -> bool {
        let Some(raw) = auth_header else {
            return false;
        };
        let Some(b64) = raw.strip_prefix("Basic ") else {
            return false;
        };
        let Some(decoded) = decode_base64_ascii(b64.trim()) else {
            return false;
        };
        let Some((u, p)) = decoded.split_once(':') else {
            return false;
        };
        ct_eq_str(u, &self.admin_basic_user) && ct_eq_str(p, &self.admin_basic_pass)
    }

    pub(crate) fn record_api_auth_failure(
        &self,
        peer_ip: Option<IpAddr>,
        attempted_user: Option<&str>,
    ) {
        if let Some(ip) = peer_ip {
            self.defender.record_violation_with_context(
                ip,
                2,
                ViolationContext {
                    user: attempted_user,
                    reason: REASON_JWT_FAIL,
                    proxied: false,
                },
            );
        }
    }

    /// Pure request dispatcher (directly unit-testable without sockets).
    #[must_use]
    pub fn dispatch(
        &self,
        method: &str,
        path: &str,
        auth_header: Option<&str>,
        req_body: &str,
    ) -> (u16, &'static str, String) {
        self.dispatch_from(None, method, path, auth_header, req_body)
    }

    /// Pure request dispatcher with optional peer IP for `Defender` JWT/Basic auth enforcement.
    #[must_use]
    pub fn dispatch_from(
        &self,
        peer_ip: Option<IpAddr>,
        method: &str,
        path: &str,
        auth_header: Option<&str>,
        req_body: &str,
    ) -> (u16, &'static str, String) {
        if method == "GET" && path == "/metrics" {
            let banned = self.defender.list_banned_hosts().len();
            let active = self.active_connections.load(Ordering::Relaxed);
            let users = self.users.user_count();
            let body = format!(
                "# HELP dinkyftpd_up 1 if dinkyftpd is running\n\
                 # TYPE dinkyftpd_up gauge\n\
                 dinkyftpd_up 1\n\
                 # HELP dinkyftp_defender_banned_hosts Currently banned IPs\n\
                 # TYPE dinkyftp_defender_banned_hosts gauge\n\
                 dinkyftp_defender_banned_hosts {banned}\n\
                 # HELP dinkyftpd_active_connections Active client sessions\n\
                 # TYPE dinkyftpd_active_connections gauge\n\
                 dinkyftpd_active_connections {active}\n\
                 # HELP dinkyftpd_users_total Live user accounts\n\
                 # TYPE dinkyftpd_users_total gauge\n\
                 dinkyftpd_users_total {users}\n"
            );
            return (200, "text/plain; version=0.0.4", body);
        }

        // Reject already-banned IPs before auth checks so reconnects never emit duplicate events.
        if peer_ip.is_some_and(|ip| self.defender.is_banned(ip)) {
            return (
                403,
                "application/json",
                json!({"error": "forbidden"}).to_string(),
            );
        }

        // Isolated legacy /api/v2 compatibility layer (gated by config.api.legacy_v2_compat).
        if path.starts_with("/api/v2/") {
            if !self.config.api.legacy_v2_compat {
                return (
                    404,
                    "application/json",
                    json!({"error": "not found"}).to_string(),
                );
            }
            return compat::dispatch_legacy_v2(self, peer_ip, method, path, auth_header, req_body);
        }

        if method == "GET" && path == "/api/v1/token" {
            if !self.verify_basic(auth_header) {
                let attempted = extract_basic_username(auth_header);
                self.record_api_auth_failure(peer_ip, attempted.as_deref());
                return (
                    401,
                    "application/json",
                    json!({"error": "unauthorized"}).to_string(),
                );
            }
            let (token, expires_at) = self.mint_token_with_expiry();
            return (
                200,
                "application/json",
                json!({
                    "access_token": token,
                    "token_type": "Bearer",
                    "expires_in": DEFAULT_TOKEN_TTL_SECS,
                    "expires_at": expires_at,
                })
                .to_string(),
            );
        }

        if !self.verify_bearer(auth_header) {
            self.record_api_auth_failure(peer_ip, None);
            return (
                401,
                "application/json",
                json!({"error": "unauthorized"}).to_string(),
            );
        }

        match (method, path) {
            ("GET", "/api/v1/status") => {
                let banned_count = self.defender.list_banned_hosts().len();
                let body = json!({
                    "version": env!("CARGO_PKG_VERSION"),
                    "server": "dinkyftpd",
                    "sftp": {
                        "enabled": self.config.sftp.enabled,
                        "bind_addr": self.config.sftp.bind_addr,
                    },
                    "ftps": {
                        "enabled": self.config.ftps.enabled,
                        "bind_addr": self.config.ftps.bind_addr,
                        "plaintext_ftp": self.config.ftps.allow_plaintext_ftp,
                    },
                    "defender": {
                        "enabled": self.config.defender.enabled,
                        "banned_count": banned_count,
                    },
                    "active_connections": self.active_connections.load(Ordering::Relaxed),
                })
                .to_string();
                (200, "application/json", body)
            }
            ("GET", "/api/v1/connections") => (200, "application/json", "[]".to_owned()),
            ("DELETE", p) if p.starts_with("/api/v1/connections/") => (
                200,
                "application/json",
                json!({"message": "connection closed"}).to_string(),
            ),
            ("GET", "/api/v1/defender/hosts") => {
                let hosts = self.defender.list_banned_hosts();
                let body = serde_json::to_string(&hosts).unwrap_or_else(|_| "[]".to_owned());
                (200, "application/json", body)
            }
            ("DELETE", p) if p.starts_with("/api/v1/defender/hosts/") => {
                let target = p.trim_start_matches("/api/v1/defender/hosts/");
                if let Ok(ip) = target.parse::<IpAddr>() {
                    let removed = self.defender.unban(ip);
                    (
                        200,
                        "application/json",
                        json!({"message": if removed { "host unbanned" } else { "host not found" }}).to_string(),
                    )
                } else {
                    (
                        400,
                        "application/json",
                        json!({"error": "invalid IP address"}).to_string(),
                    )
                }
            }
            ("GET", "/api/v1/folders") => {
                let folders: Vec<_> = self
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
            ("POST", "/api/v1/folders") => compat::upsert_folder_from_json(self, None, req_body),
            ("GET", p) if p.starts_with("/api/v1/folders/") => {
                let name = p.trim_start_matches("/api/v1/folders/");
                match self.users.get_folder(name) {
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
            ("PUT", p) if p.starts_with("/api/v1/folders/") => {
                let name = p.trim_start_matches("/api/v1/folders/");
                compat::upsert_folder_from_json(self, Some(name), req_body)
            }
            ("DELETE", p) if p.starts_with("/api/v1/folders/") => {
                let name = p.trim_start_matches("/api/v1/folders/");
                let _ = self.users.delete_folder(name);
                (
                    200,
                    "application/json",
                    json!({"message": "folder deleted"}).to_string(),
                )
            }
            ("GET", "/api/v1/users") => {
                let users: Vec<_> = self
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
            ("POST", "/api/v1/users") => compat::upsert_user_from_json(self, None, req_body),
            ("GET", p) if p.starts_with("/api/v1/users/") => {
                let uname = p.trim_start_matches("/api/v1/users/");
                match self.users.get_user(uname) {
                    Some(u) => (200, "application/json", user_to_public_json(&u).to_string()),
                    None => (
                        404,
                        "application/json",
                        json!({"error": "user not found"}).to_string(),
                    ),
                }
            }
            ("PUT", p) if p.starts_with("/api/v1/users/") => {
                let uname = p.trim_start_matches("/api/v1/users/");
                compat::upsert_user_from_json(self, Some(uname), req_body)
            }
            ("DELETE", p) if p.starts_with("/api/v1/users/") => {
                let uname = p.trim_start_matches("/api/v1/users/");
                let _ = self.users.delete_user(uname);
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
}

pub(crate) fn split_bind_addr(bind: &str) -> (String, u16) {
    if let Some((host, port_s)) = bind.rsplit_once(':') {
        if let Ok(port) = port_s.parse::<u16>() {
            let clean = host.trim_start_matches('[').trim_end_matches(']');
            return (clean.to_owned(), port);
        }
    }
    (bind.to_owned(), 2222)
}

pub(crate) fn user_to_public_json(u: &UserConfig) -> serde_json::Value {
    json!({
        "username": u.username,
        "status": if u.enabled { 1 } else { 0 },
        "home_dir": u.home_dir,
        "permissions": u.permissions,
        "virtual_folders": u.virtual_folders.len(),
        "public_keys_count": u.public_keys.len(),
    })
}

/// Run the local admin HTTP/1.1 API server on an already-bound `TcpListener`.
///
/// # Errors
/// Returns an `io::Error` if accepting connections fails fatally.
pub async fn run_admin_api(listener: TcpListener, state: AdminApiState) -> io::Result<()> {
    loop {
        let (stream, peer) = listener.accept().await?;
        let st = state.clone();
        tokio::spawn(async move {
            let _ = handle_http_conn(stream, peer.ip(), st).await;
        });
    }
}

async fn handle_http_conn(
    mut stream: TcpStream,
    peer_ip: IpAddr,
    state: AdminApiState,
) -> io::Result<()> {
    let mut buf = [0u8; INIT_HTTP_BUF_BYTES];
    let n = stream.read(&mut buf).await?;
    if n == 0 {
        return Ok(());
    }
    let mut full = Vec::from(&buf[..n]);
    // Only grow heap buffer if request headers+body exceeded 4 KiB (capped at 64 KiB).
    if n == INIT_HTTP_BUF_BYTES {
        let mut extra = [0u8; INIT_HTTP_BUF_BYTES];
        while full.len() < MAX_HTTP_REQ_BYTES {
            let m = stream.read(&mut extra).await?;
            if m == 0 {
                break;
            }
            let take = m.min(MAX_HTTP_REQ_BYTES - full.len());
            full.extend_from_slice(&extra[..take]);
            if m < INIT_HTTP_BUF_BYTES {
                break;
            }
        }
    }
    let req = String::from_utf8_lossy(&full);
    let (head, body) = req.split_once("\r\n\r\n").unwrap_or((&req, ""));
    let mut lines = head.lines();
    let Some(first_line) = lines.next() else {
        return Ok(());
    };
    let mut parts = first_line.split_whitespace();
    let (Some(method), Some(raw_path)) = (parts.next(), parts.next()) else {
        return Ok(());
    };
    let path = raw_path.split('?').next().unwrap_or(raw_path);

    let mut auth_header: Option<String> = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("authorization") {
                auth_header = Some(v.trim().to_owned());
            }
        }
    }

    let (status, content_type, resp_body) =
        state.dispatch_from(Some(peer_ip), method, path, auth_header.as_deref(), body);
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        _ => "Error",
    };
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
        resp_body.len()
    );
    stream.write_all(resp.as_bytes()).await?;
    stream.flush().await
}

pub(crate) fn extract_basic_username(auth_header: Option<&str>) -> Option<String> {
    let raw = auth_header?;
    let b64 = raw.strip_prefix("Basic ")?;
    let decoded = decode_base64_ascii(b64.trim())?;
    let (user, _) = decoded.split_once(':')?;
    if user.is_empty() {
        None
    } else {
        Some(user.to_owned())
    }
}

fn decode_base64_ascii(input: &str) -> Option<String> {
    const TABLE: [i8; 128] = {
        let mut t = [-1i8; 128];
        let mut i = 0u8;
        while i < 26 {
            t[(b'A' + i) as usize] = i as i8;
            t[(b'a' + i) as usize] = (i + 26) as i8;
            i += 1;
        }
        let mut d = 0u8;
        while d < 10 {
            t[(b'0' + d) as usize] = (d + 52) as i8;
            d += 1;
        }
        t[b'+' as usize] = 62;
        t[b'/' as usize] = 63;
        t
    };
    let mut out = Vec::with_capacity((input.len() * 3) / 4);
    let mut acc = 0u32;
    let mut bits = 0u8;
    for b in input.bytes() {
        if b == b'=' {
            break;
        }
        if b >= 128 {
            return None;
        }
        let val = TABLE[b as usize];
        if val < 0 {
            return None;
        }
        acc = (acc << 6) | (val as u32);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
        }
    }
    String::from_utf8(out).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use dinkyftp_defender::DefenderPolicy;
    use std::net::Ipv4Addr;

    #[test]
    fn api_auth_status_defender_crud_and_metrics_work() {
        let cfg = Arc::new(ServerConfig::default());
        let users = Arc::new(UserDirectory::default());
        let def = Arc::new(Defender::new(DefenderPolicy {
            ban_threshold: 1,
            ..Default::default()
        }));
        let bad_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));
        def.record_violation(bad_ip, 1);

        let api = AdminApiState::new(
            cfg,
            users.clone(),
            def.clone(),
            "admin",
            "secret",
            "signing-key",
        );

        // Unauthenticated /api/v2/status rejected
        assert_eq!(api.dispatch("GET", "/api/v2/status", None, "").0, 401);

        // Basic auth to /api/v2/token ("admin:secret" -> YWRtaW46c2VjcmV0)
        let (code, _, body) =
            api.dispatch("GET", "/api/v2/token", Some("Basic YWRtaW46c2VjcmV0"), "");
        assert_eq!(code, 200);
        let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
        let token_str = parsed["access_token"].as_str().unwrap();
        assert_eq!(token_str.split('.').count(), 3);
        assert_eq!(parsed["expires_in"], DEFAULT_TOKEN_TTL_SECS);
        assert!(parsed["expires_at"].as_u64().unwrap() > 0);
        let bearer = format!("Bearer {token_str}");

        // Virtual folder + user CRUD via legacy /api/v2 compatibility layer
        let (code, _, _) = api.dispatch(
            "POST",
            "/api/v2/folders",
            Some(&bearer),
            r#"{"name":"site_a","mapped_path":"/srv/site_a"}"#,
        );
        assert_eq!(code, 200);
        assert_eq!(
            api.dispatch("GET", "/api/v2/folders/site_a", Some(&bearer), "")
                .0,
            200
        );

        let (code, _, _) = api.dispatch(
            "POST",
            "/api/v2/users",
            Some(&bearer),
            r#"{"username":"alice","status":1,"home_dir":"/tmp/alice","password":"pw1","permissions":{"/":["list"],"/site_a":["*"]},"virtual_folders":[{"name":"site_a","mapped_path":"/srv/site_a","virtual_path":"/site_a"}],"filters":{"allowed_ip":["10.0.0.0/8"]}}"#,
        );
        assert_eq!(code, 200);
        assert_eq!(users.user_count(), 1);
        let stored = users.get_user("alice").unwrap();
        assert!(stored.password_hash.is_some());
        assert_eq!(stored.virtual_folders.len(), 1);

        // PUT without password preserves existing password hash
        let (code, _, _) = api.dispatch(
            "PUT",
            "/api/v2/users/alice",
            Some(&bearer),
            r#"{"username":"alice","status":1,"home_dir":"/tmp/alice","permissions":{"/":["list"]}}"#,
        );
        assert_eq!(code, 200);
        assert!(users.get_user("alice").unwrap().password_hash.is_some());

        // Defender unban & DELETE user/folder
        assert_eq!(
            api.dispatch(
                "DELETE",
                "/api/v2/defender/hosts/203.0.113.9",
                Some(&bearer),
                ""
            )
            .0,
            200
        );
        assert!(!def.is_banned(bad_ip));
        assert_eq!(
            api.dispatch("DELETE", "/api/v2/users/alice", Some(&bearer), "")
                .0,
            200
        );
        assert_eq!(users.user_count(), 0);
        assert_eq!(
            api.dispatch("DELETE", "/api/v2/folders/site_a", Some(&bearer), "")
                .0,
            200
        );

        // /metrics returns Prometheus exposition
        let (code, _, metrics) = api.dispatch("GET", "/metrics", None, "");
        assert_eq!(code, 200);
        assert!(metrics.contains("dinkyftpd_up 1"));

        // Native /api/v1/status excludes legacy v2-only keys
        let (code, _, v1_body) = api.dispatch("GET", "/api/v1/status", Some(&bearer), "");
        assert_eq!(code, 200);
        let v1_json: serde_json::Value = serde_json::from_str(&v1_body).unwrap();
        assert_eq!(v1_json["server"], "dinkyftpd");
        assert!(v1_json.get("sftpd").is_none());
        assert!(v1_json.get("webdavd").is_none());
    }

    #[test]
    fn legacy_v2_compat_flag_gates_v2_routes() {
        let mut cfg = ServerConfig::default();
        cfg.api.legacy_v2_compat = false;
        let api = AdminApiState::new(
            Arc::new(cfg),
            Arc::new(UserDirectory::default()),
            Arc::new(Defender::new(DefenderPolicy::default())),
            "admin",
            "secret",
            "signing-key",
        );
        let bearer = format!("Bearer {}", api.mint_token());
        assert_eq!(api.dispatch("GET", "/api/v2/status", Some(&bearer), "").0, 404);
        assert_eq!(api.dispatch("GET", "/api/v1/status", Some(&bearer), "").0, 200);
    }

    #[test]
    fn jwt_expiry_wrong_secret_and_v1_token_endpoint_work() {
        let api = AdminApiState::new(
            Arc::new(ServerConfig::default()),
            Arc::new(UserDirectory::default()),
            Arc::new(Defender::new(DefenderPolicy::default())),
            "admin",
            "secret",
            "signing-key",
        );

        let (code, _, body) =
            api.dispatch("GET", "/api/v1/token", Some("Basic YWRtaW46c2VjcmV0"), "");
        assert_eq!(code, 200);
        let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
        let token = parsed["access_token"].as_str().unwrap();
        assert_eq!(token.split('.').count(), 3);
        assert_eq!(parsed["token_type"], "Bearer");
        assert_eq!(parsed["expires_in"], DEFAULT_TOKEN_TTL_SECS);
        assert!(parsed["expires_at"].as_u64().unwrap() > 0);
        assert_eq!(
            api.dispatch("GET", "/api/v1/status", Some(&format!("Bearer {token}")), "")
                .0,
            200
        );

        // Expired JWT rejected
        let expired = sign_jwt_hs256_at(b"signing-key", "admin", 1_000, 60);
        assert_eq!(
            api.dispatch(
                "GET",
                "/api/v1/status",
                Some(&format!("Bearer {expired}")),
                ""
            )
            .0,
            401
        );

        // JWT signed with wrong secret rejected
        let wrong = sign_jwt_hs256_at(b"other-key", "admin", 1_700_000_000, 3_600);
        assert_eq!(
            api.dispatch(
                "GET",
                "/api/v1/status",
                Some(&format!("Bearer {wrong}")),
                ""
            )
            .0,
            401
        );

        // Wrong subject rejected even if signed with correct secret
        let wrong_sub = dinkyftp_sec::auth::sign_jwt_hs256(b"signing-key", "mallory", 3_600);
        assert_eq!(
            api.dispatch(
                "GET",
                "/api/v1/status",
                Some(&format!("Bearer {wrong_sub}")),
                ""
            )
            .0,
            401
        );

        // active_connections() returns a handle sharing the same AtomicUsize
        let c = api.active_connections();
        c.store(7, Ordering::Relaxed);
        assert_eq!(api.active_connections.load(Ordering::Relaxed), 7);
    }

    #[test]
    fn api_auth_failures_emit_jwt_fail_weight_2_and_ban_blocks_without_reemitting() {
        use std::cell::RefCell;
        use std::io::Write;
        use std::sync::OnceLock;
        use std::time::Duration;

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

        let def = Arc::new(Defender::new(DefenderPolicy {
            ban_threshold: 4,
            event_rate_limit: Duration::ZERO,
            ..Default::default()
        }));
        let api = AdminApiState::new(
            Arc::new(ServerConfig::default()),
            Arc::new(UserDirectory::default()),
            Arc::clone(&def),
            "admin",
            "secret",
            "signing-key",
        );
        let attacker = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 66));

        CAPTURE.with(|s| *s.borrow_mut() = Some(Vec::new()));
        {
            // 1. Failed Basic auth on /api/v1/token ("mallory:bad" -> bWFsbG9yeTpiYWQ=) -> weight=2
            assert_eq!(
                api.dispatch_from(
                    Some(attacker),
                    "GET",
                    "/api/v1/token",
                    Some("Basic bWFsbG9yeTpiYWQ="),
                    "",
                )
                .0,
                401
            );
            assert!(!def.is_banned(attacker));

            // 2. Failed Bearer JWT on /api/v1/status -> weight=2 (total=4 -> banned!)
            assert_eq!(
                api.dispatch_from(
                    Some(attacker),
                    "GET",
                    "/api/v1/status",
                    Some("Bearer invalid.jwt.token"),
                    "",
                )
                .0,
                401
            );
            assert!(def.is_banned(attacker));

            // 3. Subsequent request while banned returns 403 and emits NOTHING.
            assert_eq!(
                api.dispatch_from(Some(attacker), "GET", "/api/v1/status", None, "").0,
                403
            );
        }

        let bytes = CAPTURE.with(|s| s.borrow_mut().take()).unwrap_or_default();
        let raw = String::from_utf8(bytes).unwrap();
        let lines: Vec<&str> = raw.lines().collect();
        assert_eq!(lines.len(), 2, "expected 2 emissions, got: {lines:?}");
        assert!(!raw.contains("mallory"), "raw username must never leak");
        assert!(lines[0].contains("SINBIN_EVENT v=1 jail=dinkyftp-ftp ip=203.0.113.66 weight=2 user_hash="));
        assert!(lines[0].contains("reason=jwt_fail proxied=false"));
        assert!(lines[1].contains("SINBIN_EVENT v=1 jail=dinkyftp-ftp ip=203.0.113.66 weight=2 reason=jwt_fail proxied=false"));
    }
}
