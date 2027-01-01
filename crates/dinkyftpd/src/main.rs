//! `dinkyftpd` — Unified clean-room `#![forbid(unsafe_code)]` SFTP + FTPS + Admin API daemon.
//! Supports `hash-password` (Argon2id PHC), `migrate` (SFTPGo/ProFTPD/Pure-FTPd/OpenSSH/unFTP),
//! `LoadCredentialEncrypted` (`$CREDENTIALS_DIRECTORY/admin.env`), Windows SCM `--service`,
//! and Unix `SIGHUP` reload.

#![forbid(unsafe_code)]

#[cfg(windows)]
mod win_service;

use std::env;
use std::io::{self, Read};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicUsize;
use std::sync::Arc;
use std::time::Duration;

use dinkyftp_api::{run_admin_api, AdminApiState};
use dinkyftp_core::auth::hash_password;
use dinkyftp_core::config::ServerConfig;
use dinkyftp_core::migrate::{
    merge_existing_users, migrate_from_str, render_split_toml, SourceFormat,
};
use dinkyftp_core::store::UserDirectory;
use dinkyftp_defender::{Defender, DefenderPolicy};
use dinkyftp_ftp::server::{load_tls_acceptor, DinkyFTPDFtpsServer};
use dinkyftp_net::cidr::CidrSet;
use dinkyftp_sftp::server::{DinkyFTPDSftpServer, SftpServerState};
use dinkyftp_sec::fs::atomic_write_file;
use tokio::net::TcpListener;
use tokio::sync::watch;

/// Build the lean Tokio multi-thread runtime (2 worker threads by default, 512 KiB stacks).
/// Shared between console mode and Windows Service mode (`DINKYFTP_WORKER_THREADS` overrides).
pub(crate) fn build_runtime() -> io::Result<tokio::runtime::Runtime> {
    let workers = env::var("DINKYFTP_WORKER_THREADS")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(2)
        .clamp(1, 16);
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers)
        .thread_stack_size(512 * 1024)
        .enable_all()
        .build()
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = env::args().collect();

    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!("dinkyftpd {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }

    // Subcommand: `dinkyftpd hash-password [plaintext]` (reads stdin if omitted)
    if args.get(1).is_some_and(|a| a == "hash-password") {
        let pw = if let Some(arg) = args.get(2) {
            arg.clone()
        } else {
            let mut buf = String::new();
            io::stdin().read_to_string(&mut buf)?;
            buf.trim_end_matches(['\r', '\n']).to_owned()
        };
        if pw.is_empty() {
            return Err("password cannot be empty".into());
        }
        let phc = hash_password(&pw).map_err(io::Error::other)?;
        println!("{phc}");
        return Ok(());
    }

    // Subcommand: `dinkyftpd migrate ...` (config + user converter across 5 FTP/SFTP servers)
    if args.get(1).is_some_and(|a| a == "migrate") {
        run_migrate_cli(&args[2..]).map_err(io::Error::other)?;
        return Ok(());
    }

    // Windows Service mode: `dinkyftpd --service [--config <PATH>]`
    if args.iter().any(|a| a == "--service") {
        #[cfg(windows)]
        {
            let config_path = match parse_config_arg(&args)? {
                Some(path) => path,
                None => PathBuf::from(win_service::DEFAULT_CONFIG_PATH),
            };
            return win_service::dispatch(config_path);
        }
        #[cfg(not(windows))]
        {
            return Err("--service is only supported on Windows".into());
        }
    }

    let rt = build_runtime()?;
    rt.block_on(async_main(args))
}

fn parse_config_arg(args: &[String]) -> Result<Option<PathBuf>, Box<dyn std::error::Error>> {
    if let Some(pos) = args.iter().position(|a| a == "--config" || a == "-c") {
        let raw = args
            .get(pos + 1)
            .ok_or("--config requires a path argument")?;
        Ok(Some(PathBuf::from(raw)))
    } else {
        Ok(None)
    }
}

async fn async_main(args: Vec<String>) -> Result<(), Box<dyn std::error::Error>> {
    let Some(config_path) = parse_config_arg(&args)? else {
        let cfg = ServerConfig::default();
        println!(
            "dinkyftpd v{} (sftp={}@{}, ftps={}@{}, plaintext_ftp={}, tls_resumption={}, sftp_v={}, api={}@{})",
            env!("CARGO_PKG_VERSION"),
            cfg.sftp.enabled,
            cfg.sftp.bind_addr,
            cfg.ftps.enabled,
            cfg.ftps.bind_addr,
            cfg.ftps.allow_plaintext_ftp,
            cfg.ftps.require_tls_session_resumption,
            dinkyftp_sftp::SFTP_PROTOCOL_VERSION,
            cfg.api.enabled,
            cfg.api.bind_addr,
        );
        return Ok(());
    };

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    tokio::spawn(async move {
        wait_for_console_shutdown().await;
        let _ = shutdown_tx.send(true);
    });

    run_server(config_path, shutdown_rx).await
}

async fn wait_for_console_shutdown() {
    #[cfg(unix)]
    {
        if let Ok(mut sigterm) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = sigterm.recv() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

/// Run the SFTP, FTPS, and Admin API listeners until `shutdown_rx` becomes `true`.
pub(crate) async fn run_server(
    config_path: PathBuf,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(), Box<dyn std::error::Error>> {
    // Emit plain ASCII tracing lines to stderr (no ANSI escapes or quoted fields before
    // `SINBIN_EVENT v=1 `) so journald / sinbin log ingestion matches cleanly.
    let _ = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(io::stderr)
        .try_init();

    let cfg = ServerConfig::load_from_file(&config_path)?;
    let users = Arc::new(UserDirectory::with_persistence(
        cfg.users.clone(),
        cfg.users_file.clone(),
    ));
    let cfg = Arc::new(cfg);
    let exempt = parse_exempt_cidrs(&cfg.defender.exempt_cidrs)?;
    let trusted_proxies = Arc::new(parse_trusted_proxy_cidrs(&cfg.trusted_proxy_cidrs)?);
    let defender = Arc::new(Defender::new(DefenderPolicy {
        ban_threshold: cfg.defender.ban_threshold,
        observation_window: Duration::from_secs(cfg.defender.observation_window_secs),
        base_ban_duration: Duration::from_secs(cfg.defender.ban_duration_secs),
        max_tracked_ips: cfg.defender.max_tracked_ips,
        exempt,
        event_rate_limit: Duration::from_secs(cfg.defender.event_rate_limit_secs),
        sinbin_socket: cfg.defender.sinbin_socket.clone(),
        ..Default::default()
    }));
    let active_connections = Arc::new(AtomicUsize::new(0));

    let mut handles = Vec::new();

    // 1. Optional SFTPGo-compatible /api/v2 Admin REST + Prometheus /metrics listener
    if cfg.api.enabled {
        let listener = TcpListener::bind(&cfg.api.bind_addr).await?;
        let local = listener.local_addr()?;
        eprintln!("dinkyftpd admin API + /metrics listening on http://{local}");
        let (admin_user, admin_pass, token_secret) = load_api_credentials();
        let mut api_state = AdminApiState::new(
            Arc::clone(&cfg),
            Arc::clone(&users),
            Arc::clone(&defender),
            admin_user,
            admin_pass,
            token_secret,
        );
        api_state.active_connections = Arc::clone(&active_connections);
        handles.push(tokio::spawn(async move {
            let _ = run_admin_api(listener, api_state).await;
        }));
    }

    // 2. Optional FTPS (Explicit TLS 1.3 via rustls + optional Implicit TLS port) listeners
    if cfg.ftps.enabled {
        let tls = if cfg.ftps.tls_cert_path.exists() && cfg.ftps.tls_key_path.exists() {
            Some(load_tls_acceptor(
                &cfg.ftps.tls_cert_path,
                &cfg.ftps.tls_key_path,
            )?)
        } else {
            None
        };
        let listener = bind_tuned_tokio_listener(&cfg.ftps.bind_addr)?;
        let local = listener.local_addr()?;
        eprintln!(
            "dinkyftpd FTPS listening on {} (tls_loaded={}, plaintext_ftp={})",
            local,
            tls.is_some(),
            cfg.ftps.allow_plaintext_ftp
        );
        let ftps = DinkyFTPDFtpsServer::new(
            Arc::clone(&cfg),
            Arc::clone(&users),
            Arc::clone(&defender),
            tls.clone(),
            false,
        )
        .with_trusted_proxies(Arc::clone(&trusted_proxies))
        .with_active_connections(Arc::clone(&active_connections));
        handles.push(tokio::spawn(async move {
            let _ = ftps.run_on_socket(listener).await;
        }));

        if let Some(implicit_port) = cfg.ftps.implicit_tls_port {
            let Some(implicit_tls) = tls else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "ftps.implicit_tls_port requires valid TLS certificate and key files",
                )
                .into());
            };
            let implicit_addr = implicit_ftps_bind_addr(&cfg.ftps.bind_addr, implicit_port)?;
            let implicit_listener = bind_tuned_tokio_listener(&implicit_addr.to_string())?;
            let implicit_local = implicit_listener.local_addr()?;
            eprintln!("dinkyftpd FTPS (implicit TLS) listening on {implicit_local}");
            let ftps_implicit = DinkyFTPDFtpsServer::new(
                Arc::clone(&cfg),
                Arc::clone(&users),
                Arc::clone(&defender),
                Some(implicit_tls),
                true,
            )
            .with_trusted_proxies(Arc::clone(&trusted_proxies))
            .with_active_connections(Arc::clone(&active_connections));
            handles.push(tokio::spawn(async move {
                let _ = ftps_implicit.run_on_socket(implicit_listener).await;
            }));
        }
    }

    // 3. Primary SFTP v3 (+ OpenSSH extensions) listener
    if cfg.sftp.enabled {
        let listener = bind_tuned_tokio_listener(&cfg.sftp.bind_addr)?;
        let local = listener.local_addr()?;
        eprintln!("dinkyftpd SFTP v3 listening on {local}");
        let state =
            SftpServerState::new(Arc::clone(&cfg), Arc::clone(&users), Arc::clone(&defender))
                .with_trusted_proxies(Arc::clone(&trusted_proxies))
                .with_active_connections(Arc::clone(&active_connections));
        let server = DinkyFTPDSftpServer::new(state);
        handles.push(tokio::spawn(async move {
            let _ = server.run_on_socket(listener).await;
        }));
    }

    // 4. Unix SIGHUP hot-reload for zero-downtime user/credential sync
    #[cfg(unix)]
    {
        let reload_path = config_path.clone();
        let reload_users = Arc::clone(&users);
        handles.push(tokio::spawn(async move {
            if let Ok(mut sighup) =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
            {
                while sighup.recv().await.is_some() {
                    match ServerConfig::load_from_file(&reload_path) {
                        Ok(next) => {
                            let count = next.users.len();
                            reload_users.replace_users(next.users);
                            eprintln!("dinkyftpd SIGHUP reloaded {count} user(s)");
                        }
                        Err(e) => eprintln!("dinkyftpd SIGHUP reload failed: {e}"),
                    }
                }
            }
        }));
    }

    if !*shutdown_rx.borrow() {
        let _ = shutdown_rx.changed().await;
    }
    eprintln!("dinkyftpd shutting down cleanly");
    for h in handles {
        h.abort();
    }
    Ok(())
}

/// Parse configured `defender.exempt_cidrs` entries into a `CidrSet`, failing fast on invalid input.
fn parse_exempt_cidrs(entries: &[String]) -> io::Result<CidrSet> {
    CidrSet::from_entries(entries).map_err(|msg| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid defender.exempt_cidrs config: {msg}"),
        )
    })
}

/// Parse configured `trusted_proxy_cidrs` entries into a `CidrSet`, failing fast on invalid input.
fn parse_trusted_proxy_cidrs(entries: &[String]) -> io::Result<CidrSet> {
    CidrSet::from_entries(entries).map_err(|msg| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid trusted_proxy_cidrs config: {msg}"),
        )
    })
}

/// Derive the implicit-FTPS listen address from `ftps.bind_addr`'s IP and `implicit_tls_port`.
fn implicit_ftps_bind_addr(bind_addr: &str, port: u16) -> io::Result<SocketAddr> {
    let base: SocketAddr = bind_addr.parse().map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid ftps.bind_addr '{bind_addr}': {e}"),
        )
    })?;
    Ok(SocketAddr::new(base.ip(), port))
}

/// Bind a pre-tuned TCP listener (`SO_REUSEADDR` + `TCP_NODELAY` + 4 MiB kernel socket buffers)
/// via `dinkyftp-net::tune` and convert it into a Tokio `TcpListener`.
fn bind_tuned_tokio_listener(bind_addr: &str) -> io::Result<TcpListener> {
    let addr: SocketAddr = bind_addr.parse().map_err(io::Error::other)?;
    let std_listener = dinkyftp_net::tune::bind_tuned_listener(addr, 4 * 1024 * 1024, 1024)?;
    std_listener.set_nonblocking(true)?;
    TcpListener::from_std(std_listener)
}

/// Load admin API credentials from:
/// 1) `$CREDENTIALS_DIRECTORY/admin.env` (Linux systemd `LoadCredentialEncrypted`),
/// 2) `%PROGRAMDATA%\dinkyftpd\config\admin.env` (fallback `C:\ProgramData\dinkyftpd\config\admin.env`) on Windows,
/// 3) `DINKYFTP_ADMIN_USER`, `DINKYFTP_ADMIN_PASS`, `DINKYFTP_TOKEN_SECRET` env vars, then CSPRNG token secret.
fn load_api_credentials() -> (String, String, String) {
    let mut user = env::var("DINKYFTP_ADMIN_USER").ok();
    let mut pass = env::var("DINKYFTP_ADMIN_PASS").ok();
    let mut secret = env::var("DINKYFTP_TOKEN_SECRET").ok();

    let mut loaded = false;
    if let Ok(cred_dir) = env::var("CREDENTIALS_DIRECTORY") {
        let cred_path = Path::new(&cred_dir).join("admin.env");
        loaded = load_env_file_into(&cred_path, &mut user, &mut pass, &mut secret);
    }

    #[cfg(windows)]
    if !loaded {
        let program_data =
            env::var("PROGRAMDATA").unwrap_or_else(|_| r"C:\ProgramData".to_owned());
        let win_cred_path = Path::new(&program_data)
            .join("dinkyftpd")
            .join("config")
            .join("admin.env");
        loaded = load_env_file_into(&win_cred_path, &mut user, &mut pass, &mut secret);
    }
    let _ = loaded;

    let admin_user = user.unwrap_or_else(|| "admin".to_owned());
    let admin_pass = pass.unwrap_or_else(|| "change-me".to_owned());
    let token_secret = secret.unwrap_or_else(|| {
        let mut bytes = [0u8; 32];
        rand::Rng::fill_bytes(&mut rand::rng(), &mut bytes);
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    });
    (admin_user, admin_pass, token_secret)
}

fn load_env_file_into(
    path: &Path,
    user: &mut Option<String>,
    pass: &mut Option<String>,
    secret: &mut Option<String>,
) -> bool {
    let Ok(raw) = std::fs::read_to_string(path) else {
        return false;
    };
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            let val = v.trim().trim_matches('"').trim_matches('\'').to_owned();
            match k.trim() {
                "DINKYFTP_ADMIN_USER" if !val.is_empty() => *user = Some(val),
                "DINKYFTP_ADMIN_PASS" if !val.is_empty() => *pass = Some(val),
                "DINKYFTP_TOKEN_SECRET" if !val.is_empty() => *secret = Some(val),
                _ => {}
            }
        }
    }
    true
}

fn flag_value<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
    let pos = args.iter().position(|a| a == flag)?;
    args.get(pos + 1).map(String::as_str)
}

fn run_migrate_cli(args: &[String]) -> Result<(), String> {
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!(
            "Usage: dinkyftpd migrate --config <PATH> [--from auto|sftpgo|proftpd|pure-ftpd|openssh|unftp]\n\
             \x20                         [--data <PATH>] [--out-config <PATH>] [--out-users <PATH>]\n\
             \x20                         [--merge-users <PATH>] [--dry-run] [--report-json]"
        );
        return Ok(());
    }

    let format = match flag_value(args, "--from") {
        Some(raw) => SourceFormat::parse(raw)
            .ok_or_else(|| format!("unsupported --from format '{raw}' (use auto|sftpgo|proftpd|pure-ftpd|openssh|unftp)"))?,
        None => SourceFormat::Auto,
    };
    let config_path = PathBuf::from(
        flag_value(args, "--config").ok_or("--config <PATH> is required for migrate")?,
    );
    let data_path = flag_value(args, "--data").map(PathBuf::from);
    let out_config = flag_value(args, "--out-config").map(PathBuf::from);
    let out_users = flag_value(args, "--out-users").map(PathBuf::from);
    let merge_users = flag_value(args, "--merge-users").map(PathBuf::from);
    let dry_run = args.iter().any(|a| a == "--dry-run");
    let report_json = args.iter().any(|a| a == "--report-json");

    let config_text = std::fs::read_to_string(&config_path)
        .map_err(|e| format!("failed reading {}: {e}", config_path.display()))?;
    let data_text = match data_path {
        Some(ref p) => Some(
            std::fs::read_to_string(p)
                .map_err(|e| format!("failed reading {}: {e}", p.display()))?,
        ),
        None => None,
    };

    let mut out = migrate_from_str(
        format,
        &config_text,
        data_text.as_deref(),
        Some(&config_path),
    )?;

    if let Some(ref merge_path) = merge_users {
        if merge_path.exists() {
            let tmp_cfg_raw = format!("users_file = {:?}\n", merge_path.display().to_string());
            let parsed_merge = ServerConfig::from_toml_str(&tmp_cfg_raw)
                .map_err(|e| format!("invalid --merge-users path: {e}"))?;
            // Reuse ServerConfig loader to parse `users = [...]` from existing TOML file.
            let mut existing = parsed_merge.users;
            if let Some(ref uf) = parsed_merge.users_file {
                let raw = std::fs::read_to_string(uf)
                    .map_err(|e| format!("failed reading {}: {e}", uf.display()))?;
                let loaded = ServerConfig::from_toml_str(&raw)
                    .map_err(|e| format!("failed parsing {}: {e}", uf.display()))?;
                existing.extend(loaded.users);
            }
            out.report.merged_existing_users =
                merge_existing_users(&mut out.config.users, existing);
            out.report.migrated_users = out.config.users.len();
        }
    }

    let (cfg_toml, users_toml) = render_split_toml(&out.config, out_users.as_deref())?;

    if !dry_run {
        if let Some(ref p) = out_users {
            if let Some(ref body) = users_toml {
                atomic_write_file(p, body.as_bytes(), 0o600)
                    .map_err(|e| format!("failed writing {}: {e}", p.display()))?;
            }
        }
        if let Some(ref p) = out_config {
            atomic_write_file(p, cfg_toml.as_bytes(), 0o640)
                .map_err(|e| format!("failed writing {}: {e}", p.display()))?;
        }
    }

    if report_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&out.report)
                .map_err(|e| format!("JSON report encode error: {e}"))?
        );
    } else {
        println!(
            "Migrated format={} users={} merged={} folders={} warnings={} dry_run={}",
            out.report.detected_format,
            out.report.migrated_users,
            out.report.merged_existing_users,
            out.report.migrated_folders,
            out.report.warnings.len(),
            dry_run
        );
        for w in &out.report.warnings {
            eprintln!("WARN: {w}");
        }
        if out_config.is_none() && dry_run {
            println!("--- dinkyftpd.toml ---\n{cfg_toml}");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    #[test]
    fn parse_exempt_cidrs_accepts_valid_and_rejects_invalid() {
        let valid = vec!["127.0.0.1/8".to_owned(), "10.0.0.0/24".to_owned(), "::1/128".to_owned()];
        let set = parse_exempt_cidrs(&valid).expect("valid CIDRs should parse");
        assert!(set.contains("10.0.0.42".parse::<IpAddr>().unwrap()));
        assert!(!set.contains("203.0.113.1".parse::<IpAddr>().unwrap()));

        let invalid = vec!["127.0.0.1/8".to_owned(), "not-a-cidr/99".to_owned()];
        let err = parse_exempt_cidrs(&invalid).expect_err("invalid CIDR must fail fast");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("exempt_cidrs"));
    }

    #[test]
    fn parse_trusted_proxy_cidrs_accepts_valid_and_rejects_invalid() {
        let valid = vec!["127.0.0.1/32".to_owned(), "10.10.0.0/16".to_owned()];
        let set = parse_trusted_proxy_cidrs(&valid).expect("valid trusted proxy CIDRs");
        assert!(set.contains("10.10.1.5".parse::<IpAddr>().unwrap()));
        assert!(!set.contains("198.51.100.1".parse::<IpAddr>().unwrap()));

        let invalid = vec!["bad-proxy-cidr".to_owned()];
        let err = parse_trusted_proxy_cidrs(&invalid).expect_err("invalid CIDR must fail fast");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("trusted_proxy_cidrs"));
    }

    #[test]
    fn implicit_ftps_bind_addr_replaces_port() {
        assert_eq!(
            implicit_ftps_bind_addr("0.0.0.0:2121", 990).unwrap(),
            "0.0.0.0:990".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(
            implicit_ftps_bind_addr("[::1]:2121", 9990).unwrap(),
            "[::1]:9990".parse::<SocketAddr>().unwrap()
        );
        assert!(implicit_ftps_bind_addr("not-an-addr", 990).is_err());
    }
}
