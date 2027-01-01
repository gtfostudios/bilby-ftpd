//! Ephemeral `dinkyftpd` process harness: generates temp config, Ed25519 SSH keys,
//! self-signed ECDSA P-256 TLS 1.3 cert/key (via `openssl`), spawns the real release
//! daemon binary on ephemeral localhost ports, and kills/cleans up on `Drop`.

use std::fs;
use std::io;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use dinkyftp_core::auth::hash_password;
use russh::keys::{ssh_key::LineEnding, Algorithm, PrivateKey};

use crate::metrics::{sample_proc, ProcSnapshot};

pub const BENCH_USER: &str = "bench";
pub const BENCH_PASS: &str = "dinkyftp-bench-secret-pass";

/// Running `dinkyftpd` daemon with owned temp config/keys/data directories.
pub struct DaemonInstance {
    child: Child,
    pub pid: u32,
    pub sftp_addr: SocketAddr,
    pub ftps_addr: SocketAddr,
    pub root_dir: PathBuf,
    pub home_dir: PathBuf,
    pub tls_ca_path: PathBuf,
    pub client_key_path: PathBuf,
    pub client_key: Arc<PrivateKey>,
    remove_home_on_drop: bool,
}

impl DaemonInstance {
    /// Spawn a real `dinkyftpd` binary with ephemeral localhost SFTP and FTPS ports.
    pub fn spawn(bin_path: &Path, custom_data_dir: Option<&Path>, label: &str) -> io::Result<Self> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let root_dir = std::env::temp_dir().join(format!(
            "dinkyftp-bench-{label}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&root_dir)?;

        let (home_dir, remove_home_on_drop) = match custom_data_dir {
            Some(base) => {
                let d = base.join(format!("dinkyftp-bench-{label}-{nanos}"));
                fs::create_dir_all(&d)?;
                (d, true)
            }
            None => {
                let d = root_dir.join("home");
                fs::create_dir_all(&d)?;
                (d, false)
            }
        };

        // 1. Generate Ed25519 SSH host key and client key (pure Rust via russh::keys).
        let host_key_path = root_dir.join("ssh_host_ed25519_key");
        let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519)
            .map_err(|e| io::Error::other(format!("host key gen: {e}")))?;
        host_key
            .write_openssh_file(&host_key_path, LineEnding::LF)
            .map_err(|e| io::Error::other(format!("write host key: {e}")))?;

        let client_key_path = root_dir.join("bench_client_ed25519");
        let client_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519)
            .map_err(|e| io::Error::other(format!("client key gen: {e}")))?;
        client_key
            .write_openssh_file(&client_key_path, LineEnding::LF)
            .map_err(|e| io::Error::other(format!("write client key: {e}")))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&host_key_path, fs::Permissions::from_mode(0o600));
            let _ = fs::set_permissions(&client_key_path, fs::Permissions::from_mode(0o600));
        }
        let client_pub_openssh = client_key
            .public_key()
            .to_openssh()
            .map_err(|e| io::Error::other(format!("format pubkey: {e}")))?;

        // 2. Generate ephemeral ECDSA P-256 CA + leaf cert (CA:FALSE, SAN=IP:127.0.0.1)
        // so rustls/webpki performs full TLS 1.3 chain validation without dangerous() bypass.
        let tls_ca_key_path = root_dir.join("tls_ca_key.pem");
        let tls_ca_path = root_dir.join("tls_ca.pem");
        let tls_csr_path = root_dir.join("tls_leaf.csr");
        let tls_ext_path = root_dir.join("tls_leaf.ext");
        let tls_cert_path = root_dir.join("tls_cert.pem");
        let tls_key_path = root_dir.join("tls_key.pem");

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
                "/CN=dinkyftp-bench-ca",
                "-addext",
                "basicConstraints=critical,CA:TRUE",
                "-addext",
                "keyUsage=critical,keyCertSign,cRLSign",
                "-keyout",
            ])
            .arg(&tls_ca_key_path)
            .arg("-out")
            .arg(&tls_ca_path)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?;
        if !ca_status.success() {
            return Err(io::Error::other("openssl CA generation failed"));
        }

        let csr_status = Command::new("openssl")
            .args([
                "req",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
                "-nodes",
                "-subj",
                "/CN=localhost",
                "-keyout",
            ])
            .arg(&tls_key_path)
            .arg("-out")
            .arg(&tls_csr_path)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?;
        if !csr_status.success() {
            return Err(io::Error::other("openssl leaf CSR generation failed"));
        }

        fs::write(
            &tls_ext_path,
            "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n",
        )?;

        let sign_status = Command::new("openssl")
            .args(["x509", "-req", "-days", "1", "-in"])
            .arg(&tls_csr_path)
            .arg("-CA")
            .arg(&tls_ca_path)
            .arg("-CAkey")
            .arg(&tls_ca_key_path)
            .arg("-CAcreateserial")
            .arg("-extfile")
            .arg(&tls_ext_path)
            .arg("-out")
            .arg(&tls_cert_path)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?;
        if !sign_status.success() {
            return Err(io::Error::other("openssl leaf cert signing failed"));
        }

        // 3. Allocate ephemeral localhost ports and write TOML config with Argon2id password hash.
        let sftp_port = pick_ephemeral_port()?;
        let ftps_port = pick_ephemeral_port()?;
        let pw_hash = hash_password(BENCH_PASS).map_err(io::Error::other)?;
        let config_path = root_dir.join("dinkyftpd.toml");
        let config_toml = format!(
            r#"[sftp]
enabled = true
bind_addr = "127.0.0.1:{sftp_port}"
host_key_path = {host_key_path:?}
idle_timeout_secs = 600

[ftps]
enabled = true
bind_addr = "127.0.0.1:{ftps_port}"
allow_plaintext_ftp = false
require_tls_session_resumption = true
allow_active_mode = false
tls_cert_path = {tls_cert_path:?}
tls_key_path = {tls_key_path:?}

[defender]
enabled = true
ban_threshold = 5
observation_window_secs = 900
ban_duration_secs = 1800
max_tracked_ips = 16384

[api]
enabled = false

[[users]]
username = "{BENCH_USER}"
enabled = true
home_dir = {home_dir:?}
password_hash = {pw_hash:?}
public_keys = [{client_pub_openssh:?}]
permissions = ["*"]
"#
        );
        fs::write(&config_path, config_toml)?;

        let sftp_addr: SocketAddr = format!("127.0.0.1:{sftp_port}")
            .parse()
            .map_err(io::Error::other)?;
        let ftps_addr: SocketAddr = format!("127.0.0.1:{ftps_port}")
            .parse()
            .map_err(io::Error::other)?;

        // 4. Spawn real dinkyftpd binary and wait until both listeners accept TCP.
        let child = Command::new(bin_path)
            .args(["--config"])
            .arg(&config_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| io::Error::other(format!("spawn {}: {e}", bin_path.display())))?;
        let pid = child.id();

        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            if TcpStream::connect_timeout(&sftp_addr, Duration::from_millis(50)).is_ok()
                && TcpStream::connect_timeout(&ftps_addr, Duration::from_millis(50)).is_ok()
            {
                return Ok(Self {
                    child,
                    pid,
                    sftp_addr,
                    ftps_addr,
                    root_dir,
                    home_dir,
                    tls_ca_path: tls_ca_path.clone(),
                    client_key_path,
                    client_key: Arc::new(client_key),
                    remove_home_on_drop,
                });
            }
            std::thread::sleep(Duration::from_millis(25));
        }

        let mut inst = Self {
            child,
            pid,
            sftp_addr,
            ftps_addr,
            root_dir,
            home_dir,
            tls_ca_path,
            client_key_path,
            client_key: Arc::new(client_key),
            remove_home_on_drop,
        };
        inst.stop();
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "dinkyftpd did not open SFTP/FTPS ports in time",
        ))
    }

    pub fn snapshot(&self) -> ProcSnapshot {
        sample_proc(self.pid).unwrap_or_default()
    }

    pub fn stop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for DaemonInstance {
    fn drop(&mut self) {
        self.stop();
        if self.remove_home_on_drop {
            let _ = fs::remove_dir_all(&self.home_dir);
        }
        let _ = fs::remove_dir_all(&self.root_dir);
    }
}

fn pick_ephemeral_port() -> io::Result<u16> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    Ok(listener.local_addr()?.port())
}
