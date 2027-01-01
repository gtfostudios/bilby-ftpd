# Getting Started

This guide walks through building `dinkyftpd` from source, generating a minimal TOML configuration with one user, starting the daemon on non-privileged ports, and running a quick smoke check.

## Linux Packages (`.deb` and `.rpm`)

Download the matching `amd64` or `arm64` package from [GitHub Releases](https://github.com/gtfostudios/bilby-ftpd/releases), verify `SHA256SUMS`, and install with your package manager:

```sh
# Debian / Ubuntu
sudo apt install ./dinkyftpd_0.1.0-1_amd64.deb
# or: sudo dpkg -i ./dinkyftpd_0.1.0-1_amd64.deb

# RHEL / Fedora / Rocky / Alma
sudo dnf install ./dinkyftpd-0.1.0-1.x86_64.rpm
```

The packages install `/usr/bin/dinkyftpd`, `/lib/systemd/system/dinkyftpd.service`, and `/etc/dinkyftpd/dinkyftpd.toml`.

## Build from Source

Build the release binary from the repository root (requires Rust 1.88 or newer):

```sh
cargo build --release -p dinkyftpd
```

Generate an Argon2id password hash for a test account:

```sh
printf '%s\n' 'replace-with-strong-password' | ./target/release/dinkyftpd hash-password
```

Create a minimal test configuration and data directory (using non-default ports `2223`, `2123`, and `8091` from `deploy/dinkyftpd.toml.example` so it can run side by side with existing services):

```sh
mkdir -p ./tmp-dinkyftpd/data/alice
cat > ./tmp-dinkyftpd/dinkyftpd.toml <<'EOF'
users_file = "./tmp-dinkyftpd/users.toml"

[sftp]
enabled = true
bind_addr = "127.0.0.1:2223"
host_key_path = "./tmp-dinkyftpd/ssh_host_ed25519_key"

[ftps]
enabled = true
bind_addr = "127.0.0.1:2123"
allow_plaintext_ftp = false
require_tls_session_resumption = true
allow_active_mode = false
passive_port_range = [50000, 50100]
tls_cert_path = "./tmp-dinkyftpd/tls_cert.pem"
tls_key_path = "./tmp-dinkyftpd/tls_key.pem"

[defender]
enabled = true
ban_threshold = 5
observation_window_secs = 900
ban_duration_secs = 1800

[api]
enabled = true
bind_addr = "127.0.0.1:8091"
legacy_v2_compat = true
EOF

cat > ./tmp-dinkyftpd/users.toml <<'EOF'
[[users]]
username = "alice"
enabled = true
home_dir = "./tmp-dinkyftpd/data/alice"
password_hash = "$argon2id$..."
permissions = ["list", "download", "upload"]
EOF
```

Start the daemon with your config file:

```sh
./target/release/dinkyftpd --config ./tmp-dinkyftpd/dinkyftpd.toml
```

Check that the admin API and metrics listener came up:

```sh
curl -fsS http://127.0.0.1:8091/metrics | head -n 20
```

## How It Works

Running `dinkyftpd` without `--config` (or `-c`) prints a one-line summary of default listener settings and exits without starting any server.

When started with `--config`, the daemon loads the TOML file, merges any users from `users_file` (when that file exists), initializes the shared `UserDirectory` and `Defender`, and spawns whichever of `[api]`, `[ftps]`, and `[sftp]` are enabled.

The Tokio runtime defaults to `2` worker threads with `512 KiB` thread stacks to keep idle memory low. Override the thread count with `DINKYFTP_WORKER_THREADS` (clamped to `1..=16`).

For production installs on Linux, copy `deploy/dinkyftpd.service` to `/etc/systemd/system/dinkyftpd.service` and place configuration under `/etc/dinkyftpd/`. See [[Security, Defender, and Systemd|Security-Defender-and-Systemd]] for sandboxing and credential setup. On Windows, use the `.msi` installer and `setup.ps1` script documented in [[Windows Installation|Windows-Installation]].

## Common Pitfalls

If `tls_cert_path` or `tls_key_path` does not exist at startup, the FTPS listener still binds and prints `tls_loaded=false`. With `allow_plaintext_ftp = false`, clients cannot log in until valid PEM cert and key files are in place and the daemon restarts.

Do not pass the example `users.toml` without replacing the placeholder `$argon2id$...` string. Generate a real hash with `dinkyftpd hash-password` first.

The admin API falls back to username `admin` and password `change-me` when neither `DINKYFTP_ADMIN_USER`/`DINKYFTP_ADMIN_PASS` nor `$CREDENTIALS_DIRECTORY/admin.env` is set. Set real credentials before exposing or sharing the host.

## See Also

- [[Home]]
- [[Configuration and Users|Configuration-and-Users]]
- [[dinkyftpd|dinkyftpd]]
- [[Security, Defender, and Systemd|Security-Defender-and-Systemd]]
