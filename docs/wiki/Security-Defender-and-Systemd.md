# Security, Defender, and Systemd

Use this guide to review `bilby-ftpd`'s security boundaries, tune the built-in Defender auto-ban engine and bandwidth limiter, and deploy the daemon under systemd with encrypted credentials.

## Minimal Working Setup

Install the shipped systemd unit (`deploy/bilby-ftpd.service`), encrypt your admin API credentials with `systemd-creds`, and wire them in via a drop-in override:

```sh
sudo cp deploy/bilby-ftpd.service /etc/systemd/system/bilby-ftpd.service
sudo install -d -m 0750 /etc/bilby-ftpd /var/lib/bilby-ftpd
sudo chown -R bilby-ftpd:bilby-ftpd /var/lib/bilby-ftpd

printf 'BILBY_ADMIN_USER=admin\nBILBY_ADMIN_PASS=%s\nBILBY_TOKEN_SECRET=%s\n' \
  "$(openssl rand -base64 24)" \
  "$(openssl rand -hex 32)" | \
  sudo systemd-creds encrypt --name=admin.env /dev/stdin /etc/credstore.encrypted/bilby-admin.env

sudo systemctl edit bilby-ftpd
```

Add the encrypted credential directive in the drop-in editor:

```ini
[Service]
LoadCredentialEncrypted=admin.env:/etc/credstore.encrypted/bilby-admin.env
```

Enable and start the service:

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now bilby-ftpd
sudo systemctl status bilby-ftpd
```

## Security Posture

Every crate in the `bilby-ftpd` workspace enforces `#![forbid(unsafe_code)]`. Protocol parsing and cryptography run in pure Rust (`rustls`, `russh`, `bilby-sec`, `bilby-net`, `bilby-math`), eliminating C buffer overflow, use-after-free, and OpenSSL memory corruption classes.

Virtual filesystem access confines every user to `home_dir` and explicit `virtual_folders` mounts using `bilby-sec::path` plus capability-based `cap-std::fs::Dir` (`openat2(RESOLVE_BENEATH)` on Linux). Uploads stage and commit atomically through `bilby-sec::fs` (`fsync` plus rename), and NUL or control bytes in paths are rejected.

Path ACL matching compiles glob patterns through `bilby-math::matchers` (`compile_ascii_regex` with `glob_to_regex`) into linear-time `O(n)` NFAs, capping pattern length at 256 bytes and compiled automaton size at `64 KiB` so adversarial globs cannot cause ReDoS backtracking. During permission evaluation (`evaluate_permissions`), all matching rules union their `allow` bits and union their `deny` bits, then subtract `deny` last so deny rules always win.

Authentication compares credentials and SSH public keys in constant time (`bilby_sec::ct::ct_eq_str`). Failed checks return an opaque `AuthResult::Denied` to avoid user enumeration. Per-user CIDR filtering checks `denied_cidrs` before `allowed_cidrs` and fails closed on any malformed CIDR entry.

Password hashing uses salted Argon2id PHC strings (`$argon2id$...`) via `bilby-ftpd hash-password`. For migrated accounts, `verify_password` also accepts legacy `$apr1$`, `{SHA}`, and `sha256$<hex>` hashes through constant-time verifiers. Plaintext FTP is disabled by default (`allow_plaintext_ftp = false`). FTPS uses `rustls` with `with_safe_default_protocol_versions()` (TLS 1.3 and TLS 1.2) and enforces `PASV` peer-IP equality; `require_tls_session_resumption` defaults to `true` in config policy, though `execute_data_transfer` does not yet separately reject non-resumed data-channel TLS handshakes. Active mode (`PORT`/`EPRT`) is off by default with bounce and bogon/SSRF checks (`is_safe_active_data_target`).

SFTP negotiates hybrid post-quantum key exchange (`mlkem768x25519-sha256` for OpenSSH 10+ and `sntrup761x25519-sha512@openssh.com` for OpenSSH 9.x) with `curve25519-sha256` fallback and Terrapin strict-KEX (`CVE-2023-48795`).

## Defender Adaptive Auto-Ban Engine

Defender (`crates/bilby-defender/src/lib.rs`) tracks failed logins and hostile protocol events per source IP. Every lookup, violation record, and unban normalizes IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) via `bilby_net::cidr::normalize_ip` so dual-stack clients cannot bypass bans by switching address family.

Default configuration in `[defender]`:

```toml
[defender]
enabled = true
ban_threshold = 5
observation_window_secs = 900
ban_duration_secs = 1800
max_tracked_ips = 16384
exempt_cidrs = ["127.0.0.1/8", "::1/128"]
```

| Key | Default | Behavior |
| :--- | :--- | :--- |
| `enabled` | `true` | Enables adaptive IP banning. |
| `ban_threshold` | `5` | Cumulative violation points within `observation_window_secs` before a ban triggers. |
| `observation_window_secs` | `900` | Window (seconds) after which an unbanned host's score resets to `0`. |
| `ban_duration_secs` | `1800` | Base ban duration (seconds) for the first offense. |
| `max_tracked_ips` | `16384` | Hard memory cap, clamped to `64..=262144` in `Defender::new()`. |
| `exempt_cidrs` | `["127.0.0.1/8", "::1/128"]` | Config list for exempt CIDRs. Note that `main.rs` currently constructs `DefenderPolicy` with `Default::default()` loopback exemption. |

Repeat offenses apply exponential backoff capped at `8x` the base ban duration:

| Offense Count | Multiplier | Duration at Default `1800s` |
| :--- | :--- | :--- |
| 1 | `1x` | `1800s` (30 min) |
| 2 | `2x` | `3600s` (1 hour) |
| 3 | `4x` | `7200s` (2 hours) |
| 4+ | `8x` | `14400s` (4 hours) |

When the tracked IP table reaches `max_tracked_ips` and a new IP arrives, Defender first prunes expired entries (unbanned hosts whose observation window has elapsed). If the table is still full, it evicts the entry with the oldest `window_start` to keep memory bounded.

Inspect active bans or unban an IP via the Admin API:

```sh
curl -sf http://127.0.0.1:8090/api/v1/defender/hosts -H "Authorization: Bearer $TOKEN"
curl -sf -X DELETE http://127.0.0.1:8090/api/v1/defender/hosts/203.0.113.42 -H "Authorization: Bearer $TOKEN"
```

## Bandwidth Limiter (GCRA)

`BandwidthLimiter` in `bilby-defender` wraps `bilby_net::ratelimit::GcraLimiter::check_n` to throttle per-user byte throughput (`bytes_per_sec` sustained rate, `burst_bytes` burst allowance, and a bounded `max_tracked_users` table). User quota config keys `upload_bandwidth_kbps` and `download_bandwidth_kbps` (`0` = unlimited) define per-account limits in KiB/s, though `bilby-sftp` and `bilby-ftp` do not yet wire `BandwidthLimiter` into transfer loops.

## Systemd Unit Hardening and Reloads

The shipped `deploy/bilby-ftpd.service` runs as unprivileged user and group `bilby-ftpd` with `SupplementaryGroups=www-data` and `UMask=0002` so shared web roots stay group-writable when needed. It grants only `CAP_NET_BIND_SERVICE` (`CapabilityBoundingSet` and `AmbientCapabilities`) for binding privileged ports such as `21` or `22`.

Hardening directives enabled in the default unit:

| Directive | Value | Purpose |
| :--- | :--- | :--- |
| `NoNewPrivileges` | `yes` | Blocks privilege escalation via setuid or file capabilities. |
| `PrivateTmp` | `true` | Isolates `/tmp` and `/var/tmp` from other services. |
| `PrivateDevices` / `DevicePolicy` | `yes` / `closed` | Restricts access to physical device nodes. |
| `ProtectSystem` | `strict` | Mounts system trees read-only. |
| `ReadWritePaths` | `/var/lib/bilby-ftpd` | Grants write access only to the data directory. |
| `ProtectHome` | `true` | Hides `/home`, `/root`, and `/run/user`. |
| `ProtectKernelTunables` | `true` | Prevents writes to `/proc/sys` and sysfs tunables. |
| `ProtectKernelModules` | `true` | Blocks kernel module loading. |
| `ProtectKernelLogs` | `true` | Blocks reading or writing kernel ring buffer logs. |
| `ProtectControlGroups` | `true` | Mounts cgroup filesystems read-only. |
| `RestrictAddressFamilies` | `AF_INET AF_INET6 AF_UNIX` | Blocks raw, packet, and netlink sockets. |
| `LimitNOFILE` | `8192` | Raises open file descriptor ceiling. |

File permissions to keep tight on disk:

- `bilby-ftpd.toml`: `0640` (owned by `root:bilby-ftpd` or `bilby-ftpd:bilby-ftpd`).
- `users.toml` (`users_file`): `0600` (enforced automatically by `atomic_write_file` on API saves and `bilby-ftpd migrate --out-users`).
- `ssh_host_ed25519_key` and `tls_key.pem`: `0600` owned by `bilby-ftpd`, or passed via systemd `LoadCredential=`.
- `bilby-ftpd.env` (if used instead of `LoadCredentialEncrypted`): `0600`.

Reloading users without dropping active sessions works with `SIGHUP`:

```sh
sudo systemctl kill -s HUP bilby-ftpd
```

On `SIGHUP`, `bilby-ftpd` re-reads `--config` (including its `users_file`) and atomically swaps `UserDirectory` via `replace_users()`. If parsing fails, the running user table stays unchanged and an error is logged to stderr (`journalctl -u bilby-ftpd`). Listening sockets, TLS certificates, and Defender policy require a full restart (`systemctl restart bilby-ftpd`).

## Common Pitfalls

Using `EnvironmentFile=/etc/bilby-ftpd/bilby-ftpd.env` leaves admin credentials readable by anyone with process or unit inspection privileges. Prefer `LoadCredentialEncrypted=admin.env:...` so systemd decrypts credentials only inside the service's private `$CREDENTIALS_DIRECTORY`.

If `users_file` lives under `/etc/bilby-ftpd/users.toml` while `ProtectSystem=strict` is active, API writes will fail silently unless `/etc/bilby-ftpd` is added to `ReadWritePaths=` or `users_file` is moved under `/var/lib/bilby-ftpd/users.toml`.

## See Also

- [[Windows Installation|Windows-Installation]]
- [[Admin API and Metrics|Admin-API-and-Metrics]]
- [[Configuration and Users|Configuration-and-Users]]
- [[FTPS and TLS|FTPS-and-TLS]]
- [[SFTP and Virtual Filesystem|SFTP-and-Virtual-Filesystem]]
- [[Troubleshooting and FAQ|Troubleshooting-and-FAQ]]
