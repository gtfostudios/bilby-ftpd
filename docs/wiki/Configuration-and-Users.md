# Configuration and Users

This guide covers every TOML section, key, default value, user field, quota setting, permission token, and CIDR rule parsed by `bilby-core` in `bilby-ftpd` v0.1.0.

## Minimal Working Setup

Save this baseline to `/etc/bilby-ftpd/bilby-ftpd.toml` and split accounts into `users.toml` so API mutations persist cleanly without rewriting your server settings:

```toml
users_file = "/etc/bilby-ftpd/users.toml"

[sftp]
enabled = true
bind_addr = "0.0.0.0:2223"
host_key_path = "/etc/bilby-ftpd/ssh_host_ed25519_key"
max_auth_tries = 3
idle_timeout_secs = 300

[ftps]
enabled = true
bind_addr = "0.0.0.0:2123"
allow_plaintext_ftp = false
require_tls_session_resumption = true
allow_active_mode = false
passive_port_range = [50000, 50100]
tls_cert_path = "/etc/bilby-ftpd/tls_cert.pem"
tls_key_path = "/etc/bilby-ftpd/tls_key.pem"

[defender]
enabled = true
ban_threshold = 5
observation_window_secs = 900
ban_duration_secs = 1800
max_tracked_ips = 16384
exempt_cidrs = ["127.0.0.1/8", "::1/128"]

[api]
enabled = true
bind_addr = "127.0.0.1:8091"
legacy_v2_compat = true
```

Note that `deploy/bilby-ftpd.toml.example` uses ports `2223`, `2123`, and `8091` for side-by-side testing. Built-in code defaults use `2222`, `2121`, and `8090` as listed in the tables below.

## Top-Level Keys

| Key | Type | Default | Notes |
| :--- | :--- | :--- | :--- |
| `users_file` | Path string | unset | Optional external TOML file containing `[[users]]`. Merged at load time and updated atomically (`0600`) on API user mutations. |
| `users` | Array of tables | `[]` | Inline `[[users]]` entries. When a username appears in both `users` and `users_file`, the inline entry wins. |

## `[sftp]`

| Key | Type | Default | Notes |
| :--- | :--- | :--- | :--- |
| `enabled` | bool | `true` | Enables the SFTP v3 listener. |
| `bind_addr` | string | `"0.0.0.0:2222"` | TCP socket address to bind. |
| `host_key_path` | path | `"/etc/bilby-ftpd/ssh_host_ed25519_key"` | Ed25519 SSH host key path. |
| `max_auth_tries` | integer | `3` | Maximum authentication attempts per connection (parsed and migrated in `SftpConfig`, not yet enforced by `bilby-sftp`'s `russh` handler). |
| `idle_timeout_secs` | integer | `300` | Idle session timeout in seconds. |

## `[ftps]`

| Key | Type | Default | Notes |
| :--- | :--- | :--- | :--- |
| `enabled` | bool | `true` | Enables the FTPS listener. |
| `bind_addr` | string | `"0.0.0.0:2121"` | Control channel bind address. |
| `implicit_tls_port` | integer | unset | Optional implicit FTPS port field in config schema; `bilby-ftpd` `main.rs` does not yet spawn an implicit TLS listener (`implicit_tls: false`). |
| `allow_plaintext_ftp` | bool | `false` | Keeps unencrypted FTP disabled unless explicitly enabled. |
| `require_tls_session_resumption` | bool | `true` | Policy flag parsed and stored as default; `bilby-ftp` currently uses `rustls` defaults and does not yet separately reject non-resumed data-channel handshakes. |
| `allow_active_mode` | bool | `false` | Disables `PORT`/`EPRT` active mode by default. |
| `passive_port_range` | `[u16, u16]` | `[50000, 50100]` | Inclusive port range for passive data listeners (`bind_passive_listener` in `bilby-ftp` currently binds ephemeral port `0` rather than selecting from this range). |
| `tls_cert_path` | path | `"/etc/bilby-ftpd/tls_cert.pem"` | PEM certificate chain path. |
| `tls_key_path` | path | `"/etc/bilby-ftpd/tls_key.pem"` | PEM private key path. |

## `[defender]`

| Key | Type | Default | Notes |
| :--- | :--- | :--- | :--- |
| `enabled` | bool | `true` | Enables the adaptive brute-force and DoS ban engine. |
| `ban_threshold` | integer | `5` | Failed attempts inside the observation window before banning. |
| `observation_window_secs` | integer | `900` | Rolling window length in seconds. |
| `ban_duration_secs` | integer | `1800` | Base ban duration in seconds. |
| `max_tracked_ips` | integer | `16384` | Upper bound on tracked IP entries in memory. |
| `exempt_cidrs` | array of strings | `["127.0.0.1/8", "::1/128"]` | CIDRs exempt from banning (`main.rs` currently constructs `DefenderPolicy` with `..Default::default()`, so only loopback exemptions apply today). |

## `[api]`

| Key | Type | Default | Notes |
| :--- | :--- | :--- | :--- |
| `enabled` | bool | `true` | Enables the admin REST API and Prometheus `/metrics` listener. |
| `bind_addr` | string | `"127.0.0.1:8090"` | Loopback by default; keep behind a reverse proxy or SSH tunnel if accessed remotely. |
| `legacy_v2_compat` | bool | `true` | Enables the `/api/v2` compatibility layer alongside `/api/v1`. Accepts the serde alias `sftpgo_v2_compat`. |

## Users, Virtual Folders, and Quotas

Each entry in `users` (inline or in `users_file`) uses the following fields:

| Key | Type | Default | Notes |
| :--- | :--- | :--- | :--- |
| `username` | string | required | Unique account identifier. |
| `enabled` | bool | `true` | Set to `false` to block logins without deleting the record. |
| `home_dir` | path | required | Physical root directory for the user's virtual filesystem. |
| `password_hash` | string | unset | Optional password hash. Supports `$argon2id$`, `$apr1$`, `{SHA}`, and `sha256$<hex>`. |
| `public_keys` | array of strings | `[]` | Authorized SSH public key lines. Compared in constant time on `<key-type> <base64>`, ignoring trailing comments. |
| `permissions` | array of strings | `["list", "download"]` | Default base permissions (read-only). |
| `allowed_cidrs` | array of strings | `[]` | If non-empty, peer IP must match at least one CIDR. |
| `denied_cidrs` | array of strings | `[]` | Checked before `allowed_cidrs`; matching IPs are always denied. |
| `virtual_folders` | array of tables | `[]` | Extra directory mounts inside the user's virtual tree. |
| `quota` | table | all `0` | Per-user storage and bandwidth limits (`0` means unlimited). |

Example `users.toml` entry with a virtual folder and quota:

```toml
[[users]]
username = "deploy"
enabled = true
home_dir = "/var/lib/bilby-ftpd/data/deploy"
public_keys = ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKey deploy@workstation"]
permissions = ["list", "download", "upload", "create_dirs", "overwrite"]
allowed_cidrs = ["198.51.100.0/24"]
denied_cidrs = ["198.51.100.99/32"]

[[users.virtual_folders]]
virtual_path = "/shared"
physical_path = "/var/lib/bilby-ftpd/shared"
permissions = ["list", "download"]

[users.quota]
max_bytes = 1073741824
max_files = 5000
upload_bandwidth_kbps = 0
download_bandwidth_kbps = 0
```

`virtual_folders` accepts `virtual_path` (required), `physical_path` (required), and `permissions` (default `["list", "download"]`).

`quota` accepts `max_bytes`, `max_files`, `upload_bandwidth_kbps`, and `download_bandwidth_kbps`. Every field defaults to `0` (unlimited). Note that `upload_bandwidth_kbps` and `download_bandwidth_kbps` are parsed in `QuotaConfig` but not yet wired into `bilby-sftp` or `bilby-ftp` transfer loops.

## Permission Tokens and ACL Semantics

`Permissions::from_tokens` matches tokens case-insensitively after trimming whitespace. Unknown tokens resolve to no permission.

| Token(s) | Bit | Meaning |
| :--- | :--- | :--- |
| `*`, `all` | all | Grants all permissions below. |
| `list` | `1 << 0` | List directory entries. |
| `read`, `download` | `1 << 1` | Read and download files. |
| `write`, `upload` | `1 << 2` | Create and upload files. |
| `delete`, `delete_files` | `1 << 3` | Delete files. |
| `rename`, `rename_files`, `rename_dirs` | `1 << 4` | Rename files and directories. |
| `mkdir`, `create_dirs` | `1 << 5` | Create directories. |
| `rmdir`, `delete_dirs` | `1 << 6` | Remove directories. |
| `overwrite` | `1 << 7` | Overwrite existing files. |
| `chmod` | `1 << 8` | Change file mode bits. |
| `symlink`, `create_symlinks` | `1 << 9` | Create symlinks. |

In `bilby-core`, `CompiledAclRule` compiles glob patterns into linear-time `O(n)` ASCII NFAs via `bilby-math::matchers` (256-byte pattern limit, 64 KiB NFA limit) to prevent regex denial-of-service. When evaluating rules, all matching `allow` bits accumulate, all matching `deny` bits accumulate, and `deny` always wins over `allow`. At runtime, `bilby-sftp` and `bilby-ftp` currently pass an empty `acl_rules` slice, so base user and virtual-folder permissions apply.

## IP CIDR Rules and Password Verification

`is_ip_allowed_for_user` evaluates `denied_cidrs` first, then `allowed_cidrs`. If either list contains a malformed CIDR entry, verification fails closed and denies the login.

Password checks run in constant time through `bilby-sec`. Generate new hashes with `bilby-ftpd hash-password`, which produces salted OWASP Argon2id PHC strings (`$argon2id$...`). Legacy `$apr1$`, `{SHA}`, and `sha256$<hex>` formats are also verified so migrated accounts keep working.

## Persistence and `SIGHUP` Reloads

When `users_file` is configured, every API user create, update, or delete writes the sorted `[[users]]` document atomically to `users_file` with mode `0600`. Updating a user via the runtime store with `password_hash` omitted preserves the existing password hash instead of wiping it.

Sending `SIGHUP` to the daemon reloads `users` from `--config` (including `users_file`) and atomically swaps the in-memory user map without dropping active sessions.

## Common Pitfalls

`SIGHUP` only reloads user records. Changes to `[sftp]`, `[ftps]`, `[defender]`, `[api]`, or TLS certificate paths require restarting the service.

If `users_file` points to a path that does not exist yet at startup, `ServerConfig::load_from_file` skips reading it without error. Creating or updating a user via the API later writes the file atomically.

## See Also

- [[Getting Started|Getting-Started]]
- [[bilby-ftpd|bilby-ftpd]]
- [[bilby-ftpd-migrate|bilby-ftpd-migrate]]
- [[SFTP and Virtual Filesystem|SFTP-and-Virtual-Filesystem]]
- [[Admin API and Metrics|Admin-API-and-Metrics]]
