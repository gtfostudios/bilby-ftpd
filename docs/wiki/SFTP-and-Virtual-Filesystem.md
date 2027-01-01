# SFTP and Virtual Filesystem

Use this guide when configuring SFTP v3 transport hardening, tuning transfer limits, mounting virtual folders into a user's chroot-free jail, or understanding how `dinkyftpd` enforces quotas, ACLs, atomic uploads, and streaming checksums.

## Minimal Working Setup

Enable SFTP with an Ed25519 host key, a read-only shared virtual folder, and byte/file quotas in `dinkyftpd.toml`:

```toml
[sftp]
enabled = true
bind_addr = "0.0.0.0:2222"
host_key_path = "/etc/dinkyftpd/ssh_host_ed25519_key"
max_auth_tries = 3
idle_timeout_secs = 300

[[users]]
username = "alice"
home_dir = "/srv/dinkyftpd/alice"
public_keys = ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyData alice@workstation"]
permissions = ["list", "download", "upload", "overwrite", "delete", "rename", "create_dirs", "delete_dirs"]

[[users.virtual_folders]]
virtual_path = "/shared"
physical_path = "/srv/dinkyftpd/shared"
permissions = ["list", "download"]

[users.quota]
max_bytes = 10737418240
max_files = 50000
```

Connect with OpenSSH `sftp`:

```sh
sftp -P 2222 alice@files.example.test
```

Upload a file non-interactively and list the mounted virtual folder using a batch file:

```sh
cat > batch.txt <<'EOF'
put backup.tar.zst /backup.tar.zst
ls -l /shared
EOF
sftp -P 2222 -b batch.txt alice@files.example.test
```

## How It Works

### SFTP v3 Protocol and Wire Limits

`dinkyftp-sftp` implements SFTP v3 (`draft-ietf-secsh-filexfer-02`, `SFTP_PROTOCOL_VERSION = 3`) over an async SSH2 server powered by `russh`. Each connection splits the channel stream into an independent reader/dispatch loop and a bounded writer task (`mpsc` depth `64`) that drains queued replies before issuing a single `flush()`.

| Constant | Value | Purpose |
| :--- | :--- | :--- |
| `MAX_PACKET_LEN` | `524,288` bytes (512 KiB) | Hard ceiling on incoming and decoded SFTP packet payloads. |
| `MAX_IO_LEN` | `261,120` bytes (255 KiB) | Maximum single `READ` or `WRITE` chunk length, advertised via `limits@openssh.com`. |
| `MAX_OPEN_HANDLES` | `64` | Maximum simultaneous open file and directory handles per session. |
| `READDIR_BATCH_SIZE` | `64` | Maximum directory entries returned per `SSH_FXP_READDIR` reply. |
| `STAGED_WRITE_BUF_BYTES` | `131,072` bytes (128 KiB) | `BufWriter` buffer size for staged upload handles. |

The server advertises these extensions in `SSH_FXP_VERSION`:

| Extension | Version | Behavior |
| :--- | :--- | :--- |
| `posix-rename@openssh.com` | `1` | Atomic rename allowing overwrite when the caller holds `OVERWRITE`. |
| `fsync@openssh.com` | `1` | Flushes the write buffer and calls `sync_all()` on an open file handle. |
| `limits@openssh.com` | `1` | Returns `MAX_PACKET_LEN`, `MAX_IO_LEN` (read), `MAX_IO_LEN` (write), and `MAX_OPEN_HANDLES`. |
| `copy-data` | `1` | Server-side copy between two distinct open handles, capped at `16 MiB` per request. |
| `hardlink@openssh.com` | `1` | Creates a hard link inside the confined VFS when the caller holds `write`/`upload` and `overwrite` permissions. |
| `statvfs@openssh.com` | `2` | Returns filesystem block/inode statistics via safe `rustix` on Unix; returns `SSH_FX_OP_UNSUPPORTED` on Windows. |

### PROXY Protocol v1/v2

When `trusted_proxy_cidrs` is configured in `dinkyftpd.toml`, `dinkyftp-sftp` parses HAProxy PROXY Protocol v1/v2 headers from matching proxy peers via `dinkyftp-net::proxy` before starting the SSH2 handshake, so Defender attributes real client IPs.

### SSH2 Cryptography and Subsystem Surface

`DinkyFTPDSftpServer::build_ssh_config` configures `russh` with post-quantum hybrid key exchange, strict-KEX mitigation for Terrapin (`CVE-2023-48795`), and AEAD ciphers only.

| Layer | Negotiated Preference Order |
| :--- | :--- |
| Key exchange | `mlkem768x25519-sha256`, `sntrup761x25519-sha512@openssh.com`, `curve25519-sha256`, `kex-strict-s-v00@openssh.com` |
| Ciphers | `aes256-gcm@openssh.com`, `aes128-gcm@openssh.com`, `chacha20-poly1305@openssh.com` |
| Host key | Ed25519 loaded from `sftp.host_key_path` (default `/etc/dinkyftpd/ssh_host_ed25519_key`) |

Transport settings use a `4 MiB` SSH2 channel window, `32,768`-byte SSH packet maximum, and `TCP_NODELAY`. Failed auth attempts incur a `250 ms` initial rejection delay and `2 s` rejection time, and `idle_timeout_secs` is floored at `30` seconds.

The SSH2 handler accepts only the `"sftp"` subsystem in `subsystem_request`. Any other subsystem request fails immediately, and no shell, PTY, or exec handlers are exposed.

### VFS Jail and Virtual Folder Mounts

Every path passed by an SFTP or FTPS client goes through `dinkyftp-vfs::VirtualFs`. Normalization rejects NUL (`0x00`), ASCII control bytes (`< 0x20`), and lexical traversal above `/`. `SSH_FXP_REALPATH` returns only normalized virtual paths and never exposes host filesystem paths.

Read handles and checksum calculations open files via `cap-std::fs::Dir` (`openat2` with `RESOLVE_BENEATH` on Linux), preventing symlink TOCTOU escapes (`CWE-367`). Write, `mkdir`, and rename destinations validate parent directory confinement with `ensure_confined_path` before touching disk.

Virtual folder mounts (`[[users.virtual_folders]]`) are canonicalized at load time and sorted by descending `virtual_prefix` length so nested mounts match deterministically (longest prefix wins). When a client lists a parent directory via `OPENDIR`/`READDIR`, `virtual_mount_children` injects direct child mount names into a deduplicated `BTreeMap`.

### Permissions, ACLs, and Quotas

Base permissions come from the user's `permissions` list (or each virtual folder's `permissions` list, which defaults to `["list", "download"]`). Recognized tokens are `*` (`all`), `list`, `read` (`download`), `write` (`upload`), `delete` (`delete_files`), `rename` (`rename_files`, `rename_dirs`), `mkdir` (`create_dirs`), `rmdir` (`delete_dirs`), `overwrite`, `chmod`, and `symlink` (`create_symlinks`).

Path ACL evaluation (`dinkyftp-core::acl`) compiles glob patterns into linear-time `O(n)` NFAs via `dinkyftp-math::matchers` (max `256` bytes per pattern, `64 KiB` NFA state cap) to prevent ReDoS. Evaluation unions `allow` and `deny` across every matching rule and subtracts `deny` last, so deny always wins.

Per-user TOML `acl_rules` are compiled into `CompiledAclRule` matchers at load time and enforced by `VirtualFs` alongside base user permissions and per-mount permissions.

`QuotaTracker` tracks `max_bytes` and `max_files` (`0` means unlimited). Limits are checked on `OPEN` (for newly created files), on every `WRITE` chunk, and on FTPS `STOR`. Usage increments when an upload commits on `CLOSE` and decrements on `remove_file`.

### Atomic Staged Uploads

SFTP write handles never write directly over an existing destination file. `handle_open` creates a sibling temp file named `.dinkyftpd-stage.<pid>.<handle_id>.<nanos>` using `create_new(true)` in the same directory as the target.

Directory listings (`OPENDIR`/`READDIR` and FTPS `LIST`/`NLST`/`MLSD`) hide entries starting with `.dinkyftpd-stage.`. On `SSH_FXP_CLOSE`, the session flushes the `128 KiB` `BufWriter`, calls `sync_all()`, and atomically renames the temp file into place. If the client disconnects before `CLOSE`, the `Drop` implementation deletes the uncommitted staging file.

For non-truncating writes or appends against an existing file, the existing bytes are copied into the staging file before writes begin.

### Streaming Checksums

`VirtualFs::hash_file` opens the target via `open_confined_read` (`openat2(RESOLVE_BENEATH)`) and hashes it in fixed `64 KiB` chunks using `dinkyftp-sec::hash::HashAlgorithm::hash_reader`. Supported algorithms are `MD5`, `SHA-1`, `SHA-256`, and `SHA-512`. These power the FTPS `HASH`, `XSHA256`, `XSHA512`, `XSHA1`, and `XMD5` commands without buffering whole files in memory.

## Common Pitfalls

Host key missing on startup: if `sftp.host_key_path` does not exist, `dinkyftpd` generates an ephemeral in-memory Ed25519 key. Clients will see host key changed warnings after every restart until you persist a real key file owned by the service user with `0600` permissions.

Uploads failing with permission denied on overwrite: `SSH_FXF_CREAT` without the `overwrite` token fails when the destination already exists, even if the user holds `upload`. Add `"overwrite"` to the user's or virtual mount's `permissions` list if replacements are expected.

`RENAME` failing when destination exists: standard SFTP v3 `SSH_FXP_RENAME` rejects existing destinations with `AlreadyExists`. Clients that need atomic replacement should use the `posix-rename@openssh.com` extension, and the user must hold both `rename` and `overwrite`.

OpenSSH `sftp` asking for a shell or `scp`: legacy `scp` or SSH commands fail because only the `"sftp"` subsystem is registered. Modern OpenSSH `scp` uses SFTP by default (or pass `-s` explicitly).

## See Also

- [[Home]]
- [[Configuration and Users|Configuration-and-Users]]
- [[FTPS and TLS|FTPS-and-TLS]]
- [[Security, Defender, and Systemd|Security-Defender-and-Systemd]]
- [[Troubleshooting and FAQ|Troubleshooting-and-FAQ]]
