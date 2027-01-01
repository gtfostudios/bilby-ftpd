# dinkyftpd

Runs the unified SFTP v3, FTPS (explicit TLS 1.3), Admin API, and Prometheus metrics daemon in one binary. It also provides the `hash-password` and `migrate` subcommands for credential generation and config conversion.

## Synopsis

```sh
dinkyftpd [--config <PATH> | -c <PATH>]
dinkyftpd --service [--config <PATH> | -c <PATH>]
dinkyftpd --version | -V
dinkyftpd hash-password [plaintext]
dinkyftpd migrate --config <PATH> [OPTIONS]
```

## Common Examples

Start the daemon with a TOML configuration file:
```sh
dinkyftpd --config /etc/dinkyftpd/dinkyftpd.toml
```

Print the compiled version:
```sh
dinkyftpd --version
```

Print default listener settings without starting any sockets:
```sh
dinkyftpd
```

Generate a salted Argon2id PHC password hash from stdin (recommended over passing the password as a shell argument):
```sh
printf '%s\n' 'replace-with-strong-password' | dinkyftpd hash-password
```

Convert an existing SFTPGo config and user dump into split TOML files:
```sh
dinkyftpd migrate --from sftpgo --config /etc/sftpgo/sftpgo.json --data /var/lib/sftpgo/dumpdata.json --out-config /etc/dinkyftpd/dinkyftpd.toml --out-users /etc/dinkyftpd/users.toml
```

## Options and Subcommands

### Main Daemon Flags

| Flag | Default | Notes |
| :--- | :--- | :--- |
| `-c, --config <PATH>` | none | Load TOML configuration (and optional `users_file`) and start enabled listeners. If omitted in console mode, prints a one-line summary of defaults and exits `0`. |
| `--service` | off | Windows only. Runs under the Windows Service Control Manager as service `DinkyFTPDFtpd`, handling `Interrogate`, `Stop`, and `Shutdown`. Defaults `--config` to `C:\ProgramData\dinkyftpd\config\dinkyftpd.toml` when omitted. On non-Windows targets, prints `--service is only supported on Windows` and exits `1`. |
| `-V, --version` | none | Print `dinkyftpd <version>` and exit `0`. Checked anywhere in the argument list before subcommand dispatch. |

### `hash-password`

```sh
dinkyftpd hash-password [plaintext]
```

Hashes a password into a salted Argon2id PHC string (`$argon2id$...`) and prints it to stdout. If no positional argument is given, reads from stdin and strips trailing `\r` and `\n`. Passing an empty password fails with `password cannot be empty`.

### `migrate`

Converts configurations and user databases from SFTPGo, ProFTPD, Pure-FTPd, OpenSSH `sshd_config`, or unFTP into `dinkyftpd` TOML format. See [[dinkyftpd-migrate]] for all flags, format mappings, and edge cases.

### Environment Variables

| Variable | Default | Notes |
| :--- | :--- | :--- |
| `DINKYFTP_WORKER_THREADS` | `2` | Tokio worker thread count, clamped to `1..=16`. Each worker uses a `512 KiB` stack. Unparseable values fall back to `2`. |
| `CREDENTIALS_DIRECTORY` | unset | When provided (for example by systemd `LoadCredentialEncrypted`), reads `$CREDENTIALS_DIRECTORY/admin.env` for `KEY=VALUE` pairs. On Windows, if that file is not loaded, checks `%PROGRAMDATA%\dinkyftpd\config\admin.env` (falling back to `C:\ProgramData\dinkyftpd\config\admin.env`). Non-empty `DINKYFTP_ADMIN_USER`, `DINKYFTP_ADMIN_PASS`, and `DINKYFTP_TOKEN_SECRET` values in `admin.env` override process environment variables. |
| `DINKYFTP_ADMIN_USER` | `admin` | Username for the Admin API listener. |
| `DINKYFTP_ADMIN_PASS` | `change-me` | Password for the Admin API listener. Change this in production via `admin.env` or environment config. |
| `DINKYFTP_TOKEN_SECRET` | random 64 hex chars | Signing secret for Admin API tokens. If unset or empty, a 32-byte CSPRNG value is generated at startup. |

## Default Listener and Security Settings

When no `--config` file overrides them, `dinkyftpd` uses these defaults:

| Section | Key | Default |
| :--- | :--- | :--- |
| `[sftp]` | `enabled` / `bind_addr` | `true` / `0.0.0.0:2222` |
| `[ftps]` | `enabled` / `bind_addr` | `true` / `0.0.0.0:2121` |
| `[ftps]` | `allow_plaintext_ftp` | `false` |
| `[ftps]` | `require_tls_session_resumption` | `true` |
| `[ftps]` | `allow_active_mode` | `false` |
| `[ftps]` | `passive_port_range` | `[50000, 50100]` |
| `[defender]` | `enabled` / `ban_threshold` | `true` / `5` |
| `[api]` | `enabled` / `bind_addr` | `true` / `127.0.0.1:8090` |

## Behavior and Edge Cases

Both the SFTP and FTPS listeners bind with `SO_REUSEADDR`, `TCP_NODELAY`, `4 MiB` kernel socket buffers, and a listen backlog of `1024`. The Admin API listener uses standard Tokio TCP binding.

FTPS loads TLS certificates only when both `tls_cert_path` and `tls_key_path` exist on disk. If either file is missing, the FTPS listener still starts and logs `tls_loaded=false` to stderr.

On Unix, sending `SIGHUP` reloads `--config` (including any referenced `users_file`) and replaces the active in-memory user directory without dropping running listeners. A successful reload logs `dinkyftpd SIGHUP reloaded <N> user(s)` to stderr. If reading or parsing fails, the daemon logs `dinkyftpd SIGHUP reload failed: <error>` and keeps serving the previous user list. Listener bind addresses, TLS certificates, and defender settings are not reloaded by `SIGHUP` and require a restart.

Sending `SIGINT` (Ctrl+C), Unix `SIGTERM`, or Windows Service `Stop`/`Shutdown` triggers shutdown, logs `dinkyftpd shutting down cleanly` to stderr, and aborts active listener and signal tasks.

All errors return a non-zero exit status (`1`) and print the error message to stderr. Passing `--config` or `-c` without a following path fails with `--config requires a path argument`.

Password verification accepts `$argon2id$`, `$apr1$`, `{SHA}`, and `sha256$<hex>` hashes using constant-time comparison. Denied CIDRs are evaluated before allowed CIDRs and fail closed on malformed CIDR entries.

In `admin.env`, blank lines and lines starting with `#` are ignored, and surrounding single or double quotes are stripped from values.

## Differences from Legacy FTP and SFTP Daemons

`dinkyftpd` combines SFTP v3, FTPS, brute-force IP banning, and an Admin API in one `#![forbid(unsafe_code)]` Rust process instead of relying on separate system daemons plus `fail2ban`.

Plaintext FTP and active mode (`PORT`/`EPRT`) default to disabled. Password hashing uses Argon2id by default rather than legacy `crypt(3)` DES or unsalted MD5.

## See Also

- [[Home]]
- [[Getting Started|Getting-Started]]
- [[Configuration and Users|Configuration-and-Users]]
- [[dinkyftpd-migrate]]
- [[SFTP and Virtual Filesystem|SFTP-and-Virtual-Filesystem]]
- [[FTPS and TLS|FTPS-and-TLS]]
- [[Admin API and Metrics|Admin-API-and-Metrics]]
- [[Security, Defender, and Systemd|Security-Defender-and-Systemd]]
- [[Troubleshooting and FAQ|Troubleshooting-and-FAQ]]
