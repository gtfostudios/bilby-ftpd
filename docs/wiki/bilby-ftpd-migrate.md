# bilby-ftpd migrate

Converts server configurations and user databases from SFTPGo, ProFTPD, Pure-FTPd, OpenSSH `sshd_config`, or unFTP into `bilby-ftpd` TOML format. It can split users into a dedicated `0600` file, merge existing `bilby-ftpd` accounts without overwriting active credentials, and emit a JSON migration report.

## Synopsis

```sh
bilby-ftpd migrate --config <PATH> [--from auto|sftpgo|proftpd|pure-ftpd|openssh|unftp]
                   [--data <PATH>] [--out-config <PATH>] [--out-users <PATH>]
                   [--merge-users <PATH>] [--dry-run] [--report-json]
```

## Common Examples

Preview a migration with format auto-detection and print the generated TOML to stdout without writing files:
```sh
bilby-ftpd migrate --config /etc/sftpgo/sftpgo.json --data /var/lib/sftpgo/dumpdata.json --dry-run
```

Migrate SFTPGo into a split config and `0600` users file while emitting a JSON report:
```sh
bilby-ftpd migrate --from sftpgo --config /etc/sftpgo/sftpgo.json --data /var/lib/sftpgo/dumpdata.json --out-config /etc/bilby-ftpd/bilby-ftpd.toml --out-users /etc/bilby-ftpd/users.toml --report-json
```

Migrate Pure-FTPd config and `pureftpd.passwd` (stripping `/./` chroot markers automatically):
```sh
bilby-ftpd migrate --from pure-ftpd --config /etc/pure-ftpd/pure-ftpd.conf --data /etc/pure-ftpd/pureftpd.passwd --out-config /etc/bilby-ftpd/bilby-ftpd.toml --out-users /etc/bilby-ftpd/users.toml
```

Migrate OpenSSH `Match User` chroot blocks and authorized keys:
```sh
bilby-ftpd migrate --from openssh --config /etc/ssh/sshd_config --data ./authorized_keys.map --out-config /etc/bilby-ftpd/bilby-ftpd.toml --out-users /etc/bilby-ftpd/users.toml
```

Re-run a migration while preserving active credentials from an existing `users.toml`:
```sh
bilby-ftpd migrate --from proftpd --config /etc/proftpd/proftpd.conf --data /etc/proftpd/ftpd.passwd --merge-users /etc/bilby-ftpd/users.toml --out-config /etc/bilby-ftpd/bilby-ftpd.toml --out-users /etc/bilby-ftpd/users.toml
```

## Options

| Flag | Default | Notes |
| :--- | :--- | :--- |
| `--config <PATH>` | required | Source server configuration file path. |
| `--from <FORMAT>` | `auto` | Source format: `auto`, `sftpgo`, `proftpd`, `pure-ftpd` (alias `pureftpd`), `openssh` (alias `sshd`), or `unftp` (alias `libunftp`). Case-insensitive. |
| `--data <PATH>` | none | Companion user/data file (SFTPGo dumpdata JSON, ProFTPD `AuthUserFile`, Pure-FTPd `pureftpd.passwd`, OpenSSH authorized keys map, or unFTP users JSON / `user:hash` file). |
| `--out-config <PATH>` | none | Write the main TOML configuration atomically with mode `0640`. |
| `--out-users <PATH>` | none | Split `users` into a separate TOML file written atomically with mode `0600` and set `users_file` in the main config. |
| `--merge-users <PATH>` | none | Load existing `bilby-ftpd` users from this TOML file (if it exists) and merge them into the migrated list. |
| `--dry-run` | `false` | Do not write `--out-config` or `--out-users`. When `--out-config` is omitted and `--report-json` is not set, prints the rendered `bilby-ftpd.toml` to stdout. |
| `--report-json` | `false` | Print pretty JSON report (`detected_format`, `migrated_users`, `merged_existing_users`, `migrated_folders`, `warnings`) to stdout. |
| `-h, --help` | none | Print usage text and exit `0`. |

## Supported Source Formats

| Format | Config Inputs Mapped | `--data` User Input Format |
| :--- | :--- | :--- |
| `auto` | Inspects filename hints (`sftpgo`, `proftpd`, `pure-ftpd`/`pureftpd`, `sshd_config`/`openssh`, `unftp`), then content markers (`"sftpd"`/`"data_provider"`/`"ftpd"`, `UNFTP_`, `ChrootEveryone`/`PassivePortRange`/`PureDB`, `PassivePorts`/`DefaultRoot`/`TLSRSACertificateFile`, `Subsystem`/`ChrootDirectory`/`Match User`). Falls back to `sftpgo`. | Passed directly to the detected format parser. |
| `sftpgo` | JSON config: `sftpd` bindings, `max_auth_tries`, `idle_timeout` (min to sec), `host_keys[0]`; `ftpd` bindings, `tls_mode`, `passive_port_range`; `httpd` bindings (`legacy_v2_compat = true`); `defender` policy (`observation_time` and `ban_time` min to sec). Warns if `webdavd` bindings exist. | SFTPGo dumpdata JSON containing `folders` (`name`, `mapped_path`) and `users` (`username`, `status`, `home_dir`, `password`, `public_keys`, `permissions`, `virtual_folders`, `filters.allowed_ip`/`denied_ip`, quotas, bandwidth). |
| `proftpd` | Enables FTPS, disables SFTP. Parses `Port` (default `21`), `DefaultAddress` (default `0.0.0.0`), `PassivePorts`, `MaxLoginAttempts`, `TimeoutIdle`, `TLSRSACertificateFile`, `TLSRSACertificateKeyFile`, `TLSRequired off`, and warns on `AuthUserFile` if `--data` is omitted. | Colon-separated passwd file with at least 6 fields (`username:hash:...:home`). |
| `pure-ftpd` | Enables FTPS, disables SFTP. Parses `Bind` (`addr,port`), `PassivePortRange`, `TLS`, `CertFile` (applied to both cert and key paths), and `MaxIdleTime` (min to sec). | Colon-separated `pureftpd.passwd` with at least 6 fields (0-based indices): username (`[0]`), hash (`[1]`), home (`[5]`, chroot `/./` stripped), upload/download KiB/s (`[6]` and `[7]`), max files/bytes (`[11]` and `[12]`), and allowed/denied CIDR CSVs (`[13]` and `[14]`). |
| `openssh` | Enables SFTP, disables FTPS. Parses `Port` (default `22`), `ListenAddress` (default `0.0.0.0`), `HostKey`, `MaxAuthTries`, `ClientAliveInterval`, `Match User <csv>`, and `ChrootDirectory` (`%u` replaced with username). | Authorized keys lines. `username: ssh-...` or `username: ecdsa-...` attaches to that matched user (warns if unknown); bare key lines apply to all matched users. |
| `unftp` | Enables FTPS, disables SFTP. Parses `UNFTP_BIND_ADDRESS`, `UNFTP_PASSIVE_PORTS` (`lo-hi`), `UNFTP_FTPS_CERTS_FILE`, `UNFTP_FTPS_KEY_FILE`, and `UNFTP_IDLE_SESSION_TIMEOUT`. | JSON (array, `{"users": [...]}`, or single object) with `username`, `home`/`home_dir`, `password`/`password_hash`, or colon-separated `user:hash` lines (default home `/srv/ftp/<username>`). |

## Behavior and Edge Cases

Both output files use atomic writes. `--out-users` is written with mode `0600` (owner read/write only), and `--out-config` is written with mode `0640`.

Pure-FTPd chroot markers (`/./`) and trailing slashes are stripped by home-directory normalization. For example, `/srv/ftp/alice/./` becomes `/srv/ftp/alice`. An empty path after stripping becomes `/`. This normalization runs on ProFTPD, Pure-FTPd, and unFTP JSON home directories.

Only `$argon2id$`, `$apr1$`, `{SHA}`, and `sha256$<hex>` password hashes are preserved. Empty values and locked placeholders (`*`, `!`, `x`) are dropped silently as `None`. Any other hash format (such as bcrypt `$2a$` or `$2b$`) is dropped with a warning recommending `bilby-ftpd hash-password`.

Plaintext FTP is always forced off regardless of source settings. SFTPGo `tls_mode=0`, ProFTPD `TLSRequired off`, and Pure-FTPd `TLS 0` or `TLS 1` emit warnings and keep `allow_plaintext_ftp = false`. SFTPGo `tls_mode=2` sets `implicit_tls_port` on `[ftps]`.

When `--merge-users` references an existing TOML file:
- If the migrated user is a disabled placeholder (`enabled = false`, no password hash, and no public keys), the existing user record replaces it while keeping any extra public keys, CIDRs, and virtual folders from the migrated entry.
- Otherwise, if the migrated user lacks a password hash, the existing hash is retained, and public keys, allowed/denied CIDRs, and virtual folders are merged and deduplicated.
- Users found only in `--merge-users` are appended. The final list is sorted alphabetically by `username`.
- If the `--merge-users` path does not exist, it is skipped silently without error.

For SFTPGo virtual folders, an inline `mapped_path` takes precedence over the top-level `folders` table lookup. If neither resolves, the folder is skipped with a warning.

Note on idle timeouts: in `proftpd`, `pure-ftpd`, and `unftp` migrations, the parsed idle timeout directives (`TimeoutIdle`, `MaxIdleTime`, `UNFTP_IDLE_SESSION_TIMEOUT`) currently populate `sftp.idle_timeout_secs` in the generated TOML. Review that field if you run FTPS-only or SFTP-only.

Warnings are printed to stderr as `WARN: <message>` in normal mode, or collected inside the `warnings` array when `--report-json` is passed. Malformed source JSON or missing `--config` returns exit code `1`.

## Differences from Manual Conversion and Source Servers

Source configuration files and user databases are only read, never modified in place.

Unsupported source features such as SFTPGo WebDAV bindings (`webdavd`) are flagged as warnings rather than silently ignored.

ProFTPD `DefaultRoot` is recognized during auto-detection and ignored during conversion because `bilby-ftpd` jails every user inside their virtual root by default.

## See Also

- [[Home]]
- [[bilby-ftpd]]
- [[Configuration and Users|Configuration-and-Users]]
- [[SFTP and Virtual Filesystem|SFTP-and-Virtual-Filesystem]]
- [[FTPS and TLS|FTPS-and-TLS]]
- [[Security, Defender, and Systemd|Security-Defender-and-Systemd]]
- [[Troubleshooting and FAQ|Troubleshooting-and-FAQ]]
