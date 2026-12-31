# Troubleshooting and FAQ

Use this guide to diagnose FTPS TLS and NAT failures, Defender IP bans, migrated account login errors, SFTP key exchange mismatches, ACL and quota denials, Admin API errors, and runtime memory tuning.

## Quick Diagnostic Commands

Check the installed binary version, default listeners, systemd logs, and active sockets:

```sh
bilby-ftpd --version
bilby-ftpd
sudo journalctl -u bilby-ftpd -n 50 --no-pager
sudo ss -tulpn | grep -E ':(21|22|2121|2222|2123|2223|8090|8091)\b'
```

Query the Admin API and Prometheus metrics to check live state:

```sh
curl -sf http://127.0.0.1:8090/metrics
TOKEN=$(curl -sf http://127.0.0.1:8090/api/v1/token --user "$BILBY_ADMIN_USER:$BILBY_ADMIN_PASS" | jq -r .access_token)
curl -sf http://127.0.0.1:8090/api/v1/status -H "Authorization: Bearer $TOKEN"
curl -sf http://127.0.0.1:8090/api/v1/defender/hosts -H "Authorization: Bearer $TOKEN"
```

## Common Failure Modes

| Symptom | Likely Cause | Fix |
| :--- | :--- | :--- |
| FTPS data transfer fails after `AUTH TLS` and login | TLS negotiation or session resumption mismatch between client and server. `require_tls_session_resumption = true` is the config default/policy, though current `bilby-ftp` uses `rustls` defaults and does not yet enforce a separate non-resumed handshake rejection check. | Use a client that supports TLS session resumption (`curl --ssl-reqd`, `lftp`, FileZilla, WinSCP) and verify `tls_loaded=true` in logs. |
| FTPS returns `425 Data connection peer mismatch.` | Client control IP and data IP differ (NAT, dual-stack mismatch, or proxy). | Confirm both control and data channels connect from the same IPv4 or IPv6 address. If behind NAT, route through a single egress IP rather than disabling the peer-IP check. |
| FTPS returns `425 Use PASV or EPSV first.` or `425 Data connection timed out.` | Client tried active mode (`PORT`/`EPRT`) while `allow_active_mode = false`, or the passive data port is blocked by a firewall. Note that `bind_passive_listener` currently binds OS ephemeral port `0` rather than selecting from `passive_port_range`. | Switch the client to passive mode and ensure your firewall allows the server's ephemeral TCP range (or matches future `passive_port_range` enforcement). |
| FTPS returns `425 TLS unavailable for data channel.` | `tls_cert_path` or `tls_key_path` did not exist at startup so TLS was not loaded. | Check stderr (`tls_loaded=false`) in `journalctl -u bilby-ftpd`, fix certificate paths and permissions, and restart. |
| Client is suddenly locked out on both SFTP and FTPS | Defender banned the source IP after reaching `ban_threshold` (default `5`). | List bans via `GET /api/v1/defender/hosts` and unban via `DELETE /api/v1/defender/hosts/<ip>`. Remember IPv4-mapped IPv6 addresses are normalized to IPv4. |
| Migrated user fails password login | `bilby-ftpd migrate` dropped an unsupported hash format (anything other than `$argon2id$`, `$apr1$`, `{SHA}`, or `sha256$`). | Check migration warnings for `unsupported password hash format dropped`, generate a new Argon2id hash with `bilby-ftpd hash-password`, update `users.toml`, and send `SIGHUP`. |
| SFTP client fails KEX negotiation | Very old SSH client does not support `mlkem768x25519-sha256`, `sntrup761x25519-sha512@openssh.com`, or `curve25519-sha256`. | Upgrade the client to OpenSSH 9+ or 10+ (or any client supporting `curve25519-sha256`). Check `ssh -vv` output for the offered KEX list. |
| SFTP client warns that host key changed | `ssh_host_ed25519_key` was missing at startup or regenerated after a container/volume rebuild. | Verify `sftp.host_key_path` points to a persistent `0600` Ed25519 key readable by `bilby-ftpd`. |
| Valid user gets permission denied on a path | Missing base or virtual-folder permission (such as `overwrite` when replacing an existing file), or a CIDR restriction. Note that `bilby-sftp` and `bilby-ftp` currently pass an empty `acl_rules` slice; when `CompiledAclRule` rules are active, deny always wins over allow. | Check user and virtual-folder permissions, add `overwrite` if replacing files, and verify `allowed_cidrs`/`denied_cidrs` (malformed CIDRs fail closed). |
| Upload fails with quota exceeded | User hit `quota.max_bytes` (`disk byte quota exceeded`) or `quota.max_files` (`file count quota exceeded`). | Remove old files or raise `max_bytes` / `max_files` (`0` means unlimited) in `users.toml`, then send `SIGHUP`. |
| Admin API returns `401` | Wrong Basic credentials on `/token`, missing `Bearer ` prefix, or daemon restarted without a fixed `BILBY_TOKEN_SECRET`. | Re-check `admin.env` / env vars and re-fetch a token from `/api/v1/token`. Pin `BILBY_TOKEN_SECRET` if clients cache tokens across restarts. |
| Admin API returns `404` on `/api/v2/*` | `api.legacy_v2_compat` is `false`. | Set `legacy_v2_compat = true` under `[api]` or switch callers to `/api/v1/*`. |
| Users created via API disappear after restart | `users_file` is unset in `bilby-ftpd.toml`, or `ProtectSystem=strict` blocked writes to its parent directory. | Set `users_file = "/var/lib/bilby-ftpd/users.toml"` so `UserDirectory` persists changes atomically with mode `0600`. |
| `SIGHUP` logs `reload failed` | Syntax error in `bilby-ftpd.toml` or `users_file`. | Fix the TOML file and send `SIGHUP` again. The previous in-memory user table remains active until a valid file loads. |

## Worker Thread and RSS Tuning

`bilby-ftpd` builds a lean Tokio multi-thread runtime with `512 KiB` worker stacks and `2` worker threads by default to keep idle RSS low on small ARM64 boards and large desktops alike.

Override the thread count with `BILBY_WORKER_THREADS` (clamped to `1..=16`):

```sh
BILBY_WORKER_THREADS=4 bilby-ftpd --config /etc/bilby-ftpd/bilby-ftpd.toml
```

Under systemd, add `Environment="BILBY_WORKER_THREADS=4"` in `systemctl edit bilby-ftpd` only when concurrent transfer throughput warrants extra threads. Each listener socket is already tuned with `SO_REUSEADDR`, `TCP_NODELAY`, and `4 MiB` kernel socket buffers via `bilby_net::tune::bind_tuned_listener`.

## Frequently Asked Questions

### Does `bilby-ftpd` support plaintext FTP?
Only if you explicitly set `allow_plaintext_ftp = true` under `[ftps]`. It defaults to `false` so credentials are never sent unencrypted.

### Why did `bilby-ftpd migrate` warn that a password hash was dropped?
`bilby-ftpd` accepts `$argon2id$`, `$apr1$`, `{SHA}`, and `sha256$` hashes. Legacy crypt formats (such as bcrypt, scrypt, yescrypt, or `$6$`) are dropped rather than downgraded to an insecure verifier. Reset those accounts with `bilby-ftpd hash-password` or via the Admin API.

### Does `SIGHUP` reload TLS certificates or Defender settings?
No. `SIGHUP` atomically replaces the live user table from `--config` and `users_file` without dropping active sessions. Changes to TLS certificates, bind addresses, host keys, or Defender policy require a full restart (`systemctl restart bilby-ftpd`).

### Are named folders created via `/api/v1/folders` persisted across restarts?
No. `users_file` persists user records atomically (`0600`), while the top-level named folder registry lives only in memory. To persist a user's virtual folder mounts across restarts, include `mapped_path` inside each entry in the user's `virtual_folders` array.

### Why does `PUT /api/v1/users/{username}` keep working when I omit `password`?
`UserDirectory::upsert_user` preserves the existing `password_hash` whenever an update omits `password` (or sends an empty string), so you can toggle `status`, permissions, or SSH keys without forcing a password reset.

## See Also

- [[Home]]
- [[Admin API and Metrics|Admin-API-and-Metrics]]
- [[Security, Defender, and Systemd|Security-Defender-and-Systemd]]
- [[bilby-ftpd migrate|bilby-ftpd-migrate]]
- [[FTPS and TLS|FTPS-and-TLS]]
- [[SFTP and Virtual Filesystem|SFTP-and-Virtual-Filesystem]]
