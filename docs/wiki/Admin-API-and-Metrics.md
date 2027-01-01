# Admin API and Metrics

Use this guide to provision users and virtual folders live without restarting `dinkyftpd`, inspect and unban hosts in Defender, and scrape Prometheus metrics.

## Minimal Working Setup

Enable the local loopback API in `dinkyftpd.toml` and set `users_file` so API user changes persist across restarts:

```toml
users_file = "/etc/dinkyftpd/users.toml"

[api]
enabled = true
bind_addr = "127.0.0.1:8090"
legacy_v2_compat = true
```

Export admin credentials (or pass them through systemd `LoadCredentialEncrypted`), fetch a Bearer token, and query status:

```sh
curl -s http://127.0.0.1:8090/api/v1/token --user "$DINKYFTP_ADMIN_USER:$DINKYFTP_ADMIN_PASS"
# {"access_token":"<header>.<payload>.<signature>","token_type":"Bearer","expires_at":1767229200}

TOKEN=$(curl -sf http://127.0.0.1:8090/api/v1/token --user "$DINKYFTP_ADMIN_USER:$DINKYFTP_ADMIN_PASS" | jq -r .access_token)
curl -sf http://127.0.0.1:8090/api/v1/status -H "Authorization: Bearer $TOKEN"
curl -sf http://127.0.0.1:8090/metrics
```

The default loopback listener is `127.0.0.1:8090` (`DEFAULT_ADMIN_BIND`). The HTTP parser accepts requests up to `64 KiB` (`MAX_HTTP_REQ_BYTES`) with a `4 KiB` initial read buffer and closes each connection after sending its response (`Connection: close`).

## Authentication and Credential Loading

`GET /api/v1/token` (and `GET /api/v2/token` when enabled) requires HTTP Basic auth (`Authorization: Basic <base64(user:pass)>`). All other `/api/v1/*` and `/api/v2/*` routes require `Authorization: Bearer <access_token>`. Both checks use constant-time string comparison (`dinkyftp_sec::ct::ct_eq_str`). `GET /metrics` requires no authentication.

Tokens are RFC 7519 HS256 JWTs signed with `DINKYFTP_TOKEN_SECRET` (`dinkyftp_sec::auth::sign_jwt_hs256_at`) and verified with `verify_jwt_hs256`. Each token carries an expiry timestamp (`expires_at`, default 3600 seconds) and requires `Authorization: Bearer <jwt>`. Keep `DINKYFTP_TOKEN_SECRET` fixed across restarts if automation caches tokens. If `DINKYFTP_TOKEN_SECRET` is unset, `dinkyftpd` generates 32 random bytes at startup (64 hex characters), so previously issued tokens become invalid after a restart.

At startup, `load_api_credentials()` reads process environment variables first, then lets `$CREDENTIALS_DIRECTORY/admin.env` override any non-empty key:

| Key | Fallback Default | Notes |
| :--- | :--- | :--- |
| `DINKYFTP_ADMIN_USER` | `admin` | Username checked on `/token` Basic auth. |
| `DINKYFTP_ADMIN_PASS` | `change-me` | Password checked on `/token` Basic auth. Always override in production. |
| `DINKYFTP_TOKEN_SECRET` | 32 random CSPRNG bytes | Hex-encoded HMAC-SHA256 signing key for Bearer tokens. |

Blank lines and `#` comments in `admin.env` are ignored, and surrounding single or double quotes around values are stripped.

## Native `/api/v1` Endpoints

| Method | Path | Auth | Behavior |
| :--- | :--- | :--- | :--- |
| `GET` | `/metrics` | None | Returns Prometheus `text/plain; version=0.0.4` exposition. |
| `GET` | `/api/v1/token` | Basic | Returns `{"access_token":"<jwt>","token_type":"Bearer","expires_at":<unix_secs>}`. |
| `GET` | `/api/v1/status` | Bearer | Returns daemon version, SFTP/FTPS bind info, Defender status, and live `active_connections` count. |
| `GET` | `/api/v1/connections` | Bearer | Returns `[]` (per-session snapshot listing is not yet wired to the HTTP API; use `/api/v1/status` or `/metrics` for live active counts). |
| `DELETE` | `/api/v1/connections/{id}` | Bearer | Returns `{"message":"connection closed"}` (placeholder response). |
| `GET` | `/api/v1/defender/hosts` | Bearer | Returns JSON array of currently banned hosts (`ip`, `score`, `ban_remaining_secs`, `offenses`). |
| `DELETE` | `/api/v1/defender/hosts/{ip}` | Bearer | Unbans an IPv4, IPv6, or IPv4-mapped IPv6 address. Returns `400` on invalid IP syntax. |
| `GET` | `/api/v1/folders` | Bearer | Lists named virtual folders in memory (`name`, `mapped_path`). |
| `POST` | `/api/v1/folders` | Bearer | Creates or updates a named virtual folder. |
| `GET` | `/api/v1/folders/{name}` | Bearer | Returns one named virtual folder or `404`. |
| `PUT` | `/api/v1/folders/{name}` | Bearer | Creates or updates the named virtual folder at `{name}`. |
| `DELETE` | `/api/v1/folders/{name}` | Bearer | Removes the named virtual folder from memory. |
| `GET` | `/api/v1/users` | Bearer | Lists public user summaries (never exposes `password_hash` or raw SSH key lines). |
| `POST` | `/api/v1/users` | Bearer | Creates or updates a user live and persists `users_file` if configured. |
| `GET` | `/api/v1/users/{username}` | Bearer | Returns one user summary or `404`. |
| `PUT` | `/api/v1/users/{username}` | Bearer | Updates a user; omitting `password` preserves the existing `password_hash`. |
| `DELETE` | `/api/v1/users/{username}` | Bearer | Deletes a user live and persists `users_file` if configured. |

### `/api/v1/status` Response Fields

```json
{
  "version": "0.1.0",
  "server": "dinkyftpd",
  "sftp": {
    "enabled": true,
    "bind_addr": "0.0.0.0:2222"
  },
  "ftps": {
    "enabled": true,
    "bind_addr": "0.0.0.0:2121",
    "plaintext_ftp": false
  },
  "defender": {
    "enabled": true,
    "banned_count": 0
  },
  "active_connections": 0
}
```

## Opt-In Legacy `/api/v2` Compatibility Routes

When `api.legacy_v2_compat = true` (the default; also accepts the TOML alias `sftpgo_v2_compat`), `dinkyftp-api` mounts `/api/v2/*` in `crates/dinkyftp-api/src/compat.rs`. Setting `legacy_v2_compat = false` makes every `/api/v2/*` request return `404`.

The route paths match `/api/v1/*` (`token`, `status`, `connections`, `connections/{id}`, `defender/hosts`, `defender/hosts/{ip}`, `folders`, `folders/{name}`, `users`, `users/{username}`) with the same auth rules. The only payload difference is `GET /api/v2/status`, which adds these legacy keys alongside the native fields:

| Extra Field | Value |
| :--- | :--- |
| `sftpd.bindings` | `[{"address": "<host>", "port": <u16>}]` parsed from `sftp.bind_addr` |
| `defender.is_active` | Mirror of `defender.enabled` |
| `webdavd.is_active` | Always `false` |
| `data_provider` | `{"is_active": true, "driver": "toml"}` |

## Live Provisioning and `users_file` Persistence

User and folder updates take effect immediately on the shared `UserDirectory` without restarting the daemon or dropping active sessions.

Create a named folder, create a user referencing it, update the user without clearing its password, and delete both:

```sh
curl -sf -X POST http://127.0.0.1:8090/api/v1/folders \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"name":"site_a","mapped_path":"/srv/site_a"}'

curl -sf -X POST http://127.0.0.1:8090/api/v1/users \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "username": "alice",
    "status": 1,
    "home_dir": "/var/lib/dinkyftpd/alice",
    "password": "replace-with-strong-password",
    "public_keys": ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKey alice@workstation"],
    "permissions": {"/": ["list"], "/site_a": ["*"]},
    "virtual_folders": [{"name": "site_a", "virtual_path": "/site_a"}],
    "filters": {"allowed_ip": ["198.51.100.0/24"]}
  }'

API_USER=alice
curl -sf -X PUT "http://127.0.0.1:8090/api/v1/users/$API_USER" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"username":"alice","status":1,"home_dir":"/var/lib/dinkyftpd/alice","permissions":{"/":["list","download"]}}'

curl -sf -X DELETE "http://127.0.0.1:8090/api/v1/users/$API_USER" \
  -H "Authorization: Bearer $TOKEN"
```

Request payload notes for `POST`/`PUT` on users:

- Plaintext `password` values are hashed immediately with Argon2id (`dinkyftp_core::auth::hash_password`), with a `sha256$<hex>` fallback only if Argon2id returns an error.
- Omitting `password` (or sending an empty string) on `PUT` preserves the existing `password_hash` stored in `UserDirectory`.
- Omitting `permissions["/"]` defaults the root permission list to `["list"]`. Virtual folder permissions default to `["list", "download"]` when no key matches `virtual_path`.
- If a `virtual_folders` entry omits `mapped_path`, `dinkyftp-api` looks up `name` in the in-memory named folders map and drops entries whose `name` is not found.
- Public user responses return `username`, `status` (`1` enabled, `0` disabled), `home_dir`, `permissions`, `virtual_folders` (count), and `public_keys_count`.

When `users_file` is set in `dinkyftpd.toml`, every user create, update, and delete sorts the user map by username and writes it atomically with mode `0600` using `dinkyftp_sec::fs::atomic_write_file`. If `users_file` is unset, user changes live only in memory until the next restart. Named folder records from `/api/v1/folders` are held only in memory and are not written to `users_file`; pass `mapped_path` directly inside `virtual_folders` if you want folder mounts persisted with each user.

Inspect and clear Defender bans over the API:

```sh
curl -sf http://127.0.0.1:8090/api/v1/defender/hosts \
  -H "Authorization: Bearer $TOKEN"

curl -sf -X DELETE http://127.0.0.1:8090/api/v1/defender/hosts/203.0.113.9 \
  -H "Authorization: Bearer $TOKEN"
```

## Prometheus Metrics

`GET /metrics` returns four gauges in Prometheus text format (`0.0.4`):

| Metric | Type | Help Text |
| :--- | :--- | :--- |
| `dinkyftpd_up` | `gauge` | `1 if dinkyftpd is running` |
| `dinkyftp_defender_banned_hosts` | `gauge` | `Currently banned IPs` |
| `dinkyftpd_active_connections` | `gauge` | `Active client sessions` |
| `dinkyftpd_users_total` | `gauge` | `Live user accounts` |

## Common Pitfalls

API changes vanish after restarting `dinkyftpd`: verify `users_file` is set in `dinkyftpd.toml` and that the service user has write permission to its parent directory (under systemd `ProtectSystem=strict`, add that directory to `ReadWritePaths=`).

`404` on `/api/v2/*`: check that `api.legacy_v2_compat` is not set to `false`. New scripts should target `/api/v1/*`.

`401` after restarting the daemon: if `DINKYFTP_TOKEN_SECRET` is unset, a new random signing key is generated on every boot. Request a new token from `/api/v1/token` or pin `DINKYFTP_TOKEN_SECRET` inside `admin.env`.

## See Also

- [[Configuration and Users|Configuration-and-Users]]
- [[Security, Defender, and Systemd|Security-Defender-and-Systemd]]
- [[Troubleshooting and FAQ|Troubleshooting-and-FAQ]]
- [[Home]]
