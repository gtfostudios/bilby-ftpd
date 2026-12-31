# FTPS and TLS

Use this guide when serving Explicit or Implicit FTPS over TLS 1.3 (`rustls` with `aws-lc-rs`), configuring certificates, controlling passive and active data channels, or troubleshooting FTPS clients like `curl` and `lftp`.

## Minimal Working Setup

Explicit FTPS configuration in `bilby-ftpd.toml`:

```toml
[ftps]
enabled = true
bind_addr = "0.0.0.0:2121"
allow_plaintext_ftp = false
require_tls_session_resumption = true
allow_active_mode = false
passive_port_range = [50000, 50100]
tls_cert_path = "/etc/bilby-ftpd/tls_cert.pem"
tls_key_path = "/etc/bilby-ftpd/tls_key.pem"
```

`implicit_tls_port` is parsed in the TOML schema (for example `990`) and `BilbyFtpsServer` supports `implicit_tls = true` as a library option, though the `bilby-ftpd` daemon binary currently starts Explicit FTPS only (`implicit_tls: false`).

Test Explicit FTPS listing and upload with `curl` (prompts for the password, or use `--netrc`):

```sh
curl --ssl-reqd --user alice ftp://files.example.test:2121/
curl --ssl-reqd --user alice -T report.csv ftp://files.example.test:2121/report.csv
```

List and download with `lftp`:

```sh
lftp -u alice,secret -e "set ftp:ssl-force true; set ftp:ssl-protect-data true; cls -l; get report.csv; bye" ftp://files.example.test:2121
```

## How It Works

### TLS Stack and RFC Coverage

`bilby-ftp` uses `tokio-rustls` and `rustls` backed by `aws-lc-rs`, with zero OpenSSL dependency. `load_tls_acceptor` loads the PEM certificate chain and private key via `rustls-pemfile` and applies `with_safe_default_protocol_versions()`.

| RFC | Coverage |
| :--- | :--- |
| RFC 959 | Core FTP control and data loop, `USER`/`PASS`, `RETR`, `STOR`, `LIST`, `NLST`, `DELE`, `MKD`, `RMD`, `RNFR`/`RNTO`. |
| RFC 2228 | `AUTH TLS` / `AUTH TLS-C`, `PBSZ 0`, `PROT P` (`PROT C` disabled unless plaintext is allowed, `CCC` disabled). |
| RFC 2428 | IPv6 and NAT traversal via `EPSV` and `EPRT`. |
| RFC 2640 | `OPTS UTF8` / `OPTS UTF8 ON`. |
| RFC 3659 | `MLSD`, `MLST`, `SIZE`, `MDTM`, and `REST` stream restart offset. |
| RFC 4217 | Explicit FTPS (`AUTH TLS`) in the daemon binary; `BilbyFtpsServer` also supports `implicit_tls = true` as a library option. |

### Mandatory TLS, `PROT P`, and `CCC`

With the default `allow_plaintext_ftp = false`, `bilby-ftpd` rejects `USER` and `PASS` before TLS is active with `530 TLS required before authentication; issue AUTH TLS first.`. Clients must upgrade the control connection with `AUTH TLS` (or `AUTH TLS-C`), receive `234 Proceed with negotiation.`, send `PBSZ 0`, and send `PROT P`.

Any non-zero `PBSZ` returns `501 PBSZ must be 0 for TLS.`. Sending `PROT C` returns `534 Cleartext data channel prohibited; use PROT P.` unless `allow_plaintext_ftp = true`. Data commands (`LIST`, `NLST`, `MLSD`, `RETR`, `STOR`) return `522` if TLS is active without `PROT P`.

`CCC` (Clear Command Channel) is permanently disabled and returns `534 Clear command channel disabled for security.`.

Control lines are capped at `MAX_CONTROL_LINE_LEN = 4096` bytes. Embedded `\r`, `\n`, and NUL bytes are rejected before command parsing to block command injection and response splitting.

### TLS Session Resumption

`ftps.require_tls_session_resumption` defaults to `true` in `FtpsConfig`. Clients should be configured to reuse the control-channel TLS session on data connections (both `curl --ssl-reqd` and modern `lftp` do this by default).

In the current `bilby-ftp` server implementation, `load_tls_acceptor` uses `rustls`'s default session cache settings and `execute_data_transfer` does not yet reject non-resumed data-channel TLS handshakes separately. Keep `require_tls_session_resumption = true` in your config so your policy stays strict as enforcement tightens.

### Passive Mode (`PASV`/`EPSV`) and Active Mode (`PORT`/`EPRT`)

Passive listeners time out after `15` seconds waiting for the data connection. Once accepted, `execute_data_transfer` compares the normalized control-channel peer IP against the data-channel peer IP and rejects mismatches with `425 Data connection peer mismatch.`. This blocks `PASV` data-channel hijacking.

`ftps.passive_port_range` defaults to `[50000, 50100]` in the TOML schema. In the current `bilby-ftp` implementation, `bind_passive_listener` binds ephemeral port `0` via `bilby_net::tune::bind_tuned_listener` (with a `4 MiB` socket buffer and backlog `128`). Open ephemeral ports or track upgrades if your firewall restricts passive port ranges tightly.

Active mode (`PORT` and `EPRT`) defaults to off (`allow_active_mode = false`) and returns `502 Active mode disabled for security; use PASV or EPSV.`. When enabled, `is_safe_active_data_target` checks that the requested IP equals the control peer IP and rejects private, loopback, and reserved ranges (`bilby_net::ssrf::is_private_or_reserved`). Rejected attempts score `3` Defender violation points and return `501 Illegal active data address rejected.`. Port `0` in `PORT` or `EPRT` is rejected at parse time. Note that `FtpControlSession` validates and stores `active_target`, while `execute_data_transfer` currently consumes only `pending_pasv` (`425 Use PASV or EPSV first.`).

### Supported Commands

| Category | Commands |
| :--- | :--- |
| TLS and auth | `AUTH` (`TLS`, `TLS-C`), `PBSZ`, `PROT`, `CCC` (disabled), `USER`, `PASS`, `REIN`, `QUIT` |
| Capabilities and session | `FEAT`, `SYST`, `OPTS` (`UTF8`, `UTF8 ON`, `HASH <algo>`), `NOOP`, `TYPE` (`I`, `A`, `A N`), `MODE S`, `STRU F` |
| Navigation and listings | `PWD` (`XPWD`), `CWD` (`XCWD`), `CDUP` (`XCUP`), `LIST`, `NLST`, `MLSD`, `MLST` |
| File operations | `SIZE`, `MDTM`, `REST`, `RETR`, `STOR`, `DELE`, `MKD` (`XMKD`), `RMD` (`XRMD`), `RNFR`, `RNTO` |
| Data channel | `PASV`, `EPSV`, `PORT`, `EPRT` |
| Streaming checksums | `HASH` (default `SHA-256`), `XSHA256`, `XSHA512`, `XSHA1`, `XMD5` |

`FEAT` advertises `AUTH TLS`, `PBSZ`, `PROT`, `EPSV`, `PASV`, `UTF8`, `SIZE`, `MDTM`, `REST STREAM`, `MLST type*;size*;modify*;`, and `HASH SHA-256*;SHA-512;SHA-1;MD5`.

`REST` sets the byte offset for the next `RETR` and resets to `0` on `STOR` (uploads always stream from byte `0` into a new staged file).

### Constant-Memory Streaming Atomic `STOR`

FTPS uploads never buffer whole files in RAM. `STOR` reads from the TLS data stream in fixed `64 KiB` chunks into a `128 KiB` `BufWriter` backed by a sibling temp file named `.bilby-stage.ftp.<pid>.<nanos>`.

Each chunk checks the user's byte and file quota (`552` on exceed). When the stream finishes, `bilby-ftpd` calls `flush()`, `sync_all()`, and atomically renames the temp file onto the destination path. Any read, quota, or write failure deletes the staging file before returning the error.

### TLS Certificate and Key Setup

`tls_cert_path` defaults to `/etc/bilby-ftpd/tls_cert.pem` and `tls_key_path` defaults to `/etc/bilby-ftpd/tls_key.pem`. Supply a full certificate chain PEM in `tls_cert_path` and a matching PKCS#8, RSA, or EC private key PEM in `tls_key_path`.

Restrict the private key so only the service user can read it:

```sh
chown bilby-ftpd:bilby-ftpd /etc/bilby-ftpd/tls_key.pem
chmod 0600 /etc/bilby-ftpd/tls_key.pem
```

If using a self-signed certificate during local testing, pass `-k` to `curl` or `set ssl:verify-certificate no` in `lftp`.

## Common Pitfalls

Data connection fails behind NAT or strict firewalls: `PASV` replies with the server's local socket IP and currently binds an ephemeral port (`0`). Use `EPSV` (RFC 2428) when connecting through NAT so clients reuse the control-channel IP, and ensure the firewall allows the server's passive TCP range.

`530 TLS required before authentication`: the client sent `USER` before upgrading the control channel. Enable Explicit FTPS (`curl --ssl-reqd`, `lftp` with `ftp:ssl-force true`). The `bilby-ftpd` daemon binary currently runs Explicit FTPS only.

`522 Data connection must be encrypted`: the client upgraded the control channel with `AUTH TLS` but skipped `PBSZ 0` and `PROT P`. Configure the client to encrypt data connections as well.

`425 Data connection peer mismatch`: a dual-stack proxy or asymmetric routing changed the source IP between the control connection and the data connection. Ensure both connections reach `bilby-ftpd` from the same client IP.

## See Also

- [[Home]]
- [[Configuration and Users|Configuration-and-Users]]
- [[SFTP and Virtual Filesystem|SFTP-and-Virtual-Filesystem]]
- [[Security, Defender, and Systemd|Security-Defender-and-Systemd]]
- [[Troubleshooting and FAQ|Troubleshooting-and-FAQ]]
