# `dinkyftpd`

A clean-room, memory-safe, security-first SFTP and FTPS server written in Rust (`#![forbid(unsafe_code)]`).

Named after the Australian dinkyftpd, a desert marsupial with a backward-facing pouch built to carry cargo safely while keeping dirt and intruders out.

[Benchmarks](BENCHMARKS.md) | [Compatibility](COMPATIBILITY.md) | [Security](SECURITY.md) | [Testing](TESTING.md) | [Changelog](CHANGELOG.md) | [Wiki](https://github.com/gtfostudios/bilby-ftpd/wiki)

## What It Ships

`dinkyftpd` runs SFTP v3, Explicit/Implicit FTPS (TLS 1.3 via `rustls` and `aws-lc-rs`, zero OpenSSL), a brute-force auto-ban engine (Defender), and an optional loopback admin REST API with Prometheus `/metrics` inside one `#![forbid(unsafe_code)]` Rust binary.

- SFTP v3 with hybrid post-quantum KEX (`mlkem768x25519-sha256`, `sntrup761x25519-sha512@openssh.com`), Terrapin strict-KEX, `max_auth_tries` enforcement, per-user bandwidth throttling, and OpenSSH extensions (`posix-rename@openssh.com`, `fsync@openssh.com`, `limits@openssh.com`, `copy-data`, `hardlink@openssh.com`, `statvfs@openssh.com`).
- FTPS (RFC 959/2228/2428/2640/3659/4217) with mandatory `AUTH TLS` before login, `PROT P` encrypted data channels, TLS session resumption with ticket rotation (`require_tls_session_resumption`), configurable `passive_port_range`, optional `implicit_tls_port`, `CCC` disabled, and `PORT`/`EPRT` bounce/SSRF protection.
- Escape-proof virtual filesystem (`cap-std` `openat2(RESOLVE_BENEATH)` on Linux), longest-prefix virtual folder mounts, linear-time `O(n)` ReDoS-proof TOML `acl_rules`, byte/file quotas, atomic `fsync` + rename uploads, and 64 KiB streaming checksums (`HASH`/`XSHA256`/`XSHA512`).
- HAProxy PROXY Protocol v1/v2 (`dinkyftp-net::proxy`), opt-in and strictly gated by `trusted_proxy_cidrs` across SFTP and FTPS control/passive data connections so Defender attributes real client IPs.
- Admin REST API (`/api/v1` and opt-in legacy `/api/v2`) with RFC 7519 HS256 JWT Bearer auth (`/api/v1/token`, `/api/v2/token`), live user/folder CRUD backed by atomic `users_file` persistence, `LoadCredentialEncrypted` / `admin.env` loading, Prometheus `/metrics`, and `dinkyftpd migrate` for SFTPGo, ProFTPD, Pure-FTPd, OpenSSH `sshd_config`, and unFTP.

## Benchmark Highlights

Measured on `x86_64` Linux (`i9-14900K`, `ext4` `/var/tmp`) with the same ephemeral ECDSA P-256 CA and `dinkyftp-bench --external-ftps` client (`dinkyftpd` `0.1.0`, commit `5e4afaa`):

| Server | Stripped Bin | TLS | 1 GiB Upload | 1 GiB Download | 500c Steady `ΔPss`/conn |
| :--- | ---: | :--- | ---: | ---: | ---: |
| `dinkyftpd` `0.1.0` | `8.53 MiB` | `TLSv1_3` | `1,649.1 MiB/s` (`440 ms` CPU) | **`3,094.2 MiB/s`** (`320 ms` CPU) | **`21.8 KiB`** (`1` proc / `3` thr) |
| ProFTPD `1.3.9` | `1.33 MiB` | `TLSv1_3` | `1,687.4 MiB/s` (`590 ms` CPU) | `1,801.5 MiB/s` (`560 ms` CPU) | `n/a` (`501` procs, `4,733 MiB` RSS) |
| Pure-FTPd `1.0.50` | `0.19 MiB` | `TLSv1_3` | **`2,324.6 MiB/s`** (`430 ms` CPU) | `2,606.7 MiB/s` (`340 ms` CPU) | `788.3 KiB` (`1,001` procs) |
| unFTP `0.19.0` | `13.36 MiB` | `TLSv1_2` | `234.2 MiB/s` (`4,680 ms` CPU) | `207.1 MiB/s` (`4,870 ms` CPU) | `24.2 KiB` (`1` proc / `36` thr) |

Honest trade-off: Pure-FTPd wins 1 GiB upload because it skips per-file `fsync`, whereas `dinkyftpd` stages every upload atomically with `fsync` + rename for durability. On ARM64 Raspberry Pi 5, `dinkyftpd` idles at `6.52 MiB` `Pss` (`4.36 MiB` private RAM, `0` swap, `3` threads) vs `23.46 MiB` `Pss` for SFTPGo `2.7.6`. See [BENCHMARKS.md](BENCHMARKS.md) for raw tables, Argon2id arena warmup notes, and reproduction commands.

## Installation

Prebuilt binaries and packages are published on [GitHub Releases](https://github.com/gtfostudios/bilby-ftpd/releases) with `SHA256SUMS`:

- Linux (`amd64` / `arm64`): `.deb` (`sudo apt install ./dinkyftpd_*.deb` or `dpkg -i`), `.rpm` (`sudo dnf install ./dinkyftpd-*.rpm`), or `.tar.gz` tarball. The `.deb` and `.rpm` packages install `/usr/bin/dinkyftpd`, `/lib/systemd/system/dinkyftpd.service`, and `/etc/dinkyftpd/dinkyftpd.toml`.
- macOS (`aarch64`): `.tar.gz` tarball.
- Windows (`x86_64`): `.msi` installer (registers the native `DinkyFTPDFtpd` Windows Service with `setup.ps1`) or portable `.zip`.

To build from source (requires Rust 1.88+):

```sh
cargo build --release --locked -p dinkyftpd
./target/release/dinkyftpd --config /etc/dinkyftpd/dinkyftpd.toml
```

## Workspace Layout

- `crates/dinkyftp-core`: configuration, user/quota/ACL models, migration converter, and audit primitives
- `crates/dinkyftp-vfs`: confined virtual filesystem, virtual folders, quotas, and atomic uploads
- `crates/dinkyftp-defender`: adaptive brute-force/DoS shield, banlist, and GCRA bandwidth limiter
- `crates/dinkyftp-sftp`: SFTP v3 and OpenSSH extensions over pure-Rust SSH2 (`russh`)
- `crates/dinkyftp-ftp`: FTPS (RFC 959/2228/2428/2640/3659/4217) over `rustls`
- `crates/dinkyftp-api`: native `/api/v1` and opt-in legacy `/api/v2` admin API with HS256 JWT auth and `/metrics`
- `crates/dinkyftpd`: daemon entrypoint and Windows Service host
- `crates/dinkyftp-bench`: standalone benchmark harness (`--external-ftps` comparator mode)

## Documentation

- [BENCHMARKS.md](BENCHMARKS.md): ARM64 and `x86_64` footprint, streaming, concurrency, Defender, and 4-way FTPS comparisons
- [COMPATIBILITY.md](COMPATIBILITY.md): RFC, extension, API, and platform compatibility matrix
- [SECURITY.md](SECURITY.md): threat model and mitigated vulnerability classes
- [TESTING.md](TESTING.md): conformance, adversarial, and differential test suites
- [TODO.md](TODO.md): phased implementation tracker
- [CHANGELOG.md](CHANGELOG.md): release history

## License

Dual-licensed under `MIT OR Apache-2.0`.
