# Changelog

All notable changes to `dinkyftpd` are documented in this file. This project follows [Semantic Versioning](https://semver.org/).

## [0.1.0] (2026-12-31)

### Added
- **Admin JWT auth and runtime security wiring (Phase 1)**:
  - `dinkyftp-sec` & `dinkyftp-api`: RFC 7519 HS256 JWT issuance and verification on `/api/v1/token` and `/api/v2/token` with Bearer authentication, plus shared `Arc<AtomicUsize>` active connection counting (`/api/v1/status` and `/metrics` report live active counts; `GET /api/v1/connections` currently returns `[]`).
  - `dinkyftp-core`: TOML `acl_rules` compilation (`AclRuleConfig::compile`, `UserConfig::compile_acl_rules`) into linear-time `O(n)` ASCII NFAs.
  - `dinkyftp-sftp`: `max_auth_tries` enforcement per SSH connection and `SftpBandwidthThrottle` for per-user upload/download limits.
  - `dinkyftp-ftp`: FTPS TLS session resumption (`ServerSessionMemoryCache`, `Ticketer`, `require_tls_session_resumption`), `passive_port_range` binding, and `implicit_tls_port` listener support.
  - `dinkyftpd`: wired `defender.exempt_cidrs` into `DefenderPolicy` at startup.
- **SFTP extensions and PROXY Protocol v1/v2 (Phase 2)**:
  - `dinkyftp-sftp` & `dinkyftp-vfs`: OpenSSH `hardlink@openssh.com` and `statvfs@openssh.com` extensions (`statvfs` via safe `rustix` on Unix; returns `SSH_FX_OP_UNSUPPORTED` on Windows).
  - `dinkyftp-net::proxy`: pure-`std` `#![forbid(unsafe_code)]` HAProxy PROXY Protocol v1/v2 parser gated by `trusted_proxy_cidrs` across SFTP and FTPS (control channel, passive data channel, and real-IP Defender attribution).
- **Comparative FTPS benchmarking (Phase 3)**:
  - `dinkyftp-bench`: standalone `#![forbid(unsafe_code)]` `--external-ftps` comparator mode with process-tree `/proc/<pid>` memory and CPU accounting.
  - `BENCHMARKS.md`: apples-to-apples `x86_64` Explicit FTPS benchmarks comparing `dinkyftpd` (`0.1.0`, commit `5e4afaa`) against ProFTPD `1.3.9`, Pure-FTPd `1.0.50`, and unFTP `0.19.0`.
- **Cross-platform packaging and services (Phase 4)**:
  - Native Windows Service support (`DinkyFTPDFtpd --service`), WiX v5 `.msi` installer, `setup.ps1` helper script, and portable `.zip` archive.
  - Linux `.deb` and `.rpm` packaging (`amd64` / `arm64`) via `packaging/nfpm.yaml` with systemd unit (`packaging/linux/dinkyftpd.service`) attached to GitHub Releases.
- **Multi-server migration converter (`dinkyftpd migrate`)**: Clean-room `#![forbid(unsafe_code)]` converter (`dinkyftp-core::migrate`) supporting `auto`, `sftpgo`, `proftpd`, `pure-ftpd`, `openssh`, and `unftp` with `--data`, `--merge-users`, `--out-config`, `--out-users`, `--dry-run`, and `--report-json` (enforcing `allow_plaintext_ftp = false`, stripping Pure-FTPd `/./` chroot markers, dropping unsupported password hashes with warnings, and preserving active credentials over disabled placeholders).
- **`LoadCredentialEncrypted` admin auth and `/api/v2/status` parity**: `dinkyftpd` reads `$CREDENTIALS_DIRECTORY/admin.env` (falling back to `%PROGRAMDATA%\dinkyftpd\config\admin.env` on Windows, env vars, and a CSPRNG runtime token secret), hashes `/api/v2/users` passwords with Argon2id PHC, and emits `sftpd.bindings`, `defender.is_active`, `webdavd.is_active`, and `data_provider` fields on `GET /api/v2/status`.
- **Atomic admin API disk persistence**: `dinkyftp-core::store::UserDirectory::with_persistence` atomically writes API user mutations to `users_file` (`0600` TOML via `dinkyftp-sec::fs::atomic_write_file`) so API-provisioned accounts survive daemon restarts and reboots.
- **FTPS TLS 1.3 engine, admin REST API, and unified daemon**:
  - `dinkyftp-ftp`: clean-room RFC 959/2228/2428/2640/3659/4217 FTPS server over `tokio-rustls` (`aws-lc-rs`, zero OpenSSL), enforcing mandatory `AUTH TLS` before login, `PROT P` encrypted data channels, `CCC` disabled, strict `PASV` peer-IP match, `PORT`/`EPRT` FTP-bounce/SSRF blocking with Defender auto-ban, `MLSD`/`MLST`/`SIZE`/`MDTM`/`REST`/`HASH`/`XSHA256`/`XSHA512`, and atomic `STOR` uploads.
  - `dinkyftp-api`: lean zero-framework HTTP/1.1 native `/api/v1` and opt-in legacy `/api/v2` admin API (`/token`, `/status`, `/connections`, `/defender/hosts`, plus live zero-restart `/folders` and `/users` CRUD backed by `dinkyftp-core::store::UserDirectory`) and Prometheus `/metrics` with constant-time Basic/Bearer verification (`dinkyftp-sec`).
  - Shipped hardened systemd service unit (`deploy/dinkyftpd.service`) and example config template (`deploy/dinkyftpd.toml.example`).
  - Unified `dinkyftpd` daemon running SFTP v3, FTPS TLS 1.3, and Admin API concurrently.
- **SFTP v3 engine (`dinkyftp-sftp`)**:
  - `dinkyftp-sftp::wire`: `#![forbid(unsafe_code)]`, strictly bounded SFTP v3 (`draft-ietf-secsh-filexfer-02`) binary packet codec (`MAX_PACKET_LEN = 512 KiB`, `MAX_IO_LEN = 255 KiB`, `MAX_OPEN_HANDLES = 64`).
  - `dinkyftp-sftp::session`: stateful SFTP session engine backed by `dinkyftp-vfs` with virtual mount injection in `OPENDIR`/`READDIR`, atomic staged uploads (hidden `.dinkyftpd-stage.*` temp file + `fsync` + atomic rename on `CLOSE`, auto-cleaned on `Drop`), `REALPATH` virtual-only normalization, and OpenSSH extensions (`posix-rename@openssh.com`, `fsync@openssh.com`, `limits@openssh.com`, `copy-data`, `hardlink@openssh.com`, `statvfs@openssh.com`).
  - `dinkyftp-sftp::server`: live async SSH2 server over `russh` 0.67 gating auth via `Defender` + `dinkyftp-core::auth` (password and Ed25519 public key) and serving only the `"sftp"` subsystem (zero shell/exec surface).
  - Zero-internet SFTP conformance and adversarial suite (`crates/dinkyftp-sftp/tests/sftp_conformance.rs`).
- **Core, VFS, and Defender foundation**:
  - `dinkyftp-core`: strongly-typed TOML `ServerConfig` (SFTP and FTPS TLS 1.3 on, plaintext FTP and active mode off by default), granular `Permissions` bitflags, `O(n)` ReDoS-immune `CompiledAclRule` via `dinkyftp-math`, and constant-time password/SSH-pubkey + per-user CIDR auth (`dinkyftp-core::auth`).
  - `dinkyftp-vfs`: escape-proof `VirtualFs` with longest-prefix virtual folder mounts, `O(n)` deny-wins ACL evaluation, byte/file-count `QuotaTracker`, atomic uploads (`dinkyftp-sec::fs`), and 64 KiB streaming file checksums (`dinkyftp-sec::hash::HashAlgorithm::hash_reader`).
  - `dinkyftp-defender`: OOM-bounded adaptive `Defender` (with `::ffff:` IPv4-mapped IPv6 normalization, exponential backoff, and SFTPGo-compatible `BannedHost` snapshots), `BandwidthLimiter` (`dinkyftp-net::ratelimit::GcraLimiter::check_n`), and FTP-bounce/SSRF guard.
- **Shared library improvements**:
  - `dinkyftp-sec`: `HashAlgorithm::Sha512`, `sha512_bytes`/`sha512_hex`, and fixed-memory streaming `HashAlgorithm::hash_reader`.
  - `dinkyftp-net`: generalized multi-cell `GcraLimiter::check_n` for byte-rate bandwidth throttling.
  - `dinkyftp-math`: `AsciiRegex` re-export for zero-dep consumer glob/ACL matchers.
- Initial `#![forbid(unsafe_code)]` modular Cargo workspace (`dinkyftp-core`, `dinkyftp-vfs`, `dinkyftp-defender`, `dinkyftp-sftp`, `dinkyftp-ftp`, `dinkyftp-api`, `dinkyftpd`) wired to `dinkyftp-sec`, `dinkyftp-net`, and `dinkyftp-math`, plus living documentation suite.

### Changed
- **High-throughput pipelining and post-quantum KEX**:
  - `dinkyftp-sftp`: raised `MAX_IO_LEN` to `255 KiB` (`MAX_PACKET_LEN = 512 KiB`) for deep pipelined SFTP clients and enabled `kex-sntrup` (`sntrup761x25519-sha512@openssh.com`) alongside `mlkem768x25519-sha256` for OpenSSH 9.x post-quantum KEX, reaching `40.9 MiB/s` download and `36.1 MiB/s` upload on Raspberry Pi 5.
  - `dinkyftpd` & `dinkyftp-ftp`: wired `dinkyftp-net::tune::bind_tuned_listener` (`4 MiB` kernel socket buffers + `TCP_NODELAY`) across SFTP, FTPS control, and FTPS passive data listeners.
- **Security and pipelining upgrade**:
  - `dinkyftp-sftp`: decoupled `serve_sftp_stream` into independent reader and bounded-channel writer tasks with amortized batch flushing, raising Pi 5 16 MiB encrypted SFTP throughput to `37.7 MiB/s` upload and `39.6 MiB/s` download.
  - `dinkyftp-sftp`: prioritized hybrid post-quantum `mlkem768x25519-sha256` KEX, Terrapin `kex-strict` (`CVE-2023-48795`), and hardware-accelerated `aes256-gcm@openssh.com` / `aes128-gcm@openssh.com`.
  - `dinkyftp-vfs`: added capability-based `cap-std::fs::Dir` (`open_confined_read`, Linux `openat2(RESOLVE_BENEATH)`) to eliminate symlink TOCTOU races (`CWE-367`) while keeping `#![forbid(unsafe_code)]`.
- **Performance and memory tuning**:
  - `dinkyftp-sftp`: added reusable `in_frame`/`out_frame` buffers (`encode_response_into`), `cursor_pos` lseek-skip on sequential `READ`/`WRITE`, 128 KiB coalesced `BufWriter` for atomic staged uploads, 4 MiB SSH2 window, `TCP_NODELAY`, and RFC 4253 32 KiB packet size.
  - `dinkyftp-ftp`: converted FTPS `STOR` from full-file RAM buffering to constant-memory 64 KiB streaming into a hidden sibling temp file + `fsync` + atomic rename.
  - `dinkyftp-api` & `dinkyftpd`: shrank initial HTTP read buffer to 4 KiB, tuned Tokio runtime to 2 worker threads with 512 KiB stacks (`DINKYFTP_WORKER_THREADS` override), and enabled `lto = "fat"`, lowering ARM64 Raspberry Pi 5 idle `Pss` to `6.52 MiB` (`4.36 MiB` private RAM, `0` swap), peak `VmHWM` to `10.39 MiB`, `VmSize` to `139 MiB`, and stripped binary size to `5.07 MiB`.
