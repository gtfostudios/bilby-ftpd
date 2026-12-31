# Changelog

All notable changes to `bilby-ftpd` are documented in this file. This project follows [Semantic Versioning](https://semver.org/).

## [0.1.0-dev] — 2026-12-26

### Changed
- **High-Throughput Pipelining & Post-Quantum KEX Upgrade**:
  - `bilby-sftp`: raised `MAX_IO_LEN` to **`255 KiB`** (`MAX_PACKET_LEN = 512 KiB`) for deep pipelined SFTP clients, enabled `kex-sntrup` (`sntrup761x25519-sha512@openssh.com`) alongside `mlkem768x25519-sha256` for OpenSSH 9.x post-quantum KEX, hitting **`40.9 MiB/s` download / `36.1 MiB/s` upload** on Raspberry Pi 5.
  - `bilby-ftpd` & `bilby-ftp`: wired `bilby-net::tune::bind_tuned_listener` (`4 MiB` kernel socket buffers + `TCP_NODELAY`) across SFTP, FTPS control, and FTPS passive data listeners.
- **Research-Backed Security & Pipelining Upgrade**:
  - `bilby-sftp`: decoupled `serve_sftp_stream` into independent reader + bounded-channel writer tasks with amortized batch flushing, boosting Pi 5 16 MiB encrypted SFTP throughput to **`37.7 MiB/s` upload (+78% vs initial)** and **`39.6 MiB/s` download**.
  - `bilby-sftp`: explicitly prioritized hybrid post-quantum **`mlkem768x25519-sha256`** KEX (verified live with OpenSSH `sftp -v`), Terrapin **`kex-strict`** (`CVE-2023-48795`), and hardware-accelerated `aes256-gcm@openssh.com` / `aes128-gcm@openssh.com`.
  - `bilby-vfs`: added capability-based `cap-std::fs::Dir` (`open_confined_read`, Linux `openat2(RESOLVE_BENEATH)`) to eliminate symlink TOCTOU races (`CWE-367`) at the kernel level while keeping `#![forbid(unsafe_code)]`.
- **Performance & Memory Tuning**:
  - `bilby-sftp`: added zero-alloc reusable `in_frame`/`out_frame` buffers (`encode_response_into`), `cursor_pos` lseek-skip on sequential `READ`/`WRITE`, 128 KiB coalesced `BufWriter` for atomic staged uploads, 4 MiB SSH2 window + `TCP_NODELAY` + RFC 4253 32 KiB packet size — boosting Pi 5 atomic SFTP upload speed by **+57.5%** (`21.2` → **`33.4 MiB/s`**).
  - `bilby-ftp`: converted FTPS `STOR` from full-file RAM buffering to constant-memory 64 KiB streaming into hidden sibling temp file + `fsync` + atomic rename.
  - `bilby-api` & `bilby-ftpd`: shrank initial HTTP read buffer to 4 KiB, tuned Tokio runtime to 2 worker threads with 512 KiB stacks (`BILBY_WORKER_THREADS` override), and enabled `lto = "fat"` — slashing Pi 5 idle `Pss` to **`6.52 MiB`** (`4.36 MiB` private RAM, `0` swap), peak `VmHWM` to **`10.39 MiB`**, `VmSize` to **`139 MiB`**, and ARM64 binary size to **`5.07 MiB`**.

### Added
- **Multi-Server Migration Converter (`bilby-ftpd migrate`)**: Clean-room `#![forbid(unsafe_code)]` converter (`bilby-core::migrate`) supporting `auto`, `sftpgo`, `proftpd`, `pure-ftpd`, `openssh`, and `unftp` with `--data`, `--merge-users`, `--out-config`, `--out-users`, `--dry-run`, and `--report-json` (enforcing `allow_plaintext_ftp = false`, stripping Pure-FTPd `/./` chroot markers, dropping unsupported password hashes with warnings, and preserving active credentials over disabled placeholders).
- **`LoadCredentialEncrypted` Admin Auth & `/api/v2/status` Parity**: `bilby-ftpd` now reads `$CREDENTIALS_DIRECTORY/admin.env` (falling back to env vars and a CSPRNG runtime token secret), hashes `/api/v2/users` passwords with Argon2id PHC, and emits `sftpd.bindings`, `defender.is_active`, `webdavd.is_active`, and `data_provider` fields on `GET /api/v2/status`.
- **Atomic Admin API Disk Persistence**: `bilby-core::store::UserDirectory::with_persistence` atomically writes API user mutations to `users_file` (`0600` TOML via `bilby-sec::fs::atomic_write_file`) so API-provisioned accounts survive daemon restarts and reboots.
- **Phase 3–5 Complete — FTPS TLS 1.3 Engine, Admin REST API, Unified Daemon & Pi 5 Benchmarks**:
  - `bilby-ftp`: clean-room RFC 959/2228/2428/2640/3659/4217 FTPS server over `tokio-rustls` (`aws-lc-rs`, zero OpenSSL), enforcing mandatory `AUTH TLS` before login, `PROT P` encrypted data channels, `CCC` disabled, strict `PASV` peer-IP match, `PORT`/`EPRT` FTP-bounce/SSRF blocking with Defender auto-ban, `MLSD`/`MLST`/`SIZE`/`MDTM`/`REST`/`HASH`/`XSHA256`/`XSHA512`, and atomic `STOR` uploads.
  - `bilby-api`: lean zero-framework HTTP/1.1 native `/api/v1` and opt-in legacy `/api/v2` admin API (`/token`, `/status`, `/connections`, `/defender/hosts`, plus live zero-restart `/folders` and `/users` CRUD backed by `bilby-core::store::UserDirectory`) + Prometheus `/metrics` with constant-time Basic/Bearer verification (`bilby-sec`).
  - Added hardened systemd service unit (`deploy/bilby-ftpd.service`) and example config template (`deploy/bilby-ftpd.toml.example`).
  - Unified `bilby-ftpd` daemon running SFTP v3 + FTPS TLS 1.3 + Admin API concurrently.
  - Cross-compiled `aarch64` Raspberry Pi 5 release binary (**`5.32 MiB`** vs SFTPGo **`50.72 MiB`**, **9.5× smaller**) verified across all 3 protocols (`11.39 MiB` idle `Pss`, `8.41 MiB` private RAM with `0` swap vs SFTPGo's `25.61 MiB`, `15.60 MiB` peak `VmHWM` vs `59.69 MiB`, `21.2 MiB/s` atomic SFTP upload, `35.9 MiB/s` SFTP download).
- **Phase 2 SFTP v3 Engine (`bilby-sftp`)**:
  - `bilby-sftp::wire`: `#![forbid(unsafe_code)]`, strictly bounded SFTP v3 (`draft-ietf-secsh-filexfer-02`) binary packet codec (`MAX_PACKET_LEN = 256 KiB`, `MAX_IO_LEN = 128 KiB`, `MAX_OPEN_HANDLES = 64`).
  - `bilby-sftp::session`: stateful SFTP session engine backed by `bilby-vfs` with virtual mount injection in `OPENDIR`/`READDIR`, atomic staged uploads (hidden `.bilby-stage.*` temp file + `fsync` + atomic rename on `CLOSE`, auto-cleaned on `Drop`), `REALPATH` virtual-only normalization, and OpenSSH extensions (`posix-rename@openssh.com`, `fsync@openssh.com`, `limits@openssh.com`, `copy-data`).
  - `bilby-sftp::server`: live async SSH2 server over `russh` 0.67 gating auth via `Defender` + `bilby-core::auth` (password & Ed25519 public key) and serving only the `"sftp"` subsystem (zero shell/exec surface).
  - Live OpenSSH `sftp` interop verified (`ls /`, virtual mount `/shared` listing & download, atomic `put`, `rename`, `get`, `rm`) with **`4.27 MiB`** stripped release binary and **`4.71 MiB`** idle `VmRSS`/`VmHWM`.
  - Zero-internet SFTP conformance & adversarial suite (`crates/bilby-sftp/tests/sftp_conformance.rs`).
- **Phase 1 Core, VFS & Defender**:
  - `bilby-core`: strongly-typed TOML `ServerConfig` (SFTP + FTPS TLS 1.3 on, plaintext FTP & active mode off by default), granular SFTPGo/ProFTPD-style `Permissions` bitflags, `O(n)` ReDoS-immune `CompiledAclRule` via `bilby-math`, and constant-time password/SSH-pubkey + per-user CIDR auth (`bilby-core::auth`).
  - `bilby-vfs`: escape-proof `VirtualFs` with longest-prefix virtual folder mounts, `O(n)` deny-wins ACL evaluation, byte/file-count `QuotaTracker`, atomic uploads (`bilby-sec::fs`), and 64 KiB streaming file checksums (`bilby-sec::hash::HashAlgorithm::hash_reader`).
  - `bilby-defender`: OOM-bounded adaptive `Defender` (with `::ffff:` IPv4-mapped IPv6 normalization, exponential backoff, and SFTPGo-compatible `BannedHost` snapshots), `BandwidthLimiter` (`bilby-net::ratelimit::GcraLimiter::check_n`), and FTP-bounce/SSRF guard.
- **Shared Library Improvements**:
  - `bilby-sec`: `HashAlgorithm::Sha512`, `sha512_bytes`/`sha512_hex`, and fixed-memory streaming `HashAlgorithm::hash_reader`.
  - `bilby-net`: generalized multi-cell `GcraLimiter::check_n` for byte-rate bandwidth throttling.
  - `bilby-math`: `AsciiRegex` re-export for zero-dep consumer glob/ACL matchers.
- Initial `#![forbid(unsafe_code)]` modular Cargo workspace (`bilby-core`, `bilby-vfs`, `bilby-defender`, `bilby-sftp`, `bilby-ftp`, `bilby-api`, `bilby-ftpd`) wired to `bilby-sec`, `bilby-net`, and `bilby-math`.
- Phase 0 baseline benchmark captured on Raspberry Pi 5 (`50.72 MiB` reference binary, `24.85 MiB` idle RSS, `59.69 MiB` HWM, `10` threads).
- Living documentation suite (`README.md`, `BENCHMARKS.md`, `COMPATIBILITY.md`, `SECURITY.md`, `TESTING.md`, `TODO.md`).
