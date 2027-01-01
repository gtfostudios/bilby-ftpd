# `bilby-ftpd` Roadmap & TODO

## Phase 0 — Baseline & Scaffold
- [x] Establish protocol baseline and architecture notes for SFTP v3 and FTPS RFCs
- [x] Capture comparative ARM64 baseline metrics
- [x] Scaffold `#![forbid(unsafe_code)]` Cargo workspace + living docs

## Phase 1 — Core, VFS & Defender
- [x] Config schema (TOML) + user/virtual-folder/quota/ACL models (`bilby-core`)
- [x] Constant-time password (`$apr1$`/`{SHA}`/`sha256$`) & SSH public-key + CIDR auth (`bilby-core::auth`)
- [x] Graduate streaming `SHA-512` & 64 KiB `HashAlgorithm::hash_reader` into `bilby-sec`
- [x] Graduate multi-cell `GcraLimiter::check_n` byte-rate throttler into `bilby-net` + `AsciiRegex` re-export in `bilby-math`
- [x] Implement `bilby-vfs`: confined path jail, virtual folders, per-path `O(n)` ACLs, quotas, atomic uploads, streaming checksums
- [x] Implement `bilby-defender`: OOM-bounded adaptive ban engine (IPv4-mapped IPv6 normalized, exponential backoff), `BandwidthLimiter`, and FTP-bounce/SSRF guard
- [x] Graduate Argon2id password verifier + JWT HS256 into `bilby-sec` (for Phase 4 API / modern password hashes)

## Phase 2 — SFTP v3 Engine
- [x] Implement `bilby-sftp::wire` bounded SFTP v3 (`draft-ietf-secsh-filexfer-02`) binary codec (`MAX_PACKET_LEN = 256 KiB`)
- [x] Implement `bilby-sftp::session` stateful engine (virtual mount injection, atomic staged uploads with auto-cleanup on Drop, `MAX_OPEN_HANDLES = 64` DoS cap, `posix-rename@openssh.com`, `fsync@openssh.com`, `limits@openssh.com`, `copy-data`)
- [x] Zero-internet SFTP conformance + adversarial test suite (`crates/bilby-sftp/tests/sftp_conformance.rs`)
- [x] Wire async SSH2 listener (`russh` 0.67) + live interop verification with OpenSSH `sftp` (`ls`, virtual mount `get`, atomic `put`, `rename`, `rm`)

## Phase 3 — FTPS Engine
- [x] Implement `bilby-ftp::protocol` bounded RFC 959/2228/2428/2640/3659/4217 command parser & `MLSD`/`MLST`/`PASV`/`EPSV` encoder
- [x] Implement `bilby-ftp::session` enforcing mandatory `AUTH TLS` before credentials, `PROT P` encrypted data channels, `CCC` disabled, `HASH`/`XSHA256`/`XSHA512`, and `PORT`/`EPRT` bounce/SSRF rejection
- [x] Implement `bilby-ftp::server` async Explicit/Implicit FTPS over `tokio-rustls` with strict `PASV` peer-IP equality & atomic `STOR` uploads
- [x] Zero-internet FTPS conformance & adversarial test suite (`crates/bilby-ftp/tests/ftp_conformance.rs`) + live Pi 5 `curl --ssl-reqd` verification

## Phase 4 — Admin API & Unified Daemon
- [x] Implement `bilby-api` zero-framework native `/api/v1` and opt-in legacy `/api/v2` compatibility endpoints (`/token`, `/status`, `/connections`, `/defender/hosts`, plus live zero-restart `/users` & `/folders` CRUD) + Prometheus `/metrics`
- [x] Wire unified `bilby-ftpd` daemon running SFTP v3 + FTPS TLS 1.3 + Admin API concurrently with graceful shutdown
- [x] Add hardened systemd service unit (`deploy/bilby-ftpd.service`) and example config template (`deploy/bilby-ftpd.toml.example`)
- [x] Add multi-server config/user converter (`bilby-ftpd migrate` for legacy JSON/FTP server configs) + `LoadCredentialEncrypted` admin auth + opt-in `/api/v2` compatibility layer
- [x] Cut over live `:2222` / `:8090` using `bilby-ftpd migrate`

## Phase 5 — Head-to-Head Benchmarks & Public Release
- [x] Cross-compile `aarch64` Pi 5 release binary (`5.32 MiB`) and capture apples-to-apples Pi 5 benchmarks vs live SFTPGo (`2.7.6`)
- [x] Sync `BENCHMARKS.md`, `COMPATIBILITY.md`, `SECURITY.md`, `TODO.md`, `CHANGELOG.md` and pass `gitleaks` hygiene scan
- [x] Optional: add ProFTPD / Pure-FTPd / unFTP comparative rows in `BENCHMARKS.md` and publish public GitHub repository
