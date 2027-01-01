# `dinkyftpd` Roadmap and TODO

## Phase 0: Baseline and Scaffold
- [x] Establish protocol baseline and architecture notes for SFTP v3 and FTPS RFCs
- [x] Capture comparative ARM64 baseline metrics
- [x] Scaffold `#![forbid(unsafe_code)]` Cargo workspace and living docs

## Phase 1: Core, VFS, and Defender
- [x] Config schema (TOML) and user/virtual-folder/quota/ACL models (`dinkyftp-core`)
- [x] Constant-time password (`$apr1$`/`{SHA}`/`sha256$`) and SSH public-key + CIDR auth (`dinkyftp-core::auth`)
- [x] Graduate streaming `SHA-512` and 64 KiB `HashAlgorithm::hash_reader` into `dinkyftp-sec`
- [x] Graduate multi-cell `GcraLimiter::check_n` byte-rate throttler into `dinkyftp-net` and `AsciiRegex` re-export in `dinkyftp-math`
- [x] Implement `dinkyftp-vfs`: confined path jail, virtual folders, per-path `O(n)` ACLs, quotas, atomic uploads, streaming checksums
- [x] Implement `dinkyftp-defender`: OOM-bounded adaptive ban engine (IPv4-mapped IPv6 normalized, exponential backoff), `BandwidthLimiter`, and FTP-bounce/SSRF guard
- [x] Graduate Argon2id password verifier and HS256 JWT into `dinkyftp-sec` and wire `/api/v1/token`, `/api/v2/token`, TOML `acl_rules`, `max_auth_tries`, `SftpBandwidthThrottle`, FTPS TLS session resumption, `passive_port_range`, `implicit_tls_port`, and `defender.exempt_cidrs`

## Phase 2: SFTP v3 Engine
- [x] Implement `dinkyftp-sftp::wire` bounded SFTP v3 (`draft-ietf-secsh-filexfer-02`) binary codec (`MAX_PACKET_LEN = 512 KiB`)
- [x] Implement `dinkyftp-sftp::session` stateful engine (virtual mount injection, atomic staged uploads with auto-cleanup on Drop, `MAX_OPEN_HANDLES = 64` DoS cap, `posix-rename@openssh.com`, `fsync@openssh.com`, `limits@openssh.com`, `copy-data`, `hardlink@openssh.com`, `statvfs@openssh.com`)
- [x] Zero-internet SFTP conformance and adversarial test suite (`crates/dinkyftp-sftp/tests/sftp_conformance.rs`)
- [x] Wire async SSH2 listener (`russh` 0.67) and live interop verification with OpenSSH `sftp`
- [x] Implement gated HAProxy PROXY Protocol v1/v2 (`dinkyftp-net::proxy`, `trusted_proxy_cidrs`) across SFTP and FTPS

## Phase 3: FTPS Engine
- [x] Implement `dinkyftp-ftp::protocol` bounded RFC 959/2228/2428/2640/3659/4217 command parser and `MLSD`/`MLST`/`PASV`/`EPSV` encoder
- [x] Implement `dinkyftp-ftp::session` enforcing mandatory `AUTH TLS` before credentials, `PROT P` encrypted data channels, `CCC` disabled, `HASH`/`XSHA256`/`XSHA512`, and `PORT`/`EPRT` bounce/SSRF rejection
- [x] Implement `dinkyftp-ftp::server` async Explicit/Implicit FTPS over `tokio-rustls` with TLS session resumption, `passive_port_range`, strict `PASV` peer-IP equality, and atomic `STOR` uploads
- [x] Zero-internet FTPS conformance and adversarial test suite (`crates/dinkyftp-ftp/tests/ftp_conformance.rs`) and live `curl --ssl-reqd` verification

## Phase 4: Admin API, Packaging, and Unified Daemon
- [x] Implement `dinkyftp-api` zero-framework native `/api/v1` and opt-in legacy `/api/v2` compatibility endpoints (`/token`, `/status`, `/connections`, `/defender/hosts`, plus live zero-restart `/users` and `/folders` CRUD) and Prometheus `/metrics`
- [x] Wire unified `dinkyftpd` daemon running SFTP v3, FTPS TLS 1.3, and Admin API concurrently with graceful shutdown
- [x] Add hardened systemd service unit (`deploy/dinkyftpd.service`), example config template (`deploy/dinkyftpd.toml.example`), and Linux `.deb`/`.rpm` packaging (`packaging/nfpm.yaml`)
- [x] Add native Windows Service (`DinkyFTPDFtpd --service`), WiX v5 `.msi` installer, and `setup.ps1`
- [x] Add multi-server config/user converter (`dinkyftpd migrate`) and `LoadCredentialEncrypted` / `admin.env` loading

## Phase 5: Benchmarks and `v0.1.0` Release
- [x] Capture ARM64 Raspberry Pi 5 benchmarks vs SFTPGo (`2.7.6`) and `x86_64` Explicit FTPS comparisons vs ProFTPD (`1.3.9`), Pure-FTPd (`1.0.50`), and unFTP (`0.19.0`)
- [x] Sync `README.md`, `BENCHMARKS.md`, `COMPATIBILITY.md`, `SECURITY.md`, `TODO.md`, `CHANGELOG.md`, and `docs/wiki/`
- [x] Pass public repo hygiene and secret scans for `v0.1.0`

## Post-`0.1.0` Ideas
- [ ] Populate live per-session snapshots on `GET /api/v1/connections` and `GET /api/v2/connections` (currently returns `[]`)
- [ ] Wire `DELETE /api/v1/connections/{id}` to abort active sessions directly
- [ ] Authenticode-sign Windows `.msi` installers
