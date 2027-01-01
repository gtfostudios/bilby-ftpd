# `bilby-ftpd`

A clean-room, memory-safe, security-first **SFTP & FTPS** server written in Rust (`#![forbid(unsafe_code)]`).

Named after the Australian bilby — a nimble desert marsupial with a backward-facing pouch built to carry cargo safely while keeping dirt and intruders out.

## Highlights (Target Architecture)
- **Memory-safe & lean**: `#![forbid(unsafe_code)]` across every workspace crate, zero GC pauses, targeting `< 8 MiB` stripped binary and `< 5 MiB` idle RSS.
- **SFTP-first + FTPS (TLS 1.3)**: Modular workspace supporting SFTP v3 (+ OpenSSH extensions) and Explicit/Implicit FTPS (`rustls`), with plaintext FTP disabled by default.
- **Defense-in-depth**: Escape-proof virtual filesystem with virtual folder mounts & granular ACLs, atomic uploads, linear-time `O(n)` ReDoS-proof glob matchers, mandatory FTPS TLS session resumption, `PORT`/`EPRT` bogon/bounce protection, and a built-in adaptive **Defender** auto-ban engine.
- **Drop-in management & migration**: Optional SFTPGo-compatible `/api/v2` admin REST layer, Prometheus `/metrics`, systemd `LoadCredentialEncrypted` admin auth, and a built-in `bilby-ftpd migrate` converter for SFTPGo, ProFTPD, Pure-FTPd, OpenSSH `sshd_config`, and unFTP.

## Workspace Layout
- `crates/bilby-core` — Configuration, user/quota/ACL models, telemetry & audit primitives
- `crates/bilby-vfs` — Escape-proof virtual filesystem, virtual folders, quotas & atomic uploads
- `crates/bilby-defender` — Adaptive brute-force/DoS shield & banlist
- `crates/bilby-sftp` — SFTP v3 + OpenSSH extensions over pure-Rust SSH2
- `crates/bilby-ftp` — FTPS (RFC 959/2228/2428/3659/4217) over `rustls`
- `crates/bilby-api` — Optional SFTPGo-compatible `/api/v2` admin API & `/metrics`
- `crates/bilby-ftpd` — Daemon entrypoint

## Documentation
- [BENCHMARKS.md](BENCHMARKS.md) — ARM64 & x86_64 footprint, streaming, concurrency, and Defender benchmarks
- [COMPATIBILITY.md](COMPATIBILITY.md) — RFC & protocol compatibility matrix
- [SECURITY.md](SECURITY.md) — Threat model & mitigated CVE classes
- [TESTING.md](TESTING.md) — Conformance, adversarial & differential test suites
- [TODO.md](TODO.md) — Phased implementation tracker
- [CHANGELOG.md](CHANGELOG.md) — Release & milestone history

## License
Dual-licensed under `MIT OR Apache-2.0`.
