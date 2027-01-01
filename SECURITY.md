# `dinkyftpd` Security Architecture & Threat Model

- **Zero `unsafe` code**: Every workspace crate enforces `#![forbid(unsafe_code)]`.
- **Memory & parser safety**: Pure-Rust protocol parsers and crypto (`rustls`, `russh`, `dinkyftp-sec`, `dinkyftp-net`, `dinkyftp-math`) eliminate C buffer-overflow, UAF, and OpenSSL memory-corruption classes.
- **ReDoS immunity**: All glob and path-ACL matching uses `dinkyftp-math` linear-time `O(n)` matchers with strict length caps.
- **Escape-proof VFS**: Strict path confinement (`dinkyftp-sec::path`) paired with capability-based `cap-std::fs::Dir` (Linux `openat2(RESOLVE_BENEATH)`) to eliminate symlink TOCTOU races (`CWE-367`), NUL/control-byte rejection, and atomic upload commits (`dinkyftp-sec::fs`).
- **Transport hardening**:
  - SFTP encrypted by default with **hybrid post-quantum `mlkem768x25519-sha256` KEX** (OpenSSH 10.0+ default), **Terrapin strict-KEX (`CVE-2023-48795`)**, Ed25519 host/user auth, and hardware-accelerated `aes256-gcm@openssh.com` / `chacha20-poly1305@openssh.com`.
  - FTPS enforces TLS 1.3 (`AUTH TLS` required before credentials), mandatory data-channel TLS session resumption, strict `PASV` peer-IP match, and `PORT`/`EPRT` bogon/SSRF blocking (`dinkyftp-net::is_private_or_reserved`).
  - Plaintext FTP is disabled by default.
- **Built-in Defender**: OOM-bounded adaptive brute-force and DoS banning via `dinkyftp-net::EvasiveShield`.

## Addressed Upstream CVE Classes
*(Populated with exact CVE/GHSA citations and regression test links as each phase lands.)*
