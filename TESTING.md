# `bilby-ftpd` Testing Strategy

## 1. Unit & Property Tests
- Per-crate unit tests covering VFS confinement, quota accounting, ACL glob matching, Defender scoring/eviction, and wire-format codecs.
- Executed via `cargo test --workspace --release` (offloaded to Desktop WSL2 when available).

## 2. Independent RFC Conformance Suite (`tests/*_conformance.rs`)
- Zero internet access required; CI-enforced.
- Independent test vectors for `draft-ietf-secsh-filexfer-02` (SFTP v3) and RFC 959 / 2228 / 2428 / 3659 / 4217 (FTPS) so upstream quirks are never copied as truth.

## 3. Adversarial Security Suite
- Path traversal (`..`, URL/UTF-8 overlong encodings, NUL bytes, symlink escape races).
- FTP bounce / SSRF (`PORT`/`EPRT` targeting loopback/RFC1918/link-local).
- FTPS TLS downgrade & unresumed data-channel hijacking.
- ReDoS glob payloads & Defender OOM/flood stress tests.

## 4. Differential Interop Suite
- Live interop checks against OpenSSH `sftp`, `curl --ssl-reqd`, `lftp`, and side-by-side differential checks against SFTPGo.
