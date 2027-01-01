# `dinkyftpd` Compatibility Matrix

## Protocols, Security Controls, and Packaging

| Standard / Feature | Target Phase | Status |
| :--- | :--- | :--- |
| SFTP v3 (`draft-ietf-secsh-filexfer-02`) | Phase 2 | Implemented and live OpenSSH `sftp` verified |
| OpenSSH SFTP extensions (`posix-rename`, `fsync`, `limits`, `copy-data`, `hardlink`, `statvfs`) | Phase 2 | Implemented and conformance tested (`statvfs` via safe `rustix` on Unix; returns `SSH_FX_OP_UNSUPPORTED` on Windows) |
| SFTP `max_auth_tries` enforcement and `SftpBandwidthThrottle` | Phase 1 | Implemented and enforced per SSH connection and user quota |
| FTP Core (RFC 959) | Phase 3 | Implemented and conformance tested |
| FTP Security Extensions (RFC 2228) | Phase 3 | Implemented (`AUTH TLS`, `PBSZ 0`, `PROT P`, `CCC` disabled) |
| FTP IPv6 and NAT (`EPRT` / `EPSV`, RFC 2428) | Phase 3 | Implemented and conformance tested |
| FTP UTF-8 (`OPTS UTF8`, RFC 2640) | Phase 3 | Implemented |
| FTP `MLSD` / `MLST` / `SIZE` / `MDTM` / `REST` (RFC 3659) | Phase 3 | Implemented and conformance tested |
| Securing FTP with TLS (RFC 4217, TLS 1.3 via `rustls`) | Phase 3 | Implemented and live `curl --ssl-reqd` verified |
| FTPS TLS session resumption (`ServerSessionMemoryCache`, `Ticketer`, `require_tls_session_resumption`) | Phase 1 | Implemented and enforced on data channels when enabled |
| FTPS `passive_port_range` and `implicit_tls_port` | Phase 1 | Implemented and configurable in `[ftps]` |
| FTP `HASH` / `XSHA256` / `XSHA512` / `XSHA1` / `XMD5` | Phase 3 | Implemented (64 KiB streaming via `dinkyftp-sec`) |
| TOML `acl_rules` (`O(n)` ReDoS-proof glob matching) | Phase 1 | Implemented and compiled into per-user virtual filesystem rules |
| Defender `exempt_cidrs` | Phase 1 | Implemented and wired into `DefenderPolicy` at startup |
| HAProxy PROXY Protocol v1 / v2 (`dinkyftp-net::proxy`) | Phase 2 | Implemented and conformance tested (opt-in via `trusted_proxy_cidrs` for SFTP, FTPS control/passive data, and real-IP Defender) |
| Admin REST API (`/api/v1` and opt-in `/api/v2`) with HS256 JWT `/token` and `/metrics` | Phase 1 / 4 | Implemented (`/api/v1/status` and `/metrics` report live active counts; `GET /api/v1/connections` and `GET /api/v2/connections` currently return `[]`) |
| Linux `.deb` and `.rpm` packages (`amd64` / `arm64`) with systemd unit | Phase 4 | Packaged via `packaging/nfpm.yaml` and `packaging/linux/dinkyftpd.service` on GitHub Releases |
| Windows `x86_64` `.msi` installer and native `DinkyFTPDFtpd` service | Phase 4 | Packaged via WiX v5 and `setup.ps1` with `DinkyFTPDFtpd --service` support |
