# `bilby-ftpd` Compatibility Matrix

## Protocols & Standards

| Standard / Protocol | Target Phase | Status |
| :--- | :--- | :--- |
| SFTP v3 (`draft-ietf-secsh-filexfer-02`) | Phase 2 | **Implemented & Live OpenSSH `sftp` Verified** |
| OpenSSH SFTP Extensions (`posix-rename`, `fsync`, `limits`, `copy-data`, `hardlink`, `statvfs`) | Phase 2 | **Implemented & Conformance Tested** (`statvfs` on Unix; returns `SSH_FX_OP_UNSUPPORTED` on Windows) |
| FTP Core (RFC 959) | Phase 3 | **Implemented & Conformance Tested** |
| FTP Security Extensions (RFC 2228) | Phase 3 | **Implemented** (`AUTH TLS`, `PBSZ 0`, `PROT P`, `CCC` disabled) |
| FTP IPv6 & NAT (`EPRT` / `EPSV`, RFC 2428) | Phase 3 | **Implemented & Conformance Tested** |
| FTP UTF-8 (`OPTS UTF8`, RFC 2640) | Phase 3 | **Implemented** |
| FTP `MLSD` / `MLST` / `SIZE` / `MDTM` / `REST` (RFC 3659) | Phase 3 | **Implemented & Conformance Tested** |
| Securing FTP with TLS (RFC 4217, TLS 1.3 via `rustls`) | Phase 3 | **Implemented & Live `curl --ssl-reqd` Verified on Pi 5** |
| FTP `HASH` / `XSHA256` / `XSHA512` / `XSHA1` / `XMD5` | Phase 3 | **Implemented** (64 KiB streaming via `bilby-sec`) |
| HAProxy PROXY Protocol v1 / v2 | Phase 3 | **Implemented & Conformance Tested** (opt-in via `trusted_proxy_cidrs`) |
| SFTPGo `/api/v2` Drop-In Admin Endpoints (`/token`, `/status`, `/connections`, `/defender/hosts`, `/users`) + `/metrics` | Phase 4 | **Implemented & Live Verified on Pi 5** |
