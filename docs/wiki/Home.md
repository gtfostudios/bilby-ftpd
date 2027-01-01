# bilby-ftpd Wiki

Operator guides, command reference, and configuration notes for `bilby-ftpd` v0.1.0. It is a clean-room SFTP and FTPS server written in Rust with `#![forbid(unsafe_code)]` across every workspace crate.

## Where to Start

| Goal | Wiki Page |
| :--- | :--- |
| Build from source, create a config, and run your first SFTP/FTPS test | [[Getting Started\|Getting-Started]] |
| Install the `.msi` or `.zip` on Windows, configure NTFS ACLs, and manage `BilbyFtpd` | [[Windows Installation\|Windows-Installation]] |
| Configure TOML sections, users, quotas, permissions, CIDRs, and `users_file` | [[Configuration and Users\|Configuration-and-Users]] |
| Run the daemon, hash passwords, or inspect CLI flags and environment variables | [[bilby-ftpd\|bilby-ftpd]] |
| Migrate configs and users from SFTPGo, ProFTPD, Pure-FTPd, OpenSSH, or unFTP | [[bilby-ftpd-migrate\|bilby-ftpd-migrate]] |
| Understand SFTP v3 extensions, the virtual filesystem, virtual folders, and atomic uploads | [[SFTP and Virtual Filesystem\|SFTP-and-Virtual-Filesystem]] |
| Configure Explicit/Implicit FTPS, TLS session resumption, and passive ports | [[FTPS and TLS\|FTPS-and-TLS]] |
| Call the admin REST API (`/api/v1` and `/api/v2`) and scrape Prometheus `/metrics` | [[Admin API and Metrics\|Admin-API-and-Metrics]] |
| Tune Defender auto-bans, credentials, and systemd sandboxing | [[Security, Defender, and Systemd\|Security-Defender-and-Systemd]] |
| Check measured footprint, throughput, concurrency, and `bilby-bench` usage | [[Benchmarks and Performance\|Benchmarks-and-Performance]] |
| Diagnose TLS handshake errors, auth rejections, reloads, and port conflicts | [[Troubleshooting and FAQ\|Troubleshooting-and-FAQ]] |

## Repository Docs

These wiki pages focus on day-to-day setup and operations. Design specs, test plans, and milestone history live in the main repository:

- [README.md](https://github.com/gtfostudios/bilby-ftpd/blob/main/README.md)
- [BENCHMARKS.md](https://github.com/gtfostudios/bilby-ftpd/blob/main/BENCHMARKS.md)
- [COMPATIBILITY.md](https://github.com/gtfostudios/bilby-ftpd/blob/main/COMPATIBILITY.md)
- [SECURITY.md](https://github.com/gtfostudios/bilby-ftpd/blob/main/SECURITY.md)
- [TESTING.md](https://github.com/gtfostudios/bilby-ftpd/blob/main/TESTING.md)
- [CHANGELOG.md](https://github.com/gtfostudios/bilby-ftpd/blob/main/CHANGELOG.md)

## Quick Mental Model

`bilby-ftpd` ships as a single binary with three optional listeners: SFTP v3 (default `0.0.0.0:2222`), Explicit FTPS over TLS (default `0.0.0.0:2121`), and the admin HTTP API plus Prometheus `/metrics` (default `127.0.0.1:8090`). Plaintext FTP and active-mode `PORT`/`EPRT` stay disabled unless you explicitly enable them.

## See Also

- [[Getting Started|Getting-Started]]
- [[Configuration and Users|Configuration-and-Users]]
- [[Benchmarks and Performance|Benchmarks-and-Performance]]
- [[bilby-ftpd|bilby-ftpd]]
