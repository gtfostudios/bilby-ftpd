# Windows Installation

Use this guide to install `dinkyftpd` on 64-bit Windows (`windows-x86_64`) via the `.msi` installer or portable `.zip`, initialize `C:\ProgramData\dinkyftpd` with strict NTFS ACLs, and run it as the native `DinkyFTPDFtpd` Windows Service.

## Minimal Working Setup

Download `dinkyftpd-0.1.0-windows-x86_64.msi` and `SHA256SUMS` from the [GitHub Releases](https://github.com/gtfostudios/bilby-ftpd/releases) page, verify the hash, install silently, and initialize the service from an elevated PowerShell session:

```powershell
# 1. Verify the SHA-256 checksum against SHA256SUMS
Get-FileHash -Algorithm SHA256 .\dinkyftpd-0.1.0-windows-x86_64.msi
Get-Content .\SHA256SUMS

# 2. Install silently (adds bin\ to system PATH and registers DinkyFTPDFtpd)
msiexec /i .\dinkyftpd-0.1.0-windows-x86_64.msi /qn

# 3. Create C:\ProgramData\dinkyftpd, ACLs, admin.env, and firewall rules
& "C:\Program Files\dinkyftpd\scripts\setup.ps1" init -OpenFirewall

# 4. Start the service and verify its status
Start-Service DinkyFTPDFtpd
Get-Service DinkyFTPDFtpd
```

Check that the Admin API and Prometheus metrics endpoint respond locally:

```powershell
Invoke-RestMethod http://127.0.0.1:8090/metrics | Select-Object -First 20
```

## Choosing an Installer

| Artifact | Filename Pattern | What It Installs |
| :--- | :--- | :--- |
| Windows Installer | `dinkyftpd-<version>-windows-x86_64.msi` | `C:\Program Files\dinkyftpd\`, adds `bin\` to system `PATH`, and registers the `DinkyFTPDFtpd` Windows Service under `NT AUTHORITY\LocalService`. |
| Portable Archive | `dinkyftpd-<tag>-windows-x86_64.zip` | Contains `bin\dinkyftpd.exe`, `scripts\setup.ps1`, `config\dinkyftpd.toml.example`, `README.md`, `CHANGELOG.md`, `LICENSE-MIT`, and `LICENSE-APACHE`. Does not register a service or modify `PATH`. |

Run the `.msi` GUI by double-clicking it, or run it unattended with `msiexec`:

```powershell
msiexec /i .\dinkyftpd-0.1.0-windows-x86_64.msi /qn
```

Note on Windows SmartScreen: `v0.1.x` release installers are not Authenticode-signed yet. Always verify the downloaded file hash against `SHA256SUMS` before running it. In the GUI, click "More info" and then "Run anyway" if SmartScreen prompts for an unknown publisher.

The `.msi` installs the following layout under `C:\Program Files\dinkyftpd\`:

| Path | Contents |
| :--- | :--- |
| `bin\dinkyftpd.exe` | Main server binary (added to the machine `PATH`). |
| `scripts\setup.ps1` | Administrator helper for `init`, service control, and firewall rules. |
| `config\dinkyftpd.toml.example` | Windows TOML template using literal `'C:\ProgramData\dinkyftpd\...'` paths. |
| `README.md`, `CHANGELOG.md`, `LICENSE-MIT`, `LICENSE-APACHE` | Release documentation and dual license texts. |

## Initialization, Layout, and NTFS ACLs

The `.msi` registers `DinkyFTPDFtpd` with `Start="demand"` (Manual) so it does not fail before configuration files exist. Run `setup.ps1 init` from an elevated PowerShell prompt to bootstrap `C:\ProgramData\dinkyftpd` and switch the service startup type to `Automatic`:

```powershell
& "C:\Program Files\dinkyftpd\scripts\setup.ps1" init -OpenFirewall
```

`setup.ps1` supports these actions and flags:

| Action | Notes |
| :--- | :--- |
| `init` | Creates directories under `DataRoot`, seeds `dinkyftpd.toml`, `users.toml` (`users = []`), and `admin.env` if absent, applies `icacls` ACLs, sets `DinkyFTPDFtpd` to `Automatic`, and optionally opens firewall ports with `-OpenFirewall`. |
| `start` | Runs `Start-Service` for `DinkyFTPDFtpd` and prints name, status, and start type. |
| `stop` | Runs `Stop-Service` for `DinkyFTPDFtpd`. |
| `restart` | Runs `Restart-Service` for `DinkyFTPDFtpd`. |
| `status` | Prints service state and running `dinkyftpd` process details. Does not require elevation. |
| `firewall` | Adds inbound TCP allow rules for `-SftpPort` (default `2222`) and `-FtpsPort` (default `2121`). |
| `remove-firewall` | Removes all firewall rules whose display name matches `dinkyftpd *`. |

Optional flags for `setup.ps1`: `-ServiceName` (default `DinkyFTPDFtpd`), `-DataRoot` (default `C:\ProgramData\dinkyftpd`), `-SftpPort` (default `2222`), `-FtpsPort` (default `2121`), `-AdminUser` (default `admin`), `-AdminPassword`, `-TokenSecret`, and `-OpenFirewall`. Existing `dinkyftpd.toml`, `users.toml`, and `admin.env` files are never overwritten on re-runs.

Directory layout and NTFS permissions applied by `setup.ps1 init` (the Windows equivalent of Unix `0600`/`0750` lockdown):

| Directory | Files | NTFS ACL (`icacls`) |
| :--- | :--- | :--- |
| `C:\ProgramData\dinkyftpd\config\` | `dinkyftpd.toml`, `users.toml`, `admin.env` | Inheritance removed (`/inheritance:r`). `SYSTEM:(OI)(CI)F`, `Administrators:(OI)(CI)F`, `NT AUTHORITY\LOCAL SERVICE:(OI)(CI)M` (Modify lets the Admin API persist `users.toml`). |
| `C:\ProgramData\dinkyftpd\keys\` | `ssh_host_ed25519_key`, `tls_key.pem` | Inheritance removed. `SYSTEM:(OI)(CI)F`, `Administrators:(OI)(CI)F`, `NT AUTHORITY\LOCAL SERVICE:(OI)(CI)RX`. |
| `C:\ProgramData\dinkyftpd\certs\` | `tls_cert.pem` | Inheritance removed. `SYSTEM:(OI)(CI)F`, `Administrators:(OI)(CI)F`, `NT AUTHORITY\LOCAL SERVICE:(OI)(CI)RX`. |
| `C:\ProgramData\dinkyftpd\data\` | User home directories | Grants `NT AUTHORITY\LOCAL SERVICE:(OI)(CI)M` so the service can read and write uploaded files. |

### `admin.env` Credential Loading

When `setup.ps1 init` runs for the first time, it writes `DINKYFTP_ADMIN_USER`, a random 24-byte hex `DINKYFTP_ADMIN_PASS`, and a random 32-byte hex `DINKYFTP_TOKEN_SECRET` into `C:\ProgramData\dinkyftpd\config\admin.env`. At startup, `dinkyftpd` loads Admin API credentials in this order:

1. `$CREDENTIALS_DIRECTORY/admin.env` (used by Linux systemd `LoadCredentialEncrypted`).
2. `%PROGRAMDATA%\dinkyftpd\config\admin.env` (falling back to `C:\ProgramData\dinkyftpd\config\admin.env`) on Windows.
3. `DINKYFTP_ADMIN_USER`, `DINKYFTP_ADMIN_PASS`, and `DINKYFTP_TOKEN_SECRET` environment variables.
4. Built-in defaults (`admin`, `change-me`, and a random per-startup 32-byte hex token secret) if nothing else is set.

Non-empty keys in `admin.env` override process environment variables. Quotes surrounding values are stripped, and blank lines or `#` comments are ignored.

## Managing the Windows Service and Upgrades

The `.msi` registers `DinkyFTPDFtpd` (`DisplayName`: `dinkyftpd SFTP & FTPS Server`) with these exact arguments:

```text
--service --config "C:\ProgramData\dinkyftpd\config\dinkyftpd.toml"
```

Manage the service using PowerShell, `setup.ps1`, or `services.msc`:

```powershell
Start-Service DinkyFTPDFtpd
Restart-Service DinkyFTPDFtpd
Stop-Service DinkyFTPDFtpd
Get-Service DinkyFTPDFtpd
```

When upgrading via a newer `.msi`, the installer configures `ServiceControl` with `Stop="both"`, `Remove="uninstall"`, and `Wait="yes"`. It stops `DinkyFTPDFtpd` cleanly via the Windows Service Control Manager (`ServiceControl::Stop`), replaces the files under `C:\Program Files\dinkyftpd\`, and leaves `C:\ProgramData\dinkyftpd\` untouched so configs, users, keys, certificates, and uploaded files survive upgrades. Run `Start-Service DinkyFTPDFtpd` after an upgrade if you want to confirm it is running immediately.

## Building from Source on Windows

Building `dinkyftpd` on Windows requires Rust 1.88 or newer, Visual Studio Build Tools (MSVC), CMake, and NASM (required to compile `aws-lc-rs` for `rustls`). Install NASM with Chocolatey or winget and ensure it is on `PATH`:

```powershell
choco install nasm -y
$env:Path = "C:\Program Files\NASM;$env:Path"
cargo build --release --locked -p dinkyftpd
```

To run the test suite and build the `.msi` locally (requires .NET SDK and WiX v5):

```powershell
cargo test --workspace --locked
dotnet tool install --global wix --version 5.*
wix build -arch x64 -d Version="0.1.0" -d BinDir="target\release" -o dinkyftpd-0.1.0-windows-x86_64.msi packaging\windows\dinkyftpd.wxs
```

## Common Pitfalls

SmartScreen blocks unsigned `.msi` binaries: verify `SHA256SUMS` first, then select "More info" and "Run anyway" when running the GUI installer.

Clients cannot connect after starting `DinkyFTPDFtpd`: Windows Firewall blocks inbound ports `2222` (SFTP) and `2121` (FTPS) by default. Run `setup.ps1 firewall` (or pass `-OpenFirewall` to `init`). If you use FTPS passive mode, also allow the configured `passive_port_range` (default `50000` to `50100`/TCP) through your firewall and NAT.

There is no `SIGHUP` on Windows: sending reload signals is Unix-only. After editing `dinkyftpd.toml` or `users.toml` manually, run `Restart-Service DinkyFTPDFtpd` (or `setup.ps1 restart`).

`DinkyFTPDFtpd` fails to start with permission denied: the service runs as `NT AUTHORITY\LOCAL SERVICE`. If you moved keys, certificates, or user `home_dir` folders outside `C:\ProgramData\dinkyftpd`, grant `NT AUTHORITY\LOCAL SERVICE` Read+Execute (`RX`) on keys/certs and Modify (`M`) on writable data directories using `icacls`.

## See Also

- [[Home]]
- [[Getting Started|Getting-Started]]
- [[dinkyftpd|dinkyftpd]]
- [[Configuration and Users|Configuration-and-Users]]
- [[Security, Defender, and Systemd|Security-Defender-and-Systemd]]
- [[Troubleshooting and FAQ|Troubleshooting-and-FAQ]]
