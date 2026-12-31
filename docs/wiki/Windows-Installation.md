# Windows Installation

Use this guide to install `bilby-ftpd` on 64-bit Windows (`windows-x86_64`) via the `.msi` installer or portable `.zip`, initialize `C:\ProgramData\bilby-ftpd` with strict NTFS ACLs, and run it as the native `BilbyFtpd` Windows Service.

## Minimal Working Setup

Download `bilby-ftpd-0.1.0-windows-x86_64.msi` and `SHA256SUMS` from the [GitHub Releases](https://github.com/gtfostudios/bilby-ftpd/releases) page, verify the hash, install silently, and initialize the service from an elevated PowerShell session:

```powershell
# 1. Verify the SHA-256 checksum against SHA256SUMS
Get-FileHash -Algorithm SHA256 .\bilby-ftpd-0.1.0-windows-x86_64.msi
Get-Content .\SHA256SUMS

# 2. Install silently (adds bin\ to system PATH and registers BilbyFtpd)
msiexec /i .\bilby-ftpd-0.1.0-windows-x86_64.msi /qn

# 3. Create C:\ProgramData\bilby-ftpd, ACLs, admin.env, and firewall rules
& "C:\Program Files\bilby-ftpd\scripts\setup.ps1" init -OpenFirewall

# 4. Start the service and verify its status
Start-Service BilbyFtpd
Get-Service BilbyFtpd
```

Check that the Admin API and Prometheus metrics endpoint respond locally:

```powershell
Invoke-RestMethod http://127.0.0.1:8090/metrics | Select-Object -First 20
```

## Choosing an Installer

| Artifact | Filename Pattern | What It Installs |
| :--- | :--- | :--- |
| Windows Installer | `bilby-ftpd-<version>-windows-x86_64.msi` | `C:\Program Files\bilby-ftpd\`, adds `bin\` to system `PATH`, and registers the `BilbyFtpd` Windows Service under `NT AUTHORITY\LocalService`. |
| Portable Archive | `bilby-ftpd-<tag>-windows-x86_64.zip` | Contains `bin\bilby-ftpd.exe`, `scripts\setup.ps1`, `config\bilby-ftpd.toml.example`, `README.md`, `CHANGELOG.md`, `LICENSE-MIT`, and `LICENSE-APACHE`. Does not register a service or modify `PATH`. |

Run the `.msi` GUI by double-clicking it, or run it unattended with `msiexec`:

```powershell
msiexec /i .\bilby-ftpd-0.1.0-windows-x86_64.msi /qn
```

Note on Windows SmartScreen: `v0.1.x` release installers are not Authenticode-signed yet. Always verify the downloaded file hash against `SHA256SUMS` before running it. In the GUI, click "More info" and then "Run anyway" if SmartScreen prompts for an unknown publisher.

The `.msi` installs the following layout under `C:\Program Files\bilby-ftpd\`:

| Path | Contents |
| :--- | :--- |
| `bin\bilby-ftpd.exe` | Main server binary (added to the machine `PATH`). |
| `scripts\setup.ps1` | Administrator helper for `init`, service control, and firewall rules. |
| `config\bilby-ftpd.toml.example` | Windows TOML template using literal `'C:\ProgramData\bilby-ftpd\...'` paths. |
| `README.md`, `CHANGELOG.md`, `LICENSE-MIT`, `LICENSE-APACHE` | Release documentation and dual license texts. |

## Initialization, Layout, and NTFS ACLs

The `.msi` registers `BilbyFtpd` with `Start="demand"` (Manual) so it does not fail before configuration files exist. Run `setup.ps1 init` from an elevated PowerShell prompt to bootstrap `C:\ProgramData\bilby-ftpd` and switch the service startup type to `Automatic`:

```powershell
& "C:\Program Files\bilby-ftpd\scripts\setup.ps1" init -OpenFirewall
```

`setup.ps1` supports these actions and flags:

| Action | Notes |
| :--- | :--- |
| `init` | Creates directories under `DataRoot`, seeds `bilby-ftpd.toml`, `users.toml` (`users = []`), and `admin.env` if absent, applies `icacls` ACLs, sets `BilbyFtpd` to `Automatic`, and optionally opens firewall ports with `-OpenFirewall`. |
| `start` | Runs `Start-Service` for `BilbyFtpd` and prints name, status, and start type. |
| `stop` | Runs `Stop-Service` for `BilbyFtpd`. |
| `restart` | Runs `Restart-Service` for `BilbyFtpd`. |
| `status` | Prints service state and running `bilby-ftpd` process details. Does not require elevation. |
| `firewall` | Adds inbound TCP allow rules for `-SftpPort` (default `2222`) and `-FtpsPort` (default `2121`). |
| `remove-firewall` | Removes all firewall rules whose display name matches `bilby-ftpd *`. |

Optional flags for `setup.ps1`: `-ServiceName` (default `BilbyFtpd`), `-DataRoot` (default `C:\ProgramData\bilby-ftpd`), `-SftpPort` (default `2222`), `-FtpsPort` (default `2121`), `-AdminUser` (default `admin`), `-AdminPassword`, `-TokenSecret`, and `-OpenFirewall`. Existing `bilby-ftpd.toml`, `users.toml`, and `admin.env` files are never overwritten on re-runs.

Directory layout and NTFS permissions applied by `setup.ps1 init` (the Windows equivalent of Unix `0600`/`0750` lockdown):

| Directory | Files | NTFS ACL (`icacls`) |
| :--- | :--- | :--- |
| `C:\ProgramData\bilby-ftpd\config\` | `bilby-ftpd.toml`, `users.toml`, `admin.env` | Inheritance removed (`/inheritance:r`). `SYSTEM:(OI)(CI)F`, `Administrators:(OI)(CI)F`, `NT AUTHORITY\LOCAL SERVICE:(OI)(CI)M` (Modify lets the Admin API persist `users.toml`). |
| `C:\ProgramData\bilby-ftpd\keys\` | `ssh_host_ed25519_key`, `tls_key.pem` | Inheritance removed. `SYSTEM:(OI)(CI)F`, `Administrators:(OI)(CI)F`, `NT AUTHORITY\LOCAL SERVICE:(OI)(CI)RX`. |
| `C:\ProgramData\bilby-ftpd\certs\` | `tls_cert.pem` | Inheritance removed. `SYSTEM:(OI)(CI)F`, `Administrators:(OI)(CI)F`, `NT AUTHORITY\LOCAL SERVICE:(OI)(CI)RX`. |
| `C:\ProgramData\bilby-ftpd\data\` | User home directories | Grants `NT AUTHORITY\LOCAL SERVICE:(OI)(CI)M` so the service can read and write uploaded files. |

### `admin.env` Credential Loading

When `setup.ps1 init` runs for the first time, it writes `BILBY_ADMIN_USER`, a random 24-byte hex `BILBY_ADMIN_PASS`, and a random 32-byte hex `BILBY_TOKEN_SECRET` into `C:\ProgramData\bilby-ftpd\config\admin.env`. At startup, `bilby-ftpd` loads Admin API credentials in this order:

1. `$CREDENTIALS_DIRECTORY/admin.env` (used by Linux systemd `LoadCredentialEncrypted`).
2. `%PROGRAMDATA%\bilby-ftpd\config\admin.env` (falling back to `C:\ProgramData\bilby-ftpd\config\admin.env`) on Windows.
3. `BILBY_ADMIN_USER`, `BILBY_ADMIN_PASS`, and `BILBY_TOKEN_SECRET` environment variables.
4. Built-in defaults (`admin`, `change-me`, and a random per-startup 32-byte hex token secret) if nothing else is set.

Non-empty keys in `admin.env` override process environment variables. Quotes surrounding values are stripped, and blank lines or `#` comments are ignored.

## Managing the Windows Service and Upgrades

The `.msi` registers `BilbyFtpd` (`DisplayName`: `bilby-ftpd SFTP & FTPS Server`) with these exact arguments:

```text
--service --config "C:\ProgramData\bilby-ftpd\config\bilby-ftpd.toml"
```

Manage the service using PowerShell, `setup.ps1`, or `services.msc`:

```powershell
Start-Service BilbyFtpd
Restart-Service BilbyFtpd
Stop-Service BilbyFtpd
Get-Service BilbyFtpd
```

When upgrading via a newer `.msi`, the installer configures `ServiceControl` with `Stop="both"`, `Remove="uninstall"`, and `Wait="yes"`. It stops `BilbyFtpd` cleanly via the Windows Service Control Manager (`ServiceControl::Stop`), replaces the files under `C:\Program Files\bilby-ftpd\`, and leaves `C:\ProgramData\bilby-ftpd\` untouched so configs, users, keys, certificates, and uploaded files survive upgrades. Run `Start-Service BilbyFtpd` after an upgrade if you want to confirm it is running immediately.

## Building from Source on Windows

Building `bilby-ftpd` on Windows requires Rust 1.88 or newer, Visual Studio Build Tools (MSVC), CMake, and NASM (required to compile `aws-lc-rs` for `rustls`). Install NASM with Chocolatey or winget and ensure it is on `PATH`:

```powershell
choco install nasm -y
$env:Path = "C:\Program Files\NASM;$env:Path"
cargo build --release --locked -p bilby-ftpd
```

To run the test suite and build the `.msi` locally (requires .NET SDK and WiX v5):

```powershell
cargo test --workspace --locked
dotnet tool install --global wix --version 5.*
wix build -arch x64 -d Version="0.1.0" -d BinDir="target\release" -o bilby-ftpd-0.1.0-windows-x86_64.msi packaging\windows\bilby-ftpd.wxs
```

## Common Pitfalls

SmartScreen blocks unsigned `.msi` binaries: verify `SHA256SUMS` first, then select "More info" and "Run anyway" when running the GUI installer.

Clients cannot connect after starting `BilbyFtpd`: Windows Firewall blocks inbound ports `2222` (SFTP) and `2121` (FTPS) by default. Run `setup.ps1 firewall` (or pass `-OpenFirewall` to `init`). If you use FTPS passive mode, also allow the configured `passive_port_range` (default `50000` to `50100`/TCP) through your firewall and NAT.

There is no `SIGHUP` on Windows: sending reload signals is Unix-only. After editing `bilby-ftpd.toml` or `users.toml` manually, run `Restart-Service BilbyFtpd` (or `setup.ps1 restart`).

`BilbyFtpd` fails to start with permission denied: the service runs as `NT AUTHORITY\LOCAL SERVICE`. If you moved keys, certificates, or user `home_dir` folders outside `C:\ProgramData\bilby-ftpd`, grant `NT AUTHORITY\LOCAL SERVICE` Read+Execute (`RX`) on keys/certs and Modify (`M`) on writable data directories using `icacls`.

## See Also

- [[Home]]
- [[Getting Started|Getting-Started]]
- [[bilby-ftpd|bilby-ftpd]]
- [[Configuration and Users|Configuration-and-Users]]
- [[Security, Defender, and Systemd|Security-Defender-and-Systemd]]
- [[Troubleshooting and FAQ|Troubleshooting-and-FAQ]]
