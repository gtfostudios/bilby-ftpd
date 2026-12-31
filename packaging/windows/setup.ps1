<#
.SYNOPSIS
    Bootstraps and manages the bilby-ftpd native Windows Service.

.DESCRIPTION
    Initializes C:\ProgramData\bilby-ftpd directories, default TOML configuration,
    empty users.toml, generated admin API credentials, strict NTFS ACLs, service
    startup mode, and optional Windows Firewall rules.

.EXAMPLE
    .\setup.ps1 init -OpenFirewall
    .\setup.ps1 start
    .\setup.ps1 status
    .\setup.ps1 stop
    .\setup.ps1 restart
    .\setup.ps1 firewall
    .\setup.ps1 remove-firewall
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [ValidateSet("init", "start", "stop", "restart", "status", "firewall", "remove-firewall")]
    [string]$Action,

    [string]$ServiceName = "BilbyFtpd",
    [string]$DataRoot = "C:\ProgramData\bilby-ftpd",
    [int]$SftpPort = 2222,
    [int]$FtpsPort = 2121,
    [string]$AdminUser = "admin",
    [string]$AdminPassword = "",
    [string]$TokenSecret = "",
    [switch]$OpenFirewall
)

$ErrorActionPreference = "Stop"

function Assert-Admin {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw "This action requires an elevated (Administrator) PowerShell session."
    }
}

function New-RandomHex {
    param([int]$ByteCount)
    $bytes = [byte[]]::new($ByteCount)
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $rng.GetBytes($bytes)
    } finally {
        $rng.Dispose()
    }
    return ([System.BitConverter]::ToString($bytes) -replace "-", "").ToLowerInvariant()
}

function Add-BilbyFirewallRules {
    param([int]$Sftp, [int]$Ftps)
    $sftpName = "bilby-ftpd SFTP ($Sftp/TCP)"
    $ftpsName = "bilby-ftpd FTPS ($Ftps/TCP)"

    if (-not (Get-NetFirewallRule -DisplayName $sftpName -ErrorAction SilentlyContinue)) {
        New-NetFirewallRule -DisplayName $sftpName -Direction Inbound -Protocol TCP -LocalPort $Sftp -Action Allow | Out-Null
    }
    if (-not (Get-NetFirewallRule -DisplayName $ftpsName -ErrorAction SilentlyContinue)) {
        New-NetFirewallRule -DisplayName $ftpsName -Direction Inbound -Protocol TCP -LocalPort $Ftps -Action Allow | Out-Null
    }
    Write-Host "Firewall rules ensured: '$sftpName', '$ftpsName'."
}

function Remove-BilbyFirewallRules {
    $rules = Get-NetFirewallRule -DisplayName "bilby-ftpd *" -ErrorAction SilentlyContinue
    if ($rules) {
        $rules | Remove-NetFirewallRule
        Write-Host "Removed bilby-ftpd firewall rules."
    } else {
        Write-Host "No bilby-ftpd firewall rules found."
    }
}

switch ($Action) {
    "init" {
        Assert-Admin

        # 1. Create ProgramData directory layout.
        $configDir = Join-Path $DataRoot "config"
        $keysDir = Join-Path $DataRoot "keys"
        $certsDir = Join-Path $DataRoot "certs"
        $dataDir = Join-Path $DataRoot "data"
        foreach ($dir in @($DataRoot, $configDir, $keysDir, $certsDir, $dataDir)) {
            New-Item -ItemType Directory -Force -Path $dir | Out-Null
        }

        # 2. Seed configuration template and empty users.toml if absent.
        $configFile = Join-Path $configDir "bilby-ftpd.toml"
        if (-not (Test-Path $configFile)) {
            $scriptParent = Split-Path -Parent $PSScriptRoot
            $templateCandidates = @(
                (Join-Path $scriptParent "config\bilby-ftpd.toml.example"),
                (Join-Path $PSScriptRoot "bilby-ftpd.toml.example")
            )
            $template = $templateCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1
            if (-not $template) {
                throw "Could not locate bilby-ftpd.toml.example next to setup.ps1."
            }
            Copy-Item -Path $template -Destination $configFile
            Write-Host "Created $configFile from template."
        } else {
            Write-Host "Keeping existing $configFile."
        }

        $utf8NoBom = [System.Text.UTF8Encoding]::new($false)

        $usersFile = Join-Path $configDir "users.toml"
        if (-not (Test-Path $usersFile)) {
            [System.IO.File]::WriteAllText($usersFile, "users = []`n", $utf8NoBom)
            Write-Host "Created empty $usersFile."
        } else {
            Write-Host "Keeping existing $usersFile."
        }

        # 3. Generate random admin API credentials if absent.
        $adminEnv = Join-Path $configDir "admin.env"
        if (-not (Test-Path $adminEnv)) {
            $pw = if ($AdminPassword) { $AdminPassword } else { New-RandomHex -ByteCount 24 }
            $secret = if ($TokenSecret) { $TokenSecret } else { New-RandomHex -ByteCount 32 }
            $envContent = @(
                "BILBY_ADMIN_USER=$AdminUser"
                "BILBY_ADMIN_PASS=$pw"
                "BILBY_TOKEN_SECRET=$secret"
            ) -join "`n"
            [System.IO.File]::WriteAllText($adminEnv, "$envContent`n", $utf8NoBom)
            Write-Host "Generated admin credentials in $adminEnv."
        } else {
            Write-Host "Keeping existing $adminEnv."
        }

        # 4. Lock down NTFS ACLs for LocalService least privilege.
        icacls $configDir /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F" "NT AUTHORITY\LOCAL SERVICE:(OI)(CI)M" /Q | Out-Null
        icacls $keysDir /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F" "NT AUTHORITY\LOCAL SERVICE:(OI)(CI)RX" /Q | Out-Null
        icacls $certsDir /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F" "NT AUTHORITY\LOCAL SERVICE:(OI)(CI)RX" /Q | Out-Null
        icacls $dataDir /grant "NT AUTHORITY\LOCAL SERVICE:(OI)(CI)M" /Q | Out-Null
        Write-Host "Applied NTFS ACLs on $DataRoot."

        # 5. Switch service startup mode to Automatic when installed via MSI.
        $svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
        if ($svc) {
            Set-Service -Name $ServiceName -StartupType Automatic
            Write-Host "Set service '$ServiceName' StartupType to Automatic."
        } else {
            Write-Warning "Service '$ServiceName' is not registered yet (install the MSI first)."
        }

        # 6. Optionally open Windows Firewall ports.
        if ($OpenFirewall) {
            Add-BilbyFirewallRules -Sftp $SftpPort -Ftps $FtpsPort
        }

        Write-Host ""
        Write-Host "Initialization complete."
        Write-Host "  Config: $configFile"
        Write-Host "  Users:  $usersFile"
        Write-Host "  Admin:  $adminEnv"
        Write-Host "Next steps:"
        Write-Host "  1. Review $configFile and place TLS cert/key in $certsDir / $keysDir if using FTPS."
        Write-Host "  2. Start the service: Start-Service $ServiceName"
    }

    "start" {
        Assert-Admin
        Start-Service -Name $ServiceName
        Get-Service -Name $ServiceName | Select-Object Name, Status, StartType
    }

    "stop" {
        Assert-Admin
        Stop-Service -Name $ServiceName
        Get-Service -Name $ServiceName | Select-Object Name, Status, StartType
    }

    "restart" {
        Assert-Admin
        Restart-Service -Name $ServiceName
        Get-Service -Name $ServiceName | Select-Object Name, Status, StartType
    }

    "status" {
        $svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
        if (-not $svc) {
            Write-Host "Service '$ServiceName' is not installed."
            exit 1
        }
        $svc | Select-Object Name, Status, StartType
        Get-Process -Name "bilby-ftpd" -ErrorAction SilentlyContinue | Select-Object Id, ProcessName, WorkingSet64, Threads
    }

    "firewall" {
        Assert-Admin
        Add-BilbyFirewallRules -Sftp $SftpPort -Ftps $FtpsPort
    }

    "remove-firewall" {
        Assert-Admin
        Remove-BilbyFirewallRules
    }
}
