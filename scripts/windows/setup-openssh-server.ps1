<#
.SYNOPSIS
  Prepares a Windows test target for SecAppliance live validation:
  installs/enables the OpenSSH Server capability, starts the service,
  opens the firewall, and prints the authorized_keys locations.
.DESCRIPTION
  Run from an elevated PowerShell prompt ON THE WINDOWS TEST TARGET.
  Idempotent. Does not create accounts or weaken security settings:
  key-based auth is configured via the per-user / Administrators
  authorized_keys files only. See docs/WINDOWS_VALIDATION.md.
#>
[CmdletBinding()]
param(
    [int]$Port = 22,
    [string]$AuthorizedKeyFile = ""   # optional path to a .pub file to install for the current admin
)

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Run this from an elevated PowerShell prompt."
}

# 1. Install OpenSSH Server capability (Windows Server 2019+ / Windows 10+).
$cap = Get-WindowsCapability -Online -Name 'OpenSSH.Server~~~~0.0.1.0' -ErrorAction SilentlyContinue
if ($cap -and $cap.State -ne 'Installed') {
    Add-WindowsCapability -Online -Name 'OpenSSH.Server~~~~0.0.1.0' | Out-Null
    Write-Host "OpenSSH Server capability installed."
} else {
    Write-Host "OpenSSH Server capability already present."
}

# 2. Configure sshd to listen on the requested port (default config uses 22).
$sshdConfig = "$env:SystemRoot\System32\OpenSSH\sshd_config"
if ((Get-Content $sshdConfig -ErrorAction SilentlyContinue) -notmatch "(?m)^\s*Port\s+$Port\b") {
    Add-Content $sshdConfig "`nPort $Port"
    Write-Host "Port $Port added to sshd_config."
}

# 3. Start/enable the service.
Set-Service -Name sshd -StartupType Automatic
Start-Service sshd
Write-Host "sshd status: $((Get-Service sshd).Status)"

# 4. Firewall rule for inbound SSH.
if (-not (Get-NetFirewallRule -DisplayName 'OpenSSH-Server-In-TCP' -ErrorAction SilentlyContinue)) {
    New-NetFirewallRule -DisplayName 'OpenSSH-Server-In-TCP' -Direction Inbound `
        -Protocol TCP -LocalPort $Port -Action Allow | Out-Null
    Write-Host "Firewall rule created for TCP $Port."
}

# 5. authorized_keys locations (informational; install keys manually):
#    - Standard user:  %USERPROFILE%\.ssh\authorized_keys
#    - Administrators: %ProgramData%\ssh\administrators_authorized_keys
#      (sshd requires this for members of Administrators; ACLs are tightened by sshd.)
$adminKeys = "$env:ProgramData\ssh\administrators_authorized_keys"
if ($AuthorizedKeyFile) {
    $pub = (Get-Content $AuthorizedKeyFile -Raw).Trim()
    Add-Content $adminKeys $pub
    Write-Host "Public key from $AuthorizedKeyFile appended to administrators_authorized_keys"
    Write-Host "Verify ACLs: icacls $adminKeys  (SYSTEM + Administrators only)"
}

Write-Host ""
Write-Host "Next steps (on the operator machine):"
Write-Host "  ssh-keyscan -p $Port <this-host> >> ~/.ssh/known_hosts   # verify fingerprint out-of-band first!"
Write-Host "  SECA_WIN_HOST=<this-host> SECA_WIN_USERNAME=<test-account> \\"
Write-Host "  SECA_WIN_KEY=~/.ssh/id_ed25519 SECA_WIN_KNOWN_HOSTS=~/.ssh/known_hosts \\"
Write-Host "    cargo test -p secappliance-windows --test live_windows -- --ignored --nocapture"
