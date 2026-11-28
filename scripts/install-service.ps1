<#
.SYNOPSIS
  Installs and starts ReopenService (requires Administrator — run manually by the user).
  Records the installing user's SID so the named pipe \\.\pipe\reopen grants access only to
  SYSTEM, Administrators, and this user (Section 3.3).
#>
#Requires -RunAsAdministrator
param(
    [string]$InstallDir = "C:\Program Files\Reopen",
    [string]$ServiceBinary = "$PSScriptRoot\..\target\release\reopen-service.exe",
    [string]$ResourcesBin = "$PSScriptRoot\..\resources\bin"
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path $ServiceBinary)) {
    throw "Service binary not found at $ServiceBinary. Build first: cargo build --release -p reopen-service"
}

$CurrentUserSid = ([System.Security.Principal.WindowsIdentity]::GetCurrent()).User.Value
Write-Host "Installing ReopenService into $InstallDir (interactive SID: $CurrentUserSid)..."

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
New-Item -ItemType Directory -Force -Path "C:\ProgramData\Reopen\hostlists" | Out-Null
New-Item -ItemType Directory -Force -Path "C:\ProgramData\Reopen\logs" | Out-Null

# Lock down ProgramData\Reopen ACL to SYSTEM + Administrators
icacls "C:\ProgramData\Reopen" /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F" | Out-Null
[System.IO.File]::WriteAllText("C:\ProgramData\Reopen\owner.sid", $CurrentUserSid)

Copy-Item -Path $ServiceBinary -Destination (Join-Path $InstallDir "reopen-service.exe") -Force
if (Test-Path $ResourcesBin) {
    Copy-Item -Path (Join-Path $ResourcesBin "*") -Destination $InstallDir -Recurse -Force
}

$existing = Get-Service -Name "ReopenService" -ErrorAction SilentlyContinue
if ($existing) {
    Stop-Service -Name "ReopenService" -Force -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 1
    sc.exe delete ReopenService | Out-Null
    Start-Sleep -Seconds 1
}

$binArg = "`"$InstallDir\reopen-service.exe`""
sc.exe create ReopenService binPath= $binArg start= delayed-auto DisplayName= "Reopen Network Service" | Out-Null
sc.exe description ReopenService "Reopen local DPI bypass and VPN routing service" | Out-Null
sc.exe start ReopenService | Out-Null

Write-Host "ReopenService installed and started."
