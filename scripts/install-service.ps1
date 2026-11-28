<#
.SYNOPSIS
  Dev install of ReopenService without the NSIS installer (run as Administrator, manually).
  Copies the release service binary + runtime files (resources\bin) into Program Files\Reopen
  and lets the service register itself (`reopen-service.exe --install`).
.NOTES
  Build first:  cargo build --release -p reopen-service ;  .\resources\fetch.ps1
#>
#Requires -RunAsAdministrator
param(
    [string]$InstallDir = "$env:ProgramFiles\Reopen"
)
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$ServiceBinary = Join-Path $Root "target\release\reopen-service.exe"
$ResourcesBin = Join-Path $Root "resources\bin"
if (-not (Test-Path $ServiceBinary)) { throw "Build first: cargo build --release -p reopen-service" }
if (-not (Test-Path (Join-Path $ResourcesBin "winws2\winws2.exe"))) { throw "Fetch runtime files first: .\resources\fetch.ps1" }

$existing = Join-Path $InstallDir "reopen-service.exe"
if (Test-Path $existing) { & $existing --stop | Out-Null }

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
Copy-Item -Path $ServiceBinary -Destination $existing -Force
Copy-Item -Path (Join-Path $ResourcesBin "*") -Destination $InstallDir -Recurse -Force

# Owner SID = the user who launched the elevated shell (same account in the usual UAC case).
& $existing --install
if ($LASTEXITCODE -ne 0) { throw "reopen-service --install failed ($LASTEXITCODE)" }
Write-Host "ReopenService installed and running from $InstallDir"
