<#
.SYNOPSIS
  Removes a dev install of ReopenService (run as Administrator, manually).
  `reopen-service.exe --uninstall` stops the service (it restores DNS and kills its children),
  deletes it, unloads WinDivert if no other bypass tool uses it and removes %ProgramData%\Reopen.
#>
#Requires -RunAsAdministrator
param(
    [string]$InstallDir = "$env:ProgramFiles\Reopen"
)
$ErrorActionPreference = "Stop"
$exe = Join-Path $InstallDir "reopen-service.exe"
if (Test-Path $exe) {
    & $exe --uninstall
    if ($LASTEXITCODE -ne 0) { Write-Warning "reopen-service --uninstall returned $LASTEXITCODE" }
} else {
    Write-Warning "$exe not found; nothing to uninstall"
}
Remove-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run" -Name "Reopen" -ErrorAction SilentlyContinue
Remove-Item -Recurse -Force $InstallDir -ErrorAction SilentlyContinue
Write-Host "Reopen service removed. Check: sc query ReopenService ; netsh interface ipv4 show dnsservers"
