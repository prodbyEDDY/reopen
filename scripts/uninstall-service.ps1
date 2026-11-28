<#
.SYNOPSIS
  Cleanly uninstalls ReopenService, restores DNS snapshot (IPv4 + IPv6), removes WinDivert
  driver only if unused by other processes, clears autostart, and optionally removes ProgramData.
  Requires Administrator — run manually by the user.
#>
#Requires -RunAsAdministrator
param(
    [switch]$KeepSettings
)

$ErrorActionPreference = "Stop"

Write-Host "[1/4] Stopping and removing ReopenService..."
$svc = Get-Service -Name "ReopenService" -ErrorAction SilentlyContinue
if ($svc) {
    Stop-Service -Name "ReopenService" -Force -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 2
    sc.exe delete ReopenService | Out-Null
}

Write-Host "[2/4] Stopping any remaining Reopen child processes..."
Get-Process -Name "winws2", "sing-box" -ErrorAction SilentlyContinue | Where-Object {
    $_.Path -like "C:\Program Files\Reopen\*"
} | Stop-Process -Force -ErrorAction SilentlyContinue

# Unload WinDivert driver ONLY if no other winws/winws2/goodbyedpi process is active
$otherUsers = Get-Process -Name "winws", "winws2", "goodbyedpi" -ErrorAction SilentlyContinue
if (-not $otherUsers) {
    Write-Host "  Unloading WinDivert driver..."
    sc.exe stop WinDivert 2>$null | Out-Null
    sc.exe delete WinDivert 2>$null | Out-Null
} else {
    Write-Host "  Skipping WinDivert driver removal (another bypass tool is active)."
}

Write-Host "[3/4] Restoring DNS snapshot if present..."
$snapPath = "C:\ProgramData\Reopen\dns-snapshot.json"
if (Test-Path $snapPath) {
    $snap = Get-Content $snapPath -Raw | ConvertFrom-Json
    foreach ($adapter in $snap.adapters) {
        if ($adapter.ipv4_dhcp) {
            netsh interface ipv4 set dnsservers name="$($adapter.name)" source=dhcp | Out-Null
        } elseif ($adapter.ipv4_servers.Count -gt 0) {
            netsh interface ipv4 set dnsservers name="$($adapter.name)" static $adapter.ipv4_servers[0] primary validate=no | Out-Null
            for ($i = 1; $i -lt $adapter.ipv4_servers.Count; $i++) {
                netsh interface ipv4 add dnsservers name="$($adapter.name)" $adapter.ipv4_servers[$i] index=$($i + 1) validate=no | Out-Null
            }
        }
        if ($adapter.ipv6_dhcp) {
            netsh interface ipv6 set dnsservers name="$($adapter.name)" source=dhcp | Out-Null
        } elseif ($adapter.ipv6_servers.Count -gt 0) {
            netsh interface ipv6 set dnsservers name="$($adapter.name)" static $adapter.ipv6_servers[0] primary validate=no | Out-Null
            for ($i = 1; $i -lt $adapter.ipv6_servers.Count; $i++) {
                netsh interface ipv6 add dnsservers name="$($adapter.name)" $adapter.ipv6_servers[$i] index=$($i + 1) validate=no | Out-Null
            }
        }
    }
    ipconfig /flushdns | Out-Null
    Write-Host "  DNS restored from snapshot."
}

Write-Host "[4/4] Removing HKCU autostart entry..."
Remove-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run" -Name "Reopen" -ErrorAction SilentlyContinue

if (-not $KeepSettings) {
    Remove-Item -Recurse -Force "C:\ProgramData\Reopen" -ErrorAction SilentlyContinue
}

Write-Host "Reopen cleanup complete. Verify with: sc query WinDivert ; netsh interface ipv4 show dnsservers ; netsh interface ipv6 show dnsservers"
