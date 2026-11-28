<#
.SYNOPSIS
  End-to-end manual verification script for Vietnam (Steam).
  Run manually as Administrator AFTER fetching binaries (`resources/fetch.ps1`) and building
  `reopen-service`. Never run automatically by the assistant.
#>
#Requires -RunAsAdministrator
param(
    [string]$AdapterName = "Wi-Fi"
)

$ErrorActionPreference = "Stop"

Write-Host "=== Step 1: Verify Steam is currently blocked (or test baseline) ==="
try {
    $r = Invoke-WebRequest -Uri "https://store.steampowered.com/" -TimeoutSec 5 -UseBasicParsing
    Write-Host "Baseline store.steampowered.com HTTP $($r.StatusCode) (not blocked on this network right now)"
} catch {
    Write-Host "Baseline store.steampowered.com FAILED as expected in VN: $($_.Exception.Message)"
}

Write-Host "`n=== Step 2: Ensure ReopenService is installed & running ==="
Write-Host "If not installed yet, run: .\scripts\install-service.ps1"
Get-Service -Name "ReopenService" -ErrorAction SilentlyContinue | Format-Table Name, Status, StartType

Write-Host "`n=== Step 3: Launch Reopen UI, click Enable (Обход), then re-test store.steampowered.com ==="
Write-Host "After toggling OFF, confirm DNS and WinDivert are restored cleanly:"
Write-Host "  netsh interface ipv4 show dnsservers name=`"$AdapterName`""
Write-Host "  netsh interface ipv6 show dnsservers name=`"$AdapterName`""
Write-Host "  sc query WinDivert"
