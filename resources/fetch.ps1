<#
.SYNOPSIS
  Fetches pinned third-party runtime binaries (zapret2/winws2 + sing-box v1.14.6 + .srs rule-sets)
  into resources/bin/ and verifies every file against resources/checksums.json (SHA-256).
  Does NOT modify Windows system settings, services, Defender, or network config.
#>
param(
    [string]$LocalZapretDir = "C:\zapret\zapret-winws",
    [switch]$SkipSingBox,
    [switch]$SkipRuleSets
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$ChecksumsPath = Join-Path $PSScriptRoot "checksums.json"
$OutRoot = Join-Path $PSScriptRoot "bin"
$Manifest = Get-Content $ChecksumsPath -Raw | ConvertFrom-Json

function Assert-Sha256([string]$Path, [string]$Expected) {
    $actual = (Get-FileHash -Algorithm SHA256 -Path $Path).Hash.ToLowerInvariant()
    if ($actual -ne $Expected.ToLowerInvariant()) {
        throw "SHA-256 mismatch for $Path!`n  Expected: $Expected`n  Actual:   $actual"
    }
}

Write-Host "[1/3] Preparing winws2 runtime files..."
$filesObj = $Manifest.zapret.files
foreach ($prop in $filesObj.PSObject.Properties) {
    $rel = $prop.Name
    $expectedHash = $prop.Value.sha256
    $dest = Join-Path $OutRoot ($rel -replace '/', '\')
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $dest) | Out-Null

    $subRel = $rel.Substring("winws2/".Length) -replace '/', '\'
    $localSrc = Join-Path $LocalZapretDir $subRel
    if (Test-Path $localSrc) {
        Copy-Item -Path $localSrc -Destination $dest -Force
    } else {
        $rawUrl = "https://raw.githubusercontent.com/bol-van/zapret-win-bundle/$($Manifest.zapret.commit)/zapret-winws/$($rel.Substring('winws2/'.Length))"
        Write-Host "  Downloading $rel from GitHub..."
        Invoke-WebRequest -Uri $rawUrl -OutFile $dest -UseBasicParsing
    }
    Assert-Sha256 -Path $dest -Expected $expectedHash
    Write-Host "  OK: $rel"
}

# Create static 1-line Lua preset file so reopen-service NEVER passes inline --lua-init strings
$tlsRndPath = Join-Path $OutRoot "winws2\lua\reopen-tls-rnd.lua"
[System.IO.File]::WriteAllText($tlsRndPath, "fake_rnd_tls = tls_mod(fake_default_tls,'rnd,rndsni')`n")
Write-Host "  OK: winws2/lua/reopen-tls-rnd.lua (static preset)"

if (-not $SkipSingBox) {
    Write-Host "[2/3] Fetching sing-box v$($Manifest.sing_box.version)..."
    $sbDir = Join-Path $OutRoot "sing-box"
    New-Item -ItemType Directory -Force -Path $sbDir | Out-Null
    $zipPath = Join-Path $env:TEMP "sing-box-$($Manifest.sing_box.version)-windows-amd64.zip"
    Invoke-WebRequest -Uri $Manifest.sing_box.archive_url -OutFile $zipPath -UseBasicParsing
    Assert-Sha256 -Path $zipPath -Expected $Manifest.sing_box.archive_sha256
    $extractDir = Join-Path $env:TEMP "sing-box-extract-$($Manifest.sing_box.version)"
    if (Test-Path $extractDir) { Remove-Item -Recurse -Force $extractDir }
    Expand-Archive -Path $zipPath -DestinationPath $extractDir -Force
    $exe = Get-ChildItem -Path $extractDir -Filter "sing-box.exe" -Recurse | Select-Object -First 1
    if (-not $exe) { throw "sing-box.exe not found in archive" }
    Copy-Item -Path $exe.FullName -Destination (Join-Path $sbDir "sing-box.exe") -Force
    $binHash = (Get-FileHash -Algorithm SHA256 -Path (Join-Path $sbDir "sing-box.exe")).Hash.ToLowerInvariant()
    Write-Host "  OK: sing-box/sing-box.exe (SHA256: $binHash)"
    Remove-Item -Recurse -Force $extractDir -ErrorAction SilentlyContinue
}

if (-not $SkipRuleSets) {
    Write-Host "[3/3] Fetching offline .srs rule-sets..."
    foreach ($rs in $Manifest.rule_sets) {
        $dest = Join-Path $OutRoot ($rs.rel_path -replace '/', '\')
        New-Item -ItemType Directory -Force -Path (Split-Path -Parent $dest) | Out-Null
        Invoke-WebRequest -Uri $rs.url -OutFile $dest -UseBasicParsing
        # Upstream rule-set branches are rebuilt daily, so no SHA-256 can be pinned; at least make
        # sure we got a binary sing-box rule-set (magic "SRS") and not an HTML/error page.
        $magic = [byte[]]::new(3)
        $fs = [System.IO.File]::OpenRead($dest)
        try { [void]$fs.Read($magic, 0, 3) } finally { $fs.Dispose() }
        if ([System.Text.Encoding]::ASCII.GetString($magic) -ne "SRS") {
            throw "$($rs.rel_path) is not a binary sing-box rule-set (bad magic)"
        }
        $rsHash = (Get-FileHash -Algorithm SHA256 -Path $dest).Hash.ToLowerInvariant()
        Write-Host "  OK: $($rs.rel_path) (SHA256: $rsHash)"
    }
}

Write-Host "`nAll runtime resources fetched and verified in $OutRoot"
