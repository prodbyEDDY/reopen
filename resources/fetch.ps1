<#
.SYNOPSIS
  Fetches pinned third-party runtime binaries (zapret2/winws2 + sing-box + .srs rule-sets)
  into resources/bin/ and verifies every file against resources/checksums.json (SHA-256).
  Does NOT modify Windows system settings, services, Defender, or network config.
#>
param(
    [switch]$SkipSingBox,
    [switch]$SkipRuleSets
)

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"   # the progress bar makes downloads many times slower
$RepoRoot = Split-Path -Parent $PSScriptRoot
$OutRoot = Join-Path $PSScriptRoot "bin"
$Manifest = Get-Content (Join-Path $PSScriptRoot "checksums.json") -Raw | ConvertFrom-Json
$Work = Join-Path ([System.IO.Path]::GetTempPath()) ("reopen-fetch-" + [guid]::NewGuid().ToString("N"))

function Assert-Sha256([string]$Path, [string]$Expected) {
    $actual = (Get-FileHash -Algorithm SHA256 -Path $Path).Hash.ToLowerInvariant()
    if ($actual -ne $Expected.ToLowerInvariant()) {
        throw "SHA-256 mismatch for $Path!`n  Expected: $Expected`n  Actual:   $actual"
    }
}

# Downloads a release archive, checks its hash and returns the folder with its contents.
function Get-VerifiedArchive([string]$Name, [string]$Url, [string]$Sha256) {
    $zip = Join-Path $Work "$Name.zip"
    Invoke-WebRequest -Uri $Url -OutFile $zip -UseBasicParsing
    Assert-Sha256 -Path $zip -Expected $Sha256
    $dir = Join-Path $Work $Name
    Expand-Archive -Path $zip -DestinationPath $dir -Force
    return $dir
}

New-Item -ItemType Directory -Force -Path $Work | Out-Null
try {
    $zapret = $Manifest.zapret
    Write-Host "[1/3] Fetching zapret2 $($zapret.winws2_version) (winws2)..."
    $archive = Join-Path (Get-VerifiedArchive "zapret2" $zapret.archive_url $zapret.archive_sha256) $zapret.archive_root
    foreach ($prop in $zapret.files.PSObject.Properties) {
        $file = $prop.Value
        $src = if ($file.archive_path) { Join-Path $archive $file.archive_path } else { Join-Path $RepoRoot $file.repo_path }
        $dest = Join-Path $OutRoot $prop.Name
        New-Item -ItemType Directory -Force -Path (Split-Path -Parent $dest) | Out-Null
        Copy-Item -Path $src -Destination $dest -Force
        Assert-Sha256 -Path $dest -Expected $file.sha256
        Write-Host "  OK: $($prop.Name)"
    }

    # Create static 1-line Lua preset file so reopen-service NEVER passes inline --lua-init strings
    $tlsRndPath = Join-Path $OutRoot "winws2/lua/reopen-tls-rnd.lua"
    [System.IO.File]::WriteAllText($tlsRndPath, "fake_rnd_tls = tls_mod(fake_default_tls,'rnd,rndsni')`n")
    Write-Host "  OK: winws2/lua/reopen-tls-rnd.lua (static preset)"

    if (-not $SkipSingBox) {
        $box = $Manifest.sing_box
        Write-Host "[2/3] Fetching sing-box v$($box.version)..."
        $extracted = Get-VerifiedArchive "sing-box" $box.archive_url $box.archive_sha256
        $exe = Get-ChildItem -Path $extracted -Filter "sing-box.exe" -Recurse | Select-Object -First 1
        if (-not $exe) { throw "sing-box.exe not found in archive" }
        $dest = Join-Path $OutRoot $box.binary_rel_path
        New-Item -ItemType Directory -Force -Path (Split-Path -Parent $dest) | Out-Null
        Copy-Item -Path $exe.FullName -Destination $dest -Force
        Assert-Sha256 -Path $dest -Expected $box.binary_sha256
        Write-Host "  OK: $($box.binary_rel_path)"
    }

    if (-not $SkipRuleSets) {
        Write-Host "[3/3] Fetching offline .srs rule-sets..."
        foreach ($rs in $Manifest.rule_sets) {
            $dest = Join-Path $OutRoot $rs.rel_path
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
} finally {
    Remove-Item -Recurse -Force $Work -ErrorAction SilentlyContinue
}

Write-Host "`nAll runtime resources fetched and verified in $OutRoot"
