<#
.SYNOPSIS
  Dev helper: sends one JSON-RPC request to \.\pipe\reopen and prints the response.
  With -Watch it subscribes to events and prints them until scanCompleted or -TimeoutSec.
.EXAMPLE
  .\scripts\dev-rpc.ps1 '{"id":1,"method":"getStatus"}'
  .\scripts\dev-rpc.ps1 -Watch -TimeoutSec 300
#>
param(
    [string]$Json = '{"id":1,"method":"getStatus"}',
    [switch]$Watch,
    [int]$TimeoutSec = 600
)
$ErrorActionPreference = 'Stop'
$pipe = New-Object System.IO.Pipes.NamedPipeClientStream('.', 'reopen', [System.IO.Pipes.PipeDirection]::InOut)
$pipe.Connect(3000)
$enc = New-Object System.Text.UTF8Encoding($false)
$w = New-Object System.IO.StreamWriter($pipe, $enc)
$w.AutoFlush = $true
$r = New-Object System.IO.StreamReader($pipe, $enc)
if ($Watch) { $Json = '{"id":99,"method":"subscribeEvents"}' }
$w.WriteLine($Json)
$first = $r.ReadLine()
if (-not $Watch) { $first; $pipe.Dispose(); return }
$deadline = (Get-Date).AddSeconds($TimeoutSec)
while ((Get-Date) -lt $deadline) {
    $task = $r.ReadLineAsync()
    while (-not $task.Wait(1000)) { if ((Get-Date) -ge $deadline) { break } }
    if (-not $task.IsCompleted) { break }
    $line = $task.Result
    if ($null -eq $line) { break }
    $evt = $line | ConvertFrom-Json
    switch ($evt.event) {
        'scanProgress' {
            $d = $evt.data
            "{0:HH:mm:ss} progress {1}% {2}/{3} current={4} working={5}" -f (Get-Date), $d.percent, $d.done, $d.total, $d.current_service_id, $d.found_working_count
        }
        'scanCompleted' { "{0:HH:mm:ss} COMPLETED {1}" -f (Get-Date), ($evt.data | ConvertTo-Json -Compress); break }
        'logLine' { "{0:HH:mm:ss} log[{1}] {2}" -f (Get-Date), $evt.data.level, $evt.data.message }
        'notification' { "{0:HH:mm:ss} notify {1} {2}" -f (Get-Date), $evt.data.code, $evt.data.service_id }
        'statusChanged' {
            $s = $evt.data
            "{0:HH:mm:ss} status bypass={1} vpn={2} scanning={3} err={4}/{5} country={6} isp={7}" -f (Get-Date), $s.bypass_on, $s.vpn_on, $s.scanning, $s.bypass_error, $s.vpn_error, $s.network.country_code, $s.network.isp
        }
    }
    if ($evt.event -eq 'scanCompleted') { break }
}
$pipe.Dispose()
