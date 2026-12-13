<#
    TATAR Triage Toolkit - what a custom hosts line DOES (Windows, roadmap #29).

    'block' only stops a name resolving (0.0.0.0, any 127.x, ::1, ::), which is
    what an ad-blocking hosts file does; 'redirect' points the name at a machine
    that can answer (T1565.001). Both are reported - a blocking line also stops
    a machine reaching its own update server - they are only counted apart so
    the few that redirect are visible among fifty that do not.

    Shared with tests/test-hosts-kind.sh through
    tests/fixtures/hosts-kind-cases.tsv.

    Run from the repo root: powershell -NoProfile -File tests\Test-HostsKind.ps1
#>
#Requires -Version 5.1
param(
    [string]$Collector = (Join-Path $PSScriptRoot '..\Tatar.ps1'),
    [string]$Cases     = (Join-Path $PSScriptRoot 'fixtures\hosts-kind-cases.tsv')
)
$ErrorActionPreference = 'Stop'
$pass = 0; $fail = 0
$src = [IO.File]::ReadAllText($Collector)
$st = $src.IndexOf('function Get-HostsEntryKind')
if ($st -lt 0) { Write-Host 'FAIL  Get-HostsEntryKind not found' -ForegroundColor Red; exit 1 }
$d = 0; $i = $src.IndexOf('{', $st)
while ($i -lt $src.Length) { if ($src[$i] -eq '{') { $d++ } elseif ($src[$i] -eq '}') { $d--; if ($d -eq 0) { break } }; $i++ }
Invoke-Expression $src.Substring($st, $i - $st + 1)
Write-Host ("Lifted Get-HostsEntryKind from {0}" -f (Split-Path $Collector -Leaf)); Write-Host ''

foreach ($line in [IO.File]::ReadAllLines($Cases)) {
    if ($line.StartsWith('#')) { continue }
    $col = $line -split "`t"
    if ($col.Count -lt 2 -or -not $col[1]) { continue }
    $got = Get-HostsEntryKind $col[0]
    $short = if ($col[0].Length -gt 42) { $col[0].Substring(0, 42) } else { $col[0] }
    if ($got -eq $col[1]) { $pass++; Write-Host ("  PASS  {0,-42} -> {1}" -f $short, $got) -ForegroundColor Green }
    else { $fail++; Write-Host ("  FAIL  {0,-42} -> {1} (expected {2}) {3}" -f $short, $got, $col[1], $col[3]) -ForegroundColor Red }
}

if ((Get-HostsEntryKind '') -eq 'block') { $pass++; Write-Host '  PASS  an empty line is not a redirect' -ForegroundColor Green }
else { $fail++; Write-Host '  FAIL  an empty line was called a redirect' -ForegroundColor Red }

# The property that matters: only a routable address is ever a redirect.
$bad = @()
foreach ($a in @('0.0.0.0', '127.0.0.1', '127.255.255.255', '::1', '::')) {
    if ((Get-HostsEntryKind "$a name.example") -ne 'block') { $bad += $a }
}
if ($bad.Count -eq 0) { $pass++; Write-Host '  PASS  no unroutable address is ever a redirect' -ForegroundColor Green }
else { $fail++; Write-Host ("  FAIL  called a redirect: {0}" -f ($bad -join ', ')) -ForegroundColor Red }

Write-Host ''
Write-Host ("hosts entry kind: {0} passed, {1} failed" -f $pass, $fail)
if ($fail -gt 0) { exit 1 }; exit 0
