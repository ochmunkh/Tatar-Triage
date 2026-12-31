<#
    TATAR Triage Toolkit - destinations that mean something on their own
    (Get-DestinationLabel): mining pools, the Telegram bot API and file-drop
    sites, tunnel endpoints, Tor. The table and the function are lifted out of
    the collector by text and held to tests/fixtures/destination-cases.tsv,
    which tests/test-destination.sh shares.

    Run from the repo root:  powershell -NoProfile -File tests\Test-Destination.ps1
    Exit code: 0 = all cases passed, 1 = at least one failed.
#>
#Requires -Version 5.1
param([string]$Collector = (Join-Path $PSScriptRoot '..\Tatar.ps1'),
      [string]$Cases = (Join-Path $PSScriptRoot 'fixtures\destination-cases.tsv'))
$ErrorActionPreference = 'Stop'
$pass = 0; $fail = 0
$src = [IO.File]::ReadAllText($Collector)
$m = [regex]::Match($src, '(?s)\$script:DestRules = @\(.*?\r?\n\)')
. ([scriptblock]::Create($m.Value))
$st = $src.IndexOf('function Get-DestinationLabel')
$d = 0; $i = $src.IndexOf('{', $st)
while ($i -lt $src.Length) { if ($src[$i] -eq '{') { $d++ } elseif ($src[$i] -eq '}') { $d--; if ($d -eq 0) { break } }; $i++ }
. ([scriptblock]::Create($src.Substring($st, $i - $st + 1)))
foreach ($line in [IO.File]::ReadAllLines($Cases)) {
    if (-not $line -or $line.StartsWith('#')) { continue }
    $c = $line -split "`t"
    $r = Get-DestinationLabel $c[0]
    $got = if ($r) { $r.Kind } else { 'none' }
    if ($got -eq $c[1]) { $pass++; Write-Host ("  PASS  {0,-7} {1}" -f $c[1], $c[2]) }
    else { $fail++; Write-Host ("  FAIL  expected {0}, got {1}  --  {2} ({3})" -f $c[1], $got, $c[2], $c[0]) -ForegroundColor Red }
}
Write-Host ("destinations: {0} passed, {1} failed" -f $pass, $fail)
if ($fail -gt 0) { exit 1 }
exit 0
