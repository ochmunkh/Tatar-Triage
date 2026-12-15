<#
    TATAR Triage Toolkit - hosts sensitive-name unit tests (Windows only).

    Get-HostsSensitiveName returns the names on a hosts line that belong to a
    government, military, bank or e-signature service. The Linux twin
    hosts_sensitive is held to the same cases in tests/test-hosts-sensitive.sh.

    Run from the repo root: powershell -NoProfile -File tests\Test-HostsSensitive.ps1
    Exit code: 0 = all cases passed, 1 = at least one failed.
#>
#Requires -Version 5.1
param([string]$Collector = (Join-Path $PSScriptRoot '..\Tatar.ps1'))
$ErrorActionPreference = 'Stop'
$pass = 0; $fail = 0
$src = [IO.File]::ReadAllText($Collector)
foreach ($fn in @('Get-HostsSensitiveName')) {
    $st = $src.IndexOf("function $fn")
    if ($st -lt 0) { Write-Host "FAIL  $fn not found" -ForegroundColor Red; exit 1 }
    $d = 0; $i = $src.IndexOf('{', $st)
    while ($i -lt $src.Length) { if ($src[$i] -eq '{') { $d++ } elseif ($src[$i] -eq '}') { $d--; if ($d -eq 0) { break } }; $i++ }
    Invoke-Expression $src.Substring($st, $i - $st + 1)
}
Write-Host ("Lifted {0} from {1}" -f (@('Get-HostsSensitiveName') -join ', '), (Split-Path $Collector -Leaf)); Write-Host ''
function Check { param([string]$L, $Got, $Want)
    if ("$Got" -eq "$Want") { $script:pass++; Write-Host "  PASS  $L" -ForegroundColor Green }
    else { $script:fail++; Write-Host "  FAIL  $L  expected [$Want], got [$Got]" -ForegroundColor Red } }

foreach ($line in [IO.File]::ReadAllLines((Join-Path $PSScriptRoot 'fixtures\hosts-sensitive-cases.tsv'))) {
    if (-not $line -or $line.StartsWith('#')) { continue }
    $f = $line.Split("`t")
    Check $f[0] ((@(Get-HostsSensitiveName $f[0]) -join ' ')) $f[1]
}
Write-Host ''
Write-Host ("hosts sensitive names: {0} passed, {1} failed" -f $pass, $fail)
if ($fail -gt 0) { exit 1 }; exit 0
