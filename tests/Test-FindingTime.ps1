<#
    TATAR Triage Toolkit - finding time unit tests (Windows only).

    The TIMED FINDINGS section of summary.txt lists the active findings that
    name a time, oldest first. Get-FindingTime takes the first time marked Z
    or UTC in a finding's message and detail and gives it as yyyy-MM-ddTHH:mmZ;
    a bare date, or a time with no zone, gives ''. The Linux edition's
    timed_findings is held to the same cases in tests/test-timed-findings.sh.

    Run from the repo root: powershell -NoProfile -File tests\Test-FindingTime.ps1
    Exit code: 0 = all cases passed, 1 = at least one failed.
#>
#Requires -Version 5.1
param([string]$Collector = (Join-Path $PSScriptRoot '..\Tatar.ps1'))
$ErrorActionPreference = 'Stop'
$pass = 0; $fail = 0
$src = [IO.File]::ReadAllText($Collector)
$st = $src.IndexOf('function Get-FindingTime')
if ($st -lt 0) { Write-Host 'FAIL  Get-FindingTime not found' -ForegroundColor Red; exit 1 }
$d = 0; $i = $src.IndexOf('{', $st)
while ($i -lt $src.Length) { if ($src[$i] -eq '{') { $d++ } elseif ($src[$i] -eq '}') { $d--; if ($d -eq 0) { break } }; $i++ }
Invoke-Expression $src.Substring($st, $i - $st + 1)
Write-Host ("Lifted Get-FindingTime from {0}" -f (Split-Path $Collector -Leaf)); Write-Host ''
function Check { param([string]$L, $Got, $Want)
    if ($Got -eq $Want) { $script:pass++; Write-Host "  PASS  $L" -ForegroundColor Green }
    else { $script:fail++; Write-Host "  FAIL  $L  expected [$Want], got [$Got]" -ForegroundColor Red } }

Check 'an event time written with a space and UTC'   (Get-FindingTime 'Service installed: x (event 7045 at 2026-12-12 09:06 UTC)') '2026-12-12T09:06Z'
Check 'an ISO time with Z'                           (Get-FindingTime 'at 2026-11-08T12:55:28Z by WORKGROUP') '2026-11-08T12:55Z'
Check 'fractional seconds'                           (Get-FindingTime 'first 2026-12-10T08:00:00.123Z') '2026-12-10T08:00Z'
Check 'the first time in the text is taken'          (Get-FindingTime 'first 2026-12-10T08:00:00Z, last 2026-12-11T08:00:00Z') '2026-12-10T08:00Z'
Check 'a bare date is not a time'                    (Get-FindingTime 'a bare date 2026-12-01 is not a time') ''
Check 'a time with no zone is not taken'             (Get-FindingTime 'written 2026-11-28 21:57') ''
Check 'no time at all'                               (Get-FindingTime 'nothing here') ''
Check 'an empty value'                               (Get-FindingTime $null) ''

Write-Host ''
Write-Host ("Get-FindingTime: {0} passed, {1} failed" -f $pass, $fail)
if ($fail -gt 0) { exit 1 }; exit 0
