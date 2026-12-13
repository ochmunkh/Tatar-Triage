<#
    TATAR Triage Toolkit - one timestamp format (Windows edition).

    Every time this tool writes is ISO 8601, UTC, second precision, through
    Get-IsoUtc. Findings used to render file times with '{0:yyyy-MM-dd HH:mm}'
    on a LOCAL DateTime: no zone marker, so a reader took the host's local
    time for UTC and was silently wrong by the time-zone difference, and the
    same run could not be sorted against the Linux edition's output.

    Run from the repo root: powershell -NoProfile -File tests\Test-TimeRule.ps1
    Exit code: 0 = all cases passed, 1 = at least one failed.
#>
#Requires -Version 5.1
param([string]$Collector = (Join-Path $PSScriptRoot '..\Tatar.ps1'))
$ErrorActionPreference = 'Stop'
$pass = 0; $fail = 0
function Check { param([string]$L, $Got, $Want)
    if ($Got -eq $Want) { $script:pass++; Write-Host "  PASS  $L" -ForegroundColor Green }
    else { $script:fail++; Write-Host "  FAIL  $L  expected [$Want], got [$Got]" -ForegroundColor Red } }

$src = [IO.File]::ReadAllText($Collector)
$st = $src.IndexOf('function Get-IsoUtc')
if ($st -lt 0) { Write-Host 'FAIL  Get-IsoUtc not found' -ForegroundColor Red; exit 1 }
$d = 0; $i = $src.IndexOf('{', $st)
while ($i -lt $src.Length) { if ($src[$i] -eq '{') { $d++ } elseif ($src[$i] -eq '}') { $d--; if ($d -eq 0) { break } }; $i++ }
Invoke-Expression $src.Substring($st, $i - $st + 1)
Write-Host ("Lifted Get-IsoUtc from {0}" -f (Split-Path $Collector -Leaf)); Write-Host ''

Write-Host 'Get-IsoUtc'
$utc = [datetime]::SpecifyKind([datetime]'2020-05-04T07:08:09', [DateTimeKind]::Utc)
Check 'a UTC time is rendered unchanged'   (Get-IsoUtc $utc) '2020-05-04T07:08:09Z'
Check 'the shape is ISO 8601 with a Z'     ((Get-IsoUtc $utc) -match '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$') $true
# A local time must be CONVERTED, not relabelled: the one failure mode that
# matters is a local clock reading printed with a Z after it.
$local = [datetime]::SpecifyKind([datetime]'2020-05-04T07:08:09', [DateTimeKind]::Local)
Check 'a local time is converted to UTC'   (Get-IsoUtc $local) ($local.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss'Z'"))
if ([TimeZoneInfo]::Local.GetUtcOffset($local) -ne [TimeSpan]::Zero) {
    Check 'and it is NOT the local clock with a Z stuck on' ((Get-IsoUtc $local) -eq '2020-05-04T07:08:09Z') $false
} else {
    Write-Host '  SKIP  this machine runs on UTC, so the conversion cannot be observed' -ForegroundColor Yellow
}
# A missing timestamp must not take a module down. Binding $null to a
# [datetime] parameter threw and killed the whole indicators module, losing
# every finding after it, over one projected object with no LastWriteTimeUtc.
Check 'a null time is "-" and does not throw'  (Get-IsoUtc $null) '-'
Check 'an empty string is "-" and does not throw' (Get-IsoUtc '') '-'
Check 'unparseable text is "-" and does not throw' (Get-IsoUtc 'not a date') '-'

Write-Host ''
Write-Host 'The collector writes no other timestamp shape'
# A finding or report line that renders a DateTime with a bare format string
# is the regression this guards. Comments are stripped first so the ones
# explaining the rule do not count as violations.
$code = ($src -split "`n" | ForEach-Object { $_ -replace '#.*$', '' }) -join "`n"
$bare = [regex]::Matches($code, '\{\d+:yyyy-MM-dd[^}]*\}')
if ($bare.Count -eq 0) { $pass++; Write-Host '  PASS  no bare {N:yyyy-MM-dd ...} format in the collector' -ForegroundColor Green }
else {
    $fail++
    Write-Host ("  FAIL  {0} bare timestamp format(s) left: {1}" -f $bare.Count, (($bare | ForEach-Object { $_.Value }) -join ', ')) -ForegroundColor Red
}
# Local-time properties must not reach a rendered timestamp.
$lw = [regex]::Matches($code, 'Get-IsoUtc\s+\$[A-Za-z_]+\.LastWriteTime\b(?!Utc)')
if ($lw.Count -eq 0) { $pass++; Write-Host '  PASS  Get-IsoUtc is never handed a local .LastWriteTime' -ForegroundColor Green }
else { $fail++; Write-Host ("  FAIL  {0} call(s) pass a local .LastWriteTime to Get-IsoUtc" -f $lw.Count) -ForegroundColor Red }

Write-Host ''
Write-Host ("time rule: {0} passed, {1} failed" -f $pass, $fail)
if ($fail -gt 0) { exit 1 }; exit 0
