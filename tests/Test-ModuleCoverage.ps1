<#
    TATAR Triage Toolkit - module coverage (Windows edition, roadmap 1.17.4 #36).

    `status` says whether a module finished; `coverage` says whether what it
    collected is the whole picture, and if not, why not: Collected, Partial,
    AccessDenied, NotAvailable, Skipped, Error.

    The table is shared with the Linux edition through
    tests/fixtures/module-coverage-cases.tsv, so a row that passes here and
    fails in tests/test-module-coverage.sh means the two have drifted. The
    Windows side matches with -match and the Linux side with grep -qiE, which
    is exactly the drift the shared table is there to catch.

    Run from the repo root: powershell -NoProfile -File tests\Test-ModuleCoverage.ps1
    Exit code: 0 = all cases passed, 1 = at least one failed.
#>
#Requires -Version 5.1
param(
    [string]$Collector = (Join-Path $PSScriptRoot '..\Tatar.ps1'),
    [string]$Cases     = (Join-Path $PSScriptRoot 'fixtures\module-coverage-cases.tsv')
)
$ErrorActionPreference = 'Stop'
$pass = 0; $fail = 0
$src = [IO.File]::ReadAllText($Collector)
$st = $src.IndexOf('function Get-ModuleCoverage')
if ($st -lt 0) { Write-Host 'FAIL  Get-ModuleCoverage not found' -ForegroundColor Red; exit 1 }
$d = 0; $i = $src.IndexOf('{', $st)
while ($i -lt $src.Length) { if ($src[$i] -eq '{') { $d++ } elseif ($src[$i] -eq '}') { $d--; if ($d -eq 0) { break } }; $i++ }
Invoke-Expression $src.Substring($st, $i - $st + 1)
Write-Host ("Lifted Get-ModuleCoverage from {0}" -f (Split-Path $Collector -Leaf)); Write-Host ''

$declared = @('Collected', 'Partial', 'AccessDenied', 'NotAvailable', 'Skipped', 'Error')

foreach ($line in [IO.File]::ReadAllLines($Cases)) {
    if (-not $line -or $line.StartsWith('#')) { continue }
    $col = $line -split "`t"
    if ($col.Count -lt 3) { continue }
    $status = $col[0]
    # '-' means no limitation was recorded; \035 separates several of them.
    $lims = if ($col[1] -eq '-') { @() } else { $col[1] -split '\\035' }
    $want = $col[2]; $note = if ($col.Count -gt 3) { $col[3] } else { '' }
    $got = Get-ModuleCoverage -Status $status -Limitations $lims
    $short = if ($col[1].Length -gt 58) { $col[1].Substring(0, 58) } else { $col[1] }
    if ($got -eq $want) {
        $pass++; Write-Host ("  PASS  {0,-8} {1,-58} -> {2}" -f $status, $short, $got) -ForegroundColor Green
    } else {
        $fail++; Write-Host ("  FAIL  {0,-8} {1,-58} -> {2} (expected {3}) {4}" -f $status, $short, $got, $want, $note) -ForegroundColor Red
    }
}

Write-Host ''
# Only the six declared words may ever come out.
$bad = @()
foreach ($s in @('ok', 'warn', 'failed', 'skipped', 'bogus')) {
    foreach ($l in @(@(), @('unreadable without root'), @('auditd is not running'), @('a cap of 100'))) {
        $g = Get-ModuleCoverage -Status $s -Limitations $l
        if ($declared -notcontains $g) { $bad += "status='$s' -> '$g'" }
    }
}
if ($bad.Count -eq 0) { $pass++; Write-Host '  PASS  every answer is one of the six declared words' -ForegroundColor Green }
else { $fail++; Write-Host ("  FAIL  undeclared coverage: {0}" -f ($bad -join '; ')) -ForegroundColor Red }

# Null and whitespace-only limitations must not look like a limitation.
foreach ($case in @(@{ l = $null; n = 'a null limitation list' },
                    @{ l = @(''); n = 'an empty limitation string' },
                    @{ l = @($null, ''); n = 'nulls and empties mixed' })) {
    $g = Get-ModuleCoverage -Status 'ok' -Limitations $case.l
    if ($g -eq 'Collected') { $pass++; Write-Host ("  PASS  {0} is no limitation" -f $case.n) -ForegroundColor Green }
    else { $fail++; Write-Host ("  FAIL  {0} gave '{1}', expected Collected" -f $case.n, $g) -ForegroundColor Red }
}

Write-Host ''
Write-Host ("module coverage: {0} passed, {1} failed" -f $pass, $fail)
if ($fail -gt 0) { exit 1 }; exit 0
