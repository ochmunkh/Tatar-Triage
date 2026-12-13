<#
    TATAR Triage Toolkit - the "usually normal" reading group (Windows edition).

    Findings that a machine nobody has touched shows anyway (docs/EXPECTED.md)
    are listed apart from the ones worth a look. It is a reading order, NOT a
    severity and NOT a suppression: the finding keeps its severity and stays in
    findings.json either way.

    The table is shared with the Linux edition through
    tests/fixtures/usually-normal-cases.tsv, so a row that passes here and
    fails in tests/test-usually-normal.sh means the two editions have drifted.
    The Linux side matches with a case-SENSITIVE shell `case` and this side
    with -match, which is exactly the drift the shared table is there to catch.

    Run from the repo root: powershell -NoProfile -File tests\Test-UsuallyNormal.ps1
    Exit code: 0 = all cases passed, 1 = at least one failed.
#>
#Requires -Version 5.1
param(
    [string]$Collector = (Join-Path $PSScriptRoot '..\Tatar.ps1'),
    [string]$Cases     = (Join-Path $PSScriptRoot 'fixtures\usually-normal-cases.tsv')
)
$ErrorActionPreference = 'Stop'
$pass = 0; $fail = 0
$src = [IO.File]::ReadAllText($Collector)
$st = $src.IndexOf('function Test-UsuallyNormal')
if ($st -lt 0) { Write-Host 'FAIL  Test-UsuallyNormal not found' -ForegroundColor Red; exit 1 }
$d = 0; $i = $src.IndexOf('{', $st)
while ($i -lt $src.Length) { if ($src[$i] -eq '{') { $d++ } elseif ($src[$i] -eq '}') { $d--; if ($d -eq 0) { break } }; $i++ }
Invoke-Expression $src.Substring($st, $i - $st + 1)
Write-Host ("Lifted Test-UsuallyNormal from {0}" -f (Split-Path $Collector -Leaf)); Write-Host ''

foreach ($line in [IO.File]::ReadAllLines($Cases)) {
    if (-not $line -or $line.StartsWith('#')) { continue }
    $col = $line -split "`t"
    if ($col.Count -lt 3) { continue }
    $sev = $col[0]; $msg = $col[1]; $want = ($col[2] -eq 'true'); $note = if ($col.Count -gt 3) { $col[3] } else { '' }
    $got = [bool](Test-UsuallyNormal -Severity $sev -Message $msg)
    $short = if ($msg.Length -gt 68) { $msg.Substring(0, 68) } else { $msg }
    if ($got -eq $want) {
        $pass++; Write-Host ("  PASS  {0,-6} {1,-68} -> {2}" -f $sev, $short, $got) -ForegroundColor Green
    } else {
        $fail++; Write-Host ("  FAIL  {0,-6} {1,-68} -> {2} (expected {3}) {4}" -f $sev, $short, $got, $want, $note) -ForegroundColor Red
    }
}

# The invariant that matters most: nothing High is ever filed as normal.
foreach ($m in @("sudoers grants NOPASSWD in x", "3 kernel modules are out-of-tree or unsigned",
                 "Suspicious pattern 'x' in y", "root has authorized_keys")) {
    if (-not (Test-UsuallyNormal -Severity 'High' -Message $m)) {
        $pass++; Write-Host ("  PASS  High is never usually normal: {0}" -f $m) -ForegroundColor Green
    } else {
        $fail++; Write-Host ("  FAIL  High was filed as usually normal: {0}" -f $m) -ForegroundColor Red
    }
}
# An empty message, and an unknown severity, are never usually normal.
foreach ($case in @(@{ s = 'Review'; m = '' }, @{ s = ''; m = 'sudoers grants NOPASSWD in x' },
                    @{ s = 'Critical'; m = 'sudoers grants NOPASSWD in x' })) {
    if (-not (Test-UsuallyNormal -Severity $case.s -Message $case.m)) {
        $pass++; Write-Host ("  PASS  severity '{0}' + message '{1}' is not usually normal" -f $case.s, $case.m) -ForegroundColor Green
    } else {
        $fail++; Write-Host ("  FAIL  severity '{0}' + message '{1}' was filed as usually normal" -f $case.s, $case.m) -ForegroundColor Red
    }
}

Write-Host ''
Write-Host ("usually normal: {0} passed, {1} failed" -f $pass, $fail)
if ($fail -gt 0) { exit 1 }; exit 0
