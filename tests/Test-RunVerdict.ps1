<#
    TATAR Triage Toolkit - Get-RunVerdict, the summary's Verdict line (Windows
    edition). The cases are shared with tests/test-run-verdict.sh through
    tests/fixtures/run-verdict-cases.tsv, so the two editions cannot drift
    apart in wording. The function is lifted out of the collector by text.

    Run from the repo root:  powershell -NoProfile -File tests\Test-RunVerdict.ps1
    Exit code: 0 = all cases passed, 1 = at least one failed.
#>
#Requires -Version 5.1
param([string]$Collector = (Join-Path $PSScriptRoot '..\Tatar.ps1'),
      [string]$Cases = (Join-Path $PSScriptRoot 'fixtures\run-verdict-cases.tsv'))
$ErrorActionPreference = 'Stop'
$pass = 0; $fail = 0
$src = [IO.File]::ReadAllText($Collector)
$st = $src.IndexOf('function Get-RunVerdict')
if ($st -lt 0) { Write-Host 'FAIL  Get-RunVerdict not found' -ForegroundColor Red; exit 1 }
$d = 0; $i = $src.IndexOf('{', $st)
while ($i -lt $src.Length) { if ($src[$i] -eq '{') { $d++ } elseif ($src[$i] -eq '}') { $d--; if ($d -eq 0) { break } }; $i++ }
. ([scriptblock]::Create($src.Substring($st, $i - $st + 1)))
foreach ($line in [IO.File]::ReadAllLines($Cases)) {
    if (-not $line -or $line.StartsWith('#')) { continue }
    $c = $line -split "`t"
    $want = $c[4].Replace('{ALL}', '-All')
    $got = Get-RunVerdict -ActiveHigh ([int]$c[0]) -Quick ($c[1] -eq '1') -Ran ([int]$c[2]) -Total ([int]$c[3])
    if ($got -ceq $want) { $pass++; Write-Host ("  PASS  high={0} quick={1}" -f $c[0], $c[1]) }
    else { $fail++; Write-Host ("  FAIL  high={0} quick={1}  got [{2}]" -f $c[0], $c[1], $got) -ForegroundColor Red }
}
Write-Host ("run verdict: {0} passed, {1} failed" -f $pass, $fail)
if ($fail -gt 0) { exit 1 }
exit 0
