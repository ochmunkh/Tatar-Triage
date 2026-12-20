<#
    TATAR Triage Toolkit - the finding shape behind summary.txt's
    "... and N more of the same shape" line (Windows edition).

    Findings of one rule that differ only in a name, a path or a number have
    one shape; summary.txt prints the first three and names the ids of the
    rest (Get-SummaryCollapse). It is PRESENTATION ONLY: the header counts,
    summary.json and findings.json keep every finding.

    The table is shared with the Linux edition through
    tests/fixtures/finding-shape-cases.tsv, so a row that passes here and
    fails in tests/test-finding-shape.sh means the two editions have drifted.

    The functions are lifted out of the collector by text; dot sourcing
    Tatar.ps1 would run a collection.

    Run from the repo root:
        powershell -NoProfile -File tests\Test-FindingShape.ps1

    Exit code: 0 = all cases passed, 1 = at least one failed.
#>
#Requires -Version 5.1
param([string]$Collector = (Join-Path $PSScriptRoot '..\Tatar.ps1'),
      [string]$Cases = (Join-Path $PSScriptRoot 'fixtures\finding-shape-cases.tsv'))

$ErrorActionPreference = 'Stop'
$pass = 0; $fail = 0
$src = [IO.File]::ReadAllText($Collector)
function Get-FunctionText([string]$Name) {
    $st = $src.IndexOf("function $Name")
    if ($st -lt 0) { return $null }
    $d = 0; $i = $src.IndexOf('{', $st)
    while ($i -lt $src.Length) { if ($src[$i] -eq '{') { $d++ } elseif ($src[$i] -eq '}') { $d--; if ($d -eq 0) { break } }; $i++ }
    $src.Substring($st, $i - $st + 1)
}
foreach ($fn in 'Get-FindingShape', 'Get-SummaryCollapse') {
    $t = Get-FunctionText $fn
    if (-not $t) { Write-Host "FAIL  $fn not found in the collector" -ForegroundColor Red; exit 1 }
    . ([scriptblock]::Create($t))
}

foreach ($line in [IO.File]::ReadAllLines($Cases)) {
    if (-not $line -or $line.StartsWith('#')) { continue }
    $col = $line -split "`t"
    if ($col.Count -lt 2) { continue }
    $got = Get-FindingShape $col[0]
    $short = if ($col[0].Length -gt 60) { $col[0].Substring(0, 60) } else { $col[0] }
    if ($got -ceq $col[1]) { $pass++; Write-Host ("  PASS  {0,-60} -> {1}" -f $short, $got) }
    else { $fail++; Write-Host ("  FAIL  {0,-60} -> [{1}] (expected [{2}])" -f $short, $got, $col[1]) -ForegroundColor Red }
}
if ((Get-FindingShape '') -eq '') { $pass++; Write-Host '  PASS  an empty message has an empty shape' }
else { $fail++; Write-Host '  FAIL  an empty message has a shape' -ForegroundColor Red }

# Get-SummaryCollapse: three printed, the rest named after the third, groups
# kept apart by severity and category, a group of three left alone.
function New-F($id, $sev, $cat, $msg) { [pscustomobject]@{ id = $id; severity = $sev; category = $cat; message = $msg } }
$list = @()
1..15 | ForEach-Object { $list += New-F ('TTR-F-{0:D3}' -f $_) 'Review' 'obfscan' ("Suspicious pattern 'eval(' in C:\p\f$_.js") }
$list += New-F 'TTR-F-100' 'High'   'obfscan' "Suspicious pattern 'eval(' in C:\p\x.js"
$list += New-F 'TTR-F-101' 'Review' 'process' "Suspicious pattern 'eval(' in C:\p\y.js"
1..3 | ForEach-Object { $list += New-F ('TTR-F-2{0:D2}' -f $_) 'Review' 'persistence' ("Scheduled task 't$_' starts a program from Users\Public") }
$c = Get-SummaryCollapse -Findings $list
$checks = @(
    @('the 4th to 15th of one shape are not printed', ($c.Skip.Count -eq 12 -and $c.Skip.Contains('TTR-F-004') -and $c.Skip.Contains('TTR-F-015'))),
    @('the first three are printed',                  (-not $c.Skip.Contains('TTR-F-001') -and -not $c.Skip.Contains('TTR-F-003'))),
    @('the line follows the third',                   ($c.After.ContainsKey('TTR-F-003') -and $c.After.Count -eq 1)),
    @('the line counts 12 and names ten ids',         ($c.After['TTR-F-003'] -match '\.\.\. and 12 more of the same shape: TTR-F-004, .*TTR-F-013 and 2 more \(every one is in findings\.json\)$')),
    @('another severity or category is its own group',(-not $c.Skip.Contains('TTR-F-100') -and -not $c.Skip.Contains('TTR-F-101'))),
    @('a group of exactly three is left alone',       (-not $c.Skip.Contains('TTR-F-203') -and -not $c.After.ContainsKey('TTR-F-203'))),
    @('an empty list collapses to nothing',           ((Get-SummaryCollapse -Findings @()).Skip.Count -eq 0))
)
foreach ($k in $checks) {
    if ($k[1]) { $pass++; Write-Host ("  PASS  collapse: {0}" -f $k[0]) }
    else { $fail++; Write-Host ("  FAIL  collapse: {0}" -f $k[0]) -ForegroundColor Red }
}

Write-Host ''
Write-Host ("finding shape: {0} passed, {1} failed" -f $pass, $fail)
if ($fail -gt 0) { exit 1 }; exit 0
