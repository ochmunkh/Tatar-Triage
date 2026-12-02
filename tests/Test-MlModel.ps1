<#
    TATAR Triage Toolkit - ML model file unit tests (Windows edition).

    The indicators module reads ML model files as bytes and never loads them:
    Get-MlModelKind says what a file is from its first bytes and its name, and
    Get-MlModelHit finds a pickle that calls a command-running function, or a
    chat template that reaches Python internals or carries command text. The
    case table is shared with tests/test-ml-model.sh and writes bytes as
    escapes, so no real pickle or model file is stored in the repository.

    The rules and functions are lifted out of the collector by text: dot
    sourcing Tatar.ps1 would run a collection.

    Run from the repo root: powershell -NoProfile -File tests\Test-MlModel.ps1
    Exit code: 0 = all cases passed, 1 = at least one failed.
#>
#Requires -Version 5.1
param(
    [string]$Collector = (Join-Path $PSScriptRoot '..\Tatar.ps1'),
    [string]$Cases     = (Join-Path $PSScriptRoot 'fixtures\ml-model-cases.tsv')
)
$ErrorActionPreference = 'Stop'
$pass = 0; $fail = 0
$src = [IO.File]::ReadAllText($Collector)
function Get-Block { param([string]$Start, [char]$Open, [char]$Close)
    $st = $src.IndexOf($Start)
    if ($st -lt 0) { Write-Host "FAIL  '$Start' not found" -ForegroundColor Red; exit 1 }
    $d = 0; $i = $src.IndexOf($Open, $st)
    while ($i -lt $src.Length) { if ($src[$i] -eq $Open) { $d++ } elseif ($src[$i] -eq $Close) { $d--; if ($d -eq 0) { break } }; $i++ }
    $src.Substring($st, $i - $st + 1) }
$rules = @([regex]::Matches($src, "(?m)^\`$script:Ml(PickleMods|PickleFuncs|TemplateHigh|TemplateReview)\s*=.*$") | ForEach-Object { $_.Value })
if ($rules.Count -ne 4) { Write-Host 'FAIL  the four $script:Ml rule lines were not found' -ForegroundColor Red; exit 1 }
foreach ($r in $rules) { Invoke-Expression $r }
foreach ($fn in 'function Get-MlModelKind', 'function Get-MlModelHit') { Invoke-Expression (Get-Block $fn '{' '}') }
Write-Host ("Lifted the ML rules, Get-MlModelKind and Get-MlModelHit from {0}" -f (Split-Path $Collector -Leaf))
Write-Host ''
function Check { param([string]$L, [bool]$Ok, [string]$D = '')
    if ($Ok) { $script:pass++; Write-Host "  PASS  $L" -ForegroundColor Green }
    else { $script:fail++; Write-Host "  FAIL  $L  $D" -ForegroundColor Red } }
$latin = [Text.Encoding]::GetEncoding(28591)
function ConvertFrom-Escaped { param([string]$S)
    $t = [regex]::Replace($S, '\\x([0-9a-fA-F]{2})|\\n|\\\\', {
        param($m)
        if ($m.Value -eq '\n') { return "`n" }
        if ($m.Value -eq '\\') { return '\' }
        return [string][char][Convert]::ToInt32($m.Groups[1].Value, 16) })
    $t }

foreach ($line in [IO.File]::ReadAllLines($Cases)) {
    if ($line -match '^\s*#' -or $line.Trim() -eq '') { continue }
    $c = $line -split "`t"
    if ($c.Count -lt 5) { continue }
    $text = ConvertFrom-Escaped $c[2]
    if ($c[0] -eq 'kind') {
        $got = Get-MlModelKind ($latin.GetBytes($text)) $c[1]
        if (-not $got) { $got = 'none' }
    } else {
        $h = Get-MlModelHit $text $c[0]
        $got = if ($h) { $h.What } else { 'none' }
    }
    Check ("{0,-9} {1,-9} {2}" -f $c[0], $c[3], $c[4]) ($got -eq $c[3]) "got $got"
}
Check 'the pickle match names os.system' ((Get-MlModelHit (ConvertFrom-Escaped '\x80\x02cos\nsystem\n.') 'pickle').Match -eq 'os.system')
Check 'the STACK_GLOBAL match names subprocess.Popen' ((Get-MlModelHit (ConvertFrom-Escaped '\x80\x04\x8c\x0asubprocess\x94\x8c\x05Popen\x94\x93.') 'pickle').Match -eq 'subprocess.Popen')
Check 'a pickle hit is High' ((Get-MlModelHit (ConvertFrom-Escaped '\x80\x02cos\nsystem\n.') 'pickle').Severity -eq 'High')
Check 'template command text is Review' ((Get-MlModelHit 'run powershell now' 'template').Severity -eq 'Review')
Check 'empty text is no hit' (-not (Get-MlModelHit '' 'template'))

Write-Host ''
Write-Host ("ML model files: {0} passed, {1} failed" -f $pass, $fail)
if ($fail -gt 0) { exit 1 }
exit 0
