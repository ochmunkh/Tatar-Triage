<#
    TATAR Triage Toolkit - self-check, free-space note and exit code (Windows edition).

    Get-SelfCheckVerdict compares the collector's own SHA-256 with a
    SHA256SUMS file beside it, the one each release attaches.
    Get-FreeSpaceNote names an evidence volume under 1 GB free.
    Get-RunExitCode decides 0 / 2 / 3; 3 only with -FailOn High.
    The Linux twin is tests/test-self-check.sh, with the same cases.

    The functions are lifted out of the collector by text; the end-to-end
    cases run the collector with -DryRun, which writes nothing.

    Run from the repo root:
        powershell -NoProfile -File tests\Test-SelfCheck.ps1

    Exit code: 0 = all cases passed, 1 = at least one failed.
#>
#Requires -Version 5.1
param([string]$Collector = (Join-Path $PSScriptRoot '..\Tatar.ps1'))

$ErrorActionPreference = 'Stop'
$pass = 0; $fail = 0
function Check([string]$Name, [bool]$Ok, [string]$Got = '') {
    if ($Ok) { $script:pass++; Write-Host "  PASS  $Name" }
    else { $script:fail++; Write-Host "  FAIL  $Name  (got: $Got)" -ForegroundColor Red }
}
$src = [IO.File]::ReadAllText($Collector)
function Get-FunctionText([string]$Name) {
    $st = $src.IndexOf("function $Name")
    if ($st -lt 0) { return $null }
    $d = 0; $i = $src.IndexOf('{', $st)
    while ($i -lt $src.Length) { if ($src[$i] -eq '{') { $d++ } elseif ($src[$i] -eq '}') { $d--; if ($d -eq 0) { break } }; $i++ }
    $src.Substring($st, $i - $st + 1)
}
foreach ($fn in 'Get-SelfCheckVerdict', 'Get-FreeSpaceNote', 'Get-RunExitCode') {
    $t = Get-FunctionText $fn
    if (-not $t) { Write-Host "FAIL  $fn not found in the collector" -ForegroundColor Red; exit 1 }
    . ([scriptblock]::Create($t))
}

$h = 'a' * 64; $o = 'b' * 64
$sums = "$o  tatar-linux.sh`n$h  Tatar.ps1`n$o  viewer.html`n"
Write-Host 'Self-check verdict'
Check 'listed and equal: ok'                  ((Get-SelfCheckVerdict -Hash $h -Name 'Tatar.ps1' -Sums $sums) -eq 'ok')
Check 'listed and different: mismatch'        ((Get-SelfCheckVerdict -Hash $o -Name 'Tatar.ps1' -Sums $sums) -eq 'mismatch')
Check 'hash case is ignored'                  ((Get-SelfCheckVerdict -Hash $h.ToUpper() -Name 'Tatar.ps1' -Sums $sums) -eq 'ok')
Check 'not listed: not-listed'                ((Get-SelfCheckVerdict -Hash $h -Name 'other.ps1' -Sums $sums) -eq 'not-listed')
Check 'CRLF lines and a *binary marker'       ((Get-SelfCheckVerdict -Hash $h -Name 'Tatar.ps1' -Sums "$h *Tatar.ps1`r`n") -eq 'ok')
Check 'a path before the name'                ((Get-SelfCheckVerdict -Hash $h -Name 'Tatar.ps1' -Sums "$h  ./dist/Tatar.ps1") -eq 'ok')
Check 'a line without a 64-hex hash is skipped' ((Get-SelfCheckVerdict -Hash $h -Name 'Tatar.ps1' -Sums "abc  Tatar.ps1`n") -eq 'not-listed')
Check 'an empty file: not-listed'             ((Get-SelfCheckVerdict -Hash $h -Name 'Tatar.ps1' -Sums '') -eq 'not-listed')

Write-Host 'Free-space note'
Check '2 GB free: no note'                    ((Get-FreeSpaceNote -FreeBytes 2GB -Where 'E:\') -eq '')
Check 'exactly 1 GB: no note'                 ((Get-FreeSpaceNote -FreeBytes 1GB -Where 'E:\') -eq '')
$n = Get-FreeSpaceNote -FreeBytes 300MB -Where 'E:\'
Check '300 MB free: the note names 300 MB and the volume' ($n -like 'the evidence volume (E:\) has only 300 MB free;*') $n
Check 'unknown (negative): no note'           ((Get-FreeSpaceNote -FreeBytes -1 -Where 'E:\') -eq '')

Write-Host 'Exit code'
Check 'clean run: 0'                          ((Get-RunExitCode -Errors 0 -FailOn '' -ActiveHigh 0) -eq 0)
Check 'errors: 2'                             ((Get-RunExitCode -Errors 3 -FailOn '' -ActiveHigh 0) -eq 2)
Check 'High without -FailOn: unchanged 0'     ((Get-RunExitCode -Errors 0 -FailOn '' -ActiveHigh 2) -eq 0)
Check 'High with -FailOn High: 3'             ((Get-RunExitCode -Errors 0 -FailOn 'High' -ActiveHigh 1) -eq 3)
Check '-FailOn High outranks errors: 3'       ((Get-RunExitCode -Errors 4 -FailOn 'High' -ActiveHigh 1) -eq 3)
Check '-FailOn High, no High, errors: 2'      ((Get-RunExitCode -Errors 4 -FailOn 'High' -ActiveHigh 0) -eq 2)
Check '-FailOn Correlated, a lone High: 0'    ((Get-RunExitCode -Errors 0 -FailOn 'Correlated' -ActiveHigh 2 -ActiveCorrelatedHigh 0) -eq 0)
Check '-FailOn Correlated, a backed High: 3'  ((Get-RunExitCode -Errors 0 -FailOn 'Correlated' -ActiveHigh 2 -ActiveCorrelatedHigh 1) -eq 3)
Check '-FailOn Correlated, lone High, errors: 2' ((Get-RunExitCode -Errors 2 -FailOn 'Correlated' -ActiveHigh 1 -ActiveCorrelatedHigh 0) -eq 2)

Write-Host 'End to end (-DryRun writes nothing)'
$work = Join-Path ([IO.Path]::GetTempPath()) ("tatar-selfcheck-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work | Out-Null
try {
    $copy = Join-Path $work 'Tatar.ps1'
    Copy-Item -LiteralPath $Collector -Destination $copy
    $exe = (Get-Process -Id $PID).Path
    $own = (Get-FileHash -LiteralPath $copy -Algorithm SHA256).Hash.ToLower()
    $out = & $exe -NoProfile -File $copy -Quick -DryRun 2>&1 | Out-String
    Check 'no SHA256SUMS.txt: says the check was not done' ($out -match 'Self check\s*: not done: no SHA256SUMS\.txt') $out
    [IO.File]::WriteAllText((Join-Path $work 'SHA256SUMS.txt'), "$own  Tatar.ps1`n")
    $out = & $exe -NoProfile -File $copy -Quick -DryRun 2>&1 | Out-String
    Check 'matching SHA256SUMS.txt: ok' ($out -match 'Self check\s*: ok, matches SHA256SUMS\.txt') $out
    [IO.File]::WriteAllText((Join-Path $work 'SHA256SUMS.txt'), ('0' * 64) + "  Tatar.ps1`n")
    $out = & $exe -NoProfile -File $copy -Quick -DryRun 2>&1 | Out-String
    Check 'a different hash: MISMATCH' ($out -match 'Self check\s*: MISMATCH') $out
    # A usage error writes to stderr; under 'Stop' Windows PowerShell 5.1 turns
    # that into a terminating error before the exit code can be read.
    $ErrorActionPreference = 'Continue'
    & $exe -NoProfile -File $copy -Quick -DryRun -FailOn Low *> $null
    Check '-FailOn with anything but High or Correlated: usage error, exit 1' ($LASTEXITCODE -eq 1) "$LASTEXITCODE"
    & $exe -NoProfile -File $copy -Quick -DryRun -FailOn high -NormalPriority *> $null
    Check '-FailOn high (any case) and -NormalPriority are accepted' ($LASTEXITCODE -eq 0) "$LASTEXITCODE"
    & $exe -NoProfile -File $copy -Quick -DryRun -FailOn correlated *> $null
    Check '-FailOn correlated (any case) is accepted' ($LASTEXITCODE -eq 0) "$LASTEXITCODE"
    $ErrorActionPreference = 'Stop'
} finally { Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue }

Write-Host ''
Write-Host ("self check: {0} passed, {1} failed" -f $pass, $fail)
if ($fail -gt 0) { exit 1 }; exit 0
