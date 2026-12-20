<#
    TATAR Triage Toolkit - Constrained Language Mode (Windows only).

    Under an AppLocker or WDAC policy PowerShell runs scripts in
    ConstrainedLanguage mode, which blocks the .NET calls the collector is
    built on. The collector must stop before writing anything, exit 1 and say
    why, instead of failing module by module into a folder that looks clean.
    A FullLanguage dry run is the control.

    Run from the repo root: powershell -NoProfile -File tests\Test-LanguageMode.ps1
    Exit code: 0 = all cases passed, 1 = at least one failed.
#>
#Requires -Version 5.1
param([string]$Collector = (Join-Path $PSScriptRoot '..\Tatar.ps1'))
$pass = 0; $fail = 0
function Check { param([string]$L, [bool]$Ok, [string]$Got)
    if ($Ok) { $script:pass++; Write-Host "  PASS  $L" -ForegroundColor Green }
    else { $script:fail++; Write-Host "  FAIL  $L  got [$Got]" -ForegroundColor Red } }
$exe = (Get-Process -Id $PID).Path
$col = (Resolve-Path $Collector).Path
$work = Join-Path ([IO.Path]::GetTempPath()) ('tatar-clm-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work | Out-Null
try {
    $cmd = "`$ExecutionContext.SessionState.LanguageMode = 'ConstrainedLanguage'; & '$col' -Quick -OutputPath '$work'; exit `$LASTEXITCODE"
    $out = & $exe -NoProfile -ExecutionPolicy Bypass -Command $cmd 2>&1 | Out-String
    $rc = $LASTEXITCODE
    Check 'ConstrainedLanguage: exit 1' ($rc -eq 1) "$rc"
    Check 'ConstrainedLanguage: says why' ($out -match 'FATAL: PowerShell is in ConstrainedLanguage mode') $out
    Check 'ConstrainedLanguage: nothing was written' (@(Get-ChildItem -LiteralPath $work -Force).Count -eq 0) (@(Get-ChildItem -LiteralPath $work -Force).Count)
    $out = & $exe -NoProfile -ExecutionPolicy Bypass -File $col -Quick -DryRun 2>&1 | Out-String
    Check 'FullLanguage dry run: no language-mode stop' ($LASTEXITCODE -eq 0 -and $out -notmatch 'ConstrainedLanguage') "$LASTEXITCODE"
} finally { Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue }
Write-Host ''
Write-Host ("language mode: {0} passed, {1} failed" -f $pass, $fail)
if ($fail -gt 0) { exit 1 }; exit 0
