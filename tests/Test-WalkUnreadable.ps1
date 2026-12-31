<#
    TATAR Triage Toolkit - unreadable folders in a file walk (Windows only).

    Get-FilesFast used to pass over a folder it could not open in silence, so
    a walk that never saw inside another user's folder read as "checked,
    nothing found". It now counts such folders (access denied apart from
    other errors) and Get-WalkUnreadableNote turns the count into a run
    limitation. Part 1 checks the wording; part 2 denies the current user
    the right to list one folder and walks over it.

    Run from the repo root: powershell -NoProfile -File tests\Test-WalkUnreadable.ps1
    Exit code: 0 = all cases passed, 1 = at least one failed.
#>
#Requires -Version 5.1
param([string]$Collector = (Join-Path $PSScriptRoot '..\Tatar.ps1'))
$ErrorActionPreference = 'Stop'
$pass = 0; $fail = 0
$src = [IO.File]::ReadAllText($Collector)
function Lift([string]$Name) {
    $st = $src.IndexOf("function $Name")
    if ($st -lt 0) { Write-Host "FAIL  $Name not found" -ForegroundColor Red; exit 1 }
    $d = 0; $i = $src.IndexOf('{', $st)
    while ($i -lt $src.Length) { if ($src[$i] -eq '{') { $d++ } elseif ($src[$i] -eq '}') { $d--; if ($d -eq 0) { break } }; $i++ }
    $src.Substring($st, $i - $st + 1)
}
Invoke-Expression (Lift 'Get-WalkUnreadableNote')
Invoke-Expression (Lift 'Get-FilesFast')
Write-Host ("Lifted Get-WalkUnreadableNote and Get-FilesFast from {0}" -f (Split-Path $Collector -Leaf)); Write-Host ''
function Check { param([string]$L, [bool]$Ok, [string]$Got)
    if ($Ok) { $script:pass++; Write-Host "  PASS  $L" -ForegroundColor Green }
    else { $script:fail++; Write-Host "  FAIL  $L  got [$Got]" -ForegroundColor Red } }

# Part 1: wording
$n = Get-WalkUnreadableNote -What 'the walk of X' -Denied 0 -Failed 0 -Example ''
Check 'every folder read: no note' ($n -eq '') $n
$n = Get-WalkUnreadableNote -What 'the walk of X' -Denied 2 -Failed 0 -Example 'C:\Users\other'
Check 'access denied: count, reason and first folder named' ($n -match '^the walk of X: 2 folder\(s\) could not be read \(2 access denied\)' -and $n -match 'were not checked' -and $n -match [regex]::Escape('first: C:\Users\other')) $n
$n = Get-WalkUnreadableNote -What 'w' -Denied 1 -Failed 3 -Example ''
Check 'denied and other errors are told apart and summed' ($n -match '4 folder\(s\)' -and $n -match '1 access denied, 3 other error' -and $n -notmatch 'first:') $n
$n = Get-WalkUnreadableNote -What 'w' -Denied 0 -Failed 1 -Example 'D:\x'
Check 'other error alone' ($n -match '1 folder\(s\) could not be read \(1 other error\)') $n

# Part 2: a real walk over a folder the current user may not list
$root = Join-Path ([IO.Path]::GetTempPath()) ('tatar-walk-' + [guid]::NewGuid().ToString('N'))
$open = Join-Path $root 'open'; $shut = Join-Path $root 'shut'
New-Item -ItemType Directory -Path $open, $shut -Force | Out-Null
Set-Content -LiteralPath (Join-Path $open 'a.ps1') -Value 'x'
Set-Content -LiteralPath (Join-Path $shut 'b.ps1') -Value 'x'
$me = [Security.Principal.WindowsIdentity]::GetCurrent().Name
try {
    & icacls.exe $shut /deny ("{0}:(RD)" -f $me) | Out-Null
    $r = Get-FilesFast -Path @($root) -Extension '.ps1'
    Check 'the readable folder is still walked' (@($r | Where-Object Name -eq 'a.ps1').Count -eq 1) (@($r).Count)
    Check 'the shut folder is counted as access denied' ($script:FilesWalkDenied -eq 1 -and $script:FilesWalkFailed -eq 0) ("denied={0} failed={1}" -f $script:FilesWalkDenied, $script:FilesWalkFailed)
    Check 'the shut folder is named as the example' ($script:FilesWalkUnreadableExample -eq $shut) $script:FilesWalkUnreadableExample
    $more = @(2..4 | ForEach-Object { Join-Path $root ('shut' + $_) })
    foreach ($m in $more) { New-Item -ItemType Directory -Path $m -Force | Out-Null; & icacls.exe $m /deny ("{0}:(RD)" -f $me) | Out-Null }
    $r = Get-FilesFast -Path @($root) -Extension '.ps1'
    $ex = @($script:FilesWalkUnreadableExample -split '; ')
    Check 'four shut folders: all counted, three named' ($script:FilesWalkDenied -eq 4 -and $ex.Count -eq 3) ("denied={0} named={1}" -f $script:FilesWalkDenied, $ex.Count)
    foreach ($m in $more) { & icacls.exe $m /remove:d $me | Out-Null }
    $r = Get-FilesFast -Path @($open) -Extension '.ps1'
    Check 'a later walk starts from zero' ($script:FilesWalkDenied -eq 0 -and -not $script:FilesWalkUnreadableExample) ("denied={0}" -f $script:FilesWalkDenied)
} finally {
    & icacls.exe $shut /remove:d $me | Out-Null
    Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Host ''
Write-Host ("walk unreadable: {0} passed, {1} failed" -f $pass, $fail)
if ($fail -gt 0) { exit 1 }; exit 0
