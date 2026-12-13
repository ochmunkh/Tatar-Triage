<#
    TATAR Triage Toolkit - IFEO number unit tests (Windows only).

    The persistence module reports a SilentProcessExit monitor as armed when
    the program's IFEO GlobalFlag has 0x200 and ReportingMode has bit 1.
    Both values are found as a DWORD and as a string, in decimal or 0x hex;
    Get-IfeoNumber reads all three and gives 0 for anything else, so a value
    it cannot read never arms a monitor by accident.

    Run from the repo root: powershell -NoProfile -File tests\Test-IfeoNumber.ps1
    Exit code: 0 = all cases passed, 1 = at least one failed.
#>
#Requires -Version 5.1
param([string]$Collector = (Join-Path $PSScriptRoot '..\Tatar.ps1'))
$ErrorActionPreference = 'Stop'
$pass = 0; $fail = 0
$src = [IO.File]::ReadAllText($Collector)
function Get-FunctionText { param([string]$Name)
    $st = $src.IndexOf("function $Name")
    if ($st -lt 0) { Write-Host "FAIL  $Name not found" -ForegroundColor Red; exit 1 }
    $d = 0; $i = $src.IndexOf('{', $st)
    while ($i -lt $src.Length) { if ($src[$i] -eq '{') { $d++ } elseif ($src[$i] -eq '}') { $d--; if ($d -eq 0) { break } }; $i++ }
    $src.Substring($st, $i - $st + 1)
}
# Invoked here, not inside the helper: a function defined by Invoke-Expression
# lives in the scope that ran it and would vanish with the helper's frame.
Invoke-Expression (Get-FunctionText 'Get-IfeoNumber')
Invoke-Expression (Get-FunctionText 'Get-ComServerPath')   # Get-IfeoDebuggerKind uses it
Invoke-Expression (Get-FunctionText 'Get-IfeoDebuggerKind')
Invoke-Expression (Get-FunctionText 'Test-IfeoSecurityTarget')
Write-Host ("Lifted Get-IfeoNumber, Get-IfeoDebuggerKind and Test-IfeoSecurityTarget from {0}" -f (Split-Path $Collector -Leaf)); Write-Host ''
function Check { param([string]$L, $Got, $Want)
    if ($Got -eq $Want) { $script:pass++; Write-Host "  PASS  $L" -ForegroundColor Green }
    else { $script:fail++; Write-Host "  FAIL  $L  expected [$Want], got [$Got]" -ForegroundColor Red } }

Check 'a DWORD'                          (Get-IfeoNumber ([int]512))   512
Check 'a decimal string'                 (Get-IfeoNumber '512')        512
Check 'a hex string'                     (Get-IfeoNumber '0x200')      512
Check 'hex with capitals and spaces'     (Get-IfeoNumber ' 0X200 ')    512
Check 'no value'                         (Get-IfeoNumber $null)        0
Check 'an empty string'                  (Get-IfeoNumber '')           0
Check 'text is 0, not an error'          (Get-IfeoNumber 'enabled')    0
Check 'a negative number is not read'    (Get-IfeoNumber '-1')         0
Check '0x200 has the monitor bit'        (((Get-IfeoNumber '0x200') -band 0x200) -ne 0) $true
Check '0x100 does not'                   (((Get-IfeoNumber '0x100') -band 0x200) -ne 0) $false

# ---- what a Debugger value does (roadmap 1.17.4 #11) -------------------
# A stub that cannot run the program BLOCKS it (T1562.001); a real command
# line LAUNCHES something instead of it (T1546.012). Calling the first one
# "launches attacker binary" was the opposite of the truth.
Write-Host ''
Write-Host 'Get-IfeoDebuggerKind'
Check 'a bare slash blocks the program'          (Get-IfeoDebuggerKind '/')   'block'
Check 'systray.exe blocks the program'           (Get-IfeoDebuggerKind 'systray.exe') 'block'
Check 'a full path to systray.exe blocks too'    (Get-IfeoDebuggerKind 'C:\Windows\System32\systray.exe') 'block'
Check 'case does not matter'                     (Get-IfeoDebuggerKind 'SysTray.EXE') 'block'
Check 'a quoted systray.exe blocks'              (Get-IfeoDebuggerKind '"C:\Windows\System32\systray.exe"') 'block'
Check 'an empty value blocks'                    (Get-IfeoDebuggerKind '') 'block'
Check 'a real binary is the classic hijack'      (Get-IfeoDebuggerKind 'C:\Users\Public\evil.exe') 'launch'
Check 'a real binary with arguments too'         (Get-IfeoDebuggerKind '"C:\Users\Public\evil.exe" -silent') 'launch'
Check 'cmd.exe is a launch, not a block'         (Get-IfeoDebuggerKind 'C:\Windows\System32\cmd.exe /c x.bat') 'launch'

Write-Host ''
Write-Host 'Test-IfeoSecurityTarget'
Check 'MpCmdRun.exe is security tooling'         (Test-IfeoSecurityTarget 'MpCmdRun.exe') $true
Check 'the match is case-insensitive'            (Test-IfeoSecurityTarget 'mpcmdrun.exe') $true
Check 'MsMpEng.exe is security tooling'          (Test-IfeoSecurityTarget 'MsMpEng.exe') $true
Check 'SmartScreen is security tooling'          (Test-IfeoSecurityTarget 'smartscreen.exe') $true
Check 'an ordinary program is not'               (Test-IfeoSecurityTarget 'notepad.exe') $false
Check 'an empty name is not'                     (Test-IfeoSecurityTarget '') $false

Write-Host ''
Write-Host ("Get-IfeoNumber: {0} passed, {1} failed" -f $pass, $fail)
if ($fail -gt 0) { exit 1 }; exit 0
