<#
    TATAR Triage Toolkit - bounded helper program unit tests (Windows only).

    The collector runs small console programs (whoami, net, ipconfig, netstat,
    quser and others) through Invoke-Bounded, which stops one that does not
    finish in time, leaves it behind and says so in a note. A debugger or SilentProcessExit entry
    under Image File Execution Options can make such a helper hang; before this
    rule one hung helper stopped the whole collection. ping.exe stands in for a
    hung helper here, so no registry value is written.

    Run from the repo root: powershell -NoProfile -File tests\Test-Bounded.ps1
    Exit code: 0 = all cases passed, 1 = at least one failed.
#>
#Requires -Version 5.1
param([string]$Collector = (Join-Path $PSScriptRoot '..\Tatar.ps1'))
$ErrorActionPreference = 'Stop'
$pass = 0; $fail = 0
$src = [IO.File]::ReadAllText($Collector)
# Invoke-Bounded resolves a bare program name with Resolve-SystemTool first.
foreach ($fn in 'Resolve-SystemTool', 'Invoke-Bounded') {
    $st = $src.IndexOf("function $fn")
    if ($st -lt 0) { Write-Host "FAIL  $fn not found" -ForegroundColor Red; exit 1 }
    $d = 0; $i = $src.IndexOf('{', $st)
    while ($i -lt $src.Length) { if ($src[$i] -eq '{') { $d++ } elseif ($src[$i] -eq '}') { $d--; if ($d -eq 0) { break } }; $i++ }
    Invoke-Expression $src.Substring($st, $i - $st + 1)
}
$script:Notes = @()
function Add-Note { param([string]$M) $script:Notes += $M }
Write-Host ("Lifted Invoke-Bounded from {0}" -f (Split-Path $Collector -Leaf)); Write-Host ''
function Check { param([string]$L, [bool]$Ok, [string]$D = '')
    if ($Ok) { $script:pass++; Write-Host "  PASS  $L" -ForegroundColor Green }
    else { $script:fail++; Write-Host "  FAIL  $L  $D" -ForegroundColor Red } }

$h = @(Invoke-Bounded 'hostname.exe')
Check 'a quick helper returns its output' ($h.Count -eq 1 -and $h[0] -eq [Environment]::MachineName) ("got [{0}]" -f ($h -join '|'))
Check 'a quick helper adds no note' ($script:Notes.Count -eq 0) ($script:Notes -join ' ')

$sw = [Diagnostics.Stopwatch]::StartNew()
$before = @(Get-Process ping -ErrorAction SilentlyContinue | ForEach-Object Id)
$r = @(Invoke-Bounded 'ping.exe' '-n 30 127.0.0.1' 2)
$sec = $sw.Elapsed.TotalSeconds
Check 'the collection moves on near the limit' ($sec -lt 8) ("took {0:N1} s" -f $sec)
Check 'the report line says the output is missing' ($r.Count -eq 1 -and $r[0] -like '*did not finish in 2 s*output missing*') ($r -join '|')
Check 'a note names the helper and the cause' ($script:Notes.Count -eq 1 -and $script:Notes[0] -like '*ping.exe*Image File Execution Options*') ($script:Notes -join ' ')
# Not killed: with a SilentProcessExit monitor the kill itself would hang. The test cleans up its own ping.
$left = @(Get-Process ping -ErrorAction SilentlyContinue | Where-Object { $before -notcontains $_.Id })
Check 'the helper is left running, not killed' ($left.Count -ge 1) ''
$left | Stop-Process -Force -ErrorAction SilentlyContinue

$m = @(Invoke-Bounded 'tatar-no-such-program.exe')
Check 'a missing program is a line, not an exception' ($m.Count -eq 1 -and $m[0] -like '*could not be run*') ($m -join '|')

$e = @(Invoke-Bounded 'cmd.exe' '/c echo out& echo err 1>&2')
Check 'standard error is kept after standard output' (($e -join '|') -match 'out.*\|err') ($e -join '|')

Write-Host ''
Write-Host ("Invoke-Bounded: {0} passed, {1} failed" -f $pass, $fail)
if ($fail -gt 0) { exit 1 }; exit 0
