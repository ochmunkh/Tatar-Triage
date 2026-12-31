<#
    TATAR Triage Toolkit - a web or database server starting a shell
    (Get-ServerShellLabel) and failed SQL Server logons (Get-SqlFailedLogonSpecs,
    event 18456). The functions are lifted out of the collector by text and run
    against synthetic parents, children and event records.

    Run from the repo root:  powershell -NoProfile -File tests\Test-ServerShell.ps1
    Exit code: 0 = all cases passed, 1 = at least one failed.
#>
#Requires -Version 5.1
param([string]$Collector = (Join-Path $PSScriptRoot '..\Tatar.ps1'))
$ErrorActionPreference = 'Stop'
$pass = 0; $fail = 0
$src = [IO.File]::ReadAllText($Collector)
function Get-Lifted([string]$Name) {
    $st = $src.IndexOf("function $Name")
    if ($st -lt 0) { throw "$Name not found" }
    $d = 0; $i = $src.IndexOf('{', $st)
    while ($i -lt $src.Length) { if ($src[$i] -eq '{') { $d++ } elseif ($src[$i] -eq '}') { $d--; if ($d -eq 0) { break } }; $i++ }
    $src.Substring($st, $i - $st + 1)
}
foreach ($n in 'Test-PublicAddress', 'Get-EvtIp', 'Get-ServerShellLabel', 'Get-SqlFailedLogonSpecs') { . ([scriptblock]::Create((Get-Lifted $n))) }
function Check([string]$Name, [bool]$Cond, [string]$Got = '') {
    if ($Cond) { $script:pass++; Write-Host "  PASS  $Name" } else { $script:fail++; Write-Host "  FAIL  $Name  $Got" -ForegroundColor Red }
}

Write-Host 'Server process starting a shell'
$r = Get-ServerShellLabel 'C:\Windows\System32\inetsrv\w3wp.exe' 'C:\Windows\System32\cmd.exe'
Check 'w3wp -> cmd is High, web shell technique' ($r -and $r.Severity -eq 'High' -and $r.Technique -contains 'T1505.003') "$($r | Out-String)"
$r = Get-ServerShellLabel 'sqlservr.exe' 'powershell.exe'
Check 'sqlservr -> powershell is High, xp_cmdshell technique' ($r -and $r.Severity -eq 'High' -and $r.Technique -contains 'T1505.001')
$r = Get-ServerShellLabel 'Tomcat9.exe' 'whoami.exe'
Check 'Tomcat9 -> whoami is High' ($r -and $r.Severity -eq 'High')
$r = Get-ServerShellLabel 'java.exe' 'cmd.exe'
Check 'java -> cmd is Review (build and CI hosts)' ($r -and $r.Severity -eq 'Review')
Check 'w3wp -> conhost is not a shell' ($null -eq (Get-ServerShellLabel 'w3wp.exe' 'conhost.exe'))
Check 'explorer -> cmd is not a server' ($null -eq (Get-ServerShellLabel 'explorer.exe' 'cmd.exe'))
Check 'node -> cmd is not judged (developer tools)' ($null -eq (Get-ServerShellLabel 'node.exe' 'cmd.exe'))
Check 'empty parent is nothing' ($null -eq (Get-ServerShellLabel '' 'cmd.exe'))

Write-Host 'Failed SQL Server logons (18456)'
$t0 = [datetime]'2026-12-30T10:00:00Z'
$recs = @(1..25 | ForEach-Object { [pscustomobject]@{ Time = $t0.AddSeconds($_); Text = "sa | Reason: Password did not match that for the login provided. | [CLIENT: 8.8.4.4]" } })
$g = @(Get-SqlFailedLogonSpecs -Records $recs)
Check '25 from a public address is High and names sa' ($g.Count -eq 1 -and $g[0].Severity -eq 'High' -and $g[0].Message -match '25 failed SQL Server logons from 8\.8\.4\.4 for sa') "$($g.Message)"
$recs = @(1..20 | ForEach-Object { [pscustomobject]@{ Time = $t0.AddSeconds($_); Text = "app_user | Reason: Password did not match | [CLIENT: 10.0.0.12]" } })
$g = @(Get-SqlFailedLogonSpecs -Records $recs)
Check '20 from an internal address is Review' ($g.Count -eq 1 -and $g[0].Severity -eq 'Review')
$recs = @(1..19 | ForEach-Object { [pscustomobject]@{ Time = $t0.AddSeconds($_); Text = "sa | x | [CLIENT: 8.8.4.4]" } })
Check '19 is below the threshold' (@(Get-SqlFailedLogonSpecs -Records $recs).Count -eq 0)
Check 'no events, no findings' (@(Get-SqlFailedLogonSpecs -Records @()).Count -eq 0)

Write-Host ("server shell and SQL logons: {0} passed, {1} failed" -f $pass, $fail)
if ($fail -gt 0) { exit 1 }
exit 0
