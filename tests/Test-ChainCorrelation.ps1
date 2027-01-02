<#
    TATAR Triage Toolkit - chain rules COR-04, COR-05 and COR-06
    (Invoke-ChainCorrelation). A strong sign of an intrusion raises the quieter
    leads on the same host from Review to High, once, and says why. The table
    and the function are lifted out of the collector by text and run against
    synthetic findings.

    Run from the repo root:  powershell -NoProfile -File tests\Test-ChainCorrelation.ps1
    Exit code: 0 = all cases passed, 1 = at least one failed.
#>
#Requires -Version 5.1
param([string]$Collector = (Join-Path $PSScriptRoot '..\Tatar.ps1'))
$ErrorActionPreference = 'Stop'
$pass = 0; $fail = 0
$src = [IO.File]::ReadAllText($Collector)
$m = [regex]::Match($src, '(?s)\$script:ChainRules = @\(.*?\r?\n\)')
. ([scriptblock]::Create($m.Value))
$st = $src.IndexOf('function Invoke-ChainCorrelation')
$d = 0; $i = $src.IndexOf('{', $st)
while ($i -lt $src.Length) { if ($src[$i] -eq '{') { $d++ } elseif ($src[$i] -eq '}') { $d--; if ($d -eq 0) { break } }; $i++ }
. ([scriptblock]::Create($src.Substring($st, $i - $st + 1)))
function F([string]$Id, [string]$Rule, [string]$Sev, [switch]$Sup, [switch]$Normal) {
    [pscustomobject]@{ id = $Id; ruleId = $Rule; severity = $Sev; suppressed = [bool]$Sup; usuallyNormal = [bool]$Normal; confidence = 0.7; confidenceReason = 'x'; relatedIds = @() }
}
function Check([string]$Name, [bool]$Cond) {
    if ($Cond) { $script:pass++; Write-Host "  PASS  $Name" } else { $script:fail++; Write-Host "  FAIL  $Name" -ForegroundColor Red }
}

$a = F 'T1' 'WIN-TEXT-RANSOM-PREP' 'High'; $b = F 'T2' 'WIN-TEXT-EXFIL-TOOL' 'Review'; $c = F 'T3' 'WIN-FILE-STAGING' 'Review'; $x = F 'T4' 'WIN-NET-HOSTS-CUSTOM' 'Review'
$n = Invoke-ChainCorrelation -Findings @($a, $b, $c, $x)
Check 'COR-04 raises the exfiltration tool and the staging folder' ($n -eq 2 -and $b.severity -eq 'High' -and $c.severity -eq 'High')
Check 'COR-04 leaves an unrelated Review alone' ($x.severity -eq 'Review')
Check 'the raised finding says which rule and which trigger, and keeps its confidence' ($b.confidenceReason -match '\(COR-04\)' -and $b.confidenceReason -match 'T1' -and $b.confidence -eq 0.7)
Check 'the link is recorded both ways' ((@($b.relatedIds) -contains 'T1') -and (@($a.relatedIds) -contains 'T2'))

$a = F 'T1' 'WIN-TEXT-RANSOM-PREP' 'High' -Sup; $b = F 'T2' 'WIN-TEXT-EXFIL-TOOL' 'Review'
Check 'a suppressed trigger raises nothing' ((Invoke-ChainCorrelation -Findings @($a, $b)) -eq 0 -and $b.severity -eq 'Review')

$a = F 'T1' 'WIN-TEXT-RANSOM-PREP' 'High'; $b = F 'T2' 'WIN-TEXT-EXFIL-TOOL' 'Review' -Sup
Check 'a suppressed lead is not raised' ((Invoke-ChainCorrelation -Findings @($a, $b)) -eq 0 -and $b.severity -eq 'Review')

$a = F 'T1' 'WIN-TEXT-RANSOM-PREP' 'High'; $b = F 'T2' 'WIN-RMM-PRESENT' 'Review' -Normal
$n = Invoke-ChainCorrelation -Findings @($a, $b)
Check 'a usually-normal lead is raised and leaves the usually-normal list' ($n -eq 1 -and $b.severity -eq 'High' -and -not $b.usuallyNormal)

$a = F 'T1' 'WIN-DC-KERBEROAST' 'Review'; $b = F 'T2' 'WIN-RDP-PUBLIC-LOGON' 'Review'
Check 'a Review finding is no trigger' ((Invoke-ChainCorrelation -Findings @($a, $b)) -eq 0)

$a = F 'T1' 'WIN-DC-DCSYNC' 'High'; $b = F 'T2' 'WIN-RDP-PUBLIC-LOGON' 'Review'; $c = F 'T3' 'WIN-DC-KERBEROAST' 'Review'
$n = Invoke-ChainCorrelation -Findings @($a, $b, $c)
Check 'COR-05 raises remote access and a credential attack beside DCSync' ($n -eq 2 -and $b.severity -eq 'High' -and $c.severity -eq 'High' -and $b.confidenceReason -match '\(COR-05\)')

$a = F 'T1' 'WIN-EVT-LOG-CLEARED' 'High'; $l = F 'T5' 'WIN-TEXT-CREDDUMP' 'High'; $b = F 'T2' 'WIN-RMM-PRESENT' 'Review'
$n = Invoke-ChainCorrelation -Findings @($a, $l, $b)
Check 'a lead two chains name is raised once' ($n -eq 1 -and $b.severity -eq 'High')
$n2 = Invoke-ChainCorrelation -Findings @($a, $l, $b)
Check 'a second pass raises nothing more' ($n2 -eq 0)

$a = F 'T1' 'WIN-TEXT-RANSOM-PREP' 'High'; $h = F 'T2' 'WIN-TEXT-EXFIL-TOOL' 'High'
Check 'a High lead stays High and is not counted' ((Invoke-ChainCorrelation -Findings @($a, $h)) -eq 0)

Check 'no findings, nothing raised' ((Invoke-ChainCorrelation -Findings @()) -eq 0)

Write-Host ("chain correlation: {0} passed, {1} failed" -f $pass, $fail)
if ($fail -gt 0) { exit 1 }
exit 0
