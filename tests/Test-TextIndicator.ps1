<#
    TATAR Triage Toolkit - text indicator and Office macro marker unit tests
    (Windows edition).

    Get-TextIndicator flags a credential dump by another program, a URL
    written in hex or base64, or a URL to a bare public IP address, in text the run collected (command lines, the
    PowerShell history, event 4688). The case table is shared with
    tests/test-text-indicator.sh. Get-OfficeMacroMarker says whether an Office
    file carries a VBA project from its bytes alone; it is tested here with
    synthetic bytes, so no document with a macro is stored in the repository.

    The functions and the rule table are lifted out of the collector by text:
    dot sourcing Tatar.ps1 would run a collection.

    Run from the repo root: powershell -NoProfile -File tests\Test-TextIndicator.ps1
    Exit code: 0 = all cases passed, 1 = at least one failed.
#>
#Requires -Version 5.1
param(
    [string]$Collector = (Join-Path $PSScriptRoot '..\Tatar.ps1'),
    [string]$Cases     = (Join-Path $PSScriptRoot 'fixtures\text-indicator-cases.tsv')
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
foreach ($tb in '$script:CredDumpRules = @(', '$script:RecoveryRules = @(', '$script:ExfilToolRules = @(', '$script:TunnelRules = @(') { Invoke-Expression (Get-Block $tb '(' ')') }
foreach ($fn in 'function Test-PublicAddress', 'function Get-TextIndicator', 'function Get-TextRuleId', 'function Format-TextIndicatorMessage', 'function Get-Technique', 'function Get-OfficeMacroMarker') { Invoke-Expression (Get-Block $fn '{' '}') }
Write-Host ("Lifted the rule table, Test-PublicAddress, Get-TextIndicator, Format-TextIndicatorMessage, Get-Technique and Get-OfficeMacroMarker from {0}" -f (Split-Path $Collector -Leaf))
Write-Host ''
function Check { param([string]$L, [bool]$Ok, [string]$D = '')
    if ($Ok) { $script:pass++; Write-Host "  PASS  $L" -ForegroundColor Green }
    else { $script:fail++; Write-Host "  FAIL  $L  $D" -ForegroundColor Red } }

foreach ($line in [IO.File]::ReadAllLines($Cases)) {
    if ($line -match '^\s*#' -or $line.Trim() -eq '') { continue }
    $c = $line -split "`t"
    if ($c.Count -lt 3) { continue }
    $ti = Get-TextIndicator $c[0]
    $got = if (-not $ti) { 'none' } elseif ($ti.Kind -eq 'credential dump') { 'credential' } elseif ($ti.Kind -eq 'compressed script') { 'stager' } elseif ($ti.Kind -eq 'recovery inhibited') { 'ransomprep' } elseif ($ti.Kind -eq 'exfil tool') { 'exfil' } elseif ($ti.Kind -eq 'tunnel') { 'tunnel' } elseif ($ti.Kind -match 'hex') { 'hex' } elseif ($ti.Kind -eq 'bare public IP') { 'bareip' } else { 'base64' }
    $note = if ($c.Count -gt 3) { $c[3] } else { '' }
    Check ("{0,-10} {1}" -f $c[1], $note) ($got -eq $c[1]) "got $got"
    # optional fifth column: the ATT&CK technique(s) the finding's message maps to
    if ($c.Count -gt 4 -and $c[4] -and $ti) {
        $tech = (Get-Technique 'process' (Format-TextIndicatorMessage $ti 'a command line')) -join ','
        Check ("  technique {0} for: {1}" -f $c[4], $note) ($tech -eq $c[4]) "got $tech"
    }
}
Check 'empty text is no indicator' (-not (Get-TextIndicator ''))
Check 'a credential dump outranks an encoded URL on the same line' ((Get-TextIndicator 'rundll32 comsvcs.dll MiniDump aHR0cHM6Ly').Kind -eq 'credential dump')
Check 'an encoded URL outranks a bare public IP on the same line' ((Get-TextIndicator 'curl http://8.8.8.8/a aHR0cHM6Ly').Kind -eq 'URL written in base64')
# The message decides the ATT&CK technique (Get-Technique reads it).
function Tech { param([string]$T) $i = Get-TextIndicator $T; (Get-Technique 'process' (Format-TextIndicatorMessage $i 'a PowerShell script block')) -join ',' }
Check 'browser password export maps to T1555.003, not LSASS' ((Tech 'hack-browser-data.exe -b all') -eq 'T1555.003') (Tech 'hack-browser-data.exe -b all')
Check 'an LSASS dump through MiniDumpWriteDump maps to T1003.001' ((Tech 'MiniDumpWriteDump ... Get-Process lsass') -eq 'T1003.001') (Tech 'MiniDumpWriteDump ... Get-Process lsass')
Check 'a compressed stager maps to T1059.001, T1027, T1140' ((Tech 'iex (New-Object IO.StreamReader(New-Object IO.Compression.GzipStream([IO.MemoryStream][Convert]::FromBase64String($b),0))).ReadToEnd()') -eq 'T1059.001,T1027,T1140')
Check 'a stager is High' ((Get-TextIndicator 'iex ([IO.Compression.DeflateStream]::new([IO.MemoryStream][Convert]::FromBase64String($b),0))').Severity -eq 'High')
Check 'a credential dump outranks a stager on the same line' ((Get-TextIndicator 'iex GzipStream FromBase64String hack-browser-data').Kind -eq 'credential dump')
Check 'the address is the first public one on the line' ((Get-TextIndicator 'curl http://10.0.0.1/a http://9.9.9.9:8080/b').Address -eq '9.9.9.9')

# Office macro marker, from synthetic bytes only
$latin = [Text.Encoding]::GetEncoding(28591)
function B { param([string]$S) $latin.GetBytes($S) }
$zipWith    = B ("PK" + [char]3 + [char]4 + ('x' * 40) + 'word/vbaProject.bin' + ('y' * 40))
$zipWithout = B ("PK" + [char]3 + [char]4 + ('x' * 40) + 'word/document.xml' + ('y' * 40))
$oleWith    = B ([string][char]0xD0 + [char]0xCF + [char]0x11 + [char]0xE0 + ('z' * 40) + "_`0V`0B`0A`0_`0P`0R`0O`0J`0E`0C`0T`0" + ('z' * 40))
$oleAscii   = B ([string][char]0xD0 + [char]0xCF + [char]0x11 + [char]0xE0 + ('z' * 40) + '_VBA_PROJECT written as plain text' + ('z' * 40))
Check 'OOXML with vbaProject.bin carries a macro'      ((Get-OfficeMacroMarker $zipWith) -eq 'vbaProject.bin')
Check 'OOXML without vbaProject.bin carries none'      ((Get-OfficeMacroMarker $zipWithout) -eq '')
Check 'OLE with the UTF-16 _VBA_PROJECT stream name'    ((Get-OfficeMacroMarker $oleWith) -eq '_VBA_PROJECT')
Check 'the ASCII text _VBA_PROJECT is not a stream name' ((Get-OfficeMacroMarker $oleAscii) -eq '')
Check 'an empty file carries none'                     ((Get-OfficeMacroMarker ([byte[]]@())) -eq '')

# ruleId: one stable id per indicator kind, whatever the source the text came from
Check 'credential dump -> WIN-TEXT-CREDDUMP'          ((Get-TextRuleId ([pscustomobject]@{ Kind = 'credential dump' })) -eq 'WIN-TEXT-CREDDUMP')
Check 'compressed script -> WIN-TEXT-STAGER'          ((Get-TextRuleId ([pscustomobject]@{ Kind = 'compressed script' })) -eq 'WIN-TEXT-STAGER')
Check 'hex URL -> WIN-TEXT-URL-ENCODED' ((Get-TextRuleId ([pscustomobject]@{ Kind = 'URL written in hex' })) -eq 'WIN-TEXT-URL-ENCODED')
Check 'base64 URL -> WIN-TEXT-URL-ENCODED' ((Get-TextRuleId ([pscustomobject]@{ Kind = 'URL written in base64' })) -eq 'WIN-TEXT-URL-ENCODED')
Check 'bare public IP URL -> WIN-TEXT-URL-PUBLIC-IP' ((Get-TextRuleId ([pscustomobject]@{ Kind = 'bare public IP' })) -eq 'WIN-TEXT-URL-PUBLIC-IP')
Check 'an unknown kind -> WIN-TEXT-OTHER'              ((Get-TextRuleId ([pscustomobject]@{ Kind = 'new kind' })) -eq 'WIN-TEXT-OTHER')

Write-Host ''
Write-Host ("text indicators: {0} passed, {1} failed" -f $pass, $fail)
if ($fail -gt 0) { exit 1 }
exit 0
