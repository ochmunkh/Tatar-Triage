<#
    TATAR Triage Toolkit - COM server path unit tests (Windows only).

    The persistence module raises a COM hijack only when the per-user (HKCU)
    registration of a CLSID names a different server from the machine-wide
    (HKLM) one. Get-ComServerPath reduces both values to the file they name:
    environment variables expanded, quotes and arguments removed, lower case.
    Found in a pilot: Java 8 wrote ~4,400 CLSIDs to both hives naming the same
    DLL, and each one was a High until the two values were compared.

    Run from the repo root: powershell -NoProfile -File tests\Test-ComServerPath.ps1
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
Invoke-Expression (Get-FunctionText 'Get-ComServerPath')
Invoke-Expression (Get-FunctionText 'Get-ComVerdict')
Invoke-Expression (Get-FunctionText 'Group-ComHijack')
Write-Host ("Lifted Get-ComServerPath and Get-ComVerdict from {0}" -f (Split-Path $Collector -Leaf)); Write-Host ''
function Check { param([string]$L, $Got, $Want)
    if ($Got -eq $Want) { $script:pass++; Write-Host "  PASS  $L" -ForegroundColor Green }
    else { $script:fail++; Write-Host "  FAIL  $L  expected [$Want], got [$Got]" -ForegroundColor Red } }
function Same { param($A, $B) (Get-ComServerPath $A) -eq (Get-ComServerPath $B) }

$java = 'C:\Program Files\Java\jre1.8.0_481\bin\jp2iexp.dll'
Check 'the Java case: identical values are the same'          (Same $java $java) $true
Check 'case does not matter'                                   (Same $java $java.ToUpperInvariant()) $true
Check 'quotes do not matter'                                   (Same ('"' + $java + '"') $java) $true
Check 'arguments after a quoted server are dropped'            (Same '"C:\Program Files\App\app.exe" /automation' 'C:\Program Files\App\app.exe') $true
Check 'arguments after an unquoted server are dropped'         (Same 'C:\Windows\System32\x.exe -Embedding' 'C:\Windows\System32\x.exe') $true
Check 'environment variables are expanded'                     (Same '%SystemRoot%\System32\shell32.dll' ($env:SystemRoot + '\System32\shell32.dll')) $true
Check 'a different DLL is not the same (the hijack)'           (Same 'C:\Users\Public\evil.dll' 'C:\Windows\System32\shell32.dll') $false
Check 'a server under the profile is not the system one'       (Same ($env:APPDATA + '\x\shell32.dll') 'C:\Windows\System32\shell32.dll') $false
Check 'an empty HKLM value is not the same as a real server'   (Same 'C:\Users\Public\evil.dll' $null) $false
Check 'an empty value reduces to an empty string'              (Get-ComServerPath $null) ''
Check 'surrounding spaces are trimmed'                         (Get-ComServerPath '  C:\A\b.dll  ') 'c:\a\b.dll'

# ---- 8.3 short names (roadmap 1.17.4 #2) -------------------------------
# One hive can hold PROGRA~1 and the other the long form of the same file.
Write-Host ''
Write-Host '8.3 short names'
$long = Join-Path $env:ProgramFiles 'Common Files'
$shortProbe = 'C:\PROGRA~1\Common Files'
if ([IO.Path]::GetFullPath($shortProbe) -ieq $long) {
    Check 'PROGRA~1 and the long form are the same server'      (Same ($shortProbe + '\x.dll') ($long + '\x.dll')) $true
    Check 'a quoted 8.3 server expands too'                     (Same ('"' + $shortProbe + '\x.dll" /y') ($long + '\x.dll')) $true
} else {
    Write-Host '  SKIP  8.3 names are not generated on this volume' -ForegroundColor Yellow
}
# The guard that matters: a bare or relative name must NOT be resolved against
# the collector's own working directory, which would invent a path.
Check 'a bare name is not made absolute'                       (Get-ComServerPath 'jp2iexp.dll') 'jp2iexp.dll'
Check 'a relative name with a ~ is left alone'                 (Get-ComServerPath 'sub~1\x.dll') 'sub~1\x.dll'
Check 'a rooted path with no ~ is untouched'                   (Get-ComServerPath 'C:\Program Files\A\b.dll') 'c:\program files\a\b.dll'

# ---- the decision (roadmap 1.17.4 #3) ----------------------------------
# same -> no finding, different -> High, not in HKLM -> no finding.
Write-Host ''
Write-Host 'Get-ComVerdict'
$evil = 'C:\Users\Public\evil.dll'
Check 'same server in HKLM: no finding'                        (Get-ComVerdict -User $java -Machine @($java)) 'same'
Check 'different server: the hijack'                           (Get-ComVerdict -User $evil -Machine @($java)) 'hijack'
Check 'not registered in HKLM at all: no finding'              (Get-ComVerdict -User $evil -Machine @()) 'none'
Check 'a null Machine is treated as not registered'            (Get-ComVerdict -User $evil -Machine $null) 'none'
# Two views: the 64-bit one misses a 32-bit server, the 32-bit one holds it.
# A match in EITHER view clears the CLSID.
Check 'match in the second view clears it'                     (Get-ComVerdict -User $java -Machine @('C:\Other\z.dll', $java)) 'same'
Check 'match in the first view clears it'                      (Get-ComVerdict -User $java -Machine @($java, 'C:\Other\z.dll')) 'same'
Check 'no view matches: still the hijack'                      (Get-ComVerdict -User $evil -Machine @($java, 'C:\Other\z.dll')) 'hijack'
Check 'case and quotes do not change the verdict'              (Get-ComVerdict -User ('"' + $java.ToUpperInvariant() + '" /x') -Machine @($java)) 'same'
Check 'an empty machine value does not clear a real server'    (Get-ComVerdict -User $evil -Machine @('')) 'hijack'

Write-Host 'Group-ComHijack'
$wps = 'C:\Users\Dell\AppData\Local\Kingsoft\WPS Office\12.1\office6\wps.exe /prometheus /wpp'
$hj = @()
foreach ($c in 1..23) { $hj += [pscustomobject]@{ Clsid = ('{0:D8}-0000-0000-C000-000000000046' -f $c); Server = 'LocalServer32'; User = $(if ($c % 2) { $wps } else { '"' + $wps.ToUpper() + '"' }); Machine = @('C:\Program Files\Microsoft Office\Root\Office16\WINWORD.EXE') } }
$hj += [pscustomobject]@{ Clsid = '{CAFEEFAC-0018-0000-9999-ABCDEFFEDCBB}'; Server = 'InProcServer32'; User = 'C:\Users\Public\x.dll'; Machine = @('C:\Windows\System32\shell32.dll') }
$g = @(Group-ComHijack -Hijacks $hj)
Check '23 CLSIDs naming one server (case and quotes ignored) are one group' $g.Count 2
Check 'the largest group comes first, with its count'                $g[0].Count 23
Check 'a lone hijack stays a group of one'                         $g[1].Count 1
Check 'the lone group keeps its CLSID'                              $g[1].Clsids[0] '{CAFEEFAC-0018-0000-9999-ABCDEFFEDCBB}'
Check 'the server kind is named'                                    $g[1].Servers 'HKCU InProcServer32'
Check 'nothing in, nothing out'                                     @(Group-ComHijack -Hijacks @()).Count 0

Write-Host ''
Write-Host ("Get-ComServerPath: {0} passed, {1} failed" -f $pass, $fail)
if ($fail -gt 0) { exit 1 }; exit 0
