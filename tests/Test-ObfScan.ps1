<#
    TATAR Triage Toolkit - obfuscation scan unit tests (Windows only).

    Two rules a pilot run forced, both measured on real machines:

    1.  The per-folder cap is spent per immediate SUBFOLDER of each scanned
        root, not per root. On a developer PC one `npm install` under
        Desktop\laravel-app dropped 3,388 fresh files; sorted newest first they
        filled the Desktop's whole budget of 100, and eleven suspicious scripts
        the run before had flagged were no longer read at all.

    2.  'IEX' is matched with word boundaries. The bare literal is a
        case-insensitive regex and matched inside ordinary words -
        "SetDisableHeliExplode" in a game's bundled JavaScript raised an
        obfuscated-script finding.

    Run from the repo root: powershell -NoProfile -File tests\Test-ObfScan.ps1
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
Invoke-Expression (Get-FunctionText 'Get-ObfScanBucket')
Invoke-Expression (Get-FunctionText 'Get-ObfPatternLabel')
Write-Host ("Lifted Get-ObfScanBucket and Get-ObfPatternLabel from {0}" -f (Split-Path $Collector -Leaf))

function Check { param([string]$L, $Got, $Want)
    if ($Got -eq $Want) { $script:pass++; Write-Host "  PASS  $L" -ForegroundColor Green }
    else { $script:fail++; Write-Host "  FAIL  $L  expected [$Want], got [$Got]" -ForegroundColor Red } }

# ---- the cap bucket (roadmap 1.17.4 #7) --------------------------------
Write-Host ''
Write-Host 'Get-ObfScanBucket'
$desk = 'C:\Users\u\Desktop'
Check 'a file directly in the root buckets to the root' `
    (Get-ObfScanBucket -Root $desk -FullName "$desk\drop.ps1") $desk
Check 'a file one level down buckets to that subfolder' `
    (Get-ObfScanBucket -Root $desk -FullName "$desk\laravel-app\a.js") "$desk\laravel-app"
Check 'a file deep down still buckets to the FIRST subfolder' `
    (Get-ObfScanBucket -Root $desk -FullName "$desk\laravel-app\node_modules\x\y\z.js") "$desk\laravel-app"
Check 'a trailing separator on the root does not change the bucket' `
    (Get-ObfScanBucket -Root "$desk\" -FullName "$desk\laravel-app\a.js") "$desk\laravel-app"
Check 'the root match is case-insensitive' `
    (Get-ObfScanBucket -Root $desk -FullName "$($desk.ToUpperInvariant())\laravel-app\a.js") "$desk\laravel-app"
Check 'a file outside the root falls back to the root' `
    (Get-ObfScanBucket -Root $desk -FullName 'C:\Elsewhere\a.js') $desk
# The property that matters: the noisy project and the Desktop itself are
# separate buckets, so one cannot spend the other's budget.
Check 'project tree and root are different buckets' `
    ((Get-ObfScanBucket -Root $desk -FullName "$desk\laravel-app\a.js") -ne
     (Get-ObfScanBucket -Root $desk -FullName "$desk\drop.ps1")) $true
Check 'two files in one project share a bucket' `
    ((Get-ObfScanBucket -Root $desk -FullName "$desk\laravel-app\a.js") -eq
     (Get-ObfScanBucket -Root $desk -FullName "$desk\laravel-app\deep\b.js")) $true

# The cap itself, exercised the way the module spends it.
function Split-ByCap { param([string[]]$Files, [string]$Root, [int]$Cap)
    $seen = @{}; $taken = @()
    foreach ($f in $Files) {
        $b = Get-ObfScanBucket -Root $Root -FullName $f
        $n = 0; if ($seen.ContainsKey($b)) { $n = $seen[$b] }
        if ($n -ge $Cap) { continue }
        $seen[$b] = $n + 1; $taken += $f
    }
    , $taken
}
# 3,388 fresh npm files, newest first, then the suspicious script on the Desktop.
$flood = @(1..3388 | ForEach-Object { "$desk\laravel-app\node_modules\pkg$_\i.js" }) + @("$desk\evil.ps1")
$taken = Split-ByCap -Files $flood -Root $desk -Cap 100
Check 'the flood spends only its own bucket (100 files)' `
    (@($taken | Where-Object { $_ -like "*laravel-app*" }).Count) 100
Check 'the suspicious script on the Desktop is still read' `
    ($taken -contains "$desk\evil.ps1") $true

# ---- IEX word boundary (roadmap 1.17.4 #10) ----------------------------
Write-Host ''
Write-Host 'IEX word boundary'
# The pattern as the collector now holds it, read back out of the source so the
# test cannot drift from the scanner.
if ($src -notmatch [regex]::Escape("@('\bIEX\b',")) {
    $fail++; Write-Host '  FAIL  the obfscan pattern list does not start with \bIEX\b' -ForegroundColor Red
} else { $pass++; Write-Host '  PASS  the obfscan pattern list uses \bIEX\b' -ForegroundColor Green }
$iex = '\bIEX\b'
Check 'HeliExplode does not match (the game JavaScript false positive)' `
    ('SetDisableHeliExplode(veh, true)' -match $iex) $false
Check 'a word ending in iex does not match'                 ('var pixiex = 1' -match $iex) $false
Check 'IEX as a command still matches'                      ('IEX (New-Object Net.WebClient).DownloadString($u)' -match $iex) $true
Check 'lower-case iex still matches'                        ('iex $payload' -match $iex) $true
Check 'IEX after a pipe still matches'                      ('$c | IEX' -match $iex) $true
Check 'IEX after a semicolon still matches'                 ('$a=1;iex($b)' -match $iex) $true
Check 'the label is readable, not the regex' `
    (Get-ObfPatternLabel '\bIEX\b') 'IEX (Invoke-Expression alias)'

Write-Host ''
Write-Host ("ObfScan: {0} passed, {1} failed" -f $pass, $fail)
if ($fail -gt 0) { exit 1 }; exit 0
