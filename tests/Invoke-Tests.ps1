<#
    TATAR Triage Toolkit - contract tests (Windows edition).

    Black-box: runs the collector with controlled allowlist / IOC fixtures and
    asserts the OUTPUT CONTRACT (summary.json). No test touches the collector's
    internals, so these tests keep working across refactors.

    Run from the repo root:
        pwsh       -NoProfile -File tests/Invoke-Tests.ps1   # PowerShell 7, any OS
        powershell -NoProfile -File tests\Invoke-Tests.ps1   # Windows PowerShell 5.1

    Exit code: 0 = all assertions passed, 1 = at least one failed.
#>
#Requires -Version 5.1
param(
    [string]$Collector = (Join-Path $PSScriptRoot '..\Tatar.ps1'),
    [string]$Modules   = 'sysinfo,network,users',
    [string]$Schema    = (Join-Path $PSScriptRoot '..\schema\summary.schema.json')
)

# The collector is spawned as a child process. Hardcoding "powershell" pins the
# suite to Windows PowerShell 5.1, so it cannot run under PowerShell 7 or on a
# non-Windows host -- which is also what stops CI from running it anywhere but a
# Windows runner. Reuse whichever host is running this file.
$TempRoot = [System.IO.Path]::GetTempPath()
$PwshHost = if ($PSVersionTable.PSEdition -eq 'Core') { (Get-Process -Id $PID).Path } else { 'powershell' }


$ErrorActionPreference = 'Continue'
$script:PassCount = 0
$script:FailCount = 0
$Fixtures = Join-Path $PSScriptRoot 'fixtures'

function Check {
    param([string]$Name, [bool]$Ok, [string]$Detail = '')
    if ($Ok) { $script:PassCount++; Write-Host ("  PASS  " + $Name) -ForegroundColor Green }
    else     { $script:FailCount++; Write-Host ("  FAIL  " + $Name + "  " + $Detail) -ForegroundColor Red }
}

function Invoke-Collector {
    param([string]$Label, [string[]]$Extra = @())
    $root = Join-Path $TempRoot ('tatar-test-' + $Label + '-' + (Get-Random))
    $argList = @('-Modules', $Modules, '-Silent', '-OutputPath', $root) + $Extra
    & $PwshHost -NoProfile -File $Collector @argList | Out-Null
    $code = $LASTEXITCODE
    $dir  = Get-ChildItem $root -Directory -ErrorAction SilentlyContinue | Select-Object -First 1
    $path = $null; if ($dir) { $path = $dir.FullName }
    [pscustomobject]@{ Label = $Label; ExitCode = $code; Dir = $path; Root = $root }
}

function Get-Summary {
    param($Run)
    if (-not $Run.Dir) { return $null }
    $f = Join-Path $Run.Dir 'summary.json'
    if (-not (Test-Path $f)) { return $null }
    try { return (Get-Content $f -Raw -Encoding UTF8 | ConvertFrom-Json) } catch { return $null }
}

# ---- the output contract every run must satisfy -------------------------------
function Assert-Contract {
    # $Run is optional and carries the output directory. Some assertions have
    # to read the FILE rather than the parsed object: pwsh's ConvertFrom-Json
    # turns an ISO-8601 string into a [datetime] while Windows PowerShell 5.1
    # leaves it a string, so a check written against the object passes on one
    # host and fails on the other - and neither tells you what the consumer
    # actually received.
    param($S, [string]$Label, $Run = $null)
    # A malformed Check argument once made three assertions ERROR instead of
    # run, and the suite still printed "0 failed" with a quietly smaller total.
    # An assertion that vanishes is worse than one that fails, so the error
    # stream is watched for the length of the contract block.
    $errAtEntry = $Error.Count
    Check "$Label : summary.json parses"            ($null -ne $S)
    if ($null -eq $S) { return }

    Check "$Label : schemaVersion is 1.11"          ($S.schemaVersion -eq '1.11') "got '$($S.schemaVersion)'"
    # moduleStatus: one well-formed entry for every module that was asked for.
    $msNames = @($S.moduleStatus | ForEach-Object { [string]$_.module })
    $missingMs = @($S.modulesRun | Where-Object { $msNames -notcontains [string]$_ })
    Check "$Label : moduleStatus lists every module in modulesRun" (($S.PSObject.Properties.Name -contains 'moduleStatus') -and $missingMs.Count -eq 0) "missing: $($missingMs -join ',')"
    $badMs = @($S.moduleStatus | Where-Object { @('ok','warn','failed','skipped') -notcontains [string]$_.status -or $_.seconds -isnot [ValueType] -or $_.errors -isnot [ValueType] })
    Check "$Label : moduleStatus entries are well formed" ($badMs.Count -eq 0) "bad: $(@($badMs | ForEach-Object { $_.module }) -join ',')"
    Check "$Label : version is SemVer"              ($S.version -match '^\d+\.\d+\.\d+$') "got '$($S.version)'"
    Check "$Label : platform is windows"            ($S.platform -eq 'windows')

    $hasFindings = $S.PSObject.Properties.Name -contains 'findings'
    Check "$Label : findings key present"           $hasFindings
    if (-not $hasFindings) { return }

    $f = @($S.findings)
    Check "$Label : findings is a list, never null" ($S.findings -is [System.Collections.IEnumerable] -and $S.findings -isnot [string]) `
          $(if ($null -eq $S.findings) { 'null' } else { $S.findings.GetType().Name })
    Check "$Label : counts add up (active + suppressed = findings)" `
          (($S.activeFindingsCount + $S.suppressedCount) -eq $f.Count) `
          "active=$($S.activeFindingsCount) suppressed=$($S.suppressedCount) findings=$($f.Count)"
    Check "$Label : findingsCount matches array"    ($S.findingsCount -eq $f.Count) `
          "findingsCount=$($S.findingsCount) array=$($f.Count)"

    # A requested module that never ran must be visible to the pipeline, not
    # only to whoever reads the log.
    # A module that collected less than its header claims must be visible to
    # the pipeline, not only to whoever opens the log. Asserted unconditionally,
    # for the same reason as stats and modulesSkipped below.
    $hasLim = ($S.PSObject.Properties.Name -contains 'moduleLimitations') -and ($null -ne $S.moduleLimitations)
    Check "$Label : moduleLimitations is a list, never null" `
          ($hasLim -and $S.moduleLimitations -is [System.Collections.IEnumerable] -and $S.moduleLimitations -isnot [string]) `
          $(if (-not $hasLim) { 'missing or null' } else { $S.moduleLimitations.GetType().Name })
    $badLim = @(@($S.moduleLimitations) | Where-Object { [string]::IsNullOrWhiteSpace($_.limitation) })
    Check "$Label : every limitation says what was not done" ($badLim.Count -eq 0) (($badLim | ForEach-Object { "$_" }) -join ',')

    $hasSkipped = $S.PSObject.Properties.Name -contains 'modulesSkipped'
    Check "$Label : modulesSkipped key present"     $hasSkipped
    # Asserted unconditionally. Guarding it with "if the key exists" is the
    # silent-skip shape this project keeps finding: a producer that drops the
    # key would have made the assertion disappear instead of fail.
    Check "$Label : modulesSkipped is a list, never null" `
          ($hasSkipped -and $S.modulesSkipped -is [System.Collections.IEnumerable] -and $S.modulesSkipped -isnot [string]) `
          $(if (-not $hasSkipped) { 'key missing' } else { "$($S.modulesSkipped.GetType().Name)" })
    Check "$Label : nothing was skipped for a valid module list" (@($S.modulesSkipped).Count -eq 0) `
          ((@($S.modulesSkipped)) -join ',')

    # summary.json is the cross-platform contract: a counter is a NUMBER on every
    # platform and uses the one canonical key the schema names for that concept.
    # Same reason as modulesSkipped above: "stats is an object" is asserted
    # whether or not the key is there, so a missing stats block fails loudly
    # instead of taking the three checks below with it.
    $hasStats = ($S.PSObject.Properties.Name -contains 'stats') -and ($null -ne $S.stats)
    Check "$Label : stats is an object" $hasStats $(if ($hasStats) { '' } else { 'missing or null' })
    if ($hasStats) {
        $statProps = @($S.stats.PSObject.Properties)
        $quoted = @($statProps | Where-Object { $_.Value -is [string] -and $_.Value -match '^-?\d+$' } | ForEach-Object { $_.Name })
        Check "$Label : stats counters are JSON numbers, not strings" ($quoted.Count -eq 0) ($quoted -join ',')
        $canon = @()
        try { $canon = @((Get-Content $Schema -Raw | ConvertFrom-Json).properties.stats.'x-canonicalStatKeys') } catch { }
        Check "$Label : the schema declares x-canonicalStatKeys" ($canon.Count -gt 0)
        if ($canon.Count -gt 0) {
            $drifted = @($statProps | Where-Object { $canon -notcontains $_.Name } | ForEach-Object { $_.Name })
            Check "$Label : every stats key is the canonical cross-platform spelling" ($drifted.Count -eq 0) ($drifted -join ',')
        }
    }

    if ($f.Count -eq 0) { return }

    $ids = @($f | ForEach-Object { $_.id })
    Check "$Label : finding ids unique"             (($ids | Select-Object -Unique).Count -eq $ids.Count)
    Check "$Label : finding ids well formed"        (@($ids | Where-Object { $_ -notmatch '^TTR-F-\d{3,}$' }).Count -eq 0)

    $required = 'id','severity','category','message','confidence','suppressed','iocMatch'
    $missing  = @()
    foreach ($x in $f) { foreach ($k in $required) { if ($x.PSObject.Properties.Name -notcontains $k) { $missing += "$($x.id):$k" } } }
    Check "$Label : v2 fields on every finding"     ($missing.Count -eq 0) ($missing -join ',')
    $badRel = @($f | Where-Object { $_.PSObject.Properties.Name -notcontains 'relatedIds' -or @($_.relatedIds | Where-Object { $ids -notcontains $_ }).Count -gt 0 } | ForEach-Object { $_.id })
    Check "$Label : relatedIds on every finding name findings in this document" ($badRel.Count -eq 0) ($badRel -join ',')
    # ruleId: the stable id of the check, listed in schema/rules.json for this edition.
    $listed = @()
    try { $listed = @((Get-Content (Join-Path (Split-Path $Schema -Parent) 'rules.json') -Raw | ConvertFrom-Json).rules | Where-Object { $_.edition -eq 'windows' } | ForEach-Object { $_.id }) } catch { }
    $badRid = @($f | Where-Object { $listed -notcontains $_.ruleId } | ForEach-Object { "$($_.id):$($_.ruleId)" })
    Check "$Label : every finding carries a ruleId listed for this edition" ($badRid.Count -eq 0) ($badRid -join ',')

    $badSev = @($f | Where-Object { $_.severity -notin 'High','Review' })
    Check "$Label : severity is High or Review"     ($badSev.Count -eq 0) (($badSev | ForEach-Object { $_.severity }) -join ',')

    # 0.85 is the evidence-correlation rung: two findings from different
    # modules named the same path. The ladder is 0.4 Review, 0.7 High,
    # 0.85 correlated, 0.95 IOC-confirmed.
    $badConf = @($f | Where-Object { [double]$_.confidence -notin 0.4,0.7,0.85,0.95 })
    Check "$Label : confidence from the fixed set"  ($badConf.Count -eq 0) (($badConf | ForEach-Object { "$($_.id)=$($_.confidence)" }) -join ',')
    # A correlated finding must SAY which rule correlated it, otherwise 0.85 is
    # an unexplained number an analyst cannot audit.
    $badCorr = @($f | Where-Object { [double]$_.confidence -eq 0.85 -and $_.confidenceReason -notlike '*COR-*' })
    Check "$Label : a correlated finding names its correlation rule" ($badCorr.Count -eq 0) (($badCorr | ForEach-Object { $_.id }) -join ',')
    # Correlation links findings; it must never merge or invent one, so a
    # correlated finding still carries the severity its module gave it.
    $badCsev = @($f | Where-Object { [double]$_.confidence -eq 0.85 -and $_.severity -notin 'High','Review' })
    Check "$Label : a correlated finding keeps a collector severity" ($badCsev.Count -eq 0) (($badCsev | ForEach-Object { $_.id }) -join ',')

    # an IOC hit must always win: High, 0.95, not suppressed
    $badIoc = @($f | Where-Object { $_.iocMatch -and (($_.severity -ne 'High') -or ([double]$_.confidence -ne 0.95) -or $_.suppressed) })
    Check "$Label : IOC hit implies High/0.95/active" ($badIoc.Count -eq 0) (($badIoc | ForEach-Object { $_.id }) -join ',')

    # a suppressed finding must say why
    $badSup = @($f | Where-Object { $_.suppressed -and [string]::IsNullOrWhiteSpace($_.suppressReason) })
    Check "$Label : suppressed findings carry a reason" ($badSup.Count -eq 0) (($badSup | ForEach-Object { $_.id }) -join ',')

    # --- schema 1.3 evidence fields ---
    # Required on every finding even though the schema marks them optional:
    # optional is the promise to a CONSUMER, not a licence for the producer to
    # skip them. A field present nine times out of ten is worse than no field,
    # because a downstream rule written against it fails on the tenth. The
    # Linux harness asserts the same list, so the two editions cannot drift.
    # artifactClass is what a suppression or IOC rule aims at, so a finding
    # without one is a finding no rule can target precisely.
    $badAc = @($f | Where-Object { [string]::IsNullOrWhiteSpace($_.artifactClass) })
    Check "$Label : every finding carries an artifactClass" ($badAc.Count -eq 0) (($badAc | ForEach-Object { $_.id }) -join ',')
    # The vocabulary is LIFTED from the collector: a harness carrying its own
    # copy would pass while the shipped list was broken.
    $vsrc = [IO.File]::ReadAllText((Join-Path $PSScriptRoot '..\Tatar.ps1'))
    $vm = [regex]::Match($vsrc, '\$script:ArtifactClasses\s*=\s*@\((.*?)\)', 'Singleline')
    $vocab = @([regex]::Matches($vm.Groups[1].Value, "'([^']+)'") | ForEach-Object { $_.Groups[1].Value })
    $badV = @($f | Where-Object { $_.artifactClass -and ($vocab -notcontains $_.artifactClass) })
    Check "$Label : artifactClass comes from the declared vocabulary" ($badV.Count -eq 0) (($badV | ForEach-Object { "$($_.id)=$($_.artifactClass)" }) -join ',')
    $req13   = 'confidenceReason','iocIndicator','module','collected_at','paths'
    $names13 = @($f | ForEach-Object { $_.PSObject.Properties.Name })
    $missing13 = @()
    foreach ($x in $f) {
        $have = @($x.PSObject.Properties.Name)
        foreach ($k in $req13) { if ($have -notcontains $k) { $missing13 += "$($x.id):$k" } }
    }
    Check "$Label : schema 1.3 fields on every finding" ($missing13.Count -eq 0) ($missing13 -join ',')

    $badPaths = @($f | Where-Object { $null -eq $_.paths -or -not ($_.paths -is [array] -or $_.paths -is [System.Collections.IEnumerable]) })
    Check "$Label : paths is a list, never null"    ($badPaths.Count -eq 0) (($badPaths | ForEach-Object { $_.id }) -join ',')

    # paths[] is what the allowlist engine can reach, so a path/publisher/hash
    # suppression that names no path cannot be audited at all.
    $unauditable = @($f | Where-Object {
        $_.suppressed -and ("$($_.suppressReason)" -match '^(allowlist path|signed:|allowlist hash)') -and (@($_.paths).Count -eq 0)
    })
    Check "$Label : a path-based suppression names the paths it covers" ($unauditable.Count -eq 0) (($unauditable | ForEach-Object { $_.id }) -join ',')

    $badCr = @($f | Where-Object { [string]::IsNullOrWhiteSpace($_.confidenceReason) })
    Check "$Label : every finding says why it has that confidence" ($badCr.Count -eq 0) (($badCr | ForEach-Object { $_.id }) -join ',')

    # The flag and the indicator must agree in BOTH directions: an indicator
    # with iocMatch false would be a lie, and an IOC hit with no indicator is
    # the gap schema 1.3 exists to close.
    $badInd = @($f | Where-Object { [bool]$_.iocMatch -ne -not [string]::IsNullOrWhiteSpace($_.iocIndicator) })
    Check "$Label : iocIndicator is set exactly when iocMatch is true" ($badInd.Count -eq 0) (($badInd | ForEach-Object { "$($_.id)(match=$($_.iocMatch),ind='$($_.iocIndicator)')" }) -join ',')

    $badMod = @($f | Where-Object { [string]::IsNullOrWhiteSpace($_.module) })
    Check "$Label : every finding names the module that raised it" ($badMod.Count -eq 0) (($badMod | ForEach-Object { $_.id }) -join ',')

    # Asserted against the raw document, which is what a SIEM ingests.
    $jsonPath = if ($Run -and $Run.Dir) { Join-Path $Run.Dir 'summary.json' } else { $null }
    if ($jsonPath -and (Test-Path $jsonPath)) {
        $rawTxt = Get-Content $jsonPath -Raw -Encoding UTF8
        $tsVals = @([regex]::Matches($rawTxt, '"collected_at"\s*:\s*"([^"]*)"') | ForEach-Object { $_.Groups[1].Value })
        Check "$Label : collected_at present in the raw document" ($tsVals.Count -eq @($f).Count) "found $($tsVals.Count) for $(@($f).Count) finding(s)"
        $badTs = @($tsVals | Where-Object { $_ -notmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$' })
        Check "$Label : collected_at is ISO 8601 UTC" ($badTs.Count -eq 0) ($badTs -join ',')
    } else {
        Check "$Label : collected_at is ISO 8601 UTC" $false 'output directory unavailable'
    }

    # The document a SIEM ingests has to START with the JSON. Out-File
    # -Encoding UTF8 writes a BOM on Windows PowerShell 5.1 and none on pwsh 7,
    # and a BOM is not valid JSON text to a strict parser - Python's json.load
    # refuses the file. CI runs pwsh, so this went unnoticed for three releases;
    # the assertion reads raw bytes rather than trusting the edition it runs on.
    if ($jsonPath -and (Test-Path $jsonPath)) {
        # [IO.File]::ReadAllBytes, not Get-Content -Encoding Byte: that
        # parameter value exists only on Windows PowerShell 5.1 and throws on
        # pwsh 7, which is the very edition split this assertion is about. The
        # first version of this check made that mistake and CI caught it -
        # through the "every contract check ran without an error" assertion,
        # which is exactly the vanished-assertion case that guard exists for.
        $firstBytes = @()
        try { $firstBytes = [System.IO.File]::ReadAllBytes($jsonPath) } catch {}
        $hasBom = ($firstBytes.Count -ge 3 -and $firstBytes[0] -eq 0xEF -and $firstBytes[1] -eq 0xBB -and $firstBytes[2] -eq 0xBF)
        Check "$Label : the document has no UTF-8 BOM" (-not $hasBom) $(if ($hasBom) { 'starts with EF BB BF' } else { '' })
    }

    # One timestamp format, document-wide. The two editions disagreed until 1.4
    # - local time with an offset here, Z on Linux - and a 1.3 document carried
    # both shapes at once: collected_at in Z beside generated with an offset.
    # Read as text, because a parser that turns these into [datetime] erases
    # the very thing being asserted.
    if ($jsonPath -and (Test-Path $jsonPath)) {
        $rawTxt2 = Get-Content $jsonPath -Raw -Encoding UTF8
        $tsBad = @()
        foreach ($k in 'started','finished','generated') {
            $m = [regex]::Match($rawTxt2, '"' + $k + '"\s*:\s*"([^"]*)"')
            if ($m.Success -and $m.Groups[1].Value -notmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$') {
                $tsBad += "$k=$($m.Groups[1].Value)"
            }
        }
        Check "$Label : started/finished/generated are ISO 8601 UTC" ($tsBad.Count -eq 0) ($tsBad -join ',')
    } else {
        Check "$Label : the document has no UTF-8 BOM" $false 'output directory unavailable'
    }

    Check "$Label : every contract check ran without an error" ($Error.Count -eq $errAtEntry) `
          $(if ($Error.Count -ne $errAtEntry) { "$($Error.Count - $errAtEntry) error(s), newest: $($Error[0])" } else { '' })
}

function Get-IocFindings { param($S) @(@($S.findings) | Where-Object { $_.iocMatch -or $_.category -eq 'ioc' }) }

Write-Host ''
Write-Host 'TATAR Triage - Windows contract tests' -ForegroundColor Cyan
Write-Host ("collector: " + (Resolve-Path $Collector).Path)
Write-Host ''

# T1 - baseline run, no allowlist / no IOC
Write-Host 'T1  baseline run (no allowlist, no IOC)'
$t1 = Invoke-Collector 't1'
Check 'T1 : exit code is 0 or 2' ($t1.ExitCode -in 0,2) "got $($t1.ExitCode)"
$s1 = Get-Summary $t1
Assert-Contract $s1 'T1' $t1
# The two documents one run writes must agree about which schema they are.
# v1.5.0 shipped with summary.json saying 1.5 and findings.json still saying
# 1.4: both validated, because the schema accepts either, and both harnesses
# only ever looked at summary.json.
# $s1 is the PARSED summary, not a path - Get-Summary returns the object. The
# run directory comes from $t1.Dir. The first version of this used
# Split-Path on $s1, which made both sides empty and the comparison pass
# vacuously on 5.1 while failing on pwsh: a check that cannot fail is worse
# than no check, and this one nearly shipped as one.
$fj1 = if ($t1.Dir) { Join-Path $t1.Dir 'findings.json' } else { $null }
$fv1 = if ($fj1 -and (Test-Path $fj1)) { (Get-Content $fj1 -Raw | ConvertFrom-Json).schemaVersion } else { '(missing)' }
$sv1 = if ($s1) { [string]$s1.schemaVersion } else { '(missing)' }
Check "T1 : summary.json and findings.json declare the same schemaVersion" ($fv1 -eq $sv1 -and $sv1 -ne '(missing)') "summary=$sv1 findings=$fv1"
$ioc1 = @(Get-IocFindings $s1)
Check 'T1 : no IOC findings without an IOC feed' ($ioc1.Count -eq 0) "got $($ioc1.Count)"
# summary.txt tells the analyst to grep the log for FAILED, so a clean run must
# not contain one - and the log must exist at all.
$log1 = if ($t1.Dir) { Get-Content (Join-Path $t1.Dir 'tatar.log') -Raw -ErrorAction SilentlyContinue } else { '' }
Check 'T1 : the execution log was written' (-not [string]::IsNullOrWhiteSpace($log1))
Check 'T1 : a healthy run logs no FAILED module' (([regex]::Matches([string]$log1, 'FAILED')).Count -eq 0)
# The manifest is the chain-of-custody artifact: if it cannot be verified, it is
# decoration. It used to hash the consolidated report BEFORE the collector
# appended its last line, so one entry was permanently wrong.
$man1 = if ($t1.Dir) { Join-Path $t1.Dir 'manifest_sha256.txt' } else { $null }
Check 'T1 : the manifest was written' ([bool]($man1 -and (Test-Path $man1)))
if ($man1 -and (Test-Path $man1)) {
    $bad = @()
    foreach ($line in [IO.File]::ReadAllLines($man1)) {
        if ($line.Trim() -eq '') { continue }
        $parts = $line -split '  ', 2
        if ($parts.Count -ne 2) { $bad += "malformed: $line"; continue }
        $rel = ($parts[1] -replace '^\./', '') -replace '/', '\'
        $p   = Join-Path $t1.Dir $rel
        if (-not (Test-Path -LiteralPath $p)) { $bad += "missing: $rel"; continue }
        if ((Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLower() -ne $parts[0].ToLower()) { $bad += "changed after hashing: $rel" }
    }
    Check 'T1 : every manifest hash still matches its file' ($bad.Count -eq 0) ((@($bad) | Select-Object -First 2) -join '; ')
    # The manifest cannot hash itself, so its digest is written beside it.
    $side1 = Join-Path $t1.Dir 'manifest_sha256.txt.sha256'
    $sideOk = $false; $sideGot = '(missing)'
    if (Test-Path -LiteralPath $side1) {
        $sideGot = ([IO.File]::ReadAllText($side1)).Trim()
        $sideOk = ($sideGot -eq ("{0}  manifest_sha256.txt" -f (Get-FileHash -LiteralPath $man1 -Algorithm SHA256).Hash.ToLower()))
    }
    Check 'T1 : manifest_sha256.txt.sha256 holds the manifest digest in sha256sum format' $sideOk "got '$sideGot'"
}

# T2 - IOC feed of PARTIAL tokens that must NOT match (boundary test)
#      127.0.0    is a prefix of 127.0.0.1   -> must not match
#      ocalhost   is inside  localhost       -> must not match
#      vchost.exe is inside  svchost.exe     -> must not match
Write-Host ''
Write-Host 'T2  IOC feed with partial tokens (must not match)'
$t2 = Invoke-Collector 't2' @('-IOCFile', (Join-Path $Fixtures 'ioc-negative.json'))
Check 'T2 : exit code is 0 or 2' ($t2.ExitCode -in 0,2) "got $($t2.ExitCode)"
$s2 = Get-Summary $t2
Assert-Contract $s2 'T2' $t2
$ioc2 = @(Get-IocFindings $s2)
Check 'T2 : partial IOC tokens raise no finding' ($ioc2.Count -eq 0) `
      ("matched: " + (($ioc2 | ForEach-Object { $_.message }) -join ' | '))

# T3 - IOC feed with a value that is certain to be present (mechanism works)
Write-Host ''
Write-Host 'T3  IOC feed with a whole token (must match)'
$t3 = Invoke-Collector 't3' @('-IOCFile', (Join-Path $Fixtures 'ioc-positive.json'), '-CaseId', 'TATAR-IOC-PROBE-4711')
$s3 = Get-Summary $t3
Assert-Contract $s3 'T3' $t3
$ioc3 = @(Get-IocFindings $s3)
Check 'T3 : whole IOC token is detected' ($ioc3.Count -ge 1) "got $($ioc3.Count)"

# T4 - malformed allowlist + malformed IOC json: warn and carry on, never crash
Write-Host ''
Write-Host 'T4  malformed allowlist and IOC files'
$t4 = Invoke-Collector 't4' @('-Allowlist', (Join-Path $Fixtures 'allowlist-malformed.json'),
                              '-IOCFile',   (Join-Path $Fixtures 'ioc-malformed.json'))
Check 'T4 : run still completes (exit 0 or 2)' ($t4.ExitCode -in 0,2) "got $($t4.ExitCode)"
$s4 = Get-Summary $t4
Assert-Contract $s4 'T4' $t4

# T5 - a path that does not exist must NOT be skipped in silence. Reading
# "no active findings" while the IOC feed never ran is the failure mode this
# whole test file exists to prevent, so it is asserted, not assumed.
Write-Host ''
Write-Host 'T5  missing allowlist and IOC paths are reported, not ignored'
$t5 = Invoke-Collector 't5' @('-Allowlist', (Join-Path $Fixtures 'does-not-exist.json'),
                              '-IOCFile',   (Join-Path $Fixtures 'also-missing.json'))
Check 'T5 : unreadable feed paths force the error exit code' ($t5.ExitCode -eq 2) "got $($t5.ExitCode)"
$s5 = Get-Summary $t5
Assert-Contract $s5 'T5' $t5
Check 'T5 : the run records the errors' ($s5.errorsLogged -ge 2) "got $($s5.errorsLogged)"
$log5 = if ($t5.Dir) { Get-Content (Join-Path $t5.Dir 'tatar.log') -Raw -ErrorAction SilentlyContinue } else { '' }
Check 'T5 : the log names both files as NOT applied' (([regex]::Matches($log5, 'NOT applied')).Count -ge 2)

# T6 - a value-taking flag whose value is missing used to consume the NEXT FLAG
#      (or nothing): '-OutputPath -CaseId IR-1' created a directory literally
#      called '-CaseId' and dropped the case id from the chain of custody.
Write-Host ''
Write-Host 'T6  a value-taking flag with no value is a usage error'
& $PwshHost -NoProfile -File $Collector -Modules $Modules -Silent -OutputPath | Out-Null
Check 'T6 : -OutputPath with no value exits 1' ($LASTEXITCODE -eq 1) "got $LASTEXITCODE"
& $PwshHost -NoProfile -File $Collector -Modules $Modules -Silent -OutputPath -CaseId IR-T6 | Out-Null
Check 'T6 : -OutputPath followed by another flag exits 1' ($LASTEXITCODE -eq 1) "got $LASTEXITCODE"
& $PwshHost -NoProfile -File $Collector -Silent -Modules | Out-Null
Check 'T6 : -Modules with no value exits 1' ($LASTEXITCODE -eq 1) "got $LASTEXITCODE"
Check 'T6 : no evidence folder was created for the flag name' (-not (Test-Path -LiteralPath (Join-Path (Get-Location).Path '-CaseId')))

# T7 - an unknown option used to be a console-only warning that -Silent
#      swallowed, and an unknown module name only warned: both exited 0, so a
#      run that collected a quarter of what was asked looked clean.
Write-Host ''
Write-Host 'T7  unknown option and unknown module are recorded, not swallowed'
$t7 = Invoke-Collector 't7' @('-TatarBogusFlag', '-Modules', 'sysinfo,notamodule')
Check 'T7 : unknown option / module force the error exit code' ($t7.ExitCode -eq 2) "got $($t7.ExitCode)"
$log7 = if ($t7.Dir) { Get-Content (Join-Path $t7.Dir 'tatar.log') -Raw -ErrorAction SilentlyContinue } else { '' }
Check 'T7 : the log names the unknown option' ([string]$log7 -match 'TatarBogusFlag')
Check 'T7 : the log names the unknown module' ([string]$log7 -match 'notamodule')
$s7 = Get-Summary $t7
Check 'T7 : summary.json reports the skipped module' ((@($s7.modulesSkipped) -join ',') -eq 'notamodule') `
      ("modulesSkipped=" + (@($s7.modulesSkipped) -join ','))

# T8 - the preview has to resolve the plan WITHOUT touching the disk: on a
#      forensic collector the first write is itself evidence-destroying, and
#      -CollectHives / -MemoryDump are documented as EDR-triggering.
Write-Host ''
Write-Host 'T8  -DryRun resolves the plan and writes nothing'
$root8 = Join-Path $TempRoot ('tatar-test-t8-' + (Get-Random))
$out8  = & $PwshHost -NoProfile -File $Collector -All -DryRun -OutputPath $root8 -Allowlist (Join-Path $Fixtures 'does-not-exist.json') 2>&1 | Out-String
Check 'T8 : -DryRun exits 0' ($LASTEXITCODE -eq 0) "got $LASTEXITCODE"
Check 'T8 : -DryRun creates no output directory' (-not (Test-Path $root8))
Check 'T8 : the preview names the resolved output dir' ($out8 -match [regex]::Escape($root8))
Check 'T8 : the preview names the module count and order' ($out8 -match '\d+ module\(s\) in this order')
Check 'T8 : the preview reports an unreadable feed before collecting' ($out8 -match 'NOT READABLE')

# cleanup
foreach ($r in @($t1,$t2,$t3,$t4,$t5,$t7)) { if ($r -and $r.Root -and (Test-Path $r.Root)) { Remove-Item $r.Root -Recurse -Force -ErrorAction SilentlyContinue } }
if ($root8 -and (Test-Path $root8)) { Remove-Item $root8 -Recurse -Force -ErrorAction SilentlyContinue }

Write-Host ''
Write-Host ("RESULT  passed: {0}  failed: {1}" -f $script:PassCount, $script:FailCount) -ForegroundColor $(if ($script:FailCount) { 'Red' } else { 'Green' })
if ($script:FailCount -gt 0) { exit 1 } else { exit 0 }
