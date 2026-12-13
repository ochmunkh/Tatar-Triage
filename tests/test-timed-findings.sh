#!/usr/bin/env bash
# TATAR Triage Toolkit (Linux) - the TIMED FINDINGS section of summary.txt.
#
# timed_findings reads the processed findings file and prints the active
# findings that name a UTC time, oldest first. Only a time marked Z or UTC is
# taken; a bare date, a suppressed finding and a finding with no time are not.
# The Windows edition's Get-FindingTime is held to the same cases in
# tests/Test-FindingTime.ps1.
#
# Run from the repo root:  bash tests/test-timed-findings.sh
COLLECTOR="${1:-$(dirname "$0")/../linux/tatar-linux.sh}"
FSEP=$'\037'
pass=0; fail=0
eval "$(awk '/^timed_findings\(\)/,/^}/' "$COLLECTOR")"
echo "Lifted timed_findings from $(basename "$COLLECTOR")"; echo

check() {  # check LABEL GOT WANT
    if [ "$2" = "$3" ]; then pass=$((pass+1)); printf '  PASS  %s\n' "$1"
    else fail=$((fail+1)); printf '  FAIL  %s\n        got:  [%s]\n        want: [%s]\n' "$1" "$2" "$3"; fi
}
row() {  # row ID SEV MSG DET SUPPRESSED -> one processed-findings record
    printf '%s\037%s\037cat\037%s\037%s\037\0370.4\037%s\037\037false\037mod\037x\037\037\037\037c\n' "$1" "$2" "$3" "$4" "$5"
}

in="$( { row TTR-F-001 High 'Service installed: x (event 7045 at 2026-12-12 09:06 UTC)' 'ImagePath = /tmp/x' false
         row TTR-F-002 Review 'User added to Administrators' 'at 2026-11-08T12:55:28Z by WORKGROUP' false
         row TTR-F-003 High 'no time in this one' 'nothing' false
         row TTR-F-004 High 'Suppressed one at 2025-01-01T00:00:00Z' 'x' true
         row TTR-F-005 Review 'a bare date 2026-12-01 is not a time' 'x' false
         row TTR-F-006 Review 'Detected' 'first 2026-12-10T08:00:00.123Z, last 2026-12-11T08:00:00Z' false
       } | timed_findings)"

check 'three timed, active findings are listed' "$(printf '%s\n' "$in" | grep -c .)" 3
check 'oldest first: the 2026-11-08 one leads' "$(printf '%s\n' "$in" | head -1 | cut -d"$FSEP" -f1,3)" "2026-11-08T12:55Z${FSEP}TTR-F-002"
check 'a time written with a space and UTC is normalised' "$(printf '%s\n' "$in" | grep TTR-F-001 | cut -d"$FSEP" -f1)" '2026-12-12T09:06Z'
check 'the first time in the text is the one taken' "$(printf '%s\n' "$in" | grep TTR-F-006 | cut -d"$FSEP" -f1)" '2026-12-10T08:00Z'
check 'a suppressed finding is not listed' "$(printf '%s\n' "$in" | grep -c TTR-F-004)" 0
check 'a bare date is not a time' "$(printf '%s\n' "$in" | grep -c TTR-F-005)" 0
check 'a finding with no time is not listed' "$(printf '%s\n' "$in" | grep -c TTR-F-003)" 0
check 'the severity travels with it' "$(printf '%s\n' "$in" | grep TTR-F-001 | cut -d"$FSEP" -f2)" High

echo
echo "timed findings: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
