#!/usr/bin/env bash
# TATAR Triage Toolkit (Linux) - file-system walks are bounded by time.
#
# The SUID walk of /, the temp-folder executable walk and the model-file walks
# run under `bounded` (timeout). A test double for timeout reports the limit
# as reached (exit 124) without running anything; the run must then say, in
# tatar.log and summary.json, which walk stopped - not read as complete. A
# normal run raises none of these notes. The Windows side is in
# tests/Test-LogFixes.ps1 (L6).
#
# Run from the repo root:  bash tests/test-walk-budget.sh
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
pass=0; fail=0
check() { if [ "$2" = 0 ]; then pass=$((pass+1)); echo "  PASS  $1"; else fail=$((fail+1)); echo "  FAIL  $1"; fi; }

mkdir -p "$T/bin"
printf '#!/bin/sh\nexit 124\n' > "$T/bin/timeout"; chmod +x "$T/bin/timeout"

TATAR_TEST_BIN="$T/bin" bash "$ROOT/linux/tatar-linux.sh" --modules suid,indicators --silent --output "$T/slow" >/dev/null 2>&1
d="$(ls -d "$T"/slow/*/ 2>/dev/null | head -n1)"
grep -q 'SUID/SGID walk of / stopped after 60 seconds' "$d/tatar.log" 2>/dev/null; check "suid: a walk that hit its limit is named in the log" $?
grep -q 'stopped after 60 seconds' "$d/summary.json" 2>/dev/null; check "suid: and in summary.json" $?
grep -q 'executable walk of /tmp stopped after 30 seconds' "$d/tatar.log" 2>/dev/null; check "indicators: the /tmp walk that hit its limit is named" $?

# A double that never stops the walk: whether a real walk of / finishes in
# 60 seconds depends on the machine (a CI runner once took 62), and this case
# is about the run not naming a limit it never hit.
mkdir -p "$T/bin2"
printf '#!/bin/sh\nshift\nexec "$@"\n' > "$T/bin2/timeout"; chmod +x "$T/bin2/timeout"
TATAR_TEST_BIN="$T/bin2" bash "$ROOT/linux/tatar-linux.sh" --modules suid,indicators --silent --output "$T/ok" >/dev/null 2>&1
d="$(ls -d "$T"/ok/*/ 2>/dev/null | head -n1)"
[ -n "$d" ] && ! grep -q 'stopped after [0-9]* seconds' "$d/tatar.log"; check "a normal run names no stopped walk" $?

echo
echo "walk budget: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
