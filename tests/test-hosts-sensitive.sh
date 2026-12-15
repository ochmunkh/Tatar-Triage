#!/usr/bin/env bash
# TATAR Triage Toolkit (Linux) - hosts sensitive-name tests.
#
# hosts_sensitive returns the names on a hosts line that belong to a
# government, military, bank or e-signature service. The Windows twin
# Get-HostsSensitiveName is held to the same file in
# tests/Test-HostsSensitive.ps1: tests/fixtures/hosts-sensitive-cases.tsv.
#
# Run from the repo root:  bash tests/test-hosts-sensitive.sh
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
eval "$(sed -n '/^hosts_sensitive() {/,/^}/p' "$ROOT/linux/tatar-linux.sh")"
type hosts_sensitive >/dev/null 2>&1 || { echo "FAIL  hosts_sensitive not found"; exit 1; }
pass=0; fail=0
while IFS="$(printf '\t')" read -r line want || [ -n "$line" ]; do
    case "$line" in ''|'#'*) continue ;; esac
    got="$(hosts_sensitive "$line")"
    if [ "$got" = "$want" ]; then pass=$((pass+1)); echo "  PASS  $line -> [$got]"
    else fail=$((fail+1)); echo "  FAIL  $line -> [$got], expected [$want]"; fi
done < "$ROOT/tests/fixtures/hosts-sensitive-cases.tsv"
echo
echo "hosts sensitive names: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
