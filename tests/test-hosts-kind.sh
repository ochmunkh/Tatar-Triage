#!/usr/bin/env bash
# TATAR Triage Toolkit (Linux) - what a custom hosts line DOES (roadmap #29).
#
# 'block' only stops a name resolving (0.0.0.0, any 127.x, ::1, ::), which is
# what an ad-blocking hosts file does; 'redirect' points the name at a machine
# that can answer (T1565.001). Both are reported - a blocking line also stops a
# machine reaching its own update server - they are only counted apart so the
# few that redirect are visible among fifty that do not.
#
# Shared with tests/Test-HostsKind.ps1 through
# tests/fixtures/hosts-kind-cases.tsv.
#
# Run from the repo root:  bash tests/test-hosts-kind.sh
COLLECTOR="${1:-$(dirname "$0")/../linux/tatar-linux.sh}"
CASES="${2:-$(dirname "$0")/fixtures/hosts-kind-cases.tsv}"
pass=0; fail=0
eval "$(awk '/^hosts_entry_kind\(\)/,/^}/' "$COLLECTOR")"
echo "Lifted hosts_entry_kind from $(basename "$COLLECTOR")"; echo

while IFS=$'\t' read -r line expect note; do
    case "$line" in '#'*) continue ;; esac
    [ -n "$expect" ] || continue
    got="$(hosts_entry_kind "$line")"
    if [ "$got" = "$expect" ]; then
        pass=$((pass+1)); printf '  PASS  %-44.44s -> %s\n' "$line" "$got"
    else
        fail=$((fail+1)); printf '  FAIL  %-44.44s -> %s (expected %s) %s\n' "$line" "$got" "$expect" "$note"
    fi
done < "$CASES"

# An empty line: not a fixture row, because an empty TSV field cannot survive
# `read -r`.
if [ "$(hosts_entry_kind "")" = block ]; then
    pass=$((pass+1)); echo "  PASS  an empty line is not a redirect"
else
    fail=$((fail+1)); echo "  FAIL  an empty line was called a redirect"
fi

# The property that matters: only a routable address is ever a redirect.
for a in 0.0.0.0 127.0.0.1 127.255.255.255 ::1 ::; do
    if [ "$(hosts_entry_kind "$a name.example")" = block ]; then pass=$((pass+1))
    else fail=$((fail+1)); echo "  FAIL  $a was called a redirect"; fi
done
echo "  PASS  no unroutable address is ever a redirect"
pass=$((pass+1))

echo
echo "hosts entry kind: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
