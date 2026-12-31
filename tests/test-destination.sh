#!/usr/bin/env bash
# TATAR Triage Toolkit - destinations that mean something on their own
# (Linux edition): mining pools, the Telegram bot API and file-drop sites,
# tunnel endpoints, Tor. dest_label is lifted out of the collector by text and
# held to the case table the Windows tests use.
#
# Run from the repo root:  bash tests/test-destination.sh
# Exit code: 0 = all cases passed, 1 = at least one failed.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
COLLECTOR="${1:-$HERE/../linux/tatar-linux.sh}"
FN="$(awk '$0 ~ "^dest_label\\(\\) \\{" { grab = 1 } grab { print } grab && /^\}/ { exit }' "$COLLECTOR")"
case "$FN" in *"dest_label()"*) : ;; *) echo "FAIL  dest_label not found in $COLLECTOR"; exit 1 ;; esac
eval "$FN"
pass=0; fail=0
while IFS=$'\t' read -r name expect note; do
    case "$name" in '#'*|'') continue ;; esac
    if l="$(dest_label "$name")"; then got="${l%%|*}"; else got=none; fi
    if [ "$got" = "$expect" ]; then pass=$((pass+1)); printf '  PASS  %-7s %s\n' "$expect" "$note"
    else fail=$((fail+1)); printf '  FAIL  expected %s, got %s  --  %s (%s)\n' "$expect" "$got" "$note" "$name"; fi
done < "$HERE/fixtures/destination-cases.tsv"
echo
echo "destinations: $pass passed, $fail failed"
[ "$fail" -eq 0 ] || exit 1
exit 0
