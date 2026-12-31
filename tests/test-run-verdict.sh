#!/usr/bin/env bash
# run_verdict (Linux edition): the summary's Verdict line. The cases are shared
# with tests/Test-RunVerdict.ps1 through tests/fixtures/run-verdict-cases.tsv,
# so the two editions cannot drift apart in wording.
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
eval "$(awk '/^run_verdict\(\) \{/{f=1} f{print} f&&/^\}/{exit}' "$ROOT/linux/tatar-linux.sh")"
pass=0; fail=0
while IFS=$'\t' read -r h q r t want; do
    case "$h" in ''|\#*) continue ;; esac
    want="${want//\{ALL\}/--all}"
    got="$(run_verdict "$h" "$q" "$r" "$t")"
    if [ "$got" = "$want" ]; then pass=$((pass+1)); echo "  PASS  high=$h quick=$q"
    else fail=$((fail+1)); echo "  FAIL  high=$h quick=$q  got [$got]"; fi
done < "$ROOT/tests/fixtures/run-verdict-cases.tsv"
echo "run verdict: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
