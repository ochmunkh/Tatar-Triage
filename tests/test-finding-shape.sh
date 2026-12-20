#!/usr/bin/env bash
# TATAR Triage Toolkit (Linux) - the finding shape behind summary.txt's
# "... and N more of the same shape" line.
#
# Findings of one rule that differ only in a name, a path or a number have one
# shape; summary.txt prints the first three and names the ids of the rest. It
# is PRESENTATION ONLY: the header counts, summary.json and findings.json keep
# every finding.
#
# The table is shared with the Windows edition through
# tests/fixtures/finding-shape-cases.tsv, so a row that passes here and fails
# in tests/Test-FindingShape.ps1 means the two editions have drifted.
#
# Run from the repo root:  bash tests/test-finding-shape.sh
COLLECTOR="${1:-$(dirname "$0")/../linux/tatar-linux.sh}"
CASES="${2:-$(dirname "$0")/fixtures/finding-shape-cases.tsv}"
pass=0; fail=0
eval "$(awk '/^SHAPE_AWK=/,/^'"'"'$/' "$COLLECTOR")"
eval "$(awk '/^finding_shape\(\)/,/^}/' "$COLLECTOR")"
echo "Lifted finding_shape from $(basename "$COLLECTOR")"
echo

while IFS=$'\t' read -r msg expect; do
    case "$msg" in ''|'#'*) continue ;; esac
    got="$(finding_shape "$msg")"
    if [ "$got" = "$expect" ]; then
        pass=$((pass+1)); printf '  PASS  %-60.60s -> %s\n' "$msg" "$got"
    else
        fail=$((fail+1)); printf '  FAIL  %-60.60s -> [%s] (expected [%s])\n' "$msg" "$got" "$expect"
    fi
done < "$CASES"

# An empty message has an empty shape (not a fixture row: an empty TSV field
# cannot survive `read -r`).
if [ -z "$(finding_shape "")" ]; then pass=$((pass+1)); echo "  PASS  an empty message has an empty shape"
else fail=$((fail+1)); echo "  FAIL  an empty message has a shape"; fi

echo
echo "finding shape: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
