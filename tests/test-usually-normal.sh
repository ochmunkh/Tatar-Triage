#!/usr/bin/env bash
# TATAR Triage Toolkit (Linux) - the "usually normal" reading group.
#
# Findings that a machine nobody has touched shows anyway (docs/EXPECTED.md)
# are listed apart from the ones worth a look. It is a reading order, NOT a
# severity and NOT a suppression: the finding keeps its severity and stays in
# findings.json either way.
#
# The table is shared with the Windows edition through
# tests/fixtures/usually-normal-cases.tsv, so a row that passes here and fails
# in tests/Test-UsuallyNormal.ps1 means the two editions have drifted.
#
# Run from the repo root:  bash tests/test-usually-normal.sh
COLLECTOR="${1:-$(dirname "$0")/../linux/tatar-linux.sh}"
CASES="${2:-$(dirname "$0")/fixtures/usually-normal-cases.tsv}"
pass=0; fail=0
eval "$(awk '/^map_usually_normal\(\)/,/^}/' "$COLLECTOR")"
echo "Lifted map_usually_normal from $(basename "$COLLECTOR")"
echo

while IFS=$'\t' read -r sev msg expect note; do
    case "$sev" in ''|'#'*) continue ;; esac
    got="$(map_usually_normal "$sev" "$msg")"
    if [ "$got" = "$expect" ]; then
        pass=$((pass+1))
        printf '  PASS  %-6s %-72.72s -> %s\n' "$sev" "$msg" "$got"
    else
        fail=$((fail+1))
        printf '  FAIL  %-6s %-72.72s -> %s (expected %s) %s\n' "$sev" "$msg" "$got" "$expect" "$note"
    fi
done < "$CASES"

# The invariant that matters most: nothing High is ever filed as normal.
for m in "sudoers grants NOPASSWD in x" "3 kernel modules are out-of-tree or unsigned" \
         "Suspicious pattern 'x' in y" "root has authorized_keys"; do
    if [ "$(map_usually_normal High "$m")" = "false" ]; then
        pass=$((pass+1)); echo "  PASS  High is never usually normal: ${m:0:48}"
    else
        fail=$((fail+1)); echo "  FAIL  High was filed as usually normal: $m"
    fi
done

# An empty message: not a fixture row, because an empty TSV field cannot
# survive `read -r`.
if [ "$(map_usually_normal Review "")" = "false" ]; then
    pass=$((pass+1)); echo "  PASS  an empty message is never usually normal"
else
    fail=$((fail+1)); echo "  FAIL  an empty message was filed as usually normal"
fi

echo
echo "usually normal: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
