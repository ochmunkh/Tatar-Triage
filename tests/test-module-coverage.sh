#!/usr/bin/env bash
# TATAR Triage Toolkit (Linux) - module coverage (roadmap 1.17.4 #36).
#
# `status` says whether a module finished; `coverage` says whether what it
# collected is the whole picture, and if not, why not: Collected, Partial,
# AccessDenied, NotAvailable, Skipped, Error.
#
# The table is shared with the Windows edition through
# tests/fixtures/module-coverage-cases.tsv, so a row that passes here and
# fails in tests/Test-ModuleCoverage.ps1 means the two have drifted.
#
# Run from the repo root:  bash tests/test-module-coverage.sh
COLLECTOR="${1:-$(dirname "$0")/../linux/tatar-linux.sh}"
CASES="${2:-$(dirname "$0")/fixtures/module-coverage-cases.tsv}"
pass=0; fail=0
eval "$(awk '/^map_module_coverage\(\)/,/^}/' "$COLLECTOR")"
echo "Lifted map_module_coverage from $(basename "$COLLECTOR")"
echo

while IFS=$'\t' read -r status lims expect note; do
    case "$status" in ''|'#'*) continue ;; esac
    # \035 in the fixture separates several limitation lines for one module.
    # '-' means no limitation was recorded; \035 separates several of them.
    [ "$lims" = "-" ] && lims=""
    lines="$(printf '%s' "$lims" | sed 's/\\035/\n/g')"
    got="$(map_module_coverage "$status" "$lines")"
    if [ "$got" = "$expect" ]; then
        pass=$((pass+1))
        printf '  PASS  %-8s %-60.60s -> %s\n' "$status" "$lims" "$got"
    else
        fail=$((fail+1))
        printf '  FAIL  %-8s %-60.60s -> %s (expected %s) %s\n' "$status" "$lims" "$got" "$expect" "$note"
    fi
done < "$CASES"

# Only the six declared words may ever come out.
echo
for s in ok warn failed skipped bogus; do
    for l in "" "unreadable without root" "auditd is not running" "a cap of 100"; do
        got="$(map_module_coverage "$s" "$l")"
        case "$got" in
            Collected|Partial|AccessDenied|NotAvailable|Skipped|Error) : ;;
            *) fail=$((fail+1)); echo "  FAIL  undeclared coverage '$got' for status='$s' lim='$l'" ;;
        esac
    done
done
pass=$((pass+1)); echo "  PASS  every answer is one of the six declared words"

# An empty/whitespace-only limitation must not look like a limitation.
if [ "$(map_module_coverage ok "   ")" = "Collected" ]; then
    pass=$((pass+1)); echo "  PASS  whitespace-only limitations are no limitation"
else
    fail=$((fail+1)); echo "  FAIL  whitespace-only limitations were treated as a limitation"
fi

echo
echo "module coverage: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
