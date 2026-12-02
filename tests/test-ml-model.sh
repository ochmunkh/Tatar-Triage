#!/usr/bin/env bash
# TATAR Triage Toolkit - ML model file unit tests (Linux edition).
#
# The indicators module reads ML model files as bytes and never loads them:
# ml_model_kind says what a file is from its first bytes and its name, and
# ml_model_hit finds a pickle that calls a command-running function, or a
# chat template that reaches Python internals or carries command text. The
# case table is shared with tests/Test-MlModel.ps1 and writes bytes as
# escapes, so no real pickle or model file is stored in the repository. The
# rules and functions are lifted out of the collector by text: sourcing
# tatar-linux.sh would run a collection.
#
# Run from the repo root:  bash tests/test-ml-model.sh
# Exit code: 0 = all cases passed, 1 = at least one failed.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
COLLECTOR="${1:-$HERE/../linux/tatar-linux.sh}"
CASES="$HERE/fixtures/ml-model-cases.tsv"
RULES="$(grep -E '^ML_(PICKLE_MODS|PICKLE_FUNCS|TEMPLATE_HIGH|TEMPLATE_REVIEW)=' "$COLLECTOR")"
[ "$(printf '%s\n' "$RULES" | grep -c '^ML_')" -eq 4 ] || { echo "FAIL  the four ML_ rule lines were not found in $COLLECTOR"; exit 1; }
eval "$RULES"
for f in ml_model_kind ml_model_hit; do
    FN="$(awk -v f="$f" '$0 ~ "^" f "\\(\\) \\{" { grab = 1 } grab { print } grab && /^\}/ { exit }' "$COLLECTOR")"
    case "$FN" in *"$f()"*) : ;; *) echo "FAIL  $f not found in $COLLECTOR"; exit 1 ;; esac
    eval "$FN"
done
echo "Lifted the ML_ rules, ml_model_kind and ml_model_hit from $(basename "$COLLECTOR")"
echo
pass=0; fail=0
TMPD="$(mktemp -d)"; trap 'rm -rf "$TMPD"' EXIT
while IFS=$'\t' read -r mode name bytes expect note; do
    case "$mode" in '#'*|'') continue ;; esac
    if [ "$mode" = kind ]; then
        printf '%b' "$bytes" > "$TMPD/$name"
        got="$(ml_model_kind "$TMPD/$name")" || got=none
        rm -f "$TMPD/$name"
    else
        if h="$(printf '%b' "$bytes" | ml_model_hit "$mode")"; then got="$(printf '%s' "$h" | cut -f2)"; else got=none; fi
    fi
    if [ "$got" = "$expect" ]; then pass=$((pass+1)); printf '  PASS  %-9s %-9s %s\n' "$mode" "$expect" "$note"
    else fail=$((fail+1)); printf '  FAIL  %s: expected %s, got %s  --  %s\n' "$mode" "$expect" "$got" "$note"; fi
done < "$CASES"
# The match names the call, so a finding says what loading the file would run.
m="$(printf '%b' '\x80\x02cos\nsystem\n.' | ml_model_hit pickle | cut -f3)"
if [ "$m" = "os.system" ]; then pass=$((pass+1)); echo "  PASS  the pickle match names os.system"; else fail=$((fail+1)); echo "  FAIL  the pickle match is '$m', not os.system"; fi
m="$(printf '%b' '\x80\x04\x8c\x0asubprocess\x94\x8c\x05Popen\x94\x93.' | ml_model_hit pickle | cut -f3)"
if [ "$m" = "subprocess.Popen" ]; then pass=$((pass+1)); echo "  PASS  the STACK_GLOBAL match names subprocess.Popen"; else fail=$((fail+1)); echo "  FAIL  the STACK_GLOBAL match is '$m'"; fi
echo
echo "ML model files: $pass passed, $fail failed"
[ "$fail" -eq 0 ] || exit 1
exit 0
