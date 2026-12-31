#!/usr/bin/env bash
# TATAR Triage Toolkit (Linux) - self-check, free-space note and exit code.
#
# self_check_verdict compares the collector's own SHA-256 with a SHA256SUMS
# file beside it, the one each release attaches. free_space_note names an
# evidence volume under 1 GB free. run_exit_code decides 0 / 2 / 3; 3 only with
# --fail-on high. The Windows twin is tests/Test-SelfCheck.ps1, same cases.
#
# Run from the repo root:  bash tests/test-self-check.sh
COLLECTOR="${1:-$(dirname "$0")/../linux/tatar-linux.sh}"
COLLECTOR="$(cd "$(dirname "$COLLECTOR")" && pwd)/$(basename "$COLLECTOR")"
pass=0; fail=0
check() { if [ "$2" = 1 ]; then pass=$((pass+1)); echo "  PASS  $1"; else fail=$((fail+1)); echo "  FAIL  $1  (got: $3)"; fi; }
for f in self_check_verdict free_space_note run_exit_code; do
    eval "$(awk "/^$f\\(\\)/,/^}/" "$COLLECTOR")"
done
W="$(mktemp -d)"; trap 'rm -rf "$W"; [ -n "${SP:-}" ] && kill "$SP" 2>/dev/null' EXIT

h="$(printf 'a%.0s' $(seq 64))"; o="$(printf 'b%.0s' $(seq 64))"
printf '%s  tatar-linux.sh\n%s  Tatar.ps1\n%s  viewer.html\n' "$h" "$o" "$o" > "$W/s1"
echo "Self-check verdict"
r="$(self_check_verdict "$h" tatar-linux.sh "$W/s1")"; check "listed and equal: ok" "$([ "$r" = ok ] && echo 1)" "$r"
r="$(self_check_verdict "$o" tatar-linux.sh "$W/s1")"; check "listed and different: mismatch" "$([ "$r" = mismatch ] && echo 1)" "$r"
r="$(self_check_verdict "$(printf '%s' "$h" | tr a-f A-F)" tatar-linux.sh "$W/s1")"; check "hash case is ignored" "$([ "$r" = ok ] && echo 1)" "$r"
r="$(self_check_verdict "$h" other.sh "$W/s1")"; check "not listed: not-listed" "$([ "$r" = not-listed ] && echo 1)" "$r"
printf '%s *tatar-linux.sh\r\n' "$h" > "$W/s2"
r="$(self_check_verdict "$h" tatar-linux.sh "$W/s2")"; check "CRLF lines and a *binary marker" "$([ "$r" = ok ] && echo 1)" "$r"
printf '%s  ./dist/tatar-linux.sh\n' "$h" > "$W/s3"
r="$(self_check_verdict "$h" tatar-linux.sh "$W/s3")"; check "a path before the name" "$([ "$r" = ok ] && echo 1)" "$r"
printf 'abc  tatar-linux.sh\n' > "$W/s4"
r="$(self_check_verdict "$h" tatar-linux.sh "$W/s4")"; check "a line without a 64-hex hash is skipped" "$([ "$r" = not-listed ] && echo 1)" "$r"
: > "$W/s5"
r="$(self_check_verdict "$h" tatar-linux.sh "$W/s5")"; check "an empty file: not-listed" "$([ "$r" = not-listed ] && echo 1)" "$r"

echo "Free-space note"
r="$(free_space_note 2097152 /mnt/usb)"; check "2 GB free: no note" "$([ -z "$r" ] && echo 1)" "$r"
r="$(free_space_note 1048576 /mnt/usb)"; check "exactly 1 GB: no note" "$([ -z "$r" ] && echo 1)" "$r"
r="$(free_space_note 307200 /mnt/usb)"; check "300 MB free: the note names 300 MB and the volume" "$(case "$r" in 'the evidence volume (/mnt/usb) has only 300 MB free;'*) echo 1;; esac)" "$r"
r="$(free_space_note "" /mnt/usb)"; check "unknown (empty): no note" "$([ -z "$r" ] && echo 1)" "$r"

echo "Exit code"
check "clean run: 0" "$([ "$(run_exit_code 0 "" 0)" = 0 ] && echo 1)"
check "errors: 2" "$([ "$(run_exit_code 3 "" 0)" = 2 ] && echo 1)"
check "High without --fail-on: unchanged 0" "$([ "$(run_exit_code 0 "" 2)" = 0 ] && echo 1)"
check "High with --fail-on high: 3" "$([ "$(run_exit_code 0 High 1)" = 3 ] && echo 1)"
check "--fail-on high outranks errors: 3" "$([ "$(run_exit_code 4 High 1)" = 3 ] && echo 1)"
check "--fail-on high, no High, errors: 2" "$([ "$(run_exit_code 4 High 0)" = 2 ] && echo 1)"
check "--fail-on correlated, a lone High: 0" "$([ "$(run_exit_code 0 Correlated 2 0)" = 0 ] && echo 1)"
check "--fail-on correlated, a backed High: 3" "$([ "$(run_exit_code 0 Correlated 2 1)" = 3 ] && echo 1)"
check "--fail-on correlated, lone High, errors: 2" "$([ "$(run_exit_code 2 Correlated 1 0)" = 2 ] && echo 1)"

echo "End to end"
cp "$COLLECTOR" "$W/tatar-linux.sh"
out="$(bash "$W/tatar-linux.sh" --quick --dry-run 2>&1)"
check "no SHA256SUMS.txt: says the check was not done" "$(printf '%s' "$out" | grep -q 'Self check *: not done: no SHA256SUMS.txt' && echo 1)" "$out"
printf '%s  tatar-linux.sh\n' "$(sha256sum "$W/tatar-linux.sh" | cut -d' ' -f1)" > "$W/SHA256SUMS.txt"
out="$(bash "$W/tatar-linux.sh" --quick --dry-run 2>&1)"
check "matching SHA256SUMS.txt: ok" "$(printf '%s' "$out" | grep -q 'Self check *: ok, matches SHA256SUMS.txt' && echo 1)" "$out"
printf '%064d  tatar-linux.sh\n' 0 > "$W/SHA256SUMS.txt"
out="$(bash "$W/tatar-linux.sh" --quick --dry-run 2>&1)"
check "a different hash: MISMATCH" "$(printf '%s' "$out" | grep -q 'Self check *: MISMATCH' && echo 1)" "$out"
rm -f "$W/SHA256SUMS.txt"
bash "$W/tatar-linux.sh" --quick --dry-run --fail-on low >/dev/null 2>&1; rc=$?
check "--fail-on with anything but high: usage error, exit 1" "$([ "$rc" = 1 ] && echo 1)" "$rc"
bash "$W/tatar-linux.sh" --quick --dry-run --fail-on HIGH --normal-priority >/dev/null 2>&1; rc=$?
check "--fail-on high (any case) and --normal-priority are accepted" "$([ "$rc" = 0 ] && echo 1)" "$rc"
# A real run with an active High finding: a process whose binary was deleted
# (a copy of bash, which runs under any name).
cp "$(command -v bash)" "$W/gone" && "$W/gone" -c 'sleep 120' & SP=$!
sleep 1; rm -f "$W/gone"
bash "$W/tatar-linux.sh" --modules sysinfo,process --silent --output "$W/o1" >/dev/null 2>&1; rc1=$?
bash "$W/tatar-linux.sh" --modules sysinfo,process --silent --fail-on high --output "$W/o2" >/dev/null 2>&1; rc2=$?
if grep -q '"severity":"High"' "$W"/o2/*/findings.json 2>/dev/null; then
    check "the same run without --fail-on keeps 0 / 2" "$( { [ "$rc1" = 0 ] || [ "$rc1" = 2 ]; } && echo 1)" "$rc1"
    check "with --fail-on high and an active High finding: exit 3" "$([ "$rc2" = 3 ] && echo 1)" "$rc2"
    check "summary.txt carries the self check line" "$(grep -q '^Self check : ' "$W"/o2/*/summary.txt && echo 1)"
else
    echo "  SKIP  no High finding on this host for the deleted binary (process collection limited here)"
fi

echo
echo "self check: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
