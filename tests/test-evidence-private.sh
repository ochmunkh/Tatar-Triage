#!/usr/bin/env bash
# TATAR Triage Toolkit (Linux) - evidence folder privacy test.
#
# The collector makes its evidence folder private (umask 077, chmod go-rwx).
# A FAT32/exFAT stick takes its permissions from the mount options, and chmod
# there does nothing; that used to pass in silence. A test double for stat
# reports such a volume, and the run must say the folder is NOT private - in
# the log and in summary.json - while a normal folder raises nothing.
# The Windows side is tests/Test-EvidencePrivacy.ps1.
#
# Run from the repo root:  bash tests/test-evidence-private.sh
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
pass=0; fail=0
check() { if [ "$2" = 0 ]; then pass=$((pass+1)); echo "  PASS  $1"; else fail=$((fail+1)); echo "  FAIL  $1"; fi; }

mkdir -p "$T/bin"
cat > "$T/bin/stat" <<'EOS'
#!/bin/sh
case "$*" in
  *"-f -c %T"*) echo vfat ;;
  *"-c %a"*)    echo 755 ;;
  *)            exec /usr/bin/env -u PATH PATH=/usr/bin:/bin stat "$@" ;;
esac
EOS
chmod +x "$T/bin/stat"

TATAR_TEST_BIN="$T/bin" bash "$ROOT/linux/tatar-linux.sh" --modules sysinfo --silent --output "$T/fat" >/dev/null 2>&1
d="$(ls -d "$T"/fat/*/ 2>/dev/null | head -n1)"
grep -q 'could NOT be made private on this vfat volume (mode 755)' "$d/tatar.log" 2>/dev/null; check "FAT-like volume: the log says the folder is not private" $?
grep -q 'could NOT be made private' "$d/summary.json" 2>/dev/null; check "FAT-like volume: summary.json records it as a limitation" $?
grep -q 'could NOT be made private' "$d/summary.txt" 2>/dev/null; check "FAT-like volume: summary.txt lists it under the whole run" $?

bash "$ROOT/linux/tatar-linux.sh" --modules sysinfo --silent --output "$T/ok" >/dev/null 2>&1
d="$(ls -d "$T"/ok/*/ 2>/dev/null | head -n1)"
[ -n "$d" ] && ! grep -q 'could NOT be made private' "$d/tatar.log"; check "normal folder: no privacy note" $?
[ "$(stat -c %a "$d" 2>/dev/null)" = 700 ]; check "normal folder: mode 700" $?

echo
echo "evidence privacy: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
