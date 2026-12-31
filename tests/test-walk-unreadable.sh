#!/usr/bin/env bash
# TATAR Triage Toolkit (Linux) - folders a file walk could not read.
#
# find used to write its errors to /dev/null, so a folder it could not open
# read as "checked, nothing found". walk_unreadable_msg counts find's own
# messages (access denied apart from other errors; a folder that vanished
# during the walk is not counted) and the run names the walk in tatar.log.
# Part 1 feeds the function fixed error text; part 2 (not as root) walks a
# folder under /tmp the current user may not open. The Windows side is
# tests/Test-WalkUnreadable.ps1.
#
# Run from the repo root:  bash tests/test-walk-unreadable.sh
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
T="$(mktemp -d)"; trap 'chmod -R u+rwx "$T" 2>/dev/null; rm -rf "$T"' EXIT
pass=0; fail=0
check() { if [ "$2" = 0 ]; then pass=$((pass+1)); echo "  PASS  $1"; else fail=$((fail+1)); echo "  FAIL  $1"; fi; }

# Part 1: the wording, from the function lifted out of the collector
eval "$(awk '/^walk_unreadable_msg\(\) \{/{f=1} f{print} f&&/^\}/{exit}' "$ROOT/linux/tatar-linux.sh")"
type walk_unreadable_msg >/dev/null 2>&1; check "walk_unreadable_msg lifted from the collector" $?

: > "$T/none.err"
m="$(walk_unreadable_msg "w" "$T/none.err")"; r=1; [ -z "$m" ] && r=0; check "no error: no message" $r
printf "find: '/home/other': Permission denied\nfind: '/home/x/.cache/y': Permission denied\n" > "$T/d.err"
m="$(walk_unreadable_msg "the walk of X" "$T/d.err")"
case "$m" in "the walk of X: 2 folder(s) could not be read (2 access denied), so files in them were not checked; first: /home/other; /home/x/.cache/y") r=0;; *) r=1;; esac
check "access denied: count, reason and the first folders named" $r
printf "find: '/1': Permission denied\nfind: '/2': Permission denied\nfind: '/3': Permission denied\nfind: '/4': Permission denied\n" > "$T/four.err"
m="$(walk_unreadable_msg "w" "$T/four.err")"
case "$m" in *"4 folder(s)"*"; first: /1; /2; /3") r=0;; *) r=1;; esac
check "at most three folders are named" $r
printf "find: '/a': Permission denied\nfind: '/b': Input/output error\nfind: '/c': No such file or directory\n" > "$T/m.err"
m="$(walk_unreadable_msg "w" "$T/m.err")"
case "$m" in *"2 folder(s) could not be read (1 access denied, 1 other error)"*) r=0;; *) r=1;; esac
check "denied and other errors told apart; a vanished folder is not counted" $r
printf "find: '/c': No such file or directory\n" > "$T/v.err"
m="$(walk_unreadable_msg "w" "$T/v.err")"; r=1; [ -z "$m" ] && r=0; check "only vanished folders: no message" $r
m="$(walk_unreadable_msg "w" "$T/missing.err")"; r=1; [ -z "$m" ] && r=0; check "no error file: no message" $r

# Part 2: a real run over a folder the current user may not open
if [ "$(id -u)" = 0 ]; then
    echo "  SKIP  real walk: root reads every folder"
else
    S="$(mktemp -d /tmp/tatar-shut.XXXXXX)"
    mkdir -p "$S/inner"; printf 'x' > "$S/inner/f"; chmod 000 "$S"
    bash "$ROOT/linux/tatar-linux.sh" --modules indicators --silent --output "$T/out" >/dev/null 2>&1
    chmod 700 "$S"; rm -rf "$S"
    d="$(ls -d "$T"/out/*/ 2>/dev/null | head -n1)"
    grep -q 'executable walk of /tmp: [0-9]* folder(s) could not be read' "$d/tatar.log" 2>/dev/null; check "indicators: the /tmp walk names folders it could not read" $?
    grep -q 'could not be read' "$d/summary.json" 2>/dev/null; check "and summary.json carries it" $?
fi

echo
echo "walk unreadable: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
