#!/usr/bin/env bash
# TATAR Triage Toolkit - attacker-favoured tools by file name (Linux edition).
#
# dualuse_tool_label names the tools intruders keep bringing (tunnels, spray
# and enumeration tools, rclone and restic, miners) so that a copy in /tmp,
# /dev/shm or a user's Downloads is a lead. The function is lifted out of the
# collector by text: sourcing tatar-linux.sh would run a collection.
#
# Run from the repo root:  bash tests/test-dualuse-tool.sh
# Exit code: 0 = all cases passed, 1 = at least one failed.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
COLLECTOR="${1:-$HERE/../linux/tatar-linux.sh}"
FN="$(awk '$0 ~ "^dualuse_tool_label\\(\\) \\{" { grab = 1 } grab { print } grab && /^\}/ { exit }' "$COLLECTOR")"
case "$FN" in *"dualuse_tool_label()"*) : ;; *) echo "FAIL  dualuse_tool_label not found in $COLLECTOR"; exit 1 ;; esac
eval "$FN"
pass=0; fail=0
check() {  # check NAME EXPECT(yes|no) [WORD]
    local got
    if got="$(dualuse_tool_label "$1")"; then
        if [ "$2" = yes ] && { [ -z "${3:-}" ] || [[ "$got" == *"$3"* ]]; }; then pass=$((pass+1)); echo "  PASS  $1 -> $got"
        else fail=$((fail+1)); echo "  FAIL  $1 -> $got (expected $2 ${3:-})"; fi
    else
        if [ "$2" = no ]; then pass=$((pass+1)); echo "  PASS  $1 -> not a tool"
        else fail=$((fail+1)); echo "  FAIL  $1 -> not a tool (expected $2)"; fi
    fi
}
check rclone yes rclone
check rclone.conf yes rclone
check RCLONE yes rclone
check restic yes restic
check chisel yes tunnel
check frpc yes tunnel
check ligolo-ng yes tunnel
check kerbrute yes spray
check nxc yes spray
check linpeas.sh yes privilege
check pspy64 yes privilege
check xmrig yes miner
check rclone.1 no
check chisel.txt no
check notes.md no
check frp no
check backup.sh no
echo
echo "dual-use tools: $pass passed, $fail failed"
[ "$fail" -eq 0 ] || exit 1
exit 0
