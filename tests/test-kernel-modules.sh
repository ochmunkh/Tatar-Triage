#!/usr/bin/env bash
# TATAR Triage Toolkit - kernel module unit tests (Linux edition).
#
# The kernelmods module decodes /proc/sys/kernel/tainted, lists modules that
# /proc/modules marks with taint flags, and names loaded modules that have no
# .ko file under /lib/modules for the running kernel. The three helpers are
# pure; they are tested here against text in the formats of /proc/modules and
# a file listing, so no module is loaded and no kernel is needed. They are
# lifted out of the collector by text: sourcing tatar-linux.sh would run a
# collection.
#
# Run from the repo root:  bash tests/test-kernel-modules.sh
# Exit code: 0 = all cases passed, 1 = at least one failed.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
COLLECTOR="${1:-$HERE/../linux/tatar-linux.sh}"
for f in taint_letters module_taints modules_without_file; do
    FN="$(awk -v f="$f" '$0 ~ "^" f "\\(\\) \\{" { grab = 1 } grab { print } grab && /^\}/ { exit }' "$COLLECTOR")"
    case "$FN" in *"$f()"*) : ;; *) echo "FAIL  $f not found in $COLLECTOR"; exit 1 ;; esac
    eval "$FN"
done
echo "Lifted taint_letters, module_taints and modules_without_file from $(basename "$COLLECTOR")"
echo
pass=0; fail=0
check() { if [ "$2" = "$3" ]; then pass=$((pass+1)); printf '  PASS  %s\n' "$1"; else fail=$((fail+1)); printf '  FAIL  %s: expected [%s], got [%s]\n' "$1" "$3" "$2"; fi; }
check 'untainted kernel has no flags'           "$(taint_letters 0)" ''
check 'bit 12 is O (out-of-tree)'               "$(taint_letters 4096)" 'O'
check 'P, O and E together (a vendor driver)'   "$(taint_letters 12289)" 'POE'
check 'bit 1 is F (forced load)'                "$(taint_letters 2)" 'F'
check 'bit 13 alone is E (unsigned)'            "$(taint_letters 8192)" 'E'
check 'a value that is not a number is nothing' "$(taint_letters 'x1')" ''
check 'an empty value is nothing'               "$(taint_letters '')" ''
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
cat > "$T/modules" <<'M'
nvidia 56713216 1 nvidia_modeset, Live 0x0000000000000000 (POE)
vboxdrv 696320 2 vboxnetadp,vboxnetflt, Live 0x0000000000000000 (OE)
snd_hda_intel 61440 3 - Live 0x0000000000000000
nf_tables 352256 0 - Live 0x0000000000000000
evil 16384 0 - Live 0x0000000000000000 (OE)
forced 16384 0 - Live 0x0000000000000000 (F)
M
check 'tainted modules and their flags' "$(module_taints "$T/modules" | tr '\t\n' ':;')" 'nvidia:POE;vboxdrv:OE;evil:OE;forced:F;'
cat > "$T/ko" <<'K'
/lib/modules/6.8.0/updates/dkms/nvidia.ko.zst
/lib/modules/6.8.0/misc/vboxdrv.ko
/lib/modules/6.8.0/kernel/sound/pci/hda/snd-hda-intel.ko.zst
/lib/modules/6.8.0/kernel/net/netfilter/nf_tables.ko.xz
/lib/modules/6.8.0/kernel/drivers/forced.ko
K
check 'a loaded module with no .ko is named; "-" and "_" match; any compression' "$(modules_without_file "$T/modules" "$T/ko" | tr '\n' ';')" 'evil;'
check 'an empty file list names every loaded module' "$(modules_without_file "$T/modules" /dev/null | grep -c .)" '6'
echo
echo "kernel modules: $pass passed, $fail failed"
[ "$fail" -eq 0 ] || exit 1
exit 0
