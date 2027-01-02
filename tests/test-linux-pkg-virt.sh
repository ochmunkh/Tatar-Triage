#!/usr/bin/env bash
# TATAR Triage Toolkit (Linux) - package managers, virtualization and feed
# checking (roadmap 1.17.4, items 24-28).
#
#   L1  a feed is still checked when python3 is absent      (#27)
#   L2  virtualization is recognised without systemd        (#26)
#   L3  pacman and apk are asked for the package list, and
#       an unknown package manager is a note, not a failure (#24)
#   L4  package OWNERSHIP knows pacman and apk              (#25)
#   L5  ML model candidates are read newest first           (#28)
#   L6  m_indicators leaks no loop variable                 (#28)
#
# Run from the repo root:  bash tests/test-linux-pkg-virt.sh
COLLECTOR="${1:-$(dirname "$0")/../linux/tatar-linux.sh}"
pass=0; fail=0
ok() { pass=$((pass+1)); echo "  PASS  $1"; }
no() { fail=$((fail+1)); echo "  FAIL  $1  $2"; }
chk() { if eval "$2"; then ok "$1"; else no "$1" "${3:-}"; fi; }
eq() { if [ "$2" = "$3" ]; then ok "$1"; else no "$1" "expected [$3], got [$2]"; fi; }
W="$(mktemp -d)"; trap 'rm -rf "$W"' EXIT

echo; echo "L1  a readable but broken feed is NOT accepted in silence without python3"
# Lift the shell checks and run them as a host with no python3 would.
eval "$(awk '/^feed_problem_shell\(\)/,/^}/' "$COLLECTOR")"
eval "$(awk '/^feed_array_count\(\)/,/^}/' "$COLLECTOR")"
printf '%s'  '{"hashes":["abc123"],"ips":[]}'                       > "$W/good.json"
printf '{\n  "hashes": [\n    "deadbeef"\n  ],\n  "ips": []\n}\n'   > "$W/pretty.json"
printf '%s'  '{"hashes":[],"ips":[],"domains":[],"filenames":[]}'   > "$W/empty.json"
printf '%s'  '{"hashes":["   "],"ips":[]}'                          > "$W/blank.json"
printf '%s'  '[1,2,3]'                                              > "$W/notobj.json"
printf '%s'  '<html><body>404 Not Found</body></html>'              > "$W/html.json"
printf '%s'  ''                                                     > "$W/zero.json"
printf '\xEF\xBB\xBF{"hashes":["aa"]}'                              > "$W/bom.json"
printf '%s'  '{"paths":["/usr/bin/foo"]}'                           > "$W/allow.json"

eq "L1 : a usable feed raises nothing"              "$(feed_problem_shell "$W/good.json"   'IOC file')" ""
eq "L1 : a pretty-printed feed raises nothing"      "$(feed_problem_shell "$W/pretty.json" 'IOC file')" ""
eq "L1 : a BOM does not make a feed unusable"       "$(feed_problem_shell "$W/bom.json"    'IOC file')" ""
eq "L1 : an empty feed is caught"                   "$(feed_problem_shell "$W/empty.json"  'IOC file')" "it holds no indicator in hashes, ips, domains or filenames"
eq "L1 : a whitespace-only indicator is caught"     "$(feed_problem_shell "$W/blank.json"  'IOC file')" "it holds no indicator in hashes, ips, domains or filenames"
eq "L1 : an allowlist used as a feed is caught"     "$(feed_problem_shell "$W/allow.json"  'IOC file')" "it holds no indicator in hashes, ips, domains or filenames"
eq "L1 : a JSON array is not an object"             "$(feed_problem_shell "$W/notobj.json" 'IOC file')" "the top level is not a JSON object"
eq "L1 : an HTML error page is caught"              "$(feed_problem_shell "$W/html.json"   'IOC file')" "the top level is not a JSON object"
eq "L1 : an empty file is caught"                   "$(feed_problem_shell "$W/zero.json"   'IOC file')" "the top level is not a JSON object"
# An allowlist is only checked for being an object; it has no indicator keys.
eq "L1 : a valid allowlist raises nothing"          "$(feed_problem_shell "$W/allow.json"  'Allowlist')" ""
eq "L1 : an HTML allowlist is still caught"         "$(feed_problem_shell "$W/html.json"   'Allowlist')" "the top level is not a JSON object"
# The counter is the part json_array_items' fallback got wrong on one-line JSON.
eq "L1 : an empty array counts 0, not its neighbours" "$(feed_array_count "$W/empty.json" hashes)" "0"
eq "L1 : a filled array counts its own values"        "$(feed_array_count "$W/good.json"  hashes)" "1"
chk "L1 : feed_problem falls back instead of returning early" \
    '! awk "/^feed_problem\(\)/,/^}/" "$COLLECTOR" | grep -q "have python3 || return 0"'
chk "L1 : the caller says the check was shallow" \
    'grep -q "was checked without python3" "$COLLECTOR"'

echo; echo "L2  virtualization without systemd-detect-virt"
eval "$(awk '/^virt_from_dmi_name\(\)/,/^}/' "$COLLECTOR")"
eq "L2 : VMware"      "$(virt_from_dmi_name 'VMware, Inc.' 'VMware Virtual Platform')" "vmware"
eq "L2 : VirtualBox"  "$(virt_from_dmi_name 'innotek GmbH' 'VirtualBox')"              "oracle"
eq "L2 : QEMU"        "$(virt_from_dmi_name 'QEMU' 'Standard PC (i440FX + PIIX, 1996)')" "qemu"
eq "L2 : KVM"         "$(virt_from_dmi_name 'Red Hat' 'KVM')"                          "kvm"
eq "L2 : Hyper-V"     "$(virt_from_dmi_name 'Microsoft Corporation' 'Virtual Machine')" "microsoft"
eq "L2 : Xen"         "$(virt_from_dmi_name 'Xen' 'HVM domU')"                         "xen"
eq "L2 : Parallels"   "$(virt_from_dmi_name 'Parallels International' 'Parallels Virtual Platform')" "parallels"
eq "L2 : bare metal is 'unknown', never 'none'" "$(virt_from_dmi_name 'Dell Inc.' 'OptiPlex 7090')" "unknown"
eq "L2 : empty DMI is 'unknown'"                "$(virt_from_dmi_name '' '')"          "unknown"
chk "L2 : the collector falls back when systemd-detect-virt is missing" \
    'awk "/^detect_environment\(\)/,/^}/" "$COLLECTOR" | grep -q "virt_from_dmi"'

# systemd-detect-virt prints "none" and exits 1 on bare metal; the value must
# be that one word, not "none" plus a second "unknown" line (1.24.2 review).
mkdir -p "$W/sdv"
printf '#!/bin/sh\necho none\nexit 1\n' > "$W/sdv/systemd-detect-virt"; chmod 755 "$W/sdv/systemd-detect-virt"
eval "$(awk '/^have\(\)/,/}/' "$COLLECTOR" | head -n 1)"
eval "$(awk '/^detect_environment\(\)/,/^}/' "$COLLECTOR")"
# shellcheck disable=SC2034  # read by the lifted detect_environment
ENV_VIRT=x; ENV_CONTAINER=false; ENV_RUNTIME=none; ENV_SECMOD=none
PATH="$W/sdv:$PATH" detect_environment
eq "L2 : bare metal under systemd is one word, 'none'" "$ENV_VIRT" "none"
printf '#!/bin/sh\nexit 1\n' > "$W/sdv/systemd-detect-virt"
PATH="$W/sdv:$PATH" detect_environment
eq "L2 : no answer from systemd-detect-virt is 'unknown'" "$ENV_VIRT" "unknown"

echo; echo "L3  the installed-package list"
apps="$(awk '/^m_apps\(\)/,/^}/' "$COLLECTOR")"
chk "L3 : pacman is asked"  'printf "%s" "$apps" | grep -q "pacman -Q"'
chk "L3 : apk is asked"     'printf "%s" "$apps" | grep -q "apk info"'
chk "L3 : no package manager is a note, not an error" \
    'printf "%s" "$apps" | grep -q "add_note"'
chk "L3 : the module no longer returns 1" \
    '! printf "%s" "$apps" | grep -qE "^[[:space:]]*return 1[[:space:]]*$"'

echo; echo "L4  package ownership on Arch and Alpine"
owns="$(awk '/^pkg_owns\(\)/,/^}/' "$COLLECTOR")"
intact="$(awk '/^pkg_file_intact\(\)/,/^}/' "$COLLECTOR")"
chk "L4 : pkg_owns asks pacman"        'printf "%s" "$owns"   | grep -q "pacman -Qo"'
chk "L4 : pkg_owns asks apk"           'printf "%s" "$owns"   | grep -q "apk info --who-owns"'
chk "L4 : pkg_file_intact asks pacman" 'printf "%s" "$intact" | grep -q "pacman -Qkk"'
# pacman -Qkk puts the path mid-line, so $NF would never match it.
chk "L4 : the pacman verify match is a substring, not \$NF" \
    'printf "%s" "$intact" | grep -q "index(\$0, a)"'

echo; echo "L5  ML model candidates are read newest first"
ind="$(awk '/^m_indicators\(\)/,/^}/' "$COLLECTOR")"
chk "L5 : candidates are ordered by mtime" 'printf "%s" "$ind" | grep -q "stat -c .%Y."'
chk "L5 : the note says most recently modified" \
    'printf "%s" "$ind" | grep -q "most recently modified were read"'
# The ordering itself, run the way the module runs it.
mkdir -p "$W/ml"
: > "$W/ml/aaa_oldest.gguf"; : > "$W/ml/mmm_middle.gguf"; : > "$W/ml/zzz_newest.gguf"
touch -d '2020-01-01' "$W/ml/aaa_oldest.gguf"
touch -d '2023-06-01' "$W/ml/mmm_middle.gguf"
touch -d '2026-12-13' "$W/ml/zzz_newest.gguf"
cand="$(ls -1 "$W"/ml/*.gguf | sort -u)"
eq "L5 : sorted by path the oldest came first (the old bug)" \
   "$(printf '%s\n' "$cand" | head -1 | xargs -r basename)" "aaa_oldest.gguf"
cand="$(printf '%s\n' "$cand" | while IFS= read -r af; do
            [ -n "$af" ] || continue
            printf '%s\t%s\n' "$(stat -c '%Y' "$af" 2>/dev/null || echo 0)" "$af"
        done | sort -t"$(printf '\t')" -k1,1rn | cut -f2-)"
eq "L5 : newest first"        "$(printf '%s\n' "$cand" | head -1 | xargs -r basename)" "zzz_newest.gguf"
eq "L5 : oldest last"         "$(printf '%s\n' "$cand" | tail -1 | xargs -r basename)" "aaa_oldest.gguf"
eq "L5 : nothing was dropped" "$(printf '%s\n' "$cand" | grep -c '^/')" "3"
# A path whose mtime cannot be read must fall to the end, not vanish.
cand2="$(printf '%s\n/nonexistent/x.gguf\n' "$cand" | while IFS= read -r af; do
             [ -n "$af" ] || continue
             printf '%s\t%s\n' "$(stat -c '%Y' "$af" 2>/dev/null || echo 0)" "$af"
         done | sort -t"$(printf '\t')" -k1,1rn | cut -f2-)"
eq "L5 : an unreadable mtime sorts last, not out" "$(printf '%s\n' "$cand2" | tail -1)" "/nonexistent/x.gguf"
eq "L5 : and the list still holds every path"     "$(printf '%s\n' "$cand2" | grep -c '^/')" "4"

echo; echo "L6  m_indicators declares its own loop variable"
chk "L6 : 'f' is local to the module" 'printf "%s" "$ind" | grep -qE "^[[:space:]]*local f[[:space:]]*$"'

echo; echo "L7  every timestamp the collector writes is ISO 8601 UTC"
# `stat -c '%y'` prints LOCAL time with an offset; a reader who did not notice
# the offset read it as UTC and was wrong by the time-zone difference, and
# timeline.csv from the two editions could not be sorted together.
eval "$(awk '/^iso_mtime\(\)/,/^}/' "$COLLECTOR")"
TF="$W/stamp"; : > "$TF"; touch -d '2020-05-04 07:08:09 UTC' "$TF"
eq "L7 : a file mtime is ISO 8601 UTC"        "$(iso_mtime "$TF")" "2020-05-04T07:08:09Z"
eq "L7 : a missing file is '-', not an error" "$(iso_mtime /nonexistent/x)" "-"
chk "L7 : the shape carries a Z" \
    'printf "%s" "$(iso_mtime "$TF")" | grep -qE "^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$"'
# And the local-time formatter is gone from the places that write output.
chk "L7 : no stat -c '%y' is left in the collector" \
    '! grep -n "stat -c .%y." "$COLLECTOR" | grep -qv "^[0-9]*: *#"'
chk "L7 : the timeline writes through iso_mtime" \
    'grep -q "csv_cell \"\$(iso_mtime" "$COLLECTOR"'

echo; echo "RESULT  passed: $pass  failed: $fail"
[ "$fail" -eq 0 ]
