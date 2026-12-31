#!/usr/bin/env bash
# TATAR Triage Toolkit - text indicator unit tests (Linux edition).
#
# The process and shell-history checks flag a command line that runs a browser
# password exporter (HackBrowserData), copies files out with rclone or restic
# (also renamed), carries a URL written in hex or base64,
# or a URL to a bare public IP address. This runs cred_tool_label,
# encoded_url_label and bare_ip_url against the case table the Windows tests
# use; rows marked "windows" (LSASS dumps, Windows-only exporters, PowerShell
# stagers) are skipped, because the Linux edition does not look for them. The functions are lifted out
# of the collector by text: sourcing tatar-linux.sh would run a collection.
#
# Run from the repo root:  bash tests/test-text-indicator.sh
# Exit code: 0 = all cases passed, 1 = at least one failed.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
COLLECTOR="${1:-$HERE/../linux/tatar-linux.sh}"
CASES="$HERE/fixtures/text-indicator-cases.tsv"
for f in public_addr_filter cred_tool_label exfil_tool_label tunnel_label encoded_url_label bare_ip_url; do
    FN="$(awk -v f="$f" '$0 ~ "^" f "\\(\\) \\{" { grab = 1 } grab { print } grab && /^\}/ { exit }' "$COLLECTOR")"
    case "$FN" in *"$f()"*) : ;; *) echo "FAIL  $f not found in $COLLECTOR"; exit 1 ;; esac
    eval "$FN"
done
echo "Lifted public_addr_filter, cred_tool_label, exfil_tool_label, tunnel_label, encoded_url_label and bare_ip_url from $(basename "$COLLECTOR")"
echo
pass=0; fail=0
while IFS=$'\t' read -r text expect editions note; do
    case "$text" in '#'*|'') continue ;; esac
    [ "$editions" = "both" ] || continue
    if cred_tool_label "$text" >/dev/null; then got=credential
    elif exfil_tool_label "$text" >/dev/null; then got=exfil
    elif tunnel_label "$text" >/dev/null; then got=tunnel
    elif l="$(encoded_url_label "$text")"; then
        case "$l" in *base64*) got=base64 ;; *hex*) got=hex ;; *) got=other ;; esac
    elif bare_ip_url "$text" >/dev/null; then got=bareip
    else got=none; fi
    if [ "$got" = "$expect" ]; then pass=$((pass+1)); printf '  PASS  %-8s %s\n' "$expect" "$note"
    else fail=$((fail+1)); printf '  FAIL  expected %s, got %s  --  %s\n' "$expect" "$got" "$note"; fi
done < "$CASES"
echo
echo "text indicators: $pass passed, $fail failed"
[ "$fail" -eq 0 ] || exit 1
exit 0
