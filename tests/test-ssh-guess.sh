#!/usr/bin/env bash
# TATAR Triage Toolkit - SSH password-guess count unit tests (Linux edition).
#
# The sessions module counts "Failed password" lines per source address, from
# auth.log or /var/log/secure, or from the journal on hosts that keep no such
# file (Debian 12 and later, Fedora, Arch). OpenSSH 9.8 and later logs the
# attempt from sshd-session. ssh_guess_findings is lifted out of the collector
# by text, because sourcing tatar-linux.sh would run a collection.
#
# Run from the repo root:  bash tests/test-ssh-guess.sh
# Exit code: 0 = all cases passed, 1 = at least one failed.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
COLLECTOR="${1:-$HERE/../linux/tatar-linux.sh}"
FN="$(awk '$0 ~ "^ssh_guess_findings\\(\\) \\{" { grab = 1 } grab { print } grab && /^\}/ { exit }' "$COLLECTOR")"
case "$FN" in *"ssh_guess_findings()"*) : ;; *) echo "FAIL  ssh_guess_findings not found in $COLLECTOR"; exit 1 ;; esac
eval "$FN"
add_finding() { printf '%s|%s\n' "$1" "$3"; }
echo "Lifted ssh_guess_findings from $(basename "$COLLECTOR")"
echo
pass=0; fail=0
check() { if [ "$2" = "$3" ]; then pass=$((pass+1)); printf '  PASS  %s\n' "$1"; else fail=$((fail+1)); printf '  FAIL  %s: expected [%s], got [%s]\n' "$1" "$3" "$2"; fi; }
lines() { local i; for i in $(seq 1 "$1"); do printf 'Dec 06 07:01:%02d host %s[%d]: Failed password for %s from %s port %d ssh2\n' "$i" "$2" "$i" "$3" "$4" "$((40000 + i))"; done; }
J="$(lines 12 sshd-session root 203.0.113.7)"
check 'journal, sshd-session, 12 from one IPv4 address'  "$(ssh_guess_findings "$J" journal 'sshd journal' | cut -d'|' -f2)" 'Repeated failed SSH logons from 203.0.113.7: 12 in the last 200 sshd journal lines'
A="$(lines 10 sshd 'invalid user bob' 2001:db8::5)"
check 'auth.log, sshd, 10 from one IPv6 address'           "$(ssh_guess_findings "$A" /var/log/auth.log auth-log | cut -d'|' -f2)" 'Repeated failed SSH logons from 2001:db8::5: 10 in the last 200 auth-log lines'
check 'nine is below the threshold'                       "$(ssh_guess_findings "$(lines 9 sshd root 198.51.100.4)" x y | wc -l | tr -d ' ')" '0'
check 'accepted logons are not counted'                    "$(ssh_guess_findings "$(lines 12 sshd root 198.51.100.4 | sed 's/Failed password/Accepted publickey/')" x y | wc -l | tr -d ' ')" '0'
check 'no lines, no finding'                               "$(ssh_guess_findings '' x y | wc -l | tr -d ' ')" '0'
M="$(lines 11 sshd root 203.0.113.7; lines 11 sshd root 203.0.113.8)"
check 'two sources over the threshold, two findings'       "$(ssh_guess_findings "$M" x y | wc -l | tr -d ' ')" '2'
echo
echo "ssh_guess_findings: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
