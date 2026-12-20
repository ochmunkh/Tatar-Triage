#!/usr/bin/env bash
# TATAR Triage Toolkit (Linux) - the socket table from /proc/net.
#
# With no ss, netstat or lsof the network module used to collect no socket
# table at all. It now reads /proc/net/{tcp,tcp6,udp,udp6} with
# proc_net_decode (pure awk). Fixed kernel lines in, decoded rows out:
# little-endian IPv4, IPv6 words, v4-mapped IPv6, ports, TCP states; and
# /proc/net/route (proc_route_decode) when there is no ip and no route.
#
# Run from the repo root:  bash tests/test-proc-net.sh
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
pass=0; fail=0
check() { if [ "$2" = "$3" ]; then pass=$((pass+1)); echo "  PASS  $1"; else fail=$((fail+1)); echo "  FAIL  $1  expected [$3] got [$2]"; fi; }
eval "$(awk '/^proc_net_decode\(\) \{/{f=1} f{print} f&&/^\}/{exit}' "$ROOT/linux/tatar-linux.sh")"
eval "$(awk '/^proc_route_decode\(\) \{/{f=1} f{print} f&&/^\}/{exit}' "$ROOT/linux/tatar-linux.sh")"
H='  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode'
{
    echo "$H"
    echo '   0: 0100007F:0035 00000000:0000 0A 00000000:00000000 00:00000000 00000000   101        0 1111 1 0 100 0 0 10 0'
    echo '   1: 0F02000A:C350 08080808:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 2222 1 0 20 4 30 10 -1'
} > "$T/tcp"
{
    echo "$H"
    echo '   0: 00000000000000000000000001000000:0016 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 3333 1 0 100 0 0 10 0'
    echo '   1: 0000000000000000FFFF00000F02000A:D431 0000000000000000FFFF00000100A8C0:0050 01 00000000:00000000 00:00000000 00000000  1000        0 4444 1 0 20 4 30 10 -1'
    echo '   2: 000080FE00000000FF005450B62D3DFE:0016 B80D0120000000000000000001000000:E2A1 01 00000000:00000000 00:00000000 00000000     0        0 5555 1 0 20 4 30 10 -1'
} > "$T/tcp6"
{
    echo "$H"
    echo '   0: 00000000:0044 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 6666 2 0 0'
} > "$T/udp"
check 'IPv4 listener on 127.0.0.1:53'        "$(proc_net_decode "$T/tcp" tcp | sed -n 1p)" "$(printf 'tcp\t127.0.0.1\t53\t0.0.0.0\t0\tLISTEN\t1111')"
check 'IPv4 established 10.0.2.15 -> 8.8.8.8:443' "$(proc_net_decode "$T/tcp" tcp | sed -n 2p)" "$(printf 'tcp\t10.0.2.15\t50000\t8.8.8.8\t443\tESTABLISHED\t2222')"
check 'IPv6 ::1 listener on 22'              "$(proc_net_decode "$T/tcp6" tcp6 | sed -n 1p | cut -f2,3,6)" "$(printf '0000:0000:0000:0000:0000:0000:0000:0001\t22\tLISTEN')"
check 'v4-mapped IPv6 reads as ::ffff:a.b.c.d' "$(proc_net_decode "$T/tcp6" tcp6 | sed -n 2p | cut -f2,4,5)" "$(printf '::ffff:10.0.2.15\t::ffff:192.168.0.1\t80')"
check 'global IPv6 remote 2001:0db8:...'     "$(proc_net_decode "$T/tcp6" tcp6 | sed -n 3p | cut -f4)" '2001:0db8:0000:0000:0000:0000:0000:0001'
check 'UDP socket'                           "$(proc_net_decode "$T/udp" udp | cut -f1,3,6,7)" "$(printf 'udp\t68\tUNCONN\t6666')"
check 'a missing file is no rows, no error'  "$(proc_net_decode "$T/nope" tcp; echo rc=$?)" 'rc=0'
{
    printf 'Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n'
    printf 'eth0\t00000000\t0102000A\t0003\t0\t0\t100\t00000000\t0\t0\t0\n'
    printf 'eth0\t0002000A\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n'
} > "$T/route"
check 'route: default via 10.0.2.1'          "$(proc_route_decode "$T/route" | sed -n 1p)" "$(printf 'eth0\t0.0.0.0/0\t10.0.2.1')"
check 'route: 10.0.2.0/24 on link'           "$(proc_route_decode "$T/route" | sed -n 2p)" "$(printf 'eth0\t10.0.2.0/24\t0.0.0.0')"
check 'route: a missing file is no rows'     "$(proc_route_decode "$T/nope"; echo rc=$?)" 'rc=0'
echo
echo "proc net: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
