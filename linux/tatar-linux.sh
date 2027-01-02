#!/usr/bin/env bash
#
# TATAR Triage Toolkit (Linux) - tatar-linux.sh
# ---------------------------------------------------------------------------
# Lightweight, single-file DFIR triage / artifact collector for Linux hosts.
# Companion to Tatar.ps1 (Windows). Produces the SAME analyst-first outputs:
#   * summary.txt / summary.json  (unified schema across platforms)
#   * tatar.log                   (timestamped START/OK/WARN/FAILED per module)
#                                 FAILED = the module's primary artifact is MISSING
#   * manifest_sha256.txt         (SHA-256 of every collected file)
#   * chain_of_custody.txt
#
# Design principles (same as the Windows edition):
#   * Read-only first. No system modification, no package installs.
#   * Order of volatility: network/process -> sessions -> ... -> disk/logs.
#   * Transparent, not evasive. Meant to be reviewed, signed, and allow-listed.
#   * Findings are LEADS FOR REVIEW, not verdicts.
#
# Targets: Debian/Ubuntu and RHEL/CentOS/Fedora (bash 4+, coreutils).
# Run as root for complete collection (some artifacts need privilege).
#
# Exit codes:  0 = success | 1 = fatal / usage error | 2 = completed with errors
#
# Author: Enkhbat.O (Security Analyst) | TATAR Triage Toolkit - Linux
# ---------------------------------------------------------------------------

# Do NOT 'set -e': a failing collector must never abort the whole run.
set -o pipefail 2>/dev/null || true

# Programs are looked up in the system directories first. Run as root with the
# caller's PATH, a planted ss, ps or sha256sum in a directory early in that PATH
# (or in .) would run instead of the real one and report what it likes. The
# local and snap directories come last, for tools such as docker that may live
# only there. The caller's PATH is kept for the chain of custody.
# TATAR_TEST_BIN puts one directory first, for the test suite's stand-in
# programs. It is never needed in the field, so it is taken only when it is an
# absolute path to a directory this account owns and no one else can write
# to; otherwise it is ignored. Either way the run says so (TEST_BIN_NOTE) and
# the chain of custody shows the search path.
TATAR_CALLER_PATH="${PATH-}"
PATH=/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/sbin:/usr/local/bin:/snap/bin
TEST_BIN_NOTE=""
if [ -n "${TATAR_TEST_BIN:-}" ]; then
    case "$TATAR_TEST_BIN" in
        /*) if [ -d "$TATAR_TEST_BIN" ] && [ ! -L "$TATAR_TEST_BIN" ] && [ -O "$TATAR_TEST_BIN" ] && \
                [ -z "$(find "$TATAR_TEST_BIN" -maxdepth 0 -perm /022 2>/dev/null)" ]; then
                PATH="$TATAR_TEST_BIN:$PATH"
                TEST_BIN_NOTE="TATAR_TEST_BIN is set: programs in $TATAR_TEST_BIN ran before the system ones (a test run, not a field collection)"
            else
                TEST_BIN_NOTE="TATAR_TEST_BIN was set but ignored: $TATAR_TEST_BIN is not a directory this account owns that only it can write to"
            fi ;;
        *)  TEST_BIN_NOTE="TATAR_TEST_BIN was set but ignored: it is not an absolute path" ;;
    esac
fi
export PATH

VERSION="1.24.2"
# The Enterprise ATT&CK release the technique ids are taken from (summary.json, findings.json).
ATTACK_VERSION="20.1"
# 'tool' in summary.json MUST be identical on every platform: 'platform' is the
# discriminator, so a "(Linux)" suffix here breaks grouping by tool name in any
# dashboard that ingests both editions. The edition stays visible to humans via
# TOOL_DISPLAY (banner, help, report and chain of custody).
TOOL="TATAR Triage Toolkit"
TOOL_DISPLAY="$TOOL (Linux)"

# Field separator for the findings pipeline. MUST be non-whitespace: bash 'read'
# collapses consecutive whitespace-IFS delimiters, which would drop empty fields
# (empty detail/technique/suppressReason) and shift every column after them.
FSEP="$(printf '\037')"   # ASCII Unit Separator (0x1F)
# Separator for the elements INSIDE one array-valued column (paths). A finding
# record stays one flat line, so an array needs a second level of separation.
# Deliberately not JSON-in-a-column: modules write raw bytes and exactly one
# place turns them into JSON (_emit_findings_json). Moving escaping into the
# modules would spread the one thing that must never be wrong across all of
# them. Both separators are stripped from every collected string in
# add_finding, so host data cannot inject a column or an array element.
GSEP="$(printf '\035')"   # ASCII Group Separator (0x1D)

# Evidence correlation rules: ruleId|name|modulesA|modulesB|what the agreement
# means. Deliberately FEW and NAMED -- a generic "anything that co-occurs" pass
# would relabel coincidence as evidence. A rule fires only when two findings
# from DIFFERENT modules name the SAME path. The Windows edition also carries
# COR-01 (download-then-execute); Mark-of-the-Web has no Linux equivalent, so
# there is nothing here to mirror, and that asymmetry is declared in
# .github/scripts/check_docs_parity.py rather than left to be discovered.
CORRELATION_RULES="COR-02|autorun-on-suspect-file|persistence|indicators|an autorun entry points at a file that is itself suspect"

# The module currently running, recorded on every finding it raises so an
# analyst can tell which collector made the claim. Set by the dispatch loop.
CURRENT_MODULE=""

# --quick: the highest-signal subset, for the case this tool exists for - a
# responder on a host they want to be off again quickly. Chosen by MEASUREMENT
# on this edition, not by taste:
#
#   every module below          0.10 - 0.27s each   (~1.3s for the whole set)
#   suid                        4.05s               excluded: find / -xdev
#
# It answers "is something wrong on this host". It does NOT answer "how did it
# get here" - that is what --all is for. Saying which question a profile
# answers is more useful than listing what it leaves out.
#
# NOTE the asymmetry with the Windows edition, which excludes `indicators`:
# there that module walks temp and appdata for executables and costs 16.9s,
# while here the same name costs 0.27s. The profiles are per-platform because
# the measurements are.
QUICK_MODULES="sysinfo network process sessions users services persistence indicators bashhistory sshkeys"

# ---------------------------------------------------------------------------
# Argument parsing  (-flag / --flag, case-insensitive-ish)
# ---------------------------------------------------------------------------
ALL=0; LIST=0; HELP=0; COMPRESS=0; SILENT=0; DUMP_DELETED=0; DRYRUN=0; QUICK=0
OUTPUT_BASE="/tmp/forensic"; CASE_ID=""; EXAMINER=""
MODULES=""; UNKNOWN=""; ALLOWLIST=""; IOCFILE=""

# A value-taking flag must be followed by an actual value. Without this guard
# 'shift; VAR="$1"' swallowed the NEXT FLAG (or nothing at all): `--all --output`
# left OUTPUT_BASE empty and wrote the evidence tree to "/" on the suspect host,
# and `--output --caseid IR-1` silently dropped the case id. A usage error is
# printed to stderr even under --silent: a cron/SSH run must not exit 1 mutely.
need_val() {  # need_val FLAG_AS_TYPED [NEXT_TOKEN]
    case "${2-}" in
        ''|-*) printf '%s\n' "[x] FATAL: $1 requires a value" >&2; exit 1 ;;
    esac
}

NORMAL_PRIORITY=0; FAIL_ON=""
while [ $# -gt 0 ]; do
    raw="$1"
    key="$(printf '%s' "$raw" | sed 's/^--*//' | tr '[:upper:]' '[:lower:]')"
    case "$key" in
        all)         ALL=1 ;;
        quick|fast)  QUICK=1 ;;
        list)        LIST=1 ;;
        help|h|\?)   HELP=1 ;;
        compress)    COMPRESS=1 ;;
        silent|quiet|q) SILENT=1 ;;
        dry-run|dryrun|preview) DRYRUN=1 ;;
        dump-deleted|dumpdeleted) DUMP_DELETED=1 ;;
        modules)     need_val "$raw" "${2-}"; shift; MODULES="$(printf '%s' "$1" | tr ',' ' ')" ;;
        output|outputpath|o) need_val "$raw" "${2-}"; shift; OUTPUT_BASE="$1" ;;
        caseid|case) need_val "$raw" "${2-}"; shift; CASE_ID="$1" ;;
        examiner)    need_val "$raw" "${2-}"; shift; EXAMINER="$1" ;;
        allowlist|allow) need_val "$raw" "${2-}"; shift; ALLOWLIST="$1" ;;
        ioc|iocfile|iocs) need_val "$raw" "${2-}"; shift; IOCFILE="$1" ;;
        normal-priority|normalpriority) NORMAL_PRIORITY=1 ;;
        # --fail-on high: exit 3 when an active High finding was raised, for an
        # RMM / SOAR caller that branches on the exit code. --fail-on
        # correlated: only when an active High is backed by another finding.
        # Opt-in, so the documented 0 / 1 / 2 of every existing caller is unchanged.
        fail-on|failon)
            need_val "$raw" "${2-}"; shift
            case "$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')" in
                high) FAIL_ON=High ;;
                correlated) FAIL_ON=Correlated ;;
                *) printf '%s\n' "[x] FATAL: $raw takes high or correlated, not '$1'" >&2; exit 1 ;;
            esac ;;
        *)           UNKNOWN="$UNKNOWN $raw" ;;
    esac
    shift
done

# ---------------------------------------------------------------------------
# Globals / helpers
# ---------------------------------------------------------------------------
ERROR_COUNT=0
OUTDIR=""
REPORT=""
EXECLOG=""
FINDINGS_FILE=""      # FSEP-separated; see add_finding for the column list
RUN_VERDICT=""        # see run_verdict; set by write_summary
RULES_MAP=""          # finding id <TAB> ruleId; see add_finding
LIMITS_FILE=""        # FSEP-separated: module | limitation (see add_note)
STATS_FILE=""         # key \t value

# ---------------------------------------------------------------------------
# Evidence is private; text from the host is data
# ---------------------------------------------------------------------------
# The evidence set holds process command lines, shell histories and key
# metadata. With the default umask it was world-readable (755 / 644), so any
# other account on the machine could read what the collector had gathered.
# Everything this run creates is owner-only; a folder the tool creates is 700.
umask 077

# A terminal acts on control characters: an ESC sequence in a file name can
# clear the screen or rewrite a line of summary.txt while an analyst reads it,
# and a bidirectional override reorders what they see. Anything this tool
# GENERATES has them replaced - '?' inside a finding, the visible form \xNN or
# <U+202E> in the report and the other generated text files. Verbatim copies of
# host files (hosts.txt, histories, configs) are evidence and stay as collected.
san_into() {  # san_into VAR VALUE
    local LC_ALL=C v="$2"
    v=${v//[[:cntrl:]]/?}
    v=${v//$'\xe2\x80\xaa'/?}; v=${v//$'\xe2\x80\xab'/?}; v=${v//$'\xe2\x80\xac'/?}
    v=${v//$'\xe2\x80\xad'/?}; v=${v//$'\xe2\x80\xae'/?}
    v=${v//$'\xe2\x81\xa6'/?}; v=${v//$'\xe2\x81\xa7'/?}; v=${v//$'\xe2\x81\xa8'/?}; v=${v//$'\xe2\x81\xa9'/?}
    printf -v "$1" '%s' "$v"
}
SAN_SED=""
for _c in 01 02 03 04 05 06 07 08 0b 0c 0d 0e 0f 10 11 12 13 14 15 16 17 18 19 1a 1b 1c 1d 1e 1f 7f; do
    SAN_SED="${SAN_SED}s/\\x${_c}/\\\\x${_c}/g;"
done
for _c in 80,aa,202A 80,ab,202B 80,ac,202C 80,ad,202D 80,ae,202E 81,a6,2066 81,a7,2067 81,a8,2068 81,a9,2069; do
    _b1="${_c%%,*}"; _rest="${_c#*,}"; _b2="${_rest%%,*}"; _cp="${_rest#*,}"
    SAN_SED="${SAN_SED}s/\\xe2\\x${_b1}\\x${_b2}/<U+${_cp}>/g;"
done
unset _c _b1 _b2 _rest _cp
sanitize_stream() { LC_ALL=C tr -d '\000' | LC_ALL=C sed -e "$SAN_SED"; }
sanitize_file() {  # sanitize_file PATH : in place, keeps the file's mode
    local f="$1" t
    [ -f "$f" ] || return 0
    t="$(mktmp)"
    if sanitize_stream < "$f" > "$t" 2>/dev/null; then cat "$t" > "$f"; fi
    rm -f "$t"
}

# Every temporary file lives in ONE private directory that is removed on exit
# and on SIGINT / SIGTERM / SIGHUP. Before this, a run left a temp file behind
# in /tmp every time and an interrupted run left all of them.
TATAR_TMP=""
mktmp() { mktemp "${TATAR_TMP:-${TMPDIR:-/tmp}}/t.XXXXXX"; }
cleanup_tmp() {
    [ -n "${TATAR_TMP:-}" ] && rm -rf "$TATAR_TMP" 2>/dev/null
    # an interrupted run still leaves partial evidence: keep it private
    [ -n "${OUTDIR:-}" ] && [ -d "$OUTDIR" ] && chmod -R go-rwx "$OUTDIR" 2>/dev/null
    return 0
}

c_out_nonl() {   # console output without the line break, suppressed by --silent
    [ "$SILENT" -eq 1 ] && return 0
    local _m; san_into _m "$1"
    printf '%s' "$_m"
}

c_out() {   # console output, suppressed by --silent
    [ "$SILENT" -eq 1 ] && return 0
    local _m; san_into _m "$1"
    printf '%s\n' "$_m"
}

# Log and report lines are UTC with a Z, like the findings and the summary.
now() { date -u '+%Y-%m-%dT%H:%M:%SZ'; }
now_ms() { date -u '+%Y-%m-%dT%H:%M:%S.%3NZ' 2>/dev/null || date -u '+%Y-%m-%dT%H:%M:%SZ'; }
iso() { date -u '+%Y-%m-%dT%H:%M:%SZ'; }
iso_mtime() {  # iso_mtime FILE -> the file's mtime as ISO 8601 UTC, or '-'
    # `stat -c '%y'` prints LOCAL time with nanoseconds and an offset
    # (2026-12-13 12:53:15.227000000 +0800). The Windows edition writes every
    # timestamp as ISO 8601 UTC, so timeline.csv from the two editions could
    # not be sorted together without a parser that normalises offsets - and a
    # reader who did not notice the offset read the times as UTC and was
    # silently wrong by the time-zone difference. %Y is the epoch, which has
    # no zone to get wrong.
    local e
    e="$(stat -c '%Y' "$1" 2>/dev/null)"
    [ -n "$e" ] || { printf '%s' '-'; return 0; }
    date -u -d "@$e" '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null || printf '%s' '-'
}

execlog() {  # execlog LEVEL MESSAGE
    [ -z "$EXECLOG" ] && return 0
    local _lm; san_into _lm "$2"
    printf '[%s] [%-6s] %s\n' "$(now_ms)" "$1" "$_lm" >> "$EXECLOG"
}

report() { printf '%s\n' "$1" >> "$REPORT"; }
section() { printf '\n===== %s =====\n\n' "$1" >> "$REPORT"; }

# A NOTE is an expected condition that means the module did LESS than its
# section header claims - not an error, so it must not change the exit code,
# but not invisible either. The Windows edition has carried these as Add-Note
# for releases; recording them in one place makes the whole set machine-readable
# through summary.moduleLimitations. Schema 1.3 refused to put this on every
# finding because it describes a MODULE, not a finding; this is that field at
# the level it belongs to.
add_note() {  # add_note MESSAGE
    local msg; san_into msg "$1"
    execlog "WARN" "$msg"
    # A note raised before any module starts - "not running as root" is the
    # big one - used to be filed under an EMPTY module name. It then grouped
    # under a blank key in summary.json and was dropped entirely from
    # paste.txt, which is the one place a reader most needs to see it.
    [ -n "${LIMITS_FILE:-}" ] && printf '%s\037%s\n' "${CURRENT_MODULE:-(run)}" "$(printf '%s' "$msg" | tr '\t\n\035\037' '    ')" >> "$LIMITS_FILE"
    return 0
}

add_err() {  # add_err MESSAGE
    ERROR_COUNT=$((ERROR_COUNT+1))
    local _em; san_into _em "$1"
    printf '[%s] ERROR: %s\n' "$(now)" "$_em" >> "$REPORT"
    execlog "ERROR" "$_em"
}

add_stat() { printf '%s\t%s\n' "$1" "$2" >> "$STATS_FILE"; }

# Centralized MITRE ATT&CK mapping - keep all technique logic in ONE place.
map_technique() {  # map_technique CATEGORY MESSAGE -> space-separated technique IDs
    local c="$1" m="$2"
    case "$c" in
        network)     echo "T1565.001" ;;
        process)     case "$m" in *DELETED*) echo "T1620 T1070.004";; *) echo "T1059";; esac ;;
        sessions)    echo "T1110" ;;
        users)       case "$m" in *"UID 0"*) echo "T1136 T1078";; *) echo "T1078";; esac ;;
        persistence) echo "T1053.003" ;;
        suid)        echo "T1548.001" ;;
        sshkeys)     echo "T1098.004" ;;
        bashhistory) echo "T1552.003" ;;
        indicators)  case "$m" in *writable*) echo "T1222.002";; *) echo "T1036";; esac ;;
        context)     echo "T1610" ;;
        *)           echo "" ;;
    esac
}

# Artifact classes: `category` says which module raised a finding, artifactClass
# says what the evidence IS. Different axes - `persistence` covers cron, systemd
# units, rc files and shell profiles at once, so a rule written against the
# category cannot aim at one of them. Same vocabulary the Windows edition uses,
# held to it by check_docs_parity.py; the list is closed so a typo cannot invent
# a class no rule will ever match.
ARTIFACT_CLASSES="account admin-group ml-model bash-history cron deleted-binary dns-cache hosts-file ioc-match kernel-driver logon-failure network-connection package process-commandline service ssh-key suid temp-executable unknown writable-path"

recommendation_for() {  # recommendation_for CATEGORY -> one static next step (schema 1.8)
    # Same text as Get-Recommendation in Tatar.ps1; tests/fixtures/recommendations.tsv is the shared reference.
    case "$1" in
        process) printf '%s' "Check the image path, signature, parent process and network connections; hash the binary and look it up before ending the process." ;;
        persistence) printf '%s' "Find who created the entry and when, hash what it launches, and compare it with a known-good build before removing it." ;;
        privesc) printf '%s' "Confirm a standard user can write to the path or setting; fix the permissions or quote the path, then re-scan to confirm it is gone." ;;
        lateral) printf '%s' "Identify the source host and account, check the matching logon events from the same time, and look for the same tool on other hosts." ;;
        rmm) printf '%s' "Ask the owner whether this remote-management tool is approved; if not, record when and by which account it was installed before removing it." ;;
        useractivity) printf '%s' "Ask the user whether they ran it; check where the file came from and when it first appeared." ;;
        obfscan) printf '%s' "Decode the script in a safe place without running it; look for download commands, encoded payloads and where the file came from." ;;
        indicators) printf '%s' "Hash the file, check where it came from and when it was created, and compare it with your allowlist before treating it as hostile." ;;
        motw) printf '%s' "Check where the download came from and whether it was opened or run afterwards." ;;
        drivers) printf '%s' "Hash the driver and compare it with a known-vulnerable driver list such as LOLDrivers; find who installed it and when, and whether its service is meant to exist." ;;
        kernelmods) printf '%s' "Check which package owns the module and whether it is meant to be loaded; compare its file with the vendor build before unloading it." ;;
        network) printf '%s' "Compare the entry, address or name with what this host is meant to use or reach; find the process behind an unexpected one, and remember that a hosts override can redirect traffic." ;;
        sessions) printf '%s' "List the source addresses and target accounts in the logon events and check whether any attempt later succeeded." ;;
        users) printf '%s' "Confirm the account or privilege rule is expected and who added it when; remove the extra privilege, set a password or disable the account if it is not needed." ;;
        eventlogs) printf '%s' "Read the events the finding names in the EventLogs folder, check whether the account, address or change was expected, and whether a log was cleared or stopped on purpose." ;;
        suid) printf '%s' "Verify the file against the package manager and confirm it is meant to carry the setuid bit." ;;
        sshkeys) printf '%s' "Confirm each key belongs to a known person or system and check when authorized_keys last changed." ;;
        bashhistory) printf '%s' "Read the surrounding commands and timestamps for downloads, credential use and cleanup." ;;
        context) printf '%s' "Confirm whether this host is meant to run containers or is inside one; review mounted paths and privileges." ;;
        firewall) printf '%s' "Find who changed the protection setting and when (the event log of the product), and restore it unless the change is documented." ;;
        ioc) printf '%s' "A match from your own indicator list; confirm it is not a coincidence, then search other hosts for the same indicator." ;;
        *) printf '%s' "Review the evidence section named in this finding and confirm with the owner whether it is expected." ;;
    esac
}

# finding_shape MESSAGE -> the message with what varies between two findings
# of one rule taken out: quoted names become '*', a token holding a path
# separator becomes <path> (consecutive ones are one), digits become N.
# PRESENTATION ONLY: summary.txt prints the first three findings of a shape
# and names the ids of the rest; findings.json keeps every one. Pure; the
# Windows twin is Get-FindingShape and tests/fixtures/finding-shape-cases.tsv
# holds both to the same table.
# The shape rule as one awk function, so summary.txt can take the shape of
# every finding in a single pass instead of a process per finding.
SHAPE_AWK='function shape(s,   out, n, T, r, prev, i, t) {
    out = ""
    while (match(s, /\047[^\047]*\047/)) { out = out substr(s, 1, RSTART - 1) "\047*\047"; s = substr(s, RSTART + RLENGTH) }
    s = out s
    n = split(s, T, /[ \t]+/); r = ""; prev = ""
    for (i = 1; i <= n; i++) {
        t = T[i]; if (t == "") continue
        if (t ~ /[\\\/]/) t = "<path>"; else gsub(/[0-9]+/, "N", t)
        if (t == "<path>" && prev == "<path>") continue
        r = (r == "" ? t : r " " t); prev = t
    }
    return r
}
'
finding_shape() {
    printf '%s\n' "$1" | awk "$SHAPE_AWK"' { print shape($0) }'
}

# self_check_verdict HASH NAME SUMSFILE -> ok | mismatch | not-listed. The
# collector's own SHA-256 against the SHA256SUMS file each release attaches
# beside the scripts; a name is compared by its last path component, exactly
# (the Windows twin Get-SelfCheckVerdict ignores case). Pure apart from reading
# SUMSFILE; tests/test-self-check.sh.
self_check_verdict() {
    awk -v h="$1" -v n="$2" '
        { sub(/\r$/, "") }
        match($0, /^[ \t]*[0-9a-fA-F]{64}[ \t]+/) {
            hh = $1; f = substr($0, RLENGTH + 1); sub(/^\*/, "", f); sub(/[ \t]+$/, "", f); sub(/.*\//, "", f)
            if (f == n) { print (tolower(hh) == tolower(h) ? "ok" : "mismatch"); found = 1; exit }
        }
        END { if (!found) print "not-listed" }' "$3"
}
# free_space_note FREE_KB WHERE -> the limitation for an evidence volume short
# of space (under 1 GB), or nothing. Same wording as the Windows edition's
# Get-FreeSpaceNote.
free_space_note() {
    case "$1" in ''|*[!0-9]*) return 0 ;; esac
    [ "$1" -lt 1048576 ] || return 0
    printf 'the evidence volume (%s) has only %s MB free; a run that fills it stops writing evidence midway (a memory image needs as much free space as the RAM)' "$2" "$(( $1 / 1024 ))"
}
# run_verdict ACTIVE_HIGH QUICK RAN TOTAL -> the one line that answers "look
# further or not?" before any finding is read. A High is a lead, not a verdict,
# and no High is not a clean host: the wording says both. Word for word the
# Windows edition's Get-RunVerdict (tests/test-run-verdict.sh).
run_verdict() {
    if [ "${1:-0}" -gt 0 ] 2>/dev/null; then
        if [ "${2:-0}" = 1 ]; then
            printf 'LOOK FURTHER - %s active High finding(s): start with the first one below, then run --all and keep the evidence' "$1"
        else
            printf 'LOOK FURTHER - %s active High finding(s): start with the first one below, then keep the evidence (memory, disk) before anything on the host changes' "$1"
        fi
    elif [ "${2:-0}" = 1 ]; then
        printf 'no High finding in the quick profile (%s of %s modules) - not a clean bill of health; run --all when in doubt' "$3" "$4"
    else
        printf 'no High finding - read the Review leads and WHAT COULD NOT BE CHECKED before calling the host clean'
    fi
}

# run_exit_code ERRORS FAIL_ON ACTIVE_HIGH [ACTIVE_CORRELATED_HIGH] -> 3 with
# --fail-on high and an active High finding, or --fail-on correlated and an
# active High that another finding backs (it outranks 2: it is what the caller
# asked about), else 2 when a step logged an error, else 0. Same as Get-RunExitCode.
run_exit_code() {
    if [ "$2" = High ] && [ "${3:-0}" -gt 0 ]; then printf 3
    elif [ "$2" = Correlated ] && [ "${4:-0}" -gt 0 ]; then printf 3
    elif [ "${1:-0}" -gt 0 ]; then printf 2
    else printf 0; fi
}

# print_limit_lines: limitation lines on stdin -> "        - line" each, with
# the lines of one shape (finding_shape) past the third counted on one line.
# Six "the deleted binary behind PID n was NOT recovered" lines say one thing.
print_limit_lines() {
    awk "$SHAPE_AWK"'
        NF { line[++n] = $0; k[n] = shape($0); tot[k[n]]++ }
        END {
            for (i = 1; i <= n; i++) {
                if (++seen[k[i]] > 3) continue
                print "        - " line[i]
                if (seen[k[i]] == 3 && tot[k[i]] > 3) print "        - ... and " (tot[k[i]] - 3) " more of the same kind (all in summary.json)"
            }
        }'
}

limits_for_module() {  # limits_for_module MODULE -> its limitation lines, one per line
    [ -s "${LIMITS_FILE:-/nonexistent}" ] || return 0
    local _lm _lt
    while IFS="$FSEP" read -r _lm _lt; do
        [ -n "$_lt" ] || continue
        [ "$_lm" = "$1" ] || continue
        printf '%s\n' "$_lt"
    done < "$LIMITS_FILE"
}
map_module_coverage() {  # map_module_coverage STATUS "LIMITATION LINES" -> one word
    # How COMPLETE a module's evidence is. `status` already says whether a
    # module got to finish (ok / warn / failed / skipped); this says what the
    # reader needs to know - whether what it collected is the whole picture,
    # and if not, why not.
    #
    #   Collected    - it ran and recorded no limitation
    #   Partial      - it ran but hit a cap, a timeout or a parse failure
    #   AccessDenied - something was there but could not be read without root
    #   NotAvailable - the thing is simply not on this host
    #   Skipped      - requested but never ran
    #   Error        - it crashed; an empty section is MISSING EVIDENCE
    #
    # Derived from the limitations the module already recorded, so there is one
    # source of truth. The limitation text is reported verbatim either way;
    # this only decides which word heads it, and anything the patterns do not
    # recognise falls to Partial, which still says the coverage is incomplete.
    #
    # $2 is every limitation line for the module, newline-separated. grep -qiE
    # rather than `case`, so the table matches the Windows edition's -match
    # patterns word for word; tests/fixtures/module-coverage-cases.tsv holds
    # the two to the same answers.
    case "$1" in
        skipped) printf 'Skipped'; return 0 ;;
        failed)  printf 'Error';   return 0 ;;
    esac
    if [ -z "$(printf '%s' "$2" | tr -d '[:space:]')" ]; then
        [ "$1" = warn ] && { printf 'Partial'; return 0; }
        printf 'Collected'; return 0
    fi
    if grep -qiE 'without (root|administrator)|needs (root|administrator)|needs privilege|not readable|unreadable|could not be read|access denied|is needed to see|not running as (root|administrator)' <<< "$2"; then
        printf 'AccessDenied'; return 0
    fi
    if grep -qiE 'is not present|are not present|not installed|is not running|no .* (runs|daemon)|unavailable|is absent|does not exist|only lsof is present|only netstat is present|none of ' <<< "$2"; then
        printf 'NotAvailable'; return 0
    fi
    printf 'Partial'
}
map_usually_normal() {  # map_usually_normal SEVERITY MESSAGE -> true | false
    # Whether a finding is one of the shapes a machine nobody has touched shows
    # anyway - the list in docs/EXPECTED.md, "What a clean machine shows".
    #
    # PRESENTATION ONLY. The finding keeps its severity, stays in
    # findings.json, is never suppressed and is never hidden; it is listed
    # under its own heading so the handful that really want a look are not
    # buried under the dozen that do not. That is also why this is not a new
    # severity: a reader who filters on severity sees what they saw before.
    #
    # A shape that ages out of this list is shown under "needs attention",
    # which is the safe direction to be wrong in. The table is shared with the
    # Windows edition's Test-UsuallyNormal through
    # tests/fixtures/usually-normal-cases.tsv.
    #
    # High is NEVER usually normal. Note `case` is case-SENSITIVE, unlike the
    # PowerShell -match the other edition uses, so the patterns here spell the
    # messages exactly as the rules raise them.
    #
    # Deliberately NOT here: "Enabled local account with NO password required".
    # It is usually a policy flag on an account that does have a password, but
    # it is still a setting someone has to go and fix.
    [ "$1" = "Review" ] || { printf 'false'; return 0; }
    case "$2" in
        *"local Administrators member(s) besides the built-in account"*) printf 'true'; return 0 ;;
        "Executable or container downloaded from the internet"*)         printf 'true'; return 0 ;;
        "Suspicious pattern '"*)                                         printf 'true'; return 0 ;;
        *"executable file(s) written to temp/appdata locations"*)        printf 'true'; return 0 ;;
        "Remote access / RMM tool present"*)                             printf 'true'; return 0 ;;
        "Microsoft Defender detected "*" and stopped it")                printf 'true'; return 0 ;;
        "Microsoft Defender detected "*"; its action is not on record") printf 'true'; return 0 ;;
        "sudoers grants NOPASSWD in "*)                                  printf 'true'; return 0 ;;
        "root has authorized_keys"*)                                     printf 'true'; return 0 ;;
        "Kernel module is out-of-tree or unsigned"*)                     printf 'true'; return 0 ;;
        *"kernel modules are out-of-tree or unsigned"*)                  printf 'true'; return 0 ;;
        "SUID binary outside standard paths"*)                           printf 'true'; return 0 ;;
        *"SUID binaries outside standard paths"*)                        printf 'true'; return 0 ;;
        "Running process from a deleted binary that its package has since replaced"*) printf 'true'; return 0 ;;
    esac
    printf 'false'
}
map_artifact_class() {  # map_artifact_class CATEGORY "MESSAGE DETAIL"
    local c="$1" t="$2"
    case "$c" in
        persistence) case "$t" in *cron*|*Cron*) echo "cron";; *) echo "service";; esac ;;
        process)     case "$t" in *DELETED*|*deleted*) echo "deleted-binary";; *) echo "process-commandline";; esac ;;
        users)       case "$t" in *sudo*|*wheel*|*admin*) echo "admin-group";; *) echo "account";; esac ;;
        network)     case "$t" in *hosts*) echo "hosts-file";; *DNS*|*resolv*) echo "dns-cache";; *) echo "network-connection";; esac ;;
        kernelmods)  echo "kernel-driver" ;;
        indicators)  case "$t" in "ML model"*) echo "ml-model";; *writable*) echo "writable-path";; *) echo "temp-executable";; esac ;;
        sessions)    echo "logon-failure" ;;
        suid)        echo "suid" ;;
        sshkeys)     echo "ssh-key" ;;
        bashhistory) echo "bash-history" ;;
        packages)    echo "package" ;;
        ioc)         echo "ioc-match" ;;
        *)           echo "unknown" ;;
    esac
}

FIND_SEQ=0
# The next finding number, counted from the files the findings are written to. A counter kept in a
# shell variable does not survive add_finding being called from the right-hand side of a pipe (a
# subshell), and several checks do exactly that; the result was one id on several findings.
next_find_seq() {
    local a=0 b=0
    [ -n "${FINDINGS_FILE:-}" ] && [ -f "$FINDINGS_FILE" ] && a=$(grep -c '^TTR-F-' "$FINDINGS_FILE" 2>/dev/null)
    [ -n "${F2:-}" ] && [ -f "$F2" ] && b=$(grep -c '^TTR-F-' "$F2" 2>/dev/null)
    FIND_SEQ=$(( ${a:-0} + ${b:-0} + 1 ))
}
# Active findings that name a UTC time, as TIME<FSEP>SEV<FSEP>ID<FSEP>MESSAGE,
# oldest first. Reads the processed findings file on stdin. The first time
# marked Z or UTC in the message or detail is taken; a bare date is not.
# Plain POSIX awk (no {n} intervals: mawk does not have them).
timed_findings() {
    awk -F"$FSEP" -v OFS="$FSEP" '
        $8 != "true" {
            t = $4 " " $5
            if (match(t, /[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9][T ][0-9][0-9]:[0-9][0-9](:[0-9][0-9])?(\.[0-9]+)?(Z| UTC)/)) {
                v = substr(t, RSTART, RLENGTH)
                print substr(v, 1, 10) "T" substr(v, 12, 5) "Z", $2, $1, $4
            }
        }' | sort
}

add_finding() {  # RULE_ID=LNX-... add_finding SEVERITY CATEGORY MESSAGE DETAIL [TECHNIQUE(s)]
    local sev="$1" cat="$2" msg="$3" det="$4" tech="${5:-}" rid="${RULE_ID:-}"
    # Strip both record separators as well as tab/newline: these strings come
    # from the suspect host, so a crafted filename must not be able to add a
    # column or an array element to the record.
    msg=$(printf '%s' "$msg" | tr '\t\n\035\037' '    ')
    det=$(printf '%s' "$det" | tr '\t\n\035\037' '    ')
    # control and bidirectional characters from the host: see san_into
    san_into msg "$msg"; san_into det "$det"
    [ -z "$tech" ] && tech="$(map_technique "$cat" "$msg")"
    local id conf
    # An unknown severity used to become confidence 0.3 in silence - a value no
    # collector emits and both test suites reject. Fail at the call site instead
    # of shipping a finding the contract does not allow.
    case "$sev" in
        High)   conf=0.7 ;;
        Review) conf=0.4 ;;
        *)      add_err "add_finding: unknown severity '$sev' for '$msg' - finding not recorded (expected High or Review)"; return 1 ;;
    esac
    # columns (FSEP-delimited):
    #   id | sev | cat | msg | det | tech | conf | module | collected_at | class
    local acls
    acls="$(map_artifact_class "$cat" "$msg $det")"
    # Closed vocabulary, same reason the severity above is closed: a class
    # nobody declared is a class no allowlist or IOC rule will ever match, and
    # it would reach a SIEM before anyone noticed.
    case " $ARTIFACT_CLASSES " in
        *" $acls "*) : ;;
        *) add_err "add_finding: unknown artifactClass '$acls' for '$msg' - finding not recorded"; return 1 ;;
    esac
    # ruleId names the check that raised the finding, independent of its
    # wording: allowlists, diffs and the precision gate key on it. Every call
    # site sets RULE_ID (check_rule_ids.py); a missing or malformed one is
    # refused like an unknown severity. It travels in a sidecar keyed by the
    # finding id, so the positional record columns stay as they are.
    if ! [[ "$rid" =~ ^LNX-[A-Z0-9]+(-[A-Z0-9]+)*$ ]]; then
        add_err "add_finding: missing or malformed ruleId '$rid' for '$msg' - finding not recorded"; return 1
    fi
    # The id is issued only now, so a refused call leaves no gap in TTR-F.
    next_find_seq
    id=$(printf 'TTR-F-%03d' "$FIND_SEQ")
    [ -n "${RULES_MAP:-}" ] && printf '%s\t%s\n' "$id" "$rid" >> "$RULES_MAP"
    printf '%s\037%s\037%s\037%s\037%s\037%s\037%s\037%s\037%s\037%s\n' \
        "$id" "$sev" "$cat" "$msg" "$det" "$tech" "$conf" "$CURRENT_MODULE" "$(iso)" "$acls" >> "$FINDINGS_FILE"
}

# Why a finding carries the confidence it does. The number is derived, so the
# reason is derived with it - stating it in the record is what makes the number
# auditable instead of a magic constant the consumer has to look up.
conf_reason() {  # $1 = confidence
    case "$1" in
        0.95) printf '%s' "an indicator from the supplied IOC feed matched this finding (see iocIndicator)" ;;
        0.85) printf '%s' "two independent artifacts named the same path (the correlation pass overwrites this with the rule that fired)" ;;
        0.7)  printf '%s' "severity High: a strong lead on its own, but the tool did not confirm it" ;;
        0.4)  printf '%s' "severity Review: the pattern also occurs in benign configurations" ;;
        *)    printf '%s' "" ;;
    esac
}

# --- Allowlist helpers (Linux trust signals: path glob, sha256, package owner) ---
al_extract_items() {  # $1=json key -> newline-separated values from $ALLOWLIST
    [ -n "$ALLOWLIST" ] && [ -r "$ALLOWLIST" ] || return 0
    if have python3; then
        python3 -c 'import json,sys
try:
    d=json.load(open(sys.argv[1],encoding="utf-8-sig"))  # utf-8-sig: a file saved with a BOM is still JSON
    for x in d.get(sys.argv[2],[]):
        print(x)
except Exception:
    pass' "$ALLOWLIST" "$1" 2>/dev/null
    else
        # crude fallback: pull quoted strings from the "key": [ ... ] array
        sed -n "/\"$1\"[[:space:]]*:[[:space:]]*\[/,/]/p" "$ALLOWLIST" 2>/dev/null \
          | grep -oE '"[^"]*"' | sed 's/^"//; s/"$//' | grep -vx "$1"
    fi
}

pkg_owns() {  # $1=path -> 0 if the file belongs to an installed system package
    local p="$1"
    [ -n "$p" ] && [ -e "$p" ] || return 1
    if have dpkg-query && dpkg-query -S "$p" >/dev/null 2>&1; then return 0; fi
    if have dpkg && dpkg -S "$p" >/dev/null 2>&1; then return 0; fi
    if have rpm && rpm -qf "$p" >/dev/null 2>&1; then return 0; fi
    # Arch and its derivatives (Artix, Manjaro): with neither dpkg nor rpm
    # present, EVERY packaged file looked unowned, so package ownership could
    # neither clear a SUID binary nor allowlist a finding on those hosts.
    if have pacman && pacman -Qo "$p" >/dev/null 2>&1; then return 0; fi
    if have apk && apk info --who-owns "$p" >/dev/null 2>&1; then return 0; fi
    return 1
}

pkg_file_intact() {  # $1=path -> 0 if a package owns the file and its manager says the file matches the package
    local p="$1" q pkg
    [ -f "$p" ] || return 1
    for q in "$p" "${p#/usr}"; do
        [ -n "$q" ] || continue
        if have dpkg-query && have dpkg; then
            pkg=$(dpkg-query -S "$q" 2>/dev/null | grep -v '^diversion' | head -n 1 | cut -d: -f1)
            [ -n "$pkg" ] || continue
            # dpkg --verify lists only the files that differ from the package.
            dpkg --verify "$pkg" 2>/dev/null | awk -v a="$p" -v b="$q" '$NF == a || $NF == b { bad = 1 } END { exit bad ? 0 : 1 }' && return 1
            return 0
        fi
        if have rpm && rpm -qf "$q" >/dev/null 2>&1; then
            rpm -Vf "$q" 2>/dev/null | awk -v a="$p" -v b="$q" '$NF == a || $NF == b { bad = 1 } END { exit bad ? 0 : 1 }' && return 1
            return 0
        fi
        # pacman -Qkk verifies a package file by file and prints one line per
        # file that differs; the path is not the last field there ("pkg:
        # /path (Size mismatch)"), so the line is matched by literal substring
        # with index() rather than by $NF.
        if have pacman && pacman -Qo "$q" >/dev/null 2>&1; then
            pkg=$(pacman -Qoq "$q" 2>/dev/null | head -n 1)
            [ -n "$pkg" ] || continue
            pacman -Qkk "$pkg" 2>/dev/null | awk -v a="$p" -v b="$q" 'index($0, a) || index($0, b) { bad = 1 } END { exit bad ? 0 : 1 }' && return 1
            return 0
        fi
    done
    return 1
}

al_paths_of() {  # $1=msg $2=detail -> EVERY absolute path token, one per line
    # The suppression pass has to see all of them: judging a finding by a single
    # token let `dpkg -S /tmp` allowlist an aggregate about files in /tmp.
    printf '%s %s' "$1" "$2" | grep -oE '/[A-Za-z0-9_.+-][A-Za-z0-9_./+-]*' | awk '!seen[$0]++'
}

al_path_of() {  # $1=msg $2=detail -> best absolute path token
    # A finding can mention several paths ("/tmp/x runs from /usr/bin/foo"). Taking
    # the first one blindly hashed or globbed the wrong file, so prefer a token
    # that exists on disk and fall back to the first one.
    local toks first p
    toks="$(al_paths_of "$1" "$2")"
    [ -n "$toks" ] || return 0
    first="$(printf '%s\n' "$toks" | head -n1)"
    while IFS= read -r p; do
        [ -n "$p" ] || continue
        if [ -e "$p" ]; then printf '%s' "$p"; return 0; fi
    done <<EOF
$toks
EOF
    printf '%s' "$first"
}

feed_problem_shell() {  # feed_problem_shell FILE KIND -> a reason on stdout, without python3
    # The two failures that actually happen can be caught without a JSON
    # parser: a file that is not an object at all (HTML error page, CSV, a
    # half-written download) and an IOC feed with no indicators in it. A body
    # that is malformed deeper than that is NOT caught here - feed_problem's
    # caller says so rather than implying the feed was fully checked.
    local first n=0 k
    # Drop whitespace, control bytes and every high byte, which also removes a
    # UTF-8 BOM, then look at the first character that is left.
    first=$(LC_ALL=C tr -d '\000-\040\177-\377' < "$1" 2>/dev/null | cut -c1)
    if [ "$first" != "{" ]; then
        printf '%s' "the top level is not a JSON object"
        return 0
    fi
    if [ "$2" = "IOC file" ]; then
        for k in hashes ips domains filenames; do
            n=$(( n + $(feed_array_count "$1" "$k") ))
        done
        [ "$n" -eq 0 ] && printf '%s' "it holds no indicator in hashes, ips, domains or filenames"
    fi
    return 0
}
feed_array_count() {  # feed_array_count FILE KEY -> how many non-empty strings that array holds
    # json_array_items' sed fallback cannot do this job: on a feed written as
    # ONE line its range match prints the whole line, so the OTHER keys' names
    # are counted as values and {"hashes":[],"ips":[]} looks full when it is
    # empty. Flatten the file, cut out exactly the bracketed run that follows
    # the key, and count the quoted strings inside it.
    LC_ALL=C tr -d '\n\r\t' < "$1" 2>/dev/null \
      | sed -n "s/.*\"$2\"[[:space:]]*:[[:space:]]*\[\([^]]*\)\].*/\1/p" \
      | grep -oE '"[^"]*"' | sed 's/^"//; s/"$//' | grep -c '[^[:space:]]'
}
feed_problem() {  # feed_problem FILE KIND -> a reason on stdout when the file cannot work, nothing when it can
    # Without python3 this used to return "no problem" for ANY file, so on a
    # host with no python3 a broken feed was accepted in silence - the exact
    # quiet no-op this check exists to stop. Fall back to shell checks instead.
    have python3 || { feed_problem_shell "$1" "$2"; return 0; }
    python3 -c 'import json,sys
try:
    d=json.load(open(sys.argv[1],encoding="utf-8-sig"))
except Exception:
    print("not valid JSON"); sys.exit()
if not isinstance(d,dict):
    print("the top level is not a JSON object"); sys.exit()
if sys.argv[2]=="IOC file":
    n=0
    for k in ("hashes","ips","domains","filenames"):
        v=d.get(k)
        if isinstance(v,list): n+=sum(1 for x in v if isinstance(x,str) and x.strip())
    if n==0: print("it holds no indicator in hashes, ips, domains or filenames")' "$1" "$2" 2>/dev/null
}
json_array_items() {  # $1=file $2=key -> newline-separated array values
    [ -n "$1" ] && [ -r "$1" ] || return 0
    if have python3; then
        python3 -c 'import json,sys
try:
    d=json.load(open(sys.argv[1],encoding="utf-8-sig"))  # utf-8-sig: a file saved with a BOM is still JSON
    for x in d.get(sys.argv[2],[]):
        print(x)
except Exception:
    pass' "$1" "$2" 2>/dev/null
    else
        sed -n "/\"$2\"[[:space:]]*:[[:space:]]*\[/,/]/p" "$1" 2>/dev/null \
          | grep -oE '"[^"]*"' | sed 's/^"//; s/"$//' | grep -vx "$2"
    fi
}

# Evidence correlation. One artifact is a lead; two independent artifacts
# naming the SAME path is a different statement, and the tool used to throw it
# away. A top-level function rather than inline code so tests/test-correlation.sh
# can lift and exercise it against synthetic findings without running a
# collection -- the same technique tests/test-json-escape.sh uses.
#
# Input : $1 = the augmented findings file (F2), 15 FSEP-separated columns.
# Output: the number of findings raised, on stdout. The file is rewritten in
#         place; only columns 7 (confidence) and 14 (confidenceReason) change.
#
# Runs LAST, after the allowlist (column 8) and after IOC matching (column 10),
# skipping both: a suppressed path was already judged known-good, so correlating
# on it would re-raise exactly the noise the allowlist removed, and an IOC hit
# already carries 0.95. Severity is the analyst's scale and is never touched,
# nothing is merged away, and nothing is invented -- correlation makes an
# existing lead more credible, it does not make a new claim.
correlate_findings() {
    local f2="$1" count=0
    # relatedIds (schema 1.9): every pair a rule linked, both ways, one
    # "id<TAB>other id" per line in a sidecar next to F2. Written whether or
    # not the confidence changed: a finding already at 0.85 is still linked.
    : > "$f2.related"
    if [ -s "$f2" ]; then
        local CORR_HIT; CORR_HIT="$(mktmp)"
        awk -F"$FSEP" -v GS="$GSEP" -v RULES="$CORRELATION_RULES" -v OFS="$FSEP" '
            {
                if ($8 == "true" || $10 == "true") next
                n = split($13, P, GS)
                for (i = 1; i <= n; i++) {
                    if (P[i] == "") continue
                    # NOT lowercased: Linux paths are case-sensitive, so
                    # /tmp/x and /Tmp/X are different files and folding them
                    # would correlate two unrelated findings. The Windows
                    # edition lowercases for the opposite reason.
                    k = P[i]; cnt[k]++
                    pid[k, cnt[k]] = $1; pmod[k, cnt[k]] = $11; pn[k] = cnt[k]
                }
            }
            END {
                nrules = split(RULES, RL, "\n")
                for (r = 1; r <= nrules; r++) {
                    if (RL[r] == "") continue
                    split(RL[r], Fld, "|")
                    na = split(Fld[3], A, " "); nb = split(Fld[4], B, " ")
                    for (k in pn) {
                        for (a = 1; a <= pn[k]; a++) {
                            oka = 0; for (x = 1; x <= na; x++) if (pmod[k, a] == A[x]) oka = 1
                            if (!oka) continue
                            for (b = 1; b <= pn[k]; b++) {
                                okb = 0; for (y = 1; y <= nb; y++) if (pmod[k, b] == B[y]) okb = 1
                                if (!okb) continue
                                # different findings from different modules: a
                                # module agreeing with itself is one artifact
                                # seen twice, not two artifacts agreeing.
                                if (pid[k, a] == pid[k, b]) continue
                                if (pmod[k, a] == pmod[k, b]) continue
                                print pid[k,a], Fld[1], Fld[2], pmod[k,a], pmod[k,b], pid[k,b], k, Fld[5]
                                print pid[k,b], Fld[1], Fld[2], pmod[k,b], pmod[k,a], pid[k,a], k, Fld[5]
                            }
                        }
                    }
                }
            }
        ' "$f2" > "$CORR_HIT"
        awk -F"$FSEP" '{ print $1 "\t" $6 }' "$CORR_HIT" | sort -u > "$f2.related"
        if [ -s "$CORR_HIT" ]; then
            local F2d CORR_DONE; F2d="$(mktmp)"; CORR_DONE="$(mktmp)"
            awk -F"$FSEP" -v OFS="$FSEP" -v DONE="$CORR_DONE" '
                NR == FNR {
                    if (!($1 in seen)) {
                        seen[$1] = 1; rid[$1] = $2; rnm[$1] = $3
                        ma[$1] = $4; mb[$1] = $5; oid[$1] = $6; pk[$1] = $7; rsn[$1] = $8
                    }
                    next
                }
                {
                    if (($1 in seen) && ($7 + 0 < 0.85)) {
                        # counted HERE, not from the candidate list: a second
                        # run still produces candidates but changes nothing, and
                        # reporting those as raised would make the execution log
                        # lie about what the pass did.
                        print $1 > DONE
                        $7 = "0.85"
                        $14 = rnm[$1] " (" rid[$1] "): " rsn[$1] " - " ma[$1] " and " mb[$1] \
                              " name the same path " pk[$1] " (see " oid[$1] ")"
                    }
                    print
                }
            ' "$CORR_HIT" "$f2" > "$F2d"
            mv "$F2d" "$f2"
            count=$( [ -s "$CORR_DONE" ] && sort -u "$CORR_DONE" | wc -l | tr -d ' ' || echo 0 )
            rm -f "$CORR_DONE" 2>/dev/null
        fi
        rm -f "$CORR_HIT" 2>/dev/null
    fi

    printf '%s' "$count"
}

# ---------------------------------------------------------------------------
#  Artifact dictionary  (parity with the Windows edition's $script:Artifacts)
# ---------------------------------------------------------------------------
# What each output IS, what question it answers, and what opens it. A responder
# who has just run the tool asks "collected - now what?", and the evidence
# folder did not answer that. Format: glob|class|question|next tool.
#
# Hand-maintained, so it is gated against a REAL RUN: write_artifact_index
# matches every produced file against these globs and prints the count it could
# not place. CI fails on a non-zero count, which means a module that starts
# writing a new file breaks the build rather than shipping it unexplained.
ARTIFACT_INDEX='summary.json|triage summary (structured)|what the run found, machine-readable|SIEM / SOAR ingest; schema/summary.schema.json
findings.json|findings only (structured)|the leads, without the rest of the summary|SIEM / SOAR ingest; schema/findings.schema.json
summary.txt|triage summary (human)|the same findings, to read now|read directly - start here
TATAR_Report_*.txt|full collection report|everything every module collected, in order|read directly; grep by section number
tatar.log|execution log|what the collector did, and what it could NOT do|read directly - check this before trusting an empty section
ARTIFACTS.md|this index|what is in this folder and what opens it|you are reading it
paste.txt|pasteable summary|the whole run in under 60 lines, to show someone|paste into a ticket or chat. Stable between runs, so diff two of them to see what changed on the host
allowlist.suggested.json|allowlist draft|what a baseline for this host would look like|review EVERY line, delete what you cannot vouch for, then pass it to --allowlist
manifest_sha256.txt|integrity manifest|has anything in this folder changed since collection|sha256sum -c manifest_sha256.txt
chain_of_custody.txt|chain of custody|who collected this, where and when|read directly; attach to the case file
timeline.csv|timeline|what happened in what order|any CSV viewer
external_ips.txt|network state|which public addresses this host was connected to|look them up on the analyst machine (a reputation service or threat intelligence); the collector looks nothing up
binary_hashes.txt|binary hashes|which binaries were running, by SHA-256|an internal hash reputation service (offline: compare to a known-good baseline)
logs/*|copied system logs|the raw login and system logs as they were on the host|last/lastb for wtmp/btmp; read the text logs directly
extracted_binaries/*|recovered deleted binary|the on-disk image of a process whose file was unlinked|a sandbox or a static analyser - treat as live malware'

# paste.txt: the whole run in under 60 lines, to paste into a ticket or chat.
# Written to be STABLE between runs on an unchanged host - sorted by severity
# then category then message, no durations, no counters, and process ids
# normalised, because a pid changes on every reboot and would make a diff of
# two paste logs report a restart as a change on the host. Two lines differ by
# design and say so. Parity with the Windows edition's Write-PasteLog.
write_paste_log() {  # $1 = F2
    local f2="$1" out="$OUTDIR/paste.txt" act hi
    act=$(awk -F"$FSEP" '$8 != "true"' "$f2" 2>/dev/null | wc -l | tr -d ' ')
    hi=$(awk -F"$FSEP" '$8 != "true" && $2 == "High"' "$f2" 2>/dev/null | wc -l | tr -d ' ')
    {
        printf 'TATAR %s | %s | %s | root=%s\n' "$VERSION" "$(hostname 2>/dev/null)" \
               "$( ( . /etc/os-release 2>/dev/null; printf '%s' "${PRETTY_NAME:-linux}" ) )" \
               "$( [ "$(id -u)" -eq 0 ] && echo true || echo false )"
        printf 'collected %s\n' "$(iso)"
        printf '(two lines differ between runs by design: this one and the sha256 at the end -\n'
        printf ' everything between them is stable, so a diff of two paste logs shows what\n'
        printf ' changed on the HOST, not what the clock did)\n'
        [ -n "$CASE_ID$EXAMINER" ] && printf 'case=%s examiner=%s\n' "$CASE_ID" "$EXAMINER"
        printf '\nFINDINGS: %s active (%s High) - leads for review, NOT verdicts\n\n' "$act" "$hi"
        awk -F"$FSEP" -v OFS='' '
            $8 != "true" {
                tag = ($2 == "High") ? "H" : "R"
                sev = ($2 == "High") ? 0 : 1
                msg = $4
                gsub(/\(PID [0-9]+\)/, "(PID n)", msg)
                gsub(/\(pid [0-9]+\)/, "(pid n)", msg)
                if (length(msg) > 150) msg = substr(msg, 1, 150) "..."
                printf "%d\t%s\t%s\t%s [%-12s] %s\n", sev, $3, msg, tag, $3, msg
            }' "$f2" 2>/dev/null | sort -t"$(printf '\t')" -k1,1n -k2,2 -k3,3 | cut -f4- | head -n 45
        local total
        total=$(awk -F"$FSEP" '$8 != "true"' "$f2" 2>/dev/null | wc -l | tr -d ' ')
        [ "${total:-0}" -gt 45 ] && printf '... and %s more - see summary.txt\n' "$((total-45))"
        # Counted first: a LIMITS_FILE holding only a blank line printed the
        # header with nothing under it, which reads as "nothing was missed"
        # followed by silence - the opposite of what this section is for.
        if [ "$(grep -c . "$LIMITS_FILE" 2>/dev/null || echo 0)" -gt 0 ]; then
            printf '\nNOT COLLECTED (so absence of evidence here is not evidence of absence):\n'
            while IFS="$FSEP" read -r lmod llim; do
                [ -n "$lmod" ] || continue
                # A limitation that already starts with its module's name
                # ("kernelmods: /lib/modules ...") is not prefixed twice.
                llim="${llim#"$lmod: "}"
                printf '  - %s: %s\n' "$lmod" "$(printf '%s' "$llim" | cut -c1-110)"
            done < "$LIMITS_FILE"
        fi
        printf '\n'
        [ -f "$OUTDIR/findings.json" ] && printf 'sha256(findings.json) = %s\n' \
            "$(sha256sum "$OUTDIR/findings.json" 2>/dev/null | cut -d' ' -f1)"
        printf 'Full evidence folder: see ARTIFACTS.md for what each file is.\n'
    } > "$out" 2>/dev/null
    execlog "INFO" "paste.txt written"
    return 0
}

# allowlist.suggested.json: this host's finding paths as an allowlist DRAFT, in
# the format --allowlist already reads. Nothing is judged; the comment says so.
write_suggested_allowlist() {  # $1 = F2
    local f2="$1" out="$OUTDIR/allowlist.suggested.json" first=1
    {
        printf '{\n  "_comment": "%s",\n  "paths": [' \
            "$(json_escape "DRAFT generated by TATAR $VERSION from $(hostname 2>/dev/null) on $(iso). NOT an allowlist yet: it lists every path this host's findings named, with nothing judged. Review every line and delete what you cannot vouch for BEFORE using it with --allowlist - a baseline taken from a host nobody checked will suppress exactly the compromise you were looking for. Intended use: take it from a known-good build, trim it, and run the fleet against it so only the differences show.")"
        awk -F"$FSEP" -v GS="$GSEP" '$8 != "true" { n = split($13, P, GS); for (i=1;i<=n;i++) if (P[i] != "") print P[i] }' "$f2" 2>/dev/null \
            | sort -u | while read -r pth; do
                [ -n "$pth" ] || continue
                [ "$first" -eq 1 ] && first=0 || printf ','
                printf '\n    "%s"' "$(json_escape "$pth")"
            done
        printf '\n  ],\n  "publishers": [],\n  "hashes": [],\n  "packageOwned": false\n}\n'
    } > "$out" 2>/dev/null
    execlog "INFO" "allowlist.suggested.json written"
    return 0
}

# Writes ARTIFACTS.md from the files ACTUALLY produced, so it describes this run
# rather than the tool in general. The last line is machine-checkable on purpose.
write_artifact_index() {
    local idx="$OUTDIR/ARTIFACTS.md" rel cls q nx line hit uncat=0 n
    local tmp; tmp="$(mktmp)"
    {
        printf '# Artifacts in this folder\n\n'
        printf 'Host: %s  |  Collected: %s  |  TATAR %s\n\n' "$(hostname 2>/dev/null)" "$(iso)" "$VERSION"
        printf 'Start with `summary.txt`. If a section looks empty, read `tatar.log` before\n'
        printf 'concluding that nothing was there - it records what the collector could not reach.\n\n'
        printf '| What | Files | Answers | Open it with |\n|---|---|---|---|\n'
    } > "$tmp"
    ( cd "$OUTDIR" 2>/dev/null && find . -type f 2>/dev/null | sed 's|^\./||' | sort ) > "$tmp.files"
    # one row per class, counted - first glob wins, so the table is ordered
    # specific-before-general exactly as the Windows table is.
    printf '%s\n' "$ARTIFACT_INDEX" | while IFS='|' read -r glob cls q nx; do
        [ -n "$glob" ] || continue
        n=0
        while read -r rel; do
            [ -n "$rel" ] || continue
            grep -qxF "$rel" "$tmp.claimed" 2>/dev/null && continue
            # shellcheck disable=SC2254  # the index patterns ARE globs (e.g. EventLogs/*.csv); quoting would match them literally
            case "$rel" in
                $glob) printf '%s\n' "$rel" >> "$tmp.claimed"; n=$((n+1)); last="$rel" ;;
            esac
        done < "$tmp.files"
        if [ "$n" -gt 0 ]; then
            if [ "$n" -eq 1 ]; then printf '| %s | `%s` | %s | %s |\n' "$cls" "$last" "$q" "$nx" >> "$tmp"
            else printf '| %s | %s files | %s | %s |\n' "$cls" "$n" "$q" "$nx" >> "$tmp"; fi
        fi
    done
    uncat=0
    if [ -s "$tmp.files" ]; then
        comm -23 "$tmp.files" <(sort -u "$tmp.claimed" 2>/dev/null || true) > "$tmp.uncat" 2>/dev/null || cp "$tmp.files" "$tmp.uncat"
        uncat=$(wc -l < "$tmp.uncat" | tr -d ' ')
    fi
    {
        printf '\nWritten before `manifest_sha256.txt` and the tail of `tatar.log`, so those two\n'
        printf 'are described above but may not yet have existed when this index was built.\n'
        if [ "${uncat:-0}" -gt 0 ]; then
            printf '\n## Uncatalogued\n\nThese files were produced but no entry in the artifact dictionary claims them.\nThat is a gap in the tool'"'"'s documentation, not in the evidence:\n\n'
            head -n 40 "$tmp.uncat" | while read -r rel; do printf -- '- `%s`\n' "$rel"; done
        fi
        printf '\nUncatalogued: %s\n' "${uncat:-0}"
    } >> "$tmp"
    cp "$tmp" "$idx" 2>/dev/null
    execlog "INFO" "Artifact index written: ${uncat:-0} uncatalogued"
    [ "${uncat:-0}" -gt 0 ] && add_note "${uncat} produced file(s) are not described in the artifact dictionary - see ARTIFACTS.md"
    rm -f "$tmp" "$tmp.files" "$tmp.claimed" "$tmp.uncat" 2>/dev/null
    return 0
}

# Makes one CSV cell safe to open in a spreadsheet. Two separate problems:
#
#   1. A cell beginning with =, +, @ or - is a FORMULA in Excel, LibreOffice
#      and Google Sheets. A file named  =cmd|'/c calc'!A1.txt  on the suspect
#      host becomes code that runs on the ANALYST's machine when they open
#      timeline.csv. A leading apostrophe is the documented fix.
#   2. A double quote inside a quoted field must be doubled, or the field ends
#      early and every column after it shifts. The previous printf did not do
#      this, so a file name containing " silently corrupted the rest of the row.
#
# A negative NUMBER is left alone: -1 is not a formula and quoting it would
# corrupt real data.
csv_cell() {
    local v="$1"
    case "$v" in
        [=+@]*|"	"*) v="'$v" ;;
        -*) case "$v" in
                -[0-9]*) case "$v" in *[!0-9.,-]*) v="'$v" ;; esac ;;
                *) v="'$v" ;;
            esac ;;
    esac
    printf '%s' "$(printf '%s' "$v" | sed 's/"/""/g')"
}

hosts_entry_kind() {  # hosts_entry_kind LINE -> block | redirect
    # What a custom hosts line DOES, for a reader who sees "60 custom entries"
    # on a machine with an ad-blocker and cannot tell whether any matter.
    #   block    - 0.0.0.0, any 127.x, ::1 or ::: the line only stops a name
    #              resolving, which is what an ad-blocking hosts file does.
    #   redirect - a routable address: the name is pointed at a machine that
    #              can answer (T1565.001).
    # Blocking is NOT harmless and is still reported - 127.0.0.1
    # update.vendor.example stops a machine reaching its own update server -
    # the two are only COUNTED apart. Shared with the Windows edition's
    # Get-HostsEntryKind through tests/fixtures/hosts-kind-cases.tsv.
    local _t _a
    _t="$(printf '%s' "$1" | sed 's/#.*$//' | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"
    [ -n "$_t" ] || { printf 'block'; return 0; }
    _a="$(printf '%s' "$_t" | awk '{print tolower($1)}')"
    case "$_a" in
        0.0.0.0|::|::1|0:0:0:0:0:0:0:0|0:0:0:0:0:0:0:1) printf 'block'; return 0 ;;
    esac
    case "$_a" in
        127.*) printf 'block'; return 0 ;;
    esac
    printf 'redirect'
}
hosts_entry() {  # hosts_entry LINE -> "address -> name [name ...]"
    # The line is text from the suspect host and lands in a finding's detail,
    # which the path extractor, the allowlist and the IOC pass all read. A
    # crafted line naming /usr/sbin/sshd would otherwise put a trusted binary
    # into paths[] and let an allowlist rule suppress the finding that reports
    # the tampering. Each field is reduced to the characters it can legally
    # contain, so no slash, backslash, quote or control character survives.
    # Same rule and same output as Format-HostsEntry in the Windows edition.
    local line="${1%%#*}" addr rest s
    line="${line%$'\r'}"
    read -r addr rest <<EOF
$line
EOF
    [ -n "$addr" ] || return 0
    addr=$(printf '%s' "$addr" | LC_ALL=C tr -c '0-9A-Fa-f:.' '?')
    rest=$(printf '%s' "$rest" | tr '\t' ' ' | tr -s ' ' | LC_ALL=C tr -c 'A-Za-z0-9._ -' '?')
    [ -n "$rest" ] || rest="(no name)"
    s="$addr -> $rest"
    # A hosts line may carry hundreds of aliases; the report has the full file.
    if [ "${#s}" -gt 100 ]; then s="${s:0:100}..."; fi
    printf '%s' "$s"
}

hosts_sensitive() {  # hosts_sensitive LINE -> the government/military/bank/e-signature names on it, space-separated
    # An ad blocker has no reason to touch these: blocking one stops a signing
    # client's or a bank's checks, and redirecting one puts another server
    # behind the real name. Twin of Get-HostsSensitiveName (Tatar.ps1); both
    # are held to tests/fixtures/hosts-sensitive-cases.tsv.
    printf '%s\n' "$1" | sed 's/#.*//' | awk '{for (i = 2; i <= NF; i++) print $i}' \
        | sed 's/[^A-Za-z0-9._-]//g' \
        | grep -E -i '((^|\.)(gov|mil)(\.[a-z]{2,3})?$|bank|e-?sign)' | tr '\n' ' ' | sed 's/ $//'
}
hosts_is_default() {  # hosts_is_default LINE OWNNAME -> exit 0 if LINE is a stock entry
    # A line is stock only if its ADDRESS is one of the well-known ones AND
    # every name on it is a name that address ships with. The previous test was
    # a grep for the loopback addresses ANYWHERE on the line, which counted a
    # clean Debian/Ubuntu file as four custom entries (the ip6-* lines) and, in
    # the other direction, hid `203.0.113.9 login.bank.example 127.0.0.1` and
    # `fe80::1 attacker-router.example` because they merely CONTAIN "127.0.0.1"
    # and "::1". Anchoring on the address alone would still hide
    # `127.0.0.1 update.vendor.example` - a sinkhole that stops a machine
    # reaching its own update server - so the names are checked as well.
    #
    # Names for 127.0.1.1 are matched against THIS host's own name with no
    # lookup: `hostname -f` can send a DNS query from the machine under
    # examination. Same rule, same table, as Test-HostsDefault on Windows.
    local line="${1%%#*}" own="${2:-}" addr rest n allowed
    local -a names=()
    line="${line%$'\r'}"
    read -r addr rest <<EOF
$line
EOF
    [ -n "$addr" ] || return 0
    addr=$(printf '%s' "$addr" | tr 'A-Z' 'a-z')
    own=$(printf '%s' "$own" | tr 'A-Z' 'a-z')
    read -r -a names <<EOF
$(printf '%s' "$rest" | tr 'A-Z' 'a-z')
EOF
    [ "${#names[@]}" -gt 0 ] || return 1
    if [ "$addr" = "127.0.1.1" ]; then
        [ -n "$own" ] || return 1
        for n in "${names[@]}"; do
            case "$n" in "$own"|"$own".*) : ;; *) return 1 ;; esac
        done
        return 0
    fi
    case "$addr" in
        127.0.0.1)    allowed=" localhost localhost.localdomain localhost4 localhost4.localdomain4 " ;;
        ::1)          allowed=" localhost localhost.localdomain localhost6 localhost6.localdomain6 ip6-localhost ip6-loopback ipv6-localhost ipv6-loopback " ;;
        fe00::0|fe00::) allowed=" ip6-localnet ipv6-localnet " ;;
        ff00::0|ff00::) allowed=" ip6-mcastprefix ipv6-mcastprefix " ;;
        ff02::1)      allowed=" ip6-allnodes ipv6-allnodes " ;;
        ff02::2)      allowed=" ip6-allrouters ipv6-allrouters " ;;
        ff02::3)      allowed=" ip6-allhosts ipv6-allhosts " ;;
        *)            return 1 ;;
    esac
    for n in "${names[@]}"; do
        case "$allowed" in *" $n "*) : ;; *) return 1 ;; esac
    done
    return 0
}

# Boundary-aware IOC match. Plain substring matching used to let "127.0.0" match
# 127.0.0.1 and "ocalhost" match localhost, raising false High findings. awk keeps
# this portable: GNU grep -P is not available everywhere.
# Since 1.12.4 the collector matches through ioc_scan, which carries a copy of
# this rule; ioc_match stays as the reference that tests/test-ioc-boundary.sh
# holds ioc_scan to, which is why nothing in this file calls it.
ioc_match() {  # ioc_match TEXT TOKEN -> exit 0 on a boundary-aligned hit
    [ -n "$2" ] || return 1
    printf '%s' "$1" | awk -v tok="$2" '
    function isdig(c) { return (c >= "0" && c <= "9") }
    function isw(c)   { return ((c >= "0" && c <= "9") || (c >= "a" && c <= "z") || c == "_") }
    function ishex(c) { return (isdig(c) || (c >= "a" && c <= "f")) }
    {
        text = tolower($0); t = tolower(tok); n = length(t)
        ipv4 = (t ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/)
        ipv6 = (!ipv4 && t ~ /^[0-9a-f:]+$/ && index(t, ":") > 0)
        start = 1
        while ((p = index(substr(text, start), t)) > 0) {
            p = p + start - 1
            before = (p > 1) ? substr(text, p - 1, 1) : ""
            after  = substr(text, p + n, 1)
            ok = 1
            if (ipv4) {
                # Only a digit or a dot can extend an IPv4 address. A colon must
                # NOT block the match: netstat and most logs write addr:port, so
                # treating ":" as part of the address made IPv4 unmatchable.
                if (before != "" && (isdig(before) || before == ".")) ok = 0
                if (after  != "" && (isdig(after)  || after  == ".")) ok = 0
            } else if (ipv6) {
                if (before != "" && (ishex(before) || before == "." || before == ":")) ok = 0
                if (after  != "" && (ishex(after)  || after  == "." || after  == ":")) ok = 0
            } else {
                if (before != "" && (isw(before) || before == "." || before == "-")) ok = 0
                if (after  != "" && (isw(after)  || after  == "-")) ok = 0
                if (after == "." && isw(substr(text, p + n + 1, 1))) ok = 0
            }
            if (ok) { found = 1; exit }
            start = p + 1
        }
    }
    END { exit(found ? 0 : 1) }'
}

# One-pass IOC matching for a whole feed. Calling ioc_match for every indicator
# against every finding, and grep for every indicator against the evidence,
# started a process per indicator: a feed of ten thousand took about half a
# minute and a feed of a hundred thousand would take several. ioc_scan reads
# the feed once into lookup tables and the input once. An indicator can only
# match a run of the characters it is made of, so each run of the text is
# looked up; a candidate is then confirmed by bmatch, which is ioc_match's rule
# copied line for line (tests/test-ioc-boundary.sh holds the two together). An
# indicator with a character no run can hold is tried on every line, as before.
#
#   ioc_scan lines   FEED HITS  < text  -> "entry<TAB>first line" for every feed
#       entry found, in feed order, once per distinct entry, skipping entries
#       listed in HITS (exact); lines containing "IOC match" are ignored
#   ioc_scan records FEED       < F2    -> one line per record: the first feed
#       entry, in feed order, found in fields 4 and 5 (message and detail), or
#       an empty line
ioc_scan() {
    awk -v mode="$1" -v feed="$2" -v hits="${3:-}" -F "$FSEP" '
    function isdig(c) { return (c >= "0" && c <= "9") }
    function isw(c)   { return ((c >= "0" && c <= "9") || (c >= "a" && c <= "z") || c == "_") }
    function ishex(c) { return (isdig(c) || (c >= "a" && c <= "f")) }
    function bmatch(text, t,    n, ipv4, ipv6, start, p, before, after, ok) {
        n = length(t)
        ipv4 = (t ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/)
        ipv6 = (!ipv4 && t ~ /^[0-9a-f:]+$/ && index(t, ":") > 0)
        start = 1
        while ((p = index(substr(text, start), t)) > 0) {
            p = p + start - 1
            before = (p > 1) ? substr(text, p - 1, 1) : ""
            after  = substr(text, p + n, 1)
            ok = 1
            if (ipv4) {
                if (before != "" && (isdig(before) || before == ".")) ok = 0
                if (after  != "" && (isdig(after)  || after  == ".")) ok = 0
            } else if (ipv6) {
                if (before != "" && (ishex(before) || before == "." || before == ":")) ok = 0
                if (after  != "" && (ishex(after)  || after  == "." || after  == ":")) ok = 0
            } else {
                if (before != "" && (isw(before) || before == "." || before == "-")) ok = 0
                if (after  != "" && (isw(after)  || after  == "-")) ok = 0
                if (after == "." && isw(substr(text, p + n + 1, 1))) ok = 0
            }
            if (ok) return 1
            start = p + 1
        }
        return 0
    }
    function consider(k) {
        if (k in seen) return
        seen[k] = 1
        if (bmatch(text, k)) found[++nf] = k
    }
    # Fill found[1..nf] with the entries present in text (lowercased).
    function scan(    s, r, i, j, n) {
        nf = 0; split("", seen)
        if (nw) {
            s = text
            while (match(s, /[0-9a-z_.-]+/)) {
                r = substr(s, RSTART, RLENGTH)
                if (r in W) consider(r)
                n = length(r)
                for (i = 2; i <= n; i++) if (substr(r, i, 1) == "." && (substr(r, 1, i - 1) in W)) consider(substr(r, 1, i - 1))
                s = substr(s, RSTART + RLENGTH)
            }
        }
        if (n4) {
            s = text
            while (match(s, /[0-9.]+/)) { r = substr(s, RSTART, RLENGTH); if (r in V4) consider(r); s = substr(s, RSTART + RLENGTH) }
        }
        if (n6) {
            s = text
            while (match(s, /[0-9a-f.:]+/)) { r = substr(s, RSTART, RLENGTH); if (r in V6) consider(r); s = substr(s, RSTART + RLENGTH) }
        }
        for (j = 1; j <= ns; j++) if (index(text, SL[j]) > 0) consider(SL[j])
    }
    BEGIN {
        while ((getline v < feed) > 0) {
            all[++na] = v
            if (v == "") continue
            k = tolower(v)
            if (k in rank) continue
            rank[k] = na
            if (k ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/)            { V4[k] = 1; n4++ }
            else if (k ~ /^[0-9a-f:]+$/ && index(k, ":") > 0)      { V6[k] = 1; n6++ }
            else if (k ~ /^[0-9a-z_.-]+$/)                          { W[k] = 1; nw++ }
            else                                                    { SL[++ns] = k }
        }
        close(feed)
        if (hits != "") { while ((getline v < hits) > 0) H[v] = 1; close(hits) }
    }
    mode == "records" {
        text = tolower($4 " " $5); scan()
        best = 0
        for (i = 1; i <= nf; i++) if (best == 0 || rank[found[i]] < best) best = rank[found[i]]
        print (best ? all[best] : "")
        next
    }
    mode == "lines" {
        text = tolower($0)
        if (index(text, "ioc match")) next
        scan()
        for (i = 1; i <= nf; i++) if (!(found[i] in first)) first[found[i]] = $0
    }
    END {
        if (mode != "lines") exit
        for (i = 1; i <= na; i++) {
            v = all[i]
            if (v == "" || (v in H) || (v in done)) continue
            done[v] = 1
            k = tolower(v)
            if (k in first) print v "\t" first[k]
        }
    }'
}

# An IOC's ATT&CK technique depends on WHAT matched. Tagging a filename or a
# hash hit as T1071 (application layer protocol) was simply wrong, and a wrong
# mapping is worse than no mapping at all.
ioc_technique() {  # ioc_technique INDICATOR -> ATT&CK id
    if   grep -qxF -- "$1" <<< "${IOC_IPS:-}"; then printf 'T1071'
    elif grep -qxF -- "$1" <<< "${IOC_DOMS:-}"; then printf 'T1071.004'
    elif grep -qxF -- "$1" <<< "${IOC_FILES:-}"; then printf 'T1204.002'
    else printf 'T1588.001'
    fi
}

have() { command -v "$1" >/dev/null 2>&1; }
bounded() {  # bounded SECONDS COMMAND... : run with a time limit when timeout exists
    local secs="$1"; shift
    if have timeout; then timeout "$secs" "$@"; else "$@"; fi
}
walk_err_file() {  # where a file walk writes its errors: the run's temp folder, or nowhere
    if [ -n "$TATAR_TMP" ] && [ -d "$TATAR_TMP" ]; then printf '%s' "$TATAR_TMP/walk.err"; else printf '/dev/null'; fi
}
walk_unreadable_msg() {  # walk_unreadable_msg WHAT ERRFILE -> the limitation, or nothing
    # find used to write its errors to /dev/null, so a folder it could not
    # open (another user's home on a standard-user run) read as "checked,
    # nothing found". Counted from find's own messages (run with LC_ALL=C, so the
    # wording is fixed); a folder that vanished during the walk is not one
    # that could not be read. tests/test-walk-unreadable.sh.
    local what="$1" f="$2" n d o why ex
    [ -f "$f" ] && [ -s "$f" ] || return 0
    n=$(grep '^find: ' "$f" | grep -vc 'No such file or directory')
    [ "$n" -gt 0 ] 2>/dev/null || return 0
    d=$(grep '^find: ' "$f" | grep -c 'Permission denied')
    o=$((n - d)); why=""
    [ "$d" -gt 0 ] && why="$d access denied"
    [ "$o" -gt 0 ] && why="${why:+$why, }$o other error"
    # Up to three folders are named, so the reader sees whether it is one
    # stray folder or a whole home directory, without a list that runs on.
    ex=$(grep '^find: ' "$f" | grep -v 'No such file or directory' | head -n 3 | sed -E "s/^find: .(.*).: [^:]+$/\1/" | paste -sd ';' - | sed 's/;/; /g')
    printf '%s: %s folder(s) could not be read (%s), so files in them were not checked%s' "$what" "$n" "$why" "${ex:+; first: $ex}"
}
walk_unreadable_note() {  # walk_unreadable_note WHAT ERRFILE
    local m; m="$(walk_unreadable_msg "$1" "$2")"
    [ -n "$m" ] && add_note "$m"
    return 0
}

# Execution-context detection (container / virtualization / LSM). Best-effort.
ENV_VIRT="unknown"; ENV_CONTAINER=false; ENV_RUNTIME="none"; ENV_SECMOD="none"
virt_from_dmi() {  # -> a hypervisor name from DMI, or 'unknown'
    # systemd-detect-virt is not installed on a systemd-less distribution
    # (Artix) or on a minimal container image, and the environment line then
    # said virt=unknown on an obvious virtual machine. The firmware strings
    # under /sys/class/dmi/id are world-readable and name the common
    # hypervisors. The words returned follow systemd-detect-virt's vocabulary
    # so a reader does not have to learn two.
    #
    # 'unknown' is returned, never 'none': these strings can say a machine IS
    # virtual, but their absence does not prove it is physical, and claiming
    # bare metal on no evidence would be the kind of confident wrong answer
    # this tool tries not to give.
    local v="" p=""
    [ -r /sys/class/dmi/id/sys_vendor ]   && v=$(cat /sys/class/dmi/id/sys_vendor 2>/dev/null)
    [ -r /sys/class/dmi/id/product_name ] && p=$(cat /sys/class/dmi/id/product_name 2>/dev/null)
    virt_from_dmi_name "$v" "$p"
}
virt_from_dmi_name() {  # $1=sys_vendor $2=product_name -> a hypervisor name, or 'unknown'
    # Split from the file reading above so the table can be tested without a
    # /sys to stub, the same way the Windows edition keeps its rules pure.
    case "$1 $2" in
        *VMware*)                        printf 'vmware' ;;
        *VirtualBox*|*innotek*)          printf 'oracle' ;;
        *KVM*)                           printf 'kvm' ;;
        *QEMU*|*'Standard PC'*)          printf 'qemu' ;;
        *Xen*)                           printf 'xen' ;;
        *Parallels*)                     printf 'parallels' ;;
        *Bochs*)                         printf 'bochs' ;;
        *Microsoft*Virtual*|*Hyper-V*)   printf 'microsoft' ;;
        *)                               printf 'unknown' ;;
    esac
}
detect_environment() {
    if have systemd-detect-virt; then
        # It prints "none" AND exits 1 on bare metal, so "|| echo unknown" used to
        # append a second line ("none", newline, "unknown") to the summary and JSON.
        ENV_VIRT="$(systemd-detect-virt 2>/dev/null | head -n 1)"
        [ -n "$ENV_VIRT" ] || ENV_VIRT="unknown"
    else
        ENV_VIRT="$(virt_from_dmi)"
    fi
    [ -f /.dockerenv ] && { ENV_CONTAINER=true; ENV_RUNTIME="docker"; }
    if grep -qaE 'kubepods' /proc/1/cgroup 2>/dev/null; then ENV_CONTAINER=true; ENV_RUNTIME="kubernetes"
    elif grep -qaE 'libpod' /proc/1/cgroup 2>/dev/null; then ENV_CONTAINER=true; ENV_RUNTIME="podman"
    elif grep -qaE 'docker|containerd' /proc/1/cgroup 2>/dev/null; then ENV_CONTAINER=true; [ "$ENV_RUNTIME" = none ] && ENV_RUNTIME="docker"
    elif grep -qaE '/lxc/' /proc/1/cgroup 2>/dev/null; then ENV_CONTAINER=true; ENV_RUNTIME="lxc"; fi
    case "$ENV_VIRT" in
        docker) ENV_CONTAINER=true; ENV_RUNTIME="docker" ;;
        podman) ENV_CONTAINER=true; ENV_RUNTIME="podman" ;;
        lxc|lxc-libvirt) ENV_CONTAINER=true; ENV_RUNTIME="lxc" ;;
    esac
    if have getenforce; then ENV_SECMOD="selinux-$(getenforce 2>/dev/null | tr '[:upper:]' '[:lower:]')"
    elif have aa-status || [ -d /sys/kernel/security/apparmor ]; then ENV_SECMOD="apparmor"; fi
}

# JSON string escaper (arg -> escaped, no surrounding quotes).
#
# Three paths, in cost order:
#   1. nothing needs escaping  -> return the string, no fork at all
#   2. python3 present         -> json.dumps, the reference implementation
#   3. no python3              -> awk, which must be correct on its own
#
# Path 1 exists because this used to fork a python3 per field (~13ms each,
# six per finding): a run with 200 findings spent ~15s escaping strings that
# contained nothing to escape.
#
# Path 3 used to be a sed/tr pipeline that escaped only \ and " and passed
# every other control character through untouched. A 0x07 or 0x1B byte in a
# filename on the suspect host - attacker-controlled input, on a forensic
# tool - was therefore enough to emit INVALID JSON and break every downstream
# parser. It now escapes the whole C0 range.
#
# Note: every call site is "$(json_escape ...)", and command substitution
# strips trailing newlines, so a trailing newline cannot survive on any path.
# Embedded newlines are escaped correctly.
json_escape() {
    case "$1" in
        *\\*|*\"*|*[[:cntrl:]]*) : ;;
        *) printf '%s' "$1"; return 0 ;;
    esac
    printf '%s' "$1" | python3 -c 'import json,sys; sys.stdout.write(json.dumps(sys.stdin.read())[1:-1])' 2>/dev/null && return 0
    printf '%s' "$1" | LC_ALL=C awk '
        function esc(s,   i, n, c, o) {
            n = length(s); o = ""
            for (i = 1; i <= n; i++) {
                c = substr(s, i, 1)
                if      (c == "\\") o = o "\\\\"
                else if (c == "\"") o = o "\\\""
                else if (c == "\t") o = o "\\t"
                else if (c == "\r") o = o "\\r"
                else if (c == "\b") o = o "\\b"
                else if (c == "\f") o = o "\\f"
                else if (index(CTRL, c)) o = o sprintf("\\u%04x", ORD[c])
                else o = o c
            }
            return o
        }
        BEGIN {
            ORS = ""; first = 1
            for (i = 1; i < 32; i++) { c = sprintf("%c", i); ORD[c] = i; CTRL = CTRL c }
        }
        { if (!first) printf "\\n"; first = 0; printf "%s", esc($0) }
    '
}

banner() {
    [ "$SILENT" -eq 1 ] && return 0
    printf '\n  TATAR TRIAGE  v%s  Linux\n' "$VERSION"
    printf '  DFIR / endpoint forensics console  -  read-only first, sign & allow-list, do not evade\n'
    printf ' %s\n' "=============================================================================="
}

show_help() {
cat <<EOF
$TOOL_DISPLAY v$VERSION

USAGE:
  sudo ./tatar-linux.sh --quick                   Highest-signal subset, seconds (see --list)
  sudo ./tatar-linux.sh --all                     Run all modules (order of volatility)
  sudo ./tatar-linux.sh --modules network,process Run selected modules
  sudo ./tatar-linux.sh --all --dry-run           Preview the plan; write nothing
  ./tatar-linux.sh --list                         List available modules
  ./tatar-linux.sh --help                         Show this help

FIRST RUN:
  1. Run the quick profile (about 10 seconds): sudo ./tatar-linux.sh --quick
     Without root the run still works, but some artifacts are skipped and the report says which.
  2. Read the Verdict line (console and summary.txt): LOOK FURTHER, or no High finding.
  3. Open summary.txt in the output folder. High findings come first, then Review.
  4. For a filterable view, open viewer.html on your own machine and load summary.json.
  A finding is a lead to check, not a verdict. Nothing on this host is changed except the output folder.

OPTIONS:
  --output <path>   Output base dir (default /tmp/forensic; PREFER external media)
  --caseid <id>     Case / incident id for chain of custody
  --examiner <name> Examiner name for chain of custody
  --compress        tar.gz + SHA-256 the output at the end
  --silent|--quiet  No console output (for SSH/cron/remote runs)
  --dry-run         Show output dir, module order, gated ops and feed verdicts,
                    then exit 0 without creating or writing anything. Alias: --preview
  --allowlist <json> Suppress known-good findings (paths[], hashes[], packageOwned)
  --iocfile <json>  Match findings/evidence vs IOCs (hashes[], ips[], domains[], filenames[]). Alias: --ioc
  --dump-deleted    Recover deleted running binaries via /proc/PID/exe (opt-in; off by default)
  --fail-on high    Exit 3 when an active High finding was raised (for RMM / SOAR callers)
  --fail-on correlated  Exit 3 only when an active High is backed by another finding
  --normal-priority Keep normal CPU and disk priority (default: lowered, so the host is not starved)

OUTPUT (always written):
  summary.txt / summary.json   Analyst-first triage summary + aggregated findings
  tatar.log                    Timestamped execution log (START/OK/WARN/FAILED)
  manifest_sha256.txt          SHA-256 of every collected file
  chain_of_custody.txt

EXIT CODES:  0 = success | 1 = fatal / usage error | 2 = completed with errors
             3 = an active High finding, only with --fail-on high (or a correlated one with --fail-on correlated)
  A SHA256SUMS.txt beside the script is checked against the script before collection.

NOTES:
  * A value-taking flag rejects a missing value: --output with no path exits 1.
  * Run as root for complete collection.
  * Do NOT reboot the host before collection finishes.
  * Findings are review LEADS, not verdicts - validate against the full report.
EOF
}

# ---------------------------------------------------------------------------
# Collector modules  (order of volatility)
# ---------------------------------------------------------------------------

m_sysinfo() {
    section "01 System information"
    { echo "Hostname : $(hostname 2>/dev/null)"
      echo "Date     : $(date)"
      echo "Uptime   : $(uptime 2>/dev/null)"
      echo "Kernel   : $(uname -a)"
      echo "TimeZone : $( (timedatectl 2>/dev/null | grep -i 'time zone') || cat /etc/timezone 2>/dev/null)"
    } >> "$REPORT"
    if [ -r /etc/os-release ]; then echo "--- /etc/os-release ---" >> "$REPORT"; cat /etc/os-release >> "$REPORT" 2>/dev/null; fi
    have lscpu && { echo "--- lscpu ---" >> "$REPORT"; lscpu >> "$REPORT" 2>/dev/null; }
    free -h >> "$REPORT" 2>/dev/null
    df -h  >> "$REPORT" 2>/dev/null
    return 0
}

# public_addr_filter: reads "address<TAB>rest" lines, prints the ones whose
# address a reputation service can say something about - a globally routed IPv4
# or IPv6 unicast address. Loopback, private, link-local, shared (100.64/10),
# documentation, benchmarking, multicast and reserved ranges are dropped; an
# IPv4-mapped IPv6 address is judged as the IPv4 inside it. Test-PublicAddress
# in Tatar.ps1 applies the same rule; tests/fixtures/public-address-cases.tsv
# holds both to it.
public_addr_filter() {
    awk -F '\t' '
    function hex(s,    i, c, v) {
        v = 0; s = tolower(s)
        if (s == "") return -1
        for (i = 1; i <= length(s); i++) { c = index("0123456789abcdef", substr(s, i, 1)); if (!c) return -1; v = v * 16 + c - 1 }
        return v
    }
    function v4pub(a,    o, n, i) {
        n = split(a, o, ".")
        if (n != 4) return 0
        for (i = 1; i <= 4; i++) if (o[i] !~ /^[0-9]+$/ || length(o[i]) > 3 || o[i] + 0 > 255) return 0
        o[1] += 0; o[2] += 0; o[3] += 0
        if (o[1] == 0 || o[1] == 10 || o[1] == 127 || o[1] >= 224) return 0
        if (o[1] == 100 && o[2] >= 64 && o[2] <= 127) return 0
        if (o[1] == 169 && o[2] == 254) return 0
        if (o[1] == 172 && o[2] >= 16 && o[2] <= 31) return 0
        if (o[1] == 192 && o[2] == 168) return 0
        if (o[1] == 192 && o[2] == 0 && (o[3] == 0 || o[3] == 2)) return 0
        if (o[1] == 198 && (o[2] == 18 || o[2] == 19)) return 0
        if (o[1] == 198 && o[2] == 51 && o[3] == 100) return 0
        if (o[1] == 203 && o[2] == 0 && o[3] == 113) return 0
        return 1
    }
    function ispub(a,    g, n, h1) {
        a = tolower(a); sub(/%.*/, "", a)
        if (a ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/) return v4pub(a)
        if (index(a, ":") == 0) return 0
        if (a ~ /^::ffff:[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/) return v4pub(substr(a, 8))
        if (a !~ /^[0-9a-f:]+$/ || substr(a, 1, 1) == ":") return 0
        n = split(a, g, ":")
        h1 = hex(g[1])
        if (h1 < 8192 || h1 > 16383) return 0
        if (h1 == 8193 && n >= 2 && hex(g[2]) == 3512) return 0
        return 1
    }
    ispub($1)'
}

proc_route_decode() {  # proc_route_decode FILE -> iface<TAB>destination/prefix<TAB>gateway
    # /proc/net/route when there is no ip and no route: the same minimal hosts
    # as proc_net_decode. Addresses are little-endian hex; the prefix length is
    # the number of bits set in the mask. Pure awk. tests/test-proc-net.sh.
    [ -r "$1" ] || return 0
    awk '
    function hx(s,    i, c, v) { v = 0; s = tolower(s); for (i = 1; i <= length(s); i++) { c = index("0123456789abcdef", substr(s, i, 1)); v = v * 16 + c - 1 }; return v }
    function v4(h) { return hx(substr(h, 7, 2)) "." hx(substr(h, 5, 2)) "." hx(substr(h, 3, 2)) "." hx(substr(h, 1, 2)) }
    function bits(h,    i, v, n) { n = 0; for (i = 1; i <= 8; i += 2) { v = hx(substr(h, i, 2)); while (v > 0) { n += v % 2; v = int(v / 2) } }; return n }
    NR > 1 && NF >= 8 { printf "%s\t%s/%d\t%s\n", $1, v4($2), bits($8), v4($3) }' "$1"
}

proc_net_decode() {  # proc_net_decode FILE PROTO -> proto<TAB>laddr<TAB>lport<TAB>raddr<TAB>rport<TAB>state<TAB>inode
    # /proc/net/{tcp,tcp6,udp,udp6} need no binary: a minimal container, a
    # BusyBox or a hardened host often has no ss, netstat or lsof, and the
    # socket table used to be left out entirely. Addresses are hex in host
    # byte order (little-endian here); IPv6 is four 32-bit words. Pure awk
    # (no strtonum), so mawk and BusyBox awk read it too.
    # tests/test-proc-net.sh.
    [ -r "$1" ] || return 0
    awk -v P="$2" '
    function hx(s,    i, c, v) { v = 0; s = tolower(s); for (i = 1; i <= length(s); i++) { c = index("0123456789abcdef", substr(s, i, 1)); v = v * 16 + c - 1 }; return v }
    function v4(h) { return hx(substr(h, 7, 2)) "." hx(substr(h, 5, 2)) "." hx(substr(h, 3, 2)) "." hx(substr(h, 1, 2)) }
    function v6(h,    w, g, b, out) {
        if (toupper(substr(h, 1, 24)) == "0000000000000000FFFF0000") return "::ffff:" v4(substr(h, 25, 8))
        out = ""
        for (w = 0; w < 4; w++) {
            g = substr(h, w * 8 + 1, 8); b = tolower(substr(g, 7, 2) substr(g, 5, 2) substr(g, 3, 2) substr(g, 1, 2))
            out = out (out == "" ? "" : ":") substr(b, 1, 4) ":" substr(b, 5, 4)
        }
        return out
    }
    function addr(h) { return (length(h) == 8) ? v4(h) : v6(h) }
    function st(x) {
        if (P !~ /^tcp/) return (x == "07") ? "UNCONN" : "UDP"
        x = toupper(x)
        if (x == "01") return "ESTABLISHED"; if (x == "0A") return "LISTEN"; if (x == "06") return "TIME_WAIT"
        if (x == "02") return "SYN_SENT"; if (x == "08") return "CLOSE_WAIT"; return "STATE_" x
    }
    NR == 1 { next }
    {
        split($2, l, ":"); split($3, r, ":")
        printf "%s\t%s\t%d\t%s\t%d\t%s\t%s\n", P, addr(l[1]), hx(l[2]), addr(r[1]), hx(r[2]), st($4), $10
    }' "$1"
}

m_network() {
    section "02 Network (connections, listening, routes, DNS)"
    local rc=0
    if have ss; then
        echo "--- ss -tunap (all sockets, with PID) ---" >> "$REPORT"
        ss -tunap >> "$REPORT" 2>/dev/null
        local lc; lc=$(ss -tlnp 2>/dev/null | grep -c LISTEN)
        add_stat "ListeningTcpPorts" "${lc:-0}"
        local ec; ec=$(ss -tuna 2>/dev/null | grep -c ESTAB)
        add_stat "EstablishedConnections" "${ec:-0}"
        # Public addresses of established TCP connections, one line per address,
        # port and process: the list an analyst looks up afterwards, on their own
        # machine. The collector itself looks nothing up.
        local xf="$OUTDIR/external_ips.txt" xn
        {
            echo "# Public remote addresses of established TCP connections at collection time."
            echo "# address<TAB>remote port<TAB>process (PID). Look them up on the analyst machine; the collector looks nothing up."
            ss -tnap state established 2>/dev/null | awk '
                NR == 1 { next }
                {
                    peer = $4; proc = "?"; pid = ""
                    if (substr(peer, 1, 1) == "[") { i = index(peer, "]"); addr = substr(peer, 2, i - 2); port = substr(peer, i + 2) }
                    else { i = match(peer, /:[^:]*$/); addr = substr(peer, 1, i - 1); port = substr(peer, i + 1) }
                    if (match($0, /users:\(\("[^"]*"/)) proc = substr($0, RSTART + 9, RLENGTH - 10)
                    if (match($0, /pid=[0-9]+/)) pid = substr($0, RSTART + 4, RLENGTH - 4)
                    printf "%s\t%s\t%s (PID %s)\n", addr, port, proc, (pid == "" ? "?" : pid)
                }' | public_addr_filter | sort -u
        } > "$xf"
        xn=$(grep -v '^#' "$xf" | cut -f1 | sort -u | grep -c .)
        add_stat "ExternalAddresses" "${xn:-0}"
        report "Public remote addresses of established connections: ${xn:-0} -> external_ips.txt"
    elif have netstat; then
        add_note "external_ips.txt was NOT written: it needs ss, and only netstat is present"
        echo "--- netstat -tunap ---" >> "$REPORT"; netstat -tunap >> "$REPORT" 2>/dev/null
    elif have lsof; then
        add_note "external_ips.txt was NOT written: it needs ss, and only lsof is present"
        echo "--- lsof -i -nP (network connections) ---" >> "$REPORT"; lsof -i -nP >> "$REPORT" 2>/dev/null
    else
        # No socket tool: read the kernel's own tables. Which process owns a
        # socket is found through /proc/<pid>/fd, which shows only this
        # account's processes unless the run is root - said in a note.
        local pf="$TATAR_TMP/procnet.tsv" pm="$TATAR_TMP/procnet.pid" f xf="$OUTDIR/external_ips.txt" xn lc ec d p l i
        : > "$pf"
        for f in tcp tcp6 udp udp6; do proc_net_decode "/proc/net/$f" "$f" >> "$pf"; done
        : > "$pm"
        for d in /proc/[0-9]*/fd; do
            [ -r "$d" ] || continue
            p="${d#/proc/}"; p="${p%/fd}"
            for l in "$d"/*; do
                case "$(readlink "$l" 2>/dev/null)" in socket:\[*\]) i="$(readlink "$l")"; i="${i#socket:\[}"; printf '%s\t%s\t%s\n' "${i%]}" "$p" "$(tr -d '\n' < "/proc/$p/comm" 2>/dev/null)" >> "$pm" ;; esac
            done
        done
        {
            echo "--- /proc/net (no ss, netstat or lsof on this host) ---"
            echo "proto	local	port	remote	port	state	process (PID)"
            awk -F '\t' 'NR == FNR { own[$1] = $3 " (PID " $2 ")"; next } { printf "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", $1, $2, $3, $4, $5, $6, (($7 in own) ? own[$7] : "?") }' "$pm" "$pf"
        } >> "$REPORT"
        lc=$(awk -F '\t' '$1 ~ /^tcp/ && $6 == "LISTEN"' "$pf" | grep -c .); ec=$(awk -F '\t' '$6 == "ESTABLISHED"' "$pf" | grep -c .)
        add_stat "ListeningTcpPorts" "${lc:-0}"; add_stat "EstablishedConnections" "${ec:-0}"
        {
            echo "# Public remote addresses of established TCP connections at collection time (read from /proc/net)."
            echo "# address<TAB>remote port<TAB>process (PID). Look them up on the analyst machine; the collector looks nothing up."
            awk -F '\t' 'NR == FNR { own[$1] = $3 " (PID " $2 ")"; next } $1 ~ /^tcp/ && $6 == "ESTABLISHED" { printf "%s\t%s\t%s\n", $4, $5, (($7 in own) ? own[$7] : "? (PID ?)") }' "$pm" "$pf" | public_addr_filter | sort -u
        } > "$xf"
        xn=$(grep -v '^#' "$xf" | cut -f1 | sort -u | grep -c .)
        add_stat "ExternalAddresses" "${xn:-0}"
        report "Public remote addresses of established connections: ${xn:-0} -> external_ips.txt"
        add_note "network: no ss, netstat or lsof; the socket table was read from /proc/net, and the owning process is named only for sockets of processes this account can see"
    fi
    { echo "--- ip addr ---"; ip addr 2>/dev/null || ifconfig -a 2>/dev/null; } >> "$REPORT"
    { echo "--- ip route ---"; ip route 2>/dev/null || route -n 2>/dev/null || { echo "(no ip or route: read from /proc/net/route; iface, destination, gateway)"; proc_route_decode /proc/net/route; }; } >> "$REPORT"
    { echo "--- arp / neighbours ---"; ip neigh 2>/dev/null || arp -a 2>/dev/null || { echo "(no ip or arp: /proc/net/arp)"; cat /proc/net/arp 2>/dev/null; }; } >> "$REPORT"
    for f in /etc/resolv.conf /etc/hosts; do
        [ -r "$f" ] && { echo "--- $f ---" >> "$REPORT"; cat "$f" >> "$REPORT" 2>/dev/null; }
    done
    if [ -r /etc/hosts ]; then
        local hx=0 hl hn=0 hsum="" hown
        hown="$(hostname 2>/dev/null)"
        # The count alone made the analyst open the report to learn anything.
        # Name the first few overrides in the finding itself, so the address and
        # the host name it captures are visible in the summary and reachable by
        # the IOC pass. What counts as "custom" is decided by hosts_is_default.
        # Two passes so redirects are named FIRST: a line pointing a name at
        # a routable address is the one worth a look, and it was being read
        # after fifty ad-blocker entries that only stop a name resolving.
        local hred=0 hblk=0 hk hsn hsens="" hsensn=0 hsensred=0
        while IFS= read -r hl || [ -n "$hl" ]; do
            hosts_is_default "$hl" "$hown" && continue
            hx=$((hx+1))
            hk="$(hosts_entry_kind "$hl")"
            hsn="$(hosts_sensitive "$hl")"
            if [ -n "$hsn" ]; then
                for _n in $hsn; do hsensn=$((hsensn+1)); [ "$hsensn" -le 5 ] && hsens="${hsens:+$hsens, }$_n"; done
                [ "$hk" = redirect ] && hsensred=1
            fi
            if [ "$hk" = redirect ]; then
                hred=$((hred+1))
                if [ "$hn" -lt 5 ]; then hsum="${hsum:+$hsum ; }$(hosts_entry "$hl")"; hn=$((hn+1)); fi
            else
                hblk=$((hblk+1))
            fi
        done < /etc/hosts
        if [ "$hn" -lt 5 ]; then
            while IFS= read -r hl || [ -n "$hl" ]; do
                [ "$hn" -lt 5 ] || break
                hosts_is_default "$hl" "$hown" && continue
                [ "$(hosts_entry_kind "$hl")" = redirect ] && continue
                hsum="${hsum:+$hsum ; }$(hosts_entry "$hl")"; hn=$((hn+1))
            done < /etc/hosts
        fi
        if [ "$hx" -gt 0 ]; then
            # A government, bank or e-signature name is named on its own, and a
            # redirect of one is High: that is a phishing page behind the real name.
            local hsev=Review hstxt=""
            [ "$hsensred" = 1 ] && hsev=High
            [ "$hsensn" -gt 0 ] && hstxt="$hsensn of them name a government, bank or e-signature service ($hsens): an ad blocker has no reason to touch these; a blocked one stops that service's checks, a redirected one puts another server behind the real name. "
            RULE_ID=LNX-NET-HOSTS-CUSTOM add_finding "$hsev" "network" "/etc/hosts has $hx custom entries ($hred redirect to a routable address, $hblk only block a name)" "${hstxt}First $hn of $hx, redirects first: $hsum | A blocking entry (0.0.0.0, 127.x, ::1) only stops a name resolving, which is what an ad-blocking hosts file does - but it also stops a machine reaching its own update server, so read them too. An entry pointing a name at a routable address is a redirect (T1565.001). Review /etc/hosts in report."
        fi
    fi
    # Mining-pool ports on established connections and a Tor client listening
    # (W5), read from /proc/net, which needs no binary and no root.
    local dpf="$TATAR_TMP/destnet.tsv" dmine dtor
    : > "$dpf"
    for f in tcp tcp6; do proc_net_decode "/proc/net/$f" "$f" >> "$dpf" 2>/dev/null; done
    # 7777 is left out on purpose: Unreal Engine, ARK and Terraria game servers use it.
    dmine="$(awk -F '\t' '$6 == "ESTABLISHED" && ($5 == 3333 || $5 == 4444 || $5 == 5555 || $5 == 9999 || $5 == 14433 || $5 == 14444 || $5 == 45560 || $5 == 45700) { print $4 "\t" $5 }' "$dpf" | while IFS=$'\t' read -r ra rp; do [ -n "$(printf '%s\n' "$ra" | public_addr_filter)" ] && printf '%s:%s ' "$ra" "$rp"; done | head -c 400)"
    if [ -n "$dmine" ]; then
        RULE_ID=LNX-NET-MINING add_finding "Review" "network" "Connection to a port mining pools use: ${dmine% }" "Ports 3333, 4444, 5555, 9999, 14433, 14444, 45560 and 45700 are the usual mining-pool (stratum) ports; 4444 and 9999 are also default ports of some remote-access tools. Find the process (report section 02) and the address." "T1496"
    fi
    dtor="$(awk -F '\t' '$6 == "LISTEN" && ($3 == 9050 || $3 == 9150) { print $2 ":" $3; exit }' "$dpf")"
    [ -z "$dtor" ] && pgrep -x tor >/dev/null 2>&1 && dtor="process tor (PID $(pgrep -x tor | head -n1))"
    if [ -n "$dtor" ]; then
        RULE_ID=LNX-NET-TOR add_finding "Review" "network" "Tor client running: $dtor" "Tor hides where traffic goes; malware and miners bundle it. A Tor relay or a user's Tor Browser runs the same client, so check what started it." "T1090.003"
    fi
    report "Sockets, addresses, routes, neighbours, resolver and hosts are in this report (no separate files)."
    return $rc
}

# encoded_url_label TEXT -> prints "URL written in base64" or "URL written in
# hex" and exits 0 when TEXT carries the encoded start of http:// or https://,
# which no format or tool name changes, where an encoded value starts (inside a
# longer hex or base64 run - a certificate, a hex dump - it is data). Pure
# shell, no process per call.
# Get-TextIndicator in Tatar.ps1 applies the same rule;
# tests/fixtures/text-indicator-cases.tsv holds both to it.
encoded_url_label() {
    local b64re='(^|[^A-Za-z0-9+/])aHR0c(HM6Ly|DovL)' hexre='(^|[^0-9a-f])68747470(73)?3a2f2f'
    if [[ "$1" =~ $b64re ]]; then printf '%s' 'URL written in base64'; return 0; fi
    local lc="${1,,}"
    if [[ "$lc" =~ $hexre ]]; then printf '%s' 'URL written in hex'; return 0; fi
    return 1
}

# bare_ip_url TEXT -> prints the first public address that is the whole host of
# an http, https or ftp URL in TEXT and exits 0, else exits 1. An internal
# address in a URL is everyday admin work, so only a public one counts
# (public_addr_filter). Bash regex first; awk runs only for a candidate.
# Get-TextIndicator in Tatar.ps1 applies the same rule;
# tests/fixtures/text-indicator-cases.tsv holds both to it.
bare_ip_url() {
    local s="${1,,}" h
    case "$s" in *://*) : ;; *) return 1 ;; esac
    local re='(^|[^a-z0-9])(https?|ftp)://([0-9]{1,3}(\.[0-9]{1,3}){3}|\[[0-9a-f:.]+\])(:[0-9]{1,5})?([^0-9a-z.-]|$)'
    while [[ "$s" =~ $re ]]; do
        h="${BASH_REMATCH[3]}"; h="${h#[}"; h="${h%]}"
        if [ -n "$(printf '%s\n' "$h" | public_addr_filter)" ]; then printf '%s' "$h"; return 0; fi
        s="${s#*"${BASH_REMATCH[2]}://"}"
    done
    return 1
}

# cred_tool_label TEXT -> prints a label and exits 0 when TEXT runs a program
# that exports the passwords and cookies a browser saved. HackBrowserData is
# the one such tool built for Linux too; the Windows-only ones and the LSASS
# dumps are the Windows edition's business. Get-TextIndicator applies the same
# rule; tests/fixtures/text-indicator-cases.tsv holds both to it.
cred_tool_label() {
    local re='(^|[^a-z0-9_-])hack-browser-data(\.exe)?([^a-z0-9_-]|$)'
    if [[ "${1,,}" =~ $re ]]; then printf '%s' 'Saved browser passwords and cookies exported with HackBrowserData'; return 0; fi
    return 1
}

# exfil_tool_label TEXT -> prints a label and exits 0 when TEXT copies files to
# remote storage the way rclone and restic do, also when the program was
# renamed: the arguments give it away (copy SRC remote:, --transfers,
# --files-from, a repository on s3: or b2:). Get-TextIndicator applies the same
# rules ($script:ExfilToolRules); tests/fixtures/text-indicator-cases.tsv holds
# both to them.
exfil_tool_label() {
    local s="${1,,}"
    local r1='(^|[^a-z0-9_])rclone(\.exe)?([^a-z0-9_]|$)' w1='(^|[^a-z0-9_])(copy|sync|move|copyto)([^a-z0-9_]|$)'
    local r2='(^|[^a-z0-9_])(copy|sync|move)[[:space:]]+[^[:space:]]+[[:space:]]+"?[a-z0-9_-]{2,}:' w2='--(transfers|include-from|max-age|multi-thread-streams|no-check-certificate)([^a-z0-9_-]|$)'
    local r3='(^|[^a-z0-9_])backup([^a-z0-9_]|$)' w3='--files-from([^a-z0-9_-]|$)'
    local r4='(^|[^a-z0-9_])init([^a-z0-9_]|$)' w4='(-r|--repo)[[:space:]]+"?(s3|b2|azure|gs|rclone|sftp):'
    if [[ "$s" =~ $r1 ]] && [[ "$s" =~ $w1 ]]; then printf '%s' 'rclone copying files to a remote'; return 0; fi
    if [[ "$s" =~ $r2 ]] && [[ "$s" =~ $w2 ]]; then printf '%s' 'rclone-style copy to a remote (the program may be renamed)'; return 0; fi
    if [[ "$s" =~ $r3 ]] && [[ "$s" =~ $w3 ]]; then printf '%s' 'restic-style backup of a file list (the program may be renamed)'; return 0; fi
    if [[ "$s" =~ $r4 ]] && [[ "$s" =~ $w4 ]]; then printf '%s' 'restic-style repository created on remote storage'; return 0; fi
    return 1
}

# tunnel_label TEXT -> prints a label and exits 0 when TEXT opens a tunnel out
# of the network: cloudflared, ngrok, ssh or plink -R, chisel, frp, a
# ligolo-style agent. Review: administrators use some of these too. The same
# rules as $script:TunnelRules in Tatar.ps1; tests/fixtures/text-indicator-cases.tsv.
tunnel_label() {
    local s="${1,,}" b='(^|[^a-z0-9_-])' e='(\.exe)?([^a-z0-9_-]|$)'
    local cf="${b}cloudflared${e}" ng="${b}ngrok${e}" sh="${b}(ssh|plink)${e}" ch="${b}chisel${e}" fr="${b}frpc${e}"
    local wtun='(^|[^a-z0-9_])tunnel([^a-z0-9_]|$)' wsvc='(^|[^a-z0-9_])service[[:space:]]+install([^a-z0-9_]|$)'
    local wng='(^|[^a-z0-9_])(tcp|http|tls|start|tunnel)([^a-z0-9_]|$)' wr='[[:space:]]-r[[:space:]]*"?([0-9]{1,5}|[a-z0-9_.-]+:[0-9]{1,5}|\[)'
    local wch='(^|[^a-z0-9_])(client|server)([^a-z0-9_]|$)' wfr='([[:space:]]-c[[:space:]]|\.toml|\.ini)'
    local lc='[[:space:]]-connect[[:space:]]+[^[:space:]]+:[0-9]{2,5}' lw='[[:space:]]-(ignore-cert|retry|accept-fingerprint)([^a-z0-9_-]|$)'
    if [[ "$s" =~ $cf ]] && [[ "$s" =~ $wtun ]]; then printf '%s' 'Cloudflare tunnel (cloudflared)'; return 0; fi
    if [[ "$s" =~ $cf ]] && [[ "$s" =~ $wsvc ]]; then printf '%s' 'Cloudflare tunnel installed as a service (cloudflared)'; return 0; fi
    if [[ "$s" =~ $ng ]] && [[ "$s" =~ $wng ]]; then printf '%s' 'ngrok tunnel'; return 0; fi
    if [[ "$s" =~ $sh ]] && [[ "$s" =~ $wr ]]; then printf '%s' 'SSH reverse port forward (ssh -R, plink -R)'; return 0; fi
    if [[ "$s" =~ $ch ]] && [[ "$s" =~ $wch ]]; then printf '%s' 'chisel tunnel'; return 0; fi
    if [[ "$s" =~ $fr ]] && [[ "$s" =~ $wfr ]]; then printf '%s' 'frp tunnel client'; return 0; fi
    if [[ "$s" =~ $lc ]] && [[ "$s" =~ $lw ]]; then printf '%s' 'ligolo-style agent connecting out (the program may be renamed)'; return 0; fi
    return 1
}

# server_shell_label PARENT CHILD -> prints "SEVERITY|label" and exits 0 when a
# web or database server process (by comm) started a shell or a reconnaissance
# tool: how a web shell or an exploited service runs commands. A reconnaissance
# tool (id, whoami, uname, nc, socat) is High; a plain shell Review, because
# CGI and some application servers start one on purpose. Windows: Get-ServerShellLabel.
server_shell_label() {
    local p="${1,,}" c="${2,,}" kind=""
    case "$p" in
        java) kind="a Java process (java)" ;;
        httpd|apache2|nginx|lighttpd|caddy) kind="a web server ($p)" ;;
        php-fpm*|php|php-cgi) kind="PHP ($p)" ;;
        postgres|postmaster|mysqld|mariadbd|redis-server|mongod) kind="a database server ($p)" ;;
        node) return 1 ;;
        *) return 1 ;;
    esac
    case "$c" in
        id|whoami|uname|nc|ncat|netcat|socat|hostname|ifconfig) printf 'High|%s started %s' "$kind" "$c" ;;
        sh|bash|dash|zsh|ash|busybox|python|python3|perl|curl|wget) printf 'Review|%s started %s' "$kind" "$c" ;;
        *) return 1 ;;
    esac
    return 0
}

# dest_label NAME -> prints "KIND|label" and exits 0 when a host NAME means
# something on its own: a mining pool, the Telegram bot API or an anonymous
# file-drop site, a tunnel endpoint, Tor. The same rules as $script:DestRules
# in Tatar.ps1; tests/fixtures/destination-cases.tsv holds both to them.
dest_label() {
    local n="${1,,}"; n="${n%.}"
    case "$n" in *.*) : ;; *) return 1 ;; esac
    local b='(^|\.)'
    local mine="${b}(supportxmr\.com|moneroocean\.stream|nanopool\.org|minexmr\.com|hashvault\.pro|2miners\.com|f2pool\.com|c3pool\.com|herominers\.com|unmineable\.com|nicehash\.com|ethermine\.org|viabtc\.com|antpool\.com|poolin\.com|kryptex\.network|zpool\.ca|xmrpool\.eu|monerohash\.com|minergate\.com|gulf\.moneroocean\.stream|pool\.hashvault\.pro)$"
    local tg="${b}api\.telegram\.org$"
    local drop="${b}(transfer\.sh|temp\.sh|file\.io|0x0\.st|gofile\.io|bashupload\.com|catbox\.moe|litterbox\.catbox\.moe|oshi\.at|tmpfiles\.org|pastebin\.com|paste\.ee|rentry\.co|ghostbin\.site|hastebin\.com|webhook\.site|pipedream\.net)$"
    local tun="${b}(trycloudflare\.com|ngrok\.io|ngrok-free\.app|ngrok\.app|loca\.lt|serveo\.net|localhost\.run|pinggy\.io|bore\.pub|localtunnel\.me)$"
    local tor="(\.onion$|${b}(onion\.ws|onion\.ly|onion\.pet|tor2web\.org|torproject\.org)$)"
    if [[ "$n" =~ $mine ]]; then printf '%s' 'mining|a cryptocurrency mining pool'; return 0; fi
    if [[ "$n" =~ $tg ]]; then printf '%s' 'exfil|the Telegram bot API (stealers send what they take there)'; return 0; fi
    if [[ "$n" =~ $drop ]]; then printf '%s' 'exfil|an anonymous paste or file-drop site'; return 0; fi
    if [[ "$n" =~ $tun ]]; then printf '%s' 'tunnel|a tunnel service endpoint'; return 0; fi
    if [[ "$n" =~ $tor ]]; then printf '%s' 'tor|Tor (an onion address or a Tor gateway)'; return 0; fi
    return 1
}

# dualuse_tool_label NAME -> prints the tool and exits 0 when a file NAME is
# one intruders keep bringing: tunnels, spray and enumeration tools, rclone and
# restic, miners. A copy in /tmp, /dev/shm or a user's Downloads is a lead; an
# administrator can have a reason, so it is Review.
dualuse_tool_label() {
    case "${1,,}" in
        rclone|rclone.conf) printf '%s' 'rclone (cloud copy, used to take data out)' ;;
        restic) printf '%s' 'restic (backup to remote storage, used to take data out)' ;;
        chisel|frpc|frps|gost|ligolo|ligolo-ng|agent.ligolo) printf '%s' 'a tunnel (chisel, frp, gost, ligolo)' ;;
        kerbrute|nxc|netexec|crackmapexec|cme) printf '%s' 'a password spray or enumeration tool (Kerbrute, NetExec)' ;;
        linpeas.sh|linpeas|pspy|pspy32|pspy64) printf '%s' 'a privilege escalation helper (linPEAS, pspy)' ;;
        xmrig|xmrig.json) printf '%s' 'a cryptocurrency miner (XMRig)' ;;
        *) return 1 ;;
    esac
    return 0
}

# kthread_spoof COMM PPID PID -> exits 0 when a process carries a kernel
# thread's name but is not one. Kernel threads are children of kthreadd (PID 2)
# and have no command line; malware renames itself kworker/... so that a
# process list skims past it. Reads nothing: the caller passes /proc values,
# which any user can read for every process.
kthread_spoof() {
    case "$1" in
        kworker|kworker/*|ksoftirqd/*|kthreadd|kswapd*|migration/*|rcu_*|watchdog/*|jbd2/*|kauditd|khungtaskd|kcompactd*|khugepaged|oom_reaper|kdevtmpfs|kblockd|writeback|cpuhp/*|idle_inject/*) : ;;
        *) return 1 ;;
    esac
    [ "$3" = 2 ] && return 1
    [ "$2" = 2 ] && return 1
    return 0
}

# rdb_header FILE -> exits 0 when FILE starts with a Redis database header
# ("REDIS" and four digits). An authorized_keys or cron file that starts that
# way was written by Redis: CONFIG SET dir and dbfilename, then SAVE, is how
# an unauthenticated Redis is turned into a key or a cron job.
rdb_header() {
    local h
    h="$(head -c 9 "$1" 2>/dev/null | tr -d '\000')"
    [[ "$h" =~ ^REDIS[0-9]{4}$ ]]
}

# memfd_runtime_parent COMM -> exits 0 when COMM is a container runtime or its
# shim. A runtime may copy itself into a memory file while it starts a
# container (runc did, for CVE-2019-5736), so a memory-file process whose parent
# is one of these is most likely that moment, not fileless malware.
memfd_runtime_parent() {
    case "$1" in
        containerd-shim*|conmon|crun|runc|youki|runsc*|podman|dockerd|containerd|cri-o|crio) return 0 ;;
    esac
    return 1
}

# xdg_exec_risk EXEC -> prints why an XDG autostart Exec= line is a lead and
# exits 0, else exits 1: a program in a temporary directory, a program in a
# hidden directory other than the usual ones (.local, .config, .var, .cache,
# .steam, .cargo, .dotnet, .nix-profile), or a download or decode handed to a
# shell. Pure; tests/test-linux-detections.sh.
xdg_exec_risk() {
    local e="$1" lc="${1,,}"
    local tmpre='(^|[[:space:]"'"'"'=])(/tmp/|/dev/shm/|/var/tmp/)'
    local dlre='(curl|wget)[^|]*\|[[:space:]]*(sudo[[:space:]]+)?(ba|z|da)?sh([[:space:]";)'"'"']|$)|base64[[:space:]]+(-d|--decode)|/dev/tcp/|(^|[[:space:]/])(nc|ncat)[[:space:]].*-e[[:space:]]'
    local hidre='/\.([a-z0-9_][a-z0-9_.-]*)/'
    if [[ "$lc" =~ $tmpre ]]; then printf '%s' 'starts a program from a temporary directory'; return 0; fi
    if [[ "$lc" =~ $dlre ]]; then printf '%s' 'hands a download or a decode to a shell'; return 0; fi
    local rest="$lc" d
    while [[ "$rest" =~ $hidre ]]; do
        d="${BASH_REMATCH[1]}"
        case "$d" in local|config|var|cache|steam|cargo|dotnet|nix-profile) : ;; *) printf '%s' "starts a program from a hidden directory (.$d)"; return 0 ;; esac
        rest="${rest#*"/.$d/"}"
    done
    : "$e"
    return 1
}

# ML model files: a pickle (PyTorch .pt/.pth/.bin/.ckpt, .pkl, .joblib) runs
# whatever callables it names when it is loaded, and a chat template (GGUF
# metadata, tokenizer_config.json, chat_template.jinja, an Ollama template
# blob) is rendered by Jinja on every prompt. Both are read as bytes and
# matched as text: nothing is unpickled, rendered or loaded. Get-MlModelKind
# and Get-MlModelHit in Tatar.ps1 apply the same rules;
# tests/fixtures/ml-model-cases.tsv holds both to them.
ML_PICKLE_MODS='os|posix|nt|subprocess|builtins|__builtin__|runpy|webbrowser|pty|importlib|commands|shutil'
ML_PICKLE_FUNCS='system|popen|exec[lv]?[pe]?|spawn[lv]?[pe]?|eval|compile|__import__|getattr|apply|open|run|call|check_call|check_output|Popen|getoutput|getstatusoutput|run_path|run_module|import_module|rmtree|spawn|open_new'
ML_TEMPLATE_HIGH='__(class|mro|subclasses|globals|builtins|import|base|bases|getattribute|reduce|init)__'
ML_TEMPLATE_REVIEW='powershell|pwsh|cmd\.exe|/bin/(ba|z|da)?sh|invoke-webrequest|invoke-expression|start-process|downloadstring|downloadfile|frombase64string|writeallbytes|io\.file|deflatestream|os\.system|subprocess|curl -|wget http|system directive|ignore (all )?(previous|prior) instructions'

# ml_model_kind FILE -> prints gguf | pickle | template and exits 0, from the
# first bytes and the name; exits 1 for a file this check does not read.
ml_model_kind() {
    local n h
    n="${1##*/}"; n="${n,,}"
    h="$(head -c 4 "$1" 2>/dev/null | od -An -tx1 | tr -d ' \n')"
    case "$h" in 47475546) echo gguf; return 0 ;; 8002*|8003*|8004*|8005*) echo pickle; return 0 ;; esac
    if [ "$h" = 504b0304 ]; then
        case "$n" in *.pt|*.pth|*.bin|*.ckpt|*.pkl|*.pickle|*.joblib) echo pickle; return 0 ;; esac
    fi
    case "$n" in
        *.pkl|*.pickle|*.joblib) echo pickle; return 0 ;;
        tokenizer_config.json|chat_template.json|*.jinja|*.jinja2) echo template; return 0 ;;
    esac
    [[ "$n" =~ ^sha256[-:][0-9a-f]{64}$ ]] && { echo template; return 0; }
    return 1
}

# ml_model_hit KIND < bytes -> prints "SEVERITY<TAB>WHAT<TAB>MATCH" and exits 0
# for the strongest finding in the bytes on stdin, else exits 1. For a pickle:
# a GLOBAL or STACK_GLOBAL naming a callable that runs commands or loads code
# (High). For a template: a reach into Python internals, the server-side
# template injection behind CVE-2024-34359 (High), or command or instruction
# text a template has no reason to carry (Review).
ml_model_hit() {
    local m t mod fn
    if [ "$1" = pickle ]; then
        m="$(LC_ALL=C tr '\n\0' '\001\002' | LC_ALL=C grep -aoE "c(${ML_PICKLE_MODS})"$'\001'"(${ML_PICKLE_FUNCS})"$'\001'"|"$'\x8c'".(${ML_PICKLE_MODS})"$'\x94'"?"$'\x8c'".(${ML_PICKLE_FUNCS})"$'\x94'"?"$'\x93' | head -n 1 | LC_ALL=C tr -c 'A-Za-z0-9_' ' ')"
        [ -n "$m" ] || return 1
        case "$m" in c*) m="${m#c}" ;; esac
        read -r mod fn _ <<< "$m"
        printf 'High\tpickle\t%s.%s' "$mod" "$fn"; return 0
    fi
    t="$(LC_ALL=C tr '\n\0' '  ')"
    m="$(printf '%s' "$t" | LC_ALL=C grep -aoE "$ML_TEMPLATE_HIGH" | head -n 1)"
    if [ -n "$m" ]; then printf 'High\tinternals\t%s' "$m"; return 0; fi
    m="$(printf '%s' "$t" | LC_ALL=C grep -aoiE "$ML_TEMPLATE_REVIEW" | head -n 1)"
    if [ -n "$m" ]; then printf 'Review\ttext\t%s' "$m"; return 0; fi
    return 1
}

m_process() {
    section "03 Processes (+ suspicious execution locations)"
    ps auxww >> "$REPORT" 2>/dev/null
    local pc; pc=$(ps -e --no-headers 2>/dev/null | wc -l); add_stat "Processes" "${pc:-0}"
    echo "" >> "$REPORT"; echo "-- Process tree --" >> "$REPORT"
    (ps -ejH 2>/dev/null || ps axf 2>/dev/null) >> "$REPORT"
    echo "" >> "$REPORT"; echo "-- /proc exe analysis --" >> "$REPORT"
    local pid exe cmd mppid mpcomm
    # shellcheck disable=SC2010  # /proc entries are kernel-made names; only the numeric ones (PIDs) are kept
    for pid in $(ls /proc 2>/dev/null | grep -E '^[0-9]+$'); do
        exe=$(readlink -f "/proc/$pid/exe" 2>/dev/null) || continue
        [ -z "$exe" ] && continue
        cmd=$(tr '\0' ' ' 2>/dev/null < "/proc/$pid/cmdline")
        case "$exe" in
            /memfd:runc_cloned*)
                # runc copies itself into a memory file before it starts a
                # container (the CVE-2019-5736 fix): seen on Docker hosts.
                echo "[i] PID $pid is runc running from its own memory copy: $exe | cmd: $cmd" >> "$REPORT"
                RULE_ID=LNX-PROC-MEMFD-RUNC add_finding "Review" "process" "Process runs from memory (memfd) as runc does for a container start (PID $pid)" "$exe | runc copies itself into a memory file before it starts a container; on a host without Docker, Podman or Kubernetes this name is a disguise | cmd: $cmd" "T1620"
                ;;
            /memfd:*)
                # A program loaded into an anonymous memory file and started from
                # there leaves no file on disk (memfd_create + execveat), which is
                # how fileless Linux malware re-executes itself. Under a container
                # runtime it is most likely the runtime's own copy: Review.
                mppid=$(awk '/^PPid:/ {print $2; exit}' "/proc/$pid/status" 2>/dev/null)
                mpcomm=$(cat "/proc/${mppid:-0}/comm" 2>/dev/null)
                if memfd_runtime_parent "$mpcomm"; then
                    echo "[i] PID $pid runs from memory (memfd) under the container runtime $mpcomm (PID $mppid): $exe | cmd: $cmd" >> "$REPORT"
                    RULE_ID=LNX-PROC-MEMFD-RUNTIME add_finding "Review" "process" "Process runs from memory (memfd) under a container runtime (PID $pid, parent $mpcomm)" "$exe | parent PID $mppid is $mpcomm; a runtime may copy itself into a memory file while it starts a container. Check that the container is expected | cmd: $cmd" "T1620"
                    continue
                fi
                echo "[!] PID $pid runs from memory (memfd): $exe | cmd: $cmd" >> "$REPORT"
                RULE_ID=LNX-PROC-MEMFD add_finding "High" "process" "Process runs from memory with no file on disk (memfd, PID $pid)" "$exe | a program loaded into an anonymous memory file and started from there; ordinary software installs a file first. Only --dump-deleted keeps a copy | cmd: $cmd" "T1620"
                if [ "$DUMP_DELETED" -ne 1 ]; then
                    add_note "the in-memory binary behind PID $pid was NOT recovered: --dump-deleted was not supplied, and it is gone once the process exits"
                else
                    dd_dir="$OUTDIR/extracted_binaries"; mkdir -p "$dd_dir" 2>/dev/null
                    if cp "/proc/$pid/exe" "$dd_dir/pid_${pid}_recovered" 2>/dev/null; then
                        echo "[i] Recovered in-memory binary -> extracted_binaries/pid_${pid}_recovered" >> "$REPORT"
                        execlog "INFO" "Recovered in-memory binary from PID $pid (--dump-deleted)"
                    fi
                fi
                ;;
            *"(deleted)"*)
                # A package upgrade replaces a binary while the old copy keeps
                # running until a restart (agetty, sshd, systemd helpers after
                # unattended-upgrades). When a file is back at the same path and
                # the package manager says it is the package's own, that is the
                # likely story: Review, not High. A file that is gone, or that
                # differs from its package, stays High.
                if pkg_file_intact "${exe% (deleted)}"; then
                    echo "[i] PID $pid runs an older copy of ${exe% (deleted)}, replaced on disk by its package since it started | cmd: $cmd" >> "$REPORT"
                    RULE_ID=LNX-PROC-DELETED-REPLACED add_finding "Review" "process" "Running process from a deleted binary that its package has since replaced (PID $pid)" "$exe | the file now at that path belongs to a package and matches it, so this is most likely an upgrade waiting for a restart; restarting the service clears it | cmd: $cmd" "T1620 T1070.004"
                    continue
                fi
                echo "[!] PID $pid deleted-binary exe: $exe | cmd: $cmd" >> "$REPORT"
                RULE_ID=LNX-PROC-DELETED add_finding "High" "process" "Running process from a DELETED binary (PID $pid)" "$exe | cmd: $cmd"
                # Parity with the Windows edition's gated modules: what was NOT
                # collected has to reach moduleLimitations, not only the report.
                # A deleted running binary is the one artifact that disappears
                # the moment the process exits, so "we did not take a copy"
                # is exactly the kind of gap an analyst must be told about.
                if [ "$DUMP_DELETED" -ne 1 ]; then
                    add_note "the deleted binary behind PID $pid was NOT recovered: --dump-deleted was not supplied, and it is gone once the process exits"
                fi
                if [ "$DUMP_DELETED" -eq 1 ]; then
                    dd_dir="$OUTDIR/extracted_binaries"; mkdir -p "$dd_dir" 2>/dev/null
                    if cp "/proc/$pid/exe" "$dd_dir/pid_${pid}_recovered" 2>/dev/null; then
                        echo "[i] Recovered deleted binary -> extracted_binaries/pid_${pid}_recovered" >> "$REPORT"
                        execlog "INFO" "Recovered deleted binary from PID $pid (--dump-deleted)"
                    fi
                fi
                ;;
            /tmp/*|/dev/shm/*|/var/tmp/*|/run/*)
                echo "[!] PID $pid exe in volatile/world-writable path: $exe | cmd: $cmd" >> "$REPORT"
                RULE_ID=LNX-PROC-SUSPICIOUS-PATH add_finding "High" "process" "Process executing from suspicious path (PID $pid)" "$exe | cmd: $cmd" ;;
        esac
    done
    echo "" >> "$REPORT"; echo "-- Command lines that look like a shell or a pipe-to-shell --" >> "$REPORT"
    # Read from /proc/PID/cmdline with shell matching, not from `ps | grep`: a grep
    # would match its own command line. The collector's own process tree is skipped
    # so the patterns in this file can never produce a finding about themselves.
    local cpid cppid hop skip cl eul bip xtl sst rsdev='/dev/'
    local SSHELL_N=0
    # shellcheck disable=SC2010  # /proc entries are kernel-made names; only the numeric ones (PIDs) are kept
    for cpid in $(ls /proc 2>/dev/null | grep -E '^[0-9]+$'); do
        [ "$cpid" -eq "$$" ] 2>/dev/null && continue
        skip=0; cppid="$cpid"; hop=0
        while [ "$hop" -lt 12 ] && [ -n "$cppid" ] && [ "$cppid" -gt 1 ] 2>/dev/null; do
            [ "$cppid" -eq "$$" ] && { skip=1; break; }
            cppid=$(awk '/^PPid:/ {print $2; exit}' "/proc/$cppid/status" 2>/dev/null)
            hop=$((hop + 1))
        done
        [ "$skip" -eq 1 ] && continue
        cl=$(tr '\0' ' ' 2>/dev/null < "/proc/$cpid/cmdline") || continue
        # A kernel thread's name on an ordinary program (comm and PPid are
        # readable for every process, so this needs no root).
        ccomm=$(cat "/proc/$cpid/comm" 2>/dev/null)
        case "$ccomm" in k*|migration/*|rcu_*|watchdog/*|jbd2/*|oom_reaper|writeback|cpuhp/*|idle_inject/*)
            cppid=$(awk '/^PPid:/ {print $2; exit}' "/proc/$cpid/status" 2>/dev/null)
            if kthread_spoof "$ccomm" "$cppid" "$cpid"; then
                echo "[!] PID $cpid is named like a kernel thread ($ccomm) but its parent is PID $cppid: $cl" >> "$REPORT"
                RULE_ID=LNX-PROC-KTHREAD-SPOOF add_finding "High" "process" "Process named like a kernel thread is an ordinary program (PID $cpid, $ccomm)" "parent PID $cppid; real kernel threads are children of kthreadd (PID 2) and have no command line | cmd: $cl" "T1036.005"
            fi ;;
        esac
        # A thread can carry its own name (prctl PR_SET_NAME), and a process
        # list that shows threads (ps -L, top -H) then shows a kworker that the
        # main thread's name above never revealed. Only for an ordinary process
        # with a command line; a real kernel thread has neither.
        if [ -n "$cl" ] && [ -d "/proc/$cpid/task" ]; then
            local ttid tcomm
            for ttid in /proc/"$cpid"/task/*; do
                ttid="${ttid##*/}"; [ "$ttid" = "$cpid" ] && continue
                tcomm=$(cat "/proc/$cpid/task/$ttid/comm" 2>/dev/null) || continue
                case "$tcomm" in kworker|kworker/*|ksoftirqd/*|kthreadd|kswapd*|migration/*|rcu_*|watchdog/*|jbd2/*|kauditd|kdevtmpfs|kblockd)
                    cppid=$(awk '/^PPid:/ {print $2; exit}' "/proc/$cpid/status" 2>/dev/null)
                    if kthread_spoof "$tcomm" "$cppid" "$cpid"; then
                        echo "[!] PID $cpid has a thread named like a kernel thread (TID $ttid, $tcomm): $cl" >> "$REPORT"
                        RULE_ID=LNX-PROC-KTHREAD-SPOOF add_finding "High" "process" "Thread of an ordinary program is named like a kernel thread (PID $cpid, TID $ttid, $tcomm)" "parent PID $cppid; kernel threads belong to kthreadd (PID 2), never to a program with a command line | cmd: $cl" "T1036.005"
                        break
                    fi ;;
                esac
            done
        fi
        [ -n "$cl" ] || continue
        # A web or database server that started a shell or a recon tool.
        cppid=$(awk '/^PPid:/ {print $2; exit}' "/proc/$cpid/status" 2>/dev/null)
        if [ -n "$cppid" ] && [ "$SSHELL_N" -lt 10 ] && sst="$(server_shell_label "$(cat "/proc/$cppid/comm" 2>/dev/null)" "$ccomm")"; then
            SSHELL_N=$((SSHELL_N + 1))
            echo "[!] PID $cpid started by a server process (PID $cppid): ${sst#*|}: $cl" >> "$REPORT"
            RULE_ID=LNX-PROC-SERVER-SHELL add_finding "${sst%%|*}" "process" "Server process started a shell: ${sst#*|} (PID $cpid)" "parent PID $cppid | cmd: $cl | A web shell or an exploited service runs commands this way; find the request that started it (access log) and what the shell did next." "T1505.003 T1190"
        fi
        if ctl="$(cred_tool_label "$cl")"; then
            echo "[!] PID $cpid command line ($ctl): $cl" >> "$REPORT"
            RULE_ID=LNX-TEXT-CREDDUMP add_finding "High" "process" "Credential dump command line: $ctl (PID $cpid)" "cmd: $cl" "T1555.003"
            continue
        fi
        if xtl="$(exfil_tool_label "$cl")"; then
            echo "[!] PID $cpid command line ($xtl): $cl" >> "$REPORT"
            RULE_ID=LNX-TEXT-EXFIL-TOOL add_finding "Review" "process" "Exfiltration tool command line: $xtl (PID $cpid)" "cmd: $cl | find what it copied and where; rclone keeps its remotes in rclone.conf" "T1567.002"
            continue
        fi
        if xtl="$(tunnel_label "$cl")"; then
            echo "[!] PID $cpid command line ($xtl): $cl" >> "$REPORT"
            RULE_ID=LNX-TEXT-TUNNEL add_finding "Review" "process" "Tunnel command line: $xtl (PID $cpid)" "cmd: $cl | a tunnel lets someone outside reach this host or the network behind it; find who started it and what it exposes" "T1572"
            continue
        fi
        if [[ "$cl" == *"${rsdev}tcp/"* || "$cl" == *"${rsdev}udp/"* ]] || [[ "$cl" =~ (^|[[:space:]/])(nc|ncat|netcat)[[:space:]].*-e[[:space:]] ]] \
           || [[ "$cl" =~ bash[[:space:]]+-i[[:space:]]*\>\& ]] || [[ "$cl" =~ (curl|wget)[^\|]*\|[[:space:]]*(sudo[[:space:]]+)?(ba|z|da)?sh([[:space:]]|$) ]] \
           || [[ "$cl" =~ base64[[:space:]]+(-d|--decode).*\|[[:space:]]*(ba|z|da)?sh([[:space:]]|$) ]] || [[ "$cl" =~ mkfifo.*(nc|ncat)[[:space:]] ]]; then
            echo "[!] PID $cpid command line: $cl" >> "$REPORT"
            RULE_ID=LNX-PROC-REVERSE-SHELL add_finding "Review" "process" "Process command line looks like a reverse shell or pipe-to-shell (PID $cpid)" "cmd: $cl" "T1059.004"
        elif eul="$(encoded_url_label "$cl")"; then
            echo "[!] PID $cpid command line ($eul): $cl" >> "$REPORT"
            RULE_ID=LNX-TEXT-URL-ENCODED add_finding "Review" "process" "Command line carries a $eul (PID $cpid)" "cmd: $cl" "T1027 T1140"
        elif bip="$(bare_ip_url "$cl")"; then
            echo "[!] PID $cpid command line (URL to a bare public IP address $bip): $cl" >> "$REPORT"
            RULE_ID=LNX-TEXT-URL-PUBLIC-IP add_finding "Review" "process" "Command line carries a URL to a bare public IP address ($bip) (PID $cpid)" "cmd: $cl" "T1105"
        fi
    done
    echo "" >> "$REPORT"; echo "-- Suspicious command-line patterns (ps) --" >> "$REPORT"
    local pat
    for pat in 'nc -e' 'ncat' '/dev/tcp/' 'bash -i' 'python -c' 'perl -e' 'base64 -d' 'xmrig' 'kinsing' 'kdevtmpfsi'; do
        ps auxww 2>/dev/null | grep -iE "$pat" | grep -v 'grep' >> "$REPORT" 2>/dev/null
    done
    # "no suspicious pattern" is grep exit 1: return the module's status, not it.
    return 0
}

# ssh_guess_findings LINES WHERE LABEL: count "Failed password" lines per source address.
# A password guess against sshd is the one brute-force trace that exists without root
# (lastb needs it). Ten or more from one address in the lines read is a lead; the
# threshold is a starting point, not proof.
ssh_guess_findings() {
    printf '%s\n' "$1" | grep -i 'failed password' | sed -n 's/.* from \([0-9A-Fa-f.:]\{3,45\}\)\( port.*\)\{0,1\}$/\1/p' | sort | uniq -c | sort -rn | head -n 3 | while read -r bn bip; do
        [ "${bn:-0}" -ge 10 ] && RULE_ID=LNX-SESS-SSH-GUESSING add_finding "Review" "sessions" "Repeated failed SSH logons from ${bip}: ${bn} in the last 200 $3 lines" "Possible password guessing against sshd (T1110); check the source address in $2 and whether any logon from it succeeded"
    done
    return 0
}

m_sessions() {
    section "04 Logins & sessions (who, last, failed)"
    { echo "-- who --"; who 2>/dev/null; echo "-- w --"; w 2>/dev/null; } >> "$REPORT"
    { echo "-- last (recent logins) --"; last -n 50 2>/dev/null; } >> "$REPORT"
    echo "-- lastb (failed logins) --" >> "$REPORT"
    local fb; fb=$(lastb -n 200 2>/dev/null)
    printf '%s\n' "$fb" >> "$REPORT"
    local fc; fc=$(printf '%s\n' "$fb" | grep -cE 'tty|pts|ssh')
    add_stat "RecentFailedLogons" "${fc:-0}"
    [ "${fc:-0}" -ge 50 ] && RULE_ID=LNX-SESS-FAILED-LOGIN-VOLUME add_finding "Review" "sessions" "High volume of failed logins: ${fc}+ in lastb" "Possible brute force - review source IPs in report section 04"
    local al=""
    [ -r /var/log/auth.log ] && al=/var/log/auth.log
    [ -z "$al" ] && [ -r /var/log/secure ] && al=/var/log/secure
    if [ -n "$al" ]; then
        echo "-- $al (accepted/failed/sudo, last 200) --" >> "$REPORT"
        local authl; authl=$(grep -iE 'accepted|failed password|sudo:|new user|useradd' "$al" 2>/dev/null | tail -n 200)
        printf '%s\n' "$authl" >> "$REPORT"
        ssh_guess_findings "$authl" "$al" "auth-log"
    elif have journalctl; then
        # Hosts that log only to the journal (Debian 12 and later, Fedora, Arch) have no
        # auth.log, and lastb reads a btmp that wtmpdb systems no longer keep: the same
        # count has to come from the journal, or a password guess there is never raised.
        # OpenSSH 9.8 and later logs the authentication from sshd-session, not sshd.
        echo "-- journal: sshd and sshd-session (accepted/failed, last 200) --" >> "$REPORT"
        local authj; authj=$(jc _COMM=sshd _COMM=sshd-session -n 2000 --no-pager 2>/dev/null | grep -iE 'accepted|failed password' | tail -n 200)
        printf '%s\n' "$authj" >> "$REPORT"
        ssh_guess_findings "$authj" "the journal (journalctl _COMM=sshd _COMM=sshd-session)" "sshd journal"
    fi
    return 0
}

m_users() {
    section "05 Users, groups, sudo"
    for f in /etc/passwd /etc/group; do [ -r "$f" ] && { echo "--- $f ---" >> "$REPORT"; cat "$f" >> "$REPORT"; }; done
    echo "--- sudoers ---" >> "$REPORT"
    cat /etc/sudoers 2>/dev/null >> "$REPORT"
    cat /etc/sudoers.d/* 2>/dev/null >> "$REPORT"
    if [ -r /etc/passwd ]; then
        local uc; uc=$(wc -l < /etc/passwd); add_stat "Accounts" "${uc:-0}"
        awk -F: '($3==0){print $1}' /etc/passwd 2>/dev/null | while read -r u; do
            [ "$u" != "root" ] && RULE_ID=LNX-USER-UID0 add_finding "High" "users" "Non-root account with UID 0: $u" "Second UID-0 account = full root privileges (backdoor account)"
        done
        echo "--- accounts with login shell ---" >> "$REPORT"
        awk -F: '($7 ~ /(bash|sh|zsh|ksh)$/){print $1" "$7}' /etc/passwd >> "$REPORT" 2>/dev/null
    fi
    if [ -r /etc/shadow ]; then
        awk -F: '($2==""){print $1}' /etc/shadow 2>/dev/null | while read -r u; do
            RULE_ID=LNX-USER-EMPTY-PASSWORD add_finding "High" "users" "Account with EMPTY password: $u" "Login with no password possible - see /etc/shadow"
        done
    else
        report "(/etc/shadow not readable - run as root for empty-password check)"
    fi
    return 0
}

m_services() {
    section "06 Services / units"
    if have systemctl; then
        echo "-- running services --" >> "$REPORT"
        systemctl list-units --type=service --state=running --no-pager --no-legend >> "$REPORT" 2>/dev/null
        echo "-- enabled unit files --" >> "$REPORT"
        systemctl list-unit-files --state=enabled --no-pager --no-legend >> "$REPORT" 2>/dev/null
        local sc; sc=$(systemctl list-units --type=service --state=running --no-pager --no-legend 2>/dev/null | wc -l)
        add_stat "RunningServices" "${sc:-0}"
    elif have service; then
        service --status-all >> "$REPORT" 2>/dev/null
    else
        ls -la /etc/init.d 2>/dev/null >> "$REPORT"
    fi
    return 0
}

m_persistence() {
    section "07 Persistence (cron, systemd timers, rc, profiles)"
    echo "-- system crontab & cron dirs --" >> "$REPORT"
    for f in /etc/crontab /etc/cron.d/* ; do [ -r "$f" ] && { echo "[$f]" >> "$REPORT"; cat "$f" >> "$REPORT"; }; done
    for d in /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly; do
        [ -d "$d" ] && { echo "[$d]" >> "$REPORT"; ls -la "$d" >> "$REPORT" 2>/dev/null; }
    done
    echo "-- per-user crontabs --" >> "$REPORT"
    for cdir in /var/spool/cron /var/spool/cron/crontabs; do
        [ -d "$cdir" ] && find "$cdir" -type f 2>/dev/null | while read -r cf; do echo "[$cf]" >> "$REPORT"; cat "$cf" >> "$REPORT" 2>/dev/null; done
    done
    grep -rhiE 'curl|wget|/dev/tcp/|base64|nc |ncat|python -c|bash -i' /etc/crontab /etc/cron.d /var/spool/cron 2>/dev/null | while read -r line; do
        RULE_ID=LNX-CRON-SUSPICIOUS add_finding "Review" "persistence" "Suspicious cron command" "$line"
    done
    # Cron entries and systemd units that start something from a folder anyone can write to
    # (the program itself, or a script handed to a shell; not a log file or an argument).
    local cl tdir ufile
    grep -rHE '(^|[[:space:]=])(/tmp/|/dev/shm/|/var/tmp/)' /etc/crontab /etc/cron.d /var/spool/cron 2>/dev/null | tmp_launch_hits cron | head -n 20 | while read -r cl; do
        RULE_ID=LNX-CRON-TEMP add_finding "Review" "persistence" "Cron entry runs a program from a temporary directory" "$cl"
    done
    for tdir in /etc/systemd/system /usr/lib/systemd/system /lib/systemd/system /root/.config/systemd/user /home/*/.config/systemd/user; do
        [ -d "$tdir" ] || continue
        grep -rHE '^(ExecStart|ExecStartPre|ExecStartPost)=[-@+!:]*[^#]*(/tmp/|/dev/shm/|/var/tmp/)' "$tdir" 2>/dev/null | tmp_launch_hits unit | head -n 20 | while read -r ufile; do
            RULE_ID=LNX-SYSTEMD-TEMP add_finding "Review" "persistence" "systemd unit starts a program from a temporary directory" "$ufile" "T1543.002"
        done
    done
    # A cron file that starts with a Redis database header was written by
    # Redis (CONFIG SET dir /var/spool/cron, then SAVE): cron runs the line
    # planted inside it.
    local rf
    for rf in /etc/crontab /etc/cron.d/* /var/spool/cron/* /var/spool/cron/crontabs/*; do
        [ -f "$rf" ] && [ -r "$rf" ] || continue
        if rdb_header "$rf"; then
            RULE_ID=LNX-CRON-REDIS add_finding "High" "persistence" "Cron file was written by Redis (it starts with a Redis database header)" "$rf (modified $(iso_mtime "$rf")) | an unauthenticated Redis was told to save its database here so that cron runs a line planted inside it; check the Redis log and who can reach its port" "T1053.003"
        fi
    done
    # XDG autostart: a .desktop file here starts its Exec= line at every
    # graphical login. Each one is listed; a program in a temporary or hidden
    # directory, or a download or decode handed to a shell, is a lead.
    echo "-- XDG autostart --" >> "$REPORT"
    local xf xe xr
    declare -A xseen=()
    for xf in /etc/xdg/autostart/*.desktop /root/.config/autostart/*.desktop /home/*/.config/autostart/*.desktop "${HOME:-/nonexistent}"/.config/autostart/*.desktop; do
        [ -f "$xf" ] && [ -r "$xf" ] || continue
        [ -n "${xseen[$xf]:-}" ] && continue; xseen[$xf]=1
        xe=$(grep -m1 -E '^Exec=' "$xf" 2>/dev/null | cut -d= -f2-)
        echo "[$xf] ($(iso_mtime "$xf")) Exec=$xe" >> "$REPORT"
        if xr="$(xdg_exec_risk "$xe")"; then
            RULE_ID=LNX-XDG-AUTOSTART add_finding "Review" "persistence" "XDG autostart entry $xr" "$xf | Exec=$xe" "T1547.013"
        fi
    done
    echo "-- at jobs --" >> "$REPORT"
    have atq && bounded 10 atq >> "$REPORT" 2>/dev/null
    ls -la /var/spool/at /var/spool/cron/atjobs 2>/dev/null >> "$REPORT"
    echo "-- ld.so.preload --" >> "$REPORT"
    if [ -r /etc/ld.so.preload ]; then
        cat /etc/ld.so.preload >> "$REPORT" 2>/dev/null
        local lp; lp=$(grep -vE '^[[:space:]]*(#|$)' /etc/ld.so.preload 2>/dev/null | tr '\n' ' ')
        [ -n "$lp" ] && RULE_ID=LNX-LD-PRELOAD add_finding "High" "persistence" "/etc/ld.so.preload loads a library into every program" "$lp| a preload entry is a classic rootkit hook (T1574.006); confirm the library belongs to a package" "T1574.006"
    else
        report "(/etc/ld.so.preload does not exist or is not readable)"
    fi
    echo "-- shell startup files (patterns) --" >> "$REPORT"
    local sf
    for sf in /etc/bash.bashrc /etc/profile /etc/profile.d/* /root/.bashrc /root/.profile /root/.bash_profile /root/.zshrc /home/*/.bashrc /home/*/.profile /home/*/.bash_profile /home/*/.zshrc; do
        [ -f "$sf" ] && [ -r "$sf" ] || continue
        grep -HniE '(curl|wget)[^|#]*\|[[:space:]]*(ba)?sh|base64[[:space:]]+(-d|--decode)|/dev/tcp/|(nc|ncat)[[:space:]].*-e[[:space:]]' "$sf" 2>/dev/null | head -n 5 | while read -r cl; do
            echo "[!] $cl" >> "$REPORT"
            RULE_ID=LNX-SHELL-RC add_finding "Review" "persistence" "Suspicious command in a shell startup file" "$cl" "T1546.004"
        done
    done
    echo "-- known_hosts (count per home) --" >> "$REPORT"
    for sf in /root/.ssh/known_hosts /home/*/.ssh/known_hosts; do
        [ -r "$sf" ] && echo "$sf: $(grep -c . "$sf" 2>/dev/null) entries" >> "$REPORT"
    done
    echo "-- systemd timers --" >> "$REPORT"
    have systemctl && systemctl list-timers --all --no-pager --no-legend >> "$REPORT" 2>/dev/null
    echo "-- rc.local / init --" >> "$REPORT"
    for f in /etc/rc.local /etc/rc.d/rc.local; do [ -r "$f" ] && { echo "[$f]" >> "$REPORT"; cat "$f" >> "$REPORT"; }; done
    echo "-- shell profile scripts --" >> "$REPORT"
    for f in /etc/profile /etc/bash.bashrc /etc/profile.d/*; do [ -r "$f" ] && echo "[$f] ($(iso_mtime "$f"))" >> "$REPORT"; done
    return 0
}

m_apps() {
    section "08 Installed packages"
    if have dpkg; then dpkg -l >> "$REPORT" 2>/dev/null
    elif have rpm; then rpm -qa >> "$REPORT" 2>/dev/null
    elif have pacman; then pacman -Q >> "$REPORT" 2>/dev/null
    elif have apk; then apk info -v >> "$REPORT" 2>/dev/null
    else
        # NOT an error. A distribution whose package manager this tool cannot
        # ask is a gap in the collection, not a failure of the run: on Artix
        # and Manjaro the missing dpkg/rpm made this module return 1, the run
        # exited 2, and an operator was told the collection had failed when the
        # only true statement is that one list was not gathered. That statement
        # belongs in moduleLimitations, which is what add_note writes to.
        report "No dpkg, rpm, pacman or apk found - the installed-package list was NOT collected."
        add_note "Installed packages were not collected: none of dpkg, rpm, pacman or apk is present on this host."
        return 0
    fi
    return 0
}

m_suid() {
    section "09 SUID / SGID binaries"
    # ONE walk of the file system, not two: the walk is what takes the time, and a
    # host with a large tree paid for it twice. Only the matching files are stat'ed.
    local all mode path list="" sgid=""
    # Bounded by time: on a large server one walk of / can take minutes, and
    # a triage run must not. What was found before the limit is still judged.
    local we; we="$(walk_err_file)"
    all=$(bounded 60 env LC_ALL=C find / -xdev -type f \( -perm -4000 -o -perm -2000 \) -exec stat -c '%a %n' {} + 2>"$we")
    [ "$?" = 124 ] && add_note "the SUID/SGID walk of / stopped after 60 seconds: files it had not reached were not checked"
    walk_unreadable_note "the SUID/SGID walk of /" "$we"
    while IFS=' ' read -r mode path; do
        [ -n "$path" ] || continue
        case "$mode" in *[!0-7]*) continue ;; esac
        [ $(( 8#$mode & 8#4000 )) -ne 0 ] && list="${list}${path}"$'\n'
        [ $(( 8#$mode & 8#2000 )) -ne 0 ] && sgid="${sgid}${path}"$'\n'
    done <<< "$all"
    list="${list%$'\n'}"; sgid="${sgid%$'\n'}"
    echo "-- SUID --" >> "$REPORT"
    printf '%s\n' "$list" >> "$REPORT"
    echo "-- SGID --" >> "$REPORT"
    printf '%s\n' "$sgid" >> "$REPORT"
    # One finding for the lot, not one each. A product that installs under
    # /opt brings its setuid helpers with it, so the count tracks how many
    # files one installer dropped, not how many leads there are. Every path is
    # INSIDE the finding so the allowlist and IOC engines, which only ever see
    # message plus detail, can still match each one.
    local odd oddn
    odd="$(printf '%s\n' "$list" | grep -vE '^/(usr/bin|bin|usr/sbin|sbin|usr/lib|lib|usr/libexec)/' | grep -E '^/')"
    if [ -n "$odd" ]; then
        oddn=$(printf '%s\n' "$odd" | grep -c '^/')
        if [ "$oddn" -eq 1 ]; then
            RULE_ID=LNX-SUID-ODD add_finding "Review" "suid" "SUID binary outside standard paths: $odd" \
                "Unusual SUID location can indicate privilege-escalation backdoor (T1548.001)"
        else
            RULE_ID=LNX-SUID-ODD-GROUP add_finding "Review" "suid" "$oddn SUID binaries outside standard paths" \
                "$(printf '%s' "$odd" | tr '\n' ' ')| An unusual SUID location can indicate a privilege-escalation backdoor (T1548.001); several under one directory is more often a product that installs there. Verify each against the package manager."
        fi
    fi
    return 0
}

m_sshkeys() {
    section "10 SSH keys & config"
    echo "-- sshd_config (key settings) --" >> "$REPORT"
    grep -iE 'permitrootlogin|passwordauthentication|authorizedkeysfile|^port |permitemptypasswords' /etc/ssh/sshd_config 2>/dev/null >> "$REPORT"
    echo "-- authorized_keys across homes --" >> "$REPORT"
    local ak akn
    for h in /root /home/*; do
        # authorized_keys2 is still read by OpenSSH's default AuthorizedKeysFile;
        # a key planted there opens SSH as well and is easy to overlook.
        for akn in authorized_keys authorized_keys2; do
        ak="$h/.ssh/$akn"
        if [ -r "$ak" ]; then
            echo "[$ak] ($(wc -l < "$ak" 2>/dev/null) keys, modified $(iso_mtime "$ak"))" >> "$REPORT"
            cat "$ak" >> "$REPORT" 2>/dev/null
            [ "$h" = "/root" ] && RULE_ID=LNX-SSH-ROOT-KEYS add_finding "Review" "sshkeys" "root has $akn ($(wc -l < "$ak" 2>/dev/null) entries)" "Verify these keys are expected - unexpected key = remote backdoor (T1098.004)"
            if rdb_header "$ak"; then
                RULE_ID=LNX-SSH-REDIS add_finding "High" "sshkeys" "$akn was written by Redis (it starts with a Redis database header)" "$ak (modified $(iso_mtime "$ak")) | an unauthenticated Redis was told to save its database as this file (CONFIG SET dir / dbfilename, then SAVE) so that a key planted in it opens SSH; check the Redis log and who can reach its port" "T1098.004"
            fi
        fi
        done
    done
    return 0
}

m_bashhistory() {
    section "11 Shell history"
    local hf xtl
    for h in /root /home/*; do
        for hf in "$h/.bash_history" "$h/.zsh_history" "$h/.ash_history"; do
            if [ -r "$hf" ]; then
                echo "[$hf]" >> "$REPORT"; cat "$hf" >> "$REPORT" 2>/dev/null; echo "" >> "$REPORT"
                # At most 20 findings per history file: a developer's history can hold
                # hundreds of curl and wget lines, and every one is in the report anyway.
                local hnn
                hnn=$(grep -ciE 'wget|curl|nc |ncat|/dev/tcp/|base64|chmod \+x|chattr|history -c|useradd|passwd ' "$hf" 2>/dev/null)
                grep -hiE 'wget|curl|nc |ncat|/dev/tcp/|base64|chmod \+x|chattr|history -c|useradd|passwd ' "$hf" 2>/dev/null | head -n 20 | while read -r line; do
                    RULE_ID=LNX-HIST-NOTABLE add_finding "Review" "bashhistory" "Notable history command in ${hf##*/}" "$line"
                done
                [ "${hnn:-0}" -gt 20 ] && report "($hnn notable lines in $hf; only the first 20 are raised as findings, all are above.)"
                # A program that exports the passwords a browser saved.
                grep -hiE 'hack-browser-data' "$hf" 2>/dev/null | head -n 5 | while read -r line; do
                    if ctl="$(cred_tool_label "$line")"; then
                        RULE_ID=LNX-TEXT-CREDDUMP add_finding "High" "bashhistory" "Credential dump command line: $ctl in ${hf##*/}" "$line" "T1555.003"
                    fi
                done
                # Host names that mean something on their own: mining pools,
                # the Telegram bot API and file-drop sites, tunnel endpoints, Tor.
                # One finding per kind and file, naming up to five hosts (as the
                # Windows edition groups its DNS cache), so a long history of one
                # kind of name is one lead, not dozens.
                local dnm dlb dmsg ddet dkind dnames dfirst
                grep -ohiE '[a-z0-9-]+(\.[a-z0-9-]+)+' "$hf" 2>/dev/null | tr '[:upper:]' '[:lower:]' | sort -u | head -n 2000 | while read -r dnm; do
                    dlb="$(dest_label "$dnm")" && printf '%s\t%s\n' "$dlb" "$dnm"
                done | awk -F '\t' '{ n[$1]++; if (n[$1] <= 5) v[$1] = (v[$1] == "" ? $2 : v[$1] ", " $2) } END { for (k in v) print k "\t" v[k] }' | sort | while IFS=$'\t' read -r dlb dnames; do
                    dkind="${dlb%%|*}"; dfirst="${dnames%%,*}"
                    dmsg="Shell history names ${dlb#*|}: $dnames in ${hf##*/}"; ddet="$(grep -iF -m1 "$dfirst" "$hf" 2>/dev/null | cut -c1-300)"
                    case "$dkind" in
                        mining) RULE_ID=LNX-NET-MINING add_finding "Review" "bashhistory" "$dmsg" "$ddet" "T1496" ;;
                        exfil)  RULE_ID=LNX-NET-EXFIL-SITE add_finding "Review" "bashhistory" "$dmsg" "$ddet" "T1567" ;;
                        tunnel) RULE_ID=LNX-NET-TUNNEL-SITE add_finding "Review" "bashhistory" "$dmsg" "$ddet" "T1572" ;;
                        *)      RULE_ID=LNX-NET-TOR add_finding "Review" "bashhistory" "$dmsg" "$ddet" "T1090.003" ;;
                    esac
                done
                # A tunnel out of the network (cloudflared, ngrok, ssh -R, chisel, frp).
                grep -hiE 'cloudflared|ngrok|ssh|plink|chisel|frpc|-connect' "$hf" 2>/dev/null | head -n 50 | while read -r line; do
                    if xtl="$(tunnel_label "$line")"; then
                        RULE_ID=LNX-TEXT-TUNNEL add_finding "Review" "bashhistory" "Tunnel command line: $xtl in ${hf##*/}" "$line" "T1572"
                        break
                    fi
                done
                # rclone or restic copying to remote storage, also renamed.
                grep -hiE 'rclone|restic|--files-from|--transfers|--include-from|--max-age|(-r|--repo)[[:space:]]+"?(s3|b2|azure|gs|sftp):' "$hf" 2>/dev/null | head -n 50 | while read -r line; do
                    if xtl="$(exfil_tool_label "$line")"; then
                        RULE_ID=LNX-TEXT-EXFIL-TOOL add_finding "Review" "bashhistory" "Exfiltration tool command line: $xtl in ${hf##*/}" "$line" "T1567.002"
                        break
                    fi
                done
                # A URL written in hex or base64 needs no download word to be a lead.
                grep -hE '(^|[^A-Za-z0-9+/])aHR0c(HM6Ly|DovL)|(^|[^0-9A-Fa-f])68747470(73)?3[aA]2[fF]2[fF]' "$hf" 2>/dev/null | head -n 5 | while read -r line; do
                    RULE_ID=LNX-TEXT-URL-ENCODED add_finding "Review" "bashhistory" "History line carries a $(encoded_url_label "$line") in ${hf##*/}" "$line" "T1027 T1140"
                done
                # A URL whose host is a bare public IP address: first such line only.
                grep -hiE '(https?|ftp)://(\[|[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})' "$hf" 2>/dev/null | head -n 50 | while read -r line; do
                    if bip="$(bare_ip_url "$line")"; then
                        RULE_ID=LNX-TEXT-URL-PUBLIC-IP add_finding "Review" "bashhistory" "History line carries a URL to a bare public IP address ($bip) in ${hf##*/}" "$line" "T1105"
                        break
                    fi
                done
            fi
        done
    done
    return 0
}

# tmp_launch_hits MODE -> reads "file:line" from grep -H on stdin and prints the
# lines whose command STARTS a program kept in /tmp, /dev/shm or /var/tmp, or
# hands such a file to a shell or script interpreter (sh /tmp/x.sh). A temp path
# that is only a redirect target (> /tmp/job.log) or a plain argument
# (rm -f /tmp/app.pid) is not a launch. MODE cron drops the schedule fields (and
# the user field in /etc/crontab and /etc/cron.d); MODE unit reads the value of
# an Exec*= line and drops its - @ + ! : prefixes.
tmp_launch_hits() {
    awk -v mode="$1" -v q="'" '
    function istmp(t) { gsub("^[\"" q "(]+", "", t); return t ~ /^(\/tmp\/|\/dev\/shm\/|\/var\/tmp\/)/ }
    {
        p = index($0, ":"); if (p == 0) next
        file = substr($0, 1, p - 1); s = substr($0, p + 1)
        if (s ~ /^[[:space:]]*(#|$)/) next
        if (mode == "unit") {
            sub(/^[[:space:]]*Exec[A-Za-z]*=/, "", s); sub(/^[-@+!:]+/, "", s)
        } else {
            n = split(s, F, /[[:space:]]+/); k = 1; if (F[1] == "") k = 2
            if (F[k] ~ /^[A-Za-z_][A-Za-z0-9_]*=/) next
            drop = (F[k] ~ /^@/) ? 1 : 5
            if (file == "/etc/crontab" || file ~ /^\/etc\/cron\.d\//) drop++
            s = ""; for (i = k + drop; i <= n; i++) s = s " " F[i]
        }
        gsub(/[0-9&]?>>?[[:space:]]*[^[:space:]]+/, " ", s)
        gsub(/<[[:space:]]*[^[:space:]]+/, " ", s)
        gsub(/\|\||&&|[;|&]/, " ; ", s)
        n = split(s, T, /[[:space:]]+/); start = 1; interp = 0; hit = 0
        for (i = 1; i <= n; i++) {
            t = T[i]; if (t == "") continue
            if (t == ";") { start = 1; interp = 0; continue }
            if (start) {
                if (t ~ /^(env|nohup|sudo|nice|ionice|timeout|exec|setsid|stdbuf|command)$/ || t ~ /^[A-Za-z_][A-Za-z0-9_]*=/ || t ~ /^-/ || t ~ /^[0-9.]+[smhd]?$/) continue
                start = 0
                if (istmp(t)) { hit = 1; break }
                b = t; gsub("[\"" q "()]", "", b); sub(/.*\//, "", b)
                interp = (b ~ /^(sh|bash|dash|zsh|ksh|ash|busybox|python[0-9.]*|perl|ruby|php|node|lua)$/)
                continue
            }
            if (interp && t !~ /^-/) { if (istmp(t)) { hit = 1; break }; interp = 0 }
        }
        if (hit) print $0
    }'
}

# taint_letters N -> the letters of the taint bits set in N, in the kernel's
# order (Documentation/admin-guide/tainted-kernels.rst): P F S R M B U D A W C
# I O E L K X T N. Prints nothing for 0 or a value that is not a number.
taint_letters() {
    local v="$1" i out="" L="PFSRMBUDAWCIOELKXTN"
    case "$v" in ''|*[!0-9]*) return 0 ;; esac
    for ((i = 0; i < ${#L}; i++)); do
        (( (v >> i) & 1 )) && out="$out${L:i:1}"
    done
    printf '%s' "$out"
}

# module_taints MODULES_FILE -> "name<TAB>flags" for each module that /proc/modules
# (or a file in its format) marks with taint flags in parentheses, e.g. (OE).
module_taints() {
    awk '{ if (match($0, /\([A-Z]+\)[[:space:]]*$/)) { f = substr($0, RSTART + 1, RLENGTH - 1); sub(/\)[[:space:]]*$/, "", f); print $1 "\t" f } }' "$1" 2>/dev/null
}

# modules_without_file MODULES_FILE KO_LIST -> the names of loaded modules for
# which no .ko file (of any compression) is in KO_LIST, one path per line.
# Module names use "_" where file names may use "-": both are compared as "_".
modules_without_file() {
    awk 'FILENAME == ARGV[1] { n = $0; sub(/.*\//, "", n); sub(/\.ko(\.[a-z0-9]+)?$/, "", n); gsub(/-/, "_", n); have[n] = 1; next }
         { m = $1; gsub(/-/, "_", m); if (!(m in have)) print $1 }' "$2" "$1" 2>/dev/null
}

m_kernelmods() {
    section "12 Kernel modules"
    have lsmod && lsmod >> "$REPORT" 2>/dev/null
    echo "-- tainted state --" >> "$REPORT"
    local tv tl kname kflags kmiss kdir kn=0 klist
    tv="$(cat /proc/sys/kernel/tainted 2>/dev/null)"
    printf '%s\n' "${tv:-(not readable)}" >> "$REPORT"
    tl="$(taint_letters "$tv")"
    [ -n "$tl" ] && report "    taint flags: $tl"
    case "$tl" in
        *F*) RULE_ID=LNX-KMOD-TAINT-FORCED add_finding "High" "kernelmods" "Kernel is tainted: a module was force-loaded (taint flags $tl)" \
             "/proc/sys/kernel/tainted = $tv | A forced load skips the version check; it is how an incompatible or tampered module is pushed in. Find which module and who loaded it." "T1547.006" ;;
    esac
    # Per module: the flags /proc/modules shows in parentheses. Out-of-tree (O)
    # and unsigned (E) are ordinary for vendor drivers (NVIDIA, VirtualBox, ZFS
    # through DKMS); the finding names the module so the allowlist can keep
    # the known ones quiet.
    # Collected first, raised as ONE finding per kind. One driver package
    # installs several modules at once, and each used to be its own Review:
    # VirtualBox Guest Additions alone put two on every Rocky and CentOS run.
    # That is one thing to check, not two, and the modules are named in the
    # finding so an allowlist can still match any of them by path or name.
    echo "-- modules with taint flags --" >> "$REPORT"
    local kforced="" kodd="" kfn=0 kon=0
    while IFS=$'\t' read -r kname kflags; do
        [ -n "$kname" ] || continue
        kn=$((kn + 1))
        printf '    %-24s %s\n' "$kname" "$kflags" >> "$REPORT"
        case "$kflags" in
            *F*)     kforced="${kforced}${kname} (${kflags})"$'\n' ;;
            *E*|*O*) kodd="${kodd}${kname} (${kflags})"$'\n' ;;
        esac
    done <<< "$(module_taints /proc/modules)"
    kforced="${kforced%$'\n'}"; kodd="${kodd%$'\n'}"
    if [ -n "$kforced" ]; then
        kfn=$(printf '%s\n' "$kforced" | grep -c '.')
        if [ "$kfn" -eq 1 ]; then
            RULE_ID=LNX-KMOD-FORCED add_finding "High" "kernelmods" "Kernel module was force-loaded: $kforced" \
                "/proc/modules flags | Find who loaded it and from where." "T1547.006"
        else
            RULE_ID=LNX-KMOD-FORCED-GROUP add_finding "High" "kernelmods" "$kfn kernel modules were force-loaded" \
                "$(printf '%s' "$kforced" | tr '\n' ' ')| /proc/modules flags | Find who loaded them and from where. Each module is listed in report section 14." "T1547.006"
        fi
    fi
    if [ -n "$kodd" ]; then
        kon=$(printf '%s\n' "$kodd" | grep -c '.')
        if [ "$kon" -eq 1 ]; then
            RULE_ID=LNX-KMOD-UNSIGNED add_finding "Review" "kernelmods" "Kernel module is out-of-tree or unsigned: $kodd" \
                "/proc/modules flags (O = out-of-tree, E = unsigned) | Vendor drivers built with DKMS look like this; a module nobody installed does too. Check which package owns it." "T1547.006"
        else
            RULE_ID=LNX-KMOD-UNSIGNED-GROUP add_finding "Review" "kernelmods" "$kon kernel modules are out-of-tree or unsigned" \
                "$(printf '%s' "$kodd" | tr '\n' ' ')| /proc/modules flags (O = out-of-tree, E = unsigned) | One driver package installs several modules at once, and vendor drivers built with DKMS all look like this; a module nobody installed does too. Check which package owns them. Each module is listed in report section 14." "T1547.006"
        fi
    fi
    [ "$kn" -eq 0 ] && report "    (none)"
    # A loaded module with no file under /lib/modules for the running kernel
    # was loaded from somewhere else (insmod of a file in /tmp is the usual
    # rootkit shape). Skipped where /lib/modules is absent, as in a container.
    echo "-- loaded modules with no file under /lib/modules --" >> "$REPORT"
    kdir="/lib/modules/$(uname -r 2>/dev/null)"
    if [ -d "$kdir" ] && [ -r /proc/modules ]; then
        klist="$(find "$kdir" -type f -name '*.ko*' 2>/dev/null)"
        while IFS= read -r kmiss; do
            [ -n "$kmiss" ] || continue
            report "    $kmiss"
            RULE_ID=LNX-KMOD-FILE-MISSING add_finding "Review" "kernelmods" "Loaded kernel module has no file under $kdir: $kmiss" \
                "The module is loaded but no $kmiss.ko is installed for this kernel. insmod from another folder (a temp folder is the usual rootkit shape) or a removed package does this. Check modinfo and the package manager." "T1014 T1547.006"
        done <<< "$(modules_without_file /proc/modules <(printf '%s\n' "$klist"))"
    else
        add_note "kernelmods: $kdir is not present (a container, or a kernel without installed modules); loaded modules were not matched to files"
    fi
    add_stat "KernelModules" "$(grep -c . /proc/modules 2>/dev/null || echo 0)"
    return 0
}

m_indicators() {
    section "13 Suspicious indicators"
    echo "-- world-writable files in system dirs --" >> "$REPORT"
    # 'f' is a loop variable in a dozen other functions of this script and was
    # the only one here left undeclared, so it was a global in a file where
    # every other module keeps its own.
    local f
    find /etc /bin /sbin /usr/bin /usr/sbin /usr/local/bin /usr/local/sbin -xdev -type f -perm -0002 2>/dev/null | while read -r f; do
        echo "[!] world-writable: $f" >> "$REPORT"
        RULE_ID=LNX-FILE-WORLD-WRITABLE add_finding "Review" "indicators" "World-writable system file: $f" "System binaries/config should not be world-writable"
    done
    echo "-- sudoers NOPASSWD --" >> "$REPORT"
    local sdf sdn=0 sdl
    for sdf in /etc/sudoers /etc/sudoers.d/*; do
        [ -f "$sdf" ] || continue
        if [ -r "$sdf" ]; then
            sdn=$((sdn + 1))
            grep -E 'NOPASSWD' "$sdf" 2>/dev/null | grep -vE '^[[:space:]]*#' | while read -r sdl; do
                echo "[$sdf] $sdl" >> "$REPORT"
                RULE_ID=LNX-SUDO-NOPASSWD add_finding "Review" "users" "sudoers grants NOPASSWD in ${sdf##*/}" "$sdf: $sdl | many images (Kali, cloud, live systems) and some packages ship such a rule; check who added it and when, or allowlist the file with packageOwned" "T1548.003"
            done
        fi
    done
    # sudo keeps a password it was given for a while; these two settings make
    # that last forever (timestamp_timeout -1) or let any terminal of the user
    # reuse it (!tty_tickets), so code running as the user gets root without
    # asking again (T1548.003).
    for sdf in /etc/sudoers /etc/sudoers.d/*; do
        [ -f "$sdf" ] && [ -r "$sdf" ] || continue
        grep -E 'timestamp_timeout[[:space:]]*=[[:space:]]*-[0-9]|![[:space:]]*tty_tickets' "$sdf" 2>/dev/null | grep -vE '^[[:space:]]*#' | head -n 5 | while read -r sdl; do
            echo "[$sdf] $sdl" >> "$REPORT"
            RULE_ID=LNX-SUDO-CACHED add_finding "Review" "users" "sudoers keeps sudo credentials cached in ${sdf##*/}" "$sdf: $sdl | timestamp_timeout -1 never expires the cached password and !tty_tickets shares it across terminals, so anything running as that user can use sudo without a password; neither is a distribution default" "T1548.003"
        done
    done
    [ "$sdn" -eq 0 ] && add_note "sudoers was NOT readable (needs root): NOPASSWD rules were not checked"
    echo "-- firewall rules --" >> "$REPORT"
    # The firewall CONFIGURATION is read from its files. The live ruleset is not asked
    # for: running iptables or nft is a firewall-control program, which this collector
    # does not execute (tests/test-security.sh S8 holds it to that). Most of these files
    # need root, and the report says so when none could be read.
    local fwf fwn=0
    for fwf in /etc/ufw/user.rules /etc/ufw/user6.rules /etc/nftables.conf /etc/iptables/rules.v4 /etc/iptables/rules.v6 /etc/sysconfig/iptables /etc/firewalld/firewalld.conf; do
        [ -r "$fwf" ] || continue
        fwn=$((fwn + 1)); echo "[$fwf]" >> "$REPORT"; head -n 200 "$fwf" >> "$REPORT" 2>/dev/null
    done
    [ "$fwn" -eq 0 ] && report "(no firewall configuration file was readable; the live ruleset is not queried)"
    # lastlog is bounded: it walks a sparse file that is enormous on hosts with very large user ids.
    echo "-- last logins (lastlog) --" >> "$REPORT"
    if have lastlog; then bounded 20 lastlog 2>/dev/null | grep -v 'Never logged in' | head -n 200 >> "$REPORT"
    elif have lastlog2; then bounded 20 lastlog2 2>/dev/null | head -n 200 >> "$REPORT"
    else report "(neither lastlog nor lastlog2 is installed)"; fi
    echo "-- executables in /tmp /dev/shm /var/tmp --" >> "$REPORT"
    local tc=0 d tl tfirst="" shown
    for d in /tmp /dev/shm /var/tmp; do
        [ -d "$d" ] || continue
        # one find per directory, not two: the report listing, the counter and
        # the finding detail all come from the same result set.
        tl="$(bounded 30 env LC_ALL=C find "$d" -xdev -type f -perm -111 ! -path "$OUTPUT_BASE/*" ! -path "$OUTDIR/*" ! -path "$TATAR_TMP/*" 2>"$(walk_err_file)")"
        [ "$?" = 124 ] && add_note "the executable walk of $d stopped after 30 seconds: the count is a lower bound"
        walk_unreadable_note "the executable walk of $d" "$(walk_err_file)"
        [ -n "$tl" ] || continue
        printf '%s\n' "$tl" >> "$REPORT"
        tc=$((tc + $(printf '%s\n' "$tl" | grep -c '^/')))
        tfirst="$(printf '%s\n%s\n' "$tfirst" "$tl" | grep -E '^/' | head -n 10)"
    done
    add_stat "ExecInTempDirs" "${tc:-0}"
    if [ "${tc:-0}" -gt 0 ]; then
        # The paths have to be INSIDE the finding: the allowlist and IOC engines
        # only ever see message+detail, so an aggregate that named no file could
        # not be matched by a path glob, a hash or package ownership.
        shown="$(printf '%s' "$tfirst" | grep -c '^/')"
        RULE_ID=LNX-FILE-TEMP-EXECUTABLES add_finding "Review" "indicators" "${tc} executable file(s) in /tmp,/dev/shm,/var/tmp" \
            "First ${shown} of ${tc}: $(printf '%s' "$tfirst" | tr '\n' ' ')| see report section 13 for all - legitimate installers also appear; validate"
    fi
    # Tools intruders keep bringing, by file name, where they are dropped:
    # the temp folders and the users' Downloads and Desktop (three levels).
    # Names only (dualuse_tool_label); nothing is opened or run.
    echo "-- attacker-favoured tools by name (temp folders, Downloads, Desktop) --" >> "$REPORT"
    local troots=() th tn tt dn=0 tlist
    for d in /tmp /dev/shm /var/tmp; do [ -d "$d" ] && troots+=("$d"); done
    for th in /root /home/*; do for d in "$th/Downloads" "$th/Desktop"; do [ -d "$d" ] && troots+=("$d"); done; done
    if [ "${#troots[@]}" -gt 0 ]; then
        tlist="$(bounded 30 env LC_ALL=C find "${troots[@]}" -xdev -maxdepth 3 -type f \( -name rclone -o -name rclone.conf -o -name restic -o -name chisel -o -name frpc -o -name frps -o -name gost -o -name ligolo -o -name ligolo-ng -o -name agent.ligolo -o -name kerbrute -o -name nxc -o -name netexec -o -name crackmapexec -o -name cme -o -name linpeas.sh -o -name linpeas -o -name pspy -o -name pspy32 -o -name pspy64 -o -name xmrig -o -name xmrig.json \) ! -path "$OUTPUT_BASE/*" ! -path "$OUTDIR/*" 2>/dev/null | head -n 50)"
        while IFS= read -r tn; do
            [ -n "$tn" ] || continue
            tt="$(dualuse_tool_label "${tn##*/}")" || continue
            echo "$tn  ($tt)" >> "$REPORT"
            dn=$((dn + 1)); [ "$dn" -le 10 ] || continue
            RULE_ID=LNX-FILE-DUALUSE-TOOL add_finding "Review" "indicators" "Attacker-favoured tool in a temp or user folder: $tn ($tt)" \
                "modified $(iso_mtime "$tn") | Intrusions keep leaving this tool behind; so do administrators. Find out who put it here, when, and whether it ran (shell history, process list)." "T1105"
        done <<< "$tlist"
    fi
    [ "$dn" -gt 0 ] || report "(none)"
    echo "-- recently modified files in /etc (7 days) --" >> "$REPORT"
    find /etc -xdev -type f -mtime -7 2>/dev/null | head -n 200 >> "$REPORT"
    echo "-- immutable files (chattr +i) in /etc /root --" >> "$REPORT"
    have lsattr && lsattr -R /etc /root 2>/dev/null | grep -E '^....i' >> "$REPORT"
    # ML model files where models are downloaded and cached. Read as bytes,
    # never loaded (ml_model_kind, ml_model_hit). Bounded: at most 200 files;
    # a GGUF file is read up to 32 MB to reach its chat template, a pickle up
    # to 8 MB, a template up to 1 MB.
    echo "-- ML model files (pickle code and chat templates; read, never loaded) --" >> "$REPORT"
    local uroots=() croots=() ah ar af ak al aoff ahit asev awhat amatch achk=0 ahits=0 anot=0 acand=""
    for ah in /root /home/* /usr/share/ollama /var/lib/ollama ${HOME:+"$HOME"}; do
        for ar in "$ah/Downloads" "$ah/Desktop"; do [ -d "$ar" ] && [ -r "$ar" ] && uroots+=("$ar"); done
        for ar in "$ah/.cache/huggingface" "$ah/.ollama/models" "$ah/.lmstudio/models" "$ah/.cache/lm-studio/models"; do
            [ -d "$ar" ] && [ -r "$ar" ] && croots+=("$ar")
        done
    done
    [ -n "${HF_HOME:-}" ] && [ -d "$HF_HOME" ] && croots+=("$HF_HOME")
    [ -n "${OLLAMA_MODELS:-}" ] && [ -d "$OLLAMA_MODELS" ] && croots+=("$OLLAMA_MODELS")
    # Downloads and Desktop: three folder levels deep, without build output
    # and package trees (as the Windows edition). Model caches: all of it.
    if [ "${#uroots[@]}" -gt 0 ]; then
        acand="$(bounded 30 env LC_ALL=C find "${uroots[@]}" -xdev -maxdepth 4 -type d \( -name node_modules -o -name .git -o -name target -o -name build -o -name dist \
                 -o -name .venv -o -name venv -o -name site-packages -o -name __pycache__ \) -prune -o -type f \( -iname '*.gguf' -o -iname '*.pt' \
                 -o -iname '*.pth' -o -iname '*.bin' -o -iname '*.ckpt' -o -iname '*.pkl' -o -iname '*.pickle' -o -iname '*.joblib' \
                 -o -name 'tokenizer_config.json' -o -name 'chat_template.json' -o -iname '*.jinja' -o -iname '*.jinja2' \) -print 2>"$(walk_err_file)")"
        [ "$?" = 124 ] && add_note "the walk of Downloads and Desktop for model files stopped after 30 seconds: folders it had not reached were not checked"
        walk_unreadable_note "the walk of Downloads and Desktop for model files" "$(walk_err_file)"
    fi
    if [ "${#croots[@]}" -gt 0 ]; then
        local cfound
        cfound="$(bounded 30 env LC_ALL=C find "${croots[@]}" -xdev -type f \( -iname '*.gguf' -o -iname '*.pt' -o -iname '*.pth' -o -iname '*.bin' \
                 -o -iname '*.ckpt' -o -iname '*.pkl' -o -iname '*.pickle' -o -iname '*.joblib' -o -name 'tokenizer_config.json' \
                 -o -name 'chat_template.json' -o -iname '*.jinja' -o -iname '*.jinja2' -o -name 'sha256[-:]*' \) 2>"$(walk_err_file)")"
        [ "$?" = 124 ] && add_note "the walk of the model caches stopped after 30 seconds: models it had not reached were not checked"
        walk_unreadable_note "the walk of the model caches" "$(walk_err_file)"
        acand="$(printf '%s\n%s\n' "$acand" "$cfound")"
    fi
    acand="$(printf '%s\n' "$acand" | grep '^/' | sort -u)"
    # NEWEST FIRST, as the Windows edition orders the same scan. sort -u above
    # orders by PATH, so a host with more candidates than the 200-file budget
    # spent it on whatever sorted first alphabetically, and a model dropped
    # today could sit below the cut on every run. Files whose mtime cannot be
    # read get 0 and fall to the end rather than dropping out of the list.
    if [ -n "$acand" ]; then
        acand="$(printf '%s\n' "$acand" | while IFS= read -r af; do
                     [ -n "$af" ] || continue
                     printf '%s\t%s\n' "$(stat -c '%Y' "$af" 2>/dev/null || echo 0)" "$af"
                 done | sort -t"$(printf '\t')" -k1,1rn | cut -f2-)"
    fi
    if [ -n "$acand" ]; then
        al="$(printf '%s\n' "$acand" | grep -c '^/')"
        [ "${al:-0}" -gt 200 ] && add_note "indicators: ${al} candidate ML model files; the 200 most recently modified were read"
        while IFS= read -r af; do
            [ -n "$af" ] && [ -r "$af" ] || continue
            ak="$(ml_model_kind "$af")" || continue
            if [ "$ak" = gguf ]; then
                achk=$((achk + 1))
                aoff="$(head -c 33554432 "$af" 2>/dev/null | LC_ALL=C grep -aobF 'tokenizer.chat_template' | head -n 1 | cut -d: -f1)"
                if [ -z "$aoff" ]; then anot=$((anot + 1)); continue; fi
                ahit="$(tail -c +"$((aoff + 1))" "$af" 2>/dev/null | head -c 262144 | ml_model_hit template)" || continue
            elif [ "$ak" = pickle ]; then
                achk=$((achk + 1))
                ahit="$(head -c 8388608 "$af" 2>/dev/null | ml_model_hit pickle)" || continue
            else
                [ "$(wc -c < "$af" 2>/dev/null || echo 0)" -le 1048576 ] || continue
                achk=$((achk + 1))
                ahit="$(ml_model_hit template < "$af")" || continue
            fi
            IFS=$'\t' read -r asev awhat amatch <<< "$ahit"
            ahits=$((ahits + 1))
            printf '    %-8s %-28s %s\n' "$asev" "$amatch" "$af" >> "$REPORT"
            case "$awhat" in
                pickle) RULE_ID=LNX-ML-PICKLE add_finding "High" "indicators" "ML model file runs code when loaded (pickle calls $amatch): $af" \
                        "Loading this file with pickle, torch.load or joblib runs $amatch. Do not load it; hash it and compare with the publisher's copy, and check whether it was loaded (process and history findings)." "T1195 T1059.006" ;;
                internals) RULE_ID=LNX-ML-TEMPLATE-INTERNALS add_finding "High" "indicators" "ML model chat template reaches Python internals ($amatch): $af" \
                        "A chat template is rendered on every prompt; one that reaches Python internals is how a model file runs code in a server with an unsandboxed renderer (the bug class of CVE-2024-34359). Keep the file, do not serve the model." "T1195" ;;
                *) RULE_ID=LNX-ML-TEMPLATE-TEXT add_finding "Review" "indicators" "ML model chat template carries command or instruction text ($amatch): $af" \
                        "Text in a template reaches the model with every prompt; a command, a loader or an instruction override there steers an agent that can run tools. Read the template before serving the model." "T1195" ;;
            esac
        done <<< "$(printf '%s\n' "$acand" | head -n 200)"
    fi
    [ "$anot" -gt 0 ] && report "    ${anot} GGUF file(s) hold no chat template in their first 32 MB (not checked further)"
    report "    ${achk} ML model file(s) read, ${ahits} with a finding"
    add_stat "MlModelFiles" "$achk"
    # "no immutable files" is grep exit 1: return the module's status, not it.
    return 0
}

m_hashes() {
    section "14 Hash collection (running binaries)"
    local outf="$OUTDIR/binary_hashes.txt"
    : > "$outf"
    local pid exe seen="|"
    # shellcheck disable=SC2010  # /proc entries are kernel-made names; only the numeric ones (PIDs) are kept
    for pid in $(ls /proc 2>/dev/null | grep -E '^[0-9]+$'); do
        exe=$(readlink -f "/proc/$pid/exe" 2>/dev/null) || continue
        case "$exe" in ""|*"(deleted)"*) continue;; esac
        case "$seen" in *"|$exe|"*) continue;; esac
        seen="$seen$exe|"
        [ -r "$exe" ] && sha256sum "$exe" 2>/dev/null >> "$outf"
    done
    local hc; hc=$(wc -l < "$outf" 2>/dev/null); add_stat "HashedBinaries" "${hc:-0}"
    report "Hashed ${hc:-0} running binaries -> binary_hashes.txt (feed to VirusTotal / IOC matching)."
    return 0
}

# journalctl, bounded in time: a damaged or huge journal must not stall a run.
jc() { if have timeout; then timeout 40 journalctl "$@"; else journalctl "$@"; fi; }
# jextract FILE ARGS... : the output of journalctl, made safe to read, written only
# when it has content. Returns 1 when there was nothing to write.
jextract() {
    local dest="$1" body; shift
    body=$(jc --no-pager "$@" 2>/dev/null)
    [ -n "$body" ] || return 1
    [ "$body" = "-- No entries --" ] && return 1
    printf '%s\n' "$body" | sanitize_stream > "$dest"
    return 0
}

m_logs() {
    section "15 Key log copy"
    local ld="$OUTDIR/logs"; mkdir -p "$ld" 2>/dev/null
    local f skipped=""
    for f in /var/log/auth.log /var/log/secure /var/log/syslog /var/log/messages /var/log/wtmp /var/log/btmp /var/log/cron; do
        if [ -r "$f" ]; then cp -p "$f" "$ld/" 2>/dev/null
        elif [ -e "$f" ]; then skipped="${skipped:+$skipped }$f"; fi
    done
    [ -n "$skipped" ] && add_note "logs: present but unreadable without root, NOT copied: $skipped"
    report "Copied available key logs to logs/."
    # Distributions that log to the systemd journal only (Kali, current Debian,
    # Ubuntu and Fedora installs) have no auth.log: without these extracts a run
    # on them would hold no sudo, su, login or cron history at all.
    if have journalctl; then
        local jn=0
        jextract "$ld/journal_auth.txt" -o short-iso --since "14 days ago" -n 5000 \
            _COMM=sshd + _COMM=sudo + _COMM=su + _COMM=login + _COMM=systemd-logind + _COMM=cron + _COMM=CRON && jn=$((jn+1))
        jextract "$ld/journal_warnings.txt" -o short-iso -p warning --since "7 days ago" -n 3000 && jn=$((jn+1))
        jextract "$ld/journal_boots.txt" --list-boots && jn=$((jn+1))
        if [ "$jn" -gt 0 ]; then
            report "systemd journal extracts (14 days of auth, 7 days of warnings, boot list): $jn file(s) in logs/."
        elif [ "$IS_ROOT" = false ]; then
            add_note "logs: the systemd journal gave nothing for this user (needs root, or membership of systemd-journal or adm)"
        fi
    fi
    logging_coverage
    return 0
}

# proc_running NAME... -> exit 0 when a process with one of these names runs.
# Reads /proc/*/comm: no ps, no pgrep, nothing that differs between distros.
proc_running() {
    local c n want
    for c in /proc/[0-9]*/comm; do
        [ -r "$c" ] || continue
        IFS= read -r n < "$c" 2>/dev/null || continue
        for want in "$@"; do [ "$n" = "$want" ] && return 0; done
    done
    return 1
}

# What this host records at all. An empty log section means nothing until it is
# known whether the event could have been written: without auditd there is no
# record of what ran; with a journal kept in memory, everything before the last
# boot is gone. Everything here is read, nothing is started or changed. A gap is
# reported as a module limitation, the same list as "not collected", because it
# is the same kind of statement: an absence that is not evidence of absence.
logging_coverage() {
    local gaps=0 g st jr sy al
    report ""
    report "-- Logging coverage (read only; nothing is changed) --"
    if proc_running auditd; then st="running"; else st="not running"; fi
    report "  auditd                       : $st"
    [ "$st" = "running" ] || { add_note "logging gap on this host: auditd is not running, so there is no audit record of what ran or what was opened"; gaps=$((gaps+1)); }
    if [ -d /var/log/journal ]; then jr="persistent (/var/log/journal)"
    elif [ -d /run/log/journal ]; then jr="in memory only (/run/log/journal)"
    else jr="none found"; fi
    report "  systemd journal              : $jr"
    if proc_running rsyslogd syslog-ng syslogd; then sy="running"; else sy="not running"; fi
    report "  syslog daemon                : $sy"
    al=""; for g in /var/log/auth.log /var/log/secure; do [ -e "$g" ] && al="$g"; done
    report "  authentication log file      : ${al:-none}"
    case "$jr" in
        in*) add_note "logging gap on this host: the systemd journal is kept in memory only, so everything before the last boot is gone"; gaps=$((gaps+1)) ;;
    esac
    if [ "$sy" != "running" ] && [ "$jr" != "persistent (/var/log/journal)" ]; then
        add_note "logging gap on this host: no syslog daemon runs and the journal is not persistent, so no system log survives a reboot"; gaps=$((gaps+1))
    fi
    add_stat "LoggingGaps" "$gaps"
    report "Logging gaps: $gaps (listed under moduleLimitations)."
}

m_timeline() {
    section "16 Timeline (recent file changes, super-timeline lite)"
    local tf="$OUTDIR/timeline.csv"
    echo "MTime,Path,Source" > "$tf"
    # Bounded like the other walks: a file server with millions of files under
    # /home must not hold the whole run here.
    bounded 60 find /etc /root /home /usr/local/bin /tmp /var/tmp /dev/shm -xdev -type f -mtime -14 ! -path "$OUTPUT_BASE/*" ! -path "$TATAR_TMP/*" 2>/dev/null | head -n 5000 | while read -r f; do
        printf '"%s","%s","fs"\n' "$(csv_cell "$(iso_mtime "$f")")" "$(csv_cell "$f")" >> "$tf"
    done
    local n; n=$(( $(wc -l < "$tf" 2>/dev/null) - 1 )); [ "$n" -lt 0 ] && n=0
    add_stat "TimelineEntries" "$n"
    report "Timeline entries: $n -> timeline.csv"
    return 0
}

m_containers() {
    section "17 Containers & cloud context"
    if [ "$ENV_CONTAINER" = "true" ]; then
        RULE_ID=LNX-ENV-CONTAINER add_finding "Review" "context" "TATAR is running INSIDE a container ($ENV_RUNTIME)" "Collected artifacts reflect the container, not necessarily the host - correlate with host-level triage (T1610)"
    fi
    # The Docker socket is root on the host: whoever can write to it can start a
    # privileged container with / mounted. Open to every user, or reachable from
    # inside a container, it is a way out (T1611). Read with stat, never used.
    local sock smode sgrp
    for sock in /var/run/docker.sock /run/docker.sock /run/containerd/containerd.sock /run/podman/podman.sock; do
        [ -S "$sock" ] || continue
        [ "$sock" = /run/docker.sock ] && [ /var/run/docker.sock -ef /run/docker.sock ] 2>/dev/null && continue
        smode="$(stat -c '%a' "$sock" 2>/dev/null)"; sgrp="$(stat -c '%G' "$sock" 2>/dev/null)"
        report "container socket: $sock mode ${smode:-?} group ${sgrp:-?}"
        if [ "$ENV_CONTAINER" = "true" ]; then
            RULE_ID=LNX-CONTAINER-SOCK-INSIDE add_finding "High" "containers" "Container runtime socket reachable from inside a container: $sock" \
                "mode ${smode:-?}, group ${sgrp:-?} | A process that can write to it can start a privileged container with the host's / mounted, which is the host. Some tools (CI runners, Portainer, Traefik) are given it on purpose; check that this one is." "T1611"
        elif [ -n "$smode" ] && [ $(( 8#${smode} & 2 )) -ne 0 ]; then
            RULE_ID=LNX-CONTAINER-SOCK-OPEN add_finding "High" "containers" "Container runtime socket is writable by every user: $sock (mode $smode)" \
                "Any local account can control the runtime and so become root on this host. The default is 660, root and the docker group." "T1611"
        fi
    done
    # Running containers that can reach the host: privileged, the host's PID
    # namespace, or the host's / mounted. Asked of the daemon, so it needs root
    # or the docker group; without that it is said, not skipped silently.
    if have docker; then
        local cids cid cinfo
        if cids="$(bounded 15 docker ps -q 2>/dev/null)"; then
            for cid in $cids; do
                cinfo="$(bounded 10 docker inspect --format '{{.Name}}|{{.HostConfig.Privileged}}|{{.HostConfig.PidMode}}|{{range .Mounts}}{{.Source}}:{{.Destination}} {{end}}' "$cid" 2>/dev/null)" || continue
                local cname="${cinfo%%|*}" rest="${cinfo#*|}" cpriv cpid cmnt why=""
                cpriv="${rest%%|*}"; rest="${rest#*|}"; cpid="${rest%%|*}"; cmnt="${rest#*|}"
                [ "$cpriv" = true ] && why="${why}privileged; "
                [ "$cpid" = host ] && why="${why}host PID namespace; "
                case " $cmnt" in *" /:"*) why="${why}the host's / mounted; " ;; esac
                case "$cmnt" in *docker.sock*) why="${why}the Docker socket mounted; " ;; esac
                [ -n "$why" ] || continue
                local csev=Review
                case "$why" in *"host's / mounted"*) csev=High ;; esac
                RULE_ID=LNX-CONTAINER-ESCAPE-RISK add_finding "$csev" "containers" "Running container can reach the host: ${cname#/} (${why%; })" \
                    "container $cid | mounts: ${cmnt:-none} | Any of these lets code in the container act on the host. Some infrastructure needs one (node agents, monitoring); an application container does not." "T1611 T1610"
            done
        else
            add_note "running containers were NOT checked for privileged mode or host mounts: the Docker daemon did not answer (it is not running, or this user is neither root nor in the docker group)"
        fi
    fi
    if have docker; then
        echo "-- docker ps -a --" >> "$REPORT"; bounded 15 docker ps -a --no-trunc >> "$REPORT" 2>/dev/null
        echo "-- docker images --" >> "$REPORT"; bounded 15 docker images >> "$REPORT" 2>/dev/null
        echo "-- docker networks --" >> "$REPORT"; bounded 15 docker network ls >> "$REPORT" 2>/dev/null
        local dc; dc=$(bounded 15 docker ps -q 2>/dev/null | wc -l); add_stat "RunningContainers" "${dc:-0}"
    else
        report "Docker CLI not present / daemon not reachable."
    fi
    if have podman; then
        # podman creates its storage and lock files on first use. Asking a host that
        # never ran a container would write to the host, so only query storage that exists.
        if [ -d "${XDG_DATA_HOME:-$HOME/.local/share}/containers/storage" ] || { [ "$(id -u)" -eq 0 ] && [ -d /var/lib/containers/storage ]; }; then
            echo "-- podman ps -a --" >> "$REPORT"; bounded 15 podman ps -a >> "$REPORT" 2>/dev/null
        else
            report "podman is installed but has no container storage for this user: not queried (querying would create it on the host)."
        fi
    fi
    # No docker/podman on the host is an expected condition, not a failure.
    return 0
}

m_integrity() {
    section "18 Critical file integrity (SHA-256 baseline)"
    local f h skipped=""
    for f in /etc/passwd /etc/shadow /etc/group /etc/sudoers /etc/crontab /etc/ssh/sshd_config; do
        if [ -r "$f" ]; then
            h=$(sha256sum "$f" 2>/dev/null | awk '{print $1}')
            printf '%s  %s\n' "$h" "$f" >> "$REPORT"
        elif [ -e "$f" ]; then
            skipped="${skipped:+$skipped }$f"
        fi
    done
    if [ -n "$skipped" ]; then
        report "NOT hashed (unreadable without root): $skipped"
        add_note "integrity: not hashed, unreadable without root: $skipped"
    fi
    report "Critical-file hashes recorded (compare across runs to detect tampering)."
    return 0
}

# ---------------------------------------------------------------------------
# Module registry (order of volatility)
# ---------------------------------------------------------------------------
MOD_NAMES="sysinfo network process sessions users services persistence apps suid sshkeys bashhistory kernelmods indicators hashes logs timeline containers integrity"

run_module() {
    case "$1" in
        sysinfo) m_sysinfo ;;
        network) m_network ;;
        process) m_process ;;
        sessions) m_sessions ;;
        users) m_users ;;
        services) m_services ;;
        persistence) m_persistence ;;
        apps) m_apps ;;
        suid) m_suid ;;
        sshkeys) m_sshkeys ;;
        bashhistory) m_bashhistory ;;
        kernelmods) m_kernelmods ;;
        indicators) m_indicators ;;
        hashes) m_hashes ;;
        logs) m_logs ;;
        timeline) m_timeline ;;
        containers) m_containers ;;
        integrity) m_integrity ;;
        *) return 99 ;;
    esac
}

# ---------------------------------------------------------------------------
# Summary writer (unified schema with the Windows edition)
# ---------------------------------------------------------------------------
write_summary() {
    local start_iso="$1" end_iso="$2" mods="$3" is_root="$4" dur="$5" skipped="${6:-}"
    local hn os osv usr fcount TAB
    TAB="$(printf '\t')"
    hn="$(hostname 2>/dev/null)"
    os="$( . /etc/os-release 2>/dev/null; printf '%s' "${PRETTY_NAME:-$(uname -s)}" )"
    osv="$(uname -r)"
    usr="$(id -un 2>/dev/null)"
    fcount=$( [ -s "$FINDINGS_FILE" ] && wc -l < "$FINDINGS_FILE" || echo 0 )

    # ---- Apply allowlist suppression -> augmented findings file F2 ----------
    # F2 columns: id \t sev \t cat \t msg \t det \t tech \t conf \t suppressed \t reason
    local F2; F2="$(mktmp)"
    local sup_count=0
    local AL_PATHS AL_HASHES AL_PKGOWN AL_RULES
    AL_PATHS="$(al_extract_items paths)"
    # rules[]: ruleIds whose findings are all known-good here (see add_finding).
    AL_RULES="$(al_extract_items rules)"
    local -A arid=()
    local _ra _rb
    if [ -n "${RULES_MAP:-}" ] && [ -s "$RULES_MAP" ]; then
        while IFS="$TAB" read -r _ra _rb; do [ -n "$_ra" ] && arid[$_ra]="$_rb"; done < "$RULES_MAP"
    fi
    AL_HASHES="$(al_extract_items hashes | tr 'A-F' 'a-f')"
    # Package ownership is trusted only when the allowlist says so. Owned by a
    # dpkg/rpm package says where a file came from, not that it is unchanged:
    # a replaced /usr/bin/x is still "owned". An allowlist without the key, or
    # one that cannot be parsed, suppresses nothing on that ground.
    AL_PKGOWN=0
    if [ -n "$ALLOWLIST" ] && [ -r "$ALLOWLIST" ] && have python3; then
        AL_PKGOWN="$(python3 -c 'import json,sys
try: print(1 if json.load(open(sys.argv[1],encoding="utf-8-sig")).get("packageOwned",False) is True else 0)
except Exception: print(0)' "$ALLOWLIST" 2>/dev/null || echo 0)"
    elif [ -n "$ALLOWLIST" ] && [ -r "$ALLOWLIST" ]; then
        # no python3: honour only an explicit "packageOwned": true
        if grep -qE '"packageOwned"[[:space:]]*:[[:space:]]*true' "$ALLOWLIST" 2>/dev/null; then AL_PKGOWN=1; fi
    fi
    if [ -s "$FINDINGS_FILE" ]; then
        local fid fs fc fm fd ft fconf fmod fts facls supp reason paths pathsj path h g
        local tok_ok tok_reason all_ok first_reason
        while IFS="$FSEP" read -r fid fs fc fm fd ft fconf fmod fts facls; do
            supp=false; reason=""
            # The paths a finding names are recorded whether or not an
            # allowlist was supplied: they are the first thing an analyst
            # wants and, when a rule did fire, the only way to audit WHICH
            # files the suppression decision covered. Same extractor the
            # allowlist engine judges with, so the two can never disagree.
            paths="$(al_paths_of "$fm" "$fd")"
            pathsj="$(printf '%s' "$paths" | tr '\n' "$GSEP" | sed "s/${GSEP}*\$//")"
            if [ -n "$ALLOWLIST" ] && [ -r "$ALLOWLIST" ]; then
                # EVERY path the finding names has to be known-good before the
                # finding is hidden. Judging it by one token meant an aggregate
                # naming /tmp was suppressed as "owned by system package"
                # (dpkg -S /tmp -> base-files) no matter what was in /tmp.
                all_ok=0; first_reason=""
                if [ -n "$paths" ]; then
                    all_ok=1
                    while IFS= read -r path; do
                        [ -n "$path" ] || continue
                        tok_ok=0; tok_reason=""
                        # 1) sha256 of the referenced binary
                        if [ -n "$AL_HASHES" ] && [ -r "$path" ] && [ ! -d "$path" ]; then
                            h="$(sha256sum "$path" 2>/dev/null | awk '{print $1}')"
                            if [ -n "$h" ] && grep -qixF -- "$h" <<< "$AL_HASHES"; then
                                tok_ok=1; tok_reason="allowlist sha256"
                            fi
                        fi
                        # 2) path glob
                        if [ "$tok_ok" = 0 ] && [ -n "$AL_PATHS" ]; then
                            while IFS= read -r g; do
                                [ -n "$g" ] || continue
                                # shellcheck disable=SC2254
                                case "$path" in $g) tok_ok=1; tok_reason="allowlist path: $g"; break ;; esac
                            done <<EOF
$AL_PATHS
EOF
                        fi
                        # 3) owned by an installed system package (Linux trust
                        #    signal). A DIRECTORY never qualifies: every distro
                        #    ships /tmp, /usr/bin and friends, so accepting one
                        #    would trust the container instead of the file.
                        if [ "$tok_ok" = 0 ] && [ "$AL_PKGOWN" = 1 ] && [ ! -d "$path" ]; then
                            if pkg_owns "$path"; then tok_ok=1; tok_reason="owned by system package"; fi
                        fi
                        if [ "$tok_ok" = 0 ]; then all_ok=0; break; fi
                        [ -n "$first_reason" ] || first_reason="$tok_reason"
                    done <<EOF
$paths
EOF
                fi
                if [ "$all_ok" = 1 ]; then supp=true; reason="$first_reason"; fi
                # A ruleId on the list hides every finding that check raised.
                # Coarser than a path, so it is checked last and named in the
                # reason; an IOC hit still re-activates the finding below.
                if [ "$supp" = false ] && [ -n "$AL_RULES" ] && [ -n "${arid[$fid]:-}" ] \
                        && grep -qxF -- "${arid[$fid]}" <<< "$AL_RULES"; then
                    supp=true; reason="allowlist rule: ${arid[$fid]}"
                fi
            fi
            [ "$supp" = true ] && sup_count=$((sup_count+1))
            # Augmented record, 15 columns. 8-10 (suppressed | suppressReason |
            # iocMatch) keep their positions: the suppressed count is read with
            # awk $8 and every reader below is positional.
            #   1 id   2 sev  3 cat   4 msg          5 det
            #   6 tech 7 conf 8 supp  9 supReason   10 iocMatch
            #  11 module 12 collected_at 13 paths(GSEP) 14 confReason 15 iocIndicator
            #  16 artifactClass
            printf '%s\037%s\037%s\037%s\037%s\037%s\037%s\037%s\037%s\037%s\037%s\037%s\037%s\037%s\037%s\037%s\n' \
                "$fid" "$fs" "$fc" "$fm" "$fd" "$ft" "$fconf" "$supp" "$reason" "false" \
                "$fmod" "$fts" "$pathsj" "$(conf_reason "$fconf")" "" "${facls:-unknown}" >> "$F2"
        done < "$FINDINGS_FILE"
    fi

    # ---- IOC matching -----------------------------------------------------
    # Known-bad wins over allowlist: an IOC hit forces High + un-suppresses.
    local ioc_hits=0
    if [ -n "$IOCFILE" ] && [ -r "$IOCFILE" ]; then
        local IOC_HASHES IOC_STR
        IOC_HASHES="$(json_array_items "$IOCFILE" hashes | tr 'A-F' 'a-f' | grep -E '.')"
        # ips + domains + filenames matched as case-insensitive substrings
        IOC_IPS="$(json_array_items "$IOCFILE" ips       | grep -E '.')"
        IOC_DOMS="$(json_array_items "$IOCFILE" domains   | grep -E '.')"
        IOC_FILES="$(json_array_items "$IOCFILE" filenames | grep -E '.')"
        IOC_STR="$( { printf '%s\n' "$IOC_IPS"; printf '%s\n' "$IOC_DOMS"; printf '%s\n' "$IOC_FILES"; } | grep -E '.' )"

        # Pass A: annotate/override existing findings
        local F2b IOC_HIT IOC_FEED IOC_PRE; F2b="$(mktmp)"; IOC_HIT="$(mktmp)"; IOC_FEED="$(mktmp)"; IOC_PRE="$(mktmp)"
        local xid xs xc xm xd xt xconf xsup xreason xioc xmod xts xpaths xcr xind
        local hit path h
        # string IOCs (ip/domain/filename) in message or detail: one pass over
        # every finding, one line out per finding, read back beside it below
        printf '%s\n' "$IOC_STR" > "$IOC_FEED"
        if [ -n "$IOC_STR" ] && [ -s "$F2" ]; then ioc_scan records "$IOC_FEED" < "$F2" > "$IOC_PRE"; else : > "$IOC_PRE"; fi
        while IFS="$FSEP" read -r xid xs xc xm xd xt xconf xsup xreason xioc xmod xts xpaths xcr xind xacls; do
            IFS= read -r hit <&3 || hit=""
            # hash IOC: sha256 of the referenced binary
            if [ -z "$hit" ] && [ -n "$IOC_HASHES" ]; then
                path="$(al_path_of "$xm" "$xd")"
                if [ -n "$path" ] && [ -r "$path" ]; then
                    h="$(sha256sum "$path" 2>/dev/null | awk '{print $1}')"
                    if [ -n "$h" ] && grep -qixF -- "$h" <<< "$IOC_HASHES"; then hit="$h"; fi
                fi
            fi
            if [ -n "$hit" ]; then
                ioc_hits=$((ioc_hits+1))
                printf '%s\n' "$hit" >> "$IOC_HIT"
                # IOC beats allowlist: re-activate, escalate
                [ "$xsup" = true ] && sup_count=$((sup_count-1))
                xs="High"; xconf="0.95"; xsup="false"; xreason=""; xioc="true"
                # The indicator gets its own column. It stays prefixed into
                # detail as well, because summary.txt and the report are read
                # by humans and only findings.json gains the field.
                xind="$hit"; xcr="$(conf_reason 0.95)"
                xd="IOC match: $hit | $xd"
            fi
            printf '%s\037%s\037%s\037%s\037%s\037%s\037%s\037%s\037%s\037%s\037%s\037%s\037%s\037%s\037%s\037%s\n' \
                "$xid" "$xs" "$xc" "$xm" "$xd" "$xt" "$xconf" "$xsup" "$xreason" "$xioc" \
                "$xmod" "$xts" "$xpaths" "$xcr" "$xind" "${xacls:-unknown}" >> "$F2b"
        done < "$F2" 3< "$IOC_PRE"
        mv "$F2b" "$F2"

        # Pass B: raise NEW findings for IOCs seen anywhere in the collected report
        # The scan shells out to find/xargs/awk. If that toolchain cannot run at
        # all (a broken PATH entry, a missing or unresolvable grep - plausible on
        # the compromised host this tool is pointed at), a discarded stderr would
        # make the scan report ZERO hits, which is indistinguishable from "no
        # indicators present". T5 exists to stop exactly that class of silent
        # skip for unreadable feeds; the same rule has to hold here. Stderr from
        # the scan is therefore captured, and any of it forces the error exit.
        local val ln bmsg bdet bpaths SCAN_ERR SCAN_BAD SCAN_OUT
        SCAN_ERR="$(mktmp)"; SCAN_BAD="$(mktmp)"; SCAN_OUT="$(mktmp)"; : > "$SCAN_BAD"
        # Scope parity with the Windows edition: scan every text artifact in the
        # output folder, not just the consolidated report (summary.txt excluded -
        # it is written later and would echo our own findings back).
        if [ -d "$OUTDIR" ]; then
            # Every artifact is read once, in the order find lists them ("awk 1"
            # rather than cat, so a file without a final newline cannot run its
            # last line into the next file's first); ioc_scan
            # reports, per feed entry, the first line that holds it on a
            # boundary, skipping entries already tied to a finding in Pass A.
            { printf '%s\n' "$IOC_STR"; printf '%s\n' "$IOC_HASHES"; } > "$IOC_FEED"
            find "$OUTDIR" -type f \( -name '*.txt' -o -name '*.csv' -o -name '*.log' \) \
                    ! -name 'summary.txt' -print0 2>/dev/null \
                | xargs -0 -r awk 1 2>>"$SCAN_ERR" \
                | ioc_scan lines "$IOC_FEED" "$IOC_HIT" > "$SCAN_OUT" 2>>"$SCAN_ERR"
            while IFS="$(printf '\t')" read -r val ln; do
                [ -n "$val" ] || continue
                if [ -n "$ln" ]; then
                    next_find_seq
                    [ -n "${RULES_MAP:-}" ] && printf 'TTR-F-%03d\tLNX-IOC-MATCH\n' "$FIND_SEQ" >> "$RULES_MAP"
                    bmsg="IOC observed in collected evidence: $val"
                    bdet="$(printf '%s' "$ln" | tr '\t\035\037' '   ' | cut -c1-160)"
                    bpaths="$(al_paths_of "$bmsg" "$bdet" | tr '\n' "$GSEP" | sed "s/${GSEP}*\$//")"
                    printf '%s\037%s\037%s\037%s\037%s\037%s\037%s\037%s\037%s\037%s\037%s\037%s\037%s\037%s\037%s\037%s\n' \
                        "$(printf 'TTR-F-%03d' "$FIND_SEQ")" "High" "ioc" \
                        "$bmsg" "$bdet" \
                        "$(ioc_technique "$val")" "0.95" "false" "" "true" \
                        "ioc" "$(iso)" "$bpaths" "$(conf_reason 0.95)" "$val" "ioc-match" >> "$F2"
                fi
            done < "$SCAN_OUT"
        fi
        if [ -s "$SCAN_ERR" ]; then
            add_err "IOC evidence scan could not run, so its result is NOT trustworthy: $(head -n1 "$SCAN_ERR" | cut -c1-160)"
        fi
        rm -f "$IOC_HIT" "$IOC_FEED" "$IOC_PRE" "$SCAN_ERR" "$SCAN_OUT" "$SCAN_BAD" 2>/dev/null
    fi

    # ---- evidence correlation (links findings; never merges or creates them) --
    local corr_count=0
    corr_count="$(correlate_findings "$F2")"
    if [ "${corr_count:-0}" -gt 0 ] 2>/dev/null; then
        execlog "INFO" "Evidence correlation: $corr_count finding(s) raised to confidence 0.85"
    fi

    fcount=$( [ -s "$F2" ] && wc -l < "$F2" || echo 0 )
    # Count the suppressed column instead of tracking it arithmetically: the JSON
    # contract (active + suppressed == findings) has to come from the data itself.
    if [ -s "$F2" ]; then
        sup_count=$(awk -F"$FSEP" '$8 == "true"' "$F2" | wc -l | tr -d ' ')
    else
        sup_count=0
    fi
    local active_count=$(( fcount - sup_count ))
    [ "$active_count" -lt 0 ] && active_count=0
    # How the active findings split for reading: the shapes docs/EXPECTED.md
    # says a clean machine shows anyway, and everything else. Counted from the
    # same F2 the summary renders, so the header can never disagree with the
    # list under it. INVARIANT: att_count + norm_count == active_count.
    local att_count=0 norm_count=0 sup_suffix=""
    if [ -s "$F2" ]; then
        # Only id, severity, message and the suppressed flag are needed; the
        # other columns are read into _ so the split stays aligned.
        local cfid cfs cfm cfsup
        while IFS="$FSEP" read -r cfid cfs _ cfm _ _ _ cfsup _; do
            [ -n "$cfid" ] || continue
            [ "$cfsup" = true ] && continue
            if [ "$(map_usually_normal "$cfs" "$cfm")" = true ]; then
                norm_count=$((norm_count + 1))
            else
                att_count=$((att_count + 1))
            fi
        done < "$F2"
    fi
    [ "$sup_count" -gt 0 ] && sup_suffix=", $sup_count allowlisted"
    execlog "INFO" "Allowlist: $sup_count suppressed | IOC hits: $ioc_hits | active: $active_count / $fcount (attention $att_count, usually normal $norm_count)"

    local S="$OUTDIR/summary.txt"
    {
        echo "=============================================================="
        echo " $TOOL_DISPLAY v$VERSION - TRIAGE SUMMARY"
        echo "=============================================================="
        echo "Host       : $hn"
        echo "OS         : $os ($osv)"
        echo "User       : $usr"
        echo "Case ID    : $CASE_ID"
        echo "Examiner   : $EXAMINER"
        echo "Started    : $start_iso"
        echo "Finished   : $end_iso"
        echo "Duration   : ${dur}s"
        echo "Privileged : $is_root"
        echo "Environment: virt=$ENV_VIRT container=$ENV_CONTAINER runtime=$ENV_RUNTIME secmod=$ENV_SECMOD"
        echo "Modules    : $mods"
        [ -n "$skipped" ] && echo "SKIPPED    :$skipped (not a module name - NOTHING was collected for it)"
        # ---- what could NOT be checked ------------------------------
        # The one section a reader needs before trusting an empty report.
        # Each module's coverage is derived from the limitations it already
        # recorded, so there is one source of truth. A module that crashed is
        # NOT a clean module: its empty section is missing evidence.
        local cov_m cov_s cov_c cov_inc=0 cov_tot=0 cov_denied=0 cov_e
        for cov_e in ${MODSTATUS:-}; do
            IFS=: read -r cov_m cov_s _ <<EOCOV
$cov_e
EOCOV
            cov_tot=$((cov_tot + 1))
            cov_c="$(map_module_coverage "$cov_s" "$(limits_for_module "$cov_m")")"
            [ "$cov_c" = Collected ] || cov_inc=$((cov_inc + 1))
            [ "$cov_c" = AccessDenied ] && cov_denied=$((cov_denied + 1))
        done
        echo "Errors     : $ERROR_COUNT (see tatar.log)"
        echo "Self check : $SELF_CHECK"
        # One line a reader sees before any finding (same as the Windows edition):
        # how much of the host this run actually saw.
        if [ "$cov_inc" -eq 0 ]; then
            echo "Coverage   : all $cov_tot module(s) saw everything they looked for"
        else
            echo "Coverage   : $cov_inc of $cov_tot module(s) did NOT see everything - see WHAT COULD NOT BE CHECKED"
        fi
        # Active (not allowlisted) High findings, after the IOC pass, from F2.
        RUN_VERDICT="$(run_verdict "$(awk -F"$FSEP" '$8 != "true" && $2 == "High"' "$F2" 2>/dev/null | wc -l | tr -d ' ')" "$QUICK" "$cov_tot" "$(echo $MOD_NAMES | wc -w | tr -d ' ')")"
        echo "Verdict    : $RUN_VERDICT"
        echo ""
        echo "-------------------- QUICK STATS ----------------------------"
        if [ -s "$STATS_FILE" ]; then
            while IFS="$TAB" read -r k v; do printf '  %-24s : %s\n' "$k" "$v"; done < "$STATS_FILE"
        else
            echo "  (no stats collected)"
        fi
        echo ""
        local first_look="" first_look_n=0
        echo "---------- SUSPICIOUS FINDINGS: $att_count need attention, $norm_count usually normal${sup_suffix} (leads, NOT verdicts) ----------"
        if [ -s "$F2" ] && [ "$active_count" -gt 0 ]; then
            # Split for READING ORDER only. Both lists are active findings with
            # their own severity; nothing is hidden, suppressed or re-rated. A
            # run on a clean machine raises a dozen of the shapes in
            # docs/EXPECTED.md, and the two or three worth a look were being
            # read last.
            # relatedIds for the "linked" line, from the correlation sidecar
            # (correlate_findings ran above).
            local -A srel=(); local _sa _sb
            if [ -s "$F2.related" ]; then
                while IFS=$'\t' read -r _sa _sb; do
                    [ -n "$_sa" ] && [ -n "$_sb" ] || continue
                    srel[$_sa]="${srel[$_sa]:+${srel[$_sa]}, }$_sb"
                done < "$F2.related"
            fi
            # Once per finding, not once per list: whether it is usually
            # normal, and its shape (one awk pass for all of them).
            local -A sh_un=() sh_shape=() sh_rec=(); local _fid _fs _fm _shp
            while IFS=$'\t' read -r _fid _shp; do sh_shape[$_fid]="$_shp"; done \
                < <(awk -F"$FSEP" "$SHAPE_AWK"' $8 != "true" { print $1 "\t" shape($4) }' "$F2")
            while IFS="$FSEP" read -r _fid _fs _ _fm _; do sh_un[$_fid]="$(map_usually_normal "$_fs" "$_fm")"; done \
                < <(awk -F"$FSEP" -v OFS="$FSEP" '$8 != "true" { print $1, $2, $3, $4 }' "$F2")
            for want in attention normal; do
                if [ "$want" = normal ]; then
                    [ "$norm_count" -gt 0 ] || continue
                    [ "$att_count" -gt 0 ] && echo ""
                    echo "  ---- USUALLY NORMAL: $norm_count (same severity, listed apart - see docs/EXPECTED.md) ----"
                    echo "  These shapes appear on machines nobody has touched. Each is still a"
                    echo "  lead and is worth one look the first time: the same finding matters"
                    echo "  when you did NOT expect it on this host."
                fi
                # Many findings of one rule are listed three at a time; the
                # ids of the rest follow on one line (same as the Windows
                # edition's Get-SummaryCollapse). First pass: group, in the
                # order the list is printed, from the maps built once above.
                local -A sh_of=() sh_tot=() sh_seen=() sh_rest=(); local shk
                for sev in High Review; do
                    while IFS="$FSEP" read -r fid fs fc _; do
                        [ "$fs" = "$sev" ] || continue
                        if [ "${sh_un[$fid]:-false}" = true ]; then [ "$want" = normal ] || continue
                        else [ "$want" = attention ] || continue; fi
                        shk="$fs|$fc|${sh_shape[$fid]:-}"
                        sh_of[$fid]="$shk"; sh_tot[$shk]=$(( ${sh_tot[$shk]:-0} + 1 ))
                        if [ "${sh_tot[$shk]}" -gt 3 ] && [ "${sh_tot[$shk]}" -le 13 ]; then
                            sh_rest[$shk]="${sh_rest[$shk]:+${sh_rest[$shk]}, }$fid"
                        fi
                    done < <(awk -F"$FSEP" -v OFS="$FSEP" '$8 != "true" { print $1, $2, $3 }' "$F2")
                done
                for sev in High Review; do
                    while IFS="$FSEP" read -r fid fs fc fm fd ft fconf fsup freason fioc fmod fts fpaths fcr find_ facls; do
                        [ "$fs" = "$sev" ] || continue
                        [ "$fsup" = true ] && continue
                        if [ "${sh_un[$fid]:-false}" = true ]; then
                            [ "$want" = normal ] || continue
                        else
                            [ "$want" = attention ] || continue
                        fi
                        shk="${sh_of[$fid]:-}"
                        sh_seen[$shk]=$(( ${sh_seen[$shk]:-0} + 1 ))
                        [ "${sh_seen[$shk]}" -gt 3 ] && continue
                        local tag=""; [ "$fioc" = true ] && tag="[IOC] "
                        if [ -n "$ft" ]; then printf '  %s [%s] (%s) [%s] %s%s\n' "$fid" "$fs" "$fc" "$ft" "$tag" "$fm"
                        else printf '  %s [%s] (%s) %s%s\n' "$fid" "$fs" "$fc" "$tag" "$fm"; fi
                        [ -n "$fd" ] && printf '        %s\n' "$fd"
                        # A lead that needs attention says what to do next and
                        # what it is linked to, here where it is read; both
                        # were only in findings.json. The usually-normal list
                        # stays two lines a finding.
                        if [ "$want" = attention ]; then
                            [ -n "${srel[$fid]:-}" ] && printf '        linked : %s (same file or host, see relatedIds)\n' "${srel[$fid]}"
                            [ -n "${sh_rec[$fc]:-}" ] || sh_rec[$fc]="$(recommendation_for "$fc")"
                            printf '        next   : %s\n' "${sh_rec[$fc]}"
                            # First look: the first lead of up to three different
                            # shapes, so one rule firing five times does not fill it.
                            if [ "${sh_seen[$shk]}" -eq 1 ] && [ "$first_look_n" -lt 3 ]; then
                                if [ -z "$first_look" ]; then first_look="$fid ($fs)"; else first_look="$first_look, $fid"; fi
                                first_look_n=$((first_look_n + 1))
                            fi
                        fi
                        if [ "${sh_seen[$shk]}" -eq 3 ] && [ "${sh_tot[$shk]:-0}" -gt 3 ]; then
                            local shn=$(( sh_tot[$shk] - 3 )) shl="${sh_rest[$shk]:-}"
                            [ "$shn" -gt 10 ] && shl="$shl and $((shn - 10)) more"
                            printf '        ... and %s more of the same shape: %s (every one is in findings.json)\n' "$shn" "$shl"
                        fi
                    done < "$F2"
                done
            done
            echo ""
            echo "  NOTE: entries above are automated pattern matches. Legitimate software"
            echo "  and admin activity can appear. Validate each lead against the full"
            echo "  report before drawing conclusions."
        elif [ -s "$F2" ]; then
            echo "  All findings were suppressed by the allowlist (see below). This does"
            echo "  NOT prove the host is clean - review the full report and artifacts."
        else
            echo "  No automatic findings were flagged. This does NOT prove the host is"
            echo "  clean - review the full report and collected artifacts."
        fi
        if [ "$sup_count" -gt 0 ]; then
            echo ""
            echo "-------- SUPPRESSED BY ALLOWLIST: $sup_count (kept for audit) --------"
            while IFS="$FSEP" read -r fid fs fc fm fd ft fconf fsup freason fioc fmod fts fpaths fcr find_ facls; do
                [ "$fsup" = true ] || continue
                printf '  %s [%s] (%s) %s  <- %s\n' "$fid" "$fs" "$fc" "$fm" "$freason"
            done < "$F2"
        fi
        # ---- timed findings, oldest first ---------------------------
        # A finding that names when something happened (an event, a file
        # write, a first and last detection) is read in time order here, so a
        # sequence - service installed, user added, log cleared - shows as one.
        # Only times marked UTC are taken; nothing is guessed from a bare date.
        local tf_all tf_n
        tf_all="$(timed_findings < "$F2")"
        tf_n=$(printf '%s' "$tf_all" | grep -c . || true)
        echo ""
        echo "---------- TIMED FINDINGS (oldest first, UTC): ${tf_n:-0} ----------"
        if [ "${tf_n:-0}" -eq 0 ]; then
            echo "  No active finding names a time. The order above is by severity only."
        else
            printf '%s\n' "$tf_all" | head -n 25 | while IFS="$FSEP" read -r tt ts tid tm; do
                printf '  %s [%s] %s %s\n' "$tt" "$ts" "$tid" "$tm"
            done
            [ "$tf_n" -gt 25 ] && printf '  ... and %s more\n' "$((tf_n - 25))"
        fi
        echo ""
        echo "---------- WHAT COULD NOT BE CHECKED: $cov_inc of $cov_tot module(s) ----------"
        if [ "$cov_inc" -eq 0 ]; then
            echo "  Every module that ran recorded no limitation. That is not the same as"
            echo "  the host being clean - it means nothing got in the way of looking."
        else
            echo "  Collected = nothing got in the way. Anything else means this run did"
            echo "  NOT see all of it, so an empty section below is not evidence of absence."
            for cov_e in ${MODSTATUS:-}; do
                IFS=: read -r cov_m cov_s _ <<EOCOV2
$cov_e
EOCOV2
                cov_c="$(map_module_coverage "$cov_s" "$(limits_for_module "$cov_m")")"
                [ "$cov_c" = Collected ] && continue
                printf '  [%-12s] %s\n' "$cov_c" "$cov_m"
                limits_for_module "$cov_m" | print_limit_lines
                case "$cov_c" in
                    Error)   [ -z "$(limits_for_module "$cov_m")" ] && echo "        - the module crashed; see tatar.log for the error" ;;
                    Skipped) [ -z "$(limits_for_module "$cov_m")" ] && echo "        - requested but never ran (not a module name)" ;;
                esac
            done
        fi
        # Limitations raised before any module started are filed under '(run)'
        # and belong to the whole run, not to one module.
        if [ -n "$(limits_for_module '(run)')" ]; then
            echo "  [run         ] limits that apply to the whole run"
            limits_for_module '(run)' | print_limit_lines
        fi
        echo ""
        echo "-------------------- NEXT STEPS ------------------------------"
        # The first steps are THIS run's: which lead to open first and what
        # the run could not see. The rest is the same for every run.
        local ns=1
        if [ -n "$first_look" ]; then
            [ "$att_count" -gt "$first_look_n" ] && first_look="$first_look and $((att_count - first_look_n)) more"
            echo "  $ns. Start with $first_look; each has a \"next\" line above."; ns=$((ns + 1))
        else
            echo "  $ns. No finding needs attention. Read WHAT COULD NOT BE CHECKED before"
            echo "     calling the host clean."; ns=$((ns + 1))
        fi
        if [ "$cov_inc" -gt 0 ]; then
            # root is suggested only when a module was refused access; a missing
            # tool or a crash is not cured by elevation.
            if [ "$is_root" != true ] && [ "$cov_denied" -gt 0 ]; then
                echo "  $ns. $cov_inc module(s) did not see everything; $cov_denied of them were refused access. Run again as root to read them."
            else echo "  $ns. $cov_inc module(s) did not see everything; each limit above says why."; fi
            ns=$((ns + 1))
        fi
        if [ "$norm_count" -gt 0 ]; then
            echo "  $ns. Expected on this host? allowlist.suggested.json is a draft allowlist for"
            echo "     the next run: review every line before passing it to --allowlist."; ns=$((ns + 1))
        fi
        echo "  $ns. Review findings against the full report .txt"; ns=$((ns + 1))
        echo "  $ns. Check tatar.log for FAILED/WARN steps (missing evidence)."; ns=$((ns + 1))
        echo "  $ns. Look up binary_hashes.txt in your IOC feed or a reputation service."; ns=$((ns + 1))
        echo "  $ns. Pivot on timeline.csv around confirmed finding timestamps."; ns=$((ns + 1))
        echo "  $ns. Record your review and sign-off in your report, not in this folder:"
        echo "     every file here is in the manifest (see docs/REPORTING.md)."
    } > "$S"

    local J="$OUTDIR/summary.json"
    {
        printf '{\n'
        printf '  "tool": "%s",\n' "$(json_escape "$TOOL")"
        printf '  "version": "%s",\n' "$VERSION"
        printf '  "schemaVersion": "1.11",\n'
        printf '  "attackVersion": "%s",\n' "$ATTACK_VERSION"
        printf '  "platform": "linux",\n'
        printf '  "host": "%s",\n' "$(json_escape "$hn")"
        printf '  "os": "%s",\n' "$(json_escape "$os")"
        printf '  "osVersion": "%s",\n' "$(json_escape "$osv")"
        printf '  "user": "%s",\n' "$(json_escape "$usr")"
        printf '  "caseId": "%s",\n' "$(json_escape "$CASE_ID")"
        printf '  "examiner": "%s",\n' "$(json_escape "$EXAMINER")"
        printf '  "started": "%s",\n' "$start_iso"
        printf '  "finished": "%s",\n' "$end_iso"
        printf '  "durationSeconds": %s,\n' "${dur:-0}"
        printf '  "privileged": %s,\n' "$is_root"
        printf '  "environment": {"virtualization":"%s","container":%s,"containerRuntime":"%s","securityModule":"%s"},\n' "$(json_escape "$ENV_VIRT")" "$ENV_CONTAINER" "$(json_escape "$ENV_RUNTIME")" "$(json_escape "$ENV_SECMOD")"
        printf '  "errorsLogged": %s,\n' "$ERROR_COUNT"
        # What each module could not do. Written by add_note, so every NOTE the
        # log already carried is now queryable instead of only readable.
        printf '  "moduleLimitations": ['
        local lfirst=1 lmod ltext
        if [ -s "${LIMITS_FILE:-/nonexistent}" ]; then
            while IFS="$FSEP" read -r lmod ltext; do
                [ -n "$ltext" ] || continue
                [ $lfirst -eq 1 ] && lfirst=0 || printf ', '
                printf '{"module":"%s","limitation":"%s"}' "$(json_escape "$lmod")" "$(json_escape "$ltext")"
            done < "$LIMITS_FILE"
        fi
        printf '],\n'
        printf '  "modulesRun": ['
        local first=1 m
        for m in $mods; do [ $first -eq 1 ] && first=0 || printf ', '; printf '"%s"' "$m"; done
        printf '],\n'
        # Requested but never run (unknown module name). Visible to the pipeline,
        # not only to whoever reads the log.
        printf '  "modulesSkipped": ['
        first=1
        for m in $skipped; do [ $first -eq 1 ] && first=0 || printf ', '; printf '"%s"' "$(json_escape "$m")"; done
        printf '],\n'
        # How each requested module ended: ok, warn (it logged errors), failed
        # (its primary artifact was not produced) or skipped (never ran).
        printf '  "moduleStatus": ['
        first=1
        local ms_e ms_m ms_s ms_t ms_n
        for ms_e in ${MODSTATUS:-}; do
            IFS=: read -r ms_m ms_s ms_t ms_n <<EOMS
$ms_e
EOMS
            [ $first -eq 1 ] && first=0 || printf ', '
            printf '{"module":"%s","status":"%s","coverage":"%s","seconds":%s,"errors":%s}' "$(json_escape "$ms_m")" "$ms_s" "$(map_module_coverage "$ms_s" "$(limits_for_module "$ms_m")")" "${ms_t:-0}" "${ms_n:-0}"
        done
        printf '],\n'
        printf '  "stats": {'
        if [ -s "$STATS_FILE" ]; then
            first=1
            while IFS="$TAB" read -r k v; do
                [ $first -eq 1 ] && first=0 || printf ','
                # Type parity with the Windows edition, which emits native ints:
                # a counter must not be a JSON string here and a number there or
                # every consumer has to coerce per platform. The sign is part of
                # the number, so the shape test runs on the magnitude: emitting a
                # negative counter as the string "-1" is the one form BOTH gates
                # reject (tests/run-tests.sh and validate_summary.py each fail a
                # quoted integer, sign stripped), so it must go out unquoted.
                case "${v#-}" in
                    ''|*[!0-9]*) printf '"%s": "%s"' "$(json_escape "$k")" "$(json_escape "$v")" ;;
                    0|[1-9]*)    printf '"%s": %s'   "$(json_escape "$k")" "$v" ;;
                    *)           printf '"%s": "%s"' "$(json_escape "$k")" "$(json_escape "$v")" ;;
                esac
            done < "$STATS_FILE"
        fi
        printf '},\n'
        printf '  "findingsCount": %s,\n' "$fcount"
        printf '  "activeFindingsCount": %s,\n' "$active_count"
        printf '  "attentionCount": %s,\n' "$att_count"
        printf '  "usuallyNormalCount": %s,\n' "$norm_count"
        printf '  "suppressedCount": %s,\n' "$sup_count"
        printf '  "findings": ['
        _emit_findings_json "$F2"
        printf ']\n'
        printf '}\n'
    } > "$J"

    # findings-only file for SOAR / SIEM ingestion (parity with the Windows edition)
    local JF="$OUTDIR/findings.json"
    {
        printf '{\n'
        printf '  "tool": "%s",\n' "$(json_escape "$TOOL")"
        printf '  "schemaVersion": "1.11",\n'
        printf '  "attackVersion": "%s",\n' "$ATTACK_VERSION"
        printf '  "platform": "linux",\n'
        printf '  "host": "%s",\n' "$(json_escape "$hn")"
        printf '  "caseId": "%s",\n' "$(json_escape "$CASE_ID")"
        printf '  "generated": "%s",\n' "$end_iso"
        printf '  "findingsCount": %s,\n' "$fcount"
        printf '  "activeFindingsCount": %s,\n' "$active_count"
        printf '  "attentionCount": %s,\n' "$att_count"
        printf '  "usuallyNormalCount": %s,\n' "$norm_count"
        printf '  "suppressedCount": %s,\n' "$sup_count"
        printf '  "findings": ['
        _emit_findings_json "$F2"
        printf ']\n'
        printf '}\n'
    } > "$JF"

    write_paste_log "$F2"
    write_suggested_allowlist "$F2"

    rm -f "$F2" 2>/dev/null
}

# ---------------------------------------------------------------------------
# Finding identity (schema 1.7). Same canon as Get-FindingIdentity in
# Tatar.ps1; tests/fixtures/identity-vectors.tsv holds the shared vectors.
#   fingerprint = sha256(module US class US category US masked-message US
#                        sorted-paths joined by RS), first 16 hex
#   contentHash = sha256(severity US confidence US detail), first 16 hex
# Masking is deliberately narrow (a PID, and a count before a counted noun):
# over-masking would merge two different findings and hide a new one.
# ---------------------------------------------------------------------------
_hash16() { # stdin -> first 16 hex of SHA-256
    if command -v sha256sum >/dev/null 2>&1; then sha256sum | cut -c1-16
    elif command -v shasum >/dev/null 2>&1; then shasum -a 256 | cut -c1-16
    else printf '0000000000000000'; fi
}
mask_message() {
    printf '%s' "$1" | sed -E \
        -e 's/\b[Pp][Ii][Dd][ =:]*[0-9]+/PID N/g' \
        -e 's/\b[0-9]+( (files?|entries|items|connections?|processes|accounts?|users?|rules?|tasks?|services?|hits?|matches|events?)\b)/N\1/g'
}
finding_fingerprint() { # module class category message paths(GSEP-separated)
    local m pl
    m="$(mask_message "$4")"
    pl="$(printf '%s' "$5" | tr "$GSEP" '\n' | grep -v '^$' | LC_ALL=C sort | awk 'NR>1{printf "\036"} {printf "%s",$0}')"
    printf '%s\037%s\037%s\037%s\037%s' "$1" "$2" "$3" "$m" "$pl" | _hash16
}
finding_contenthash() { # severity confidence detail
    printf '%s\037%s\037%s' "$1" "$2" "$3" | _hash16
}
evidence_section() { # module -> report section title (static)
    case "$1" in
        sysinfo) echo "01 System information" ;;
        network) echo "02 Network (connections, listening, routes, DNS)" ;;
        process) echo "03 Processes (+ suspicious execution locations)" ;;
        sessions) echo "04 Logins & sessions (who, last, failed)" ;;
        users) echo "05 Users, groups, sudo" ;;
        services) echo "06 Services / units" ;;
        persistence) echo "07 Persistence (cron, systemd timers, rc, profiles)" ;;
        apps) echo "08 Installed packages" ;;
        suid) echo "09 SUID / SGID binaries" ;;
        sshkeys) echo "10 SSH keys & config" ;;
        bashhistory) echo "11 Shell history" ;;
        kernelmods) echo "12 Kernel modules" ;;
        indicators) echo "13 Suspicious indicators" ;;
        hashes) echo "14 Hash collection (running binaries)" ;;
        logs) echo "15 Key log copy" ;;
        timeline) echo "16 Timeline (recent file changes, super-timeline lite)" ;;
        containers) echo "17 Containers & cloud context" ;;
        integrity) echo "18 Critical file integrity (SHA-256 baseline)" ;;
        *) echo "" ;;
    esac
}

# Emit the findings[] array items (schema 1.3) from an augmented findings file.
_emit_findings_json() {  # $1 = F2 path
    local f2="$1" first=1 fid fs fc fm fd ft fconf fsup freason fioc techjson
    local fmod fts fpaths fcr find_ facls pathsjson fpr fch evj evsec evfile
    evfile="$(basename "$REPORT")"
    [ -s "$f2" ] || return 0
    # ruleId from its sidecar (see add_finding).
    local -A frid=()
    local _ia _ib
    if [ -n "${RULES_MAP:-}" ] && [ -s "$RULES_MAP" ]; then
        while IFS=$'\t' read -r _ia _ib; do
            [ -n "$_ia" ] && frid[$_ia]="$_ib"
        done < "$RULES_MAP"
    fi
    # relatedIds from the correlation sidecar (see correlate_findings).
    local -A frel=()
    local _ra _rb relj
    if [ -s "$f2.related" ]; then
        while IFS=$'\t' read -r _ra _rb; do
            [ -n "$_ra" ] && [ -n "$_rb" ] || continue
            frel[$_ra]="${frel[$_ra]:+${frel[$_ra]},}\"$(json_escape "$_rb")\""
        done < "$f2.related"
    fi
    while IFS="$FSEP" read -r fid fs fc fm fd ft fconf fsup freason fioc fmod fts fpaths fcr find_ facls; do
        [ $first -eq 1 ] && first=0 || printf ','
        if [ -n "$ft" ]; then
            techjson=$(printf '%s' "$ft" | awk '{printf "[";for(i=1;i<=NF;i++)printf "%s\"%s\"",(i>1?",":""),$i;printf "]"}')
        else techjson="[]"; fi
        [ -n "$fconf" ] || fconf=0.3
        case "$fioc" in true|false) : ;; *) fioc=false ;; esac
        # paths[] is one column holding GSEP-separated elements. Split here and
        # escape each element with the same escaper every other string uses:
        # the array never becomes a second serialisation format.
        if [ -n "$fpaths" ]; then
            pathsjson="["
            _pfirst=1
            while IFS= read -r _p; do
                [ -n "$_p" ] || continue
                [ $_pfirst -eq 1 ] && _pfirst=0 || pathsjson="$pathsjson,"
                pathsjson="$pathsjson\"$(json_escape "$_p")\""
            done <<EOF
$(printf '%s' "$fpaths" | tr "$GSEP" '\n')
EOF
            pathsjson="$pathsjson]"
        else pathsjson="[]"; fi
        fpr="$(finding_fingerprint "$fmod" "${facls:-unknown}" "$fc" "$fm" "$fpaths")"
        fch="$(finding_contenthash "$fs" "$fconf" "$fd")"
        evsec="$(evidence_section "$fmod")"
        if [ -n "$evsec" ] && [ -n "$evfile" ]; then
            evj="[{\"file\":\"$(json_escape "$evfile")\",\"section\":\"$(json_escape "$evsec")\"}]"
        else evj="[]"; fi
        relj="[${frel[$fid]:-}]"
        printf '{"id":"%s","ruleId":"%s","severity":"%s","category":"%s","technique":%s,"message":"%s","detail":"%s","confidence":%s,"confidenceReason":"%s","suppressed":%s,"suppressReason":"%s","iocMatch":%s,"iocIndicator":"%s","module":"%s","artifactClass":"%s","usuallyNormal":%s,"collected_at":"%s","paths":%s,"fingerprint":"%s","contentHash":"%s","evidence":%s,"recommendation":"%s","relatedIds":%s}' \
            "$(json_escape "$fid")" "$(json_escape "${frid[$fid]:-}")" "$(json_escape "$fs")" "$(json_escape "$fc")" "$techjson" \
            "$(json_escape "$fm")" "$(json_escape "$fd")" "$fconf" "$(json_escape "$fcr")" \
            "${fsup:-false}" "$(json_escape "$freason")" "$fioc" "$(json_escape "$find_")" \
            "$(json_escape "$fmod")" "$(json_escape "${facls:-unknown}")" "$(map_usually_normal "$fs" "$fm")" "$(json_escape "$fts")" "$pathsjson" "$fpr" "$fch" "$evj" "$(json_escape "$(recommendation_for "$fc")")" "$relj"
    done < "$f2"
}

# ---------------------------------------------------------------------------
# Dispatch
# ---------------------------------------------------------------------------
banner
# Console hint now, so --help/--list users see it too; the durable record (log +
# error count) is written further down, once the exec log exists.
for u in $UNKNOWN; do c_out "[!] Unknown option: $u"; done

if [ "$HELP" -eq 1 ]; then show_help; exit 0; fi
if [ "$LIST" -eq 1 ]; then
    echo "Available modules (order of volatility):"; echo ""
    for m in $MOD_NAMES; do
        case " $QUICK_MODULES " in *" $m "*) echo "  $m   [quick]" ;; *) echo "  $m" ;; esac
    done
    echo ""
    echo "Total: $(echo $MOD_NAMES | wc -w) modules | --quick runs the $(echo $QUICK_MODULES | wc -w) marked [quick]"
    exit 0
fi

TO_RUN=""
# Two module selectors at once is a usage error, not a silent precedence rule.
# Quietly picking one would be the same class of defect as a value-less flag
# consuming the next token: the run looks fine and collected something other
# than what was asked for.
SEL=0
[ "$ALL" -eq 1 ] && SEL=$((SEL+1))
[ "$QUICK" -eq 1 ] && SEL=$((SEL+1))
[ -n "$MODULES" ] && SEL=$((SEL+1))
if [ "$SEL" -gt 1 ]; then
    printf '[x] FATAL: use only one of --all, --quick or --modules\n' >&2
    exit 1
fi
if [ "$ALL" -eq 1 ]; then TO_RUN="$MOD_NAMES"
elif [ "$QUICK" -eq 1 ]; then TO_RUN="$QUICK_MODULES"
elif [ -n "$MODULES" ]; then TO_RUN="$MODULES"
else
    [ "$SILENT" -eq 0 ] && { show_help; echo ""; echo "[i] Nothing selected. Use --quick, --all or --modules."; }
    exit 1
fi

IS_ROOT=false; [ "$(id -u)" -eq 0 ] && IS_ROOT=true

# Lower CPU and disk priority for the collection and every helper it starts
# (children inherit both). A run on a production server must not starve the
# service under investigation; on an idle machine it takes the same time.
# Lowering one's own priority needs no root. Disk: best-effort class at its
# lowest level, NOT the idle class - idle gets no disk time at all while the
# host is busy, and a triage that never finishes on a loaded server is worse
# than one that shares the disk. Same rule as the Windows edition.
if [ "$NORMAL_PRIORITY" -eq 0 ]; then
    renice -n 10 -p $$ >/dev/null 2>&1 || true
    if command -v ionice >/dev/null 2>&1; then ionice -c 2 -n 7 -p $$ >/dev/null 2>&1 || true; fi
fi

# Self-check and free space, decided before --dry-run so the preview says them
# too. Reads only: this script, a SHA256SUMS file beside it, and what df says.
SELF_CHECK="not done: no SHA256SUMS.txt beside the script"; SELF_CHECK_BAD=0
_self="$0"; _sums=""
for _c in "$(dirname "$_self")/SHA256SUMS.txt" "$(dirname "$_self")/SHA256SUMS"; do [ -r "$_c" ] && { _sums="$_c"; break; }; done
if [ -n "$_sums" ] && [ -r "$_self" ]; then
    _own="$(sha256sum "$_self" 2>/dev/null | cut -d' ' -f1)"
    case "$(self_check_verdict "$_own" "$(basename "$_self")" "$_sums")" in
        ok)       SELF_CHECK="ok, matches $(basename "$_sums")" ;;
        mismatch) SELF_CHECK="MISMATCH: this script is not the file $(basename "$_sums") lists"; SELF_CHECK_BAD=1 ;;
        *)        SELF_CHECK="not done: $(basename "$_sums") does not list $(basename "$_self")" ;;
    esac
fi
unset _self _sums _c _own
FREE_NOTE=""
_fs="$OUTPUT_BASE"; while [ -n "$_fs" ] && [ "$_fs" != "/" ] && [ ! -d "$_fs" ]; do _fs="$(dirname "$_fs")"; done
FREE_NOTE="$(free_space_note "$(df -Pk "${_fs:-/}" 2>/dev/null | awk 'NR==2 {print $4}')" "${_fs:-/}")"
unset _fs
[ "$IS_ROOT" = false ] && c_out "[!] Not running as root - some artifacts will be incomplete."

HOSTN="$(hostname 2>/dev/null | tr ' /' '__')"
STAMP="$(date '+%Y-%m-%d_%H-%M-%S')"
OUTDIR="$OUTPUT_BASE/${HOSTN}_${STAMP}"

# Parity with the Windows edition, which warns when evidence lands on the system
# drive: writing to the root filesystem of the suspect host can overwrite the
# deleted-file evidence this collector exists to preserve.
ROOT_FS_ANCHOR=""   # the nearest EXISTING ancestor on_root_fs actually tested
on_root_fs() {  # 0 = the output base sits on the root filesystem
    local b="$OUTPUT_BASE"
    # An --output whose leaf does not exist yet - a mount point with nothing
    # mounted on it, typically - still resolves through its nearest EXISTING
    # parent, and that is the filesystem the evidence would really land on. The
    # message has to name that parent: told only "prefer external media
    # (--output /mnt/usb/evidence)" after typing exactly that, an operator
    # cannot tell the warning is about the USB not being mounted.
    while [ -n "$b" ] && [ "$b" != "/" ] && [ ! -d "$b" ]; do b="$(dirname "$b")"; done
    [ -n "$b" ] || return 1
    ROOT_FS_ANCHOR="$b"
    [ "$(stat -c '%d' "$b" 2>/dev/null)" = "$(stat -c '%d' / 2>/dev/null)" ]
}

# One wording for all three warning sites, and only as specific as it can honestly
# be: naming the anchor is what the operator needs when the target is an unmounted
# mount point, and pure noise when the anchor is the output base itself.
root_fs_note() {  # only meaningful immediately after on_root_fs returned 0
    if [ "$ROOT_FS_ANCHOR" = "$OUTPUT_BASE" ]; then
        printf '%s is on the ROOT filesystem' "$OUTPUT_BASE"
    else
        printf '%s does not exist yet and resolves onto the ROOT filesystem through its nearest existing parent %s' \
            "$OUTPUT_BASE" "$ROOT_FS_ANCHOR"
    fi
}

# --dry-run: every input an operator wants to check first - the resolved output
# path, the module order, the armed gated operations, the feed verdicts - is
# already known here. It used to be printed only AFTER the output directory had
# been created, i.e. after the first write to the disk being preserved. Print it
# and stop, touching nothing. Not silenced by --silent: a preview nobody can see
# has no purpose.
if [ "$DRYRUN" -eq 1 ]; then
    _n=0; _unknown_mods=""
    for m in $TO_RUN; do
        _n=$((_n+1))
        grep -q " $m " <<< " $MOD_NAMES " || _unknown_mods="$_unknown_mods $m"
    done
    printf '\n=== TATAR DRY RUN - nothing is collected and nothing is written ===\n'
    printf '  %-14s: %s v%s\n' "Tool"        "$TOOL_DISPLAY" "$VERSION"
    printf '  %-14s: %s\n'     "Host"        "$HOSTN"
    printf '  %-14s: %s (root)\n' "Privileged" "$IS_ROOT"
    printf '  %-14s: %s\n'     "Output dir"  "$OUTDIR"
    on_root_fs && printf '  %-14s: %s; prefer external media that is already mounted\n' "WARNING" "$(root_fs_note)"
    printf '  %-14s: %s\n'     "Case ID"     "${CASE_ID:-(none)}"
    printf '  %-14s: %s\n'     "Examiner"    "${EXAMINER:-(none)}"
    printf '  %-14s: %s module(s) in this order: %s\n' "Modules" "$_n" "$TO_RUN"
    [ -n "$_unknown_mods" ] && printf '  %-14s: NOT a module, nothing would be collected for it:%s\n' "WARNING" "$_unknown_mods"
    printf '  %-14s: --dump-deleted=%s --compress=%s --silent=%s\n' "Gated ops" "$DUMP_DELETED" "$COMPRESS" "$SILENT"
    for _spec in "Allowlist:$ALLOWLIST" "IOC file:$IOCFILE"; do
        _name="${_spec%%:*}"; _path="${_spec#*:}"
        if [ -z "$_path" ]; then printf '  %-14s: (none supplied)\n' "$_name"
        elif [ -r "$_path" ]; then
            _why="$(feed_problem "$_path" "$_name")"
            if [ -n "$_why" ]; then printf '  %-14s: readable but NOT USABLE (%s), would NOT be applied: %s\n' "$_name" "$_why" "$_path"
            else printf '  %-14s: readable, WILL be applied: %s\n' "$_name" "$_path"; fi
        else printf '  %-14s: NOT READABLE, would NOT be applied: %s\n' "$_name" "$_path"; fi
    done
    printf '  %-14s: %s\n' "Self check" "$SELF_CHECK"
    [ -n "$FREE_NOTE" ] && printf '  %-14s: %s\n' "WARNING" "$FREE_NOTE"
    for u in $UNKNOWN; do printf '  %-14s: unknown option, would be ignored: %s\n' "WARNING" "$u"; done
    printf '\nRe-run without --dry-run to collect.\n\n'
    unset _n _unknown_mods _spec _name _path
    exit 0
fi

# The evidence is written where it is told to, and nowhere else. A symlink at the
# output base would send a root run's evidence wherever the link points (the
# default base is under the world-writable /tmp, where another account can plant
# one), and mkdir -p silently accepts a symlink at the evidence folder's own
# predictable name. Refuse the first, and create the folder with a plain mkdir
# so an existing name - a link included - is an error.
if [ -L "$OUTPUT_BASE" ]; then
    printf '%s\n' "[x] FATAL: output base $OUTPUT_BASE is a symbolic link; evidence is not written through links. Pass the real path." >&2
    exit 1
fi
if [ ! -e "$OUTPUT_BASE" ]; then
    mkdir -p "$OUTPUT_BASE" 2>/dev/null || { printf '%s\n' "[x] FATAL: cannot create output base $OUTPUT_BASE" >&2; exit 1; }
elif [ "$OUTPUT_BASE" = "/tmp/forensic" ] && [ "$(stat -c %u "$OUTPUT_BASE" 2>/dev/null)" != "$(id -u)" ]; then
    printf '%s\n' "[x] FATAL: $OUTPUT_BASE exists and is owned by another account; refusing to write evidence there. Use --output." >&2
    exit 1
fi
TATAR_TMP="$(mktemp -d 2>/dev/null)" || { printf '%s\n' "[x] FATAL: cannot create a temporary directory" >&2; exit 1; }
trap cleanup_tmp EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP
if ! mkdir "$OUTDIR" 2>/dev/null; then
    printf '%s\n' "[x] FATAL: cannot create output dir $OUTDIR (it may already exist)" >&2
    exit 1
fi
REPORT="$OUTDIR/TATAR_Report_${HOSTN}_${STAMP}.txt"
EXECLOG="$OUTDIR/tatar.log"
FINDINGS_FILE="$(mktmp)"; RULES_MAP="$(mktmp)"; STATS_FILE="$(mktmp)"; LIMITS_FILE="$(mktmp)"

execlog "INFO" "$TOOL_DISPLAY v$VERSION starting on $HOSTN as $(id -un) (root=$IS_ROOT, silent=$SILENT)"
execlog "INFO" "CaseId='$CASE_ID' Examiner='$EXAMINER' OutDir=$OUTDIR"
execlog "INFO" "Modules selected: $TO_RUN"
[ "$IS_ROOT" = false ] && add_note "Not running as root: every module that needs privilege collected less than its section header claims."
# A mismatch is a counted error (exit 2): the run goes on, because stopping
# would leave the responder with nothing, but the report says the collector
# was not the released file.
execlog "INFO" "Self check: $SELF_CHECK"
if [ "$SELF_CHECK_BAD" -eq 1 ]; then c_out "[!] SELF CHECK FAILED: $SELF_CHECK"; add_err "Self check failed: $SELF_CHECK"; fi
[ -n "$FREE_NOTE" ] && { c_out "[!] $FREE_NOTE"; add_note "$FREE_NOTE"; }
[ -n "$TEST_BIN_NOTE" ] && { c_out "[!] $TEST_BIN_NOTE"; add_note "$TEST_BIN_NOTE"; }
# bounded() runs a helper under timeout(1) when the host has it. Without it
# every external command runs with no time limit, and the run must say so
# instead of reporting bounded steps it did not bound.
have timeout || add_note "timeout(1) is not installed: external commands ran without a time limit, so one that hangs stops the run"
# Evidence is private (umask 077, chmod go-rwx). A FAT32/exFAT stick takes its
# permissions from the mount options instead, and chmod there fails or does
# nothing - silently, because its errors go to /dev/null. Check what the folder
# really is, and say so when it is readable by others: it holds command lines,
# accounts and browser metadata.
chmod go-rwx "$OUTDIR" 2>/dev/null
_perm="$(stat -c %a "$OUTDIR" 2>/dev/null)"
_fs="$(stat -f -c %T "$OUTDIR" 2>/dev/null)"
case "$_perm" in
    ''|*00) ;;
    *)  add_note "the evidence folder could NOT be made private${_fs:+ on this $_fs volume} (mode $_perm): other users of this machine can read the collected evidence; collect to an ext4 or XFS drive, or encrypt the folder after collection"
        c_out "[!] Evidence folder is NOT private (mode $_perm${_fs:+, $_fs}). Prefer an ext4/XFS drive or encrypt it afterwards." ;;
esac
unset _perm _fs

{
    echo "$TOOL_DISPLAY v$VERSION - Collection Report"
    echo "Host        : $HOSTN"
    echo "Case ID     : $CASE_ID"
    echo "Examiner    : $EXAMINER"
    echo "Started     : $(iso)"
    echo "Root        : $IS_ROOT"
    echo "Modules     : $TO_RUN"
    echo "OutputDir   : $OUTDIR"
} > "$REPORT"

START_ISO="$(iso)"; START_EPOCH="$(date +%s)"
detect_environment
execlog "INFO" "Environment: virt=$ENV_VIRT container=$ENV_CONTAINER runtime=$ENV_RUNTIME secmod=$ENV_SECMOD"
# An allowlist / IOC path that cannot be read used to be skipped in silence.
# That is the worst failure mode a triage tool has: the analyst reads "no active
# findings" believing their feed was applied, when it never ran. Say so loudly,
# before the collection, and make it count towards the exit code.
for _spec in "Allowlist:$ALLOWLIST" "IOC file:$IOCFILE"; do
    _name="${_spec%%:*}"; _path="${_spec#*:}"
    [ -n "$_path" ] || continue
    if [ -r "$_path" ]; then
        execlog "INFO" "$_name will be applied: $_path"
        # A feed or allowlist that is readable but unusable (not JSON, not an object, or an
        # IOC feed holding no indicator) used to apply nothing without a word: the same silent
        # no-op as an unreadable path, most often a half-written file. Say so and count it
        # towards the exit code.
        _why="$(feed_problem "$_path" "$_name")"
        if [ -n "$_why" ]; then
            c_out "[!] $_name NOT USABLE: $_why: $_path"
            c_out "    It will NOT be applied. Fix the file and re-run."
            add_err "$_name is not usable ($_why), so it was NOT applied: $_path"
        elif ! have python3; then
            # Passing the shell checks is not the same as being valid JSON, and
            # the operator should not read "WILL be applied" as "was parsed".
            add_note "$_name was checked without python3: only the shallow checks ran (is it a JSON object, does an IOC feed hold indicators), so a malformed JSON body would not have been caught: $_path"
        fi
    else
        c_out "[!] $_name NOT READABLE: $_path"
        c_out "    It will NOT be applied. Fix the path and re-run."
        add_err "$_name not readable, so it was NOT applied: $_path"
    fi
done
unset _spec _name _path _why

# Same class of quiet no-op: an unknown option was a console-only warning, which
# --silent swallowed completely - a cron run with a misspelled flag looked
# identical to a clean one and still exited 0. Log it and make it count.
for u in $UNKNOWN; do add_err "Unknown option ignored: $u"; done

if on_root_fs; then
    c_out "[!] WARNING: $(root_fs_note). Writing evidence there can overwrite deleted-file evidence. Prefer external media that is already mounted."
    add_note "$(root_fs_note); prefer external media that is already mounted."
fi

c_out "  HOST      $HOSTN   CASE  ${CASE_ID:--}"
if [ "$IS_ROOT" = true ]; then c_out "  ADMIN     root"; else c_out "  ADMIN     LIMITED   ! run as root for full coverage"; fi
c_out "  EVIDENCE  $OUTDIR   MODE  read-only"
c_out "  ENV       virt=$ENV_VIRT container=$ENV_CONTAINER runtime=$ENV_RUNTIME secmod=$ENV_SECMOD"
c_out " ------------------------------------------------------------------------------"

I=0; N=$(echo $TO_RUN | wc -w); RAN=0; SKIPPED=""; MODSTATUS=""
for m in $TO_RUN; do
    I=$((I+1))
    if ! grep -q " $m " <<< " $MOD_NAMES "; then
        # A misspelled module name must never read as "collected and empty".
        c_out "[!] Unknown module: $m"
        SKIPPED="$SKIPPED $m"
        MODSTATUS="$MODSTATUS $m:skipped:0:0"
        add_err "Unknown module requested, nothing was collected for it: $m"
        continue
    fi
    _fill=$(( (I * 20 + N / 2) / N )); _bar=""; _k=0
    while [ "$_k" -lt 20 ]; do if [ "$_k" -lt "$_fill" ]; then _bar="${_bar}#"; else _bar="${_bar}-"; fi; _k=$((_k+1)); done
    c_out_nonl "$(printf '  [%s] %2d/%d  %-13s  ' "$_bar" "$I" "$N" "$m")"
    execlog "START" "module $m ($I/$N)"
    CURRENT_MODULE="$m"
    err_before=$ERROR_COUNT; mstart=$(date +%s)
    run_module "$m"; rc=$?; RAN=$((RAN+1))
    secs=$(( $(date +%s) - mstart ))
    # summary.txt tells the analyst to grep tatar.log for FAILED. Until now no
    # FAILED line could ever be written on Linux, so a module that produced none
    # of its evidence read as a clean run. Every m_* returns a deliberate status
    # (0 = artifact produced, 1 = primary artifact NOT produced), 99 = no such
    # module, which the check above already handled.
    if [ "$rc" -ne 0 ] && [ "$rc" -ne 99 ]; then
        execlog "FAILED" "module $m exited $rc after ${secs}s - its primary artifact was NOT collected"
        add_err "module $m did not produce its primary artifact (exit $rc)"
    elif [ "$ERROR_COUNT" -gt "$err_before" ]; then
        execlog "WARN" "module $m finished in ${secs}s with $((ERROR_COUNT-err_before)) error(s)"
    else
        execlog "OK" "module $m finished in ${secs}s"
    fi
    # How the module ended, for summary.json moduleStatus. Entries are
    # name:status:seconds:errors, space separated (module names have no colon).
    mstat=ok
    if [ "$rc" -ne 0 ] && [ "$rc" -ne 99 ]; then mstat=failed
    elif [ "$ERROR_COUNT" -gt "$err_before" ]; then mstat=warn; fi
    MODSTATUS="$MODSTATUS $m:$mstat:$secs:$((ERROR_COUNT-err_before))"
    c_out "$(printf '%-6s %ss' "$mstat" "$secs")"
done

if [ "$RAN" -eq 0 ]; then c_out "[x] No valid modules were run."; execlog "FATAL" "No valid modules were run."; exit 1; fi

c_out " ------------------------------------------------------------------------------"; c_out "  Finalizing (summary, metadata, manifest)..."
END_ISO="$(iso)"; DUR=$(( $(date +%s) - START_EPOCH ))

SELF="$0"; SELF_HASH="$(sha256sum "$SELF" 2>/dev/null | awk '{print $1}')"
{
    echo "=== CHAIN OF CUSTODY ==="
    echo "Case ID      : $CASE_ID"
    echo "Examiner     : $EXAMINER"
    echo "Host         : $HOSTN"
    echo "Started      : $START_ISO"
    echo "Finished     : $END_ISO"
    echo "Time zone    : $(date +%Z) (UTC$(date +%:z))"
    echo "Clock        : host clock; not compared with an external time source (the tool is offline)"
    echo "Duration     : ${DUR}s"
    echo "Script       : $SELF"
    echo "Script SHA256: $SELF_HASH"
    echo "Tool         : $TOOL_DISPLAY v$VERSION"
    san_into _cp "$TATAR_CALLER_PATH"
    echo "Search path  : $PATH (the caller's was: $_cp)"
} > "$OUTDIR/chain_of_custody.txt"

execlog "INFO" "Writing summary.txt / summary.json"
write_summary "$START_ISO" "$END_ISO" "$TO_RUN" "$IS_ROOT" "$DUR" "$SKIPPED"

# The report trailer has to be written BEFORE the manifest hashes the report:
# appending to an already-hashed file left one entry permanently wrong, so
# `sha256sum -c manifest_sha256.txt` failed on every single run.
printf '\n=== Collection finished: %s ===\n' "$END_ISO" >> "$REPORT"

# Before the manifest, so ARTIFACTS.md is itself hashed.
write_artifact_index

# Text the tool generated is made safe to read in a terminal, and the whole set
# is made private, BEFORE the manifest hashes it. Verbatim host files stay as is.
for _f in "$REPORT" "$OUTDIR/summary.txt" "$OUTDIR/paste.txt" "$OUTDIR/ARTIFACTS.md" "$OUTDIR/timeline.csv" "$OUTDIR/chain_of_custody.txt"; do
    sanitize_file "$_f"
done
unset _f
chmod -R go-rwx "$OUTDIR" 2>/dev/null

MANIFEST="$OUTDIR/manifest_sha256.txt"
( cd "$OUTDIR" && find . -type f ! -name 'manifest_sha256.txt' ! -name 'tatar.log' -exec sha256sum {} \; ) > "$MANIFEST" 2>/dev/null
execlog "INFO" "Manifest written: $MANIFEST"
# The manifest cannot hash itself, so its own digest is the one number an
# analyst has to carry out of band: print it, log it, and leave it beside the
# manifest in sha256sum format (`sha256sum -c manifest_sha256.txt.sha256`).
MH="$(sha256sum "$MANIFEST" 2>/dev/null | awk '{print $1}')"
if [ -n "$MH" ]; then
    printf '%s  manifest_sha256.txt\n' "$MH" > "$OUTDIR/manifest_sha256.txt.sha256"
    execlog "INFO" "Manifest SHA-256: $MH"
    c_out "  Manifest SHA-256: $MH"
else
    add_err "Could not hash manifest_sha256.txt"
fi

if [ "$IS_ROOT" = true ] && [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != "root" ]; then
    c_out "[i] The evidence folder is private to root. To read it as $SUDO_USER: sudo chown -R $SUDO_USER \"$OUTDIR\""
fi

if [ "$COMPRESS" -eq 1 ]; then
    ARCHIVE="$OUTPUT_BASE/TATAR_${HOSTN}_${STAMP}.tar.gz"
    if tar -czf "$ARCHIVE" -C "$OUTPUT_BASE" "${HOSTN}_${STAMP}" 2>/dev/null; then
        sha256sum "$ARCHIVE" 2>/dev/null | awk '{print $1}' > "${ARCHIVE}.sha256.txt"
        execlog "INFO" "Archive created + hashed: $ARCHIVE"
        c_out "[i] Archive: $ARCHIVE"
    else
        add_err "Compression failed"; c_out "[!] Compression failed"
    fi
fi

# Active High findings, read back from findings.json (the IOC pass can raise one after the modules).
# Without python3: each finding object starts with {"id":, which host text
# cannot fake because json_escape escapes its quotes.
ACTIVE_HIGH="$(awk 'BEGIN { RS = "[{]\"id\":" } NR > 1 && /"severity":"High"/ && /"suppressed":false/ { n++ } END { print n + 0 }' "$OUTDIR/findings.json" 2>/dev/null)"
ACTIVE_CORR_HIGH="$(awk 'BEGIN { RS = "[{]\"id\":" } NR > 1 && /"severity":"High"/ && /"suppressed":false/ && /"relatedIds":\["/ { n++ } END { print n + 0 }' "$OUTDIR/findings.json" 2>/dev/null)"
EXIT_CODE="$(run_exit_code "$ERROR_COUNT" "$FAIL_ON" "${ACTIVE_HIGH:-0}" "${ACTIVE_CORR_HIGH:-0}")"
# Read back from findings.json: FINDINGS_FILE holds what the modules raised and misses what the
# IOC feed and the correlation added afterwards.
FCOUNT="$(sed -n 's/^  "findingsCount": \([0-9][0-9]*\),.*/\1/p' "$OUTDIR/findings.json" 2>/dev/null | head -n1)"
[ -n "$FCOUNT" ] || FCOUNT=$( [ -s "$FINDINGS_FILE" ] && wc -l < "$FINDINGS_FILE" || echo 0 )
execlog "INFO" "Run complete. Findings: $FCOUNT | Errors: $ERROR_COUNT | Exit code: $EXIT_CODE"

rm -f "$FINDINGS_FILE" "$RULES_MAP" "$STATS_FILE" 2>/dev/null

c_out " =============================================================================="
ATTN="$(sed -n 's/^  "attentionCount": \([0-9][0-9]*\),.*/\1/p' "$OUTDIR/summary.json" 2>/dev/null | head -n1)"
NORMN="$(sed -n 's/^  "usuallyNormalCount": \([0-9][0-9]*\),.*/\1/p' "$OUTDIR/summary.json" 2>/dev/null | head -n1)"
if [ -n "$ATTN" ] && [ -n "$NORMN" ]; then
    c_out "  DONE      $RAN/$N modules   ${DUR}s   $ATTN need attention, $NORMN usually normal   errors $ERROR_COUNT   exit $EXIT_CODE"
else
    c_out "  DONE      $RAN/$N modules   ${DUR}s   $FCOUNT lead(s) for review   errors $ERROR_COUNT   exit $EXIT_CODE"
fi
[ -n "${RUN_VERDICT:-}" ] && c_out "  VERDICT   $RUN_VERDICT"
[ "$IS_ROOT" = false ] && c_out "  ADMIN     limited run: unreadable files and some logs were skipped"
c_out "  REPORT    $REPORT"
c_out "  SUMMARY   $OUTDIR/summary.txt"
c_out "  NEXT      open viewer.html on the analyst machine, then load summary.json"
c_out "  Findings are review leads, not verdicts. Encrypt & handle output per policy."
exit $EXIT_CODE
