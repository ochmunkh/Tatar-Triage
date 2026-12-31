#!/usr/bin/env bash
#
# TATAR Triage Toolkit - contract tests (Linux edition).
#
# Black-box: runs the collector with controlled allowlist / IOC fixtures and
# asserts the OUTPUT CONTRACT (summary.json). Nothing here depends on the
# collector's internals, so the tests survive refactors.
#
# Run from the repo root:   bash tests/run-tests.sh
# Exit code: 0 = all assertions passed, 1 = at least one failed.

set -o pipefail 2>/dev/null || true

HERE="$(cd "$(dirname "$0")" && pwd)"
COLLECTOR="${COLLECTOR:-$HERE/../linux/tatar-linux.sh}"
FIXTURES="$HERE/fixtures"
MODULES="${MODULES:-sysinfo,network,users}"
EXITFILE="/tmp/tatar-test-exit-$$"   # run_collector runs in a subshell, so the exit code travels via this file

PASS=0
FAIL=0

check() {  # check NAME CONDITION_RESULT [DETAIL]
    if [ "$2" = "1" ]; then
        PASS=$((PASS+1)); printf '  PASS  %s\n' "$1"
    else
        FAIL=$((FAIL+1)); printf '  FAIL  %s  %s\n' "$1" "${3:-}"
    fi
}

check_exit() {  # check_exit LABEL CODE
    case "$2" in
        0|2) check "$1 : exit code is 0 or 2" 1 ;;
        *)   check "$1 : exit code is 0 or 2" 0 "got ${2:-<none>}" ;;
    esac
}

have_python() { command -v python3 >/dev/null 2>&1; }

run_collector() {  # run_collector LABEL [extra args...] -> echoes the output dir
    local label="$1"; shift
    local root="/tmp/tatar-test-$label-$$"
    rm -rf "$root"
    bash "$COLLECTOR" --modules "$MODULES" --silent --output "$root" "$@" >/dev/null 2>&1
    printf '%s' "$?" > "$EXITFILE"
    find "$root" -mindepth 1 -maxdepth 1 -type d 2>/dev/null | head -n1
}

# ---- the output contract every run must satisfy ------------------------------
assert_contract() {  # assert_contract SUMMARY_JSON LABEL
    local j="$1" label="$2"
    if [ ! -s "$j" ]; then check "$label : summary.json exists" 0 "missing"; return; fi
    check "$label : summary.json exists" 1

    python3 - "$j" "$label" "$HERE/../schema/summary.schema.json" "$COLLECTOR" <<'PY'
import json, sys
path, label, schema_path = sys.argv[1], sys.argv[2], sys.argv[3]
collector_path = sys.argv[4] if len(sys.argv) > 4 else ""
ok = fail = 0
def check(name, cond, detail=""):
    global ok, fail
    if cond: ok += 1; print("  PASS  %s" % name)
    else:    fail += 1; print("  FAIL  %s  %s" % (name, detail))

try:
    s = json.load(open(path, encoding="utf-8"))
except Exception as e:
    print("  FAIL  %s : summary.json parses  %s" % (label, e))
    sys.exit(1)

check("%s : summary.json parses" % label, True)
check("%s : schemaVersion is 1.11" % label, s.get("schemaVersion") == "1.11", s.get("schemaVersion"))
ms = s.get("moduleStatus")
check("%s : moduleStatus lists every module in modulesRun" % label, isinstance(ms, list) and set(s.get("modulesRun", [])) <= set(e.get("module") for e in ms), ms)
check("%s : moduleStatus entries are well formed" % label, isinstance(ms, list) and all(e.get("status") in ("ok","warn","failed","skipped") and isinstance(e.get("seconds"), (int, float)) and isinstance(e.get("errors"), int) for e in ms), ms)
import re, os
check("%s : version is SemVer" % label, bool(re.match(r"^\d+\.\d+\.\d+$", str(s.get("version")))), s.get("version"))
check("%s : platform is linux" % label, s.get("platform") == "linux", s.get("platform"))

check("%s : findings key present" % label, "findings" in s)
f = s.get("findings")
check("%s : findings is a list, never null" % label, isinstance(f, list), type(f).__name__)
if not isinstance(f, list):
    sys.exit(1 if fail else 0)

a, sup = s.get("activeFindingsCount"), s.get("suppressedCount")
check("%s : counts add up (active + suppressed = findings)" % label,
      isinstance(a, int) and isinstance(sup, int) and a + sup == len(f),
      "active=%s suppressed=%s findings=%d" % (a, sup, len(f)))
check("%s : findingsCount matches array" % label, s.get("findingsCount") == len(f),
      "%s vs %d" % (s.get("findingsCount"), len(f)))

# A requested module that never ran must be visible to the pipeline, not only
# to whoever reads the log.
# A module that collected less than its section header claims must be visible
# to the pipeline, not only to whoever opens the log. Asserted unconditionally:
# guarding it with "if the key exists" is the silent-skip shape this suite
# keeps catching.
lim = s.get("moduleLimitations")
check("%s : moduleLimitations is a list, never null" % label, isinstance(lim, list), type(lim).__name__)
bad_lim = [repr(x) for x in (lim if isinstance(lim, list) else [])
           if not isinstance(x, dict) or not str(x.get("limitation", "")).strip()]
check("%s : every limitation says what was not done" % label, not bad_lim, ",".join(bad_lim))

check("%s : modulesSkipped key present" % label, "modulesSkipped" in s)
skipped = s.get("modulesSkipped")
check("%s : modulesSkipped is a list, never null" % label, isinstance(skipped, list), type(skipped).__name__)
check("%s : nothing was skipped for a valid module list" % label, skipped == [], ",".join(map(str, skipped or [])))

# summary.json is the cross-platform contract: a counter is a NUMBER on every
# platform and uses the one canonical key the schema names for that concept.
st = s.get("stats")
check("%s : stats is an object" % label, isinstance(st, dict), type(st).__name__)
if isinstance(st, dict):
    quoted = sorted(k for k, v in st.items() if isinstance(v, str) and v.strip().lstrip("-").isdigit())
    check("%s : stats counters are JSON numbers, not strings" % label, not quoted, ",".join(quoted))
    canon = None
    try:
        canon = json.load(open(schema_path, encoding="utf-8"))["properties"]["stats"]["x-canonicalStatKeys"]
    except Exception as e:
        check("%s : the schema declares x-canonicalStatKeys" % label, False, str(e))
    if canon:
        drifted = sorted(k for k in st if k not in canon)
        check("%s : every stats key is the canonical cross-platform spelling" % label, not drifted, ",".join(drifted))

if f:
    ids = [x.get("id") for x in f]
    check("%s : finding ids unique" % label, len(set(ids)) == len(ids), ",".join(map(str, ids)))
    check("%s : finding ids well formed" % label,
          all(re.match(r"^TTR-F-\d{3,}$", str(i)) for i in ids))
    required = ("id", "severity", "category", "message", "confidence", "suppressed", "iocMatch")
    missing = ["%s:%s" % (x.get("id"), k) for x in f for k in required if k not in x]
    check("%s : v2 fields on every finding" % label, not missing, ",".join(missing))
    # ruleId: the stable id of the check, listed in schema/rules.json for this edition.
    try:
        listed = {r["id"] for r in json.load(open(os.path.join(os.path.dirname(schema_path), "rules.json"), encoding="utf-8"))["rules"] if r.get("edition") == "linux"}
    except Exception:
        listed = set()
    bad_rid = ["%s:%s" % (x.get("id"), x.get("ruleId")) for x in f if x.get("ruleId") not in listed]
    check("%s : every finding carries a ruleId listed for this edition" % label, not bad_rid, ",".join(bad_rid))
    bad_rel = [str(x.get("id")) for x in f if not isinstance(x.get("relatedIds"), list) or any(r not in ids for r in x.get("relatedIds"))]
    check("%s : relatedIds on every finding name findings in this document" % label, not bad_rel, ",".join(bad_rel))
    bad_sev = [x.get("severity") for x in f if x.get("severity") not in ("High", "Review")]
    check("%s : severity is High or Review" % label, not bad_sev, ",".join(map(str, bad_sev)))
    # 0.85 is the evidence-correlation rung: two findings from different
    # modules named the same path. The ladder is 0.4 Review, 0.7 High,
    # 0.85 correlated, 0.95 IOC-confirmed.
    bad_conf = ["%s=%s" % (x.get("id"), x.get("confidence")) for x in f
                if float(x.get("confidence", -1)) not in (0.4, 0.7, 0.85, 0.95)]
    check("%s : confidence from the fixed set" % label, not bad_conf, ",".join(bad_conf))
    # A correlated finding must SAY which rule correlated it, otherwise 0.85 is
    # an unexplained number an analyst cannot audit.
    bad_corr = [x.get("id") for x in f
                if float(x.get("confidence", -1)) == 0.85
                and "COR-" not in str(x.get("confidenceReason", ""))]
    check("%s : a correlated finding names its correlation rule" % label,
          not bad_corr, ",".join(map(str, bad_corr)))
    # Correlation links findings; it must never merge or invent one, so a
    # correlated finding still carries the severity its module gave it.
    bad_csev = [x.get("id") for x in f
                if float(x.get("confidence", -1)) == 0.85
                and x.get("severity") not in ("High", "Review")]
    check("%s : a correlated finding keeps a collector severity" % label,
          not bad_csev, ",".join(map(str, bad_csev)))
    bad_ioc = [x.get("id") for x in f if x.get("iocMatch") not in (False, "false", None)
               and (x.get("severity") != "High" or float(x.get("confidence", 0)) != 0.95
                    or x.get("suppressed") in (True, "true"))]
    check("%s : IOC hit implies High/0.95/active" % label, not bad_ioc, ",".join(map(str, bad_ioc)))
    bad_sup = [x.get("id") for x in f if x.get("suppressed") in (True, "true")
               and not str(x.get("suppressReason", "")).strip()]
    check("%s : suppressed findings carry a reason" % label, not bad_sup, ",".join(map(str, bad_sup)))

    # --- schema 1.3 evidence fields -------------------------------------
    # Every one of these is REQUIRED to be present on every finding even
    # though the schema marks them optional: optional is the promise to a
    # consumer, not a licence for the producer to skip them. A field that is
    # there nine times out of ten is worse than no field, because a
    # downstream rule written against it fails on the tenth.
    # artifactClass is what a suppression or IOC rule aims at, so a finding
    # without one is a finding no rule can target precisely.
    bad_ac = [x.get("id") for x in f if not str(x.get("artifactClass", "")).strip()]
    check("%s : every finding carries an artifactClass" % label, not bad_ac, ",".join(map(str, bad_ac)))
    # The vocabulary is LIFTED from the collector, deliberately: a harness
    # carrying its own copy would pass while the shipped list was broken.
    src = open(collector_path, encoding="utf-8").read() if collector_path else ""
    mv = re.search(r'^ARTIFACT_CLASSES="([^"]*)"', src, re.M)
    vocab = set(mv.group(1).split()) if mv else set()
    bad_v = ["%s=%s" % (x.get("id"), x.get("artifactClass")) for x in f
             if x.get("artifactClass") and x.get("artifactClass") not in vocab]
    check("%s : artifactClass comes from the declared vocabulary" % label, not bad_v, ",".join(bad_v))
    v13 = ("confidenceReason", "iocIndicator", "module", "collected_at", "paths")
    missing13 = ["%s:%s" % (x.get("id"), k) for x in f for k in v13 if k not in x]
    check("%s : schema 1.3 fields on every finding" % label, not missing13, ",".join(missing13))

    bad_paths = [x.get("id") for x in f if not isinstance(x.get("paths"), list)]
    check("%s : paths is a list, never null" % label, not bad_paths, ",".join(map(str, bad_paths)))

    # paths[] is what the allowlist engine can reach. If a finding is
    # suppressed by a path/publisher/hash rule it must name at least one
    # path, or the suppression cannot be audited at all.
    unauditable = [x.get("id") for x in f
                   if x.get("suppressed") in (True, "true")
                   and str(x.get("suppressReason", "")).startswith(("allowlist path", "owned by", "signed:"))
                   and not (x.get("paths") or [])]
    check("%s : a path-based suppression names the paths it covers" % label,
          not unauditable, ",".join(map(str, unauditable)))

    bad_cr = [x.get("id") for x in f if not str(x.get("confidenceReason", "")).strip()]
    check("%s : every finding says why it has that confidence" % label, not bad_cr, ",".join(map(str, bad_cr)))

    # The indicator and the flag have to agree in BOTH directions: an
    # iocIndicator on a finding with iocMatch false would be a lie, and an
    # IOC hit with no indicator is the gap 1.3 exists to close.
    bad_ind = ["%s(match=%s,ind=%r)" % (x.get("id"), x.get("iocMatch"), x.get("iocIndicator"))
               for x in f
               if bool(x.get("iocMatch") in (True, "true")) != bool(str(x.get("iocIndicator", "")).strip())]
    check("%s : iocIndicator is set exactly when iocMatch is true" % label, not bad_ind, ",".join(bad_ind))

    bad_mod = [x.get("id") for x in f if not str(x.get("module", "")).strip()]
    check("%s : every finding names the module that raised it" % label, not bad_mod, ",".join(map(str, bad_mod)))

    # Asserted against the RAW document, which is what a SIEM ingests - the
    # Windows half has to do this because pwsh rewrites ISO strings into
    # [datetime] objects, and the two editions are held to one contract, so
    # this edition reads the file the same way. Counting the occurrences also
    # means a finding that omits the field cannot pass by being invisible.
    raw = open(path, encoding="utf-8").read()
    ts_vals = re.findall(r'"collected_at"\s*:\s*"([^"]*)"', raw)
    check("%s : collected_at present in the raw document" % label, len(ts_vals) == len(f),
          "found %d for %d finding(s)" % (len(ts_vals), len(f)))
    bad_ts = [v for v in ts_vals if not re.match(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$", v)]
    check("%s : collected_at is ISO 8601 UTC" % label, not bad_ts, ",".join(bad_ts))

    # Mirrors the Windows harness, where a malformed assertion once ERRORED
    # instead of running and the suite still printed "0 failed". Here an
    # exception aborts the block, so this line is only reached - and only
    # printed - when every assertion above actually ran.
    # The document a SIEM ingests has to START with the JSON. A UTF-8 BOM is
    # not valid JSON text to a strict parser - json.load refuses the file - and
    # it is exactly what Out-File -Encoding UTF8 produces on Windows PowerShell
    # 5.1 while producing nothing on pwsh 7. Asserted on both editions so the
    # one that cannot hit it still states the rule.
    with open(path, "rb") as fh:
        first = fh.read(3)
    check("%s : the document has no UTF-8 BOM" % label, first[:3] != b"\xef\xbb\xbf",
          "starts with %r" % (first,))

    # One timestamp format, document-wide. The two editions disagreed until 1.4
    # (local time with an offset on Windows, Z on Linux) and a 1.3 document
    # carried both shapes at once, so this is asserted on the producer rather
    # than left to the consumer to normalise.
    ts_bad = ["%s=%r" % (k, s.get(k)) for k in ("started", "finished", "generated")
              if k in s and not re.match(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$", str(s.get(k)))]
    check("%s : started/finished/generated are ISO 8601 UTC" % label, not ts_bad, ",".join(ts_bad))

    check("%s : every contract check ran without an error" % label, True)

sys.exit(1 if fail else 0)
PY
    if [ $? -eq 0 ]; then PASS=$((PASS+1)); else FAIL=$((FAIL+1)); fi
}

ioc_finding_count() {  # ioc_finding_count SUMMARY_JSON
    python3 -c '
import json,sys
try: s=json.load(open(sys.argv[1],encoding="utf-8"))
except Exception: print(-1); raise SystemExit
f=s.get("findings") or []
print(sum(1 for x in f if x.get("category")=="ioc" or x.get("iocMatch") in (True,"true")))' "$1" 2>/dev/null || echo -1
}

printf '\nTATAR Triage - Linux contract tests\n'
printf 'collector: %s\n\n' "$COLLECTOR"

if ! have_python; then
    printf 'python3 is required for the assertions (the collector itself does not need it).\n'
    exit 1
fi

# T0 - findings.json is a published integration surface. If its schema and
#      summary.json's schema describe different finding shapes, a SOAR
#      integration and a dashboard are held to different contracts.
printf 'T0  the two published schemas describe the same finding\n'
python3 - "$HERE/../schema/summary.schema.json" "$HERE/../schema/findings.schema.json" <<'PY'
import json, sys
a = json.load(open(sys.argv[1], encoding="utf-8"))
b = json.load(open(sys.argv[2], encoding="utf-8"))
if json.dumps(a["properties"]["findings"], sort_keys=True) != json.dumps(b["properties"]["findings"], sort_keys=True):
    print("  FAIL  T0 : the findings[] definition differs between the two schemas")
    sys.exit(1)
for k in ("findingsCount", "activeFindingsCount", "suppressedCount"):
    for name, sch in (("summary", a), ("findings", b)):
        if k not in sch["properties"]:
            print("  FAIL  T0 : %s is not declared in %s.schema.json" % (k, name))
            sys.exit(1)
print("  PASS  T0 : both schemas declare the same findings[] and the same counts")
PY
if [ $? -eq 0 ]; then PASS=$((PASS+1)); else FAIL=$((FAIL+1)); fi

# T1 - baseline run
printf '\nT1  baseline run (no allowlist, no IOC)\n'
D1="$(run_collector t1)"; E1="$(cat "$EXITFILE" 2>/dev/null)"
check_exit T1 "$E1"
# The two documents one run writes must agree about which schema they are.
# v1.5.0 shipped with summary.json saying 1.5 and findings.json still saying
# 1.4: both validated, because the schema accepts either, and both harnesses
# only ever looked at summary.json.
assert_same_schema() {  # assert_same_schema DIR LABEL
    local a b
    a=$(python3 -c "import json;print(json.load(open('$1/summary.json'))['schemaVersion'])" 2>/dev/null)
    b=$(python3 -c "import json;print(json.load(open('$1/findings.json'))['schemaVersion'])" 2>/dev/null)
    check "$2 : summary.json and findings.json declare the same schemaVersion" \
          "$([ -n "$a" ] && [ "$a" = "$b" ] && echo 1 || echo 0)" "summary=$a findings=$b"
}

assert_contract "$D1/summary.json" "T1"
assert_same_schema "$D1" "T1"
N1="$(ioc_finding_count "$D1/summary.json")"
[ "$N1" = "0" ] && check "T1 : no IOC findings without an IOC feed" 1 || check "T1 : no IOC findings without an IOC feed" 0 "got $N1"
# summary.txt tells the analyst to grep the log for FAILED. A module that ends
# on a grep with no match must not be reported as a failed collection.
NF1="$(grep -c 'FAILED' "$D1/tatar.log" 2>/dev/null)"
[ "${NF1:-0}" = "0" ] && check "T1 : a healthy run logs no FAILED module" 1 || check "T1 : a healthy run logs no FAILED module" 0 "got $NF1"
NOK1="$(grep -c '\[OK' "$D1/tatar.log" 2>/dev/null)"
[ "${NOK1:-0}" -ge 3 ] 2>/dev/null && check "T1 : every selected module logged its status" 1 || check "T1 : every selected module logged its status" 0 "OK lines: $NOK1"
# The manifest is the chain-of-custody artifact: if a standard tool cannot
# verify it, it is decoration. It used to hash the report BEFORE the collector
# appended its last line, so this check failed on every run.
if [ -s "$D1/manifest_sha256.txt" ] && command -v sha256sum >/dev/null 2>&1; then
    if ( cd "$D1" && sha256sum -c manifest_sha256.txt >/dev/null 2>&1 ); then
        check "T1 : the manifest verifies with sha256sum -c" 1
    else
        check "T1 : the manifest verifies with sha256sum -c" 0 "$( cd "$D1" && sha256sum -c manifest_sha256.txt 2>&1 | grep -v ': OK$' | head -n2 | tr '\n' ' ' )"
    fi
else
    check "T1 : the manifest verifies with sha256sum -c" 0 "manifest missing or sha256sum unavailable"
fi
# The manifest cannot hash itself, so its digest is written beside it in
# sha256sum format and must verify the manifest.
if [ -s "$D1/manifest_sha256.txt.sha256" ] && ( cd "$D1" && sha256sum -c manifest_sha256.txt.sha256 >/dev/null 2>&1 ); then
    check "T1 : manifest_sha256.txt.sha256 verifies the manifest" 1
else
    check "T1 : manifest_sha256.txt.sha256 verifies the manifest" 0 "sidecar missing or wrong"
fi

# T2 - partial IOC tokens must NOT match:
#      127.0.0  is a prefix of 127.0.0.1 ; ocalhost is inside localhost ; ystemd inside systemd
printf '\nT2  IOC feed with partial tokens (must not match)\n'
D2="$(run_collector t2 --ioc "$FIXTURES/ioc-negative.json")"; E2="$(cat "$EXITFILE" 2>/dev/null)"
check_exit T2 "$E2"
assert_contract "$D2/summary.json" "T2"
N2="$(ioc_finding_count "$D2/summary.json")"
[ "$N2" = "0" ] && check "T2 : partial IOC tokens raise no finding" 1 || check "T2 : partial IOC tokens raise no finding" 0 "got $N2"

# T3 - a whole token that is certainly present
printf '\nT3  IOC feed with a whole token (must match)\n'
D3="$(run_collector t3 --ioc "$FIXTURES/ioc-positive.json" --caseid TATAR-IOC-PROBE-4711)"
assert_contract "$D3/summary.json" "T3"
N3="$(ioc_finding_count "$D3/summary.json")"
[ "$N3" -ge 1 ] 2>/dev/null && check "T3 : whole IOC token is detected" 1 || check "T3 : whole IOC token is detected" 0 "got $N3"

# T4 - malformed inputs: warn and carry on, never crash
printf '\nT4  malformed allowlist and IOC files\n'
D4="$(run_collector t4 --allowlist "$FIXTURES/allowlist-malformed.json" --ioc "$FIXTURES/ioc-malformed.json")"; E4="$(cat "$EXITFILE" 2>/dev/null)"
check_exit T4 "$E4"
assert_contract "$D4/summary.json" "T4"

# T5 - a path that does not exist must NOT be skipped in silence. Reading "no
# active findings" while the IOC feed never ran is the failure mode this whole
# test file exists to prevent, so it is asserted, not assumed.
printf '\nT5  missing allowlist and IOC paths are reported, not ignored\n'
D5="$(run_collector t5 --allowlist "$FIXTURES/does-not-exist.json" --ioc "$FIXTURES/also-missing.json")"; E5="$(cat "$EXITFILE" 2>/dev/null)"
if [ "$E5" = "2" ]; then check "T5 : unreadable feed paths force the error exit code" 1
else check "T5 : unreadable feed paths force the error exit code" 0 "got $E5"; fi
assert_contract "$D5/summary.json" "T5"
N5="$(grep -c 'NOT applied' "$D5/tatar.log" 2>/dev/null || echo 0)"
if [ "${N5:-0}" -ge 2 ]; then check "T5 : the log names both files as NOT applied" 1
else check "T5 : the log names both files as NOT applied" 0 "got $N5"; fi

# T6 - a value-taking flag whose value is missing used to consume the NEXT FLAG
#      (or nothing): `--all --output` left the output base empty and wrote the
#      evidence tree to the filesystem root of the suspect host.
printf '\nT6  a value-taking flag with no value is a usage error\n'
bash "$COLLECTOR" --modules "$MODULES" --silent --output >/dev/null 2>&1
E6a=$?
[ "$E6a" = "1" ] && check "T6 : --output with no value exits 1" 1 || check "T6 : --output with no value exits 1" 0 "got $E6a"
bash "$COLLECTOR" --modules "$MODULES" --silent --output --caseid IR-T6 >/dev/null 2>&1
E6b=$?
[ "$E6b" = "1" ] && check "T6 : --output followed by another flag exits 1" 1 || check "T6 : --output followed by another flag exits 1" 0 "got $E6b"
bash "$COLLECTOR" --all --silent --modules >/dev/null 2>&1
E6c=$?
[ "$E6c" = "1" ] && check "T6 : --modules with no value exits 1" 1 || check "T6 : --modules with no value exits 1" 0 "got $E6c"
HOSTN_T="$(hostname 2>/dev/null | tr ' /' '__')"
if ls -d "/${HOSTN_T}_"* >/dev/null 2>&1; then
    check "T6 : no evidence folder was written to the filesystem root" 0 "found /${HOSTN_T}_*"
else
    check "T6 : no evidence folder was written to the filesystem root" 1
fi

# T7 - an unknown option used to be a console-only warning that --silent
#      swallowed, and an unknown module name only warned: both exited 0, so a
#      run that collected a quarter of what was asked looked clean.
printf '\nT7  unknown option and unknown module are recorded, not swallowed\n'
D7="$(run_collector t7 --tatar-bogus-flag --modules "sysinfo,notamodule")"; E7="$(cat "$EXITFILE" 2>/dev/null)"
if [ "$E7" = "2" ]; then check "T7 : unknown option / module force the error exit code" 1
else check "T7 : unknown option / module force the error exit code" 0 "got $E7"; fi
if grep -q 'tatar-bogus-flag' "$D7/tatar.log" 2>/dev/null; then check "T7 : the log names the unknown option" 1
else check "T7 : the log names the unknown option" 0 "not in tatar.log"; fi
if grep -q 'notamodule' "$D7/tatar.log" 2>/dev/null; then check "T7 : the log names the unknown module" 1
else check "T7 : the log names the unknown module" 0 "not in tatar.log"; fi
S7="$(python3 -c '
import json,sys
try: s=json.load(open(sys.argv[1],encoding="utf-8"))
except Exception: print("ERR"); raise SystemExit
print(",".join(s.get("modulesSkipped") or []))' "$D7/summary.json" 2>/dev/null)"
if [ "$S7" = "notamodule" ]; then check "T7 : summary.json reports the skipped module" 1
else check "T7 : summary.json reports the skipped module" 0 "modulesSkipped=$S7"; fi

# T8 - the preview has to resolve the plan WITHOUT touching the disk: on a
#      forensic collector the first write is itself evidence-destroying.
printf '\nT8  --dry-run resolves the plan and writes nothing\n'
T8ROOT="/tmp/tatar-test-t8-$$"
rm -rf "$T8ROOT"
OUT8="$(bash "$COLLECTOR" --all --dry-run --output "$T8ROOT" --allowlist "$FIXTURES/does-not-exist.json" 2>&1)"; E8=$?
[ "$E8" = "0" ] && check "T8 : --dry-run exits 0" 1 || check "T8 : --dry-run exits 0" 0 "got $E8"
[ ! -e "$T8ROOT" ] && check "T8 : --dry-run creates no output directory" 1 || check "T8 : --dry-run creates no output directory" 0 "$T8ROOT exists"
printf '%s' "$OUT8" | grep -q "$T8ROOT/" && check "T8 : the preview names the resolved output dir" 1 || check "T8 : the preview names the resolved output dir" 0
printf '%s' "$OUT8" | grep -qE '[0-9]+ module\(s\) in this order' && check "T8 : the preview names the module count and order" 1 || check "T8 : the preview names the module count and order" 0
printf '%s' "$OUT8" | grep -q 'NOT READABLE' && check "T8 : the preview reports an unreadable feed before collecting" 1 || check "T8 : the preview reports an unreadable feed before collecting" 0

# T9 - the allowlist engine itself. Every suppression assertion above holds
#      trivially while nothing is suppressed, so nothing proved that a VALID
#      allowlist suppresses anything at all - the whole v1.2 engine could
#      degrade to a no-op and the suite would stay green. Raise a finding on
#      purpose (a process running from /tmp) and require the fixture rule to
#      hide it, with a reason.
printf '\nT9  a valid allowlist actually suppresses a finding\n'
BAIT="/tmp/tatar-allowlist-probe"
# bash, NOT sleep. On a distribution that builds coreutils as a single
# multi-call binary, `sleep` dispatches on argv[0]: copied to another name it
# prints "coreutils: unknown program 'tatar-allowlist-probe'" and exits at
# once. The probe process then never exists, m_process has nothing to flag,
# and this test reported NOFINDING - which reads as "the collector missed it"
# and blames the wrong component entirely. It is exactly the misattributed
# failure this suite exists to prevent, and it took a runner image change to
# expose. bash does not dispatch on its own name.
#
# `sleep 300; :` and not `sleep 300`: bash exec()s a lone external command,
# replacing itself, which would make /proc/PID/exe point at /bin/sleep instead
# of the copy. The trailing no-op keeps bash in the process.
BAIT_SRC="$(command -v bash 2>/dev/null)"
BAIT_PID=""
if [ -n "$BAIT_SRC" ] && cp "$BAIT_SRC" "$BAIT" 2>/dev/null && chmod +x "$BAIT" 2>/dev/null; then
    "$BAIT" -c 'sleep 300; :' & BAIT_PID=$!
    sleep 1
    # The probe has to be RUNNING for this test to mean anything. Asserting it
    # separately is the difference between "the allowlist engine is broken" and
    # "this host would not run the probe" - two findings that need two
    # different people to look at them.
    if kill -0 "$BAIT_PID" 2>/dev/null && [ "$(readlink -f "/proc/$BAIT_PID/exe" 2>/dev/null)" = "$BAIT" ]; then
        check "T9 : the probe process is running from $BAIT" 1
    else
        check "T9 : the probe process is running from $BAIT" 0 \
              "could not stage a running probe on this host - the allowlist engine was NOT exercised"
    fi
    D9="$(run_collector t9 --modules process --allowlist "$FIXTURES/allowlist-positive.json")"; E9="$(cat "$EXITFILE" 2>/dev/null)"
    check_exit T9 "$E9"
    assert_contract "$D9/summary.json" "T9"
    R9="$(python3 - "$D9/summary.json" "$BAIT" <<'PY'
import json, sys
try:
    s = json.load(open(sys.argv[1], encoding="utf-8"))
except Exception as e:
    print("UNREADABLE:%s" % e); raise SystemExit
bait = sys.argv[2]
hits = [f for f in (s.get("findings") or []) if bait in "%s %s" % (f.get("message") or "", f.get("detail") or "")]
if not hits:
    print("NOFINDING")          # the probe was never flagged: the test itself is broken
elif all(f.get("suppressed") in (True, "true") and str(f.get("suppressReason", "")).strip() for f in hits):
    print("SUPPRESSED:%d" % s.get("suppressedCount", 0))
else:
    print("NOTSUPPRESSED:" + ";".join("%s suppressed=%s reason=%r" % (f.get("id"), f.get("suppressed"), f.get("suppressReason")) for f in hits))
PY
)"
    case "$R9" in
        SUPPRESSED:*) check "T9 : the allowlist path rule suppresses the probe finding, with a reason" 1 ;;
        *)            check "T9 : the allowlist path rule suppresses the probe finding, with a reason" 0 "$R9" ;;
    esac
    case "$R9" in
        SUPPRESSED:0) check "T9 : suppressedCount is at least 1" 0 "got 0" ;;
        SUPPRESSED:*) check "T9 : suppressedCount is at least 1" 1 ;;
        *)            check "T9 : suppressedCount is at least 1" 0 "$R9" ;;
    esac
    [ -n "$BAIT_PID" ] && kill "$BAIT_PID" 2>/dev/null
    rm -f "$BAIT" 2>/dev/null
else
    check "T9 : the probe binary could be staged in /tmp" 0 "could not copy ${BAIT_SRC:-sleep} to $BAIT"
fi

# T10 - the IOC evidence scan shells out to find/xargs/awk. If that toolchain
#       cannot run (a broken PATH entry on the suspect host), stderr used to be
#       discarded and the scan reported ZERO hits - indistinguishable from "no
#       indicators present". Same silent-skip failure mode T5 guards for feeds.
#       The probe breaks awk, which xargs starts for every artifact: execvp in
#       xargs stops at the broken PATH entry, while bash skips it, so the rest
#       of the run is unaffected. Until 1.12.4 the scan ran grep and the probe
#       broke grep.
printf '\nT10  a broken scan toolchain is reported, not silently read as "no IOCs"\n'
T10BIN="/tmp/tatar-test-t10-bin-$$"
rm -rf "$T10BIN"; mkdir -p "$T10BIN"
# a self-referential symlink: awk resolves to itself -> ELOOP, exactly the
# shape a stale/hostile PATH entry takes in the wild.
ln -s awk "$T10BIN/awk" 2>/dev/null
if [ -L "$T10BIN/awk" ]; then
    T10D="/tmp/tatar-test-t10-$$"; rm -rf "$T10D"
    TATAR_TEST_BIN="$T10BIN" bash "$COLLECTOR" --modules "$MODULES" --silent --output "$T10D" \
        --ioc "$FIXTURES/ioc-positive.json" --caseid TATAR-IOC-PROBE-4711 >/dev/null 2>&1
    E10="$?"
    if [ "$E10" = "2" ]; then check "T10 : a broken scan toolchain forces the error exit code" 1
    else check "T10 : a broken scan toolchain forces the error exit code" 0 "got $E10"; fi
    D10="$(find "$T10D" -mindepth 1 -maxdepth 1 -type d 2>/dev/null | head -n1)"
    N10="$(grep -c 'IOC evidence scan could not run' "$D10/tatar.log" 2>/dev/null || echo 0)"
    if [ "${N10:-0}" -ge 1 ]; then check "T10 : the log says the IOC scan result is not trustworthy" 1
    else check "T10 : the log says the IOC scan result is not trustworthy" 0 "got ${N10:-0}"; fi
    T10NOTE="$(grep -c 'TATAR_TEST_BIN is set' "$D10/tatar.log" 2>/dev/null)"
    rm -rf "$T10D" 2>/dev/null
    # T11 - the same broken entry in the CALLER's PATH is not used at all:
    #       the collector searches the system directories first, so a planted
    #       or stale program early in PATH cannot stand in for a real one.
    T11D="/tmp/tatar-test-t11-$$"; rm -rf "$T11D"
    PATH="$T10BIN:$PATH" bash "$COLLECTOR" --modules "$MODULES" --silent --output "$T11D" \
        --ioc "$FIXTURES/ioc-positive.json" --caseid TATAR-IOC-PROBE-4711 >/dev/null 2>&1
    D11="$(find "$T11D" -mindepth 1 -maxdepth 1 -type d 2>/dev/null | head -n1)"
    if [ -n "$D11" ] && [ -f "$D11/tatar.log" ] && ! grep -q 'IOC evidence scan could not run' "$D11/tatar.log"; then check "T11 : a broken program early in the caller's PATH is not used" 1
    else check "T11 : a broken program early in the caller's PATH is not used" 0 "no run folder, or the log names a failed scan"; fi
    if grep -q "^Search path  : /usr/sbin:/usr/bin" "$D11/chain_of_custody.txt" 2>/dev/null; then check "T11 : the chain of custody records the search path" 1
    else check "T11 : the chain of custody records the search path" 0 "no Search path line"; fi
    rm -rf "$T11D" 2>/dev/null
    # T12 - TATAR_TEST_BIN is taken only from a directory this account owns
    #       that no one else can write to. A world-writable one is ignored, so
    #       the broken awk in it is not used, and the run says so.
    if [ "${T10NOTE:-0}" -ge 1 ] 2>/dev/null; then check "T12 : a test directory that is taken is named in the log" 1
    else check "T12 : a test directory that is taken is named in the log" 0 "no note"; fi
    chmod 0777 "$T10BIN"
    T12D="/tmp/tatar-test-t12-$$"; rm -rf "$T12D"
    TATAR_TEST_BIN="$T10BIN" bash "$COLLECTOR" --modules "$MODULES" --silent --output "$T12D" \
        --ioc "$FIXTURES/ioc-positive.json" --caseid TATAR-IOC-PROBE-4711 >/dev/null 2>&1
    D12="$(find "$T12D" -mindepth 1 -maxdepth 1 -type d 2>/dev/null | head -n1)"
    if [ -n "$D12" ] && ! grep -q 'IOC evidence scan could not run' "$D12/tatar.log" && grep -q 'TATAR_TEST_BIN was set but ignored' "$D12/tatar.log"; then
        check "T12 : a world-writable TATAR_TEST_BIN is ignored and named" 1
    else check "T12 : a world-writable TATAR_TEST_BIN is ignored and named" 0 "the directory was used, or no note"; fi
    T12R="/tmp/tatar-test-t12r-$$"; rm -rf "$T12R"
    TATAR_TEST_BIN="relative/bin" bash "$COLLECTOR" --modules sysinfo --silent --output "$T12R" >/dev/null 2>&1
    D12R="$(find "$T12R" -mindepth 1 -maxdepth 1 -type d 2>/dev/null | head -n1)"
    if grep -q 'not an absolute path' "$D12R/tatar.log" 2>/dev/null; then check "T12 : a relative TATAR_TEST_BIN is ignored" 1
    else check "T12 : a relative TATAR_TEST_BIN is ignored" 0 "no note"; fi
    rm -rf "$T12D" "$T12R" 2>/dev/null
else
    check "T10 : the broken-PATH probe could be staged" 0 "could not create $T10BIN/awk"
fi
rm -rf "$T10BIN" 2>/dev/null

rm -rf /tmp/tatar-test-t1-$$ /tmp/tatar-test-t2-$$ /tmp/tatar-test-t3-$$ /tmp/tatar-test-t4-$$ /tmp/tatar-test-t5-$$ /tmp/tatar-test-t7-$$ /tmp/tatar-test-t9-$$ /tmp/tatar-test-t10-$$ "$T8ROOT" "$EXITFILE" 2>/dev/null

printf '\nRESULT  passed: %d  failed: %d\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ] || exit 1
exit 0
