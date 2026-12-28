#!/usr/bin/env python3
"""tatar-loldrivers tests: SHA-256 only, category filter, duplicates, bad and
hostile values, merge with an existing feed, exit codes, the same output for
the same input. The catalogue is built here in the shape of the LOLDrivers
drivers.json (December 2026), so no catalogue is stored in the repository."""
import json, os, re, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
TOOL = os.path.join(HERE, "..", "tools", "tatar-loldrivers.py")
ok = bad = 0
def check(name, cond, extra=""):
    global ok, bad
    if cond: ok += 1; print("  ok   " + name)
    else: bad += 1; print("  FAIL %s %s" % (name, extra))
H = lambda c: c * 64
def drv(cat, *hashes, created="2026-08-27", tag="x.sys"):
    return {"Id": "id-" + tag, "Category": cat, "Created": created, "Tags": [tag],
            "KnownVulnerableSamples": [{"MD5": "0" * 32, "SHA256": h, "ResearchEvidence": {"Filename": tag}} for h in hashes]}
D = tempfile.mkdtemp()
def run(cat, *args, raw=None):
    p = os.path.join(D, "drivers.json")
    with open(p, "w", encoding="utf-8") as fh:
        fh.write(raw if raw is not None else json.dumps(cat))
    return subprocess.run([sys.executable, "-I", TOOL, p] + list(args), capture_output=True, text=True)
cat = [drv("vulnerable driver", H("a"), H("B"), tag="dcrcvdrv.sys"),
       drv("vulnerable driver", H("a"), created="2026-12-14", tag="alinubx.sys"),
       drv("malicious", H("c"), tag="evil.sys"),
       drv("vulnerable driver", "notahash", H("d")[:63], tag="short.sys"),
       {"Category": "vulnerable driver", "KnownVulnerableSamples": [{"MD5": "1" * 32}]},
       "a string where a driver should be", 5, None,
       {"Category": 7, "KnownVulnerableSamples": [{"SHA256": H("e")}]},
       {"Category": "malicious", "KnownVulnerableSamples": [{"SHA256": 12345}, ["SHA256", H("f")], {"SHA256": "  " + H("9") + " "}]}]
r = run(cat)
check("exit 0", r.returncode == 0, r.stderr)
j = json.loads(r.stdout)
check("only well-formed SHA-256, lower case, once each", j["hashes"] == [H("9"), H("a"), H("b"), H("c")], j["hashes"])
check("the feed has the four arrays the collectors read", all(isinstance(j[k], list) for k in ("hashes", "ips", "domains", "filenames")))
check("names (Tags) are not turned into filename matches", j["filenames"] == [])
check("the comment counts drivers and hashes", "4 driver(s), 4 SHA-256" in j["_comment"], j["_comment"])
check("the comment names the newest catalogue entry", "newest catalogue entry 2026-12-14" in j["_comment"])
check("the comment says a match is not proof of infection", "not proof of infection" in j["_comment"])
check("every hash is what the IOC loader accepts", all(re.fullmatch(r"[0-9a-f]{64}", h) for h in j["hashes"]))
r2 = run(cat)
check("same input, same output", r2.stdout == r.stdout)
j = json.loads(run(cat, "--category", "vulnerable").stdout)
check("--category vulnerable leaves malicious out", j["hashes"] == [H("a"), H("b")], j["hashes"])
j = json.loads(run(cat, "--category", "malicious").stdout)
check("--category malicious takes only malicious", j["hashes"] == [H("9"), H("c")], j["hashes"])
old = os.path.join(D, "old.json")
json.dump({"_comment": "mine", "hashes": [H("A"), H("1"), "md5ish"], "ips": ["203.0.113.10"], "domains": ["evil.example.com", 7], "filenames": ["svch0st.exe"]}, open(old, "w"))
j = json.loads(run(cat, "--merge", old).stdout)
check("merge keeps the feed's ips, domains and filenames", j["ips"] == ["203.0.113.10"] and j["domains"] == ["evil.example.com"] and j["filenames"] == ["svch0st.exe"], j)
check("merge joins the hashes without duplicates and drops a non-SHA-256", j["hashes"] == [H("1"), H("9"), H("a"), H("b"), H("c")], j["hashes"])
out = os.path.join(D, "ioc.json")
r = run(cat, "-o", out)
check("-o writes the file and reports the count", r.returncode == 0 and os.path.isfile(out) and "4 SHA-256" in r.stderr, r.stderr)
check("the written file is plain UTF-8 JSON with LF", open(out, "rb").read().count(b"\r") == 0 and json.load(open(out, encoding="utf-8"))["hashes"])
r = run(None, raw='{"not": "a list"}')
check("a JSON object is refused (exit 1)", r.returncode == 1 and "not a JSON list" in r.stderr, r.stderr)
r = run(None, raw="{broken")
check("broken JSON is refused (exit 1)", r.returncode == 1, r.stderr)
r = run([drv("vulnerable driver", "nothex")])
check("no SHA-256 at all is exit 2, with a hint", r.returncode == 2 and "LOLDrivers drivers.json" in r.stderr, r.stderr)
r = run(cat, "--category", "malicious", "--merge", os.path.join(D, "missing.json"))
check("a missing merge feed is exit 1", r.returncode == 1, r.stderr)
r = run(None, raw="\ufeff" + json.dumps(cat))
check("a byte-order mark is accepted", r.returncode == 0, r.stderr)
r = run(cat, "-o", os.path.join(D, "nodir", "x.json"))
check("an unwritable output is an error, not a traceback", r.returncode != 0 and "Traceback" not in r.stderr, r.stderr[-200:])
print("\nRESULT  passed: %d  failed: %d" % (ok, bad))
sys.exit(1 if bad else 0)
