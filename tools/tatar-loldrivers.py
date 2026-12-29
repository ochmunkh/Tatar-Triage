#!/usr/bin/env python3
"""tatar-loldrivers - turn the LOLDrivers catalogue into a TATAR IOC feed.

    python3 tools/tatar-loldrivers.py drivers.json [-o ioc.json] [--category all|vulnerable|malicious] [--merge FEED]

drivers.json is the catalogue from https://www.loldrivers.io/api/drivers.json,
downloaded by you (this tool makes no network call). The feed it writes holds
the SHA-256 of every known sample, the one hash the collectors compare: both
editions hash the running and auto-start kernel drivers, so a known driver
loaded on the host becomes an IOC match. Only exact file hashes are taken; the
catalogue itself says its names (Tags) are for hunting, not for matching, and
a name alone would flag a renamed copy of a harmless file.

A "vulnerable driver" is signed and loads on a normal Windows; attackers bring
it to kill an EDR or reach the kernel (BYOVD). A match means that driver is on
the host, not that the host is infected: find who installed it and when.
Fan, RGB and overclocking utilities ship listed drivers (MSI Afterburner's
RTCore64.sys, Gigabyte's gdrv.sys, ASUS's AsIO.sys), and a feed match is High,
so where such utilities are installed start with --category malicious and add the
vulnerable drivers once you know which utilities are meant to be there.
--category picks vulnerable, malicious or both (default). --merge FEED keeps
the ips, domains and filenames of an existing feed and adds its hashes.

Read-only, offline, standard library only. Output is the same for the same
input: no clock is read; the comment names the newest catalogue entry and the
SHA-256 of the input file instead.
Exit code: 0 = feed written, 1 = unreadable input or unwritable output, 2 = no SHA-256 found.
"""
import argparse, hashlib, json, os, re, sys

MAX_BYTES = 200 * 1024 * 1024
SHA256 = re.compile(r"^[0-9a-fA-F]{64}$")
CATS = {"vulnerable": {"vulnerable driver"}, "malicious": {"malicious"},
        "all": {"vulnerable driver", "malicious"}}


def fail(code, msg):
    print("tatar-loldrivers: " + msg, file=sys.stderr)
    return code


def read_json(path):
    if os.path.getsize(path) > MAX_BYTES:
        raise ValueError("%s is larger than %d MB" % (path, MAX_BYTES // 1048576))
    with open(path, "rb") as fh:
        raw = fh.read()
    return raw, json.loads(raw.decode("utf-8-sig"))


def convert(catalogue, category="all"):
    """-> (sorted hashes, driver count, newest Created date). Pure."""
    if not isinstance(catalogue, list):
        raise ValueError("the catalogue is not a JSON list of drivers")
    want, hashes, drivers, newest = CATS[category], set(), 0, ""
    for d in catalogue:
        if not isinstance(d, dict):
            continue
        cat = d.get("Category")
        if not isinstance(cat, str) or cat.strip().lower() not in want:
            continue
        got = False
        for s in d.get("KnownVulnerableSamples") or []:
            h = s.get("SHA256") if isinstance(s, dict) else None
            if isinstance(h, str) and SHA256.match(h.strip()):
                hashes.add(h.strip().lower()); got = True
        if got:
            drivers += 1
            c = d.get("Created")
            if isinstance(c, str) and re.match(r"^\d{4}-\d{2}-\d{2}$", c) and c > newest:
                newest = c
    return sorted(hashes), drivers, newest


def main(argv):
    ap = argparse.ArgumentParser(description="LOLDrivers catalogue -> TATAR IOC feed (SHA-256 only)")
    ap.add_argument("catalogue")
    ap.add_argument("-o", "--output", default="-")
    ap.add_argument("--category", choices=sorted(CATS), default="all")
    ap.add_argument("--merge")
    a = ap.parse_args(argv)
    try:
        raw, cat = read_json(a.catalogue)
        hashes, drivers, newest = convert(cat, a.category)
    except (OSError, ValueError) as e:
        return fail(1, "cannot read %s: %s" % (a.catalogue, e))
    if not hashes:
        return fail(2, "no SHA-256 found in %s (category %s): is this the LOLDrivers drivers.json?" % (a.catalogue, a.category))
    feed = {"hashes": [], "ips": [], "domains": [], "filenames": []}
    if a.merge:
        try:
            _, old = read_json(a.merge)
        except (OSError, ValueError) as e:
            return fail(1, "cannot read %s: %s" % (a.merge, e))
        if not isinstance(old, dict):
            return fail(1, "%s is not a TATAR IOC feed (a JSON object)" % a.merge)
        for k in feed:
            v = old.get(k)
            if isinstance(v, list):
                feed[k] = [x for x in v if isinstance(x, str)]
    merged = sorted(set(h.lower() for h in feed["hashes"] if SHA256.match(h)) | set(hashes))
    feed["hashes"] = merged
    feed = {"_comment": (
        "LOLDrivers, category %s: %d driver(s), %d SHA-256 sample hash(es); newest catalogue entry %s; "
        "catalogue file SHA-256 %s. A match is a known vulnerable or malicious kernel driver on the host "
        "(BYOVD), not proof of infection: find who installed it and when. Fan, RGB and overclocking utilities "
        "ship listed vulnerable drivers; where they are installed, start with --category malicious. Refresh the catalogue before use."
        % (a.category, drivers, len(hashes), newest or "unknown", hashlib.sha256(raw).hexdigest())), **feed}
    text = json.dumps(feed, indent=2) + "\n"
    if a.output == "-":
        sys.stdout.write(text)
    else:
        try:
            with open(a.output, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(text)
        except OSError as e:
            return fail(1, "cannot write %s: %s" % (a.output, e))
        print("tatar-loldrivers: %d SHA-256 from %d driver(s) -> %s" % (len(merged), drivers, a.output), file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
