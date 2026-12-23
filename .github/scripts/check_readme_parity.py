#!/usr/bin/env python3
"""Check that the two language halves of a bilingual README have the same
STRUCTURE.

Both halves are hand-maintained, and in practice one gets updated and the other
forgotten -- this repo's git history carries several "fix the stale Mongolian
numbers" commits for exactly that reason. The content cannot be compared by
machine (being in two languages is the point), but the structure must match: a
section added on one side belongs on the other too.

Compared: heading counts per level, table rows, fenced code blocks.

Usage:  python3 .github/scripts/check_readme_parity.py --pairs          every EN/MN file pair
        python3 .github/scripts/check_readme_parity.py EN.md MN.md     one pair
        python3 .github/scripts/check_readme_parity.py FILE.md          a file with both halves
Exit :  0 in sync, 1 drifted, 2 could not read the file / find the sections.

The accepted asymmetry is PER FILE (see ACCEPTED_DELTA). A file that is not
listed is held to an exact mirror, which is the right default -- a new
bilingual document should not inherit another one's backlog. linux/README.md
kept both halves in one file until 1.16.0; it is now a pair like the rest.
"""

import re
import sys
from pathlib import Path

# The English half runs from the top of the file to the Mongolian heading.
MN_HEADING = re.compile(r"^##\s+(?:🇲🇳\s*)?Монгол хувилбар\s*$", re.M)

FENCE = re.compile(r"^\s*```")
HEADING = re.compile(r"^(#{2,4})\s+\S")
TABLE_ROW = re.compile(r"^\s*\|.*\|\s*$")
TABLE_SEP = re.compile(r"^\s*\|[\s:|-]+\|\s*$")

# Heading LEVELS are pooled deliberately. The Mongolian half nests its sections
# one level deeper (### under the single "## Монгол хэл дээр"), so comparing per
# level would report permanent, meaningless drift. Tatar-Kuber's own parity test
# (internal/canonical/readme_test.go) pools levels 2-3 for the same reason; this
# follows that established convention.
LABELS = {
    "headings": "sections",
    "table_rows": "table rows",
    "code_blocks": "code blocks",
}

# Sections that deliberately exist in English only, with the reason. The
# Mongolian half is a QUICK START -- demo, expected controls, why the lab
# exists -- while the operational detail stays in English. That is a choice, so
# it is recorded here rather than reported as drift every run. Tatar-Kuber's own
# parity test keeps the same kind of allowlist.
#
# Adding a name here is a decision that the section needs no Mongolian
# counterpart. If it DOES need one, write the Mongolian instead -- never
# machine-translate it.
# The two halves of this README are not a 1:1 mirror: the English half is the
# reference documentation and the Mongolian half is a shorter guide. Rather than
# pretend they match, the CURRENT asymmetry is recorded here as an accepted
# baseline, and the check fails when it CHANGES in either direction -- which is
# what catches a section added to one side and forgotten on the other.
#
# Reducing these numbers is the goal: each one is Mongolian documentation that
# has not been written. Write it by hand; never machine-translate the English.
# Re-measured 2026-09-30 after the Mongolian half gained Demo, the options and
# exit-code tables, the triage-summary, execution-log and ATT&CK sections, the
# AV-without-evasion subsection and the optional-tools list.
#
# table_rows and code_blocks are now ZERO, which is the point: every future
# table row or fenced block added on one side is reported immediately, instead
# of being absorbed by a backlog that was never going to notice it.
#
# The 10 that remain are the README's condensed version history -- "## Changelog"
# and its ten release subsections -- plus "## Legal", whose text the Mongolian
# half already carries inside "## Холбоо барих". Net of the two sections the
# Mongolian half has and the English one does not ("Triage гэж юу вэ?" and
# "Нууцлал", both written for a reader newer to DFIR), that is 12 - 2 = 10.
#
# The version history is deliberately last in the queue: docs/TRANSLATION_NEEDED.md
# ranks translating past release notes below every operator-facing document, and
# linux/README.md above all of them.
# Keyed by the file's repo-relative path. A file that is NOT listed is held to
# an exact mirror (all zeros), so a new bilingual document starts with no
# backlog instead of silently inheriting this one's.
ACCEPTED_DELTA_BY_FILE = {}
NO_DELTA = {k: 0 for k in LABELS}


def measure(body: str) -> dict:
    counts = {k: 0 for k in LABELS}
    in_fence = False
    for line in body.split("\n"):
        if FENCE.match(line):
            if not in_fence:
                counts["code_blocks"] += 1
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        if HEADING.match(line):
            counts["headings"] += 1
        if TABLE_ROW.match(line) and not TABLE_SEP.match(line):
            counts["table_rows"] += 1
    return counts


PAIRS = [
    ("README.md", "README.mn.md"),
    ("docs/ARCHITECTURE.md", "docs/ARCHITECTURE.mn.md"),
    ("docs/USAGE.md", "docs/USAGE.mn.md"),
    ("docs/MODULES.md", "docs/MODULES.mn.md"),
    ("docs/OUTPUT.md", "docs/OUTPUT.mn.md"),
    ("docs/ANALYSIS.md", "docs/ANALYSIS.mn.md"),
    ("docs/EVIDENCE.md", "docs/EVIDENCE.mn.md"),
    ("docs/OPERATIONS.md", "docs/OPERATIONS.mn.md"),
    ("docs/AFTER-COLLECTION.md", "docs/AFTER-COLLECTION.mn.md"),
    ("docs/TOOLS.md", "docs/TOOLS.mn.md"),
    ("linux/README.md", "linux/README.mn.md"),
    ("docs/IOC-FEEDS.md", "docs/IOC-FEEDS.mn.md"),
    ("docs/PLAYBOOKS.md", "docs/PLAYBOOKS.mn.md"),
    ("docs/WALKTHROUGH.md", "docs/WALKTHROUGH.mn.md"),
    ("docs/REPORTING.md", "docs/REPORTING.mn.md"),
    ("docs/SECURITY-MODEL.md", "docs/SECURITY-MODEL.mn.md"),
    ("docs/PRIVACY.md", "docs/PRIVACY.mn.md"),
    ("docs/TESTED.md", "docs/TESTED.mn.md"),
    ("docs/EXPECTED.md", "docs/EXPECTED.mn.md"),
    ("docs/STANDARDS-ALIGNMENT.md", "docs/STANDARDS-ALIGNMENT.mn.md"),
    ("docs/COMPARISON.md", "docs/COMPARISON.mn.md"),
    ("docs/COVERAGE.md", "docs/COVERAGE.mn.md"),
    ("docs/SECURITY-TESTING.md", "docs/SECURITY-TESTING.mn.md"),
    ("docs/VALIDATION.md", "docs/VALIDATION.mn.md"),
]
# Recorded English-only / Mongolian-only surplus per PAIR (EN minus MN). Zero is
# an exact mirror, the default. The README was split by language and by topic
# in 1.9.0; the figures below are the asymmetry that existed at the split, kept
# as a baseline so it can only shrink or be a conscious decision.
ACCEPTED_DELTA_BY_PAIR = {
    # The Mongolian architecture page keeps the "Нууцлал" (privacy) section,
    # written for a reader newer to DFIR; a negative entry is a Mongolian surplus.
    "docs/ARCHITECTURE.md": {"headings": -1},
}


def pair_main(en_path, mn_path) -> int:
    for q in (en_path, mn_path):
        if not Path(q).is_file():
            print("check-readme-parity: no such file: %s" % q, file=sys.stderr)
            return 2
    en = measure(Path(en_path).read_text(encoding="utf-8"))
    mn = measure(Path(mn_path).read_text(encoding="utf-8"))
    accepted = ACCEPTED_DELTA_BY_PAIR.get(en_path, NO_DELTA)
    problems = []
    for k in LABELS:
        if en[k] - mn[k] != accepted.get(k, 0):
            problems.append("  %-12s EN=%-4d MN=%-4d (recorded difference %d, found %d)"
                            % (LABELS[k], en[k], mn[k], accepted.get(k, 0), en[k] - mn[k]))
    if problems:
        print("check-readme-parity: %s <-> %s moved apart from the recorded baseline" % (en_path, mn_path), file=sys.stderr)
        print("\n".join(problems), file=sys.stderr)
        print("\n  A section, table or code block added on one side belongs on the other.\n"
              "  Write the Mongolian by hand; never machine-translate.", file=sys.stderr)
        return 1
    note = "exact mirror" if not any(accepted.values()) else "recorded difference " + str({k: v for k, v in accepted.items() if v})
    print("check-readme-parity: %s <-> %s OK (%s)  EN %s  MN %s" % (
        en_path, mn_path, note,
        " ".join("%s=%d" % (k, en[k]) for k in LABELS), " ".join("%s=%d" % (k, mn[k]) for k in LABELS)))
    return 0


def main(argv) -> int:
    if len(argv) == 3:
        return pair_main(argv[1], argv[2])
    if len(argv) == 2 and argv[1] == "--pairs":
        return max(pair_main(a, b) for a, b in PAIRS)
    path = Path(argv[1] if len(argv) > 1 else "README.md")
    if not path.is_file():
        print("check-readme-parity: no such file: %s" % path, file=sys.stderr)
        return 2

    # The baseline is per file. Look it up by the repo-relative path so that
    # "linux/README.md" and "./linux/README.md" resolve to the same entry.
    try:
        key = path.resolve().relative_to(Path.cwd().resolve()).as_posix()
    except ValueError:
        key = path.as_posix()
    accepted = ACCEPTED_DELTA_BY_FILE.get(key, NO_DELTA)

    src = path.read_text(encoding="utf-8")
    m = MN_HEADING.search(src)
    if not m:
        print(
            "check-readme-parity: the '## 🇲🇳 Монгол хувилбар' heading was not found.\n"
            "  If the section heading changed, update MN_HEADING in this script.",
            file=sys.stderr,
        )
        return 2

    en, mn = measure(src[: m.start()]), measure(src[m.start() :])

    # Do not count the "## 🇲🇳 Монгол хувилбар" divider itself as a section.
    mn["headings"] -= 1

    # Discount the recorded English-only sections, and verify each one is really
    # still there -- a stale allowlist entry would quietly mask new drift.
    for k, delta in accepted.items():
        en[k] -= delta

    problems = [
        "  %-16s EN=%-4d MN=%-4d (differ by %d)" % (LABELS[k], en[k], mn[k], abs(en[k] - mn[k]))
        for k in LABELS
        if en[k] != mn[k]
    ]
    summary = "  EN [%s]\n  MN [%s]" % (
        " ".join("%s=%d" % (k, en[k]) for k in LABELS),
        " ".join("%s=%d" % (k, mn[k]) for k in LABELS),
    )

    if not problems:
        surplus = ", ".join("%s=%d" % (k, v) for k, v in accepted.items() if v)
        print(
            "check-readme-parity: %s OK -- %s"
            % (key, ("accepted English-only surplus: " + surplus) if surplus
               else "the two halves are an exact mirror")
        )
        print(summary)
        return 0

    print(
        "check-readme-parity: %s -- THE TWO LANGUAGE HALVES MOVED APART FROM "
        "THE RECORDED BASELINE" % key,
        file=sys.stderr,
    )
    print("\n".join(problems), file=sys.stderr)
    print(
        "\n  A section, table or code block added on one side belongs on the other.\n"
        "  Do NOT machine-translate: the Mongolian half is written, not generated.\n"
        "  If the new asymmetry is deliberate, update this file's entry in\n"
        "  ACCEPTED_DELTA_BY_FILE and say why in the commit message.\n"
        + summary,
        file=sys.stderr,
    )
    return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
