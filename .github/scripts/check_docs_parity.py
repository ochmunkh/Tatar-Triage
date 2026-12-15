#!/usr/bin/env python3
"""Fail when the docs disagree with the code they describe.

Every fact checked here is mechanically derivable from the collectors, and the
git history shows each one has already needed a dedicated repair commit:

  1. the module-count badges in README.md / linux/README.md vs the registries
     ($script:Collectors in Tatar.ps1, MOD_NAMES in linux/tatar-linux.sh)
  2. the module lists in the English "## Modules" section vs the Mongolian
     "## Модулиуд" section - the two halves of the bilingual README are mirrors
     and must name the same modules
  3. every ATT&CK technique a collector can emit appears in
     docs/MITRE_ATTACK.md, so an analyst holding a technique id in summary.json
     always has a row to pivot from
  4. every name in a **Module** column of docs/MITRE_ATTACK.md is a real module,
     and on the Linux side the findings table plus the "evidence-only" list
     account for every module in MOD_NAMES. Check 3 compares technique ids only,
     so it cannot see a *finding category* (e.g. `context`) sitting in a Module
     column, nor a module that fell out of the doc altogether

Check 3 is deliberately ONE-DIRECTIONAL: the doc maps evidence captured, not
findings raised, so rows for artifact-only modules (hives, browser, usb,
shadow, rdp) are correct by design and are not required to be emitted.

    python3 .github/scripts/check_docs_parity.py [repo_root]

Exit code: 0 = docs and code agree, 1 = at least one mismatch (listed).
"""
import io
import os
import re
import sys

FAILURES = []


def read(root, rel):
    with io.open(os.path.join(root, rel), encoding="utf-8") as fh:
        return fh.read()


def fail(msg):
    FAILURES.append(msg)


def slice_block(text, start_marker, end_marker):
    """Text from start_marker up to the first end_marker after it."""
    i = text.find(start_marker)
    if i < 0:
        return ""
    j = text.find(end_marker, i + len(start_marker))
    return text[i:j if j >= 0 else len(text)]


def windows_modules(ps1):
    block = slice_block(ps1, "$script:Collectors = [ordered]@{", "\n}")
    return re.findall(r"^\s{4}([a-z][a-z0-9]*)\s*=\s*\$\{function:", block, re.M)


def linux_modules(sh):
    m = re.search(r'^MOD_NAMES="([^"]+)"', sh, re.M)
    return m.group(1).split() if m else []


def dotted_list(line):
    """'`a` · `b`' or 'a · b' -> ['a', 'b']"""
    return [t.strip().strip("`") for t in line.replace("*", "").split("·") if t.strip().strip("`")]


def first_list(section, where):
    """The first module list line of a section."""
    for line in section.splitlines():
        line = line.strip()
        if line.startswith("`"):
            return dotted_list(line)
    fail("%s: no module list line found" % where)
    return None


def check_badge(name, text, pattern, expected):
    m = re.search(pattern, text)
    if not m:
        fail("%s: badge matching %r not found" % (name, pattern))
    elif int(m.group(1)) != expected:
        fail("%s: badge says %s modules, the code has %d" % (name, m.group(1), expected))


def tool_version(ps1, sh):
    """The single version constant each collector carries, in full (X.Y.Z)."""
    w = re.search(r"\$script:ToolVersion\s*=\s*'([0-9]+\.[0-9]+\.[0-9]+)'", ps1)
    l = re.search(r'^VERSION="([0-9]+\.[0-9]+\.[0-9]+)"', sh, re.M)
    if not w:
        fail("Tatar.ps1: could not read $script:ToolVersion")
    if not l:
        fail("linux/tatar-linux.sh: could not read VERSION")
    if w and l and w.group(1) != l.group(1):
        fail("the two editions disagree on the version: Windows %s, Linux %s"
             % (w.group(1), l.group(1)))
    return w.group(1) if w else None


def check_single_version_literal(name, text, expected):
    """A collector states its version ONCE. It used to say it twice: the
    comment header carried 'TATAR Triage Toolkit v1.2.5' next to the constant,
    which is the same trap the banner had before it was fixed -- a second
    copy that a version bump silently leaves behind."""
    # Counted as the exact current version string, with an optional "v"
    # prefix: a looser \d+\.\d+\.\d+ pattern also matches the 127.0.0 inside
    # an IP literal, and without the optional v the "v1.3.0" spelling - the
    # exact one this check exists to catch - slips past the lookbehind.
    hits = len(re.findall(r"(?<![\w.])v?%s(?![\w.])" % re.escape(expected), text))
    if hits != 1:
        fail("%s: the version %s appears %d time(s); it must appear exactly "
             "once, in the single version constant. A second copy is one a "
             "version bump leaves behind." % (name, expected, hits))


def schema_version(ps1, sh):
    """The schemaVersion each producer writes. Both must agree."""
    # findall, not search. v1.5.0 shipped with summary.json declaring 1.5 and
    # findings.json still declaring 1.4 - two literals, and a gate that read
    # only the first one saw nothing wrong. The tool version has had a
    # one-copy-only rule since 1.2.4 for exactly this reason; the schema
    # version did not, and drifted the moment it was bumped.
    wall = re.findall(r"schemaVersion\s+=\s*'([0-9.]+)'", ps1)
    if len(set(wall)) > 1:
        fail("Tatar.ps1 emits more than one schemaVersion: %s - every document "
             "this tool writes must declare the same one"
             % ", ".join(sorted(set(wall))))
    lall = re.findall(r'"schemaVersion": "([0-9.]+)"', sh)
    if len(set(lall)) > 1:
        fail("linux/tatar-linux.sh emits more than one schemaVersion: %s"
             % ", ".join(sorted(set(lall))))
    w = re.search(r"schemaVersion\s+=\s*'([0-9.]+)'", ps1)
    l = re.search(r'"schemaVersion":\s*\\"%s\\"', sh)
    l = re.search(r'schemaVersion\\": \\"([0-9.]+)', sh) or re.search(r'"schemaVersion": "([0-9.]+)"', sh)
    if not w:
        fail("Tatar.ps1: could not read the emitted schemaVersion")
    if not l:
        fail("linux/tatar-linux.sh: could not read the emitted schemaVersion")
    if w and l and w.group(1) != l.group(1):
        fail("the two editions emit different schemaVersions: Windows %s, Linux %s"
             % (w.group(1), l.group(1)))
    return w.group(1) if w else None


def check_prose_counts(name, text, win_n, lin_n):
    """Module counts written into PROSE and the architecture diagram.

    The badge and the "Windows (N):" labels were already checked, and both were
    correct at 33 while five other places in the same file still said 30: the
    Highlights bullet, two "(Windows, N modules)" sentences and two lines of the
    ASCII diagram, in both languages. A reader believes the sentence, not the
    badge. Each pattern is REQUIRED to match: reword the README and this check
    fails until it is taught the new wording, which is the point - a silent
    pass is how the count drifted in the first place.
    """
    patterns = [
        (r"\*\*(\d+) modules\*\*", win_n, "Highlights bullet"),
        (r"Windows, (\d+) modules", win_n, "parity sentence (EN)"),
        (r"Windows, (\d+) \u043c\u043e\u0434\u0443\u043b\u044c", win_n, "parity sentence (MN)"),
        (r"PowerShell, (\d+) modules", win_n, "diagram (EN)"),
        (r"PowerShell, (\d+) \u043c\u043e\u0434\u0443\u043b\u044c", win_n, "diagram (MN)"),
        (r"Linux, (\d+) modules", lin_n, "parity sentence (EN)"),
        (r"Linux, (\d+) \u043c\u043e\u0434\u0443\u043b\u044c", lin_n, "parity sentence (MN)"),
        (r"Bash, (\d+) modules", lin_n, "diagram (EN)"),
        (r"Bash, (\d+) \u043c\u043e\u0434\u0443\u043b\u044c", lin_n, "diagram (MN)"),
    ]
    for pat, expected, where in patterns:
        found = re.findall(pat, text)
        if not found:
            fail("%s: no %r (%s) found - the wording changed, so update "
                 ".github/scripts/check_docs_parity.py to match" % (name, pat, where))
            continue
        wrong = [v for v in found if int(v) != expected]
        if wrong:
            fail("%s: %s says %s module(s), the code has %d"
                 % (name, where, ", ".join(wrong), expected))


def check_schema_mentions(name, text, expected):
    """Every schemaVersion the docs state as CURRENT.

    Historical wording ("schema 1.2 added ...") is deliberately not matched:
    only `schemaVersion X.Y` and the diagram's `summary.schema.json - vX.Y`,
    which both describe what the tool emits today.
    """
    hits = re.findall(r"schemaVersion (\d+\.\d+)", text) + \
           re.findall(r"summary\.schema\.json \u00b7 v(\d+\.\d+)", text)
    if not hits:
        return
    wrong = sorted(set(h for h in hits if h != expected))
    if wrong:
        fail("%s: states schemaVersion %s, the collectors emit %s"
             % (name, ", ".join(wrong), expected))


def quick_profiles(ps1, sh):
    """The --Quick / --quick module list each edition declares."""
    w = re.search(r"\$script:QuickModules\s*=\s*@\(([^)]*)\)", ps1)
    l = re.search(r'^QUICK_MODULES="([^"]*)"', sh, re.M)
    if not w:
        fail("Tatar.ps1: could not read $script:QuickModules")
    if not l:
        fail("linux/tatar-linux.sh: could not read QUICK_MODULES")
    win = re.findall(r"'([^']+)'", w.group(1)) if w else []
    lin = l.group(1).split() if l else []
    return win, lin


def check_quick_profile(name, quick, modules):
    """Every name in a quick profile has to BE a module.

    This repo has produced four stale-list defects already - the module list,
    the version badge, the README changelog and the version literal - so a
    fifth hand-maintained list of module names does not get to exist without a
    check. A retired or renamed module would otherwise leave --quick selecting
    a name that resolves to nothing, and the run would collect less than it
    said with no error: the silent-skip shape this project keeps finding.
    """
    if not quick:
        fail("%s: the quick profile is empty" % name)
        return
    unknown = [m for m in quick if m not in modules]
    if unknown:
        fail("%s: the quick profile names %s, which %s not module(s)"
             % (name, ", ".join(unknown), "is" if len(unknown) == 1 else "are"))
    dupes = sorted({m for m in quick if quick.count(m) > 1})
    if dupes:
        fail("%s: the quick profile repeats %s" % (name, ", ".join(dupes)))


# COR-01 has no Linux counterpart: Mark-of-the-Web is an NTFS alternate data
# stream and nothing on Linux records "this file came from the internet". The
# asymmetry is declared here rather than left to be discovered, exactly the way
# check_contract_parity.py declares its one platform-specific rule.
WINDOWS_ONLY_CORRELATIONS = {"COR-01"}


def correlation_rules(ps1, sh):
    """The evidence-correlation rules each edition declares: id -> (name, A, B)."""
    win = {}
    block = re.search(r"\$script:CorrelationRules\s*=\s*@\((.*?)\n\)", ps1, re.S)
    if not block:
        fail("Tatar.ps1: could not read $script:CorrelationRules")
    else:
        for obj in re.finditer(
                r"Id\s*=\s*'([^']+)';\s*Name\s*=\s*'([^']+)'\s*\n\s*"
                r"A\s*=\s*@\(([^)]*)\);\s*B\s*=\s*@\(([^)]*)\)", block.group(1)):
            win[obj.group(1)] = (obj.group(2),
                                 re.findall(r"'([^']+)'", obj.group(3)),
                                 re.findall(r"'([^']+)'", obj.group(4)))
    lin = {}
    m = re.search(r'^CORRELATION_RULES="([^"]*)"', sh, re.M)
    if not m:
        fail("linux/tatar-linux.sh: could not read CORRELATION_RULES")
    else:
        for line in m.group(1).split("\n"):
            parts = line.split("|")
            if len(parts) >= 5:
                lin[parts[0]] = (parts[1], parts[2].split(), parts[3].split())
    return win, lin


def finding_emitters(ps1, sh):
    """Which modules can actually RAISE a finding, per edition.

    A correlation rule is a claim that two modules can corroborate each other.
    A module that never calls Add-Finding / add_finding cannot be one side of
    that claim -- it has nothing to correlate WITH. COR-01 shipped in 1.5.0
    naming `prefetch`, which only writes a report table, so half of that rule
    could never fire while the README documented it as working. Exactly the
    silent no-op this project keeps finding, and the gate that was supposed to
    guard correlation rules only checked that the module EXISTED.
    """
    win = set()
    for m in re.finditer(r"^\s*(\w+)\s*=\s*\$\{function:(Collect-\w+)\}", ps1, re.M):
        mod, fn = m.group(1), m.group(2)
        body = re.search(r"^function %s\b.*?(?=^function |\Z)" % re.escape(fn),
                         ps1, re.S | re.M | re.I)
        if body and "Add-Finding" in body.group(0):
            win.add(mod)
    lin = set()
    for m in re.finditer(r"^\s*(\w+)\)\s*(m_\w+)\s*;;", sh, re.M):
        mod, fn = m.group(1), m.group(2)
        body = re.search(r"^%s\(\) \{.*?^\}" % re.escape(fn), sh, re.S | re.M)
        if body and "add_finding" in body.group(0):
            lin.add(mod)
    return win, lin


def check_correlation_rules(win, lin, win_modules, lin_modules, win_emit, lin_emit):
    """Correlation rules must name real modules, and must not drift apart.

    This is the one pass that raises a finding's confidence on the strength of
    ANOTHER finding, so a rule naming a module that no longer exists would make
    it quietly stop firing -- the silent no-op shape this project keeps finding,
    and the worst possible place for it: the analyst would read the unraised
    confidence as "the artifacts did not agree".
    """
    for name, rules, modules, emitters in (
            ("Tatar.ps1", win, win_modules, win_emit),
            ("linux/tatar-linux.sh", lin, lin_modules, lin_emit)):
        if not rules:
            fail("%s: no correlation rules found" % name)
            continue
        for rid, (rname, a, b) in sorted(rules.items()):
            if not a or not b:
                fail("%s: %s has an empty side" % (name, rid))
            unknown = [m for m in a + b if m not in modules]
            if unknown:
                fail("%s: %s names %s, which %s not module(s)"
                     % (name, rid, ", ".join(sorted(set(unknown))),
                        "is" if len(set(unknown)) == 1 else "are"))
            if set(a) & set(b):
                fail("%s: %s has %s on both sides - a module cannot corroborate itself"
                     % (name, rid, ", ".join(sorted(set(a) & set(b)))))
            # A module that raises no finding has nothing to corroborate with,
            # so naming it is a rule that can never fire while the docs say it
            # does. Checked here and not left to a live run, because a run on a
            # clean host produces no correlations either way.
            silent = [m for m in a + b if m in modules and m not in emitters]
            if silent:
                fail("%s: %s names %s, which raise(s) no finding - that side of "
                     "the rule can never fire. Remove it, or make the module "
                     "raise findings." % (name, rid, ", ".join(sorted(set(silent)))))

    shared = (set(win) | set(lin)) - WINDOWS_ONLY_CORRELATIONS
    for rid in sorted(shared - set(win)):
        fail("correlation %s is declared on Linux but missing from Tatar.ps1 "
             "(add it, or declare it platform-specific)" % rid)
    for rid in sorted(shared - set(lin)):
        fail("correlation %s is declared on Windows but missing from "
             "linux/tatar-linux.sh (add it, or declare it platform-specific)" % rid)
    for rid in sorted(shared & set(win) & set(lin)):
        if win[rid][0] != lin[rid][0]:
            fail("correlation %s is named '%s' on Windows and '%s' on Linux"
                 % (rid, win[rid][0], lin[rid][0]))
    for rid in sorted(WINDOWS_ONLY_CORRELATIONS & set(lin)):
        fail("correlation %s is declared Windows-only but linux/tatar-linux.sh "
             "now carries it - remove it from WINDOWS_ONLY_CORRELATIONS" % rid)


def artifact_classes(ps1, sh):
    """The closed artifact-class vocabulary each edition declares."""
    w = re.search(r"\$script:ArtifactClasses\s*=\s*@\((.*?)\n\)", ps1, re.S)
    l = re.search(r'^ARTIFACT_CLASSES="([^"]*)"', sh, re.M)
    if not w:
        fail("Tatar.ps1: could not read $script:ArtifactClasses")
    if not l:
        fail("linux/tatar-linux.sh: could not read ARTIFACT_CLASSES")
    return (set(re.findall(r"'([^']+)'", w.group(1))) if w else set(),
            set(l.group(1).split()) if l else set())


def check_artifact_classes(win, lin):
    """Linux's vocabulary must be a subset of the Windows one.

    They are not equal and should not be - there are no Run keys on Linux and no
    SUID bits on Windows - but a class the shell edition emits and the Windows
    edition has never heard of means a consumer written against one platform
    silently fails to match the other. Subset is the relationship that holds,
    so it is the one checked, rather than a parity nobody intends.
    """
    if not win or not lin:
        return
    extra = sorted(lin - win)
    if extra:
        fail("linux/tatar-linux.sh declares artifact class(es) Tatar.ps1 does not: %s "
             "- add them to $script:ArtifactClasses or rename them" % ", ".join(extra))
    for name, vocab in (("Tatar.ps1", win), ("linux/tatar-linux.sh", lin)):
        if "unknown" not in vocab:
            fail("%s: the artifact-class vocabulary must contain 'unknown' - it is "
                 "what a collector emits instead of guessing" % name)
        bad = sorted(c for c in vocab if not re.match(r"^[a-z][a-z0-9-]*$", c))
        if bad:
            fail("%s: artifact class(es) are not lower-case kebab: %s" % (name, ", ".join(bad)))


def check_changelog_headings(root):
    """No version may head two sections of CHANGELOG.md.

    release.yml takes the release notes from the first `## [x.y.z]` heading to
    the NEXT `## [` heading, so a duplicate silently truncates the notes at the
    second copy. v1.5.0 shipped with two `## [1.5.0]` sections for that reason.
    """
    path = os.path.join(root, "CHANGELOG.md")
    if not os.path.isfile(path):
        return
    with open(path, encoding="utf-8") as fh:
        vers = re.findall(r"^## \[([^\]]+)\]", fh.read(), re.M)
    dupes = sorted({v for v in vers if vers.count(v) > 1})
    if dupes:
        fail("CHANGELOG.md has more than one section for %s - release.yml would "
             "cut the release notes at the second one" % ", ".join(dupes))


def check_version_badge(name, text, expected):
    # The README version badge sat at 1.2 for the whole 1.3 line. A badge is
    # the first thing a reader believes, so it is held to the code the way the
    # module counts are. It carries the full version: a reader who sees 1.17
    # while the release is 1.17.4 reads the project as not updated.
    m = re.search(r"badge/version-([0-9]+\.[0-9]+\.[0-9]+)-", text)
    if not m:
        fail("%s: version badge not found" % name)
    elif m.group(1) != expected:
        fail("%s: version badge says %s, the collectors are at %s"
             % (name, m.group(1), expected))


def main(argv):
    root = argv[1] if len(argv) > 1 else "."
    ps1 = read(root, "Tatar.ps1")
    sh = read(root, "linux/tatar-linux.sh")
    readme_en = read(root, "README.md")
    readme_mn = read(root, "README.mn.md")
    mod_en = read(root, "docs/MODULES.md")
    mod_mn = read(root, "docs/MODULES.mn.md")
    # The README is split by language and by topic. Prose counts and the
    # current-schema mentions live in several of these files, so they are
    # checked over their concatenation; each pattern still has to match.
    readme = "\n".join([readme_en, readme_mn, mod_en, mod_mn,
                        read(root, "docs/ARCHITECTURE.md"), read(root, "docs/ARCHITECTURE.mn.md")])
    lreadme = read(root, "linux/README.md")
    lreadme_mn = read(root, "linux/README.mn.md")
    mitre = read(root, "docs/MITRE_ATTACK.md")

    win = windows_modules(ps1)
    lin = linux_modules(sh)
    if not win:
        fail("Tatar.ps1: could not parse $script:Collectors")
    if not lin:
        fail("linux/tatar-linux.sh: could not parse MOD_NAMES")

    # 1. module-count badges
    check_badge("README.md", readme_en, r"badge/modules-(\d+)-", len(win))
    check_badge("README.mn.md", readme_mn, r"badge/modules-(\d+)-", len(win))
    check_badge("linux/README.md", lreadme, r"badge/modules-(\d+)-", len(lin))
    check_badge("linux/README.mn.md", lreadme_mn, r"badge/modules-(\d+)-", len(lin))

    # 1b. version badges, against the one version constant per collector
    ver = tool_version(ps1, sh)
    if ver:
        check_version_badge("README.md", readme_en, ver)
        check_version_badge("README.mn.md", readme_mn, ver)
        check_version_badge("linux/README.md", lreadme, ver)
        check_version_badge("linux/README.mn.md", lreadme_mn, ver)

    # 1b-ii. module counts in prose and the diagram, and the schemaVersion the
    # docs state as current. Both drifted while the gated badge stayed right.
    check_prose_counts("README.md", readme, len(win), len(lin))
    sv = schema_version(ps1, sh)
    if sv:
        check_schema_mentions("README.md", readme, sv)
        check_schema_mentions("linux/README.md", lreadme, sv)
        check_schema_mentions("linux/README.mn.md", lreadme_mn, sv)

    # 1b-iii. the --quick profiles name real modules
    qwin, qlin = quick_profiles(ps1, sh)
    check_quick_profile("Tatar.ps1", qwin, win)
    check_quick_profile("linux/tatar-linux.sh", qlin, lin)

    # 1b-iv. the correlation rules name real modules and do not drift apart
    cwin, clin = correlation_rules(ps1, sh)
    ewin, elin = finding_emitters(ps1, sh)
    check_correlation_rules(cwin, clin, win, lin, ewin, elin)

    # 1b-v. the artifact-class vocabularies do not drift apart
    awin, alin = artifact_classes(ps1, sh)
    check_artifact_classes(awin, alin)

    # 1b-vi. no version heads two CHANGELOG sections
    check_changelog_headings(root)

    # 1c. each collector states its version exactly once
    full = re.search(r"\$script:ToolVersion\s*=\s*'([^']+)'", ps1)
    if full:
        check_single_version_literal("Tatar.ps1", ps1, full.group(1))
    fullsh = re.search(r'^VERSION="([^"]+)"', sh, re.M)
    if fullsh:
        check_single_version_literal("linux/tatar-linux.sh", sh, fullsh.group(1))

    # 2. bilingual module lists
    en = slice_block(mod_en, "\n## Modules\n", "\n## ")
    mn = slice_block(mod_mn, "\n## Модулиуд\n", "\n## ")
    if not en:
        fail("docs/MODULES.md: the English '## Modules' section was not found")
    if not mn:
        fail("docs/MODULES.mn.md: the Mongolian '## Модулиуд' section was not found")

    def listed(section, label, where):
        for line in section.splitlines():
            if label in line:
                return dotted_list(line.split(":", 1)[1] if ":" in line else line)
        fail("%s: no %r list found" % (where, label))
        return None

    en_win = None
    for line in en.splitlines():
        if line.startswith("`memory`") or "Windows (" in line:
            en_win = dotted_list(line.split(":", 1)[1] if ":" in line else line)
            break
    if en_win is None:
        fail("docs/MODULES.md '## Modules': the Windows module list was not found")
    en_lin = listed(en, "Linux (", "docs/MODULES.md '## Modules'")
    mn_win = listed(mn, "Windows (", "docs/MODULES.mn.md '## Модулиуд'")
    mn_lin = listed(mn, "Linux (", "docs/MODULES.mn.md '## Модулиуд'")

    for label, listed_mods, code_mods in (
        ("docs/MODULES.md '## Modules' Windows", en_win, win),
        ("docs/MODULES.md '## Modules' Linux", en_lin, lin),
        ("docs/MODULES.mn.md '## Модулиуд' Windows", mn_win, win),
        ("docs/MODULES.mn.md '## Модулиуд' Линукс", mn_lin, lin),
        ("linux/README.md '## Modules'", first_list(
            slice_block(lreadme, "\n## Modules (order of volatility)\n", "\nCoverage"),
            "linux/README.md '## Modules (order of volatility)'"), lin),
        # linux/README.mn.md carries the same list, so it can go stale exactly
        # the way every other duplicated module list in this repo already has.
        ("linux/README.mn.md '## Модулиуд'", first_list(
            slice_block(lreadme_mn, "\n## Модулиуд (volatility-ийн дарааллаар)\n", "\nХамрах"),
            "linux/README.mn.md '## Модулиуд (volatility-ийн дарааллаар)'"), lin),
    ):
        if listed_mods is None:
            continue
        if listed_mods != code_mods:
            fail("%s lists %d module(s) %s, the code has %d %s"
                 % (label, len(listed_mods), listed_mods, len(code_mods), code_mods))

    if en_win is not None and mn_win is not None and en_win != mn_win:
        fail("docs/MODULES: the English and Mongolian Windows module lists differ")
    if en_lin is not None and mn_lin is not None and en_lin != mn_lin:
        fail("docs/MODULES: the English and Mongolian Linux module lists differ")

    # the counts written into the Mongolian labels, e.g. "Windows (30):"
    for label, code_mods in (("Windows", win), ("Linux", lin)):
        for m in re.finditer(r"\*\*%s \((\d+)\):\*\*" % label, mod_en + mod_mn):
            if int(m.group(1)) != len(code_mods):
                fail("docs/MODULES: '%s (%s)' but the code has %d modules"
                     % (label, m.group(1), len(code_mods)))

    # 3. every emitted technique has a row in docs/MITRE_ATTACK.md
    emitted = set()
    for block in (
        slice_block(ps1, "function Get-Technique", "\n}"),
        slice_block(sh, "map_technique() {", "\n}"),
        slice_block(sh, "ioc_technique() {", "\n}"),
    ):
        emitted.update(re.findall(r"\bT\d{4}(?:\.\d{3})?\b", block))
    documented = set(re.findall(r"\bT\d{4}(?:\.\d{3})?\b", mitre))
    missing = sorted(emitted - documented)
    if missing:
        fail("docs/MITRE_ATTACK.md is missing technique(s) a collector emits: %s" % ", ".join(missing))

    # 4. the Module columns name real modules, and the Linux side is complete.
    # `context` is a finding *category* raised by the `containers` module; it sat
    # in the Module column reading as a 19th Linux module while `containers`
    # itself appeared nowhere. Check 3 is blind to it - it only diffs ids.
    def module_cells(section):
        """The first cell of every table row that starts with a `backticked` name."""
        return sorted(set(re.findall(r"^\|\s*`([^`]+)`\s*\|", section, re.M)))

    # slice_block falls back to end-of-file when an end marker is gone, which would turn a
    # renamed heading into a confusing "Module column names 12 names" failure instead of
    # naming the real cause. Check the markers exist first and say so plainly.
    for marker in ("\n## By tactic (Linux", "\n### Raised by the IOC engine",
                   "\n## Evidence / execution-history sources",
                   "\n### Tactic-аар (Linux", "\n#### IOC engine",
                   "\n### Нотолгоо / гүйцэтгэлийн түүхийн эх сурвалж"):
        if marker not in mitre:
            fail("docs/MITRE_ATTACK.md: the '%s' heading was renamed or removed, so the "
                 "Module-column checks below cannot be scoped correctly - update "
                 ".github/scripts/check_docs_parity.py to match." % marker.strip())

    win_sec = slice_block(mitre, "## By tactic (Windows", "\n## By tactic (Linux")
    lin_sec = slice_block(mitre, "## By tactic (Linux", "\n### Raised by the IOC engine")
    # The third Module-column table. It was previously unchecked, so a finding category or a
    # retired module could sit in it indefinitely - the same defect check 4 exists to catch.
    # Its artifacts (prefetch, Amcache/LNK, Recycle Bin, MFT) are all Windows-side.
    ev_sec = slice_block(mitre, "## Evidence / execution-history sources", "\n---")

    # The Mongolian half carries the SAME tables. Without checking it too, a
    # module renamed in code would break the English tables and leave the
    # Mongolian ones quietly wrong -- which is the drift this whole script
    # exists to catch, just in the other language.
    mn_win = slice_block(mitre, "### Tactic-аар (Windows", "\n### Tactic-аар (Linux")
    mn_lin = slice_block(mitre, "### Tactic-аар (Linux", "\n#### IOC engine")
    mn_ev = slice_block(mitre, "### Нотолгоо / гүйцэтгэлийн түүхийн эх сурвалж", "\n*ATT&CK")
    for where, section, code_mods in (("Windows", win_sec, win), ("Linux", lin_sec, lin),
                                      ("Evidence / execution-history sources", ev_sec, win),
                                      ("Windows (Монгол)", mn_win, win),
                                      ("Linux (Монгол)", mn_lin, lin),
                                      ("Нотолгоо (Монгол)", mn_ev, win)):
        if not section:
            fail("docs/MITRE_ATTACK.md: the '%s' section was not found"
                 % (("## " + where) if where.startswith("Evidence")
                    else "## By tactic (%s" % where))
            continue
        bogus = [m for m in module_cells(section) if m not in code_mods]
        if bogus:
            fail("docs/MITRE_ATTACK.md '%s': Module column names %s, which the "
                 "code has no module for - a finding category is not a module: %s"
                 % (where if where.startswith("Evidence") else "By tactic (%s)" % where,
                    "one name" if len(bogus) == 1 else "%d names" % len(bogus),
                    ", ".join(bogus)))

    # Linux only: the doc promises a complete split of MOD_NAMES into
    # "raises findings" and "evidence-only", so neither half may lose a module.
    if lin_sec:
        ev = slice_block(lin_sec, "Evidence-only Linux modules", "\n\n")
        if not ev:
            fail("docs/MITRE_ATTACK.md: the 'Evidence-only Linux modules' list was not found")
        else:
            accounted = set(module_cells(lin_sec)) | set(re.findall(r"`([^`]+)`", ev))
            absent = [m for m in lin if m not in accounted]
            if absent:
                fail("docs/MITRE_ATTACK.md 'By tactic (Linux)': module(s) in neither the "
                     "findings table nor the evidence-only list: %s" % ", ".join(absent))

    # docs/THREATS.md (EN/MN): every module named in the Modules column of the
    # in-scope and partial tables is a real module of either edition, and both
    # languages name the same ones row for row. A threat must never be shown
    # as covered by a module that does not exist.
    for rel in ("docs/THREATS.md", "docs/THREATS.mn.md"):
        try:
            th = read(root, rel)
        except Exception:
            fail("%s is missing" % rel)
            continue
        rows = re.findall(r"^\|[^|\n]+\|((?:\s*`[a-z0-9]+`)+)\s*\|", th, re.M)
        if not rows:
            fail("%s: no Modules column found" % rel)
        for cell in rows:
            for m in re.findall(r"`([a-z0-9]+)`", cell):
                if m not in win and m not in lin:
                    fail("%s: the Modules column names `%s`, which neither collector has" % (rel, m))
    try:
        th_en = re.findall(r"^\|[^|\n]+\|((?:\s*`[a-z0-9]+`)+)\s*\|", read(root, "docs/THREATS.md"), re.M)
        th_mn = re.findall(r"^\|[^|\n]+\|((?:\s*`[a-z0-9]+`)+)\s*\|", read(root, "docs/THREATS.mn.md"), re.M)
        if [c.split() for c in th_en] != [c.split() for c in th_mn]:
            fail("docs/THREATS.md and docs/THREATS.mn.md name different modules in their Modules columns")
    except Exception:
        pass

    if FAILURES:
        for f in FAILURES:
            sys.stderr.write("FAIL  %s\n" % f)
        sys.stderr.write("%d docs-parity failure(s)\n" % len(FAILURES))
        return 1
    print("OK: docs and code agree - windows=%d modules, linux=%d modules, "
          "%d emitted technique(s) documented, every ATT&CK Module cell is a real module"
          % (len(win), len(lin), len(emitted)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
