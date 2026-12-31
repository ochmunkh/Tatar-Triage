# Analysis tools

[Монгол](TOOLS.mn.md) · [← README](../README.md) · [After collection](AFTER-COLLECTION.md)

Seven small command-line tools work on what the collectors write. They are
read-only, offline, use only the Python 3 standard library, and need nothing
installed on the suspect host - run them on the analyst's machine.

| Tool | Question it answers | Needs |
|---|---|---|
| `tools/tatar-diff.py` | What changed on this host since the baseline? | two scans, schema 1.7 |
| `tools/tatar-timeline.py` | What happened, in what order? | one evidence folder |
| `tools/tatar-aggregate.py` | Which host differs from the rest? | many scans, schema 1.7 |
| `tools/tatar-review.py` | What did I already decide about this finding? | a scan, schema 1.7, and a `reviewed.json` you keep |
| `tools/tatar-siem.py` | How do I get the findings into a SIEM? | one or more scans |
| `tools/tatar-navigator.py` | Which ATT&CK techniques do the findings point at? | one or more scans |
| `tools/tatar-loldrivers.py` | Which known vulnerable or malicious drivers should the next run look for? | the LOLDrivers `drivers.json` you downloaded |

## Baseline diff

    python3 tools/tatar-diff.py BEFORE AFTER [--all] [--json] [--fail-on-new] [--reviews reviewed.json]

BEFORE and AFTER are an evidence folder, a `summary.json` or a `findings.json`.
Findings are matched by `fingerprint`, which is stable across runs: a process
ID or a count in the message does not change it, a different port or path does.
The result is four groups: new, resolved, changed (same fingerprint, different
`contentHash`: severity, confidence or detail moved) and unchanged.
`--fail-on-new` exits 2 when something is new, so a scheduled scan can alert.
Scans from collectors older than 1.9.0 carry no fingerprint and are refused
with a clear message rather than compared by guesswork.
Each line shows the finding's `ruleId` (schema 1.11), and `--json` adds `byRule`:
for each ruleId, how many findings are new and how many resolved, so a check
that got noisier between two scans is named.

## Unified timeline

    python3 tools/tatar-timeline.py EVIDENCE_DIR [--out FILE] [--format timesketch|jsonl] [--since ISO] [--until ISO]

Merges `timeline.csv` with the findings of the same run into one UTC-ordered
list. The CSV carries the columns Timesketch imports (`message`, `datetime`,
`timestamp_desc`, `data_type`). Cells that start with `=`, `+`, `-` or `@` are
prefixed with an apostrophe. A time with no zone is not guessed; such rows are
counted on stderr. The Windows `timeline.csv` writes ISO 8601 UTC from 1.9.0.

## Stacking across hosts

    python3 tools/tatar-aggregate.py PATH [PATH ...] [--by fingerprint|path] [--format text|csv|json] [--max-hosts N] [--reviews reviewed.json]

Counts how many hosts carry each finding (or each path a finding names) and
lists the rarest first. A host scanned twice counts once, with its newest scan.

## Reviewed verdicts

    python3 tools/tatar-review.py add reviewed.json --scan EVIDENCE_DIR --id TTR-F-007 --verdict good --note "my own scanner" --reviewer NAME
    python3 tools/tatar-review.py apply EVIDENCE_DIR --reviews reviewed.json [--all] [--json] [--fail-on-bad] [--fail-on-unreviewed]

A finding is a lead, not a verdict. This tool keeps the analyst's own answer next
to it, keyed by `fingerprint`, so it carries over to every later scan of the same host.
The verdicts are `good` (looked at it, it is expected), `suspicious` (not decided)
and `bad` (confirmed); a finding with no entry is *unreviewed*. `add --scan` also
records the finding's `contentHash`: if the finding later changes (severity,
confidence or detail), the review is reported as *stale* and the finding counts as
unreviewed again, so a `good` never hides a finding that got worse. `apply` groups a
scan by verdict; `--fail-on-bad` and `--fail-on-unreviewed` exit 2 for use in a
script. `reviewed.json` is plain JSON, sorted, written atomically, and safe to keep in
version control. A malformed file stops the run with exit 1 rather than being guessed at.

`tatar-diff.py --reviews` hides what you reviewed as good from *new* and *changed*
(counted as `reviewedGood`) and tags the rest `{bad}`, `{suspicious}` or `{stale}`;
`--fail-on-new` then ignores the cleared ones. `tatar-aggregate.py --reviews` drops
the good ones and adds a `verdict` column (the worst verdict wins).

## SIEM export

    python3 tools/tatar-siem.py PATH [PATH ...] [-o FILE] [--bulk INDEX] [--all] [--reviews reviewed.json]

One ECS-style JSON object per finding, one per line (NDJSON). `@timestamp` is the
finding's `collected_at`; a time that is not UTC is never guessed (the scan time is
used, and if that is not UTC either the finding is skipped and counted). `event.*`
carries id, dataset and severity (High 70, Review 40), `rule.id` the finding's
`ruleId` (schema 1.11), `threat.*` the ATT&CK technique ids, `file.path` the paths the finding names, and `tatar.*` everything
else: fingerprint, contentHash, confidence, artifact class, detail, recommendation,
evidence and, with `--reviews`, the verdict. `--bulk INDEX` writes the Elasticsearch
bulk format with the fingerprint and host as `_id`, so importing the same scan twice
does not duplicate it. The output is pure ASCII JSON: control and bidirectional
characters from the host arrive escaped. Exit 2 means some findings were skipped.

## ATT&CK Navigator layer

    python3 tools/tatar-navigator.py PATH [PATH ...] [-o layer.json] [--name NAME] [--all] [--reviews reviewed.json]

Writes a layer file for the MITRE ATT&CK Navigator (enterprise matrix): one cell for
every technique id a finding names, scored 100 when any finding for it is High and 50
when all are Review. The cell comment gives the number of findings and their categories.
Allowlisted findings are left out (`--all` keeps them); with `--reviews`, findings you
reviewed as good are left out and bad ones are noted in the comment. The layer shows
what the scan points at, not what was proven. Ids that are not of the form `T1234` or
`T1234.567` are ignored and counted on stderr. Exit 2 means an input could not be read.
Open the file with the Navigator's "Open existing layer".

## Known vulnerable drivers (LOLDrivers)

    python3 tools/tatar-loldrivers.py drivers.json [-o ioc.json] [--category all|vulnerable|malicious] [--merge FEED]

Turns the LOLDrivers catalogue (`https://www.loldrivers.io/api/drivers.json`, downloaded by
you; the tool makes no network call) into an IOC feed for `-IOCFile` / `--ioc`. Only the
SHA-256 of each known sample is taken: the catalogue itself says its names are for hunting,
not for matching, and a name alone would flag a renamed harmless file. The Windows edition
hashes every running and auto-start kernel driver, so a listed driver loaded on the host
becomes an IOC match (High). A match is not proof of infection: find who installed the
driver and when. Fan, RGB and overclocking utilities ship listed vulnerable drivers (MSI
Afterburner's RTCore64.sys, Gigabyte's gdrv.sys, ASUS's AsIO.sys), so where such utilities
are installed start with `--category malicious` and add the vulnerable drivers once you
know which utilities belong there; otherwise the report fills with High findings for them. `--merge` keeps the ips, domains and filenames of an existing feed. The
comment in the feed names the newest catalogue entry and the SHA-256 of the catalogue
file, so a stale feed can be told apart. Exit 1 means the catalogue could not be read or
the feed could not be written, 2 that no SHA-256 was found.

## Recommendation (schema 1.8)

Every finding carries `recommendation`: one static next step chosen by category, for
example "Hash the file, check where it came from and when it was created, and compare it
with your allowlist before treating it as hostile." It is a pointer for the analyst, not
a verdict, and it never uses the content of the finding. Both editions carry the same
text; `tests/fixtures/recommendations.tsv` is the shared reference the tests check.
The viewer shows it as "Recommendation".

## After the tools

Which collected file feeds which analyst tool: [AFTER-COLLECTION.md](AFTER-COLLECTION.md).
