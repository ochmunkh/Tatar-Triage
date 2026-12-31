# Output, summary and log

[Монгол](OUTPUT.mn.md) · [← README](../README.md)

<p align="center">
  <img src="sample_summary.png" alt="Triage summary (1.19.0, lab run)" width="780">
</p>

<p align="center">
  <img src="sample_output_tree.png" alt="Evidence folder layout" width="780">
</p>

<p align="center">
  <img src="sample_report.png" alt="Consolidated report (sample, redacted data)" width="780">
</p>

<p align="center">
  <img src="viewer.png" alt="The offline viewer" width="780">
</p>

## Triage summary & findings

Every run ends with an analyst-first one-pager so the IR lead knows **what to look at first**:

- **`summary.txt`** — host / OS / case metadata, quick stats (process count, listening ports, established connections, accounts, hashed binaries, … the same keys on every platform) and the aggregated **Suspicious findings** list, sorted by severity. Each finding starts with its id (`TTR-F-001`, the one `findings.json`, `relatedIds` and the viewer use); a finding that needs attention has a `next :` line (its `recommendation`) and, when a correlation rule linked it, a `linked :` line. The header carries a `Coverage :` line, and NEXT STEPS opens with this run's own steps: which leads to open first, how many modules did not see everything (with root / Administrator suggested only when a module was refused access), and the allowlist draft when usually-normal findings were raised. When one rule raises more than three findings that differ only in a name, a path or a number, the summary prints three and names the ids of the rest on one line (`... and N more of the same shape`); the counts, `summary.json` and `findings.json` keep every one.
- **`summary.json`** — the same data as structured JSON (`stats`, `findings[]` with `severity/category/message/detail`), ready for SIEM ingestion or scripted post-processing.

Findings come from the collectors themselves: LOLBAS-style command lines, obfuscated-script matches, PsExec artifacts, WMI event-subscription consumers, unquoted / user-writable service paths, `AlwaysInstallElevated`, security-log-cleared (1102) events, executables recently dropped in temp locations, and more.

> **Important:** findings are automated pattern matches — **leads for review, not verdicts**. Legitimate software (updaters, IT tooling) regularly appears; validate each lead against the full report before drawing conclusions.

Each finding in `findings.json` also carries a `fingerprint` (16 hex characters) and a `contentHash`. The fingerprint says what the finding *is*: its module, artifact class, category, its message (a process ID or a count such as "12 files" is masked) and the paths it names. It does not depend on when the scan ran, so the same finding on the same host has the same fingerprint in every scan, and `tatar-diff.py` uses it to tell new from old. The `contentHash` covers severity, confidence and detail, so a finding that stays but gets worse shows as *changed*. An IOC feed hit on an existing finding keeps that finding's fingerprint and only changes its content hash; an indicator found in the evidence becomes a finding of its own whose message names the indicator, so each indicator has its own stable fingerprint.

Since schema 1.11 every finding also carries `ruleId`, the stable id of the check that raised it: `WIN-PROC-PARENT-CHILD`, `LNX-PROC-MEMFD`, `WIN-TEXT-STAGER`. The fingerprint identifies one finding on one host; the ruleId identifies the check, so every finding a check raises shares it, on every host and in every version, however its message is worded. Allowlist `rules`, `tatar-diff.py` and the precision gate key on it instead of on message text. Every id either collector can emit is listed in [`schema/rules.json`](../schema/rules.json) with its edition, category, usual severity and a short title, and the build fails when the collectors and that list disagree. An id is never reused for a different check: a check that is removed takes its id with it.

`summary.txt` ends with **What could not be checked**, and since schema 1.10 each `moduleStatus` entry carries `coverage`: `Collected`, `Partial`, `AccessDenied`, `NotAvailable`, `Skipped` or `Error`. `status` says whether a module finished; `coverage` says whether what it collected is the whole picture. This is the section to read before trusting an empty one: a module that crashed (`Error`) or could not read what it needed (`AccessDenied`) produces the same empty output as a module that looked and found nothing, and only this tells them apart. The word is derived from that module's entries in `moduleLimitations`, which carry the reason verbatim, so there is one source of truth; anything the derivation does not recognise falls to `Partial`, which still says the coverage is incomplete.

Since schema 1.10 every finding also carries `usuallyNormal`, and `summary.json` carries `attentionCount` and `usuallyNormalCount` (which always add up to `activeFindingsCount`). A finding is *usually normal* when its shape is one that a machine nobody has touched shows anyway — the list in [EXPECTED.md](EXPECTED.md). This is a **reading order, not a severity and not a suppression**: the finding keeps its severity, stays in `findings[]`, and `summary.txt` lists it under its own `USUALLY NORMAL` heading rather than hiding it, so the two or three findings worth a look first are not buried under the dozen that a clean host always raises. A `High` finding is never marked usually normal. A reader who filters on `severity` sees exactly what they saw before.

Since schema 1.9 every finding also carries `relatedIds[]`: the ids of the other findings in the same document that a correlation rule linked to it (COR-01, COR-02, COR-03), sorted, recorded both ways and whether or not the link raised the confidence. It is empty when nothing was linked. Ids are numbered per run; to follow a link across scans, take the linked finding's fingerprint (`tatar-siem.py` writes both).

## Execution log (`tatar.log`)

Each run writes a timestamped execution log alongside the evidence:

```
[2026-07-10 22:26:16.693] [START ] module sysinfo (6/33)
[2026-07-10 22:26:17.721] [OK    ] module sysinfo finished in 1s
[2026-07-10 22:26:17.751] [START ] module hives (26/33)
[2026-07-10 22:26:17.995] [ERROR ] Hives failed: Access denied
[2026-07-10 22:26:17.996] [WARN  ] module hives finished in 0.2s with 1 error(s)
```

`tatar.log` is an *operational* log (it keeps growing after the manifest is hashed), so it is deliberately **excluded from `manifest_sha256.txt`**. Evidence files are all hashed as usual. The manifest itself cannot hash itself, so its SHA-256 is printed at the end of the run and written beside it to `manifest_sha256.txt.sha256`.

## Output

```
C:\Forensic\<HOST>_<YYYY-MM-DD_HH-mm-ss>\
├─ ARTIFACTS.md                      # what every file here is, and what opens it   (NEW)
├─ paste.txt                         # the whole run in <60 lines, for a ticket     (NEW)
├─ allowlist.suggested.json          # this host as an allowlist DRAFT              (NEW)
├─ TATAR_Report_<HOST>_<stamp>.txt   # consolidated human-readable report
├─ summary.txt                       # analyst-first triage summary + findings
├─ summary.json                      # same, machine-readable (SIEM/automation)
├─ findings.json                     # findings-only feed for SOAR / SIEM
├─ tatar.log                         # execution log, and what was NOT collected
├─ chain_of_custody.txt              # case/examiner/times/script hash
├─ manifest_sha256.txt               # SHA-256 of every collected file, `sha256sum -c` format (tatar.log excluded)
├─ manifest_sha256.txt.sha256        # SHA-256 of the manifest itself (`sha256sum -c manifest_sha256.txt.sha256`)
├─ timeline.csv                      # process / prefetch / recent / installs
├─ binary_hashes.txt                 # SHA-256 of running/service binaries (VT/IOC)
├─ external_ips.txt                  # public addresses of established connections, to look up afterwards
├─ recyclebin.csv
├─ arp.txt / routes.txt / dns_cache.txt / ipconfig.txt / hosts.txt
├─ firewall_rules.txt
├─ BrowserArtifacts\ · EventLogs\ · FsArtifacts\ · RDP\ · RegistryHives\ · MFT\
└─ (optional) ..\TATAR_<HOST>_<stamp>.zip (+ .sha256.txt)
```

## Schema stability

`summary.json` and `findings.json` carry `schemaVersion`. The rules for changing it:

- **A minor version (1.9 to 1.10) only adds.** A new field is optional, so output from an older run still validates, and a reader that does not know the field can ignore it. No field is removed, renamed or given a new meaning, and no value an existing field could take is withdrawn.
- **A major version (1.x to 2.0) is the only place for a breaking change:** a removed or renamed field, a changed type, or a new meaning for an existing value. It is named in the CHANGELOG as breaking and listed field by field.
- **Both editions write the same `schemaVersion`,** and the CI contract suites on each side hold them to the same rules.
- **Closed vocabularies only grow within a major version:** `severity` stays `High` or `Review`, and a new `category` or `artifactClass` is added, never repurposed.
- **`attackVersion` names the ATT&CK release the technique IDs follow.** Moving to a new ATT&CK release can change an ID; the field says which matrix a mapping was made against.
