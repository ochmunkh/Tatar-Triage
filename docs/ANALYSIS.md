# Analysing the evidence

[Монгол](ANALYSIS.mn.md) · [← README](../README.md)

## Handing off to a Sigma hunter

The event-log module writes `EventLogs\evt_<ID>.csv` for 15 high-signal event
IDs, capped at 50 events each. That is a preview to read on the spot during
triage. It is deliberately small, and it is **not** a hunting corpus — a common
misreading worth stating plainly. The same holds for the rules that judge the
logs: they read the newest records (for example the newest 1,000 PowerShell
script blocks, event 4104), so whoever floods a log after the fact can push
older events out of reach. A run names a log that was full; a log already
rolled over is gone from the live host, and only a forwarded copy or an
`-ExportEvtx` taken earlier still has it.

When you want Sigma rules run over the full history, add `-ExportEvtx`. That
writes `Security.evtx`, `System.evtx`, `Application.evtx` and, where Sysmon is
installed, `Sysmon.evtx` into the same `EventLogs\` folder. EVTX — not CSV — is
what [Hayabusa](https://github.com/Yamato-Security/hayabusa) and
[Chainsaw](https://github.com/WithSecureLabs/chainsaw) take as input, so the
folder can be handed to either one unchanged:

```bash
hayabusa csv-timeline -d EventLogs/ -o timeline.csv
chainsaw hunt EventLogs/ -s sigma/ --mapping mappings/sigma-event-logs-all.yml
```

`-ExportEvtx` is off by default because exporting full logs is noisy and
occasionally flagged — see [AV / EDR safety](AV-SAFETY.md).

The division of labour is the point. TATAR answers *what is the state of this
host right now*; a Sigma engine answers *what matched across the whole log
history*. Those are different questions, and this folder is the seam between
them.

## Evidence correlation

One artifact is a lead. Two independent artifacts naming the **same path** is a
different kind of statement, and until 1.5.0 the tool threw it away: an analyst
had to notice by eye that the file Mark-of-the-Web says was downloaded is the
file UserAssist says was run.

The rules are deliberately **few and named**. A generic "anything that
co-occurs" pass would relabel coincidence as evidence, which is the failure this
project keeps correcting for — the first `useractivity` draft raised 144
findings, 142 of them noise. A rule fires only when two findings from
**different modules** name the same path, and it says in words what the
agreement means.

| Rule | Fires when | What it means |
|------|-----------|---------------|
| **COR-01** `download-then-execute` | `motw` and `useractivity` name the same path | a file that arrived from the internet was also executed |
| **COR-02** `autorun-on-suspect-file` | `persistence` and (`motw` or `indicators`) name the same path | an autorun entry points at a file that is itself suspect |
| **COR-03** `clickfix-lure-and-detection` | a Win+R command that downloads and runs code (`useractivity`, High) and a Defender detection or PowerShell script block name the same host, for the same user | the command a person was lured into typing is the one Defender or the script-block log saw |

COR-03 (Windows only, from 1.17.9) links by host, not by path: a ClickFix command names a web address, not a file. One machine alone is not enough, a detection recorded for another account is not linked, and RunMRU keeps no time for an entry, so no time window is forced on it and the reason says which came first is not known. Two lures to different hosts on the same machine stay two findings.

### Chain rules (COR-04 to COR-06, Windows, from 1.21.0)

COR-01 to COR-03 leave severity alone. A chain rule is the one place a finding's severity changes because of another: a strong sign of an intrusion (an active **High** from the Trigger list) makes the quieter leads on the same host part of that intrusion, so those **Review** findings are raised one step, to High. Each finding is raised at most once, never past High; a suppressed finding is neither a trigger nor raised. A usually-normal lead (an RMM tool that is present) is raised like any other and then leaves the usually-normal list, because a High is never usually normal. The raised finding says so in `confidenceReason` ("raised from Review to High") and keeps its confidence, so the findings that were High on their own still come first in "Start with"; both findings list each other in `relatedIds`. Because severity is part of the fingerprint, a raised finding has a different fingerprint from the same finding left at Review in another run.

| Rule | Trigger (High) | Raised (Review → High) | What it means |
|------|----------------|------------------------|---------------|
| **COR-04** `ransomware-preparation-chain` | `WIN-TEXT-RANSOM-PREP` | exfiltration tool, attacker tool by name, staging folder, RMM tool or history | shadow copies, backups or logs were being destroyed, so a tool found beside that is likely part of the same intrusion |
| **COR-05** `credential-theft-and-access` | credential dump, DCSync, Zerologon | RDP from a public address, password spraying, Kerberoasting, AS-REP roasting, Netlogon failures, RMM tool, attacker tool by name | credentials were taken, so a way in or a credential attack beside it is likely the same intrusion |
| **COR-06** `cleared-tracks-and-remote-access` | an event log cleared | RMM tool, RDP from a public address, attacker tool by name | a cleared log makes remote access or a tool found beside it more likely to be the reason |

Every ruleId a chain names must be in `schema/rules.json`; `check_rule_ids.py` fails the build otherwise, so a renamed rule cannot leave a chain that never fires.

`prefetch` and `autoruns` were named in these rules when they shipped and have
since been removed: both collect into the report but neither raises a finding,
so those rule halves could never fire while this table said they did. The gate
now refuses a rule that names a module which raises no finding.

COR-01 is Windows-only: Mark-of-the-Web is an NTFS alternate data stream and
nothing on Linux records that a file came from the internet. That asymmetry is
declared in `check_docs_parity.py`, which also fails the build if a rule names a
module that no longer exists — a rule pointing at a retired module would quietly
stop firing, and an analyst would read the unraised confidence as *the artifacts
did not agree*.

**What correlation changes, and what it does not.** It raises `confidence` to
**0.85** and rewrites `confidenceReason` to name the rule, both modules, the
shared path and the other finding's id. It does **not** touch severity, does not
merge findings, and does not invent one: correlation makes an existing lead more
credible, it does not make a new claim. The ladder is `0.4` Review → `0.7` High
→ `0.85` correlated → `0.95` IOC-confirmed.

It runs **last**, after the allowlist and after IOC matching, and skips both a
suppressed finding — the allowlist already judged that path known-good, so
correlating on it would re-raise exactly the noise it was there to remove — and
an IOC hit, whose `0.95` already outranks `0.85`.

The two editions disagree about case **on purpose**: `C:\Temp\X.EXE` and
`c:\temp\x.exe` are the same file and must correlate, while `/tmp/x` and
`/Tmp/X` are different files and must not. Both cases are asserted, on both
platforms.

## Collected — now what?

The hardest question a first responder asks is not *what do I run*, it is
*I have the folder, now what*. Three outputs answer it, and none of them costs
anything at collection time.

| File | What it is for |
|---|---|
| `ARTIFACTS.md` | Every file this run produced, what question it answers, and what opens it — `.evtx` → Hayabusa/Chainsaw, `.lnk` → LECmd, jump lists → JLECmd, hives → RegRipper. Built from the files actually produced, so a run that collected less says less. |
| `paste.txt` | The whole run in under 60 lines, to paste into a ticket or a chat with *"is this normal?"*. |
| `allowlist.suggested.json` | This host's findings as an allowlist **draft**, in the format `-Allowlist` already reads. |

**`paste.txt` is deliberately stable.** Durations, counters and process ids are
left out, and the findings are sorted by severity, category and message rather
than by discovery order. Two lines differ between runs and say so. A diff of two
paste logs therefore shows what changed on the *host*, not what the clock did —
the property that kept HijackThis logs useful for a decade. Verified by running
twice in a row: exactly the two declared lines differ.

**The allowlist draft is a draft.** It lists every path this host's findings
named, with nothing judged. Take it from a build you trust, delete what you
cannot vouch for, and then run the fleet against it so only the differences
show. A baseline taken from a host nobody checked will suppress exactly the
compromise you were looking for, which is why the file says so in its own
first field.

**The artifact dictionary is gated.** It is a hand-maintained list of names, and
this repository has shipped five stale ones. So `ARTIFACTS.md` ends with a
machine-checkable `Uncatalogued: N`, and CI fails on anything but `0`: a module
that starts writing a file nobody described breaks the build rather than
quietly shipping an unexplained artifact.

## Viewing findings (`tools/viewer.html`)

A single static page for reading `summary.json` or `findings.json` on **your own analysis machine**: open it in a browser and drop the file on it. It makes no network request (its Content-Security-Policy is `default-src 'none'`), renders every value as text, and adds nothing to the collector — the collector, its speed and its AV surface are unchanged.

For each finding it shows the confidence by name (Review, High, Correlated, IOC) with the reason, ATT&CK links built only from validated technique IDs, the paths the finding names, and a short next step for its `artifactClass`: what to ask, where to look, what is often benign, when to escalate. The guidance covers all 49 classes, contains no link, and never asks you to run anything on the affected host. Above the findings it puts what the collector could **not** do — skipped modules, modules that did not finish (`moduleStatus`), limitations — because an empty list means nothing without them.

Since 1.16 a finding also shows its fingerprint and the evidence it came from (report file and section), and the findings a correlation rule linked to it (`relatedIds`) as buttons: one press shows that finding alone. **Compare with an earlier scan** (pick the `summary.json` or `findings.json` of an earlier run on the same host) loads a second `summary.json` or `findings.json` of the same host and marks each finding *new*, *changed* (same fingerprint, different content) or *unchanged*, lists the findings that are *gone*, and adds a filter for it; the rule is the one `tools/tatar-diff.py` uses, run in the page.

Above the run details sit counter cards, a three-step view (what was looked at, where the findings came from, what needs you), a severity ring and the findings that need attention by module. Each card, tag and bar filters the list to exactly the findings it counts; the **Show** filter it sets holds *need attention*, *usually normal*, *suppressed* or *everything*, and is the one control for suppressed findings. The **Possible attack path** panel places the strongest leads (High, IOC, correlated) in ATT&CK v20.1 tactic order, Stealth / Defense impairment included, and draws a line where a correlation rule linked two of them; a node opens its finding. It is inferred from the findings alone and says so: confirm each step before writing it up as what happened.

Each card line carries the finding id, the one `summary.txt` prints. **Start with**, the first thing in the summary, names the first lead of up to three different shapes among the findings that need attention, as a button that opens it. **Group repeats** (on by default) lists findings of one shape - the same rule, differing only in a name, a path or a number, as in `summary.txt` - three at a time, with a button for the rest; nothing is dropped, and the count says how many were grouped. Grouping is presentation only: `findings.json` and `summary.json` keep every finding as its own record, so a SIEM or a script sees all of them. The list is divided into *need attention*, *usually normal* and *suppressed*, and limitation lines of one kind past the third are counted on one line.

`.github/scripts/check_viewer.py` is a CI gate: the policy hashes must match the file, the script may use no HTML-string sink, network call or storage, the file must be plain ASCII, guidance must exist for exactly the closed `artifactClass` set, every module of both collectors must sit in one overview group and every technique they emit in one attack-path column. `tests/test-viewer.py` (Playwright, run in CI) loads hostile, old-schema and empty files and checks that the attack-path lines are drawn. After a deliberate edit of the viewer's script or style, `python .github/scripts/check_viewer.py --seal` refreshes the policy hashes.
