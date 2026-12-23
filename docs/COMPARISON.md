# How Tatar Triage differs from other collectors

[Монгол](COMPARISON.mn.md) · [← README](../README.md) · [Coverage](COVERAGE.md)

Tatar Triage is one of several free tools that gather evidence from a live host. They
are not rivals so much as different answers to "what do I need in the first ten minutes,
and what am I allowed to run?". This page describes the difference in plain terms. The
descriptions of the other tools are taken from their public documentation as we understand
it, as of December 2026 (sources at the end); each project changes, so check theirs before
you rely on a row, and tell us when one is wrong. We have not benchmarked any of them.

| Tool | Platform | What it is mainly for |
|---|---|---|
| KAPE | Windows | Fast collection of files by "targets" and running parsers over them ("modules") |
| DFIR ORC | Windows | A configurable artefact collector maintained by ANSSI (LGPL-2.1+); you write the collection plan |
| CyLR | Windows, Linux, macOS | Copying a standard set of forensic files into one archive, quickly (GPL-3.0; asks for administrative rights) |
| FastIR Collector | Windows | Gathering artifacts into text and CSV files for review |
| IREC | Windows | A collector with a wizard, including disk-level and memory acquisition |
| UAC (Unix-like Artifacts Collector) | Linux, macOS and other Unix-like systems | Shell-based collection of files and command output, defined by artifact lists |
| unix_collector | Linux and other Unix-like systems | A single shell script gathering commands and files |
| Velociraptor | Windows, Linux, macOS | An endpoint platform with a server for querying and collecting across a fleet; it can also build a standalone offline collector |
| Chainsaw | Runs on Windows, Linux, macOS; reads Windows artefacts | Hunting through event logs and other Windows artefacts already collected, with Sigma and its own rules |
| Hayabusa | Reads Windows event logs | Sigma-based threat hunting and fast timelines from Windows event logs, on one host or many |
| **Tatar Triage** | Windows (PowerShell 5.1+), Linux (Bash) | Triage: collect, judge, and say what to look at first |

## At a glance

From each project's own pages as of December 2026; where a page did not state something, the table says "not stated" rather than guessing.

| | KAPE | Velociraptor | DFIR ORC | CyLR | UAC | **Tatar Triage** |
|---|---|---|---|---|---|---|
| What it is | Windows collector: copies files by target, runs parsers over them | Endpoint platform with a server; can also build an offline collector | Windows artefact collector (ANSSI): you configure what it copies | Live response collector: copies forensic files into a zip | Collector for Linux, macOS and other Unix-like systems | Live triage: collects, judges, and says what to look at first |
| Runs on | Windows | Windows, Linux, macOS | Windows | Windows, Linux, macOS | Unix-like systems | Windows (PowerShell 5.1+), Linux (Bash) |
| Form | Executable | Executable | Executable | Executable (.NET, self-contained) | Shell script | Script you can read |
| Gives findings | Through the parsers it runs | Through the queries you choose, Sigma among them | No, it collects | No, it collects | No, it collects | Yes, with ATT&CK, confidence, evidence and a next step |
| Without administrator or root | Not stated | Not stated | Not stated | No: it asks for administrative rights | Yes, with a flag, collecting less | Yes, by default, and says what it could not read |
| Many hosts | Run on each host | Built for fleets | Run on each host, from a build you configure | Run on each host | Run on each host | Run on each host; compare scans offline |
| Licence | Free for internal use, licensed for third-party work | AGPL-3.0 | LGPL-2.1+ | GPL-3.0 | Apache-2.0 | MIT |

## The differences that matter

**It judges as well as collects.** Most of the tools above stop at gathering files and
leave reading them to you or a second tool. Tatar Triage also raises findings, each with
a stable fingerprint, the evidence it came from, an ATT&CK technique, a confidence with
its reason, and a recommended next step, so two scans of one host can be compared and what
you already cleared stays cleared ([TOOLS.md](TOOLS.md)). Findings are leads, not verdicts.

**It runs without privilege where it can.** Collectors that copy locked files or read the
disk raw need Administrator or root. Tatar Triage runs as a standard user, tells you in the
report and in `tatar.log` what that cost, and does the privileged parts only when you ask
(`-CollectHives`, `-ExportEvtx`, `-MemoryDump`).

**It is read-only and offline, and the evidence is hashed.** It makes no network
connection, changes nothing on the host, and writes a SHA-256 manifest of everything it
collected, with a chain-of-custody record.

**It is built to pass antivirus.** It is a script you can read, it parses nothing
dangerous, and it does not ship a driver or an executable by default
([AV-SAFETY.md](AV-SAFETY.md)).

**It is small and mostly shallow on purpose.** The collection is wide but not deep: it
does not copy the disk, parse the MFT, read SRUM or carve. Where a tool above collects a
file and Tatar Triage lists it, that is the trade ([COVERAGE.md](COVERAGE.md)).

## What the others do better

- **Depth and acquisition.** KAPE, DFIR ORC and CyLR copy the files themselves, locked ones included, for deep analysis with mature parsers; Tatar Triage lists most of them instead.
- **Fleets.** Velociraptor queries and collects across thousands of endpoints from one server, live; Tatar Triage runs on one host at a time and compares the results offline.
- **Event-log hunting.** Chainsaw and Hayabusa apply thousands of Sigma rules to full event logs; Tatar Triage reads a fixed set of event IDs and judges a few of them.
- **Memory.** UAC can acquire Linux memory with the tools it drives; Tatar Triage only does so on Windows, with a `winpmem` you supply.
- **Platforms.** UAC covers macOS, the BSDs, Solaris, AIX and ESXi; Tatar Triage covers Windows and Linux.

## When to use something else

Use a raw-acquisition collector (KAPE, DFIR ORC, CyLR) when you are allowed to be
Administrator, the host is already known to be involved, and you need the files
themselves for deep analysis. Use Tatar Triage first when you do not yet know whether
the host matters, when you have an ordinary user session on a machine you may not
administer, or when you need to compare many hosts quickly. Many teams will use both:
Tatar Triage to decide, and a collector to acquire. What to do with each file afterwards
is in [AFTER-COLLECTION.md](AFTER-COLLECTION.md).

## Sources

Read in December 2026. Where a page did not state something, the table "At a glance" above says "not stated" rather than guessing.

- KAPE: [Kroll's KAPE page](https://www.kroll.com/en/services/cyber-risk/incident-response-litigation-support/kroll-artifact-parser-extractor-kape) (licensing and purpose)
- Velociraptor: [repository](https://github.com/Velocidex/velociraptor), [licence](https://github.com/Velocidex/velociraptor/blob/master/LICENSE), [documentation](https://docs.velociraptor.app/), [offline collections](https://docs.velociraptor.app/docs/deployment/offline_collections/)
- UAC: [repository](https://github.com/tclahr/uac), [documentation](https://tclahr.github.io/uac-docs/) (`--run-as-non-root`)
- Chainsaw: [repository](https://github.com/WithSecureOpenSource/chainsaw)
- Hayabusa: [repository](https://github.com/Yamato-Security/hayabusa)
- DFIR ORC: [repository](https://github.com/DFIR-ORC/dfir-orc) (description and LGPL-2.1+ licence, read December 2026)
- CyLR: [repository](https://github.com/orlikoski/CyLR) (platforms, administrative rights and GPL-3.0 licence, read December 2026)
