<p align="center">
  <img src="banner.png" alt="TATAR Triage Toolkit" width="880">
</p>

<p align="center">
  <b>Fast, single-file DFIR triage for Windows (PowerShell) and Linux (Bash): it collects the evidence, judges it, and says where to look first.</b>
</p>
<p align="center">
  <b>English · <a href="README.mn.md">Монгол</a></b>
</p>

<p align="center">
  <img src="https://github.com/ochmunkh/Tatar-Triage/actions/workflows/ci.yml/badge.svg" alt="CI">
  <img src="https://img.shields.io/badge/version-1.17-blue" alt="v1.17">
  <img src="https://img.shields.io/badge/platform-Windows%20%7C%20Linux-0078D6" alt="Windows and Linux">
  <img src="https://img.shields.io/badge/modules-33-5eead4" alt="33 modules">
  <img src="https://img.shields.io/badge/license-MIT-brightgreen" alt="MIT">
</p>

---

When an endpoint shows signs of compromise you need to preserve evidence *quickly*, without installing a dozen tools. TATAR collects the volatile and persistent artifacts that matter, in order of volatility, into one hashed evidence folder, and writes a one-page summary of **leads for review** (not verdicts).

> Built for first responders and analysts who need triage logs **fast**, on-scene, with no dependencies.

> **Nothing leaves the machine.** Tatar Triage makes no network calls, sends no telemetry and needs no account (AV-01). It runs as a standard user, changes nothing on the examined host and installs nothing (AV-07, AV-08); apart from short-lived scratch files that it removes, it writes only the evidence folder you point it at. What an EDR may still notice and how each claim is tested: [security model](docs/SECURITY-MODEL.md).

<p align="center">
  <img src="docs/how-it-works.png" alt="How it works: collect, judge, explain" width="880">
</p>

## Quick start

**Windows** (PowerShell 5.1+, Administrator recommended):

```powershell
Set-ExecutionPolicy -ExecutionPolicy Bypass -Scope Process -Force
.\Tatar.ps1 -All -OutputPath E:\Evidence -CaseId IR-2026-014 -Examiner "Name" -Compress
```

The setting lasts only for that PowerShell window and ends with it; the machine's execution policy is not changed.

**Linux** (Bash, root recommended):

```bash
chmod +x linux/tatar-linux.sh
sudo ./linux/tatar-linux.sh --all --output /mnt/usb/evidence --caseid IR-2026-014
```

Add `-List` / `--list` to see the modules and `-DryRun` / `--dry-run` to check the plan without writing anything. Every run ends with an exit code (0 clean, 2 finished with issues) and a folder you can open with the offline [`viewer`](tools/viewer.html).

Have your own indicators? Put SHA-256 hashes, IPs, domains and file names in a JSON file shaped like [`ioc.sample.json`](ioc.sample.json) and add `-IOCFile feed.json` (Linux: `--iocfile feed.json`); the sample is a template to copy, and the collector reads it the same way. A match becomes a High finding marked IOC, even if your allowlist had cleared it. It is a lead to confirm, not a verdict; [how matching works](docs/MODULES.md).

## Your first triage

Run it, then open `summary.txt` in the evidence folder. Findings come first, strongest first, each with its module, ATT&CK technique and the evidence behind it. This excerpt is from the Windows Sandbox lab in [VALIDATION.md](docs/VALIDATION.md), where the stand-ins were planted on purpose:

```text
  [High] (drivers) [T1543.003,T1068] Kernel driver loads from a user-writable folder: tatarlabdrv
        C:\Users\Public\tatarlabdrv.sys | state Stopped, start Auto | Loading a driver needs administrator rights ...
  [High] (process) [T1059.001] Suspicious parent-child: winword.exe -> powershell.exe (PID 6504)
  [High] (indicators) [T1195,T1059.006] ML model file runs code when loaded (pickle calls posix.system): ...\Downloads\lab-model.pkl
  [Review] (process) [T1105] Command line carries a URL to a bare public IP address (9.9.9.9) in PowerShell history, line 2
```

Then open `summary.json` in the offline [`viewer`](tools/viewer.html) for a next step per finding, and read `tatar.log` for what the run could not collect. A finding is a lead to check, not a verdict: on a machine nobody attacked, expect a few Review findings, and [What a clean machine shows](docs/EXPECTED.md) lists the usual ones.

## What you get

- **33 modules** on Windows and 18 on Linux, run in RFC 3227 order of volatility, behind one output contract (`schemaVersion 1.9`).
- **Minutes, not hours.** A full run took 10 seconds to a minute on the Linux systems tested and 25 seconds to 3.5 minutes on Windows, the longest on a developer workstation with large project folders; `-Quick` takes seconds ([Tested on](docs/TESTED.md)).
- **Read-only first.** Heavy or destructive actions (memory dump, hive save, full EVTX) are off unless you switch them on. It never extracts or decrypts passwords.
- **Standard user, offline, AV-safe.** No network calls, no obfuscation, no AV/AMSI bypass. Actions an EDR can notice (`-CollectHives`, `-ExportEvtx`, `-MemoryDump`) are off unless you ask. [What it does and does not do on a live host](docs/AV-SAFETY.md).
- **Evidence you can verify.** SHA-256 manifest of every file, chain of custody, release attestation.
- **Findings with identity.** Each finding has a stable `fingerprint`, so two scans of a host can be compared (see the tools below).

Not a sandbox, not a memory analyser, not full-disk forensics: it answers one question quickly, *what is wrong on this machine right now, and where should I look first?*

<p align="center">
  <img src="docs/sample_summary.png" alt="Triage summary" width="760">
</p>

## How it compares

Different tools answer different questions. From each project's own pages as of December 2026; sources, more tools and what each does better are in [Comparison](docs/COMPARISON.md).

| | KAPE | Velociraptor | UAC | Chainsaw · Hayabusa | **Tatar Triage** |
|---|---|---|---|---|---|
| What it is | Windows collector: copies files by target, runs parsers over them | Endpoint platform with a server; can also build an offline collector | Collector for Linux, macOS and other Unix-like systems | Hunts through Windows event logs with Sigma and its own rules | Live triage: collects, judges, and says what to look at first |
| Runs on | Windows | Windows, Linux, macOS | Unix-like systems | Windows, Linux, macOS | Windows (PowerShell 5.1+), Linux (Bash) |
| Form | Executable | Executable | Shell script | Executable | Script you can read |
| Gives findings | Through the parsers it runs | Through the queries you choose, Sigma among them | No, it collects | Yes, rule hits | Yes, with ATT&CK, confidence, evidence and a next step |
| Without administrator or root | Not stated | Not stated | Yes, with a flag, collecting less | Reads files you give it | Yes, by default, and says what it could not read |
| Many hosts | Run on each host | Built for fleets | Run on each host | Hayabusa through Velociraptor | Run on each host; compare scans offline |
| Licence | Free for internal use, licensed for third-party work | AGPL-3.0 | Apache-2.0 | GPL-3.0 · AGPL-3.0 | MIT |

They work together: Tatar Triage to decide whether a host matters, a collector to acquire it, an event-log hunter on the logs you exported.

## Validation at a glance

Measured on 1.17.2. These are lab and test-machine results, not a detection rate for real intrusions; every miss and its reason is in [Validation](docs/VALIDATION.md).

| Measure | Result |
|---|---|
| Automated tests on every commit | 61 test scripts. Windows contract 238, Linux contract 45; security tests 66 (Linux) and 50 (Windows); all passing |
| Planted stand-ins, Windows Sandbox | 45 of 50 raised a finding; 2 reported only, 2 missed (RDP enabled, a Defender exclusion while Defender is stopped), 1 not reproducible offline |
| Atomic Red Team, Windows, 60 tests | Of the 27 that left something to find: 16 findings, 4 reported, 7 not covered on purpose because the check would cost more false positives than it finds. 17 left nothing to find; 16 could not run in the Sandbox (no network, Defender or domain) |
| Atomic Red Team, Linux, 30 tests | Of the 8 that left something to find: 4 findings, 4 reported. 10 left nothing to find; 12 did not run or were skipped (one deletes the whole filesystem) |
| Hosts with nothing planted | 7 systems: no High finding, 17 Review, each traced to something ordinary ([what a clean machine shows](docs/EXPECTED.md)) |
| Real systems | 7, from Windows 11 and Server 2019 to Ubuntu, Debian, Kali, Rocky and CentOS ([Tested on](docs/TESTED.md)); 3 false positives or gaps found and fixed |

## Analysis tools

`tools/viewer.html` reads a run in the browser, offline. Six small Python tools, standard library only, compare scans with a baseline, build a timeline, find the host that differs from the rest, record what you decided, send findings to a SIEM and draw an ATT&CK Navigator layer ([Analysis tools](docs/TOOLS.md)).

## Documentation

| Read this | For |
|---|---|
| [Usage](docs/USAGE.md) | Requirements, every option, exit codes |
| [Modules and ATT&CK](docs/MODULES.md) | What each module collects, technique mapping |
| [Output](docs/OUTPUT.md) | Summary, findings, execution log, folder layout |
| [Analysing the evidence](docs/ANALYSIS.md) | Correlation, Sigma hand-off, what to do next |
| [What the evidence is](docs/EVIDENCE.md) | `artifactClass`, platform differences, known-answer checks |
| [Architecture](docs/ARCHITECTURE.md) | Data flow, findings model, allowlist and IOC engines |
| [Handling and limits](docs/OPERATIONS.md) | Operational notes, AV, known limitations |
| [Feeds of known malware](docs/IOC-FEEDS.md) | Recognise known malware offline: what a feed catches, how large it can be, how to prepare one |
| [Security model](docs/SECURITY-MODEL.md) | What it promises and does not, trust boundaries, how to check it yourself |
| [What a clean machine shows](docs/EXPECTED.md) | The Review findings an unattacked machine raises, and how to confirm and quiet them |
| [Personal data and retention](docs/PRIVACY.md) | What in the output is personal data, collecting less, where it goes, how long to keep it |
| [Walkthrough](docs/WALKTHROUGH.md) · [Playbooks](docs/PLAYBOOKS.md) · [Reporting](docs/REPORTING.md) | A first investigation, what to do with each finding, how to carry findings into a report |
| [Linux edition](linux/README.md) | The Bash collector on its own |
| [Changelog](CHANGELOG.md) | Every release |
| [Security testing](docs/SECURITY-TESTING.md) · [Validation](docs/VALIDATION.md) · [Tested on](docs/TESTED.md) | How it is tested, lab results, an Atomic Red Team round, the systems it ran on |
| [Coverage](docs/COVERAGE.md) · [After collection](docs/AFTER-COLLECTION.md) · [Comparison](docs/COMPARISON.md) | What is and is not collected, which tool reads which file, how it differs |

Most documents have a Mongolian twin (`.mn.md`); coverage, after-collection, comparison, AV-safety, ATT&CK, tools, security-testing and validation are English only.

## Legal

For **authorized** use only: systems you own or have explicit written permission to examine. You are responsible for complying with applicable law and policy.

The evidence folder holds sensitive information about the examined host (accounts, command lines, network connections, file names). Where a collection is part of a cyber security risk assessment or an information security audit in Mongolia, the Law on Cyber Security (articles 8.5 and 9.6) makes the resulting reports confidential. Treat the evidence folder the same way: keep it encrypted, pass it only to those entitled to it, and do not leave a copy on the examined host.

The output contains personal data. What it contains, how to collect less, and the retention and accountability questions your organisation has to answer (UK GDPR, EU GDPR, CCPA and similar) are in [Personal data and retention](docs/PRIVACY.md).

## Contact

**Author:** Enkhbat.O, Security Analyst ·
[Facebook](https://www.facebook.com/enkhbat.o/) · [GitHub](https://github.com/ochmunkh)

Found a security problem in the tool itself? See [`SECURITY.md`](SECURITY.md) and report it privately. Want to contribute? [`CONTRIBUTING.md`](CONTRIBUTING.md).

## License

MIT (see `LICENSE`).
