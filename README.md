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
  <img src="https://img.shields.io/badge/version-1.24.0-blue" alt="v1.24.0">
  <img src="https://img.shields.io/badge/platform-Windows%20%7C%20Linux-0078D6" alt="Windows and Linux">
  <img src="https://img.shields.io/badge/modules-33-5eead4" alt="33 modules">
  <img src="https://img.shields.io/badge/license-MIT-brightgreen" alt="MIT">
  <a href="https://www.bestpractices.dev/projects/18621"><img src="https://www.bestpractices.dev/projects/18621/badge" alt="OpenSSF Best Practices"></a>
</p>

---

When an endpoint shows signs of compromise you need to preserve evidence *quickly*, without installing a dozen tools. TATAR collects the volatile and persistent artifacts that matter, in order of volatility, into one hashed evidence folder, and writes a one-page summary of **leads for review** (not verdicts).

> Built for first responders and analysts who need triage logs **fast**, on-scene, with no dependencies.

> **Nothing leaves the machine.** Tatar Triage makes no network calls, sends no telemetry and needs no account (AV-01). It runs as a standard user, changes nothing on the examined host and installs nothing (AV-07, AV-08); apart from short-lived scratch files that it removes, it writes only the evidence folder you point it at. Windows itself may fetch a certificate revocation list while a file's signature is checked ([AV-safety](docs/AV-SAFETY.md#what-is-not-claimed)). What an EDR may still notice and how each claim is tested: [security model](docs/SECURITY-MODEL.md).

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

Add `-List` / `--list` to see the modules and `-DryRun` / `--dry-run` to check the plan without writing anything. Every run ends with an exit code (0 clean, 2 finished with issues, 3 a High finding with `-FailOn High`, or a correlated one with `-FailOn Correlated`) and a folder you can open with the offline [`viewer`](tools/viewer.html).

Have your own indicators? Put SHA-256 hashes, IPs, domains and file names in a JSON file shaped like [`ioc.sample.json`](ioc.sample.json) and add `-IOCFile feed.json` (Linux: `--iocfile feed.json`); the sample is a template to copy, and the collector reads it the same way. A match becomes a High finding marked IOC, even if your allowlist had cleared it. It is a lead to confirm, not a verdict; [how matching works](docs/MODULES.md).

## Your first triage

Run it, then open `summary.txt` in the evidence folder. Its **Verdict** line, also printed on the console, answers the first question: *LOOK FURTHER* with the number of active High findings, or *no High finding*, which is not a clean bill of health. Findings come first, strongest first, each with its id, module, ATT&CK technique, the evidence behind it and a next step, and the summary ends with what the run could not check. This is a real 1.19.0 run from the Windows Sandbox lab in [VALIDATION.md](docs/VALIDATION.md), where the stand-ins were planted on purpose:

<p align="center">
  <img src="docs/sample_summary.png" alt="Triage summary" width="760">
</p>

Then open `summary.json` in the offline [`viewer`](tools/viewer.html) for a next step per finding, and read `tatar.log` for what the run could not collect. A finding is a lead to check, not a verdict: on a machine nobody attacked, expect a few Review findings, and [What a clean machine shows](docs/EXPECTED.md) lists the usual ones.

<p align="center">
  <img src="docs/viewer.png" alt="The offline viewer" width="760">
</p>

## What you get

- **33 modules** on Windows and 18 on Linux, run in RFC 3227 order of volatility, behind one output contract (`schemaVersion 1.11`). The summary puts first what needs attention, groups what a clean machine usually shows anyway (kept, never hidden), lists findings with a timestamp in UTC order, and ends with what could not be checked and why, so an empty section is never mistaken for a clean host ([Output](docs/OUTPUT.md)).
- **Minutes, not hours.** A full run took 10 seconds to a minute on the Linux systems tested and 25 seconds to 3.5 minutes on Windows, the longest on a developer workstation with large project folders; `-Quick` takes seconds ([Tested on](docs/TESTED.md)).
- **Read-only first.** Heavy or destructive actions (memory dump, hive save, full EVTX) are off unless you switch them on. It never extracts or decrypts passwords.
- **Standard user, offline, no AV evasion.** No network calls, no obfuscation, no AV/AMSI bypass, each held by a CI gate. Actions an EDR can notice (`-CollectHives`, `-ExportEvtx`, `-MemoryDump`) are off unless you ask. The gates prove what the script does, not how every security product will judge it. [What it does and does not do on a live host](docs/AV-SAFETY.md).
- **Evidence you can verify.** SHA-256 manifest of every file, chain of custody, release attestation. They show the files did not change after collection, not that the collection was complete: that is what the "could not be checked" section is for.
- **Findings with identity.** Each finding has a stable `fingerprint`, so two scans of a host can be compared (see the tools below).

Not a sandbox, not a memory analyser, not full-disk forensics: it answers one question quickly, *what is wrong on this machine right now, and where should I look first?*

## How it compares

Tatar Triage does not replace a full collector or a fleet platform. It answers a narrower question first: does this host matter, and where should I look? A collector such as KAPE, DFIR ORC or CyLR then acquires the files, Velociraptor covers a fleet, and an event-log hunter such as Chainsaw or Hayabusa works on the logs you exported. Where Tatar Triage is behind: it is a young project, it works one host at a time, and its event-log analysis is limited to chosen event IDs. A side-by-side table, its sources and what each tool does better are in [Comparison](docs/COMPARISON.md).

## When not to use Tatar

Reach for something else when:

- **The host is evidence in a case that may go to court.** Tatar runs on a live machine and changes it the way any process does: timestamps move, memory shifts, log lines are written. If the order of acquisition matters, image the disk first and run Tatar on a mounted copy, or use a tool built for forensic acquisition.
- **You already believe the host is compromised and still running.** Triage answers "is there something here"; once the answer is yes, pull the host off the network and acquire it properly. Continuing to run tools on it gives an attacker who is watching both warning and time.
- **You need a verdict, not leads.** Every finding is a lead with a next step, not a judgement. Tatar will not tell you a host is clean — it tells you what it looked at, what it could not read, and what is worth a human's attention.
- **You need a rootkit to be found.** Tatar reads the system through the system's own interfaces. A kernel rootkit that lies to those interfaces will be believed. It has no kernel driver, no raw disk parsing and no memory analysis.
- **You want continuous monitoring or a fleet console.** It is a one-shot collection run per host. For fleets, an endpoint platform is the right shape; Tatar's part is comparing scans offline afterwards.
- **The machine is not yours to run tools on.** Get the owner's permission in writing, and say plainly that you are performing a security check and taking the results away — not merely "plugging in a USB stick".

## Validation at a glance

Measured on 1.17.4 unless a row names another version. These are lab and test-machine results, not a detection rate for real intrusions; every miss and its reason is in [Validation](docs/VALIDATION.md).

| Measure | Result |
|---|---|
| Automated tests on every commit | 100 test scripts. Windows contract 243, Linux contract 50; security tests 66 (Linux) and 53 (Windows); all passing |
| Planted stand-ins, Windows Sandbox | Of the original 50: 45 raised a finding, 2 reported only, 2 missed (RDP enabled, a Defender exclusion while Defender is stopped), 1 not reproducible offline. The 3 added for the 1.17.4 fixes (W50–W52) gave the expected result. Re-run on 1.17.9 to 1.24.0, up to 75 stand-ins: the same misses, no regression; the 15 added since 1.20.0 (W61–W75) all raised a finding |
| Atomic Red Team, Windows, 60 tests (1.17.0) | Of the 27 that left something to find: 16 findings, 4 reported, 7 not covered on purpose because the check would cost more false positives than it finds. 17 left nothing to find; 16 could not run in the Sandbox (no network, Defender or domain) |
| Atomic Red Team, Linux, 30 tests (1.17.0) | Of the 8 that left something to find: 4 findings, 4 reported. 10 left nothing to find; 12 did not run or were skipped (one deletes the whole filesystem) |
| Planted stand-ins, Linux container (1.24.0) | 25 stand-ins in a disposable Ubuntu 24.04 container (persistence, processes, history, network, a docker socket): 24 raised on the first run; the miss, an `authorized_keys2` written by Redis, was fixed, and the re-run raised it ([Validation](docs/VALIDATION.md#destinations-wsl-and-a-linux-stand-in-lab-1240)) |
| Public attack event logs, EVTX-ATTACK-SAMPLES and hayabusa samples (1.21.0) | EVTX-ATTACK-SAMPLES: of the 86 files Tatar reads, 32 raised a finding (28 at 1.17.9). Domain controller attacks, judged since 1.21.0: DCSync, Zerologon and password spraying raise a High, Kerberoasting and AS-REP roasting a Review, in every sample that holds them ([Validation](docs/VALIDATION.md#domain-controller-and-account-attacks-1210)). Clean Windows 11 and Server 2022 DC logs (evtx-baseline): no High |
| Real intrusions, The DFIR Report (1.20.0 to 1.23.0) | 11 case reports read for what each left on a host. Raised: autostart entries in AppData or ProgramData, services that run a shell, cleared logs, RMM services, new local admins, BYOVD from %TEMP%, FileFix. One evasion of an existing rule was fixed. Of the 9 kinds missed, the five seen most often are rules in 1.20.0 (attacker tools by name, staging folders, ransomware preparation, more RMM tools, Veeam credentials), each planted in the Sandbox and raised; domain controller events and RDP from a public address followed in 1.21.0, tunnels and a server starting a shell in 1.23.0, so all nine are covered ([Validation](docs/VALIDATION.md#cross-check-with-the-dfir-report-1200)) |
| Hosts with nothing planted (1.17.2) | 7 systems: no High finding, 17 Review, each traced to something ordinary ([what a clean machine shows](docs/EXPECTED.md)) |
| Precision gate on clean hosts (1.19.0) | Every finding carries a `ruleId`; a run on a clean Windows Sandbox raised 4 findings from 2 rules and no High, a clean Ubuntu VM none; the two CI runners are recorded too. CI fails when a rule raises a High, fires without a recorded baseline, or fires more often than its ceiling ([Validation](docs/VALIDATION.md#precision-gate-1190)) |
| Real systems | 11: Windows 11, Windows Server 2019 and a Windows developer workstation; Ubuntu, Debian, Kali, Rocky, CentOS, openSUSE, Artix and Manjaro ([Tested on](docs/TESTED.md)); 10 false positives or gaps found, all fixed by 1.17.4 |

## Analysis tools

`tools/viewer.html` reads a run in the browser, offline. Seven small Python tools, standard library only, compare scans with a baseline, build a timeline, find the host that differs from the rest, record what you decided, send findings to a SIEM, draw an ATT&CK Navigator layer and turn the LOLDrivers catalogue into an IOC feed ([Analysis tools](docs/TOOLS.md)).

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
| [What it finds, by threat type](docs/THREATS.md) | Trojans, RATs, ClickFix, persistence, ransomware, rootkits and more: in scope, partial or out of scope, with the modules involved and what each cannot see |
| [Personal data and retention](docs/PRIVACY.md) | What in the output is personal data, collecting less, where it goes, how long to keep it |
| [Walkthrough](docs/WALKTHROUGH.md) · [Playbooks](docs/PLAYBOOKS.md) · [Reporting](docs/REPORTING.md) | A first investigation, what to do with each finding, how to carry findings into a report |
| [Linux edition](linux/README.md) | The Bash collector on its own |
| [Changelog](CHANGELOG.md) | Every release |
| [Security testing](docs/SECURITY-TESTING.md) · [Validation](docs/VALIDATION.md) · [Tested on](docs/TESTED.md) · [Standards alignment](docs/STANDARDS-ALIGNMENT.md) | How it is tested, lab results, an Atomic Red Team round, the systems it ran on, and what it does and does not do for NIST, ISO, OWASP and PCI DSS |
| [Coverage](docs/COVERAGE.md) · [After collection](docs/AFTER-COLLECTION.md) · [Comparison](docs/COMPARISON.md) | What is and is not collected, which tool reads which file, how it differs |

Every operator-facing document is also in Mongolian: a `.mn.md` twin, or a Mongolian half in the same file (AV-safety, ATT&CK). The CHANGELOG is English only.

## Legal

For **authorized** use only: systems you own or have explicit written permission to examine. You are responsible for complying with applicable law and policy.

The evidence folder holds sensitive information about the examined host (accounts, command lines, network connections, file names). Where a collection is part of a risk assessment, an audit or an incident investigation, the law, contract or policy that governs that work usually makes its reports confidential. Treat the evidence folder the same way: keep it encrypted, pass it only to those entitled to it, and do not leave a copy on the examined host.

The output contains personal data. What it contains, how to collect less, and the retention and accountability questions your organisation has to answer (GDPR, CCPA and similar) are in [Personal data and retention](docs/PRIVACY.md).

## Contact

**Author:** Enkhbat.O, Security Analyst ·
[Facebook](https://www.facebook.com/enkhbat.o/) · [GitHub](https://github.com/ochmunkh)

Found a security problem in the tool itself? See [`SECURITY.md`](SECURITY.md) and report it privately. Want to contribute? [`CONTRIBUTING.md`](CONTRIBUTING.md).

## License

MIT (see `LICENSE`).
