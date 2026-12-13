# Modules and ATT&CK mapping

[Монгол](MODULES.mn.md) · [← README](../README.md)

## Modules

Order of volatility, top to bottom:

**Windows (33):** `memory` · `network` · `process` · `sessions` · `services` · `sysinfo` · `users` · `persistence` · `autoruns` · `shares` · `firewall` · `drivers` · `apps` · `prefetch` · `usb` · `pshistory` · `obfscan` · `rdp` · `lateral` · `privesc` · `browser` · `fsartifacts` · `deleted` · `shadow` · `eventlogs` · `hives` · `mft` · `indicators` · `rmm` · `useractivity` · `motw` · `hashes` · `timeline`

**Linux (18):** `sysinfo` · `network` · `process` · `sessions` · `users` · `services` · `persistence` · `apps` · `suid` · `sshkeys` · `bashhistory` · `kernelmods` · `indicators` · `hashes` · `logs` · `timeline` · `containers` · `integrity`

Coverage includes: system/user/network state, running processes with LOLBAS pattern flags, services & drivers, startup/Run-key/scheduled-task persistence, RDP activity, lateral-movement artifacts (SMB sessions, mapped drives, WMI persistence, PsExec), privilege-escalation indicators (unquoted service paths, `AlwaysInstallElevated`, token privileges), obfuscated-script scan, browser artifact metadata (all profiles, no decryption), Recent/Amcache/Prefetch, Recycle Bin, shadow copies, key Windows event IDs, optional registry hive & EVTX export, NTFS/MFT info, file hashing for IOC matching, remote-access/RMM presence **and connection history**, per-user execution evidence (UserAssist, MUICache, RunMRU, Jump Lists), crypto-stack download remnants, Mark-of-the-Web (which files came from the internet, and the URL), and a lightweight super-timeline CSV.

On Linux: cron / systemd persistence, SUID/SGID enumeration, SSH keys, container & cloud context, and a critical-file integrity baseline — see [`linux/README.md`](../linux/README.md).

Two parts say what the host could have recorded and whom it talked to. `eventlogs` (Windows) and `logs` (Linux) end with a **logging coverage** section: PowerShell script-block, module and transcription logging, the command line in event 4688, whether the Security log holds any 4688, Sysmon and the size, record count and oldest event of the key channels on Windows; auditd, a persistent or in-memory journal, a syslog daemon and an authentication log on Linux. Each gap is listed with the module limitations as "logging gap on this host", and counted in `stats.LoggingGaps`: a quiet event log on a host that writes few events is not a clean host. Nothing is switched on or changed. Text the run collects is also read for two things another program left behind (Windows; the encoded URL on Linux too): a credential dump (comsvcs.dll MiniDump, ProcDump against LSASS; High) and a URL written in hex or base64 (Review), in running command lines, the PowerShell or shell history and, with Administrator, the command lines of up to 2000 process-creation events (4688). `motw` reads Office documents in Downloads, Desktop, Documents, Temp and the startup folders as bytes and reports one that carries a VBA macro; `obfscan` also reads `.vbe .jse .wsf` and looks for WinHttp, MSXML2.XMLHTTP and ADODB.Stream, the way a dropped script downloads its next stage. `network` writes `external_ips.txt`, the public remote addresses of established connections with the port and the process, for the analyst to look up afterwards (`stats.ExternalAddresses`); the collector looks nothing up.

`indicators` adds three checks in 1.15. A URL whose host is a bare public IP address (`http://<public address>:8080/a.exe`) in a running command line, the PowerShell or shell history and, with Administrator, event 4688 is a Review finding (T1105); an internal or loopback address is everyday admin work and is not reported. On Windows, binaries (`.exe .dll .scr .com .msi .sys`) in Downloads, Desktop, Public and the Startup folder (three folder levels deep, without `bin`, `obj`, `node_modules` and similar build folders, last 30 days) and in temp (last 14 days) have their Authenticode signature read; an unsigned, self-signed or untrusted one is a Review finding (T1204.002), at most 150 files and 20 seconds, the first ten by name and the rest in one finding (`stats.UnsignedUserBinaries`). In both editions, machine-learning model files in Downloads, Desktop and the Hugging Face, Ollama and LM Studio caches are read as bytes and never loaded: a pickle (`.pkl .pt .pth .bin .ckpt .joblib`) that calls a command-running function such as `os.system` or `subprocess.Popen` is High (T1195, T1059.006), a chat template (GGUF metadata, `tokenizer_config.json`, `chat_template.jinja`, an Ollama template blob) that reaches Python internals such as `__globals__` is High, and one that carries command or instruction-override text is Review (T1195); at most 200 files and 30 seconds (`stats.MlModelFiles`).

Kernel drivers and modules are judged since 1.16. On Windows, `drivers` reads two registry values a standard user can read: test signing or disabled integrity checks in the boot options is High (T1553.006), and the Microsoft vulnerable driver blocklist explicitly turned off is Review (T1685). It then checks every running or auto-start driver (about 220 on a workstation, 3 to 4 seconds): a driver that loads from a user-writable folder is High and one from ProgramData outside Microsoft's own folder Review (T1543.003, T1068), a driver without a valid signature is High when it is running and unsigned or altered, Review otherwise, and a running driver whose file is gone is Review (T1014) (`stats.KernelDrivers`). `hashes` adds the same drivers to `binary_hashes.txt`, so a feed of known-vulnerable driver hashes finds a bring-your-own-vulnerable-driver (BYOVD) offline; see [IOC-FEEDS.md](IOC-FEEDS.md). On Linux, `kernelmods` decodes `/proc/sys/kernel/tainted`: a force-loaded module is High; a module that `/proc/modules` marks out-of-tree or unsigned is Review, by name; and a loaded module with no `.ko` under `/lib/modules` for the running kernel is Review (T1547.006, T1014) (`stats.KernelModules`). Nothing is loaded, unloaded or queried through a driver.

Two rules changed in 1.17.4 after runs on machines in ordinary use. `persistence` raises a COM hijack only when a CLSID's per-user server is a different file from every machine-wide registration of it, read through both the 64- and 32-bit registry views and compared after expanding variables, short 8.3 names, quotes and arguments; the report counts the per-user registrations that matched. `obfscan` reads scripts under Downloads, the Desktop and the temp folder but does not enter package trees (`node_modules`, `vendor`, `site-packages` and the like), so a malicious package's install script is outside it; it spends its cap of 100 per subfolder and says when the cap left files unread.

## Where the IOC feed is checked

The IOC feed is not a module. It is applied once, after every module has finished, to the findings and to the text the run collected, so no module needs to know about it. A hit has two sources. **Against a finding:** an indicator (IP, domain or file name) found in the finding's text, or a SHA-256 that equals the hash of a file the finding names and that still exists. The finding keeps its identity but becomes High, confidence 0.95, `iocMatch: true`, with the indicator in `iocIndicator`, and an allowlist no longer hides it. **Against the evidence:** an indicator found anywhere in this run's `.txt`, `.csv` and `.log` files (not `summary.txt`), for example a command line in the process list or a line of `binary_hashes.txt`; this raises a new finding whose message names the indicator. A hash can only match a file the run hashed or a finding names (the running and service binaries), not every file on the disk. The text of the feed is never run or trusted: it is matched at word boundaries (`127.0.0.1` does not match `127.0.0.10`) and neutralised before it reaches an output file. A feed path that cannot be read is reported at the start and makes the run finish with exit code 2.

## Persistence and configuration checks that raise a finding

Windows: an autostart entry (Run key, Startup folder, scheduled task) that starts a program from `Users\Public`, `Windows\Temp`, a user Temp or Downloads folder or the Recycle Bin is raised for review (T1547.001, T1053.005); AppData and ProgramData are not, because ordinary software starts from there. The `firewall` module also reports Defender real-time protection and exclusions (exclusions need Administrator). The `rdp` module raises RDP enabled without network-level authentication (T1021.001). The `persistence` module raises BITS jobs that run a program on completion (T1197) and PowerShell profiles with download or decode patterns (T1546.013).

Since 1.17.0 `persistence` also raises a Winlogon `Shell` or `Userinit` value in the user's own hive (High, T1547.004), an LSA security package that is not a Windows one, from `Lsa` or `Lsa\OSConfig` (High when its DLL is missing or not validly signed, Review otherwise; T1547.005), WDigest `UseLogonCredential = 1` (High, T1112 and T1003.001), `RunOnceEx` entries and scripts in either Startup folder (Review, T1547.001); `privesc` raises an `ms-settings`, `mscfile`, `exefile` or `Launcher.SystemSettings` handler overridden under HKCU (High, T1548.002). `eventlogs` reads three things it used to list only: a service installed (event 7045, now read from the System log, where it is written) that runs a shell or script host or starts from a user-writable folder (High, T1543.003); what Microsoft Defender itself detected (events 1116 to 1119, one finding per threat and file: High when Defender could not or did not act, Review when it quarantined, removed, cleaned or blocked it; all in `EventLogs\evt_defender_detections.csv`); and, with Administrator, a member added to a privileged group (events 4728, 4732, 4756, Review, T1098). Event 104, any log other than Security cleared, is High like 1102. All of it is read without Administrator except the group events.

Linux: the `process` module raises command lines that look like a reverse shell or pipe-to-shell; `persistence` raises cron entries and systemd units that start from a temporary directory, a non-empty `/etc/ld.so.preload` (High, T1574.006) and suspicious lines in shell startup files; `indicators` raises `NOPASSWD` in sudoers, and since 1.17.0 a `timestamp_timeout` below 0 or `!tty_tickets`, which keep a sudo password cached for good or across terminals (a note says so when the file is not readable without root).

## MITRE ATT&CK mapping

Each collector maps to the adversary techniques it helps **detect / investigate**. Full detail in [`docs/MITRE_ATTACK.md`](MITRE_ATTACK.md).

| Module / artifact | ATT&CK technique | Tactic |
|---|---|---|
| `process` (LOLBAS command lines) | T1059 · T1059.001 (PowerShell) | Execution |
| `persistence` (Run keys) | T1547.001 | Persistence |
| `persistence` (scheduled tasks) | T1053.005 | Persistence |
| `services` | T1543.003 | Persistence / Priv Esc |
| `rdp` | T1021.001 (RDP) | Lateral Movement |
| `lateral` (SMB shares / sessions) | T1021.002 | Lateral Movement |
| `lateral` (WMI event subscription) | T1546.003 · T1047 | Persistence / Execution |
| `lateral` (PsExec) | T1569.002 | Execution |
| `hives` (SAM / SECURITY / LSASS) | T1003.002 · T1003.001 | Credential Access |
| `privesc` (unquoted service path) | T1574.009 | Persistence / Priv Esc |
| `privesc` (AlwaysInstallElevated) | T1548 | Privilege Escalation |
| `obfscan` | T1027 · T1140 | Stealth |
| `usb` | T1091 · T1200 | Initial Access / Exfil |
| `eventlogs` (ID 1102, 104) | T1685.005 (clear event logs) | Defense Impairment |
| `eventlogs` (ID 7045, 4728 / 4732 / 4756) | T1543.003 · T1098 | Persistence |
| `persistence` (Winlogon in HKCU, LSA packages, WDigest) | T1547.004 · T1547.005 · T1112 | Persistence / Credential Access |
| `privesc` (HKCU shell handler) | T1548.002 | Privilege Escalation |
| `shadow` | T1490 (inhibit recovery) | Impact |
| `network` (connections, DNS, `hosts` file) | T1071 · T1565.001 | C2 / Stealth |
| `browser` | T1555.003 · T1539 | Credential Access |
