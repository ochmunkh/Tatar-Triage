# Coverage against the ForensicArtifacts triage groups

[Монгол](COVERAGE.mn.md) · [← README](../README.md) · [Validation](VALIDATION.md)

The [ForensicArtifacts](https://github.com/ForensicArtifacts/artifacts) project keeps a
community list of the places on a host that hold evidence, and groups the ones most worth
collecting first into "triage" groups (`triage.yaml`). This page lays those groups beside
what Tatar Triage collects. It was made on 2026-11-18 from a shallow copy of that
repository (742 artifact definitions: 394 Windows, 252 Linux, 217 macOS, 16 ESXi), by
reading the group names and checking each against `Tatar.ps1` and `linux/tatar-linux.sh`.
It compares by artifact, not path by path, and it is a reading of the code, not a test.

Four words are used:

- **Judged**: the collector raises a finding from it.
- **Report**: the content is in the report or a listing file, so you can read it, but no finding is raised.
- **Copy**: the raw file is copied for an offline tool to parse.
- **No**: not collected.

Most of the **No** rows are decisions, not oversights. The collector runs as a standard
user, offline, read-only, and does not touch locked files, so anything that needs
Administrator, a shadow copy or a raw volume read is left for an acquisition tool.
[AFTER-COLLECTION.md](AFTER-COLLECTION.md) says what to use for those.

## Windows

| Triage group | Artifact | Tatar |
|---|---|---|
| Execution | Prefetch | Report: names, sizes and times for 60 days, and in the timeline; the `.pf` files are not copied; needs Administrator, and says so when it cannot read |
| Execution | Amcache.hve | Copy, best effort (locked on a live host); not parsed |
| Execution | SRUM database, SuperFetch, recent file cache, CCM RUA, crash dumps, Java cache, startup info | No (SRUM and Amcache are the admin and shadow-copy trade-off the project declined for the rest of this module) |
| Execution | CIM repository | No (WMI event subscriptions are read live and judged, which is the part of it that matters most) |
| Persistence | Scheduled tasks | Report: non-Microsoft tasks; Judged, tasks under `\Microsoft\` included, when a task starts a program from `Users\Public`, `Windows\Temp`, a user Temp or Downloads folder or the Recycle Bin, or when its command runs encoded PowerShell, downloads and runs code, or inlines script (`mshta` / `rundll32` with `javascript:`, `regsvr32 /i:http`) |
| Persistence | Startup folders, Run keys, autoruns | Judged when an entry starts a program from `Users\Public`, `Windows\Temp`, a user Temp or Downloads folder or the Recycle Bin, or when its command runs encoded PowerShell, downloads and runs code or inlines script, Report otherwise; Sysinternals Autoruns output only when the tool is supplied |
| Persistence | WMI event subscriptions | Judged |
| Persistence | IFEO (debugger and SilentProcessExit monitor), AppInit, Winlogon (HKLM and the user's HKCU), LSA security packages (`Lsa` and `Lsa\OSConfig`), WDigest `UseLogonCredential` and similar ASEP values | Judged |
| Persistence | `RunOnceEx`; scripts in the Startup folders | Judged: every `RunOnceEx` entry, and every script (`.vbs`, `.bat`, `.ps1` and similar) in either Startup folder, is a lead |
| Privilege escalation | Shell handlers under HKCU (`ms-settings`, `mscfile`, `exefile`) | Judged: any override is the fodhelper / eventvwr UAC bypass |
| Persistence | BITS jobs (`Get-BitsTransfer`, current user) | Judged when a job runs a program on completion; read only when the BITS service is already running (asking a stopped service would start it); the queue database itself is not copied |
| Persistence | PowerShell profiles | Judged for download and decode patterns |
| Persistence | Group-policy startup and logon scripts | Report |
| Persistence | Shim databases, `autoexec.bat`, `winstart.bat` | No |
| Interactive activity | Jump Lists | Report per file, and Judged for items opened over the network; the application ID is not decoded |
| Interactive activity | Recent files | Copy |
| Interactive activity | Recycle Bin | Report (`recyclebin.csv`) |
| Interactive activity | UserAssist, MUICache, RunMRU, mark-of-the-web | Report, and Judged (current user only): a script or unusual executable started from the shell (UserAssist), one that is no longer on disk (MUICache), a command typed into the Run dialog (RunMRU), an executable that came from the internet (mark-of-the-web) |
| Interactive activity | Office documents with a VBA macro (Downloads, Desktop, Documents, Temp, startup folders) | Judged from the bytes (`vbaProject.bin`, `_VBA_PROJECT`); never opened |
| System configuration | Kernel drivers (running and auto-start) | Judged: loaded from a user-writable or shared folder, no valid signature, file missing; test signing, disabled integrity checks and a disabled vulnerable-driver blocklist; hashed for a known-vulnerable driver feed |
| Interactive activity | Binaries in Downloads, Desktop, Public, the Startup folder and temp | Judged for an unsigned, self-signed or untrusted Authenticode signature (150 files at most) |
| Applications | Machine-learning model files (Downloads, Desktop, Hugging Face, Ollama and LM Studio caches) | Judged from the bytes: a pickle that calls a command-running function, a chat template that reaches Python internals or carries command text; never loaded |
| Interactive activity | Windows Timeline (activities cache), Search index, RDP bitmap cache, Office autosave | No |
| External media | USB device history (USBSTOR) | Report |
| External media | `setupapi` logs | No |
| File system | NTFS volume information, USN journal state | Report |
| File system | `$MFT` and `$LogFile` | No (an offline tool reads these from an image or a shadow copy) |
| Network | hosts file, firewall rules | Report, hosts overrides Judged |
| Network | DNS cache, connections | Report, and Judged for mining pools, the Telegram bot API and file-drop sites, tunnel endpoints and Tor in the DNS cache, connections to mining-pool ports and a Tor client listening |
| Applications | WSL distributions | Report, and Judged for a distribution kept outside the user's folders; WSL 1 shell histories judged with the text rules; a WSL 2 `ext4.vhdx` is not opened |
| Network | Firewall log | No |
| Security agents | Microsoft Defender detections (events 1116 to 1119) | Judged: one finding per threat and file, High when Defender did not stop it, Review when it quarantined, removed, cleaned or blocked it; all in `evt_defender_detections.csv` |
| Security agents | Other antivirus logs, Defender quarantine contents | No |
| System configuration | Registry hives (SAM, SECURITY, SYSTEM, SOFTWARE, NTUSER) | Copy, only with `-CollectHives` (credential material; may alert an EDR); transaction logs and backups not collected |
| System logs | Event logs | Report: selected event IDs in every run, and Judged for log clearing (1102, 104), failed logons, services installed that run a shell or start from a user-writable folder (7045), members added to privileged groups (4728, 4732, 4756), password spraying (4625, 4771, 4768, 4648), Remote Desktop logons from a public address (4624 type 10), and on a domain controller Zerologon (4742, 5805), DCSync (4662), Kerberoasting (4769) and AS-REP roasting (4768), a web or database server starting a shell (4688), failed SQL Server logons (18456); full `.evtx` only with `-ExportEvtx` |
| System logs | User Access Logging | No |
| History | PowerShell history | Report, and Judged for a credential dump, a ransomware preparation command, an exfiltration tool, a tunnel, a URL written in hex or base64, or a URL to a bare public IP address |
| Browser | History, extensions | Report: metadata only, no decryption |
| Memory | (not a triage group) | Optional, `-MemoryDump`, with a `winpmem` you supply |

## Linux

| Triage group | Artifact | Tatar |
|---|---|---|
| Persistence | cron tables and `cron.d` | Report, and Judged for download-and-run patterns and for a program started from `/tmp`, `/dev/shm` or `/var/tmp` (not a log written there) |
| Persistence | systemd services and timers | Report, and Judged for a unit that starts a program from a temp folder or hands a script there to a shell |
| Persistence | `rc.local`, shell profile scripts | Report (profile scripts: names and times, not content) |
| Persistence | `at` jobs, anacron, XDG autostart, SysV init | No |
| History | Shell history (bash, zsh, ash) | Report, and Judged for suspicious commands, rclone or restic copying to remote storage, a tunnel, and a URL to a bare public IP address |
| Applications | Machine-learning model files (Downloads, Desktop, Hugging Face, Ollama and LM Studio caches) | Judged from the bytes: a pickle that calls a command-running function, a chat template that reaches Python internals or carries command text; never loaded |
| History | viminfo, Python, MySQL and other tool histories | No |
| User configuration | `authorized_keys` | Report, and Judged for root |
| User configuration | Shell startup files (`.bashrc`, `.profile`, `/etc/profile.d`) | Judged for download-and-run and reverse-shell patterns |
| User configuration | `known_hosts` | Report: entry count per home |
| User configuration | ssh user config | No |
| System configuration | passwd, group, `sshd_config` | Report (sshd settings: the key ones only) |
| System configuration | sudoers | Judged for `NOPASSWD`, a `timestamp_timeout` below 0 and `!tty_tickets`; a note says so when the file is not readable without root |
| System configuration | shadow | Judged for empty passwords; not copied |
| System configuration | Kernel modules | Report (`lsmod`), and Judged from `/proc/sys/kernel/tainted` and `/proc/modules`: a forced, out-of-tree or unsigned module, or one with no file under `/lib/modules` |
| System configuration | `ld.so.preload` | Judged (High) when it names a library |
| System configuration | PAM, sysctl, fstab, packages sources, kernel module restrictions | No |
| System configuration | Critical-file integrity | SHA-256 of passwd, shadow, group, sudoers, crontab, `sshd_config` |
| System logs | auth, secure, syslog, messages, wtmp, btmp, cron | Copy |
| System logs | systemd journal | Report: bounded extracts |
| System logs | lastlog | Report |
| System logs | utmp, audit logs, kernel log | No (wtmp is copied) |
| Network | hosts, resolver, sockets, routes, neighbours | Report, hosts overrides Judged; connections to mining-pool ports and a Tor client listening Judged |
| Network | firewall configuration files (ufw, nftables, iptables-persistent, firewalld) | Report, as far as the account may read them; the live ruleset is not queried, because the collector runs no firewall-control program |
| Network | forwarding and redirect settings | No |
| Applications | Container runtime sockets and running containers | Judged: a runtime socket writable by every user or reachable from inside a container; a running container that is privileged, shares the host PID namespace, or mounts the host root or the Docker socket (asking the daemon needs root or the docker group) |
| Applications | Web server, database and container logs and configuration | Container and cloud context only |
| Other | SUID and SGID files | Judged |

## Windows and Linux side by side

The two editions answer the same questions with what each platform keeps. Where a row says "none", the reason is in the last column.

| Area | Windows | Linux | Why they differ |
|---|---|---|---|
| Processes, network, sessions, users | `process`, `network`, `sessions`, `users` | `process`, `network`, `sessions`, `users` | |
| Services and startup | `services`, `autoruns`, `persistence` | `services`, `persistence` | Linux startup (cron, systemd, shell profiles) is all read by `persistence` |
| Installed software | `apps` | `apps` | |
| Kernel drivers and modules | `drivers` | `kernelmods` | |
| Privilege paths | `privesc` | `suid`, `sshkeys` | |
| Command history | `pshistory` | `bashhistory` | |
| Script and file indicators | `obfscan`, `indicators`, `motw` | `indicators` | Linux files carry no Mark-of-the-Web |
| Logs | `eventlogs` | `logs` | |
| Hashes and timeline | `hashes`, `timeline` | `hashes`, `timeline` | |
| Remote access tools | `rmm` | none | a Linux remote-access agent is listed by `process` and `services` but not judged |
| User activity | `useractivity`, `browser`, `prefetch`, `usb`, `rdp` | none | Linux keeps no UserAssist, Prefetch or Jump Lists |
| Lateral movement and shares | `lateral`, `shares` | none | read from Windows-only stores (SMB shares, WinRM, PsExec traces) |
| File system artefacts | `fsartifacts`, `deleted`, `shadow`, `mft` | none | NTFS and Volume Shadow Copy structures |
| Memory and registry hives | `memory`, `hives` (both opt-in) | none | |
| Firewall | `firewall` | none | Linux saved firewall files (ufw, nftables, iptables) are copied into the report by `indicators` |
| Containers and package integrity | none | `containers`, `integrity` | Windows has no package manager to verify against |

## What this says

The collector answers "what is happening on this host now, and what would bring it back
after a reboot" well, and leaves "what happened over the past weeks" to the files it
copies or exports. The gaps that are worth closing, because they cost little and need no
privilege, are few:

1. Done in the next release: Linux `ld.so.preload`, `at` jobs, `known_hosts` counts, shell startup files, firewall configuration files and `lastlog`; Windows PowerShell profiles, group-policy scripts, BITS jobs and the firewall logging settings.
2. Judging what is already listed: autostart and task targets under a user-writable folder, Defender exclusions on such folders (readable only as Administrator), RDP enabled without network-level authentication, cron and systemd units that start from a temporary directory, `NOPASSWD` in sudoers, and process command lines that look like a reverse shell.
3. On a domain controller the tool runs as it does anywhere else and says so in the report: the account and group lists describe the domain, and Active Directory itself (objects, replication, the directory database) is not examined. That is a deliberate limit, not a gap: reading the directory needs rights a triage collector does not ask for.
4. Still open: Linux ssh user config and `utmp`, PAM and sysctl, the BITS queue database, shim databases.

Each addition had its own false-positive check on a real host (see [VALIDATION.md](VALIDATION.md)). AppData and ProgramData are left out of the autostart rule on purpose: OneDrive, Teams, updaters and game launchers start from there.
