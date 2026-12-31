# MITRE ATT&CK Mapping — TATAR Triage Toolkit

TATAR is a **detection / investigation** tool. The table below maps each collector
module to the ATT&CK techniques whose evidence it captures, so analysts and SOC teams
can pivot straight from an artifact to the technique it supports.

> Technique IDs and tactic names follow Enterprise ATT&CK v20.1. That release moved
> "Disable or Modify Tools" (was T1562.001) to T1685 and "Clear Windows Event Logs"
> (was T1070.001) to T1685.005 under the new Defense Impairment tactic, and renamed
> Defense Evasion to Stealth; the collectors emit the current IDs since 1.16.1. Since 1.17.3
> `summary.json` and `findings.json` name the release in `attackVersion`.
>
> Mapping is for triage guidance — presence of an artifact is not proof of the
> technique. Always corroborate.

Every technique id a collector can put in `summary.json` -> `findings[].technique`
appears below; CI fails otherwise (`.github/scripts/check_docs_parity.py`). The
reverse does not hold on purpose: a module can capture the *evidence* for a
technique without raising a finding for it.

## By tactic (Windows — `Tatar.ps1`)

### Execution
| Module | Evidence collected | Technique |
|---|---|---|
| `process` | Process tree + command lines; LOLBAS flags (`powershell`, `mshta`, `rundll32`, `regsvr32`, `certutil`, `wmic`, `-enc`, `DownloadString`…) | T1059 Command and Scripting Interpreter · T1059.001 PowerShell |
| `process` | `cmd.exe` command lines | T1059.003 Windows Command Shell |
| `process` | `wscript` / `cscript` command lines | T1059.005 Visual Basic · T1059.007 JavaScript |
| `process` | Unexpected parent → child chain (e.g. Office → shell) | T1055 Process Injection |
| `process` | `certutil` / `bitsadmin` download command lines | T1105 Ingress Tool Transfer · T1140 Deobfuscate/Decode |
| `eventlogs` | 4688 process creation, 4104 PowerShell script block | T1059 |
| `process` | A script decoded from base64, decompressed (Gzip or Deflate) and run (`Invoke-Expression`, `[scriptblock]::Create`) in one piece, in a 4104 script block, a command line, the PowerShell history or event 4688 | T1059.001 PowerShell · T1027 Obfuscated Files or Information · T1140 Deobfuscate/Decode |
| `lateral` | PsExec service artifacts (`PSEXESVC`) | T1569.002 Service Execution |
| `lateral` | WMI (`__EventFilter`, `CommandLineEventConsumer`) | T1047 Windows Management Instrumentation |

### Persistence
| Module | Evidence | Technique |
|---|---|---|
| `persistence` | HKCU/HKLM Run / RunOnce keys, Startup | T1547.001 Registry Run Keys / Startup Folder |
| `persistence` | `RunOnceEx` entries; a script (`.vbs`, `.bat`, `.ps1` and similar) in either Startup folder | T1547.001 Registry Run Keys / Startup Folder |
| `persistence` | Run key, Startup folder or scheduled task starting from `Users\Public`, `Windows\Temp`, user Temp, Downloads, Recycle Bin | T1547.001 · T1053.005 Scheduled Task |
| `persistence` | BITS job that runs a program on completion | T1197 BITS Jobs |
| `persistence` | PowerShell profile with download or decode patterns | T1546.013 PowerShell Profile |
| `firewall` | Defender real-time protection off; exclusions on risky folders | T1685 Disable or Modify Tools |
| `eventlogs` | What Microsoft Defender itself detected (events 1116 to 1119), one finding per threat and file: High when not stopped, Review when stopped | none: the antivirus's verdict, not a technique |
| `persistence` | Non-Microsoft scheduled tasks | T1053.005 Scheduled Task |
| `services` | Service name / binary / start mode | T1543.003 Windows Service |
| `lateral` | WMI event subscription persistence | T1546.003 WMI Event Subscription |
| `persistence` | Image File Execution Options (IFEO) debugger; SilentProcessExit monitor | T1546.012 IFEO Injection |
| `persistence` | IFEO `Debugger` set to a stub (`/`, `systray.exe`) that stops the program from starting rather than launching anything | T1685 Disable or Modify Tools |
| `persistence` | `AppInit_DLLs` | T1546.010 AppInit DLLs |
| `persistence` | `AppCertDLLs` | T1546.009 AppCert DLLs |
| `persistence` | Winlogon `Shell` / `Userinit` (HKLM, and HKCU, where any value is a lead) | T1547.004 Winlogon Helper DLL |
| `persistence` | LSA authentication / notification packages | T1547.005 Security Support Provider · T1556.002 Password Filter DLL |
| `persistence` | LSA security package (`Lsa` or `Lsa\OSConfig`) that is not a Windows one, judged by its DLL's signature | T1547.005 Security Support Provider |
| `persistence` | WDigest `UseLogonCredential = 1` (logon passwords kept in LSASS) | T1112 Modify Registry · T1003.001 LSASS Memory |
| `persistence` | Service installed (event 7045) that runs a shell or script host, starts from a user-writable folder, or carries a credential dump or encoded URL | T1543.003 Windows Service |
| `persistence` | Print Processors / Monitors | T1547.012 Print Processors |
| `persistence` | COM hijack — a CLSID registered under **both** HKCU and HKLM | T1546.015 COM Hijacking |
| `persistence` | netsh helper DLL in a user-writable location | T1546.007 Netsh Helper DLL |
| `persistence` | Protocol handler / filter served from a user-writable location | T1546.015 COM Hijacking · T1112 Modify Registry |
| `autoruns` | Sysinternals Autoruns (all ASEPs) | multiple (T1547, T1037, …) |

### Privilege Escalation
| Module | Evidence | Technique |
|---|---|---|
| `privesc` | Unquoted service paths with spaces | T1574.009 Path Interception (unquoted path) |
| `privesc` | Service binary in a user-writable directory | T1574.010 Services File Permissions Weakness |
| `privesc` | `AlwaysInstallElevated` (HKLM/HKCU) | T1548 Abuse Elevation Control Mechanism · T1548.002 Bypass UAC |
| `privesc` | `ms-settings`, `mscfile`, `exefile` or `Launcher.SystemSettings` handler overridden under HKCU (the fodhelper / eventvwr bypass) | T1548.002 Bypass UAC |
| `privesc` | Other local privilege-escalation exposure | T1068 Exploitation for Privilege Escalation |
| `privesc` | Token privileges (`whoami /priv`) | T1134 Access Token Manipulation |
| `drivers` | Running or auto-start kernel driver that loads from a user-writable or shared folder, or carries no valid signature; every such driver is also hashed into `binary_hashes.txt` for a known-vulnerable driver feed | T1543.003 Windows Service · T1068 Exploitation for Privilege Escalation |

### Stealth and Defense Impairment
| Module | Evidence | Technique |
|---|---|---|
| `obfscan` | Base64 / `-enc` / IEX / DownloadString in scripts; in `.vbs .vbe .js .jse .wsf .hta` also WinHttp / MSXML2.XMLHTTP / ADODB.Stream downloads and a URL written in hex or base64 | T1027 Obfuscated Files or Information · T1140 Deobfuscate/Decode |
| `process` | URL written in hex or base64 in a running command line, the PowerShell history or event 4688 | T1027 Obfuscated Files or Information · T1140 Deobfuscate/Decode |
| `process` | URL whose host is a bare public IP address in a running command line, the PowerShell history or event 4688 | T1105 Ingress Tool Transfer |
| `drivers` | Test signing or disabled integrity checks in the boot options | T1553.006 Code Signing Policy Modification |
| `drivers` | Microsoft vulnerable driver blocklist turned off | T1685 Disable or Modify Tools |
| `drivers` | Running kernel driver whose file is no longer on disk | T1014 Rootkit |
| `eventlogs` | Event ID 1102 (Security log cleared), event 104 (any other log cleared) | T1685.005 Clear Windows Event Logs |
| `users` | Member added to a privileged group (events 4728, 4732, 4756; Administrator) | T1098 Account Manipulation |
| `network` | `hosts` file tampering (`hosts.txt`, non-default entries flagged) | T1565.001 Stored Data Manipulation |
| `process` | `mshta` / `regsvr32` / `rundll32` proxy execution | T1218.005 Mshta · T1218.010 Regsvr32 · T1218.011 Rundll32 |
| `indicators` | Executables in temp/appdata; services in user-writable paths | T1036 Masquerading · T1574 Hijack Execution Flow · T1105 Ingress Tool Transfer |

### Credential Access
| Module | Evidence | Technique |
|---|---|---|
| `hives` | SAM / SECURITY hive save | T1003.002 Security Account Manager |
| `hives` | LSA secrets material | T1003.001 LSASS Memory (offline) |
| `process` | Credential dump by another program in a running command line, the PowerShell history, event 4688 or a 4104 script block (comsvcs.dll MiniDump; ProcDump, MiniDumpWriteDump or Out-Minidump against LSASS) | T1003.001 LSASS Memory |
| `process` | Browser password exporter in the same places (HackBrowserData, SharpChrome, WebBrowserPassView with a silent export switch) | T1555.003 Credentials from Web Browsers |
| `process` | Veeam stored credentials read from its database or with Veeam-Get-Creds, in the same places | T1555 Credentials from Password Stores |
| `process` | The Active Directory database copied (ntdsutil IFM, `ntds.dit` from a shadow copy) | T1003.003 NTDS |
| `process` | Ransomware preparation: shadow copies or backups deleted (vssadmin, wmic, Win32_ShadowCopy, wbadmin), recovery turned off (bcdedit) | T1490 Inhibit System Recovery |
| `process` | Ransomware preparation: event logs cleared (wevtutil cl, Clear-EventLog) | T1070.001 Clear Windows Event Logs |
| `process` | rclone or restic copying to remote storage, also when renamed (told by the arguments) | T1567.002 Exfiltration to Cloud Storage |
| `process` · `services` | A tunnel out of the network: cloudflared (also as a service), ngrok, ssh or plink -R, chisel, frp, a ligolo-style agent | T1572 Protocol Tunneling |
| `process` | A web or database server (w3wp, sqlservr, Tomcat, httpd, nginx, PHP; java as Review) starting a shell or a reconnaissance tool, live or in 4688 | T1505.003 Web Shell · T1505.001 SQL Stored Procedures · T1190 |
| `eventlogs` | Twenty or more failed SQL Server logons (18456) from one client | T1110 Brute Force |
| `network` | A mining pool in the DNS cache, or an established connection to a mining-pool port | T1496 Resource Hijacking |
| `network` | The Telegram bot API or an anonymous paste or file-drop site in the DNS cache | T1567 Exfiltration Over Web Service |
| `network` | A tunnel service endpoint (trycloudflare, ngrok) in the DNS cache | T1572 Protocol Tunneling |
| `network` | An onion name or Tor gateway in the DNS cache, or a Tor client listening on 9050 or 9150 | T1090.003 Multi-hop Proxy |
| `apps` | A WSL distribution kept outside the user's own folders; WSL 1 shell histories judged with the text rules | T1202 Indirect Command Execution · T1564.006 Run Virtual Instance |
| `indicators` | Attacker-favoured tool by name in a user or staging folder: SoftPerfect NetScan, Advanced IP Scanner / AdFind, SharpHound / rclone, restic / NetExec | T1046 Network Service Discovery / T1087.002 Domain Account / T1567.002 Exfiltration to Cloud Storage / T1021.002 SMB/Windows Admin Shares |
| `indicators` | Programs or scripts in a staging folder (PerfLogs, Intel, C:\temp, the root of ProgramData, Users\Public) | T1074.001 Local Data Staging |
| `browser` | Login Data / credential store metadata | T1555.003 Credentials from Web Browsers |
| `browser` | Cookies / session artifacts | T1539 Steal Web Session Cookie |
| `sessions` | 4625 failed-logon volume | T1110 Brute Force |
| `sessions` | One source failing against many accounts (4625, 4771, 4768 unknown name), or one account trying many accounts' credentials from this host (4648) | T1110.003 Password Spraying |
| `sessions` | Remote Desktop logon (4624 type 10) from a public address; High when the same address also failed logons | T1133 External Remote Services · T1021.001 Remote Desktop Protocol |
| `eventlogs` | A computer account changed by ANONYMOUS LOGON (4742); a burst of Netlogon failures (5805) | T1210 Exploitation of Remote Services |
| `eventlogs` | Directory replication rights used by an account that is not a domain controller (4662) | T1003.006 DCSync |
| `eventlogs` | RC4 service tickets for user services (4769) | T1558.003 Kerberoasting |
| `eventlogs` | Tickets issued without pre-authentication (4768) | T1558.004 AS-REP Roasting |
| `users` | Local accounts with no password required | T1078 Valid Accounts |

### Lateral Movement
| Module | Evidence | Technique |
|---|---|---|
| `rdp` | 4624 (LogonType 10), 4778/4779, TS Operational logs, client MRU | T1021.001 Remote Desktop Protocol |
| `lateral` | SMB sessions, mapped drives, admin shares | T1021.002 SMB / Windows Admin Shares |
| `lateral` | Other remote-service artifacts | T1021 Remote Services |
| `rmm` | Remote monitoring & management agents present, and their connection history | T1219 Remote Access Software |
| `motw` | Executable or container carrying a Zone.Identifier from the internet, with the URL | T1189 Drive-by Compromise · T1566.001 Spearphishing Attachment |
| `motw` | Office document that carries a VBA macro, found from its bytes (never opened) | T1204.002 User Execution: Malicious File · T1566.001 Spearphishing Attachment |
| `indicators` | Unsigned, self-signed or untrusted binary in Downloads, Desktop, Public, the Startup folder or temp (signature read, file never run) | T1204.002 User Execution: Malicious File |
| `indicators` | Machine-learning model file read as bytes, never loaded: a pickle that calls a command-running function, or a chat template that reaches Python internals or carries command text | T1195 Supply Chain Compromise · T1059.006 Python |
| `useractivity` | Jump List items opened over a UNC path | T1021.002 SMB / Windows Admin Shares |

### Collection / C2 / Impact / Access
| Module | Evidence | Technique |
|---|---|---|
| `network` | Established connections, DNS cache | T1071 Application Layer Protocol (C2) |
| `usb` | USBSTOR device history | T1091 Replication Through Removable Media · T1200 Hardware Additions |
| `shadow` | Volume Shadow Copy state | T1490 Inhibit System Recovery |
| `useractivity` | Non-revocation URL cached by the crypto stack (`certutil -urlcache`) | T1105 Ingress Tool Transfer · T1140 Deobfuscate/Decode |
| `useractivity` | Command typed into the Run dialog | T1059 Command and Scripting Interpreter |
| `useractivity` | Script or double-extension file started from the shell | T1204.002 User Execution: Malicious File |

## By tactic (Linux — `linux/tatar-linux.sh`)

The Linux edition raises findings from its own module set. Mapping lives in
`map_technique()`, the single source of truth for the Linux side.

| Module | Evidence / finding | Technique |
|---|---|---|
| `process` | Process executing from `/tmp`, `/dev/shm`, `/var/tmp`, `/run` | T1059 Command and Scripting Interpreter |
| `process` | Running process whose binary was DELETED on disk | T1620 Reflective Code Loading · T1070.004 File Deletion |
| `process` | Process run from an anonymous memory file (`/memfd:`), with no file on disk (Review when its parent is a container runtime) | T1620 Reflective Code Loading |
| `process` | Ordinary program carrying a kernel thread's name (`kworker/…` and others) whose parent is not kthreadd | T1036.005 Match Legitimate Resource Name or Location |
| `process` | A thread of an ordinary program named like a kernel thread (`/proc/PID/task/*/comm`) | T1036.005 Match Legitimate Name or Location |
| `process` · `bashhistory` | rclone or restic copying to remote storage, also renamed (told by the arguments) | T1567.002 Exfiltration to Cloud Storage |
| `process` · `bashhistory` | A tunnel out of the network (cloudflared, ngrok, ssh -R, chisel, frp, ligolo) | T1572 Protocol Tunneling |
| `process` | A web or database server (nginx, Apache, PHP, java, PostgreSQL, MySQL) starting a shell or a reconnaissance tool | T1505.003 Web Shell · T1190 |
| `network` · `bashhistory` | A connection to a mining-pool port, a Tor client listening; a mining pool, the Telegram bot API, a file-drop site, a tunnel endpoint or Tor named in the shell history | T1496 · T1567 · T1572 · T1090.003 |
| `process` · `bashhistory` | HackBrowserData in a command line or the shell history | T1555.003 Credentials from Web Browsers |
| `network` | `/etc/hosts` custom entries (static host overrides) | T1565.001 Stored Data Manipulation |
| `sessions` | `lastb` failed-logon volume, auth-log brute force | T1110 Brute Force |
| `users` | Second account with UID 0 | T1136 Create Account · T1078 Valid Accounts |
| `users` | Account with an EMPTY password in `/etc/shadow` | T1078 Valid Accounts |
| `persistence` | Suspicious `cron` / `cron.d` / user crontab command | T1053.003 Cron |
| `process` | Command line that looks like a reverse shell or pipe-to-shell | T1059.004 Unix Shell |
| `persistence` | Cron entry or systemd unit starting from `/tmp`, `/dev/shm`, `/var/tmp` | T1053.003 Cron · T1543.002 Systemd Service |
| `persistence` | Non-empty `/etc/ld.so.preload` | T1574.006 Dynamic Linker Hijacking |
| `persistence` | Download-and-run or reverse-shell line in a shell startup file | T1546.004 Unix Shell Configuration Modification |
| `users` | sudoers `NOPASSWD`; `timestamp_timeout` below 0 or `!tty_tickets` | T1548.003 Sudo and Sudo Caching |
| `suid` | SUID/SGID binary outside the standard paths | T1548.001 Setuid and Setgid |
| `sshkeys` | `root` `authorized_keys`, `sshd_config` key settings | T1098.004 SSH Authorized Keys |
| `sshkeys` | `authorized_keys` that starts with a Redis database header (written by Redis) | T1098.004 SSH Authorized Keys |
| `persistence` | Cron file that starts with a Redis database header | T1053.003 Cron |
| `persistence` | XDG autostart entry that starts a program from a temporary or hidden directory, or hands a download or decode to a shell | T1547.013 XDG Autostart Entries |
| `bashhistory` | Notable shell-history command (`curl`, `chattr`, `history -c`…) | T1552.003 Bash History |
| `indicators` | World-writable system file | T1222.002 Linux and Mac File and Directory Permissions Modification |
| `indicators` | Executables in `/tmp`, `/dev/shm`, `/var/tmp` | T1036 Masquerading |
| `indicators` | Attacker-favoured tool by file name in a temp folder, Downloads or Desktop: tunnels (chisel, frp, gost, ligolo), Kerbrute and NetExec, linPEAS and pspy, rclone and restic, XMRig | T1105 Ingress Tool Transfer |
| `indicators` | Machine-learning model file read as bytes, never loaded: a pickle that calls a command-running function, or a chat template that reaches Python internals or carries command text | T1195 Supply Chain Compromise · T1059.006 Python |
| `process` · `bashhistory` | URL whose host is a bare public IP address in a command line or the shell history | T1105 Ingress Tool Transfer |
| `kernelmods` | Force-loaded, out-of-tree or unsigned kernel module; a loaded module with no file under `/lib/modules` | T1547.006 Kernel Modules and Extensions · T1014 Rootkit |
| `containers` | TATAR is running INSIDE a container (finding category `context`) | T1610 Deploy Container |
| `containers` | A container runtime socket writable by every user, or reachable from inside a container; a running container that is privileged, shares the host PID namespace, or mounts the host root or the Docker socket | T1611 Escape to Host |

Evidence-only Linux modules (no findings raised): `sysinfo`, `services`,
`apps`, `hashes`, `logs`, `timeline`, `integrity`.

### Raised by the IOC engine

When an `--ioc` feed is supplied, *Pass B* raises a finding for any indicator seen
in the collected evidence. That finding is not tied to a collector module, so its
technique follows the **kind of indicator** that matched:

| Indicator | Technique |
|---|---|
| `ips[]` | T1071 Application Layer Protocol |
| `domains[]` | T1071.004 Application Layer Protocol: DNS |
| `filenames[]` | T1204.002 User Execution: Malicious File |
| `hashes[]` | T1588.001 Obtain Capabilities: Malware |

Until v1.2.5 every one of these was tagged `T1071`, which is wrong for a filename
or a hash — a wrong mapping is worse than no mapping, so the type now decides.

## Evidence / execution-history sources (support many techniques)

| Module | Artifact | Use |
|---|---|---|
| `prefetch` | `*.pf` | Program execution history |
| `fsartifacts` | Amcache, Recent, LNK, JumpLists | Execution / file-access history |
| `deleted` | Recycle Bin ($I metadata) | Deleted-file recovery leads |
| `mft` | NTFS/MFT info | Timeline / anti-forensics context |
| `hashes` | SHA-256 of running/service binaries | IOC / VirusTotal matching |
| `timeline` | Merged CSV (process, prefetch, recent, installs) | Super-timeline lite |
| `useractivity` | UserAssist, MUICache, RunMRU | Per-user execution history (current user only) |
| `useractivity` | Jump Lists (paths extracted, AppID not decoded) | Per-application file-access history |
| `useractivity` | CryptnetUrlCache | URLs fetched through the crypto stack |
| `rmm` | AnyDesk / TeamViewer connection logs | Who connected to this host, and when |
| `motw` | Zone.Identifier alternate data stream | Where a downloaded file came from (NTFS-only; absence proves nothing) |

---

*ATT&CK® is a registered trademark of The MITRE Corporation. Technique IDs are used here
for reference only.*

---

<a id="монгол"></a>

## 🇲🇳 Монгол хувилбар

> Техникийн ID ба tactic-ийн нэр нь Enterprise ATT&CK v20.1-ийг дагана. Энэ хувилбарт
> "Disable or Modify Tools" (өмнө T1562.001) T1685 болж, "Clear Windows Event Logs"
> (өмнө T1070.001) шинэ Defense Impairment tactic-ийн дор T1685.005 болсон, Defense
> Evasion-ийг Stealth гэж нэрлэсэн; collector-ууд 1.16.1-ээс эхлэн шинэ ID-г гаргана. 1.17.3-аас
> `summary.json` ба `findings.json` хувилбарыг `attackVersion`-д бичнэ.

TATAR бол **илрүүлэх / мөрдөн шалгах** хэрэгсэл. Доорх хүснэгт нь цуглуулагч
модуль бүрийг, тухайн модулийн барьж авдаг нотолгоо нь ямар ATT&CK техникийг
дэмжихтэй нь холбож харуулна. Ингэснээр шинжээч, SOC баг нь артефактаас шууд
техник рүү шилжиж чадна.

> Энэ зураглал нь triage-ийн **чиглүүлэг** — артефакт байгаа нь техник
> хэрэглэгдсэний нотолгоо БИШ. Үргэлж бусад эх сурвалжаар баталгаажуул.

Цуглуулагчийн `summary.json` → `findings[].technique`-д бичиж чадах техникийн ID
бүр доор жагссан байх ёстой; эс бөгөөс CI унана
(`.github/scripts/check_docs_parity.py`). Урвуу нь зориудаар үнэн БИШ: модуль нь
finding үүсгэхгүйгээр техникийн *нотолгоог* л барьж болно.

Модулийн нэр ба ATT&CK-ийн ID/нэрийг англиар үлдээв — эдгээр нь орчуулагддаггүй
тодорхойлогч юм.

### Tactic-аар (Windows — `Tatar.ps1`)

#### Execution
| Модуль | Барьдаг нотолгоо | Техник |
|---|---|---|
| `process` | Процессийн мод + командын мөр; LOLBAS тэмдэглэгээ (`powershell`, `mshta`, `rundll32`, `regsvr32`, `certutil`, `wmic`, `-enc`, `DownloadString`…) | T1059 Command and Scripting Interpreter · T1059.001 PowerShell |
| `process` | `cmd.exe`-ийн командын мөр | T1059.003 Windows Command Shell |
| `process` | `wscript` / `cscript`-ийн командын мөр | T1059.005 Visual Basic · T1059.007 JavaScript |
| `process` | Хүлээгдээгүй эцэг → хүүхэд гинж (ж: Office → shell) | T1055 Process Injection |
| `process` | `certutil` / `bitsadmin`-ийн татаж авах командын мөр | T1105 Ingress Tool Transfer · T1140 Deobfuscate/Decode |
| `eventlogs` | 4688 процесс үүсэлт, 4104 PowerShell script block | T1059 |
| `process` | 4104 script block, командын мөр, PowerShell-ийн түүх эсвэл 4688 event дэх base64-өөс decode хийж, задлаад (Gzip эсвэл Deflate) нэг дор ажиллуулдаг (`Invoke-Expression`, `[scriptblock]::Create`) script | T1059.001 PowerShell · T1027 Obfuscated Files or Information · T1140 Deobfuscate/Decode |
| `lateral` | PsExec-ийн service артефакт (`PSEXESVC`) | T1569.002 Service Execution |
| `lateral` | WMI (`__EventFilter`, `CommandLineEventConsumer`) | T1047 Windows Management Instrumentation |

#### Persistence
| Модуль | Нотолгоо | Техник |
|---|---|---|
| `persistence` | HKCU/HKLM Run / RunOnce түлхүүр, Startup | T1547.001 Registry Run Keys / Startup Folder |
| `persistence` | `RunOnceEx`-ийн бичлэг; аль нэг Startup хавтас дахь script (`.vbs`, `.bat`, `.ps1` г.м.) | T1547.001 Registry Run Keys / Startup Folder |
| `persistence` | `Users\Public`, `Windows\Temp`, хэрэглэгчийн Temp, Downloads, Recycle Bin-аас эхлэх Run key, Startup folder, scheduled task | T1547.001 · T1053.005 Scheduled Task |
| `persistence` | Дууссаны дараа програм ажиллуулдаг BITS job | T1197 BITS Jobs |
| `persistence` | Татаж авах/декод хийх хэв маягтай PowerShell profile | T1546.013 PowerShell Profile |
| `firewall` | Defender бодит цагийн хамгаалалт унтраалттай; эрсдэлтэй хавтас дахь exclusion | T1685 Disable or Modify Tools |
| `eventlogs` | Microsoft Defender-ийн өөрөө илрүүлсэн зүйл (event 1116–1119), аюул ба файл тус бүрт нэг finding: зогсоогоогүй бол High, зогсоосон бол Review | байхгүй: техник биш, антивирусын дүгнэлт |
| `persistence` | Microsoft-ийн бус төлөвлөгдсөн даалгавар | T1053.005 Scheduled Task |
| `services` | Service-ийн нэр / binary / эхлэх горим | T1543.003 Windows Service |
| `lateral` | WMI event subscription-ээр тогтвортой байх | T1546.003 WMI Event Subscription |
| `persistence` | Image File Execution Options (IFEO) debugger; SilentProcessExit monitor | T1546.012 IFEO Injection |
| `persistence` | IFEO `Debugger`-т програмыг ажиллуулж чадахгүй stub (`/`, `systray.exe`) тавьж, програмыг огт эхлэхгүй болгосон | T1685 Disable or Modify Tools |
| `persistence` | `AppInit_DLLs` | T1546.010 AppInit DLLs |
| `persistence` | `AppCertDLLs` | T1546.009 AppCert DLLs |
| `persistence` | Winlogon `Shell` / `Userinit` (HKLM, мөн HKCU, тэнд ямар ч утга байвал дохио) | T1547.004 Winlogon Helper DLL |
| `persistence` | LSA-гийн authentication / notification package | T1547.005 Security Support Provider · T1556.002 Password Filter DLL |
| `persistence` | Windows-ийнх биш LSA security package (`Lsa` эсвэл `Lsa\OSConfig`), DLL-ийн гарын үсгээр дүгнэнэ | T1547.005 Security Support Provider |
| `persistence` | WDigest `UseLogonCredential = 1` (нэвтрэх нууц үгийг LSASS-д хадгална) | T1112 Modify Registry · T1003.001 LSASS Memory |
| `persistence` | Shell эсвэл script host ажиллуулдаг, хэрэглэгч бичиж чадах хавтаснаас эхэлдэг, эсвэл credential dump, encoded URL агуулсан суулгасан service (event 7045) | T1543.003 Windows Service |
| `persistence` | Print Processor / Monitor | T1547.012 Print Processors |
| `persistence` | COM hijack — HKCU **ба** HKLM хоёуланд бүртгэгдсэн CLSID | T1546.015 COM Hijacking |
| `persistence` | Хэрэглэгч бичих боломжтой байрлалын netsh helper DLL | T1546.007 Netsh Helper DLL |
| `persistence` | Хэрэглэгч бичих боломжтой байрлалаас үйлчилж буй protocol handler / filter | T1546.015 COM Hijacking · T1112 Modify Registry |
| `autoruns` | Sysinternals Autoruns (бүх ASEP) | олон (T1547, T1037, …) |

#### Privilege Escalation
| Модуль | Нотолгоо | Техник |
|---|---|---|
| `privesc` | Хашилтгүй, зайтай service зам | T1574.009 Path Interception (unquoted path) |
| `privesc` | Хэрэглэгч бичиж чадах хавтас дахь service binary | T1574.010 Services File Permissions Weakness |
| `privesc` | `AlwaysInstallElevated` (HKLM/HKCU) | T1548 Abuse Elevation Control Mechanism · T1548.002 Bypass UAC |
| `privesc` | HKCU-д дарж бичсэн `ms-settings`, `mscfile`, `exefile`, `Launcher.SystemSettings` handler (fodhelper / eventvwr bypass) | T1548.002 Bypass UAC |
| `privesc` | Бусад локал эрх ахиулах эмзэг байдал | T1068 Exploitation for Privilege Escalation |
| `privesc` | Token-ий эрхүүд (`whoami /priv`) | T1134 Access Token Manipulation |
| `drivers` | Хэрэглэгч бичиж чадах эсвэл дундын хавтаснаас ачаалагддаг, эсвэл хүчинтэй гарын үсэггүй, ажиллаж буй буюу автоматаар эхэлдэг kernel driver; ийм driver бүрийг мэдэгдэж буй эмзэг driver-ийн feed-д зориулж `binary_hashes.txt`-д hash хийнэ | T1543.003 Windows Service · T1068 Exploitation for Privilege Escalation |

#### Stealth ба Defense Impairment
| Модуль | Нотолгоо | Техник |
|---|---|---|
| `obfscan` | Скрипт доторх Base64 / `-enc` / IEX / DownloadString; `.vbs .vbe .js .jse .wsf .hta`-д мөн WinHttp / MSXML2.XMLHTTP / ADODB.Stream татах үйлдэл ба hex эсвэл base64-ээр бичсэн URL | T1027 Obfuscated Files or Information · T1140 Deobfuscate/Decode |
| `process` | Ажиллаж буй command line, PowerShell history эсвэл 4688 event дэх hex эсвэл base64-ээр бичсэн URL | T1027 Obfuscated Files or Information · T1140 Deobfuscate/Decode |
| `process` | Ажиллаж буй command line, PowerShell history эсвэл 4688 event дэх host нь шууд нийтийн IP хаяг болох URL | T1105 Ingress Tool Transfer |
| `drivers` | Boot тохиргоонд test signing эсвэл integrity шалгалт унтраалттай | T1553.006 Code Signing Policy Modification |
| `drivers` | Microsoft-ийн эмзэг driver-ийн blocklist унтраалттай | T1685 Disable or Modify Tools |
| `drivers` | Файл нь диск дээр байхгүй болсон, ажиллаж буй kernel driver | T1014 Rootkit |
| `eventlogs` | Event ID 1102 (Security лог цэвэрлэгдсэн), event 104 (бусад лог цэвэрлэгдсэн) | T1685.005 Clear Windows Event Logs |
| `users` | Эрх бүхий бүлэгт гишүүн нэмсэн (event 4728, 4732, 4756; Administrator) | T1098 Account Manipulation |
| `network` | `hosts` файлын өөрчлөлт (`hosts.txt`, стандарт бус бичлэг тэмдэглэгдэнэ) | T1565.001 Stored Data Manipulation |
| `process` | `mshta` / `regsvr32` / `rundll32`-оор дамжуулан ажиллуулах | T1218.005 Mshta · T1218.010 Regsvr32 · T1218.011 Rundll32 |
| `indicators` | temp/appdata доторх гүйцэтгэх файл; хэрэглэгч бичиж чадах зам дахь service | T1036 Masquerading · T1574 Hijack Execution Flow · T1105 Ingress Tool Transfer |

#### Credential Access
| Модуль | Нотолгоо | Техник |
|---|---|---|
| `hives` | SAM / SECURITY hive-ийн хуулбар | T1003.002 Security Account Manager |
| `hives` | LSA secret-ийн материал | T1003.001 LSASS Memory (offline) |
| `process` | Ажиллаж буй command line, PowerShell history, 4688 event эсвэл 4104 script block дэх өөр програмын credential dump (comsvcs.dll MiniDump; LSASS-ийн эсрэг ProcDump, MiniDumpWriteDump эсвэл Out-Minidump) | T1003.001 LSASS Memory |
| `process` | Мөн тэдгээр газар дахь browser-ийн нууц үг экспортлогч (HackBrowserData, SharpChrome, чимээгүй экспортын switch-тэй WebBrowserPassView) | T1555.003 Credentials from Web Browsers |
| `process` | Veeam-ийн өгөгдлийн сангаас эсвэл Veeam-Get-Creds-ээр уншсан credential, мөн тэр газруудад | T1555 Credentials from Password Stores |
| `process` | Active Directory-ийн өгөгдлийн санг хуулсан (ntdsutil IFM, shadow copy-оос `ntds.dit`) | T1003.003 NTDS |
| `process` | Ransomware-ийн бэлтгэл: shadow copy эсвэл backup устгасан (vssadmin, wmic, Win32_ShadowCopy, wbadmin), recovery унтраасан (bcdedit) | T1490 Inhibit System Recovery |
| `process` | Ransomware-ийн бэлтгэл: event log цэвэрлэсэн (wevtutil cl, Clear-EventLog) | T1070.001 Clear Windows Event Logs |
| `process` | Алсын storage руу хуулж буй rclone эсвэл restic, нэрийг нь сольсон ч аргументаар нь | T1567.002 Exfiltration to Cloud Storage |
| `process` · `services` | Сүлжээнээс гарах tunnel: cloudflared (service болгосон ч), ngrok, ssh эсвэл plink -R, chisel, frp, ligolo маягийн agent | T1572 Protocol Tunneling |
| `process` | Shell эсвэл тагнуулын хэрэгсэл эхлүүлсэн web эсвэл өгөгдлийн сангийн сервер (w3wp, sqlservr, Tomcat, httpd, nginx, PHP; java нь Review), ажиллаж буй эсвэл 4688-д | T1505.003 Web Shell · T1505.001 SQL Stored Procedures · T1190 |
| `eventlogs` | Нэг client-ээс 20 ба түүнээс дээш амжилтгүй SQL Server нэвтрэлт (18456) | T1110 Brute Force |
| `network` | DNS cache дахь mining pool, эсвэл mining pool-ийн порт руу тогтсон холболт | T1496 Resource Hijacking |
| `network` | DNS cache дахь Telegram bot API эсвэл нэргүй paste, файл байршуулах сайт | T1567 Exfiltration Over Web Service |
| `network` | DNS cache дахь tunnel үйлчилгээний endpoint (trycloudflare, ngrok) | T1572 Protocol Tunneling |
| `network` | DNS cache дахь onion нэр эсвэл Tor gateway, эсвэл 9050, 9150 дээр сонсож буй Tor client | T1090.003 Multi-hop Proxy |
| `apps` | Хэрэглэгчийн өөрийн хавтаснаас гадна хадгалсан WSL distro; WSL 1-ийн shell түүхийг text дүрмээр шалгана | T1202 Indirect Command Execution · T1564.006 Run Virtual Instance |
| `indicators` | Хэрэглэгчийн эсвэл staging хавтас дахь халдагчдын ашигладаг хэрэгсэл нэрээрээ: SoftPerfect NetScan, Advanced IP Scanner / AdFind, SharpHound / rclone, restic / NetExec | T1046 Network Service Discovery / T1087.002 Domain Account / T1567.002 Exfiltration to Cloud Storage / T1021.002 SMB/Windows Admin Shares |
| `indicators` | Staging хавтас дахь програм эсвэл script (PerfLogs, Intel, C:\temp, ProgramData-ийн root, Users\Public) | T1074.001 Local Data Staging |
| `browser` | Login Data / нууц үгийн сангийн metadata | T1555.003 Credentials from Web Browsers |
| `browser` | Cookie / session-ийн артефакт | T1539 Steal Web Session Cookie |
| `sessions` | 4625 амжилтгүй нэвтрэлтийн хэмжээ | T1110 Brute Force |
| `sessions` | Нэг эх үүсвэрээс олон бүртгэлд амжилтгүй нэвтрэх (4625, 4771, үл мэдэгдэх нэртэй 4768), эсвэл нэг бүртгэл энэ хостоос олон бүртгэлийн credential оролдох (4648) | T1110.003 Password Spraying |
| `sessions` | Public хаягаас орсон Remote Desktop logon (4624 type 10); тэр хаяг бас амжилтгүй нэвтэрсэн бол High | T1133 External Remote Services · T1021.001 Remote Desktop Protocol |
| `eventlogs` | ANONYMOUS LOGON-оор өөрчилсөн computer бүртгэл (4742); Netlogon-ийн олон бүтэлгүйтэл (5805) | T1210 Exploitation of Remote Services |
| `eventlogs` | Domain controller биш бүртгэлийн ашигласан directory replication эрх (4662) | T1003.006 DCSync |
| `eventlogs` | Хэрэглэгчийн service-д зориулсан RC4 service ticket (4769) | T1558.003 Kerberoasting |
| `eventlogs` | Pre-authentication-гүйгээр олгосон ticket (4768) | T1558.004 AS-REP Roasting |
| `users` | Нууц үг шаардахгүй локал бүртгэл | T1078 Valid Accounts |

#### Lateral Movement
| Модуль | Нотолгоо | Техник |
|---|---|---|
| `rdp` | 4624 (LogonType 10), 4778/4779, TS Operational лог, client MRU | T1021.001 Remote Desktop Protocol |
| `lateral` | SMB session, холбогдсон драйв, admin share | T1021.002 SMB / Windows Admin Shares |
| `lateral` | Бусад алсын үйлчилгээний артефакт | T1021 Remote Services |
| `rmm` | Remote monitoring & management агент оршин байгаа эсэх, холболтын түүх | T1219 Remote Access Software |
| `motw` | Интернетээс ирснийг заасан Zone.Identifier-тэй executable/контейнер, URL-тай нь | T1189 Drive-by Compromise · T1566.001 Spearphishing Attachment |
| `motw` | VBA macro агуулсан Office баримт, байтаар нь танисан (хэзээ ч нээгдэхгүй) | T1204.002 User Execution: Malicious File · T1566.001 Spearphishing Attachment |
| `indicators` | Downloads, Desktop, Public, Startup хавтас эсвэл temp дахь гарын үсэггүй, өөрөө гарын үсэг зурсан эсвэл итгэгдээгүй binary (гарын үсгийг уншина, файлыг хэзээ ч ажиллуулахгүй) | T1204.002 User Execution: Malicious File |
| `indicators` | Байтаар уншсан, хэзээ ч ачаалагдаагүй machine-learning model файл: команд ажиллуулах функц дууддаг pickle, эсвэл Python-ийн дотоод бүтэц рүү хүрдэг эсвэл команд агуулсан chat template | T1195 Supply Chain Compromise · T1059.006 Python |
| `useractivity` | Jump List-д UNC замаар нээсэн зүйл | T1021.002 SMB / Windows Admin Shares |

#### Collection / C2 / Impact / Access
| Модуль | Нотолгоо | Техник |
|---|---|---|
| `network` | Тогтсон холболт, DNS кэш | T1071 Application Layer Protocol (C2) |
| `usb` | USBSTOR төхөөрөмжийн түүх | T1091 Replication Through Removable Media · T1200 Hardware Additions |
| `shadow` | Volume Shadow Copy-ийн төлөв | T1490 Inhibit System Recovery |
| `useractivity` | Crypto stack-ийн кэшэд revocation биш URL (`certutil -urlcache`) | T1105 Ingress Tool Transfer · T1140 Deobfuscate/Decode |
| `useractivity` | Run цонхонд бичигдсэн команд | T1059 Command and Scripting Interpreter |
| `useractivity` | Shell-ээс ажиллуулсан скрипт эсвэл давхар өргөтгөлтэй файл | T1204.002 User Execution: Malicious File |

### Tactic-аар (Linux — `linux/tatar-linux.sh`)

Linux хувилбар нь өөрийн модулийн багцаас finding үүсгэнэ. Зураглал нь
`map_technique()` дотор — Linux талын цорын ганц эх сурвалж.

| Модуль | Нотолгоо / finding | Техник |
|---|---|---|
| `process` | `/tmp`, `/dev/shm`, `/var/tmp`, `/run`-аас ажиллаж буй процесс | T1059 Command and Scripting Interpreter |
| `process` | Дискнээс УСТГАГДСАН binary-тай ажиллаж буй процесс | T1620 Reflective Code Loading · T1070.004 File Deletion |
| `process` | Нэргүй санах ойн файлаас (`/memfd:`) ажиллаж буй, диск дээр файлгүй процесс (эцэг нь container runtime бол Review) | T1620 Reflective Code Loading |
| `process` | Kernel thread-ийн нэртэй (`kworker/…` гэх мэт) атлаа эцэг нь kthreadd биш энгийн програм | T1036.005 Match Legitimate Resource Name or Location |
| `process` | Энгийн програмын kernel thread шиг нэртэй thread (`/proc/PID/task/*/comm`) | T1036.005 Match Legitimate Name or Location |
| `process` · `bashhistory` | Алсын storage руу хуулж буй rclone эсвэл restic, нэрийг нь сольсон ч аргументаар нь | T1567.002 Exfiltration to Cloud Storage |
| `process` · `bashhistory` | Сүлжээнээс гарах tunnel (cloudflared, ngrok, ssh -R, chisel, frp, ligolo) | T1572 Protocol Tunneling |
| `process` | Shell эсвэл тагнуулын хэрэгсэл эхлүүлсэн web эсвэл өгөгдлийн сангийн сервер (nginx, Apache, PHP, java, PostgreSQL, MySQL) | T1505.003 Web Shell · T1190 |
| `network` · `bashhistory` | Mining pool-ийн порт руу холболт, сонсож буй Tor client; shell түүхэд нэрлэгдсэн mining pool, Telegram bot API, файл байршуулах сайт, tunnel endpoint эсвэл Tor | T1496 · T1567 · T1572 · T1090.003 |
| `process` · `bashhistory` | Командын мөр эсвэл shell-ийн түүх дэх HackBrowserData | T1555.003 Credentials from Web Browsers |
| `network` | `/etc/hosts`-ийн нэмэлт бичлэг (статик host даралт) | T1565.001 Stored Data Manipulation |
| `sessions` | `lastb` амжилтгүй нэвтрэлтийн хэмжээ, auth-log дахь brute force | T1110 Brute Force |
| `users` | UID 0-тэй хоёр дахь бүртгэл | T1136 Create Account · T1078 Valid Accounts |
| `users` | `/etc/shadow` дотор ХООСОН нууц үгтэй бүртгэл | T1078 Valid Accounts |
| `persistence` | Сэжигтэй `cron` / `cron.d` / хэрэглэгчийн crontab команд | T1053.003 Cron |
| `process` | Reverse shell эсвэл pipe-to-shell төст командын мөр | T1059.004 Unix Shell |
| `persistence` | `/tmp`, `/dev/shm`, `/var/tmp`-аас эхэлдэг cron бичлэг эсвэл systemd unit | T1053.003 Cron · T1543.002 Systemd Service |
| `persistence` | Хоосон биш `/etc/ld.so.preload` | T1574.006 Dynamic Linker Hijacking |
| `persistence` | Shell startup файл дахь татаж ажиллуулах эсвэл reverse shell мөр | T1546.004 Unix Shell Configuration Modification |
| `users` | sudoers `NOPASSWD`; 0-ээс бага `timestamp_timeout` эсвэл `!tty_tickets` | T1548.003 Sudo and Sudo Caching |
| `suid` | Стандарт замаас гадуурх SUID/SGID binary | T1548.001 Setuid and Setgid |
| `sshkeys` | `root`-ийн `authorized_keys`, `sshd_config`-ийн түлхүүрийн тохиргоо | T1098.004 SSH Authorized Keys |
| `sshkeys` | Redis өгөгдлийн сангийн толгойгоор эхэлсэн `authorized_keys` (Redis бичсэн) | T1098.004 SSH Authorized Keys |
| `persistence` | Redis өгөгдлийн сангийн толгойгоор эхэлсэн cron файл | T1053.003 Cron |
| `persistence` | Програмыг түр эсвэл нуугдмал хавтаснаас эхлүүлдэг, эсвэл татсан болон decode хийсэн зүйлийг shell-д дамжуулдаг XDG autostart бичлэг | T1547.013 XDG Autostart Entries |
| `bashhistory` | Анхаарал татах shell-ийн түүхийн команд (`curl`, `chattr`, `history -c`…) | T1552.003 Bash History |
| `indicators` | Бүх хэрэглэгч бичиж чадах системийн файл | T1222.002 Linux and Mac File and Directory Permissions Modification |
| `indicators` | `/tmp`, `/dev/shm`, `/var/tmp` доторх гүйцэтгэх файл | T1036 Masquerading |
| `indicators` | Temp хавтас, Downloads эсвэл Desktop дахь халдагчдын ашигладаг хэрэгсэл файлын нэрээр: tunnel (chisel, frp, gost, ligolo), Kerbrute ба NetExec, linPEAS ба pspy, rclone ба restic, XMRig | T1105 Ingress Tool Transfer |
| `indicators` | Байтаар уншсан, хэзээ ч ачаалагдаагүй machine-learning model файл: команд ажиллуулах функц дууддаг pickle, эсвэл Python-ийн дотоод бүтэц рүү хүрдэг эсвэл команд агуулсан chat template | T1195 Supply Chain Compromise · T1059.006 Python |
| `process` · `bashhistory` | Command line эсвэл shell-ийн түүх дэх host нь шууд нийтийн IP хаяг болох URL | T1105 Ingress Tool Transfer |
| `kernelmods` | Хүчээр ачаалсан, tree-ээс гадуурх эсвэл гарын үсэггүй kernel module; `/lib/modules`-д файлгүй ачаалагдсан module | T1547.006 Kernel Modules and Extensions · T1014 Rootkit |
| `containers` | TATAR container ДОТОР ажиллаж байна (finding-ийн ангилал `context`) | T1610 Deploy Container |
| `containers` | Бүх хэрэглэгч бичиж чадах, эсвэл container дотроос хүрч болох container runtime socket; privileged, host-ийн PID namespace-ийг хуваалцдаг, эсвэл host-ийн root болон Docker socket-ийг mount хийсэн ажиллаж буй container | T1611 Escape to Host |

Зөвхөн нотолгоо цуглуулдаг (finding үүсгэдэггүй) Linux модулиуд: `sysinfo`,
`services`, `apps`, `hashes`, `logs`, `timeline`, `integrity`.

#### IOC engine-ийн үүсгэдэг finding

`--ioc` feed өгөгдсөн үед *Pass B* нь цуглуулсан нотолгоо дотроос олдсон
индикатор бүрт finding үүсгэнэ. Тэр finding нь цуглуулагч модультай холбогдоогүй
тул техник нь таарсан **индикаторын төрлөөр** тодорхойлогдоно:

| Индикатор | Техник |
|---|---|
| `ips[]` | T1071 Application Layer Protocol |
| `domains[]` | T1071.004 Application Layer Protocol: DNS |
| `filenames[]` | T1204.002 User Execution: Malicious File |
| `hashes[]` | T1588.001 Obtain Capabilities: Malware |

v1.2.5 хүртэл эдгээр бүгд `T1071` гэж тэмдэглэгддэг байсан нь файлын нэр, hash-д
буруу — буруу зураглал нь зураглалгүй байхаас дор тул одоо төрөл нь шийднэ.

### Нотолгоо / гүйцэтгэлийн түүхийн эх сурвалж (олон техникийг дэмжинэ)

| Модуль | Артефакт | Хэрэглээ |
|---|---|---|
| `prefetch` | `*.pf` | Програм ажилласан түүх |
| `fsartifacts` | Amcache, Recent, LNK, JumpLists | Гүйцэтгэл / файлд хандсан түүх |
| `deleted` | Хогийн сав ($I metadata) | Устгагдсан файл сэргээх сэжүүр |
| `mft` | NTFS/MFT мэдээлэл | Timeline / anti-forensics контекст |
| `hashes` | Ажиллаж буй/service binary-ийн SHA-256 | IOC / VirusTotal тулгалт |
| `timeline` | Нэгтгэсэн CSV (процесс, prefetch, recent, суулгацууд) | Хөнгөн super-timeline |
| `useractivity` | UserAssist, MUICache, RunMRU | Хэрэглэгчийн гүйцэтгэлийн түүх (зөвхөн одоогийн хэрэглэгч) |
| `useractivity` | Jump List (замыг нь гаргана, AppID-г тайлахгүй) | Апп тус бүрийн файлд хандсан түүх |
| `useractivity` | CryptnetUrlCache | Crypto stack-аар татагдсан URL |
| `rmm` | AnyDesk / TeamViewer холболтын лог | Энэ хост руу хэн, хэзээ холбогдсон |
| `motw` | Zone.Identifier alternate data stream | Татсан файл хаанаас ирсэн (зөвхөн NTFS; байхгүй нь юу ч нотлохгүй) |

*ATT&CK® нь The MITRE Corporation-ы бүртгэлтэй барааны тэмдэг. Техникийн ID-г энд
зөвхөн лавлагаа болгон ашиглав.*
