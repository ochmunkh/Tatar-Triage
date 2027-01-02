# What it finds, by threat type

[Монгол](THREATS.mn.md) · [← README](../README.md)

Tatar Triage is not an antivirus, an EDR or a malware remover. It reads one machine once, read-only, and reports the **traces** a threat leaves on that machine: how it got in, how it starts again, what it changed, what ran. This page says, for each kind of threat, whether looking for those traces is what the tool is built for, what it looks at, and what it cannot see.

- **In scope** - the tool is built to raise a finding for this kind of trace.
- **Partial** - only some traces are visible to a read-only, one-off look; a clean result says little.
- **Out of scope** - not what the tool does; use the tool named instead.

A threat type missing from the findings is **not** evidence that it is absent. Read the summary's *What could not be checked* section first: a module that lacked rights or data says so there, and an empty section from it means "not looked at", not "clean". The techniques behind each row are in [MITRE_ATTACK.md](MITRE_ATTACK.md); what each module reads is in [MODULES.md](MODULES.md).

## In scope

| Threat | Modules | What it looks for | What it cannot see |
|---|---|---|---|
| Trojan, downloader, dropper | `indicators` `motw` `process` `useractivity` `eventlogs` | Unsigned or untrusted programs in Downloads, Desktop, Public, Startup and temp; files marked as downloaded from the internet; `certutil`/`bitsadmin` downloads; scripts and double extensions started from the shell; what Microsoft Defender detected | A signed or well-hidden payload that left none of these traces |
| User-executed lures (ClickFix, malicious documents, fake installers) | `useractivity` `motw` `eventlogs` | A download-and-run command typed into Win+R (High); Office documents carrying a VBA macro (read as bytes, never opened); Defender detections on a command line; a short PowerShell script block (event 4104) that downloads and runs code, linked to the Win+R command for the same host (COR-03) | The web page or e-mail that carried the lure |
| Remote access trojans and backdoors | `rmm` `network` `services` `persistence` `lateral` `process` `sshkeys` | Remote-access tools and their connection history; established connections; services and autostarts in unusual places; WMI event subscriptions; reverse-shell command lines (Linux); `root` SSH keys | Traffic contents; a backdoor that hides from the system's own interfaces |
| Persistence (any malware's foothold) | `persistence` `services` `lateral` `drivers` `kernelmods` | Run keys, Startup, scheduled tasks, services, IFEO, AppInit, Winlogon, LSA packages, COM hijacks, netsh helpers, print monitors, BITS jobs, PowerShell profiles; cron, systemd units, `ld.so.preload`, shell startup files | A mechanism outside these locations |
| Defense impairment | `firewall` `persistence` `eventlogs` `drivers` | Defender real-time protection off; exclusions on risky folders; IFEO stubs that stop security tools; cleared Security and other logs; driver blocklist off, test signing | Tampering that left the settings as they were |
| Brute force and password guessing | `sessions` | Failed-logon volume (event 4625); password spraying, one source against many accounts (4625, 4771, 4768) or one session trying many accounts (4648); a Remote Desktop logon from a public address (4624 type 10); on Linux `lastb`, the auth log and the journal, counted per source address | Attempts against another machine |
| Rogue or over-privileged accounts | `users` | Accounts with no password required; extra administrators; members added to a privileged group; a second UID 0 or an empty password (Linux); `sudo NOPASSWD` | Domain accounts managed elsewhere; Active Directory itself is not examined |
| Privilege-escalation exposure | `privesc` `suid` `users` | Unquoted service paths, service binaries users can write, `AlwaysInstallElevated`, UAC-bypass handlers; SUID/SGID files outside standard paths; sudo caching | Whether an exploit was attempted |
| Lateral movement | `rdp` `lateral` `useractivity` | RDP logons and client history; PsExec service artifacts; SMB sessions and admin shares; files opened over a UNC path | Movement seen only on other machines |
| Name-resolution tampering | `network` | `hosts` entries; a redirect of a government, military, bank or e-signature name is High | DNS answers changed on a router or upstream resolver |

## Partial

| Threat | Modules | What it looks for | Why it is partial |
|---|---|---|---|
| Fileless and script-based attacks (LOLBins) | `process` `obfscan` `eventlogs` `pshistory` | Running command lines (`-enc`, `IEX`, `DownloadString`, `mshta`, `rundll32`, `regsvr32`); obfuscated scripts on disk; events 4688 and 4104; PowerShell history; a script decoded from base64, decompressed and run in one piece (High) | Only what is still running, still on disk or still in a log; script-block and process-creation logging are often off, and the tool says so |
| Credential theft (infostealers, LSASS dumping) | `process` `persistence` `browser` `hives` | Credential-dump command lines (comsvcs MiniDump; ProcDump, MiniDumpWriteDump or Out-Minidump against LSASS); browser password exporters (HackBrowserData, SharpChrome, WebBrowserPassView); WDigest set to keep passwords; LSA packages; which browser credential stores exist (metadata only) | A stealer that read the data in memory and left no command line; the tool does not read passwords, cookies or tokens |
| Domain attacks (DCSync, Zerologon, Kerberoasting, AS-REP roasting) | `eventlogs` | On a domain controller: replication rights used by an account that is not a DC (4662), a computer account changed by ANONYMOUS LOGON (4742) and Netlogon failures (5805), RC4 service tickets for user services (4769), tickets issued without pre-authentication (4768). Needs an administrator to read the Security log | A DC without the auditing these events need (Directory Service Access for 4662); attacks seen only on another DC |
| Data theft (exfiltration before encryption) | `process` `pshistory` `bashhistory` `indicators` | rclone and restic copying to remote storage, also renamed (told by the arguments); rclone, restic and other attacker tools by name in user, temp or staging folders | How much was copied and where it went: that is network evidence |
| Container escape | `containers` | On Linux: a container runtime socket writable by every user or reachable from inside a container; a running container that is privileged, shares the host PID namespace, or mounts the host root or the Docker socket | What the containers ran: the tool reads the host, not each image |
| Exploited servers and web shells | `process` `eventlogs` | A web or database server (IIS, SQL Server, Tomcat, Apache, nginx, PHP) starting a shell or a reconnaissance tool, live or in 4688; failed SQL Server logons (18456) | The request or query that did it: that is in the server's own logs, which the tool does not parse; when more than ten such processes are running, only the first ten are listed |
| Tunnels out of the network | `process` `services` `pshistory` `bashhistory` | cloudflared (also as a service), ngrok, ssh or plink -R, chisel, frp, a ligolo-style agent in command lines, histories, 4104, 4688 and service paths | A tunnel built from ordinary tools with no telling arguments |
| Cryptomining traffic and Tor | `network` `bashhistory` | Mining pools and Tor names in the DNS cache or the shell history; connections to mining-pool ports; a Tor client listening | A pool on an unlisted name or port (7777 is left out because game servers use it); traffic that already ended (the DNS cache and the connection list are a snapshot) |
| Linux inside Windows (WSL) | `apps` | WSL distributions registered for the user and where they are kept; WSL 1 shell histories | A WSL 2 file system: the ext4.vhdx is not opened, and the run says so |
| Command and control, botnets | `network` `process` `indicators` | Connections open at collection time with their process; the DNS cache; matches against an IOC feed you supply | One moment, not traffic over time; encrypted content; beaconing patterns are not measured |
| Ransomware | `shadow` `eventlogs` `process` | Which shadow copies exist (ransomware usually deletes them first); Defender detections; running command lines | No measurement of mass file encryption, and no rule for backup-deleting commands |
| Cryptominers | `process` `persistence` `indicators` `useractivity` | A miner that runs from an unusual folder, persists, or was started from the shell | CPU or GPU load is not measured; a miner installed like ordinary software looks like it |
| Rootkits and bootkits | `drivers` `kernelmods` `process` | Kernel drivers from user-writable folders or without a valid signature; a loaded driver or module with no file on disk; a process whose binary was deleted, that runs from a memory file or that carries a kernel thread's name (Linux) | A rootkit controls the very interfaces the tool reads through; pre-boot and firmware are not examined |
| Keyloggers and spyware | `persistence` `drivers` `process` | The autostart, driver or unusual location such a program needs | Input-capture hooks themselves are not inspected |
| Supply-chain (machine-learning models) | `indicators` | Model files read as bytes: a pickle that calls a command-running function, a chat template that reaches Python internals | Other supply-chain routes (packages, updates) |

## Out of scope

| Not done | Use instead |
|---|---|
| Scanning files for malware signatures, removing or quarantining malware | An antivirus or EDR |
| Real-time monitoring, alerting, response | An EDR or SIEM |
| File-infecting viruses and worms (checking files for infection, tracing spread) | An antivirus; network monitoring |
| Wipers, and decrypting files a ransomware encrypted | Backups; the vendor's or a recovery service's decryptors |
| Memory analysis (`-MemoryDump` only captures an image, opt-in) | Volatility, MemProcFS |
| Disk imaging, deleted-file recovery, court-ready acquisition | FTK Imager, KAPE, an E01 workflow |
| Network traffic capture and inspection | Zeek, Suricata, Wireshark |
| Phishing e-mail analysis | The mail platform's tools |
| Vulnerability scanning, penetration testing | A vulnerability scanner |
| Event-log hunting across the whole log with rule sets | Chainsaw, Hayabusa |
| Many machines at once, continuously | Velociraptor |
