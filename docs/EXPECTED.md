# What a clean machine shows

[Монгол](EXPECTED.mn.md) · [← README](../README.md) · [Tested on](TESTED.md)

A first run on a machine nobody has attacked is rarely empty. Every finding below was raised on a test machine where nothing was planted, and each was traced to something ordinary. They are Review, not High, and they are worth one look the first time: the same finding is a lead when you did not expect it. On the seven systems in [Tested on](TESTED.md) with nothing planted, no High finding was raised after the 1.17.1 fixes.

## Linux

| Finding | Usually comes from | Confirm it | Quiet it next time |
|---|---|---|---|
| `sudoers grants NOPASSWD in ...` | Cloud images (`90-cloud-init-users`), VM images (`%sudo` or `%wheel` in `/etc/sudoers`), Kali's own packages (`kali-grant-root`, `ospd-openvas`) | Who added the line and when; whether that account is meant to have password-less root | `packageOwned` in the allowlist when a package installed the file, otherwise the file's path in `paths` |
| `root has authorized_keys` | A cloud server set up with a key for root | That each key belongs to someone you know | The file's path in `paths` |
| `Kernel module is out-of-tree or unsigned` / `N kernel modules are out-of-tree or unsigned` | VirtualBox Guest Additions, NVIDIA and other drivers built with DKMS | Which package or installer brought the modules | The module's path in `paths`. One driver package installs several modules at once, so they are raised as ONE finding naming each of them |
| `SUID binary outside standard paths` / `N SUID binaries outside standard paths` | VirtualBox Guest Additions under `/opt` | That each file belongs to the product it is named after | The file's path in `paths`. Several in one directory are raised as ONE finding naming each path |
| `Running process from a deleted binary that its package has since replaced` | An upgrade (often unattended-upgrades) waiting for the service to restart | The package manager verified the new file; restart the service | Restart the service; it disappears |

## Windows

| Finding | Usually comes from | Confirm it | Quiet it next time |
|---|---|---|---|
| `local Administrators member(s) besides the built-in account` | The account the machine was set up with; Windows Sandbox's own account | That every member is a person or a service you know | Expected on most single-user machines; keep it as a reminder |
| `Enabled local account with NO password required` (Review) | A policy flag on an account that does have a password | The password date in the detail; `net user NAME /passwordreq:yes` | Set the flag; it disappears |
| `Executable or container downloaded from the internet` | Installers and tools in Downloads | Where it came from and whether it was run | The file's path in `paths`, or move it |
| `Suspicious pattern '...' in ...` | Scripts in project, tool or temp folders that use `eval`, `IEX`, `-EncodedCommand` for good reasons | Whose script it is | The folder in `paths` |
| `executable file(s) written to temp/appdata locations` | Installers and updaters unpacking themselves | The largest folders named in the detail | Usually leave it; it is one aggregate finding |
| `Remote access / RMM tool present` | AnyDesk, TeamViewer and similar that someone installed | Whether the tool is approved | The tool's folder in `paths` |
| `Microsoft Defender detected ... and stopped it` | Something Defender already quarantined | How it arrived and whether it ran before Defender stopped it | Nothing to quiet: it is history, and it ages out of the log |
| `Microsoft Defender detected ...; its action is not on record` | A detection older than 30 days whose action event has rolled out of the Defender log | The detection's path and date; whether the file is still there | Nothing to quiet: it is history |
| `NT SERVICE\... was added to ...` (event 4732) | A product's installer giving its own service account a group, such as SQL Server adding its writer to Backup Operators | That the service belongs to software you installed, at that time | Expected once per install |
| `... hosts has N custom entries (0 redirect ..., N only block a name)` | An ad-blocking or anti-tracking hosts file | That no line redirects to a routable address | Keep it; only the redirecting lines matter |

Not in this group on purpose: a Defender detection on a **command line** (`...; it stopped a command line that had already started`). The command was running before Defender saw it, so someone or something started it - on a machine in ordinary use this was a ClickFix lure pasted into Win+R.

## What is not a finding

The notes in `tatar.log` and under `moduleLimitations` ("logging gap on this host", "not running as root", "memory was NOT captured") say what the run could not see. They are not findings and an allowlist does not hide them. The allowlist itself is described in [Architecture](ARCHITECTURE.md) and [Usage](USAGE.md), with an example in `allowlist.sample.json`; every run also writes `allowlist.suggested.json`, a draft built from that host.
