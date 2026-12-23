# Personal data and retention

[Монгол](PRIVACY.mn.md) · [← README](../README.md)

An evidence folder from a real host contains personal data: the names of the people who use it, what they ran and typed, which files they had and whom the machine talked to. This page lists what the collector reads that can be personal data, where it ends up, and what the organisation that runs it has to decide. It is a description of the tool, not legal advice.

## What can be personal data in the output

| What | Where in the output | Collected |
|---|---|---|
| Account names, group membership, last logon and password dates | The report (accounts sections), `summary.txt`, findings | Every run |
| Logon and logoff events: account, source address, time | The report, `EventLogs\evt_*.csv` (Windows) | Every run; the Security log needs Administrator |
| Running processes with their full command lines, which can hold user names, paths and anything typed on a command line | The report (processes section), findings | Every run |
| Shell history: PowerShell history of the collecting user on Windows; bash, zsh and ash history of every user whose file is readable on Linux, copied in full | The report (history section), findings | Every run |
| File names, sizes and times in user folders (Downloads, Desktop, Documents, Temp, Recent, the Startup folders) | The report, `timeline.csv`, findings | Every run |
| Network connections, the processes that own them and the public addresses they reach | The report, `external_ips.txt` | Every run |
| The lines of scripts, Office files and model files in those folders that match a pattern | Findings | Every run; files are read as bytes, never opened or run |
| Browser profiles: the names, sizes and times of the history, cookie and login database files; their contents are not copied or read | `BrowserArtifacts\` | Every run (Windows) |
| USB device history, Run dialog, UserAssist and jump list entries of the collecting user | The report, findings | Every run (Windows) |
| Antivirus detections, with the paths of the files detected | `EventLogs\evt_defender_detections.csv`, findings | Every run (Windows) |
| Registry hives, which hold password hashes | `RegistryHives\` | Only with `-CollectHives` |
| Complete event logs | `EventLogs\*.evtx` | Only with `-ExportEvtx` |
| A memory image, which can hold anything that was in memory | The output folder | Only with `-MemoryDump` and a `winpmem` you supply |
| A copy of a deleted binary that is still running | `extracted_binaries/` | Only with `--dump-deleted` (Linux) |

"Every run" means a run of all modules (`-All`, `--all`); `-Quick` and `-Modules` collect less.

The tool processes no payment card data, but the folder can still hold card numbers: in a command line, a file name or a line of a script or shell history. Where card data is in scope (PCI DSS), protect the folder as the organisation protects cardholder data.

## What it does not do

- It sends nothing anywhere. There is no network call, no telemetry and no account (AV-01). The author of the tool receives no data from any run.
- It does not read passwords, browser history entries, cookies, mail or the contents of documents. It does not decrypt anything.
- It changes nothing on the examined host other than writing its own output folder.

## Collecting less

- `-Quick` / `--quick` runs the highest-signal modules only; `-Modules` / `--modules` runs the ones you name.
- `-CollectHives`, `-ExportEvtx`, `-MemoryDump` and `--dump-deleted` collect the most sensitive material and are off unless you ask for them.
- An allowlist hides known-good findings; it does not reduce what is collected.

## Where the folder goes and who can read it

- The collector writes only to the output path you give. On Windows the folder is made private to SYSTEM, Administrators and the collecting user; on Linux it is mode 0700. That needs a file system with permissions: FAT32 and exFAT, the usual format of a USB stick, have none, so there the folder stays readable by every user of the machine. The run says so (console, `tatar.log`, and the run limitations in `summary.txt` / `summary.json`); format the evidence drive NTFS (Windows) or ext4/XFS (Linux), or encrypt the folder after collection.
- Write it to external media where you can, and do not leave a copy on the examined host.
- Move it encrypted and only to people who are authorised to see it. `manifest_sha256.txt` lets the receiver confirm nothing changed on the way.

## How long to keep it

The tool deletes nothing and sets no retention period. Keep the folder for as long as the investigation and any legal hold need it, then delete every copy and record the deletion next to the rest of the chain of custody (see [Reporting](REPORTING.md)). Data protection law (the EU GDPR, the CCPA and others) generally expects a stated purpose and a limited retention period; your organisation's policy sets both.

## Who is responsible

The organisation that runs the collector decides why, on which hosts and for how long, so it is the one accountable for the personal data in the output. Before using the tool routinely, check with whoever handles data protection in your organisation: whether staff must be told that their devices can be examined, whether a data protection impact assessment is needed, and how a request from someone to see or delete their data is answered. Use it only on systems you own or have written permission to examine (see the Legal section of the [README](../README.md)).
