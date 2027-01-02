# TATAR Triage Toolkit — Linux edition

**English** · [Монгол](README.mn.md)

<p align="center">
  <img src="https://img.shields.io/badge/version-1.24.0-blue" alt="v1.24.0">
  <img src="https://img.shields.io/badge/shell-bash%205.1%2B-4EAA25?logo=gnubash&logoColor=white" alt="Bash 5+">
  <img src="https://img.shields.io/badge/targets-Debian%2FUbuntu%20%C2%B7%20RHEL%2FCentOS-orange" alt="targets">
  <img src="https://img.shields.io/badge/modules-18-5eead4" alt="18 modules">
  <img src="https://img.shields.io/badge/read--only-first-14b8a6" alt="read-only first">
  <img src="https://img.shields.io/badge/license-MIT-brightgreen" alt="MIT">
</p>

`tatar-linux.sh` is the Linux companion to the Windows `Tatar.ps1` collector. It performs a fast, single-file, read-only-first DFIR triage of a Linux host and produces the **same analyst-first outputs** as the Windows edition — including an identical `summary.json` schema, so findings from Windows and Linux hosts flow into the same SIEM / pipeline.

Single Bash file, no install, no dependencies beyond coreutils. Drop it on the host (or a USB), run it, done.

---

## Requirements

- Bash 4+ (5.x recommended) and standard coreutils
- Debian / Ubuntu **or** RHEL / CentOS / Fedora (other distros mostly work too)
- **root** recommended — some artifacts (`/etc/shadow`, full process/exe links, all logs) need privilege
- Optional: `python3` (only used to pretty-escape JSON; a `sed` fallback is built in)

---

## Usage

```bash
# make it executable once
chmod +x tatar-linux.sh

# run everything (order of volatility)
sudo ./tatar-linux.sh --all

# list available modules (no collection)
./tatar-linux.sh --list

# check the plan before touching the disk: output path, module order, armed
# gated operations, allowlist / IOC readability. Writes nothing.
sudo ./tatar-linux.sh --all --dry-run --output /mnt/usb/evidence --allowlist allowlist.json

# run selected modules only
sudo ./tatar-linux.sh --modules network,process,persistence,sshkeys

# full run to external media, with case metadata, compressed + hashed
sudo ./tatar-linux.sh --all --output /mnt/usb/evidence \
     --caseid IR-2026-014 --examiner "Enkhbat.O" --compress

# v1.2: cut noise with an allowlist and check the evidence against an IOC feed
sudo ./tatar-linux.sh --all --allowlist allowlist.json --ioc ioc.json --output /mnt/usb/evidence

# automated / remote run: no console output, check exit code
sudo ./tatar-linux.sh --all --silent --output /mnt/usb/evidence
if [ $? -ne 0 ]; then echo "TATAR finished with issues - check tatar.log"; fi
```

### Options

| Option | Description |
|--------|-------------|
| `--quick` | The highest-signal subset, under a second. Answers *"is something wrong on this host"*; `--all` answers *"how did it get here"*. Membership is measured (`suid` is excluded: its filesystem walk costs 4s against 0.1–0.3s for everything else), and `--list` marks it |
| `--all` | Run all modules |
| `--modules a,b,c` | Run only the named modules |
| `--list` | List modules and exit |
| `--help` | Show help and exit |
| `--output <path>` | Output base dir (default `/tmp/forensic`; **prefer external media**) |
| `--caseid <id>` | Case / incident ID for chain of custody |
| `--examiner <name>` | Examiner name for chain of custody |
| `--compress` | `tar.gz` + SHA-256 the output at the end |
| `--silent` / `--quiet` | Suppress **all** console output (SSH / cron / remote runs) |
| `--dry-run` / `--preview` | Print the resolved output directory, the module list in run order, which gated operations are armed and whether the allowlist / IOC feeds can be read — then exit `0` **without creating or writing anything** |
| `--dump-deleted` | Recover deleted running binaries via `/proc/PID/exe` (opt-in; **off by default**, read-only-first) |
| `--fail-on high` | Exit `3` when an active High finding was raised (for RMM / SOAR callers); without it the codes below are unchanged |
| `--fail-on correlated` | Exit `3` only when an active High finding is backed by another one (`relatedIds`) |
| `--normal-priority` | Keep normal CPU and disk priority; by default the collector runs under `renice -n 10` and `ionice -c 2 -n 7` |
| `--allowlist <json>` | **v1.2** Suppress known-good findings by path glob, SHA-256 or dpkg/rpm package ownership (see below) |
| `--ioc <json>` | **v1.2** Match findings and collected evidence against an offline IOC feed (see below) |

### Exit codes

| Code | Meaning |
|------|---------|
| `0` | Collection completed successfully |
| `1` | Fatal / usage error (nothing selected, a value-taking flag with no value, output dir cannot be created, no valid modules) |
| `2` | Collection completed, but one or more steps logged errors — check `tatar.log`. An unreadable `--allowlist` / `--ioc` path lands here, as does an unknown option or an unknown module name. |
| `3` | Only with `--fail-on high`: an active High finding was raised; with `--fail-on correlated`: an active High backed by another finding (it outranks `2`) |

---

## Modules (order of volatility)

`sysinfo` · `network` · `process` · `sessions` · `users` · `services` · `persistence` · `apps` · `suid` · `sshkeys` · `bashhistory` · `kernelmods` · `indicators` · `hashes` · `logs` · `timeline` · `containers` · `integrity`

Coverage: system/kernel info, network sockets & routing & DNS, process tree with **exe-from-/tmp and deleted-binary detection**, logins (`who`/`last`/`lastb`, auth log), users/groups/sudo (**UID-0 & empty-password checks**), systemd services & enabled units, persistence (cron, systemd timers, `rc.local`, profile scripts), installed packages (`dpkg`/`rpm`/`pacman`/`apk`), **SUID/SGID** enumeration, SSH keys & `sshd_config`, shell history, kernel modules & taint, suspicious indicators (world-writable system files, execs in `/tmp`,`/dev/shm`,`/var/tmp`, recent `/etc` changes, immutable files), SHA-256 of running binaries, key-log copy, and a lightweight file-change timeline. **v1.1** adds container / cloud context (`containers`), a critical-file SHA-256 integrity baseline (`integrity`), established-connection counts, and opt-in recovery of deleted running binaries (`--dump-deleted`).

---

## Allowlist & IOC (v1.2)

Two optional JSON inputs, both offline. Sample files live in the repository root: [`allowlist.sample.json`](../allowlist.sample.json) and [`ioc.sample.json`](../ioc.sample.json).

**`--allowlist <json>`** marks known-good findings as `suppressed` — they stay in `summary.json` / `findings.json` with a `suppressReason` for audit, but leave the headline list. Matching is by `paths[]` (glob, e.g. `/usr/lib/*`), `hashes[]` (SHA-256 of the binary) or, when `"packageOwned": true`, by `dpkg -S` / `rpm -qf` / `pacman -Qo` / `apk info --who-owns` ownership of the finding's binary (vendor-trusted). That key is off unless set: ownership says where a file came from, not that it is unchanged, so with it on a replaced package binary is suppressed too. `rules[]` lists ruleIds (see `schema/rules.json`) whose findings are all known-good on this estate; it is coarser than a path, so it is checked last and the reason names the rule (`allowlist rule: LNX-SUDO-NOPASSWD`). An IOC hit still re-activates a suppressed finding. The Windows-only `publishers[]` key is ignored on Linux, so one allowlist file can serve both editions.

**`--ioc <json>`** is a known-bad feed: `hashes[]` (SHA-256 only), `ips[]`, `domains[]`, `filenames[]`. Pass A annotates existing findings with `iocMatch`; an IOC hit **overrides the allowlist** — a suppressed finding is re-activated and escalated to `High` / confidence `0.95`. Pass B raises new findings for IOCs seen anywhere in the collected evidence (processes, sockets, hashed binaries, timeline), de-duplicated against Pass A and tagged by indicator type — `T1071` for an IP, `T1071.004` for a domain, `T1204.002` for a filename, `T1588.001` for a hash.

Both paths are checked **before collection starts**. A path that cannot be read is never skipped in silence: it warns on the console, is logged as an error, and forces exit code `2`.

A finding is only suppressed when **every** path it names is known-good. Judging it by one token meant an aggregate about files in `/tmp` was hidden because `dpkg -S /tmp` answers `base-files`, and a directory now never satisfies the package-ownership rule.

Findings carry `id`, `confidence`, `suppressed`, `suppressReason`, `iocMatch`, and since schema 1.3 the evidence fields `confidenceReason`, `iocIndicator`, `module`, `collected_at` and `paths[]`; summaries gain `activeFindingsCount` / `suppressedCount` (`schemaVersion 1.11`, backward compatible — later additions are optional properties). Since 1.9 a finding also carries `relatedIds[]`: the ids of the findings a correlation rule linked to it. Since 1.17.3 `summary.json` and `findings.json` carry `attackVersion`, the MITRE ATT&CK release the technique IDs follow. Since 1.11 every finding carries `ruleId`, the stable id of the check that raised it (listed in `schema/rules.json`).

---
## Evidence correlation

One artifact is a lead; two independent artifacts naming the **same path** is a
different statement. The shell edition carries one named rule:

| Rule | Fires when | What it means |
|------|-----------|---------------|
| **COR-02** `autorun-on-suspect-file` | `persistence` and `indicators` name the same path | an autorun entry points at a file that is itself suspect |

It raises `confidence` to `0.85` and rewrites `confidenceReason` to name the
rule, both modules, the shared path and the other finding's id. Severity is
untouched, nothing is merged and nothing is invented. It runs last — after the
allowlist and after IOC matching — and skips a suppressed finding (already
judged known-good) and an IOC hit (`0.95` outranks `0.85`). Paths are compared
**case-sensitively**, because on Linux `/tmp/x` and `/Tmp/X` are different
files; the Windows edition folds case, for the opposite reason. The Windows
edition also carries `COR-01` (download-then-execute), which has no Linux
counterpart: nothing here records that a file came from the internet; `COR-03`
(a ClickFix lure and its detection), which reads the Windows Run dialog; and the
chain rules `COR-04` to `COR-06`, which raise Review findings beside a strong
sign of an intrusion and are built on Windows-only checks
([Analysis](../docs/ANALYSIS.md)).

## Collected — now what?

Three outputs answer the question the evidence folder used to leave open, and
none of them costs anything at collection time:

| File | What it is for |
|---|---|
| `ARTIFACTS.md` | Every file this run produced, what it answers, and what opens it. Ends with a machine-checkable `Uncatalogued: N`; CI fails on anything but `0`. |
| `paste.txt` | The whole run in under 60 lines, to paste into a ticket or chat. Deliberately stable — no durations, no counters, pids normalised — so a diff of two paste logs shows what changed on the host. |
| `allowlist.suggested.json` | This host's finding paths as an allowlist **draft**, in the format `--allowlist` reads. Nothing is judged; trim it before trusting it. |

## Output

```
<output>/<host>_<YYYY-MM-DD_HH-MM-SS>/
├─ TATAR_Report_<host>_<stamp>.txt   # consolidated human-readable report
├─ summary.txt                       # analyst-first triage summary + findings
├─ summary.json                      # machine-readable (unified schema, SIEM/automation)
├─ findings.json                     # findings-only feed for SOAR / SIEM
├─ tatar.log                         # execution log: START/OK/WARN/FAILED (excluded from manifest)
│                                    # FAILED = that module's primary artifact is MISSING
├─ chain_of_custody.txt              # case / examiner / times / script SHA-256
├─ manifest_sha256.txt               # SHA-256 of every collected file
├─ manifest_sha256.txt.sha256        # SHA-256 of the manifest itself (sha256sum -c manifest_sha256.txt.sha256)
├─ binary_hashes.txt                 # SHA-256 of running binaries (VT/IOC)
├─ timeline.csv                      # recent file changes
└─ logs/                             # copied auth/syslog/wtmp/btmp where readable
```

The `summary.json` matches the Windows edition (`platform`, `host`, `os`, `stats`, `findings[]` with `severity/category/message/detail` plus `id/confidence/suppressed/suppressReason/iocMatch` and the schema 1.3 evidence fields `confidenceReason/iocIndicator/module/collected_at/paths`), so a single parser ingests both: the `stats` keys and their numeric types are identical on the two platforms, and both editions write `manifest_sha256.txt`, `binary_hashes.txt` and `tatar.log` under the same names and in the same format. Schemas: [`schema/summary.schema.json`](../schema/summary.schema.json) and, for the SOAR feed, [`schema/findings.schema.json`](../schema/findings.schema.json).

---

## Findings are leads, not verdicts

The aggregated **Suspicious findings** list is built from heuristic pattern matches — UID-0 accounts, empty passwords, processes from `/tmp` or deleted binaries, SUID outside standard paths, suspicious cron/history commands, `root` `authorized_keys`, world-writable system files, and so on. Legitimate software and admin activity can trigger these. **Always validate each lead against the full report before drawing conclusions.**

---

## MITRE ATT&CK (selected)

| Module / artifact | Technique |
|---|---|
| `process` (exe in /tmp, deleted binary) | T1059 · T1620 (reflective/fileless) |
| `persistence` (cron / systemd / rc.local) | T1053.003 · T1053.006 · T1037 |
| `users` (UID 0 / empty password) | T1136 · T1078 |
| `suid` | T1548.001 (setuid/setgid) |
| `sshkeys` (authorized_keys) | T1098.004 |
| `bashhistory` | T1552.003 |
| `indicators` (world-writable, /tmp execs) | T1036 · T1222 |
| `indicators` (attacker tools by file name) | T1105 |
| `process` · `bashhistory` (rclone, restic to remote storage) | T1567.002 |
| `containers` (open runtime socket, privileged or host-mounting container) | T1611 |
| `network` / `/etc/hosts` | T1071 · T1565.001 |

---

## Handling notes

- **Prefer external media** (`--output /mnt/usb/evidence`). Writing to the host disk can overwrite deleted-file evidence.
- **Do not reboot** the host before collection finishes.
- Output can contain sensitive data (logs, keys, history). Encrypt and transfer securely.
- Transparent by design — review the script, publish its SHA-256, allow-list rather than disabling EDR/AV.

## Known limitations

- Core triage scope (18 modules); not yet a full super-timeline or memory acquisition.
- No `$MFT`-equivalent deep filesystem parsing (use dedicated tools for that).
- Domain / LDAP-joined hosts: local `/etc/passwd` only (no directory enumeration).
- RHEL log paths (`/var/log/secure`, `/var/log/messages`) and `rpm` are handled; very old/minimal distros may lack some tools (steps degrade gracefully and are logged).

## License

MIT (see repository `LICENSE`).

## Author

**Enkhbat.O** — Security Analyst
