# Tested on

[Монгол](TESTED.mn.md) · [← README](../README.md)

Each of these ran the collector and had its findings checked by hand; the details and the false positives found and fixed are in [VALIDATION.md](VALIDATION.md). The Review findings these machines raised without any attack, and how to confirm them, are in [What a clean machine shows](EXPECTED.md).

**Status:** PASS ran and was checked by hand with nothing open; PARTIAL ran with a fault since fixed or a check not yet repeated; FAIL did not run; anything not in the table is NOT TESTED.

| System | Status | Ran as | Result |
|---|---|---|---|
| Windows 11 workstation | PASS | Standard user | Clean after the 1.17.1 fixes; every remaining Review traced to the owner's own tools |
| Windows Server 2019 Datacenter, unpatched, PowerShell 5.1 | PASS | Administrator | No findings, no errors |
| Windows Sandbox (Windows 11) with 50 planted stand-ins and 60 Atomic Red Team tests | PASS | Administrator | 45 of the 50 stand-ins raised a finding |
| Ubuntu 26.04 LTS cloud server with Docker | PASS | root and standard user | Clean after the 1.17.1 fix |
| Debian 13 | PASS | root and standard user | Clean; a gap in journal-only SSH logging fixed in 1.17.2 |
| Kali 2026.2, Rocky Linux 9 (SELinux enforcing), CentOS Stream 8 | PASS | root and standard user | Clean; only the images' own `NOPASSWD` rules and VirtualBox drivers, as Review |
| Developer workstation with SQL Server Express, Oracle Database XE, a Laravel project and `npm install` | PASS | Standard user and administrator | No High finding; two SQL Server Reviews, fixed for 1.17.4 |
| openSUSE Leap 15.4 (AppArmor, zypper) | PASS | root and standard user | Clean; distribution IPv6 lines in `/etc/hosts` were a Review, fixed for 1.17.4 |
| Artix Linux 2024 (OpenRC, no systemd), Manjaro 22 (pacman) | PASS | root and standard user | Clean on 1.17.4: pacman packages listed, all 18 modules finish; `logs` honestly reports no persistent log on the image; only the images' `NOPASSWD` rule and VirtualBox SUID helper, as usually normal (1.17.3 `apps` failed with no dpkg or rpm, fixed) |
| CI on every commit: GitHub's Windows (PowerShell 5.1 and 7) and Ubuntu runners | PASS | Both | All suites |

**Not tested yet:** Windows 10, Windows Server 2016, 2022 and 2025 as an examined host, domain controllers and domain-joined machines, Windows on ARM, Red Hat Enterprise Linux itself, AlmaLinux, Fedora, Alpine. macOS is not supported.

New systems are added here as the pilot reaches them. A system not listed is not known to fail; it has not been checked.
