# Tested on

[Монгол](TESTED.mn.md) · [← README](../README.md)

Each of these ran the collector and had its findings checked by hand; the details and the false positives found and fixed are in [VALIDATION.md](VALIDATION.md). The Review findings these machines raised without any attack, and how to confirm them, are in [What a clean machine shows](EXPECTED.md).

| System | Ran as | Result |
|---|---|---|
| Windows 11 workstation | Standard user | Clean after the 1.17.1 fixes; every remaining Review traced to the owner's own tools |
| Windows Server 2019 Datacenter, unpatched, PowerShell 5.1 | Administrator | No findings, no errors |
| Windows Sandbox (Windows 11) with 50 planted stand-ins and 60 Atomic Red Team tests | Administrator | 45 of the 50 stand-ins raised a finding |
| Ubuntu 26.04 LTS cloud server with Docker | root and standard user | Clean after the 1.17.1 fix |
| Debian 13 | root and standard user | Clean; a gap in journal-only SSH logging fixed in 1.17.2 |
| Kali 2026.2, Rocky Linux 9 (SELinux enforcing), CentOS Stream 8 | root and standard user | Clean; only the images' own `NOPASSWD` rules and VirtualBox drivers, as Review |
| CI on every commit: GitHub's Windows (PowerShell 5.1 and 7) and Ubuntu runners | Both | All suites |

**Not tested yet:** Windows 10, Windows Server 2016, 2022 and 2025 as an examined host, domain controllers and domain-joined machines, Windows on ARM, Red Hat Enterprise Linux itself, AlmaLinux, Fedora, SUSE, Alpine. macOS is not supported.

New systems are added here as the pilot reaches them. A system not listed is not known to fail; it has not been checked.
