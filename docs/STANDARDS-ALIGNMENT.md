# Standards alignment

This page shows, standard by standard, what the Tatar Triage Toolkit does that a standard asks for, what it does not do, and where the evidence for each claim is. It is written for a reviewer, an auditor or a buyer who has to decide whether the tool fits their process.

**This is the author's own mapping. It is not a certification, not an audit and not a claim of conformity with any standard.** A certificate such as ISO/IEC 27001 is issued to an organisation's management system, never to a tool. The rows below say which requirements the tool helps an organisation meet and which ones stay with the organisation. The detailed test map behind them is [Security testing](SECURITY-TESTING.md); measured detection and false-positive results are in [Validation](VALIDATION.md).

## How to read the status

| Status | Meaning |
|---|---|
| Held by a test | A test or a CI gate fails the build if the tool stops doing this |
| Recorded | The tool writes it into the evidence (log, manifest, chain of custody); no separate test proves every case |
| Supports | The tool gives the organisation material for this requirement; the requirement itself is the organisation's process |
| Not done | The tool does not do this; it is stated so it is not assumed |

## Secure development of the tool

| Reference | What Tatar does | What it does not do | Evidence | Status |
|---|---|---|---|---|
| NIST SP 800-218 (SSDF) PO.1, PS.1-PS.3, PW.7-PW.9, RV.1-RV.2 | Numbered security claims with a gate each; linters, security, fuzz and contract tests in CI; pinned actions; hashed and attested releases; defects recorded | No independent assessment of the practices | `docs/AV-SAFETY.md`, CI, `SECURITY.md`, the defect table in SECURITY-TESTING | Held by a test |
| OWASP Top 10:2025 | Host-supplied text and feed files are data, never code; evidence is private; no network; failures are reported, never silent | Web items (sessions, authentication) do not apply: there is no login or service | SECURITY-TESTING, Top 10:2025 table; tests S1-S14 / W1-W12 | Held by a test |
| OWASP ASVS 5.0.0 (collector subset) | Command and formula injection (1.2.5, 1.2.10), JSON and log encoding (1.2.3, 16.4.1), file paths from trusted data (5.3.2), SHA-256 only (11.4.1, 11.4.3), UTC timestamps (16.2.2), resource budgets (15.2.2), fail securely (16.5.2, 16.5.3) | Only the items that make sense for a local collector are claimed | SECURITY-TESTING, ASVS 5.0 table | Held by a test |
| OWASP Top 10 CI/CD Security Risks | Actions pinned to commit SHAs, workflows read-only at the top, no `pull_request_target`, no outsider text in `run:` steps | No secret scanning or SAST on the repository | RI-06, `test-release-integrity.py` | Held by a test |
| OpenSSF Scorecard | Pinned dependencies, token permissions, dangerous workflows, dependency updates, security policy, license all pass | Code review and fuzzing checks score low on a one-person project; the result is not published | Run by the maintainer with Scorecard 5.7.0 | Recorded |
| OpenSSF Best Practices (metal series) | Passing badge: all 67 criteria met, each answer with its evidence | Silver and gold are not attempted | https://www.bestpractices.dev/projects/18621 | Recorded |
| ISO/IEC 27001:2022 Annex A 8.25-8.33 | Secure development life cycle, security requirements, testing in development, separation of environments, change management, test information | The tool is not an ISMS and holds no certificate | SECURITY-TESTING, ISO 27001 table | Supports |

## Digital evidence

| Reference | What Tatar does | What it does not do | Evidence | Status |
|---|---|---|---|---|
| NIST SP 800-86 (collection, section 3.1) | Read-only collection, volatile data first, SHA-256 of every file, the hash of the script that ran, examiner, case and times | Examination, analysis and reporting beyond triage leads; a disk or memory image unless asked (`-MemoryDump`) | Tests S8, S9 / W7, W8; the module order | Held by a test |
| ISO/IEC 27037 (identification, collection, acquisition, preservation) | Records what it collected and what it could not; a self-checking manifest; the time zone and a note that the host clock was not checked against an outside source, in the chain of custody; repeatable output | A live host changes while it is read; this is triage, not a forensic image; the examiner's process is not made conformant by the tool | Tests S9, S14 / W7, W12; `chain_of_custody.txt` | Recorded |
| RFC 3227 (evidence collection and archiving) | Order of volatility; the host is not altered | No write blocker: a live system is read in place | Test S8 / W8 | Held by a test |
| ISO/IEC 27041:2015 (assuring suitability and adequacy of methods) | The method is validated and the result published: planted stand-ins, Atomic Red Team, public attack logs, known-answer tests, hosts with nothing planted, every miss with its reason | No independent validation by a third party | [Validation](VALIDATION.md), `tests/test-known-answer.sh`, `tests/Test-KnownAnswer.ps1`, [What a clean machine shows](EXPECTED.md) | Recorded |
| ISO/IEC 27042:2015 (analysis and interpretation) | Each finding states the rule, the evidence, an ATT&CK technique, a confidence and the next step; findings are leads, not verdicts; correlation across modules; analyst review with stale detection | Conclusions are the analyst's; the confidence is a property of the rule, not of the case | [Analysis](ANALYSIS.md), `tools/tatar-review.py`, correlation tests | Supports |
| ISO/IEC 27043:2015 (investigation principles and processes) | Fits the acquisition and initial analysis steps and hands off to SIEM, timeline and review tools | Planning, readiness, legal process and closure are the investigator's | [After collection](AFTER-COLLECTION.md) | Supports |

## Incident response

| Reference | What Tatar does | What it does not do | Evidence | Status |
|---|---|---|---|---|
| NIST SP 800-61 Rev. 3 (with CSF 2.0: DE.AE adverse event analysis, RS.AN incident analysis) | First evidence and ranked findings for a suspected incident, with ATT&CK techniques and a next step each | Containment, eradication, recovery, roles and decisions | [Playbooks](PLAYBOOKS.md), [Walkthrough](WALKTHROUGH.md) | Supports |
| ISO/IEC 27035 (incident management) | Material for the "detect and report" and "assess and decide" phases, with a chain of custody | Not an incident management process | SECURITY-TESTING, ISO table | Supports |
| ISO/IEC 27001:2022 Annex A 5.24-5.28 | First evidence for incident handling; read-only collection and a chain of custody for 5.28 | Plans, roles, exercises and the evidence procedure belong to the organisation | Tests S8, S9 / W7, W8 | Supports |
| CIS Controls v8.1, control 17 | Standardised triage that any responder can run the same way | Roles, reporting and exercises | [Usage](USAGE.md) | Supports |
| PCI DSS v4.0 | An organisation may use the tool in the incident response plan that requirement 12.10 asks for | The tool processes no cardholder data and does not meet 12.10 by itself. The evidence folder can still hold card numbers (in a command line, a browser history entry, a file name), so it is protected as the organisation protects cardholder data | [Personal data and retention](PRIVACY.md) | Supports |

## Controls named in procurement (NIST SP 800-53 Rev. 5)

| Reference | What Tatar does | What it does not do | Evidence | Status |
|---|---|---|---|---|
| AU-6 Audit record review, analysis and reporting | Reads event logs and history and reports what needs attention | It does not configure or keep the host's audit records | [Modules](MODULES.md) | Supports |
| IR-4 Incident handling | Supplies evidence and findings for the analysis step | Handling, coordination and reporting | [Playbooks](PLAYBOOKS.md) | Supports |
| SA-11 Developer testing and evaluation | Security, fuzz, contract and known-answer tests on every commit | No independent penetration test | SECURITY-TESTING | Held by a test |
| SI-4 System monitoring | Nothing: it runs once and raises no alerts | Continuous monitoring is out of scope | [When not to use Tatar](../README.md#when-not-to-use-tatar) | Not done |
| SI-7 Software, firmware and information integrity | Checks its own script against `SHA256SUMS.txt`; a self-checking evidence manifest; records the hash and signature of optional external tools | The self-check is an integrity check, not a signature | Tests S9 / W7, `test-self-check.sh`, `Test-SelfCheck.ps1` | Held by a test |
| SR-4 Provenance | Each release carries a build-provenance attestation and, from 1.17.11, its bundle as a release asset | No SLSA level is claimed | `release.yml`, `gh attestation verify` | Recorded |

## What this page does not claim

The tool is not certified against any standard, has had no independent audit, and does not make evidence admissible in court. A live triage reads a running system and cannot be a forensically sound image. Every row above was written by the maintainer and can be checked against the evidence it names; a row whose evidence no longer holds is a defect to report in an issue.
