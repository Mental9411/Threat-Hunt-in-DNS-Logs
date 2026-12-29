# DNS Threat Hunting & Investigation

An offline Python-based DNS threat-hunting project that analyses resolver logs, correlates client IP addresses with DHCP lease history, and investigates suspicious DNS activity across a fictional transport-company network.

> **Project:** Torodo Cyber Security — Task 3  
> **Focus:** DNS threat hunting, log analysis, detection engineering  
> **Hunt window:** 16–22 November 2026 (IST)  
> **Runtime:** Python 3.9+ · Python standard library only  
> **Environment:** Kali Linux / Linux / macOS / Windows

[![Python](https://img.shields.io/badge/Python-3.9%2B-blue)](https://www.python.org/)
[![Dependencies](https://img.shields.io/badge/Dependencies-Standard%20Library-brightgreen)](#requirements)
[![Analysis](https://img.shields.io/badge/Analysis-Offline-informational)](#security-scope)

---

## Contents

- [Project overview](#project-overview)
- [Threat hypotheses](#threat-hypotheses)
- [Key findings](#key-findings)
- [Repository structure](#repository-structure)
- [Requirements](#requirements)
- [Run on Kali Linux](#run-on-kali-linux)
- [Validation](#validation)
- [Data-quality handling](#data-quality-handling)
- [How the investigation works](#how-the-investigation-works)
- [Security scope and limitations](#security-scope-and-limitations)
- [Files to review](#files-to-review)
- [Submission checklist](#submission-checklist)

## Project overview

This project investigates DNS activity from the head-office and depot resolvers of a fictional organisation, Ghatpath Coach Lines.

The objective is to identify suspicious DNS behaviours, distinguish them from benign activity, and produce evidence-backed findings for a security team. The investigation combines DNS logs with asset information, DHCP lease history, known-service data, and the IT change log.

The analysis is **offline and read-only**. It uses only the supplied synthetic dataset and does not contact external domains or modify network systems.

## Threat hypotheses

The hunt examines four behaviours:

| ID | Hypothesis | What is investigated |
|---|---|---|
| H1 | DNS beaconing | Repeated DNS callbacks with near-periodic timing |
| H2 | DGA activity | Bursts of random-looking names returning `NXDOMAIN`, followed by a successful generated domain |
| H3 | DNS tunnelling | Potential encoded data in long DNS labels, including TXT queries |
| H4 | Rare/new domain | A first contact from one device shortly before other suspicious activity |

To attribute activity correctly, the parser maps each client IP to the hostname that held that address at the time of the DNS query, using the DHCP lease intervals.

## Key findings

The completed analysis produced six suspicious findings across the four hypotheses:

| Hypothesis | Host | Domain | Evidence |
|---|---|---|---|
| H1 — Beaconing | `BGM-CTR-02` | `cdn-mirror-sync.example` | 1,562 near-periodic queries; median interval 297.108 seconds |
| H2 — DGA | `HQ-LT-ACC07` | `bzd4oepvbncride.example` | Successful query after 23 distinct `NXDOMAIN` names |
| H2 — DGA | `HQ-LT-ACC07` | `vxecauqwrzert.example` | Successful query after 31 distinct `NXDOMAIN` names |
| H2 — DGA | `HQ-LT-ACC07` | `ijskfrgluefp.example` | Successful query after 17 distinct `NXDOMAIN` names |
| H3 — DNS tunnelling | `HQ-SRV-RPT01` | `cloudsync-backup.example` | 1,062 TXT queries; 72,657 decoded bytes across 1,200 CSV rows |
| H4 — Rare/new domain | `HQ-LT-ACC07` | `invoice-viewer-pro.example` | Two queries from one device immediately before DGA activity |

The investigation also records **five benign look-alikes** in `findings.csv` and `HUNT-REPORT.md`, including kiosk heartbeats, printer WPAD failures, antivirus reputation checks, scheduled backups, and an approved SahyaPay change.

The proposed blocklist contains six registered domains. It is a recommendation for review, not an automatically applied network control.

## Repository structure

```text
.
├── HUNT-BRIEF.md              # Security lead's requirements and hypotheses
├── LOG-FORMATS.md             # Log fields, formats and time zones
├── START-HERE.md              # Original task instructions
├── README.md                  # Project documentation and run guide
├── HUNT-REPORT.md             # Investigation report and recommendations
├── findings.csv               # 11 findings: 6 malicious + 5 benign
├── blocklist.txt              # Six proposed registered-domain blocks
├── detections.md              # Detection rules, thresholds and alert counts
├── logs/                      # Compressed DNS resolver logs
├── network/                   # Assets, DHCP leases, known services and change log
├── starter/
│   ├── dnshunt.py             # DNS parser, normaliser and lease lookup
│   ├── first_look.py          # Initial log overview utility
│   └── test_dnshunt.py        # Unit tests
├── analysis/
│   ├── run_hunt.py            # Rebuilds investigation outputs offline
│   └── metrics.json           # Machine-generated evidence metrics
├── templates/                 # Original report templates
└── tools/
    └── check_hunt.py          # Output-format and consistency checker
```

## Requirements

- Python **3.9 or newer**
- A terminal (Kali Linux, another Linux distribution, macOS, or Windows)
- The complete project dataset and directory structure

No third-party Python packages are required. The scripts use Python's standard library.

Check the installed Python version:

```bash
python3 --version
```

On Windows, use `python --version` if `python3` is not available.

## Run on Kali Linux

Open a terminal and move into the extracted project directory (the directory containing this README). For example:

```bash
cd ~/Downloads/torodo-cyber-security-task-3
```

### 1. Inspect the DNS log data

```bash
python3 starter/first_look.py logs/dns-hq.jsonl.gz
```

This provides an initial overview of the HQ resolver log, including record count, time coverage, frequently queried domains, DNS record types, and hourly query volume.

### 2. Run the unit tests

```bash
python3 starter/test_dnshunt.py -v
```

Expected result:

```text
Ran 8 tests in 0.007s

OK
```

The exact execution time may vary. All eight tests should pass.

### 3. Run the complete threat hunt

```bash
python3 analysis/run_hunt.py
```

Expected summary:

```text
Wrote findings.csv (11 rows), blocklist.txt (6 domains), detections.md, HUNT-REPORT.md and analysis/metrics.json
Records=120605 duplicates=57 damaged=5; H1=1562 H3=1062 TXT queries; payload=72657 bytes/1200 rows
Detection alerts: H1=1, H2=3, H3=1
```

The script reads the two compressed DNS logs, removes exact duplicate lines, rejects malformed records, normalises timestamps, attributes client IPs using static asset data and DHCP lease intervals, and evaluates the hunt hypotheses.

The decoded booking payload is not written to disk.

### 4. Validate the generated deliverables

```bash
python3 tools/check_hunt.py findings.csv blocklist.txt
```

Expected result:

```text
18 PASS, 0 FAIL
```

The checker validates output format and basic consistency. It does not independently prove that the threat-hunting conclusions are correct.

## Validation

Recorded validation results for the completed project:

| Check | Expected result |
|---|---:|
| Unit tests | 8 passed |
| Findings rows | 11 |
| Proposed blocklist domains | 6 |
| Output checker | 18 PASS, 0 FAIL |
| Valid unique DNS records | 120,605 |
| Exact duplicate depot lines removed | 57 |
| Damaged records rejected | 5 |
| H1 detection alerts | 1 |
| H2 detection alerts | 3 |
| H3 detection alerts | 1 |

Run the following commands again after making code or data changes:

```bash
python3 starter/test_dnshunt.py -v
python3 analysis/run_hunt.py
python3 tools/check_hunt.py findings.csv blocklist.txt
```

## Data-quality handling

The investigation applies the following handling rules:

- HQ timestamps are UTC; depot timestamps are IST (UTC+05:30). Both are converted to timezone-aware UTC datetimes before comparison.
- DNS names are lower-cased and trailing dots are removed before grouping.
- 57 exact duplicate depot log lines are removed.
- Five damaged records are rejected: three HQ JSON lines and two depot lines.
- 120,605 valid unique records remain.
- Records are attributed to asset hostnames using static IP information or time-bounded DHCP leases.
- The source logs do not contain completeness or sequence markers. Observed time gaps are therefore treated as limitations, not automatically as missing data.

## How the investigation works

```text
Compressed DNS resolver logs
             |
             v
       Parse and validate
             |
             v
 Remove duplicates and bad records
             |
             v
 Normalise names and timestamps
             |
             v
 Attribute IPs using asset and DHCP data
             |
             v
 Apply known-service and change-log context
             |
             v
 Investigate H1 / H2 / H3 / H4 hypotheses
             |
             v
 Classify findings and document evidence
             |
             v
 Generate report, findings and proposed blocklist
             |
             v
       Validate deliverables
```

The detection logic and measured alert counts are documented in `detections.md`. The full evidence, interpretation, timelines, and recommendations are documented in `HUNT-REPORT.md`.

## Security scope and limitations

- **Fictional dataset:** The organisation, hosts, domains, and network activity are synthetic.
- **Offline only:** Do not resolve, browse, ping, scan, or upload any names or addresses from the supplied logs.
- **Read-only analysis:** The scripts analyse files; they do not block traffic or modify systems.
- **Proposed blocks only:** `blocklist.txt` is for review and approval. Do not apply it automatically.
- **DNS evidence has limits:** A DNS query proves that a query was made. It does not, by itself, prove that a file was downloaded, executed, or that a host was compromised.
- **Validate before incident action:** In a real environment, correlate DNS findings with endpoint and network telemetry, preserve evidence, and follow the organisation's incident-response process.
- **Sensitive decoded content:** Do not commit, publish, or upload decoded hidden booking data.

## Files to review

| File | Why it matters |
|---|---|
| `HUNT-REPORT.md` | Final narrative, evidence, timelines and recommendations |
| `findings.csv` | Structured findings, including benign comparisons |
| `blocklist.txt` | Six proposed registered-domain blocks |
| `detections.md` | H1/H2/H3 detection logic, thresholds and alert counts |
| `starter/dnshunt.py` | Parsing, normalisation and DHCP lease attribution |
| `analysis/run_hunt.py` | Reproducible offline analysis pipeline |
| `analysis/metrics.json` | Calculated metrics and timestamps |
| `HUNT-BRIEF.md` | Original hunt requirements and hypotheses |
| `LOG-FORMATS.md` | DNS log field definitions and time-zone details |

## Submission checklist

Before submitting the project:

- [ ] The repository contains the complete project directory structure and source data.
- [ ] All eight unit tests pass.
- [ ] `analysis/run_hunt.py` completes successfully.
- [ ] `findings.csv` contains 11 rows: six malicious and five benign.
- [ ] `blocklist.txt` contains six proposed domains.
- [ ] `tools/check_hunt.py` reports 18 PASS and 0 FAIL.
- [ ] `HUNT-REPORT.md` and `detections.md` are included.
- [ ] No decoded hidden booking data has been committed or uploaded.
- [ ] The GitHub repository is public if public submission is required.
- [ ] The repository URL has been checked in a private/incognito browser before submission.

After publishing the repository, add its actual URL to your submission. Do not claim a successful remote validation unless you have verified it.

---

## Project notice

This project was developed as an educational cybersecurity threat-hunting exercise for Torodo using a fictional, sanitised dataset. It demonstrates DNS log analysis, DHCP-based asset attribution, detection hypotheses, evidence handling, and reporting in a controlled offline environment.
