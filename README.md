# Task 3: Threat Hunt in DNS Logs

**Project:** Offline DNS threat hunting for the fictional Ghatpath Coach Lines network  
**Level:** Applied / beginner-friendly walkthrough  
**Hunt window:** 16–22 November 2026 (IST)  
**Runtime:** Python 3.9+; standard library only; no internet access required.

## 1. Project overview

This project analyses DNS logs from a head-office resolver and a depot resolver to identify four behaviours:

- **H1 — Beaconing:** repeated, near-periodic DNS callbacks.
- **H2 — DGA:** bursts of random-looking names returning `NXDOMAIN`, followed by a successful generated domain.
- **H3 — DNS tunnelling:** encoded information carried in long DNS query labels, including TXT queries.
- **H4 — Rare/new domain:** a one-device first contact that occurs immediately before other suspicious activity.

The analysis also checks DHCP lease history so that every query is attributed to the hostname that held the client IP at the query timestamp. It uses the supplied known-service list and IT change log to separate suspicious patterns from expected activity.

**Safety / scope:** The dataset is fictional and sanitised. This project is offline and read-only. Do not resolve, browse, ping, scan, or upload any names or addresses from the logs. The script does not block traffic or modify systems. The decoded booking data is not saved or published.

## 2. Folder structure

```text
.
├── HUNT-BRIEF.md              # Security lead's requirements and hypotheses
├── LOG-FORMATS.md             # Field definitions and time zones
├── START-HERE.md              # Original starter instructions
├── README.md                  # This run guide and validation output
├── HUNT-REPORT.md             # Completed investigation report
├── findings.csv               # 11 findings: 6 malicious + 5 benign
├── blocklist.txt              # Six proposed registered-domain blocks
├── detections.md              # H1/H2/H3 rules and measured alert counts
├── logs/                      # Original compressed DNS logs
├── network/                   # Assets, DHCP leases, known services, change log
├── starter/
│   ├── dnshunt.py             # Completed parser, normaliser and lease lookup
│   ├── first_look.py          # Starter log overview
│   └── test_dnshunt.py        # Eight unit tests
├── analysis/
│   ├── run_hunt.py            # Rebuilds the analysis outputs offline
│   └── metrics.json           # Machine-generated evidence metrics
├── templates/                 # Original submission templates
└── tools/check_hunt.py        # Output-format checker supplied with the kit
```

## 3. Run on Kali Linux

Open a terminal and move into the extracted project directory (the directory containing this README):

```bash
cd ~/Downloads/torodo-cyber-security-task-3
```

Check Python:

```bash
python3 --version
```

Python 3.9 or newer is required. No `pip install` command is needed because the project uses only Python's standard library.

### Step A — inspect the original data

```bash
python3 starter/first_look.py logs/dns-hq.jsonl.gz
```

This prints the HQ log count, time coverage, most queried domains, record types and hourly volume.

### Step B — run the completed helper tests

```bash
python3 starter/test_dnshunt.py -v
```

Expected result:

```text
Ran 8 tests in 0.007s

OK
```

The exact runtime may differ. All eight tests should pass.

### Step C — rebuild the full hunt outputs

```bash
python3 analysis/run_hunt.py
```

Expected summary (runtime-independent counts):

```text
Wrote findings.csv (11 rows), blocklist.txt (6 domains), detections.md, HUNT-REPORT.md and analysis/metrics.json
Records=120605 duplicates=57 damaged=5; H1=1562 H3=1062 TXT queries; payload=72657 bytes/1200 rows
Detection alerts: H1=1, H2=3, H3=1
```

This script reads the two compressed logs, removes exact duplicate lines, rejects malformed records, converts timestamps correctly, maps IPs to hostnames using the DHCP lease interval, analyses the patterns and rebuilds the report outputs. It does not write the decoded booking payload to disk.

### Step D — validate the submission files

```bash
python3 tools/check_hunt.py findings.csv blocklist.txt
```

Expected result: **18 PASS, 0 FAIL**. The checker validates formatting and basic consistency; it does not independently prove that the security conclusions are correct.

## 4. Findings summary

| Hypothesis | Device | Domain | Result |
|---|---|---|---|
| H1 — Beaconing | `BGM-CTR-02` | `cdn-mirror-sync.example` | 1,562 near-periodic queries; median gap 297.108 seconds |
| H2 — DGA | `HQ-LT-ACC07` | `bzd4oepvbncride.example` | 19 Nov successful name after 23 distinct NXDOMAIN names |
| H2 — DGA | `HQ-LT-ACC07` | `vxecauqwrzert.example` | 20 Nov successful name after 31 distinct NXDOMAIN names |
| H2 — DGA | `HQ-LT-ACC07` | `ijskfrgluefp.example` | 21 Nov successful name after 17 distinct NXDOMAIN names |
| H3 — DNS tunnelling | `HQ-SRV-RPT01` | `cloudsync-backup.example` | 1,062 TXT queries; 72,657 decoded bytes; 1,200 CSV data rows |
| H4 — Rare/new domain | `HQ-LT-ACC07` | `invoice-viewer-pro.example` | Two queries from one device immediately before DGA activity |

Five benign look-alikes are documented in `findings.csv` and `HUNT-REPORT.md`, including kiosk heartbeats, printer WPAD failures, AV reputation checks, scheduled backups and the approved SahyaPay change.

## 5. Data-quality handling

- HQ timestamps are UTC; depot timestamps are IST (UTC+05:30). The parser converts both to timezone-aware UTC datetimes before comparison.
- DNS names are lower-cased and trailing dots are removed before grouping.
- 57 exact duplicate depot log lines are dropped.
- Five damaged lines are dropped: three HQ JSON lines and two depot lines.
- 120,605 valid unique records remain; all records map to an asset hostname using a static IP or time-bounded DHCP lease.
- The log files do not contain completeness/sequence markers, so observed time gaps are reported as limitations rather than assumed to be missing data.

## 6. Files to review / submit

1. `HUNT-REPORT.md` — final narrative, evidence, timelines and recommendations.
2. `findings.csv` — structured findings, including at least four benign rows.
3. `blocklist.txt` — proposed blocks only; do not apply them without approval.
4. `detections.md` — detection logic, thresholds and this week's alert counts.
5. `starter/dnshunt.py` and `analysis/run_hunt.py` — reproducible code.
6. `analysis/metrics.json` — calculated metrics and timestamps.

Before submitting, run the tests and checker again. If you make changes, rerun `python3 analysis/run_hunt.py` and inspect the regenerated files. Do not commit or upload any decoded hidden data. The task brief asks for a public GitHub repository link; create the repository yourself and verify it in a private/incognito browser before pasting its URL into the Torodo dashboard.

## 7. Validation output

The supplied checker was run against the generated deliverables and returned:

```text
PASS  findings.csv header is exactly: finding_id,hypothesis,verdict,hostname,domain,first_seen_ist,last_seen_ist,query_count,key_metric,evidence
PASS  every row has 10 columns
PASS  finding_id values look like H-01 and are unique
PASS  hypothesis is H1, H2, H3 or H4
PASS  every hypothesis has at least one row
PASS  verdict is malicious, benign or needs_follow_up
PASS  at least four benign rows (you have 5)
PASS  every hostname is in assets.csv (or a pattern/ALL that matches one)
PASS  domain is a registered domain such as fastcdn.example
PASS  first/last seen are YYYY-MM-DD HH:MM:SS, inside the hunt window, first <= last
PASS  query_count is a whole number above 0
PASS  key_metric looks like name=value
PASS  every row has evidence (20+ characters)
PASS  blocklist.txt has domains (6)
PASS  blocklist lines are lower-case registered domains ending in .example, no wildcards
PASS  blocklist has no duplicates
PASS  blocklist does not block a company or known-vendor domain
PASS  every blocked domain appears in the logs

18 PASS, 0 FAIL
```

## 8. Important interpretation limits

A DNS record proves that a query was made, not that a file was downloaded, executed, or that a host is conclusively compromised. The report labels the observed patterns as malicious based on the exercise evidence and recommends endpoint validation. In a real incident, preserve evidence, correlate DNS with endpoint/network telemetry, and follow the organisation's incident-response process.
#   T h r e a t - H u n t - i n - D N S - L o g s  
 