# DNS Threat Hunt Report — Ghatpath Coach Lines

**Scope:** 16–22 November 2026 (IST) · **Data:** HQ and depot DNS logs, assets, DHCP leases, known services and IT change log · **Method:** offline, read-only analysis.

## Executive summary

- Four malicious DNS behaviours were identified across three devices: beaconing on BGM-CTR-02, DGA activity and a suspicious first-contact domain on HQ-LT-ACC07, and DNS tunnelling from HQ-SRV-RPT01.
- The DNS tunnel contained a bookings CSV: **72,657 bytes, 1,200 data rows and 8 columns**; the decoded content is not included in this repository.
- The hunt retained 120,605 valid unique records after dropping 57 exact duplicate lines and 5 damaged lines; all records mapped to a device.
- Six registered domains are proposed for blocking, subject to incident-response validation and change approval.

## Data preparation and quality

| Item | Result | Handling |
|---|---:|---|
| Raw non-empty lines | 120,667 | Read both gzip files offline. |
| Exact duplicate lines | 57 | Dropped exact repeats before parsing; all 57 were in the depot log. |
| Damaged lines | 5 | Dropped 3 HQ JSON lines and 2 depot lines; counted by parser. |
| Valid unique records | 120,605 | Normalised names and enriched with hostname. |
| Unmapped records | 0 | Static IPs came from assets.csv; DHCP IPs were mapped using start-inclusive/end-exclusive lease intervals in UTC. |

The HQ resolver timestamps are UTC; the depot appliance timestamps are IST. Depot timestamps were assigned UTC+05:30 before conversion to UTC for comparison. Query names were lower-cased and trailing dots removed. The depot resolver has 57 exact duplicate lines. The logs have no explicit sequence numbers or completeness markers: maximum inter-record gaps were 25m 41s (HQ) and 7m 06s (depots). Those gaps may reflect quiet periods or collection gaps, so no claim of complete continuous coverage is made.

## H1 — Beaconing: confirmed

**Device/domain:** `BGM-CTR-02` → `cdn-mirror-sync.example`.

1,562 queries were observed from **2026-11-17 14:25:07** to **2026-11-22 23:59:12 IST**. Median interval was **297.1 seconds** with coefficient of variation **0.091**, consistent with a roughly five-minute automated callback. It continued into overnight hours and is not in the approved service inventory. The depot complaint that this device was slow since Tuesday is consistent with the start of activity on 17 November, but does not independently prove causation.

| Metric | Value |
|---|---:|
| Queries after exact duplicate removal | 1,562 |
| Median gap | 297.108 s |
| Gap coefficient of variation | 0.091 |
| First / last | 2026-11-17 14:25:07 / 2026-11-22 23:59:12 |

## H2 — Domain generation: confirmed

**Device:** `HQ-LT-ACC07`. On each of three days the host generated a rapid cluster of random-looking NXDOMAIN domains, then repeatedly queried one successful domain. The first campaign activity began after a single visit to `invoice-viewer-pro.example` (H4).

| Date (IST) | Successful generated domain | Successful queries | Distinct NXDOMAIN names in burst |
|---|---|---:|---:|
| 2026-11-19 | `bzd4oepvbncride.example` | 25 | 23 |
| 2026-11-20 | `vxecauqwrzert.example` | 27 | 31 |
| 2026-11-21 | `ijskfrgluefp.example` | 13 | 17 |

The DGA candidates are not on the known-service list. Other devices generated only small numbers of one-off NXDOMAIN typos; they did not approach the 15-distinct-domain rolling-window threshold. The three bursts are therefore not explained by the printer WPAD issue.

## H3 — DNS tunnelling: confirmed

**Device/domain:** `HQ-SRV-RPT01` → `cloudsync-backup.example`.

The host made one initial A lookup and then **1,062 TXT queries** using long, high-entropy labels. The labels contain Base32-encoded chunks. Each query includes a five-digit sequence label; the chunks were decoded in sequence and concatenated locally. The first decoded bytes identify `bookings_nov2026.csv`.

| Metric | Value |
|---|---:|
| All DNS queries for this host/domain | 1,063 |
| TXT queries | 1,062 |
| Unique TXT qnames | 1,040 |
| First / last TXT query (IST) | 2026-11-21 01:12:03 / 2026-11-21 02:35:17 |
| Decoded CSV payload size (filename excluded) | 72,657 bytes |
| CSV rows / columns | 1,200 / 8 |
| Data type | Booking records (CSV) |

The CSV header is `booking_id, travel_date, route, coach, seat, fare_inr, channel, passenger_ref`. The payload was inspected locally only. In accordance with the hunt brief, the decoded file is not committed or reproduced here.

## H4 — Rare/new domain: confirmed for follow-up

`HQ-LT-ACC07` queried `invoice-viewer-pro.example` twice at **2026-11-19 09:58:14–2026-11-19 09:58:14 IST**. It was seen from one device only and immediately preceded the DGA sequence. Treat it as part of the same suspected endpoint compromise, preserve browser/download artefacts and verify the process responsible. DNS alone cannot prove that a document was downloaded or executed.

## Compromised-device timelines (IST)

### BGM-CTR-02
- 17 Nov 14:25:07 — first observed `cdn-mirror-sync.example` callback.
- 17–22 Nov — repeated callbacks at a median interval of about five minutes, continuing overnight.
- 20 Nov 06:10 — device restart recorded as CHG-2026-121; restart did not stop the observed pattern, which continues later in the log.

### HQ-LT-ACC07
- 19 Nov 09:58:14 — first/only observed visit to `invoice-viewer-pro.example` (two DNS queries within one second).
- 19 Nov 10:02 — DGA burst; `bzd4oepvbncride.example` is the successful name among the NXDOMAIN set.
- 20 Nov 09:49 — second DGA burst; `vxecauqwrzert.example` resolves.
- 21 Nov 09:53 — third DGA burst; `ijskfrgluefp.example` resolves.

### HQ-SRV-RPT01
- 21 Nov 01:11:41 — bootstrap A query for `cloudsync-backup.example`.
- 21 Nov 01:12:03–02:35:17 — 1,062 TXT queries transfer the encoded booking CSV.

## Benign look-alikes ruled out

| Pattern | Why it looked suspicious | Evidence it is expected |
|---|---|---|
| `*-KSK-01` → `ghatpath.example` | Regular five-minute beacon-like traffic | Company API heartbeat; CHG-2026-109 changed kiosk interval to five minutes. |
| `*-PRN-01` → `gcl.internal` | Large NXDOMAIN volume | Same `wpad.gcl.internal` lookup from printers; documented known misconfiguration INC-2291. |
| All devices → TXT under `avshield.example` | Many unique TXT lookups | 32-character hexadecimal file hashes match the antivirus reputation-query description. |
| `HQ-SRV-FILE01` → `vaultbox.example` | Repeated periodic DNS checks | Hourly checks and nightly backup are documented for the cloud backup service. |
| `HQ-SRV-BKG01` → `sahyapay.example` | New payment domain appears mid-week | CHG-2026-118 records the approved payment-partner cutover on 18 November. |

## Detection engineering

See `detections.md` for rule logic, thresholds, allow-listing and measured alert counts. The offline run produced one H1 alert, three H2 alerts and one H3 alert, with zero false alarms after the documented allow-lists. These thresholds are exercise-specific and require tuning before production use.

## Recommendations

1. Isolate `BGM-CTR-02`, `HQ-LT-ACC07` and `HQ-SRV-RPT01` through the approved incident process; preserve volatile and disk evidence before reimaging.
2. Review endpoint process, browser, scheduled-task and persistence artefacts around the timelines above. Validate the suspected invoice lure and the source process behind the DNS tunnel.
3. Block the six domains in `blocklist.txt` at both resolvers after approval; do not block any known vendor or company domain.
4. Rotate credentials accessible from affected systems, prioritising booking, finance and administrative accounts; assess whether booking data requires privacy/legal escalation.
5. Retain full DNS query names, qtype, rcode, client IP, resolver, response metadata and precise UTC timestamps. Export DHCP lease history with immutable lease IDs and resolver health/coverage metrics.
6. Add endpoint telemetry (process-to-DNS attribution, EDR, browser downloads) and alert on long TXT labels, high-entropy query names, DGA bursts and low-jitter periodic callbacks.

## Reproduction

From the repository root:

```bash
python3 analysis/run_hunt.py
python3 starter/test_dnshunt.py -v
python3 tools/check_hunt.py findings.csv blocklist.txt
```

`analysis/metrics.json` contains the machine-generated counts and timestamps. `analysis/run_hunt.py` rebuilds `findings.csv`, `blocklist.txt`, `detections.md` and this report's underlying metric file. No decoded exfiltration payload is written to disk.
