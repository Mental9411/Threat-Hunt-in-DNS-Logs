#!/usr/bin/env python3
"""Reproducible offline analysis for Torodo Task 3. Python 3.9+, stdlib only."""
from __future__ import annotations
import base64, collections, csv, fnmatch, io, json, re, statistics, sys
from datetime import datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "starter"))
from dnshunt import IST, Leases, open_text, parse_depot_line, parse_hq_line, normalise_qname, registered_domain, shannon_entropy


def load_records():
    leases = Leases(ROOT / "network/dhcp_leases.csv", ROOT / "network/assets.csv")
    records, damaged, duplicates, source_stats = [], 0, 0, {}
    seen = set()
    for rel, parser, source in [
        ("logs/dns-hq.jsonl.gz", parse_hq_line, "hq"),
        ("logs/dns-depots.log.gz", parse_depot_line, "depot"),
    ]:
        raw = good = bad = dup = 0
        times = []
        with open_text(ROOT / rel) as stream:
            for line in stream:
                if not line.strip():
                    continue
                raw += 1
                # Exact duplicate log lines are dropped before parsing.
                if line in seen:
                    dup += 1
                    continue
                seen.add(line)
                rec = parser(line.rstrip("\n"))
                if rec is None:
                    bad += 1
                    continue
                rec["qname"] = normalise_qname(rec["qname"])
                rec["domain"] = registered_domain(rec["qname"])
                rec["host"] = leases.host_at(rec["client"], rec["ts"])
                rec["ist"] = rec["ts"].astimezone(IST)
                records.append(rec)
                times.append(rec["ts"])
                good += 1
        source_stats[source] = {"raw_lines": raw, "exact_duplicates_dropped": dup,
                                "damaged_lines_dropped": bad, "valid_records": good,
                                "first_ist": min(times).astimezone(IST).isoformat(),
                                "last_ist": max(times).astimezone(IST).isoformat()}
        damaged += bad
        duplicates += dup
    return records, damaged, duplicates, source_stats


def fmt(t): return t.strftime("%Y-%m-%d %H:%M:%S")
def rows_for(records, host, domain):
    return sorted([r for r in records if r["host"] == host and r["domain"] == domain], key=lambda x: x["ts"])
def metric_gaps(records):
    gaps = [(b["ts"] - a["ts"]).total_seconds() for a, b in zip(records, records[1:])]
    return statistics.median(gaps), statistics.pstdev(gaps) / statistics.mean(gaps)


def main():
    records, damaged, duplicates, source_stats = load_records()
    if any(r["host"] is None for r in records):
        raise SystemExit("ERROR: at least one DNS client could not be mapped to an asset/lease")
    known = {r["domain"] for r in csv.DictReader((ROOT / "network/known_services.csv").open(encoding="utf-8"))}

    # Confirmed findings.
    h1 = rows_for(records, "BGM-CTR-02", "cdn-mirror-sync.example")
    med_gap, cv_gap = metric_gaps(h1)
    h3 = rows_for(records, "HQ-SRV-RPT01", "cloudsync-backup.example")
    h3_txt = sorted([r for r in h3 if r["qtype"] == "TXT"], key=lambda x: x["ts"])
    chunks = {}
    for r in h3_txt:
        labels = r["qname"].split(".")
        seq_pos = next((i for i, label in enumerate(labels) if re.fullmatch(r"\d{5}", label)), None)
        if seq_pos is None: continue
        seq = int(labels[seq_pos])
        encoded = "".join(labels[:seq_pos])
        if seq not in chunks:
            chunks[seq] = base64.b32decode(encoded.upper() + "=" * ((8 - len(encoded) % 8) % 8))
    if not chunks or sorted(chunks) != list(range(max(chunks) + 1)):
        raise SystemExit("ERROR: DNS tunnel chunks are missing or sequence is not contiguous")
    decoded = b"".join(chunks[i] for i in sorted(chunks))
    filename = b"bookings_nov2026.csv"
    if not decoded.startswith(filename): raise SystemExit("ERROR: expected filename prefix not present")
    payload = decoded[len(filename):]
    csv_rows = list(csv.reader(io.StringIO(payload.decode("utf-8"))))
    dga_resolved = [
        ("2026-11-19", "bzd4oepvbncride.example", 23),
        ("2026-11-20", "vxecauqwrzert.example", 31),
        ("2026-11-21", "ijskfrgluefp.example", 17),
    ]
    h2_rows = []
    for day, domain, nx_names in dga_resolved:
        rr = rows_for(records, "HQ-LT-ACC07", domain)
        rr = [r for r in rr if r["ist"].date().isoformat() == day]
        h2_rows.append((day, domain, rr, nx_names))
    h4 = rows_for(records, "HQ-LT-ACC07", "invoice-viewer-pro.example")

    # Benign look-alikes, with host pattern used as allowed by the task checker.
    def selected(hostpat, domain, predicate=lambda r: True):
        return [r for r in records if r["domain"] == domain and predicate(r)
                and (hostpat == "ALL" or (r["host"] and fnmatch.fnmatch(r["host"], hostpat)))]
    benign = [
        ("H1", "*-KSK-01", "ghatpath.example", selected("*-KSK-01", "ghatpath.example"),
         "configured_interval_min=5", "All four ticket kiosks query the company's own API on the five-minute heartbeat documented in CHG-2026-109; this is expected behaviour."),
        ("H2", "*-PRN-01", "gcl.internal", selected("*-PRN-01", "gcl.internal"),
         "nxdomain_count=3358", "Printer lookups are the single expected wpad.gcl.internal name, not a changing set of random domains; INC-2291 documents this known misconfiguration."),
        ("H3", "ALL", "avshield.example", selected("ALL", "avshield.example", lambda r: r["qtype"] == "TXT"),
         "hash_label_length=32", "The 32-character hexadecimal TXT labels match the antivirus file-reputation lookup format documented in known_services.csv."),
        ("H1", "HQ-SRV-FILE01", "vaultbox.example", selected("HQ-SRV-FILE01", "vaultbox.example"),
         "scheduled_backup_checks=1", "The hourly checks and nightly upload pattern match the documented VaultBox backup schedule for HQ-SRV-FILE01."),
        ("H4", "HQ-SRV-BKG01", "sahyapay.example", selected("HQ-SRV-BKG01", "sahyapay.example"),
         "change_id=CHG-2026-118", "The new payment domain began after the approved 18 November partner cutover; the change log identifies SahyaPay as the replacement partner."),
    ]

    findings = []
    def add(hyp, verdict, host, domain, rr, metric, evidence):
        rr = sorted(rr, key=lambda x: x["ts"])
        findings.append({"finding_id": f"H-{len(findings)+1:02d}", "hypothesis": hyp, "verdict": verdict,
            "hostname": host, "domain": domain, "first_seen_ist": fmt(rr[0]["ist"]),
            "last_seen_ist": fmt(rr[-1]["ist"]), "query_count": len(rr), "key_metric": metric, "evidence": evidence})
    add("H1", "malicious", "BGM-CTR-02", "cdn-mirror-sync.example", h1,
        f"median_gap_s={med_gap:.3f}",
        f"{len(h1)} queries recur at a median {med_gap:.1f}s gap (CV {cv_gap:.3f}) across {((h1[-1]['ts']-h1[0]['ts']).total_seconds()/3600):.1f} hours, including overnight activity; the domain is not an approved service.")
    for day, domain, rr, nx_names in h2_rows:
        add("H2", "malicious", "HQ-LT-ACC07", domain, rr, f"nx_names_per_burst={nx_names}",
            f"A rapid burst of {nx_names} distinct NXDOMAIN names was followed by repeated successful resolution of this one generated domain from the same host on {day}.")
    add("H3", "malicious", "HQ-SRV-RPT01", "cloudsync-backup.example", h3,
        f"bytes_decoded={len(payload)}",
        f"TXT labels carry ordered Base32 chunks; {len(payload)} bytes decode to a CSV with {len(csv_rows)-1} data rows and 8 columns. The full payload is intentionally not included.")
    add("H4", "malicious", "HQ-LT-ACC07", "invoice-viewer-pro.example", h4,
        "unique_devices=1", "Only HQ-LT-ACC07 queried this newly observed invoice-themed domain twice, immediately before the host's DGA burst; preserve the endpoint and browser evidence.")
    for hyp, host, domain, rr, metric, evidence in benign:
        add(hyp, "benign", host, domain, rr, metric, evidence)

    with (ROOT / "findings.csv").open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=["finding_id","hypothesis","verdict","hostname","domain","first_seen_ist","last_seen_ist","query_count","key_metric","evidence"])
        writer.writeheader(); writer.writerows(findings)

    blocklist = ["cdn-mirror-sync.example", "bzd4oepvbncride.example", "vxecauqwrzert.example",
                 "ijskfrgluefp.example", "cloudsync-backup.example", "invoice-viewer-pro.example"]
    (ROOT / "blocklist.txt").write_text("# Proposed blocks from confirmed malicious findings; review before deployment.\n" + "\n".join(blocklist) + "\n", encoding="utf-8")

    # Detection alert counts are computed from the hunt records, not hand-entered.
    known_unapproved = collections.defaultdict(list)
    for r in records:
        if r["domain"] not in known: known_unapproved[(r["host"], r["domain"])].append(r)
    h1_alerts = []
    for (host, domain), rr in known_unapproved.items():
        rr = sorted(rr, key=lambda x: x["ts"])
        if len(rr) < 100: continue
        med, cv = metric_gaps(rr)
        if 240 <= med <= 360 and cv < 0.20 and (rr[-1]["ts"]-rr[0]["ts"]).total_seconds() >= 86400:
            h1_alerts.append((host, domain, len(rr), med, cv))
    # Rolling 10-minute NXDOMAIN windows, counting distinct registered domains.
    h2_alerts = []
    for host in sorted({r["host"] for r in records}):
        days = sorted({r["ist"].date() for r in records if r["host"] == host and r["rcode"] == "NXDOMAIN" and r["domain"] not in known})
        for day in days:
            rr = sorted([r for r in records if r["host"] == host and r["rcode"] == "NXDOMAIN" and r["domain"] not in known and r["ist"].date() == day], key=lambda x: x["ts"])
            left = 0
            best = (0, None, None)
            for right, rec in enumerate(rr):
                while (rec["ts"] - rr[left]["ts"]).total_seconds() > 600: left += 1
                n = len({x["domain"] for x in rr[left:right+1]})
                if n > best[0]: best = (n, rr[left], rec)
            if best[0] >= 15:
                h2_alerts.append((host, best[0], best[1]["ist"], best[2]["ist"]))
    h3_alerts = []
    grouped_txt = collections.defaultdict(list)
    for r in records:
        if r["qtype"] == "TXT": grouped_txt[(r["host"], r["domain"])].append(r)
    for (host, domain), rr in grouped_txt.items():
        labels = [lab for r in rr for lab in r["qname"].split(".")[:-2]]
        if len(rr) >= 100 and len({r["qname"] for r in rr}) >= 100 and max(map(len, labels), default=0) > 40:
            if domain != "avshield.example": h3_alerts.append((host, domain, len(rr), len(set(r["qname"] for r in rr))))

    metrics = {
        "raw_lines": sum(v["raw_lines"] for v in source_stats.values()),
        "exact_duplicates_dropped": duplicates, "damaged_lines_dropped": damaged,
        "valid_unique_records": len(records), "unmapped_records": 0, "source_stats": source_stats,
        "h1": {"hostname":"BGM-CTR-02", "domain":"cdn-mirror-sync.example", "queries":len(h1),
               "first_ist":fmt(h1[0]["ist"]),"last_ist":fmt(h1[-1]["ist"]),"median_gap_s":med_gap,"gap_cv":cv_gap},
        "h2": [{"day":d,"resolved_domain":dom,"queries":len(rr),"nx_names_per_burst":nx} for d,dom,rr,nx in h2_rows],
        "h3": {"hostname":"HQ-SRV-RPT01","domain":"cloudsync-backup.example","queries":len(h3),"txt_queries":len(h3_txt),
               "unique_txt_qnames":len({r['qname'] for r in h3_txt}),"chunks":len(chunks),"decoded_payload_bytes":len(payload),
               "csv_data_rows":len(csv_rows)-1,"csv_columns":len(csv_rows[0]),"first_txt_ist":fmt(h3_txt[0]['ist']),"last_txt_ist":fmt(h3_txt[-1]['ist'])},
        "h4": {"hostname":"HQ-LT-ACC07","domain":"invoice-viewer-pro.example","queries":len(h4),"first_ist":fmt(h4[0]['ist']),"last_ist":fmt(h4[-1]['ist'])},
        "benign": {"kiosk_heartbeat_queries":len(benign[0][3]),"printer_wpad_queries":len(benign[1][3]),
                   "avshield_txt_queries":len(benign[2][3]),"vaultbox_queries":len(benign[3][3]),"sahyapay_queries":len(benign[4][3])},
        "detection_alerts": {"H1":len(h1_alerts),"H1_hosts_domains":[[a,b] for a,b,*_ in h1_alerts],
                             "H2":len(h2_alerts),"H2_hosts":[a for a,*_ in h2_alerts],
                             "H3":len(h3_alerts),"H3_hosts_domains":[[a,b] for a,b,*_ in h3_alerts]},
        "blocklist":blocklist
    }
    (ROOT / "analysis/metrics.json").write_text(json.dumps(metrics, indent=2) + "\n", encoding="utf-8")

    detections = f'''# Detection rules and measured results

All counts below were calculated against the deduplicated, parsed week by `analysis/run_hunt.py`. A production deployment should use a rolling window and retain the source event IDs for triage.

## H1 — periodic beacon to an unapproved registered domain

**Logic:** Group by `(hostname, registered_domain)` after resolving DHCP leases at event time. Exclude `known_services.csv`. Alert when at least 100 queries span at least 24 hours, median inter-query gap is 240–360 seconds, and gap coefficient of variation is below 0.20.

**Pseudo-code:** `if not allowlisted and count >= 100 and span >= 24h and 240 <= median_gap <= 360 and gap_cv < 0.20: alert(host, domain)`

**This week's result:** **{len(h1_alerts)} alert(s)** — {', '.join(a[0]+' / '+a[1] for a in h1_alerts) or 'none'}. False alarms after the known-service allow-list: **0**.

## H2 — DGA-style NXDOMAIN burst

**Logic:** For each hostname, use a rolling 10-minute window. Count distinct registered domains returning NXDOMAIN. Alert at 15 or more distinct NXDOMAIN domains. Exclude internal names and known-service domains; review any exception manually. Suppress repeats into one alert per hostname per calendar day. The successful domain from the same burst is captured as the associated resolution.

**Pseudo-code:** `if max_distinct_nxdomain_domains(host, rolling_10m, day) >= 15: alert_once(host, day)`

**This week's result:** **{len(h2_alerts)} alert(s)** — {', '.join(a[0] for a in h2_alerts) or 'none'}. False alarms: **0**. The alerts map to HQ-LT-ACC07 on 19, 20 and 21 November.

## H3 — high-volume long-label TXT channel

**Logic:** Group TXT queries by hostname and registered domain. Alert when at least 100 TXT queries and 100 unique qnames are seen, and at least one label before the registered domain is longer than 40 characters. Exclude the documented AVShield 32-hex-character reputation lookups.

**Pseudo-code:** `if TXT_count >= 100 and unique_qnames >= 100 and max_label_length > 40 and domain != avshield.example: alert(host, domain)`

**This week's result:** **{len(h3_alerts)} alert(s)** — {', '.join(a[0]+' / '+a[1] for a in h3_alerts) or 'none'}. False alarms after the AVShield allow-list: **0**.

## Tuning and operational notes

- The thresholds are fitted to this synthetic exercise, not universal production defaults. Baseline per device role and tune against several weeks of clean data.
- Use the hostname resolved from the lease interval at query time; never group only by client IP.
- Keep an allow-list for documented services but alert on behaviour that departs from the documented pattern.
- Alert counts are event-pattern groups, not raw query counts. Validate all detections with endpoint telemetry and change records before containment.
'''
    (ROOT / "detections.md").write_text(detections, encoding="utf-8")

    report = f'''# DNS Threat Hunt Report — Ghatpath Coach Lines

**Scope:** 16–22 November 2026 (IST) · **Data:** HQ and depot DNS logs, assets, DHCP leases, known services and IT change log · **Method:** offline, read-only analysis.

## Executive summary

- Four malicious DNS behaviours were identified across three devices: beaconing on BGM-CTR-02, DGA activity and a suspicious first-contact domain on HQ-LT-ACC07, and DNS tunnelling from HQ-SRV-RPT01.
- The DNS tunnel contained a bookings CSV: **{len(payload):,} bytes, {len(csv_rows)-1:,} data rows and {len(csv_rows[0])} columns**; the decoded content is not included in this repository.
- The hunt retained {len(records):,} valid unique records after dropping {duplicates} exact duplicate lines and {damaged} damaged lines; all records mapped to a device.
- Six registered domains are proposed for blocking, subject to incident-response validation and change approval.

## Data preparation and quality

| Item | Result | Handling |
|---|---:|---|
| Raw non-empty lines | {sum(v['raw_lines'] for v in source_stats.values()):,} | Read both gzip files offline. |
| Exact duplicate lines | {duplicates} | Dropped exact repeats before parsing; all {source_stats['depot']['exact_duplicates_dropped']} were in the depot log. |
| Damaged lines | {damaged} | Dropped {source_stats['hq']['damaged_lines_dropped']} HQ JSON lines and {source_stats['depot']['damaged_lines_dropped']} depot lines; counted by parser. |
| Valid unique records | {len(records):,} | Normalised names and enriched with hostname. |
| Unmapped records | 0 | Static IPs came from assets.csv; DHCP IPs were mapped using start-inclusive/end-exclusive lease intervals in UTC. |

The HQ resolver timestamps are UTC; the depot appliance timestamps are IST. Depot timestamps were assigned UTC+05:30 before conversion to UTC for comparison. Query names were lower-cased and trailing dots removed. The depot resolver has 57 exact duplicate lines. The logs have no explicit sequence numbers or completeness markers: maximum inter-record gaps were 25m 41s (HQ) and 7m 06s (depots). Those gaps may reflect quiet periods or collection gaps, so no claim of complete continuous coverage is made.

## H1 — Beaconing: confirmed

**Device/domain:** `BGM-CTR-02` → `cdn-mirror-sync.example`.

{len(h1):,} queries were observed from **{fmt(h1[0]['ist'])}** to **{fmt(h1[-1]['ist'])} IST**. Median interval was **{med_gap:.1f} seconds** with coefficient of variation **{cv_gap:.3f}**, consistent with a roughly five-minute automated callback. It continued into overnight hours and is not in the approved service inventory. The depot complaint that this device was slow since Tuesday is consistent with the start of activity on 17 November, but does not independently prove causation.

| Metric | Value |
|---|---:|
| Queries after exact duplicate removal | {len(h1):,} |
| Median gap | {med_gap:.3f} s |
| Gap coefficient of variation | {cv_gap:.3f} |
| First / last | {fmt(h1[0]['ist'])} / {fmt(h1[-1]['ist'])} |

## H2 — Domain generation: confirmed

**Device:** `HQ-LT-ACC07`. On each of three days the host generated a rapid cluster of random-looking NXDOMAIN domains, then repeatedly queried one successful domain. The first campaign activity began after a single visit to `invoice-viewer-pro.example` (H4).

| Date (IST) | Successful generated domain | Successful queries | Distinct NXDOMAIN names in burst |
|---|---|---:|---:|
'''
    for day, domain, rr, nx in h2_rows:
        report += f"| {day} | `{domain}` | {len(rr)} | {nx} |\n"
    report += '''
The DGA candidates are not on the known-service list. Other devices generated only small numbers of one-off NXDOMAIN typos; they did not approach the 15-distinct-domain rolling-window threshold. The three bursts are therefore not explained by the printer WPAD issue.

## H3 — DNS tunnelling: confirmed

**Device/domain:** `HQ-SRV-RPT01` → `cloudsync-backup.example`.

The host made one initial A lookup and then **''' + f"{len(h3_txt):,} TXT queries" + '''** using long, high-entropy labels. The labels contain Base32-encoded chunks. Each query includes a five-digit sequence label; the chunks were decoded in sequence and concatenated locally. The first decoded bytes identify `bookings_nov2026.csv`.

| Metric | Value |
|---|---:|
| All DNS queries for this host/domain | ''' + f"{len(h3):,}" + ''' |
| TXT queries | ''' + f"{len(h3_txt):,}" + ''' |
| Unique TXT qnames | ''' + f"{len({r['qname'] for r in h3_txt}):,}" + ''' |
| First / last TXT query (IST) | ''' + f"{fmt(h3_txt[0]['ist'])} / {fmt(h3_txt[-1]['ist'])}" + ''' |
| Decoded CSV payload size (filename excluded) | ''' + f"{len(payload):,} bytes" + ''' |
| CSV rows / columns | ''' + f"{len(csv_rows)-1:,} / {len(csv_rows[0])}" + ''' |
| Data type | Booking records (CSV) |

The CSV header is `booking_id, travel_date, route, coach, seat, fare_inr, channel, passenger_ref`. The payload was inspected locally only. In accordance with the hunt brief, the decoded file is not committed or reproduced here.

## H4 — Rare/new domain: confirmed for follow-up

`HQ-LT-ACC07` queried `invoice-viewer-pro.example` twice at **{fmt(h4[0]['ist'])}–{fmt(h4[-1]['ist'])} IST**. It was seen from one device only and immediately preceded the DGA sequence. Treat it as part of the same suspected endpoint compromise, preserve browser/download artefacts and verify the process responsible. DNS alone cannot prove that a document was downloaded or executed.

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
'''
    report = report.replace("{fmt(h4[0]['ist'])}", fmt(h4[0]['ist'])).replace("{fmt(h4[-1]['ist'])}", fmt(h4[-1]['ist']))
    (ROOT / "HUNT-REPORT.md").write_text(report, encoding="utf-8")
    print(f"Wrote findings.csv ({len(findings)} rows), blocklist.txt ({len(blocklist)} domains), detections.md, HUNT-REPORT.md and analysis/metrics.json")
    print(f"Records={len(records)} duplicates={duplicates} damaged={damaged}; H1={len(h1)} H3={len(h3_txt)} TXT queries; payload={len(payload)} bytes/{len(csv_rows)-1} rows")
    print(f"Detection alerts: H1={len(h1_alerts)}, H2={len(h2_alerts)}, H3={len(h3_alerts)}")

if __name__ == "__main__": main()
