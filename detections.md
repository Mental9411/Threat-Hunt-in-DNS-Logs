# Detection rules and measured results

All counts below were calculated against the deduplicated, parsed week by `analysis/run_hunt.py`. A production deployment should use a rolling window and retain the source event IDs for triage.

## H1 — periodic beacon to an unapproved registered domain

**Logic:** Group by `(hostname, registered_domain)` after resolving DHCP leases at event time. Exclude `known_services.csv`. Alert when at least 100 queries span at least 24 hours, median inter-query gap is 240–360 seconds, and gap coefficient of variation is below 0.20.

**Pseudo-code:** `if not allowlisted and count >= 100 and span >= 24h and 240 <= median_gap <= 360 and gap_cv < 0.20: alert(host, domain)`

**This week's result:** **1 alert(s)** — BGM-CTR-02 / cdn-mirror-sync.example. False alarms after the known-service allow-list: **0**.

## H2 — DGA-style NXDOMAIN burst

**Logic:** For each hostname, use a rolling 10-minute window. Count distinct registered domains returning NXDOMAIN. Alert at 15 or more distinct NXDOMAIN domains. Exclude internal names and known-service domains; review any exception manually. Suppress repeats into one alert per hostname per calendar day. The successful domain from the same burst is captured as the associated resolution.

**Pseudo-code:** `if max_distinct_nxdomain_domains(host, rolling_10m, day) >= 15: alert_once(host, day)`

**This week's result:** **3 alert(s)** — HQ-LT-ACC07, HQ-LT-ACC07, HQ-LT-ACC07. False alarms: **0**. The alerts map to HQ-LT-ACC07 on 19, 20 and 21 November.

## H3 — high-volume long-label TXT channel

**Logic:** Group TXT queries by hostname and registered domain. Alert when at least 100 TXT queries and 100 unique qnames are seen, and at least one label before the registered domain is longer than 40 characters. Exclude the documented AVShield 32-hex-character reputation lookups.

**Pseudo-code:** `if TXT_count >= 100 and unique_qnames >= 100 and max_label_length > 40 and domain != avshield.example: alert(host, domain)`

**This week's result:** **1 alert(s)** — HQ-SRV-RPT01 / cloudsync-backup.example. False alarms after the AVShield allow-list: **0**.

## Tuning and operational notes

- The thresholds are fitted to this synthetic exercise, not universal production defaults. Baseline per device role and tune against several weeks of clean data.
- Use the hostname resolved from the lease interval at query time; never group only by client IP.
- Keep an allow-list for documented services but alert on behaviour that departs from the documented pattern.
- Alert counts are event-pattern groups, not raw query counts. Validate all detections with endpoint telemetry and change records before containment.
