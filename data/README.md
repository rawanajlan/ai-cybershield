# Data card — AI CyberShield datasets

Two public, citable security datasets are used: one of **network connections** (to train and test the ML models) and one of **real system logs** (for SIEM log monitoring and correlation).

## 1. NSL-KDD — network intrusion detection

| | |
|---|---|
| Publisher | Canadian Institute for Cybersecurity (CIC), University of New Brunswick — official page: https://www.unb.ca/cic/datasets/nsl.html |
| Paper | M. Tavallaee, E. Bagheri, W. Lu, A. A. Ghorbani, "A Detailed Analysis of the KDD CUP 99 Data Set", IEEE CISDA 2009 |
| Files | `raw/nsl-kdd/KDDTrain+.txt` (125,973 rows), `raw/nsl-kdd/KDDTest+.txt` (22,544 rows) |
| Format | 41 connection features + attack name + difficulty level, no header |
| Integrity | Downloaded from the GitHub mirror `defcom17/NSL_KDD`; row counts match the official release exactly (checked in `ml/prepare_dataset.py` and `ml/download_data.py`) |

**Labels added by `ml/prepare_dataset.py`** (`processed/network_events_*.csv.gz`):

| attack names | `category` | `verdict` (dashboard) | `severity` |
|---|---|---|---|
| normal | normal | benign | info |
| ipsweep, nmap, portsweep, satan, mscan, saint | Probe | suspicious | medium |
| neptune, smurf, back, teardrop, pod, land, apache2, mailbomb, processtable, udpstorm, worm | DoS | malicious | high |
| guess_passwd, ftp_write, imap, phf, multihop, warezmaster, warezclient, spy, snmpgetattack, snmpguess, named, sendmail, xlock, xsnoop, httptunnel | R2L | malicious | high (critical when the model is ≥ 90 % sure) |
| buffer_overflow, loadmodule, perl, rootkit, ps, sqlattack, xterm | U2R | malicious | critical |

Class balance — train: normal 67,343 · DoS 45,927 · Probe 11,656 · R2L 995 · U2R 52. Test: normal 9,711 · DoS 7,460 · R2L 2,885 · Probe 2,421 · U2R 67.
KDDTest+ contains **17 attack types that never appear in training** (apache2, httptunnel, mailbomb, mscan, named, processtable, ps, saint, sendmail, snmpgetattack, snmpguess, sqlattack, udpstorm, worm, xlock, xsnoop, xterm) — this is why test accuracy is much lower than hold-out accuracy.

**Synthetic display fields.** NSL-KDD has no IP addresses or host names. For the live dashboard, `ml/export_web.py` assigns each streamed event a source IP from the documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, RFC 5737) or an internal 10.10.x.x address, and a destination host chosen from the service (http → web-01, smtp → mail-01, …). These fields are for display and response simulation only and are never used by the models.

## 2. Loghub — real system logs

| | |
|---|---|
| Publisher | LogPAI — https://github.com/logpai/loghub |
| Paper | Jieming Zhu, Shilin He, Pinjia He, Jinyang Liu, Michael R. Lyu, "Loghub: A Large Collection of System Log Datasets for AI-driven Log Analytics", IEEE ISSRE 2023 |
| Licence | Free for research or academic work; any use or distribution must refer to https://github.com/logpai/loghub |
| Files | `raw/loghub/OpenSSH_2k.log` (OpenSSH server in the authors' lab, internet-facing — full of real brute-force traffic), `Linux_2k.log` (Linux syslog), `Apache_2k.log` (Apache error log), 2,000 lines each |

**`processed/log_events_labeled.csv.gz`** — 6,000 lines parsed into structured SIEM events:

`source, line_no, time_text, host, process, pid, level, event_type, src, user, count, line_label, label, alert_rule, message`

* `event_type` — failed_login, invalid_user, auth_failure, reverse_dns_mismatch, scan_probe, login_success, session_open, service_connect, web_forbidden, …
* `line_label` — label of the line on its own (e.g. one failed login = suspicious)
* `label` — final label after correlation: lines from a source that triggered a malicious rule (e.g. ≥ 10 failed logins in 60 s) inside the rule's time window become **malicious**
* `alert_rule` — the correlation rule that escalated the line

| source | benign | suspicious | malicious |
|---|---|---|---|
| openssh | 43 | 257 | 1,700 |
| linux | 478 | 1,092 | 430 |
| apache | 1,968 | 32 | 0 |

**`processed/log_alerts.csv`** — the 95 correlated alerts (brute force, password spraying, SSH probes, reverse-DNS mismatches, connection bursts) with source, count, accounts and MITRE ATT&CK technique.

> Important: log labels are produced by the documented rule engine in `core/log_engine.py`, not by human annotators. Treat them as weak labels — good for demos, dashboards and bootstrapping a model, but not as ground truth.

**Year.** Syslog lines carry no year; the parser assumes a nominal year only to order events in time.
