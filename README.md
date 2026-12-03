# CyberSentinel V3

**Security Log Analysis & Threat Investigation Platform**

[![Python](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Streamlit](https://img.shields.io/badge/Streamlit-1.68.0-FF4B4B?logo=streamlit&logoColor=white)](https://streamlit.io/)
[![SQLite](https://img.shields.io/badge/SQLite-Local_Persistence-003B57?logo=sqlite&logoColor=white)](https://www.sqlite.org/)
[![Pytest](https://img.shields.io/badge/Pytest-37_Passing-0A9EDC?logo=pytest&logoColor=white)](https://docs.pytest.org/)

CyberSentinel V3 is a local, upload-only Security Operations Center (SOC) log analysis, threat correlation, and incident investigation platform built with Python, Streamlit, and SQLite. It operates exclusively on user-provided security logs, correlates suspicious authentication and web access patterns using deterministic sliding time windows, maps findings to MITRE ATT&CK, computes explainable 0–100 heuristic risk scores, and exports redacted or full PDF, CSV, and JSON investigation reports.

> **Epistemic Scope:** CyberSentinel V3 is a defensive log-analysis platform. Generated alerts and heuristic risk scores indicate suspicious patterns in observed logs; they are not statistical probabilities or confirmed proof of compromise.

---

## Key Features

- **Upload-Only, Real-Data Workflow:** Displays an explicit empty state before ingestion. No sample datasets, fake metrics, or synthetic alerts are loaded in production.
- **Multi-Format Log Ingestion:** Automatic format detection with manual override, 5 MB size cap, extension allowlist, SHA-256 file fingerprinting, UTC timestamp normalization with explicit source-year/timezone assumptions and future-timestamp warnings, within-run deduplication, and separate accounting for unsupported vs. malformed records.
- **Sliding-Window Threat Correlation:** Eight deterministic rules covering SSH/Linux authentication and web access logs, with configurable thresholds, correlation windows, rule enable/disable controls, and episode deduplication.
- **MITRE ATT&CK Integration:** Maps each detection rule to an Enterprise ATT&CK technique ID, tactic, detection rationale, mapping limitations, and official reference URL.
- **Explainable Risk Scoring (0–100):** Weighted, factor-by-factor heuristic score per IP address with configurable weights and explicit non-probability disclaimers.
- **IP Threat Intelligence:** IPv4/IPv6 validation and classification (`Public`, `Private`, `Loopback`, `Documentation`, `Link-Local`, `Multicast`, `Reserved`), observed activity aggregation, and optional on-demand AbuseIPDB lookups for public IPs only (disabled by default).
- **Dataset-Isolated Incident Management:** SQLite-backed incident lifecycle (`Open`, `Investigating`, `Resolved`, `False Positive`) with severity assignment, investigation notes, remediation tracking, timestamps, and explicit delete confirmation.
- **Professional Reporting:** Downloadable PDF reports (`fpdf2`), formula-injection-safe CSV exports, and structured JSON exports, with optional deterministic redaction of IP addresses and usernames.

---

## Supported Log Formats

| Format Key | Log Source | Supported Timestamp Formats |
| :--- | :--- | :--- |
| `ssh_auth` | Linux / OpenSSH authentication logs (`sshd`) | RFC 3164 (`Dec  2 10:15:01`), ISO-8601 |
| `syslog` | Syslog authentication records (`pam_unix`, `sudo`, `su`, `login`) | RFC 3164, ISO-8601 |
| `apache_access` | Apache HTTP Server Common / Combined access logs | CLF (`02/Dec/2026:10:15:01 +0000`) |
| `nginx_access` | Nginx access logs | CLF (`02/Dec/2026:10:15:01 +0000`) |
| `csv` | Structured CSV security logs (`timestamp`, `source_ip`, `username`, `event_type`, ...) | ISO-8601, CLF, RFC 3164 |
| `json` | Structured JSON array or NDJSON/JSONL security records | ISO-8601, CLF, RFC 3164 |

---

## Detection Rules & MITRE ATT&CK Mappings

| Rule ID | Rule Name | Default Threshold & Window | Severity | MITRE ATT&CK | Tactic |
| :--- | :--- | :--- | :---: | :--- | :--- |
| `CS-SSH-001` | SSH Brute-Force Failure Burst | `>= 5` failures / `5 min` | `HIGH` | `T1110.001` (Password Guessing) | Credential Access |
| `CS-SSH-002` | Multi-User SSH Enumeration / Password Spray | `>= 3` distinct users / `10 min` | `MEDIUM` | `T1110.003` (Password Spraying) | Credential Access |
| `CS-SSH-003` | Successful SSH Login After Failure Burst | `>= 3` failures + success / `10 min` | `CRITICAL` | `T1078` (Valid Accounts) | Initial Access / Persistence |
| `CS-SSH-004` | Invalid Username Probing Burst | `>= 3` invalid users / `10 min` | `MEDIUM` | `T1087.001` (Local Account) | Discovery |
| `CS-WEB-001` | Suspicious Web Request Path Pattern | `>= 2` matches / `5 min` | `HIGH` | `T1190` (Exploit Public-Facing App) | Initial Access |
| `CS-WEB-002` | Unusual HTTP Error Burst (4xx/5xx) | `>= 10` errors / `5 min` | `MEDIUM` | `T1595.002` (Vulnerability Scanning) | Reconnaissance |
| `CS-WEB-003` | Repeated Unauthorized Web Access (401/403) | `>= 5` 401/403s / `5 min` | `HIGH` | `T1110` (Brute Force) | Credential Access |
| `CS-WEB-004` | Excessive HTTP Request Rate | `>= 50` requests / `1 min` | `MEDIUM` | `T1595` (Active Scanning) | Reconnaissance |

> **Mapping Limitation:** A rule match indicates behavioral similarity in observed log records, not that a complete attack lifecycle was observed or that exploitation succeeded.

---

## Architecture

```mermaid
flowchart LR
    U[User-Provided Log File<br/>SSH / Syslog / Apache / Nginx / CSV / JSON] --> P[log_parser.py<br/>Validation, SHA-256, UTC Norm, Dedup]
    P --> E[NormalizedEvent Stream]
    E --> D[detection_engine.py<br/>8 Sliding-Window Rules]
    M[mitre_attack.py<br/>ATT&CK Technique Mappings] --> D
    D --> A[Explainable Alerts]
    E --> R[risk_scoring.py<br/>0-100 Factor Breakdown]
    A --> R
    A --> DB[(database.py<br/>SQLite: Datasets, Incidents, Intel Cache)]
    I[ip_intel.py<br/>IPv4/IPv6 + Optional AbuseIPDB] --> R
    I --> DB
    A --> UI[app.py + ui/*<br/>9-Page Dark SOC Workspace]
    DB --> UI
    UI --> REP[reports.py<br/>PDF / Safe CSV / JSON + Redaction]
```

---

## Technology Stack

| Layer | Technology | Purpose |
| :--- | :--- | :--- |
| **Language** | Python 3.12 | Core backend logic, parsing, correlation, and scoring |
| **Web UI & Charts** | Streamlit `1.68.0`, Altair | Multi-page dark SOC workspace and interactive visualizations |
| **Data Processing** | Pandas `3.1.2` | Event/alert tabular formatting and CSV serialization |
| **Persistence** | SQLite (`sqlite3`) | Local storage for dataset metadata, incidents, and IP intel cache |
| **Reporting** | `fpdf2` `2.9.0` | Multi-section PDF report generation with page numbering |
| **External Intel (Optional)** | `requests` `2.34.2` | Opt-in AbuseIPDB v2 API queries for public IP addresses |
| **Testing** | Pytest `9.2.0` | Automated unit and integration test suite |

---

## Installation

### Windows (PowerShell)

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -m pytest -v
python -m streamlit run app.py
```

### Linux / macOS

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m pytest -v
python -m streamlit run app.py
```

Open `http://127.0.0.1:8501` in your browser.

---

## Usage Guide

1. **Ingest Logs:** Open **Log Ingestion** or use the sidebar uploader to upload an authorized `.log`, `.txt`, `.csv`, `.json`, `.ndjson`, or `.jsonl` file (up to 5 MB). Select `Auto-Detect Format` or specify the format manually, and set the source year and UTC offset for yearless RFC 3164 syslog timestamps.
2. **Review Overview:** Check **Security Overview** for calculated metrics (parsed events, failed auth attempts, correlated alerts, unique flagged IPs, open incidents) and interactive UTC timeline, event type, severity, top IP, and rule activity charts.
3. **Triage Alerts:** Open **Threat Detection** to filter alerts, inspect raw log evidence and MITRE ATT&CK context, and escalate findings into tracked incidents.
4. **Investigate Events & IPs:** Use **Event Explorer** to filter normalized records and **IP Intelligence** to validate/classify IPv4/IPv6 addresses, inspect factor-level 0–100 risk scores, and optionally query AbuseIPDB for public IPs (when enabled in **Settings**).
5. **Manage Incidents & Rules:** Track investigation status (`Open`, `Investigating`, `Resolved`, `False Positive`), notes, and remediation in **Incident Management**, and tune rule thresholds or enable/disable rules in **Detection Rules**.
6. **Export Reports:** Generate downloadable PDF, CSV, or JSON reports from **Reports**, with optional redaction of IP addresses and usernames.

---

## Real-World OpenSSH Dataset Evaluation

To evaluate parsing reliability and correlation behavior outside synthetic unit fixtures, CyberSentinel was tested against a 2,000-line public OpenSSH authentication log sample from the [Loghub OpenSSH dataset](https://github.com/logpai/loghub/tree/master/OpenSSH). The following **observed results** were recorded:

- **Parsing Coverage:** `630` normalized events out of `2,000` lines (`31.5%` parsing coverage).
- **Unsupported Records:** `1,370` lines (valid `sshd` lifecycle messages such as disconnects, preauth closes, and PAM session notices outside the authentication-event schema).
- **Estimated Unique Attempts:** `526` (collapsing paired OpenSSH `Invalid user <user>` and `Failed password for invalid user <user>` messages belonging to the same attempt within 5 seconds).
- **Correlated Alerts:** `31`
- **Unique Flagged IP Addresses:** `11`

### Timestamp Assumptions & Detection Limitations
- **Timestamp Assumptions:** Classic RFC 3164 syslog records omit the year and timezone. CyberSentinel requires an explicit analyst-configured Source Year and UTC offset, warns if normalized timestamps fall later than the ingestion date, and does not guess historical dataset years.
- **Detection Limitations:** Rule-based sliding-window alerts indicate suspicious patterns in observed logs—not confirmed cyberattacks or verified compromises. Dual-line OpenSSH logging means raw event counts (`630`) exceed unique authentication attempts (`526`), and static thresholds cannot eliminate all false positives (e.g., shared NAT gateways or authorized scanners). Raw third-party logs and unredacted reports are excluded from this repository.

---

## Dashboard Screenshots

### 1. Security Overview
![Security Overview](docs/screenshots/01-security-overview.png)
*Calculated KPI metrics, UTC activity timeline, event type distribution, threat severity breakdown, top flagged IPs, and detection rule activity.*

### 2. Threat Detection & Alert Triage
![Threat Detection](docs/screenshots/02-threat-detection.png)
*Correlated alert queue, selected-alert rationale, MITRE ATT&CK technique context, supporting log evidence, and one-click incident escalation.*

### 3. Log Ingestion & Normalization
![Log Ingestion](docs/screenshots/03-log-ingestion.png)
*Ingestion diagnostics showing line coverage, parsed events, unsupported vs. malformed counts, SHA-256 fingerprint, and timestamp normalization assumptions.*

### 4. IP Intelligence & Risk Investigation
![IP Intelligence](docs/screenshots/04-ip-intelligence.png)
*IPv4/IPv6 classification, observed activity summary, explainable 0–100 risk score factor breakdown, and optional on-demand AbuseIPDB lookup.*

### 5. Incident Management
![Incident Management](docs/screenshots/05-incident-management.png)
*Dataset-isolated SQLite incident tracking with status workflow (`Open`, `Investigating`, `Resolved`, `False Positive`), analyst notes, and remediation tracking.*

---

## Automated Testing

Run the full automated test suite using synthetic fixtures under `tests/fixtures/`:

```bash
python -m pytest -v
```

**Verified Test Results:** `37 passed` (0 failures, 0 skipped) across:
- [tests/test_log_parser.py](tests/test_log_parser.py) — SSH/ISO-8601 parsing, IPv6 canonicalization, malformed lines, deduplication, and upload size limits.
- [tests/test_detection_engine.py](tests/test_detection_engine.py) — Sliding-window boundaries, unsorted/duplicate events, multi-user spraying, success-after-failure correlation, and benign vs. synthetic fixtures.
- [tests/test_exports.py](tests/test_exports.py) — CSV spreadsheet formula-injection neutralization and JSON export fidelity.
- [tests/test_v3_features.py](tests/test_v3_features.py) — Apache/Nginx, Syslog PAM/`sudo`, CSV/JSON parsing, extension validation, timezone offsets, web rules, rule enable/disable and parameter validation, IPv4/IPv6 classification, risk scoring, MITRE ATT&CK mappings, SQLite dataset isolation and incident lifecycle, PDF/redacted exports, and AbuseIPDB error/timeout/rate-limit/cache handling.
- [tests/test_pre_release_fixes.py](tests/test_pre_release_fixes.py) — Context-aware redaction (numeric, short, and overlapping usernames; IPv4/IPv6; timestamps), raw evidence sanitization/omission, cross-format pseudonym consistency, PDF multiline wrapping, future-timestamp warnings, unsupported vs. malformed accounting, and unique auth attempt counting.

---

## Project Directory Structure

```text
CyberSentinel/
├── .streamlit/
│   └── config.toml                 # Dark theme, 127.0.0.1 binding, minimal toolbar
├── docs/
│   ├── analyst_runbook.md          # SOC analyst triage and escalation guide
│   ├── interview_prep.md           # Technical architecture & design Q&A
│   ├── review_notes.md             # Revision verification notes
│   ├── reports/                    # Directory for exported investigation reports
│   └── screenshots/                # Directory for dashboard UI screenshots
├── tests/
│   ├── fixtures/
│   │   ├── benign_ssh_auth.log
│   │   └── synthetic_ssh_auth.log
│   ├── test_detection_engine.py
│   ├── test_exports.py
│   ├── test_log_parser.py
│   └── test_v3_features.py
├── ui/
│   ├── __init__.py
│   ├── detection.py                # Threat Detection & Alert Triage page
│   ├── events.py                   # Event Explorer page
│   ├── incidents.py                # Incident Management page
│   ├── ingestion.py                # Log Ingestion & Diagnostics page
│   ├── ip_intel.py                 # IP Intelligence & Risk Breakdown page
│   ├── overview.py                 # Security Overview dashboard
│   ├── reports.py                  # PDF / CSV / JSON Reports page
│   ├── rules.py                    # Detection Rules configuration page
│   ├── settings.py                 # Risk Weights & AbuseIPDB Settings page
│   └── styles.py                   # Dark-navy / muted-teal styling & empty states
├── .env.example                    # Optional AbuseIPDB environment variable template
├── .gitignore
├── app.py                          # Streamlit application entry point
├── config.py                       # Thresholds, weights, rule catalog & constants
├── database.py                     # Parameterized SQLite persistence layer
├── detection_engine.py             # Sliding-window correlation engine
├── ip_intel.py                     # IP validation, profiling & AbuseIPDB client
├── log_parser.py                   # Multi-format log parser & normalizer
├── mitre_attack.py                 # MITRE ATT&CK technique mappings
├── README.md
├── reports.py                      # PDF, safe CSV, JSON & redaction engine
├── requirements.txt
└── risk_scoring.py                 # Explainable 0-100 risk scoring module
```

---

## Security & Privacy Considerations

- **Untrusted Input Handling:** Uploaded files are validated against an extension allowlist, capped at 5 MB, decoded with `utf-8` (`errors="replace"`), and never executed.
- **Injection Prevention:** SQLite queries use parameterized `?` placeholders exclusively; HTML output is escaped via `html.escape`; CSV exports neutralize formula prefixes (`=`, `+`, `-`, `@`, `\t`, `\r`).
- **Secret Protection:** Optional AbuseIPDB keys are read from `ABUSEIPDB_API_KEY` environment variables, `st.secrets`, or password-masked session memory—never persisted to SQLite, logs, or exported reports.
- **Local-First Execution:** Server binds to `127.0.0.1` by default, and no external network requests occur unless the user explicitly enables AbuseIPDB lookups for a public IP.

---

## Known Limitations & Future Improvements

### Known Limitations
- **Yearless Syslog Timestamps:** RFC 3164 timestamps omit year and timezone and rely on explicit analyst-configured assumptions; CyberSentinel warns when normalized timestamps fall later than the ingestion date.
- **OpenSSH Dual-Line Auth Logging:** OpenSSH emits separate `Invalid user` and `Failed password for invalid user` lines for a single attempt; rule thresholds operate on normalized events while dashboards/reports also surface estimated unique attempts.
- **Batch Analysis Scope:** Processes one uploaded file per active workspace rather than real-time log streaming or cross-host correlation.
- **Static Thresholds:** Heuristic rules cannot eliminate all false positives (such as shared corporate NAT gateways or authorized vulnerability scanners).
- **Approximate External Metadata:** Optional AbuseIPDB country and ISP attributes are approximate and do not identify physical location or individuals.

### Future Improvements
- Multi-file correlation across correlated host and web-tier uploads within a shared investigation workspace.
- Optional STIX 2.1 bundle export for sharing sanitized indicators of compromise.
- Custom YAML/JSON declarative rule import (schema-validated, non-executable) for site-specific log patterns.
