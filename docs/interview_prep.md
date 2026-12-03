# CyberSentinel V3 — Technical Interview Preparation Guide

## 1. Architecture & Design Trade-offs
- **Why Streamlit + SQLite instead of React + PostgreSQL?**
  - CyberSentinel is designed for local, single-analyst post-hoc log triage. Streamlit + SQLite keeps deployment zero-infrastructure (single `pip install`, local `127.0.0.1` binding) while maintaining clean separation of concerns: `log_parser.py`, `detection_engine.py`, `risk_scoring.py`, `ip_intel.py`, `database.py`, and `reports.py` have **zero Streamlit dependencies** and are independently unit-tested.
- **Why Upload-Only (No Demo Data)?**
  - In security tooling, pre-populated dashboards create false confidence and risk mixing synthetic telemetry with real investigations. Enforcing an explicit empty state ensures analysts only see verified, user-supplied data.

## 2. Log Parsing & Normalization
- **How are heterogeneous timestamps normalized?**
  - ISO-8601 and Apache/Nginx CLF timestamps carry explicit offsets and are converted to UTC. RFC 3164 syslog timestamps omit year and timezone, so `ParserConfig` applies an explicit `default_year` and `assumed_timezone` before converting to UTC.
- **How are malformed lines and duplicates handled?**
  - Never silently dropped: `ParseResult` tracks `total_lines`, `parsed_count`, `skipped_count`, `duplicate_count`, categorized `error_reasons`, and `sample_errors`.

## 3. Sliding-Window Correlation & Deduplication
- **How does `detection_engine.py` avoid duplicate alerts during a burst?**
  - Events are deduplicated via `dict.fromkeys` and sorted chronologically. Each rule uses a `collections.deque` sliding window: once the threshold is crossed, `episode_active` groups consecutive qualifying events into a single `Alert` episode until the window drops below threshold.
- **How does `CS-SSH-003` (Success After Failure) work?**
  - Maintains a per-IP `deque` of recent failures within the lookback window. When an `Accepted` event arrives and `len(recent_failures) >= threshold`, it emits a `CRITICAL` alert and clears `recent_failures` so subsequent logins aren't double-charged to the same failure burst.

## 4. Explainable Risk Scoring & MITRE ATT&CK
- **Why a rule-based 0–100 score instead of ML?**
  - SOC analysts need deterministic, auditable explanations for escalation decisions. Every point in `RiskScoreResult` maps to a named `RiskFactor` with observed counts and a clear disclaimer that the score is a prioritization heuristic, not a probability.

## 5. Security Controls Implemented
- **CSV Formula Injection:** `sanitize_csv_cell` prepends `'` to values starting with `=`, `+`, `-`, `@`, `\t`, or `\r`.
- **SQL Injection:** All queries in `database.py` use `?` parameterized placeholders and `PRAGMA foreign_keys = ON`.
- **XSS / HTML Injection:** All dynamic fields rendered via `st.markdown(..., unsafe_allow_html=True)` are escaped with `html.escape`.
- **DoS / Untrusted Files:** 5 MB upload cap, extension allowlist, `utf-8` decoding with `errors="replace"`, and no `eval`/`exec` in rule configuration.
- **Secret Hygiene:** AbuseIPDB keys are never stored in SQLite or exported reports, and external lookups only run when explicitly enabled and only on valid `Public` IPs.
