"""Regression tests for pre-release bug fixes:
- Context-aware redaction (numeric, short, overlapping usernames; IPv4/IPv6; timestamps)
- Raw log evidence sanitization and omission fallback
- Cross-format pseudonym consistency (PDF, CSV, JSON)
- PDF multiline wrapping with long user lists and alert metadata
- Timestamp normalization assumptions and future-timestamp warnings
- Unsupported vs. malformed record accounting and unique auth attempt counting
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json

from config import (
    EVENT_FAILED_PASSWORD,
    EVENT_INVALID_USER,
    ParserConfig,
)
from detection_engine import Alert, run_detection
from log_parser import (
    NormalizedEvent,
    ParseResult,
    count_unique_auth_attempts,
    parse_log_lines,
)
from reports import (
    Redactor,
    alerts_to_json,
    alerts_to_safe_csv,
    generate_pdf_report,
    sanitize_raw_evidence,
)

BASE_TIME = datetime(2024, 12, 2, 10, 0, 0, tzinfo=timezone.utc)


def test_context_aware_redaction_preserves_timestamps_words_and_counts() -> None:
    redactor = Redactor(enabled=True)
    ips = ["10.0.0.1", "10.0.0.10", "2001:db8::1", "2001:db8::10"]
    users = ["1", "10", "in", "or", "admin", "admin2"]

    rationale = (
        "Observed 10 failed SSH login attempts from 10.0.0.10 and 10.0.0.1 "
        "within 5 min targeting 6 distinct usernames (1, 10, in, or, admin, admin2) "
        "at 2026-12-03 10:15:01Z. Successful login for user 'in' from 2001:db8::10 "
        "and 2001:db8::1. Check authorization for root."
    )
    out = redactor.text(rationale, ips=ips, users=users)

    # Timestamps, counts, and English words must remain intact
    assert "2026-12-03 10:15:01Z" in out
    assert "Observed 10 failed" in out
    assert "within 5 min" in out
    assert "targeting 6 distinct" in out
    assert "authorization for root" in out

    # Raw IPs and contextual usernames must be redacted
    assert "10.0.0.1" not in out
    assert "10.0.0.10" not in out
    assert "2001:db8::1" not in out
    assert "2001:db8::10" not in out
    assert "'in'" not in out
    assert "(1, 10, in, or, admin, admin2)" not in out


def test_raw_evidence_sanitization_and_omission_policy() -> None:
    redactor = Redactor(enabled=True)

    ssh_ev = NormalizedEvent(
        timestamp=BASE_TIME,
        source_ip="198.51.100.44",
        username="10",
        event_type=EVENT_FAILED_PASSWORD,
        raw_message="Dec  2 10:00:00 host sshd[101]: Failed password for 10 from 198.51.100.44 port 22 ssh2",
        log_format="ssh_auth",
    )
    san_ssh = sanitize_raw_evidence(ssh_ev, redactor)
    assert "198.51.100.44" not in san_ssh
    assert "[REDACTED_IP_1]" in san_ssh
    assert "[REDACTED_USER_1]" in san_ssh
    assert "Dec  2 10:00:00" in san_ssh

    # Unstructured CSV/JSON raw evidence must be omitted under redaction
    csv_ev = NormalizedEvent(
        timestamp=BASE_TIME,
        source_ip="198.51.100.44",
        username="alice",
        event_type=EVENT_FAILED_PASSWORD,
        raw_message='{"ip": "198.51.100.44", "user": "alice", "extra": "alice"}',
        log_format="json",
    )
    san_csv = sanitize_raw_evidence(csv_ev, redactor)
    assert "omitted under redaction policy" in san_csv
    assert "198.51.100.44" not in san_csv
    assert "alice" not in san_csv


def test_consistent_pseudonyms_across_csv_json_and_pdf() -> None:
    ts = BASE_TIME
    alerts = [
        Alert(
            alert_id="ALERT-001",
            rule_id="CS-SSH-002",
            rule_name="Multi-User SSH Enumeration",
            severity="HIGH",
            source_ip="203.0.113.5",
            window_start=ts,
            window_end=ts,
            time_window="2024-12-02 10:00:00Z -> 2024-12-02 10:00:00Z",
            evidence_count=3,
            affected_users=("1", "in", "alice"),
            rationale="Observed failed logins from 203.0.113.5 targeting 3 distinct usernames (1, in, alice).",
            suggested_action="Review logs.",
            evidence_events=(),
        )
    ]
    pr = ParseResult(total_lines=3, parsed_count=3, detected_format="ssh_auth", file_sha256="b" * 64)

    shared = Redactor(enabled=True)
    shared.preregister(alerts=alerts)

    csv_out = alerts_to_safe_csv(alerts, redact=True, redactor=shared)
    json_out = alerts_to_json(alerts, redact=True, source_name="auth.log", file_sha256="b" * 64, parse_result=pr, redactor=shared)
    pdf_bytes = generate_pdf_report("auth.log", pr, alerts, redact_sensitive=True, redactor=shared)

    assert "[REDACTED_IP_1]" in csv_out
    assert "[REDACTED_USER_1], [REDACTED_USER_3], [REDACTED_USER_2]" in csv_out
    assert "[REDACTED_IP_1]" in json_out
    assert '"[REDACTED_USER_1]"' in json_out
    assert pdf_bytes.startswith(b"%PDF")


def test_pdf_wrapping_long_usernames_and_metadata() -> None:
    many_users = tuple(f"service_account_user_{i:02d}" for i in range(1, 30))
    events = [
        NormalizedEvent(
            timestamp=BASE_TIME + timedelta(seconds=i * 5),
            source_ip="2001:db8:dead:beef:1234:5678:9abc:def0",
            username=u,
            event_type=EVENT_INVALID_USER,
            raw_message=f"Dec  2 10:00:00 host sshd[10]: Invalid user {u} from 2001:db8:dead:beef:1234:5678:9abc:def0 port 50000",
            log_format="ssh_auth",
        )
        for i, u in enumerate(many_users)
    ]
    alerts = run_detection(events)
    pr = ParseResult(
        events=events,
        total_lines=len(events),
        parsed_count=len(events),
        detected_format="ssh_auth",
        file_sha256="c" * 64,
        yearless_timestamp_count=len(events),
        assumed_year=2024,
        assumed_utc_offset_minutes=0,
    )
    pdf_bytes = generate_pdf_report(
        "very_long_historical_openssh_authentication_dataset_export_2024.log",
        pr,
        alerts,
        redact_sensitive=True,
    )
    assert pdf_bytes.startswith(b"%PDF")
    assert len(pdf_bytes) > 1000


def test_future_timestamp_warning_and_unsupported_vs_malformed() -> None:
    lines = [
        "Dec 20 10:00:00 host sshd[1]: Failed password for root from 198.51.100.1 port 22 ssh2",
        "Dec 20 10:00:01 host sshd[2]: Connection closed by 198.51.100.1 port 22 [preauth]",
        "Dec 20 10:00:02 host CRON[3]: pam_unix(cron:session): session opened for user root",
        "totally malformed garbage line",
    ]
    ref_now = datetime(2026, 12, 3, 12, 0, 0, tzinfo=timezone.utc)
    res = parse_log_lines(lines, ParserConfig(default_year=2026), reference_now=ref_now)

    assert res.parsed_count == 1
    assert res.unsupported_count == 2
    assert res.malformed_count == 1
    assert res.skipped_count == 3
    assert res.yearless_timestamp_count == 1
    assert res.future_timestamp_count == 1
    assert any("later than the ingestion time" in w for w in res.warnings)


def test_unique_auth_attempts_collapses_paired_invalid_user_messages() -> None:
    lines = [
        "Dec  2 09:35:10 host sshd[1205]: Invalid user jenkins from 203.0.113.77 port 55005",
        "Dec  2 09:35:10 host sshd[1205]: Failed password for invalid user jenkins from 203.0.113.77 port 55005 ssh2",
        "Dec  2 09:36:00 host sshd[1206]: Failed password for root from 203.0.113.77 port 55006 ssh2",
    ]
    res = parse_log_lines(lines, ParserConfig(default_year=2026))
    assert res.parsed_count == 3
    assert count_unique_auth_attempts(res.events) == 2


def test_pdf_and_json_redaction_enabled_vs_disabled() -> None:
    events = [
        NormalizedEvent(
            timestamp=BASE_TIME + timedelta(seconds=i * 10),
            source_ip="198.51.100.77",
            username="bob",
            event_type=EVENT_FAILED_PASSWORD,
            raw_message="Dec  2 10:00:00 host sshd[10]: Failed password for bob from 198.51.100.77 port 22 ssh2",
            log_format="ssh_auth",
        )
        for i in range(5)
    ]
    alerts = run_detection(events)
    pr = ParseResult(
        events=events,
        total_lines=5,
        parsed_count=5,
        detected_format="ssh_auth",
        file_sha256="d" * 64,
    )

    # Enabled via Redactor even if redact_sensitive param is omitted
    r_on = Redactor(enabled=True)
    r_on.preregister(alerts=alerts)
    pdf_on = generate_pdf_report("auth.log", pr, alerts, redactor=r_on)
    json_on = json.loads(
        alerts_to_json(alerts, source_name="auth.log", file_sha256="d" * 64, parse_result=pr, redactor=r_on)
    )
    csv_on = alerts_to_safe_csv(alerts, redactor=r_on)

    assert json_on["redacted"] is True
    assert "198.51.100.77" not in json.dumps(json_on)
    assert "bob" not in json.dumps(json_on)
    assert "198.51.100.77" not in csv_on
    assert "bob" not in csv_on
    assert pdf_on.startswith(b"%PDF")

    # Disabled: original IPs, usernames, timestamps, counts, and technical terms intact
    r_off = Redactor(enabled=False)
    pdf_off = generate_pdf_report("auth.log", pr, alerts, redact_sensitive=False, redactor=r_off)
    json_off = json.loads(
        alerts_to_json(alerts, redact=False, source_name="auth.log", file_sha256="d" * 64, parse_result=pr, redactor=r_off)
    )
    csv_off = alerts_to_safe_csv(alerts, redact=False, redactor=r_off)

    assert json_off["redacted"] is False
    assert "198.51.100.77" in json.dumps(json_off)
    assert "bob" in json.dumps(json_off)
    assert "198.51.100.77" in csv_off
    assert "bob" in csv_off
    assert "2024-12-02" in json.dumps(json_off)
    assert pdf_off != pdf_on


def test_reports_ui_redaction_default_and_toggle() -> None:
    from streamlit.testing.v1 import AppTest

    def _run_reports() -> None:
        from datetime import datetime, timedelta, timezone
        from config import EVENT_FAILED_PASSWORD
        from detection_engine import run_detection
        from log_parser import NormalizedEvent, ParseResult
        from ui.reports import render_reports_page

        base = datetime(2024, 12, 2, 10, 0, 0, tzinfo=timezone.utc)
        evs = [
            NormalizedEvent(
                timestamp=base + timedelta(seconds=i * 10),
                source_ip="198.51.100.77",
                username="bob",
                event_type=EVENT_FAILED_PASSWORD,
                raw_message="Dec  2 10:00:00 host sshd[10]: Failed password for bob from 198.51.100.77 port 22 ssh2",
                log_format="ssh_auth",
            )
            for i in range(5)
        ]
        als = run_detection(evs)
        pr = ParseResult(events=evs, total_lines=5, parsed_count=5, detected_format="ssh_auth", file_sha256="e" * 64)
        render_reports_page(pr, als, [], "auth.log")

    at = AppTest.from_function(_run_reports)
    at.run()

    assert len(at.checkbox) == 1
    assert at.checkbox[0].value is True  # Enabled by default
    assert any("Enabled" in cap.value for cap in at.caption)

    # Toggle redaction off and re-run
    at.checkbox[0].set_value(False).run()
    assert at.checkbox[0].value is False
    assert any("Disabled" in cap.value for cap in at.caption)
