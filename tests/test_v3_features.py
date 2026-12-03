"""Comprehensive V3 tests for multi-format parsing, web rules, risk scoring,
MITRE ATT&CK, IP intelligence, SQLite incident lifecycle, PDF/redacted reports,
empty-state behavior, and external API failure handling.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
import requests

from config import (
    EVENT_HTTP_CLIENT_ERROR,
    EVENT_HTTP_REQUEST,
    EVENT_HTTP_UNAUTHORIZED,
    EVENT_PAM_AUTH_FAILURE,
    EVENT_SUDO_FAILED,
    DetectionConfig,
    ParserConfig,
    RiskWeightsConfig,
    validate_rule_parameters,
)
from database import CyberSentinelDB
from detection_engine import run_detection
from ip_intel import build_ip_profile, lookup_abuseipdb, validate_and_classify_ip
from log_parser import (
    NormalizedEvent,
    ParseResult,
    UploadValidationError,
    parse_log_bytes,
    parse_log_lines,
)
from mitre_attack import get_mitre_mapping
from reports import alerts_to_json, alerts_to_safe_csv, generate_pdf_report
from risk_scoring import calculate_ip_risk_score

BASE_TIME = datetime(2026, 12, 2, 12, 0, 0, tzinfo=timezone.utc)


def test_parse_apache_and_nginx_access_logs() -> None:
    lines = [
        '198.51.100.20 - - [02/Dec/2026:12:00:01 +0000] "GET /index.html HTTP/1.1" 200 1024 "-" "Mozilla/5.0"',
        '198.51.100.20 - admin [02/Dec/2026:12:00:05 +0000] "POST /login HTTP/1.1" 401 312 "-" "curl/8.0"',
        '198.51.100.20 - - [02/Dec/2026:12:00:10 +0000] "GET /../../etc/passwd HTTP/1.1" 404 198 "-" "python-requests"',
    ]
    res = parse_log_lines(lines, ParserConfig(log_format="apache_access"), filename="access.log")
    assert res.detected_format == "apache_access"
    assert res.parsed_count == 3
    assert res.events[0].event_type == EVENT_HTTP_REQUEST
    assert res.events[1].event_type == EVENT_HTTP_UNAUTHORIZED
    assert res.events[1].username == "admin"
    assert res.events[2].event_type == EVENT_HTTP_CLIENT_ERROR
    assert res.events[2].http_path == "/../../etc/passwd"


def test_parse_syslog_pam_and_sudo() -> None:
    lines = [
        "Dec  2 12:05:00 host-01 sudo[200]: pam_unix(sudo:auth): authentication failure; logname=bob uid=1000 tty=/dev/pts/0 ruser=bob rhost=192.0.2.50  user=bob",
        "Dec  2 12:05:15 host-01 sudo:   bob : 3 incorrect password attempts ; TTY=pts/0 ; PWD=/home/bob ; USER=root ; COMMAND=/bin/bash",
    ]
    res = parse_log_lines(lines, ParserConfig(log_format="syslog"))
    assert res.parsed_count == 2
    assert res.events[0].event_type == EVENT_PAM_AUTH_FAILURE
    assert res.events[0].source_ip == "192.0.2.50"
    assert res.events[1].event_type == EVENT_SUDO_FAILED
    assert res.events[1].username == "bob"


def test_parse_structured_csv_and_json_logs() -> None:
    csv_payload = (
        "timestamp,source_ip,username,event_type,raw_message\n"
        "2026-12-02T12:00:00Z,203.0.113.10,alice,failed_password,csv failed login\n"
        "2026-12-02T12:00:10Z,bad-ip,alice,failed_password,bad ip row\n"
    ).encode("utf-8")
    csv_res = parse_log_bytes(csv_payload, filename="events.csv")
    assert csv_res.detected_format == "csv"
    assert csv_res.parsed_count == 1
    assert csv_res.skipped_count == 1
    assert len(csv_res.file_sha256) == 64

    json_payload = json.dumps(
        [
            {
                "timestamp": "2026-12-02T12:01:00Z",
                "source_ip": "2001:db8::42",
                "username": "deploy",
                "event_type": "invalid_user",
            }
        ]
    ).encode("utf-8")
    json_res = parse_log_bytes(json_payload, filename="events.json")
    assert json_res.detected_format == "json"
    assert json_res.parsed_count == 1
    assert json_res.events[0].source_ip == "2001:db8::42"


def test_upload_extension_validation_and_timezone_offset() -> None:
    with pytest.raises(UploadValidationError):
        parse_log_bytes(b"hello", filename="malware.exe")

    # Source offset +120 min (UTC+2): 14:00 local -> 12:00 UTC
    cfg = ParserConfig(default_year=2026, assumed_timezone=timezone(timedelta(hours=2)))
    res = parse_log_lines(
        ["Dec  2 14:00:00 host-01 sshd[10]: Failed password for root from 198.51.100.1 port 22 ssh2"],
        config=cfg,
    )
    assert res.parsed_count == 1
    assert res.events[0].timestamp.hour == 12


def test_web_detection_rules_and_disable_control() -> None:
    events = [
        NormalizedEvent(
            timestamp=BASE_TIME + timedelta(seconds=i * 5),
            source_ip="198.51.100.88",
            username="-",
            event_type=EVENT_HTTP_UNAUTHORIZED,
            raw_message=f"GET /.env {i}",
            log_format="nginx_access",
            http_method="GET",
            http_path="/.env" if i < 2 else f"/admin/{i}",
            http_status=401,
        )
        for i in range(6)
    ]
    cfg = DetectionConfig(
        web_suspicious_path_threshold=2,
        web_unauthorized_threshold=5,
        web_error_burst_threshold=5,
        web_rate_threshold=6,
    )
    alerts = run_detection(events, cfg)
    rule_ids = {a.rule_id for a in alerts}
    assert {"CS-WEB-001", "CS-WEB-002", "CS-WEB-003", "CS-WEB-004"}.issubset(rule_ids)

    # Disabling CS-WEB-001 suppresses it
    cfg_disabled = DetectionConfig(
        web_suspicious_path_threshold=2,
        disabled_rules=frozenset({"CS-WEB-001"}),
    )
    alerts_disabled = run_detection(events, cfg_disabled)
    assert "CS-WEB-001" not in {a.rule_id for a in alerts_disabled}


def test_rule_parameter_validation_and_mitre_mapping() -> None:
    ok, _ = validate_rule_parameters("CS-SSH-001", 5, 5)
    assert ok is True
    bad, msg = validate_rule_parameters("CS-SSH-001", 9999, 5)
    assert bad is False
    assert "Threshold" in msg

    m = get_mitre_mapping("CS-SSH-003")
    assert m is not None
    assert m.technique_id == "T1078"
    assert "attack.mitre.org" in m.reference_url


def test_ip_validation_classification_and_risk_scoring() -> None:
    assert validate_and_classify_ip("10.0.0.5").category == "Private"
    assert validate_and_classify_ip("127.0.0.1").category == "Loopback"
    assert validate_and_classify_ip("198.51.100.44").category == "Documentation"
    assert validate_and_classify_ip("2001:db8::1").category == "Documentation"
    assert validate_and_classify_ip("8.8.8.8").category == "Public"
    assert validate_and_classify_ip("not-an-ip") is None

    events = [
        NormalizedEvent(
            timestamp=BASE_TIME + timedelta(seconds=i * 10),
            source_ip="198.51.100.44",
            username=f"user{i % 3}",
            event_type="failed_password",
            raw_message="failed",
        )
        for i in range(6)
    ]
    alerts = run_detection(events)
    risk = calculate_ip_risk_score("198.51.100.44", events, alerts, RiskWeightsConfig())
    assert 0 <= risk.score <= 100
    assert risk.score > 0
    assert len(risk.factors) == 6
    assert "not a statistical probability" in risk.disclaimer.lower()

    profile = build_ip_profile("198.51.100.44", events, alerts)
    assert profile is not None
    assert profile.failure_count == 6


def test_sqlite_persistence_and_incident_lifecycle(tmp_path: Path) -> None:
    db = CyberSentinelDB(tmp_path / "test.db")
    db.upsert_dataset("ds-1", "a.log", "hash1", "ssh_auth", 10, 10, 0, 0)
    db.upsert_dataset("ds-2", "b.log", "hash2", "nginx_access", 5, 5, 0, 0)

    inc = db.create_incident(
        dataset_id="ds-1",
        alert_id="ALERT-001",
        rule_id="CS-SSH-001",
        title="Brute force",
        severity="HIGH",
        source_ip="198.51.100.44",
        affected_users=("root",),
        notes="Initial triage",
    )
    assert inc.status == "Open"
    assert db.list_incidents(dataset_id="ds-2") == []
    assert len(db.list_incidents(dataset_id="ds-1")) == 1

    updated = db.update_incident(inc.incident_id, "CRITICAL", "Investigating", "Escalated", "Block IP")
    assert updated is not None
    assert updated.status == "Investigating"
    assert updated.severity == "CRITICAL"

    assert db.delete_incident(inc.incident_id) is True
    assert db.get_incident(inc.incident_id) is None


def test_pdf_csv_json_reports_and_redaction(tmp_path: Path) -> None:
    events = [
        NormalizedEvent(
            timestamp=BASE_TIME + timedelta(seconds=i * 10),
            source_ip="198.51.100.44",
            username="alice",
            event_type="failed_password",
            raw_message="Failed password for alice from 198.51.100.44 port 22 ssh2",
        )
        for i in range(5)
    ]
    alerts = run_detection(events)
    pr = ParseResult(events=events, total_lines=5, parsed_count=5, detected_format="ssh_auth", file_sha256="a" * 64)

    csv_redacted = alerts_to_safe_csv(alerts, redact=True)
    assert "198.51.100.44" not in csv_redacted
    assert "[REDACTED_IP_1]" in csv_redacted
    assert "[REDACTED_USER_1]" in csv_redacted

    json_redacted = alerts_to_json(alerts, redact=True, source_name="auth.log", file_sha256="a" * 64)
    parsed = json.loads(json_redacted)
    assert parsed["redacted"] is True
    assert "198.51.100.44" not in json_redacted

    pdf_bytes = generate_pdf_report("auth.log", pr, alerts, redact_sensitive=True)
    assert pdf_bytes.startswith(b"%PDF")
    assert len(pdf_bytes) > 500


def test_external_api_failure_and_success_handling(tmp_path: Path) -> None:
    db = CyberSentinelDB(tmp_path / "intel.db")

    # Disabled by default
    res_off = lookup_abuseipdb("8.8.8.8", api_key="secret", enabled=False, db=db)
    assert res_off.error != ""
    assert "secret" not in res_off.error

    # Non-public IP skipped
    res_priv = lookup_abuseipdb("10.0.0.1", api_key="secret", enabled=True, db=db)
    assert "not public" in res_priv.error.lower()

    # Timeout handling
    with patch("ip_intel.requests.get", side_effect=requests.Timeout()):
        res_to = lookup_abuseipdb("8.8.8.8", api_key="secret", enabled=True, db=db)
        assert "timed out" in res_to.error.lower()

    # Rate-limit (429) handling
    mock_429 = MagicMock(status_code=429)
    with patch("ip_intel.requests.get", return_value=mock_429):
        res_429 = lookup_abuseipdb("8.8.8.8", api_key="secret", enabled=True, db=db)
        assert "429" in res_429.error

    # Successful 200 response + SQLite caching
    mock_200 = MagicMock(status_code=200)
    mock_200.json.return_value = {
        "data": {
            "abuseConfidenceScore": 85,
            "totalReports": 42,
            "countryCode": "US",
            "isp": "Example ISP",
            "domain": "example.net",
            "usageType": "Data Center",
        }
    }
    with patch("ip_intel.requests.get", return_value=mock_200):
        res_ok = lookup_abuseipdb("8.8.8.8", api_key="secret", enabled=True, db=db)
        assert res_ok.error == ""
        assert res_ok.abuse_confidence_score == 85
        assert res_ok.from_cache is False

    # Second lookup hits cache without calling requests.get
    with patch("ip_intel.requests.get", side_effect=AssertionError("Should use cache")):
        res_cached = lookup_abuseipdb("8.8.8.8", api_key="secret", enabled=True, db=db)
        assert res_cached.from_cache is True
        assert res_cached.abuse_confidence_score == 85
