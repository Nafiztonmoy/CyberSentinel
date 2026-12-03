"""Tests for CSV formula-injection protection and JSON alert export."""

from datetime import datetime, timezone
import json

from app import alerts_to_json, alerts_to_safe_csv, sanitize_csv_cell
from detection_engine import Alert


def test_sanitize_csv_cell_neutralizes_formula_prefixes() -> None:
    assert sanitize_csv_cell("=CMD|'/C calc'!A0") == "'=CMD|'/C calc'!A0"
    assert sanitize_csv_cell("+1+1") == "'+1+1"
    assert sanitize_csv_cell("-2+3") == "'-2+3"
    assert sanitize_csv_cell("@SUM(1,2)") == "'@SUM(1,2)"
    assert sanitize_csv_cell("\twhoami") == "'\twhoami"
    assert sanitize_csv_cell("normal_user") == "normal_user"


def test_csv_and_json_export_preserve_alert_fields() -> None:
    ts = datetime(2026, 12, 2, 10, 0, 0, tzinfo=timezone.utc)
    alert = Alert(
        alert_id="ALERT-001",
        rule_id="CS-SSH-001",
        rule_name="SSH Brute-Force Failure Burst",
        severity="HIGH",
        source_ip="198.51.100.44",
        window_start=ts,
        window_end=ts,
        time_window="2026-12-02 10:00:00Z -> 2026-12-02 10:00:00Z",
        evidence_count=5,
        affected_users=("=evil", "root"),
        rationale="Test rationale",
        suggested_action="Test action",
        evidence_events=(),
    )

    csv_output = alerts_to_safe_csv([alert])
    assert "'=evil, root" in csv_output
    assert "ALERT-001" in csv_output

    parsed_json = json.loads(alerts_to_json([alert]))
    assert len(parsed_json) == 1
    assert parsed_json[0]["alert_id"] == "ALERT-001"
    assert parsed_json[0]["rule_id"] == "CS-SSH-001"
