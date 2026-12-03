"""Unit and integration tests for the sliding-window SSH detection engine."""

from datetime import datetime, timedelta, timezone
from pathlib import Path

from config import (
    EVENT_ACCEPTED_PASSWORD,
    EVENT_FAILED_PASSWORD,
    EVENT_INVALID_USER,
    DetectionConfig,
)
from detection_engine import run_detection
from log_parser import NormalizedEvent, parse_log_lines

BASE_TIME = datetime(2026, 12, 2, 10, 0, 0, tzinfo=timezone.utc)


def _make_event(
    offset_seconds: int,
    ip: str = "198.51.100.44",
    username: str = "root",
    event_type: str = EVENT_FAILED_PASSWORD,
) -> NormalizedEvent:
    ts = BASE_TIME + timedelta(seconds=offset_seconds)
    return NormalizedEvent(
        timestamp=ts,
        source_ip=ip,
        username=username,
        event_type=event_type,
        raw_message=f"{ts.isoformat()} sshd: {event_type} {username} from {ip}",
    )


def test_empty_events_return_no_alerts() -> None:
    assert run_detection([]) == []


def test_brute_force_threshold_boundary() -> None:
    below = [_make_event(i * 30) for i in range(4)]
    at_threshold = [_make_event(i * 30) for i in range(5)]

    assert [a for a in run_detection(below) if a.rule_id == "CS-SSH-001"] == []

    alerts = [a for a in run_detection(at_threshold) if a.rule_id == "CS-SSH-001"]
    assert len(alerts) == 1
    assert alerts[0].evidence_count == 5
    assert alerts[0].severity == "HIGH"
    assert alerts[0].source_ip == "198.51.100.44"


def test_events_outside_window_do_not_trigger_brute_force() -> None:
    # 5 failures spaced 90 seconds apart span 360 seconds (> 300s window),
    # so at most 4 fall within any 5-minute sliding window.
    events = [_make_event(i * 90) for i in range(5)]
    alerts = [a for a in run_detection(events) if a.rule_id == "CS-SSH-001"]
    assert alerts == []


def test_unsorted_input_is_sorted_before_correlation() -> None:
    events = [
        _make_event(120),
        _make_event(0),
        _make_event(90),
        _make_event(30),
        _make_event(60),
    ]
    alerts = [a for a in run_detection(events) if a.rule_id == "CS-SSH-001"]
    assert len(alerts) == 1
    assert alerts[0].evidence_count == 5
    assert alerts[0].window_start == BASE_TIME
    assert alerts[0].window_end == BASE_TIME + timedelta(seconds=120)


def test_duplicate_events_do_not_inflate_evidence() -> None:
    ev = _make_event(0)
    # 4 unique events + 3 duplicates of the first event should NOT reach threshold 5.
    events = [ev, ev, ev, ev, _make_event(10), _make_event(20), _make_event(30)]
    alerts = [a for a in run_detection(events) if a.rule_id == "CS-SSH-001"]
    assert alerts == []


def test_multi_user_detection() -> None:
    # 2 distinct users -> below threshold (3)
    two_users = [
        _make_event(0, ip="203.0.113.77", username="admin", event_type=EVENT_INVALID_USER),
        _make_event(30, ip="203.0.113.77", username="ubuntu", event_type=EVENT_FAILED_PASSWORD),
        _make_event(60, ip="203.0.113.77", username="admin", event_type=EVENT_INVALID_USER),
    ]
    assert [a for a in run_detection(two_users) if a.rule_id == "CS-SSH-002"] == []

    # 3 distinct users within 10 minutes -> triggers CS-SSH-002
    three_users = two_users + [
        _make_event(120, ip="203.0.113.77", username="postgres", event_type=EVENT_INVALID_USER),
    ]
    alerts = [a for a in run_detection(three_users) if a.rule_id == "CS-SSH-002"]
    assert len(alerts) == 1
    assert alerts[0].severity == "MEDIUM"
    assert set(alerts[0].affected_users) == {"admin", "ubuntu", "postgres"}


def test_success_after_failure_correlation() -> None:
    # 3 failures followed by a success within 10 minutes -> CRITICAL CS-SSH-003
    events = [
        _make_event(0, ip="2001:db8::99", username="deploy", event_type=EVENT_FAILED_PASSWORD),
        _make_event(20, ip="2001:db8::99", username="deploy", event_type=EVENT_FAILED_PASSWORD),
        _make_event(40, ip="2001:db8::99", username="deploy", event_type=EVENT_FAILED_PASSWORD),
        _make_event(60, ip="2001:db8::99", username="deploy", event_type=EVENT_ACCEPTED_PASSWORD),
    ]
    alerts = [a for a in run_detection(events) if a.rule_id == "CS-SSH-003"]
    assert len(alerts) == 1
    assert alerts[0].severity == "CRITICAL"
    assert alerts[0].evidence_count == 4
    assert alerts[0].source_ip == "2001:db8::99"


def test_success_outside_failure_window_does_not_trigger() -> None:
    events = [
        _make_event(0, ip="2001:db8::99", username="deploy", event_type=EVENT_FAILED_PASSWORD),
        _make_event(10, ip="2001:db8::99", username="deploy", event_type=EVENT_FAILED_PASSWORD),
        _make_event(20, ip="2001:db8::99", username="deploy", event_type=EVENT_FAILED_PASSWORD),
        # 11 minutes (660s) later -> outside default 600s window
        _make_event(660, ip="2001:db8::99", username="deploy", event_type=EVENT_ACCEPTED_PASSWORD),
    ]
    alerts = [a for a in run_detection(events) if a.rule_id == "CS-SSH-003"]
    assert alerts == []


def test_benign_fixture_produces_zero_alerts() -> None:
    fixture = Path(__file__).resolve().parent / "fixtures" / "benign_ssh_auth.log"
    parsed = parse_log_lines(fixture.read_text(encoding="utf-8").splitlines())
    assert parsed.parsed_count > 0
    assert run_detection(parsed.events) == []


def test_synthetic_fixture_triggers_all_three_rules() -> None:
    fixture = Path(__file__).resolve().parent / "fixtures" / "synthetic_ssh_auth.log"
    parsed = parse_log_lines(fixture.read_text(encoding="utf-8").splitlines())
    alerts = run_detection(parsed.events, DetectionConfig())

    rule_ids = {a.rule_id for a in alerts}
    assert {"CS-SSH-001", "CS-SSH-002", "CS-SSH-003"}.issubset(rule_ids)
