"""Unit tests for SSH log parsing and normalization."""

from datetime import timezone
import pytest

from config import (
    EVENT_ACCEPTED_PASSWORD,
    EVENT_ACCEPTED_PUBLICKEY,
    EVENT_FAILED_PASSWORD,
    EVENT_INVALID_USER,
    ParserConfig,
)
from log_parser import UploadSizeError, parse_log_bytes, parse_log_line, parse_log_lines


def test_parse_valid_accepted_and_failed_events() -> None:
    accepted_pw = "Dec  2 08:06:02 bastion-01 sshd[1015]: Accepted password for bob from 192.0.2.15 port 52310 ssh2"
    accepted_pk = "Dec  2 08:00:12 bastion-01 sshd[1011]: Accepted publickey for alice from 192.0.2.10 port 51422 ssh2: ED25519 SHA256:abc"
    failed_pw = "Dec  2 09:10:01 bastion-01 sshd[1101]: Failed password for root from 198.51.100.44 port 44101 ssh2"

    ev1 = parse_log_line(accepted_pw)
    ev2 = parse_log_line(accepted_pk)
    ev3 = parse_log_line(failed_pw)

    assert ev1 is not None
    assert ev1.event_type == EVENT_ACCEPTED_PASSWORD
    assert ev1.username == "bob"
    assert ev1.source_ip == "192.0.2.15"
    assert ev1.timestamp.tzinfo == timezone.utc

    assert ev2 is not None
    assert ev2.event_type == EVENT_ACCEPTED_PUBLICKEY
    assert ev2.username == "alice"

    assert ev3 is not None
    assert ev3.event_type == EVENT_FAILED_PASSWORD
    assert ev3.username == "root"
    assert ev3.source_ip == "198.51.100.44"


def test_parse_invalid_user_variants() -> None:
    line1 = "Dec  2 09:30:05 bastion-01 sshd[1201]: Failed password for invalid user admin from 203.0.113.77 port 55001 ssh2"
    line2 = "Dec  2 09:35:10 bastion-01 sshd[1205]: Invalid user jenkins from 203.0.113.77 port 55005"

    ev1 = parse_log_line(line1)
    ev2 = parse_log_line(line2)

    assert ev1 is not None
    assert ev1.event_type == EVENT_INVALID_USER
    assert ev1.username == "admin"

    assert ev2 is not None
    assert ev2.event_type == EVENT_INVALID_USER
    assert ev2.username == "jenkins"


def test_parse_ipv6_canonicalization_and_iso_timestamp() -> None:
    line = "2026-12-02T10:15:00Z bastion-01 sshd[1301]: Failed password for deploy from 2001:0db8:0000:0000:0000:0000:0000:0099 port 60101 ssh2"
    ev = parse_log_line(line)

    assert ev is not None
    assert ev.source_ip == "2001:db8::99"
    assert ev.timestamp.year == 2026
    assert ev.timestamp.tzinfo == timezone.utc


def test_malformed_and_unrelated_lines_are_skipped() -> None:
    lines = [
        "",
        "   ",
        "not a valid syslog line at all",
        "Dec  2 10:20:00 bastion-01 CRON[1400]: pam_unix(cron:session): session opened for user root",
        "Dec  2 10:21:00 bastion-01 sshd[1401]: Failed password for root from 999.999.999.999 port 22 ssh2",
        "Dec  2 10:22:00 bastion-01 sshd[1402]: Connection closed by 192.0.2.5 port 40000",
    ]
    result = parse_log_lines(lines)

    assert result.total_lines == 4
    assert result.parsed_count == 0
    assert result.skipped_count == 4
    assert result.events == []


def test_empty_logs() -> None:
    result = parse_log_lines([])
    assert result.total_lines == 0
    assert result.parsed_count == 0
    assert result.skipped_count == 0
    assert result.duplicate_count == 0
    assert result.events == []


def test_duplicate_lines_deduplicated_within_run() -> None:
    line = "Dec  2 10:25:11 bastion-01 sshd[1410]: Accepted publickey for alice from 192.0.2.10 port 51990 ssh2"
    result = parse_log_lines([line, line, line])

    assert result.total_lines == 3
    assert result.parsed_count == 1
    assert result.duplicate_count == 2
    assert len(result.events) == 1


def test_upload_size_limit_enforced() -> None:
    small_config = ParserConfig(max_upload_bytes=32)
    with pytest.raises(UploadSizeError):
        parse_log_bytes(b"A" * 64, config=small_config)
