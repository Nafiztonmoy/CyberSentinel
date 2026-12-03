"""Multi-format security log parser and normalizer for CyberSentinel V3.

Independent of Streamlit so it can be tested and reused as a standalone library.
Supports:
- Linux / OpenSSH authentication logs (RFC 3164 & ISO-8601 timestamps)
- Syslog authentication records (PAM / sudo)
- Apache & Nginx access logs (Common & Combined formats)
- Structured CSV and JSON / NDJSON security logs

Enforces upload size limits, file-extension validation, SHA-256 fingerprinting,
IPv4/IPv6 canonicalization, UTC normalization, within-run deduplication, and
explicit malformed-line error summaries.
"""

from __future__ import annotations

import csv
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import io
import ipaddress
import json
from pathlib import Path
import re
from typing import Iterable

from config import (
    DEFAULT_PARSER_CONFIG,
    EVENT_ACCEPTED_PASSWORD,
    EVENT_ACCEPTED_PUBLICKEY,
    EVENT_FAILED_PASSWORD,
    EVENT_HTTP_CLIENT_ERROR,
    EVENT_HTTP_REQUEST,
    EVENT_HTTP_SERVER_ERROR,
    EVENT_HTTP_UNAUTHORIZED,
    EVENT_INVALID_USER,
    EVENT_PAM_AUTH_FAILURE,
    EVENT_SUDO_FAILED,
    EVENT_SUDO_SUCCESS,
    SUPPORTED_LOG_FORMATS,
    ParserConfig,
)

ALLOWED_EXTENSIONS = frozenset({".log", ".txt", ".csv", ".json", ".ndjson", ".jsonl"})

# Match either an ISO-8601 prefix or a classic RFC 3164 syslog timestamp prefix.
_SYSLOG_LINE_RE = re.compile(
    r"^(?P<timestamp>"
    r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?"
    r"|"
    r"[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}"
    r")\s+"
    r"(?P<host>\S+)\s+"
    r"(?P<process>[^\s:\[]+)(?:\[\d+\])?:\s+"
    r"(?P<message>.+)$"
)

# OpenSSH message patterns ordered from most specific to most general.
_SSH_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(
            r"^Failed password for invalid user (?P<username>\S+) from (?P<ip>\S+) port \d+"
        ),
        EVENT_INVALID_USER,
    ),
    (
        re.compile(
            r"^Failed password for (?P<username>\S+) from (?P<ip>\S+) port \d+"
        ),
        EVENT_FAILED_PASSWORD,
    ),
    (
        re.compile(
            r"^Invalid user (?P<username>\S+) from (?P<ip>\S+)(?:\s+port\s+\d+)?"
        ),
        EVENT_INVALID_USER,
    ),
    (
        re.compile(
            r"^Accepted password for (?P<username>\S+) from (?P<ip>\S+) port \d+"
        ),
        EVENT_ACCEPTED_PASSWORD,
    ),
    (
        re.compile(
            r"^Accepted publickey for (?P<username>\S+) from (?P<ip>\S+) port \d+"
        ),
        EVENT_ACCEPTED_PUBLICKEY,
    ),
)

# Linux PAM / sudo patterns in syslog/auth.log
_PAM_AUTH_FAIL_RE = re.compile(
    r"pam_unix\([^)]+\):\s+authentication failure;"
)
_PAM_RHOST_RE = re.compile(r"\brhost=(?P<ip>\S+)")
_PAM_USER_RE = re.compile(r"\buser=(?P<username>\S+)")
_SUDO_FAIL_RE = re.compile(
    r"^(?P<username>\S+)\s*:.*?(?:authentication failure|incorrect password attempts).*?(?:RHOST=(?P<ip>\S+))?"
)
_SUDO_SUCCESS_RE = re.compile(
    r"^(?P<username>\S+)\s*:\s*TTY=\S+\s*;\s*PWD=.*?\s*;\s*USER=\S+\s*;\s*COMMAND="
)

# Apache / Nginx Combined & Common Access Log format
_WEB_ACCESS_RE = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+(?P<username>\S+)\s+'
    r'\[(?P<timestamp>[^\]]+)\]\s+'
    r'"(?P<request>[^"]*)"\s+'
    r'(?P<status>\d{3})\s+'
    r'(?P<bytes>\S+)'
    r'(?:\s+"(?P<referer>[^"]*)"\s+"(?P<user_agent>[^"]*)")?'
)


class UploadSizeError(ValueError):
    """Raised when an uploaded log payload exceeds the configured byte limit."""


class UploadValidationError(ValueError):
    """Raised when an uploaded file fails extension or format validation."""


@dataclass(frozen=True)
class NormalizedEvent:
    """Normalized representation of a single security log event."""

    timestamp: datetime
    source_ip: str
    username: str
    event_type: str
    raw_message: str
    log_format: str = "ssh_auth"
    host: str = ""
    http_method: str = ""
    http_path: str = ""
    http_status: int | None = None
    user_agent: str = ""
    line_number: int = field(default=0, compare=False)


@dataclass
class ParseResult:
    """Summary and normalized output of a log parsing run."""

    events: list[NormalizedEvent] = field(default_factory=list)
    total_lines: int = 0
    parsed_count: int = 0
    skipped_count: int = 0
    unsupported_count: int = 0
    malformed_count: int = 0
    duplicate_count: int = 0
    yearless_timestamp_count: int = 0
    future_timestamp_count: int = 0
    assumed_year: int | None = None
    assumed_utc_offset_minutes: int | None = None
    detected_format: str = "unknown"
    file_sha256: str = ""
    warnings: list[str] = field(default_factory=list)
    error_reasons: dict[str, int] = field(default_factory=dict)
    sample_errors: list[str] = field(default_factory=list)


_UNSUPPORTED_REASONS = frozenset({"unsupported_sshd_message", "unrelated_syslog_process"})


def validate_uploaded_file(
    filename: str,
    payload: bytes,
    max_bytes: int = DEFAULT_PARSER_CONFIG.max_upload_bytes,
) -> None:
    """Validate uploaded filename extension and byte size."""
    safe_name = Path(filename).name
    if not safe_name:
        raise UploadValidationError("Uploaded file has an empty or invalid filename.")

    ext = Path(safe_name).suffix.lower()
    if ext not in ALLOWED_EXTENSIONS:
        allowed_str = ", ".join(sorted(ALLOWED_EXTENSIONS))
        raise UploadValidationError(
            f"Unsupported file extension '{ext or '(none)'}'. Allowed: {allowed_str}."
        )

    if len(payload) == 0:
        raise UploadValidationError("Uploaded file is empty (0 bytes).")

    if len(payload) > max_bytes:
        limit_mb = max_bytes / (1024 * 1024)
        raise UploadSizeError(
            f"Uploaded file exceeds the {limit_mb:.1f} MB safety limit."
        )


def compute_sha256(payload: bytes) -> str:
    """Compute hex SHA-256 fingerprint of raw uploaded bytes."""
    return hashlib.sha256(payload).hexdigest()


def _parse_timestamp_with_meta(raw_ts: str, config: ParserConfig) -> tuple[datetime | None, bool]:
    """Parse ISO-8601, RFC 3164 syslog, or Apache/Nginx CLF timestamp into UTC datetime.

    Returns (utc_datetime, is_yearless) where is_yearless is True for RFC 3164
    syslog timestamps that omit year and timezone.
    """
    cleaned = " ".join(raw_ts.strip().split())
    if not cleaned:
        return None, False

    # 1. Try ISO-8601 (e.g. 2026-12-02T10:15:01Z or 2026-12-02 10:15:01+00:00)
    if len(cleaned) >= 19 and cleaned[4] == "-" and cleaned[7] == "-":
        iso_candidate = cleaned.replace("Z", "+00:00")
        try:
            dt = datetime.fromisoformat(iso_candidate)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=config.assumed_timezone)
            return dt.astimezone(timezone.utc), False
        except ValueError:
            pass

    # 2. Try Apache/Nginx CLF timestamp (e.g. 02/Dec/2026:10:15:01 +0000)
    if "/" in cleaned and ":" in cleaned:
        for fmt in ("%d/%b/%Y:%H:%M:%S %z", "%d/%b/%Y:%H:%M:%S"):
            try:
                dt = datetime.strptime(cleaned, fmt)
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=config.assumed_timezone)
                return dt.astimezone(timezone.utc), False
            except ValueError:
                continue

    # 3. Fall back to RFC 3164 syslog format ("Dec 2 10:15:01"), which lacks year & tz.
    try:
        dt = datetime.strptime(f"{config.default_year} {cleaned}", "%Y %b %d %H:%M:%S")
        return dt.replace(tzinfo=config.assumed_timezone).astimezone(timezone.utc), True
    except ValueError:
        return None, False


def _parse_timestamp(raw_ts: str, config: ParserConfig) -> datetime | None:
    """Parse ISO-8601, RFC 3164 syslog, or Apache/Nginx CLF timestamp into UTC datetime."""
    dt, _ = _parse_timestamp_with_meta(raw_ts, config)
    return dt


def _normalize_ip(raw_ip: str) -> str | None:
    """Validate and canonicalize an IPv4 or IPv6 address string."""
    if not raw_ip:
        return None
    # Strip optional IPv6 zone index (e.g., fe80::1%eth0) and brackets before validation.
    ip_candidate = raw_ip.strip().split("%", 1)[0].strip("[]")
    if not ip_candidate or ip_candidate == "-":
        return None
    try:
        return str(ipaddress.ip_address(ip_candidate))
    except ValueError:
        return None


def _classify_http_status(status: int) -> str:
    """Map an HTTP status code to a normalized CyberSentinel event_type."""
    if status in (401, 403):
        return EVENT_HTTP_UNAUTHORIZED
    if 400 <= status < 500:
        return EVENT_HTTP_CLIENT_ERROR
    if status >= 500:
        return EVENT_HTTP_SERVER_ERROR
    return EVENT_HTTP_REQUEST


def _parse_syslog_or_ssh_line(
    stripped: str,
    config: ParserConfig,
    line_number: int = 0,
    allow_syslog_pam: bool = True,
) -> tuple[NormalizedEvent | None, str, bool]:
    """Parse a single SSH or syslog auth line. Returns (event, error_reason, is_yearless)."""
    header_match = _SYSLOG_LINE_RE.match(stripped)
    if not header_match:
        return None, "unrecognized_syslog_header", False

    timestamp, is_yearless = _parse_timestamp_with_meta(header_match.group("timestamp"), config)
    if timestamp is None:
        return None, "invalid_timestamp", False

    host = header_match.group("host").strip()
    process = header_match.group("process").strip().lower()
    message = header_match.group("message").strip()

    if process == "sshd":
        for pattern, event_type in _SSH_PATTERNS:
            msg_match = pattern.match(message)
            if msg_match:
                normalized_ip = _normalize_ip(msg_match.group("ip"))
                if normalized_ip is None:
                    return None, "invalid_source_ip", is_yearless

                username = msg_match.group("username").strip()
                if not username:
                    return None, "missing_username", is_yearless

                return (
                    NormalizedEvent(
                        timestamp=timestamp,
                        source_ip=normalized_ip,
                        username=username,
                        event_type=event_type,
                        raw_message=stripped,
                        log_format="ssh_auth",
                        host=host,
                        line_number=line_number,
                    ),
                    "",
                    is_yearless,
                )
        return None, "unsupported_sshd_message", is_yearless

    if allow_syslog_pam and process in ("sudo", "su", "login", "sshd-session", "systemd-logind"):
        pam_match = _PAM_AUTH_FAIL_RE.search(message)
        if pam_match:
            rhost_m = _PAM_RHOST_RE.search(message)
            user_m = _PAM_USER_RE.search(message)
            raw_ip = rhost_m.group("ip") if rhost_m else "127.0.0.1"
            normalized_ip = _normalize_ip(raw_ip) or "127.0.0.1"
            username = (user_m.group("username") if user_m else "unknown").strip()
            return (
                NormalizedEvent(
                    timestamp=timestamp,
                    source_ip=normalized_ip,
                    username=username,
                    event_type=EVENT_PAM_AUTH_FAILURE,
                    raw_message=stripped,
                    log_format="syslog",
                    host=host,
                    line_number=line_number,
                ),
                "",
                is_yearless,
            )
        if process == "sudo":
            sudo_fail = _SUDO_FAIL_RE.match(message)
            if sudo_fail:
                raw_ip = sudo_fail.group("ip") or "127.0.0.1"
                normalized_ip = _normalize_ip(raw_ip) or "127.0.0.1"
                return (
                    NormalizedEvent(
                        timestamp=timestamp,
                        source_ip=normalized_ip,
                        username=sudo_fail.group("username").strip(),
                        event_type=EVENT_SUDO_FAILED,
                        raw_message=stripped,
                        log_format="syslog",
                        host=host,
                        line_number=line_number,
                    ),
                    "",
                    is_yearless,
                )
            sudo_ok = _SUDO_SUCCESS_RE.match(message)
            if sudo_ok:
                return (
                    NormalizedEvent(
                        timestamp=timestamp,
                        source_ip="127.0.0.1",
                        username=sudo_ok.group("username").strip(),
                        event_type=EVENT_SUDO_SUCCESS,
                        raw_message=stripped,
                        log_format="syslog",
                        host=host,
                        line_number=line_number,
                    ),
                    "",
                    is_yearless,
                )

    return None, "unrelated_syslog_process", is_yearless


def _parse_web_access_line(
    stripped: str,
    config: ParserConfig,
    log_format: str = "apache_access",
    line_number: int = 0,
) -> tuple[NormalizedEvent | None, str]:
    """Parse a single Apache or Nginx access log line."""
    match = _WEB_ACCESS_RE.match(stripped)
    if not match:
        return None, "unrecognized_web_access_format"

    normalized_ip = _normalize_ip(match.group("ip"))
    if normalized_ip is None:
        return None, "invalid_source_ip"

    timestamp = _parse_timestamp(match.group("timestamp"), config)
    if timestamp is None:
        return None, "invalid_timestamp"

    request_str = match.group("request").strip()
    parts = request_str.split()
    http_method = parts[0].upper() if len(parts) >= 1 else ""
    http_path = parts[1] if len(parts) >= 2 else request_str

    try:
        status = int(match.group("status"))
    except ValueError:
        return None, "invalid_http_status"

    username = match.group("username").strip()
    if not username or username == "-":
        username = "-"

    user_agent = (match.group("user_agent") or "").strip()

    return (
        NormalizedEvent(
            timestamp=timestamp,
            source_ip=normalized_ip,
            username=username,
            event_type=_classify_http_status(status),
            raw_message=stripped,
            log_format=log_format,
            http_method=http_method,
            http_path=http_path,
            http_status=status,
            user_agent=user_agent,
            line_number=line_number,
        ),
        "",
    )


def parse_log_line(
    line: str,
    config: ParserConfig = DEFAULT_PARSER_CONFIG,
) -> NormalizedEvent | None:
    """Parse a single raw log line into a NormalizedEvent, or return None if unparsed."""
    stripped = line.strip()
    if not stripped:
        return None

    fmt = config.log_format
    if fmt in ("ssh_auth", "syslog"):
        ev, _, _ = _parse_syslog_or_ssh_line(stripped, config, allow_syslog_pam=(fmt == "syslog"))
        return ev
    if fmt in ("apache_access", "nginx_access"):
        ev, _ = _parse_web_access_line(stripped, config, log_format=fmt)
        return ev

    # Auto mode: try SSH/Syslog first, then Web Access
    ev, _, _ = _parse_syslog_or_ssh_line(stripped, config, allow_syslog_pam=True)
    if ev is not None:
        return ev
    ev, _ = _parse_web_access_line(stripped, config, log_format="apache_access")
    return ev


def detect_log_format(lines: list[str], filename: str = "") -> str:
    """Heuristically identify log format from non-empty sample lines and filename."""
    ext = Path(filename).suffix.lower() if filename else ""
    sample = [ln.strip() for ln in lines if ln.strip()][:25]
    if not sample:
        return "unknown"

    joined = "\n".join(sample)
    if ext in (".json", ".ndjson", ".jsonl") or sample[0].startswith("{") or sample[0].startswith("["):
        return "json"
    if ext == ".csv":
        return "csv"

    # Check CSV header signature
    first_lower = sample[0].lower()
    if "," in first_lower and any(k in first_lower for k in ("timestamp", "source_ip", "event_type", "ip")):
        return "csv"

    ssh_hits = sum(1 for ln in sample if "sshd" in ln.lower())
    if ssh_hits > 0:
        return "ssh_auth"

    web_hits = sum(1 for ln in sample if _WEB_ACCESS_RE.match(ln))
    if web_hits > 0:
        if "nginx" in filename.lower() or "nginx" in joined.lower():
            return "nginx_access"
        return "apache_access"

    syslog_hits = sum(1 for ln in sample if _SYSLOG_LINE_RE.match(ln))
    if syslog_hits > 0:
        return "syslog"

    return "ssh_auth"


def _record_error(result: ParseResult, reason: str, line_number: int, raw: str) -> None:
    result.skipped_count += 1
    if reason in _UNSUPPORTED_REASONS:
        result.unsupported_count += 1
    else:
        result.malformed_count += 1
    result.error_reasons[reason] = result.error_reasons.get(reason, 0) + 1
    if len(result.sample_errors) < 10:
        preview = raw[:120] + ("..." if len(raw) > 120 else "")
        result.sample_errors.append(f"Line {line_number} ({reason}): {preview}")


def count_unique_auth_attempts(events: Iterable[NormalizedEvent]) -> int:
    """Estimate unique authentication attempts by collapsing paired SSH
    'Invalid user <u >' and 'Failed password for invalid user <u >' events
    from the same (source_ip, username) within 5 seconds.
    """
    sorted_evs = sorted(events, key=lambda e: e.timestamp)
    attempts = 0
    last_invalid_by_pair: dict[tuple[str, str], tuple[datetime, str]] = {}

    for ev in sorted_evs:
        if ev.event_type == EVENT_INVALID_USER:
            key = (ev.source_ip, ev.username)
            is_invalid_user_line = "Invalid user " in ev.raw_message
            is_failed_pw_invalid = "Failed password for invalid user " in ev.raw_message
            prev = last_invalid_by_pair.get(key)
            if (
                prev is not None
                and prev[1] == "invalid_user_banner"
                and is_failed_pw_invalid
                and (ev.timestamp - prev[0]).total_seconds() <= 5
            ):
                # Paired with the immediately preceding "Invalid user" line for the same attempt
                last_invalid_by_pair.pop(key, None)
                continue
            attempts += 1
            if is_invalid_user_line:
                last_invalid_by_pair[key] = (ev.timestamp, "invalid_user_banner")
        else:
            attempts += 1

    return attempts


def _parse_structured_record(
    record: dict[str, object],
    config: ParserConfig,
    log_format: str,
    line_number: int,
    raw_repr: str,
) -> tuple[NormalizedEvent | None, str]:
    """Normalize a dict parsed from CSV or JSON security logs."""
    # Flexible field aliases
    raw_ts = str(
        record.get("timestamp")
        or record.get("time")
        or record.get("datetime")
        or record.get("@timestamp")
        or ""
    ).strip()
    timestamp = _parse_timestamp(raw_ts, config)
    if timestamp is None:
        return None, "invalid_or_missing_timestamp"

    raw_ip = str(
        record.get("source_ip")
        or record.get("src_ip")
        or record.get("ip")
        or record.get("client_ip")
        or ""
    ).strip()
    source_ip = _normalize_ip(raw_ip)
    if source_ip is None:
        return None, "invalid_or_missing_source_ip"

    username = str(
        record.get("username")
        or record.get("user")
        or record.get("account")
        or "-"
    ).strip() or "-"

    raw_status = record.get("http_status") or record.get("status")
    http_status: int | None = None
    if raw_status is not None and str(raw_status).strip() != "":
        try:
            http_status = int(str(raw_status).strip())
        except ValueError:
            http_status = None

    event_type = str(record.get("event_type") or record.get("action") or "").strip().lower()
    if not event_type:
        if http_status is not None:
            event_type = _classify_http_status(http_status)
        else:
            return None, "missing_event_type"

    http_method = str(record.get("http_method") or record.get("method") or "").strip().upper()
    http_path = str(record.get("http_path") or record.get("path") or record.get("uri") or "").strip()
    user_agent = str(record.get("user_agent") or "").strip()
    host = str(record.get("host") or "").strip()
    raw_msg = str(record.get("raw_message") or raw_repr).strip()

    return (
        NormalizedEvent(
            timestamp=timestamp,
            source_ip=source_ip,
            username=username,
            event_type=event_type,
            raw_message=raw_msg,
            log_format=log_format,
            host=host,
            http_method=http_method,
            http_path=http_path,
            http_status=http_status,
            user_agent=user_agent,
            line_number=line_number,
        ),
        "",
    )


def _parse_csv_text(text: str, config: ParserConfig, result: ParseResult) -> None:
    reader = csv.DictReader(io.StringIO(text))
    if not reader.fieldnames:
        result.warnings.append("CSV file contains no header row.")
        return

    seen_rows: set[str] = set()
    for idx, row in enumerate(reader, start=2):
        raw_repr = json.dumps(row, sort_keys=True)
        result.total_lines += 1
        if raw_repr in seen_rows:
            result.duplicate_count += 1
            continue
        seen_rows.add(raw_repr)

        ev, reason = _parse_structured_record(row, config, "csv", idx, raw_repr)
        if ev is None:
            _record_error(result, reason, idx, raw_repr)
            continue
        result.events.append(ev)
        result.parsed_count += 1


def _parse_json_text(text: str, config: ParserConfig, result: ParseResult) -> None:
    stripped_text = text.strip()
    if not stripped_text:
        return

    records: list[tuple[int, object, str]] = []
    if stripped_text.startswith("["):
        try:
            loaded = json.loads(stripped_text)
        except json.JSONDecodeError as exc:
            result.total_lines = len(text.splitlines())
            _record_error(result, "invalid_json", 1, str(exc))
            return
        if not isinstance(loaded, list):
            result.total_lines = 1
            _record_error(result, "json_root_not_list", 1, stripped_text[:100])
            return
        for idx, item in enumerate(loaded, start=1):
            records.append((idx, item, json.dumps(item, sort_keys=True)))
    else:
        for idx, raw_line in enumerate(text.splitlines(), start=1):
            ln = raw_line.strip()
            if not ln:
                continue
            try:
                item = json.loads(ln)
                records.append((idx, item, ln))
            except json.JSONDecodeError:
                result.total_lines += 1
                _record_error(result, "invalid_json_line", idx, ln)

    seen_items: set[str] = set()
    for idx, item, raw_repr in records:
        result.total_lines += 1
        if raw_repr in seen_items:
            result.duplicate_count += 1
            continue
        seen_items.add(raw_repr)

        if not isinstance(item, dict):
            _record_error(result, "json_record_not_object", idx, raw_repr)
            continue

        ev, reason = _parse_structured_record(item, config, "json", idx, raw_repr)
        if ev is None:
            _record_error(result, reason, idx, raw_repr)
            continue
        result.events.append(ev)
        result.parsed_count += 1


def parse_log_lines(
    lines: Iterable[str],
    config: ParserConfig = DEFAULT_PARSER_CONFIG,
    filename: str = "",
    reference_now: datetime | None = None,
) -> ParseResult:
    """Parse an iterable of raw log lines with deduplication and error accounting."""
    line_list = list(lines)
    now_utc = reference_now or datetime.now(timezone.utc)
    offset_td = config.assumed_timezone.utcoffset(now_utc)
    offset_mins = int(offset_td.total_seconds() // 60) if offset_td is not None else 0

    result = ParseResult(
        assumed_year=config.default_year,
        assumed_utc_offset_minutes=offset_mins,
    )

    fmt = config.log_format
    if fmt == "auto" or fmt not in SUPPORTED_LOG_FORMATS:
        fmt = detect_log_format(line_list, filename=filename)
    result.detected_format = fmt

    if fmt == "csv":
        _parse_csv_text("\n".join(line_list), config, result)
    elif fmt == "json":
        _parse_json_text("\n".join(line_list), config, result)
    else:
        seen_lines: set[str] = set()
        for idx, raw_line in enumerate(line_list, start=1):
            stripped = raw_line.strip()
            if not stripped:
                continue

            result.total_lines += 1

            # Deduplicate identical raw lines within a single ingestion run.
            if stripped in seen_lines:
                result.duplicate_count += 1
                continue
            seen_lines.add(stripped)

            if fmt in ("apache_access", "nginx_access"):
                event, reason = _parse_web_access_line(stripped, config, log_format=fmt, line_number=idx)
                is_yearless = False
            else:
                event, reason, is_yearless = _parse_syslog_or_ssh_line(
                    stripped,
                    config,
                    line_number=idx,
                    allow_syslog_pam=(fmt == "syslog"),
                )

            if event is None:
                _record_error(result, reason, idx, stripped)
                continue

            if is_yearless:
                result.yearless_timestamp_count += 1
            if event.timestamp > now_utc:
                result.future_timestamp_count += 1

            result.events.append(event)
            result.parsed_count += 1

    if fmt in ("csv", "json"):
        for ev in result.events:
            if ev.timestamp > now_utc:
                result.future_timestamp_count += 1

    if result.future_timestamp_count > 0:
        result.warnings.append(
            f"{result.future_timestamp_count} normalized event timestamp(s) are later than the "
            f"ingestion time ({now_utc.strftime('%Y-%m-%d %H:%M UTC')}). "
            "If analyzing a historical yearless log, set the explicit Source Year to match the dataset."
        )

    return result


def parse_log_bytes(
    payload: bytes,
    config: ParserConfig = DEFAULT_PARSER_CONFIG,
    filename: str = "",
    reference_now: datetime | None = None,
) -> ParseResult:
    """Safely decode and parse uploaded log bytes, enforcing size & format limits."""
    if filename:
        validate_uploaded_file(filename, payload, max_bytes=config.max_upload_bytes)
    elif len(payload) > config.max_upload_bytes:
        limit_mb = config.max_upload_bytes / (1024 * 1024)
        raise UploadSizeError(
            f"Uploaded file exceeds the {limit_mb:.1f} MB safety limit."
        )

    # Decode with replacement so invalid UTF-8 bytes never crash ingestion.
    text = payload.decode("utf-8", errors="replace")
    result = parse_log_lines(
        text.splitlines(),
        config=config,
        filename=filename,
        reference_now=reference_now,
    )
    result.file_sha256 = compute_sha256(payload)
    if "\ufffd" in text:
        result.warnings.append(
            "Non-UTF-8 characters were replaced during safe decoding."
        )
    return result
