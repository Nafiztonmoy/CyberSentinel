"""Report generation (PDF, CSV, JSON) for CyberSentinel V3.

Includes spreadsheet formula-injection neutralization for CSV exports,
context-aware deterministic redaction of IP addresses and usernames,
safe raw-evidence sanitization, and multi-section PDF reports via fpdf2.
"""

from __future__ import annotations

from datetime import datetime, timezone
import io
import json
import re
from typing import Any, Sequence

from fpdf import FPDF
from fpdf.enums import WrapMode, XPos, YPos
import pandas as pd

from config import SEVERITY_ORDER
from database import IncidentRecord
from detection_engine import Alert
from log_parser import NormalizedEvent, ParseResult, count_unique_auth_attempts
from mitre_attack import get_mitre_mapping

_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")

# Context-aware patterns for prose redaction
_QUOTED_TOKEN_RE = re.compile(r"'([^']+)'")
_LABELED_USER_RE = re.compile(
    r"\b(for invalid user|for user|Invalid user|user=|ruser=|logname=)(\s*)(\S+)"
)
_USER_LIST_PAREN_RE = re.compile(r"(usernames\s*\()([^)]+)(\))")

# Structured raw log sanitization patterns
_RAW_SSH_FOR_RE = re.compile(
    r"((?:Failed|Accepted)\s+\S+\s+for\s+(?:invalid user\s+)?)(\S+)(\s+from\s+)(\S+)"
)
_RAW_SSH_INVALID_RE = re.compile(r"(Invalid user\s+)(\S+)(\s+from\s+)(\S+)")
_RAW_WEB_CLF_RE = re.compile(r"^(\S+)(\s+\S+\s+)(\S+)(\s+\[)")
_RAW_PAM_RHOST_RE = re.compile(r"(\brhost=)(\S+)")
_RAW_PAM_USER_RE = re.compile(r"(\b(?:user|ruser|logname)=)(\S+)")
_RAW_SUDO_USER_RE = re.compile(r"(sudo(?:\[\d+\])?:\s+)(\S+)(\s*:)")


def sanitize_csv_cell(value: Any) -> str:
    """Neutralize spreadsheet formula injection payloads in CSV exports."""
    text = str(value) if value is not None else ""
    if text and text[0] in _FORMULA_PREFIXES:
        return "'" + text
    return text


class Redactor:
    """Deterministic, context-aware redactor for IP addresses and usernames."""

    def __init__(self, enabled: bool = False) -> None:
        self.enabled = enabled
        self._ip_map: dict[str, str] = {}
        self._user_map: dict[str, str] = {}

    def ip(self, value: str) -> str:
        if not self.enabled or not value or value == "-":
            return value
        if value not in self._ip_map:
            self._ip_map[value] = f"[REDACTED_IP_{len(self._ip_map) + 1}]"
        return self._ip_map[value]

    def user(self, value: str) -> str:
        if not self.enabled or not value or value == "-":
            return value
        if value not in self._user_map:
            self._user_map[value] = f"[REDACTED_USER_{len(self._user_map) + 1}]"
        return self._user_map[value]

    def preregister(
        self,
        alerts: Sequence[Alert] = (),
        incidents: Sequence[IncidentRecord] = (),
    ) -> None:
        """Register IPs and usernames in deterministic order for cross-format consistency."""
        if not self.enabled:
            return
        sorted_alerts = sorted(
            alerts,
            key=lambda x: (-SEVERITY_ORDER.get(x.severity, 0), x.alert_id, x.source_ip),
        )
        for a in sorted_alerts:
            self.ip(a.source_ip)
            for u in sorted(a.affected_users):
                self.user(u)
        for inc in sorted(incidents, key=lambda i: i.incident_id):
            self.ip(inc.source_ip)
            for u in sorted(inc.affected_users):
                self.user(u)

    def _replace_ips_in_text(self, text: str, ips: Sequence[str]) -> str:
        valid_ips = sorted({i for i in ips if i and i != "-"}, key=len, reverse=True)
        if not valid_ips:
            return text
        # Single-pass boundary-aware IP replacement so tokens are never re-matched
        parts = []
        for ip in valid_ips:
            esc = re.escape(ip)
            if ":" in ip:
                parts.append(rf"(?<![0-9A-Fa-f:]){esc}(?![0-9A-Fa-f:])")
            else:
                parts.append(rf"(?<![\d.]){esc}(?![\d.])")
        pattern = re.compile("|".join(parts))
        return pattern.sub(lambda m: self.ip(m.group(0)), text)

    def text(self, raw: str, ips: Sequence[str] = (), users: Sequence[str] = ()) -> str:
        """Context-aware redaction of IPs and usernames in prose (rationale/notes).

        Never performs bare substring replacement for usernames, preserving timestamps,
        numeric counts, and ordinary English words.
        """
        if not self.enabled or not raw:
            return raw

        out = self._replace_ips_in_text(raw, ips)

        user_set = {u for u in users if u and u != "-"}
        if not user_set:
            return out

        # 1. Quoted usernames: 'alice', '10', 'in'
        out = _QUOTED_TOKEN_RE.sub(
            lambda m: f"'{self.user(m.group(1))}'" if m.group(1) in user_set else m.group(0),
            out,
        )

        # 2. Explicit labeled user contexts: "for invalid user X", "user=X", etc.
        def _repl_labeled(m: re.Match[str]) -> str:
            tok = m.group(3)
            stripped_tok = tok.rstrip(".,;:)")
            suffix = tok[len(stripped_tok):]
            if stripped_tok in user_set:
                return f"{m.group(1)}{m.group(2)}{self.user(stripped_tok)}{suffix}"
            return m.group(0)

        out = _LABELED_USER_RE.sub(_repl_labeled, out)

        # 3. Parenthetical username lists: "usernames (admin, 1, root...)"
        def _repl_list(m: re.Match[str]) -> str:
            inner = m.group(2)
            has_ellipsis = inner.endswith("...")
            body = inner[:-3] if has_ellipsis else inner
            items = [part.strip() for part in body.split(",")]
            redacted_items = [self.user(it) if it in user_set else it for it in items]
            joined = ", ".join(redacted_items) + ("..." if has_ellipsis else "")
            return f"{m.group(1)}{joined}{m.group(3)}"

        out = _USER_LIST_PAREN_RE.sub(_repl_list, out)
        return out


def sanitize_raw_evidence(ev: NormalizedEvent, redactor: Redactor) -> str:
    """Safely redact raw log evidence; omit if reliable sanitization is not possible."""
    if not redactor.enabled:
        return ev.raw_message

    fmt = ev.log_format
    raw = ev.raw_message

    if fmt == "ssh_auth":
        sanitized = _RAW_SSH_FOR_RE.sub(
            lambda m: f"{m.group(1)}{redactor.user(m.group(2))}{m.group(3)}{redactor.ip(m.group(4))}",
            raw,
        )
        sanitized = _RAW_SSH_INVALID_RE.sub(
            lambda m: f"{m.group(1)}{redactor.user(m.group(2))}{m.group(3)}{redactor.ip(m.group(4))}",
            sanitized,
        )
    elif fmt == "syslog":
        sanitized = _RAW_PAM_RHOST_RE.sub(
            lambda m: f"{m.group(1)}{redactor.ip(m.group(2))}",
            raw,
        )
        sanitized = _RAW_PAM_USER_RE.sub(
            lambda m: f"{m.group(1)}{redactor.user(m.group(2))}",
            sanitized,
        )
        sanitized = _RAW_SUDO_USER_RE.sub(
            lambda m: f"{m.group(1)}{redactor.user(m.group(2))}{m.group(3)}",
            sanitized,
        )
    elif fmt in ("apache_access", "nginx_access"):
        sanitized = _RAW_WEB_CLF_RE.sub(
            lambda m: f"{redactor.ip(m.group(1))}{m.group(2)}{redactor.user(m.group(3))}{m.group(4)}",
            raw,
        )
    else:
        return "[Raw log evidence omitted under redaction policy; see structured fields above.]"

    # Verify source IP did not remain unredacted elsewhere in the line
    if ev.source_ip and ev.source_ip != "-":
        if ":" in ev.source_ip:
            ip_re = re.compile(rf"(?<![0-9A-Fa-f:]){re.escape(ev.source_ip)}(?![0-9A-Fa-f:])")
        else:
            ip_re = re.compile(rf"(?<![\d.]){re.escape(ev.source_ip)}(?![\d.])")
        if ip_re.search(sanitized):
            return "[Raw log evidence omitted under redaction policy; see structured fields above.]"

    return sanitized


def _safe_pdf_text(text: Any) -> str:
    """Sanitize text for FPDF core fonts (latin-1 safe, no control chars)."""
    s = str(text or "")
    s = s.replace("\u2192", "->").replace("\u2014", "--").replace("\u2013", "-")
    return s.encode("latin-1", errors="replace").decode("latin-1")


def alerts_to_dataframe(
    alerts: Sequence[Alert],
    redact: bool = False,
    redactor: Redactor | None = None,
) -> pd.DataFrame:
    """Convert Alert objects to a structured DataFrame for display and export."""
    if redactor is None:
        redactor = Redactor(enabled=redact)
        redactor.preregister(alerts=alerts)

    cols = [
        "alert_id",
        "rule_id",
        "rule_name",
        "severity",
        "source_ip",
        "time_window",
        "evidence_count",
        "affected_users",
        "mitre_technique",
        "rationale",
        "suggested_action",
    ]
    if not alerts:
        return pd.DataFrame(columns=cols)

    rows = []
    for a in alerts:
        users = [redactor.user(u) for u in a.affected_users]
        mitre = f"{a.mitre_technique_id} ({a.mitre_technique_name})" if a.mitre_technique_id else "-"
        rows.append(
            {
                "alert_id": a.alert_id,
                "rule_id": a.rule_id,
                "rule_name": a.rule_name,
                "severity": a.severity,
                "source_ip": redactor.ip(a.source_ip),
                "time_window": a.time_window,
                "evidence_count": a.evidence_count,
                "affected_users": ", ".join(users),
                "mitre_technique": mitre,
                "rationale": redactor.text(a.rationale, [a.source_ip], a.affected_users),
                "suggested_action": a.suggested_action,
            }
        )
    return pd.DataFrame(rows)


def alerts_to_safe_csv(
    alerts: Sequence[Alert],
    redact: bool = False,
    redactor: Redactor | None = None,
) -> str:
    """Serialize alerts to CSV with formula-injection neutralization on every cell."""
    df = alerts_to_dataframe(alerts, redact=redact, redactor=redactor)
    safe_df = df.map(sanitize_csv_cell) if hasattr(df, "map") else df.applymap(sanitize_csv_cell)
    buffer = io.StringIO()
    safe_df.to_csv(buffer, index=False)
    return buffer.getvalue()


def alerts_to_json(
    alerts: Sequence[Alert],
    redact: bool = False,
    source_name: str = "",
    file_sha256: str = "",
    incidents: Sequence[IncidentRecord] = (),
    parse_result: ParseResult | None = None,
    redactor: Redactor | None = None,
) -> str:
    """Serialize alerts (and optional scope/incidents) to indented JSON."""
    if redactor is None:
        redactor = Redactor(enabled=redact)
        redactor.preregister(alerts=alerts, incidents=incidents)

    payload_alerts = [
        {
            "alert_id": a.alert_id,
            "rule_id": a.rule_id,
            "rule_name": a.rule_name,
            "severity": a.severity,
            "source_ip": redactor.ip(a.source_ip),
            "window_start": a.window_start.isoformat(),
            "window_end": a.window_end.isoformat(),
            "time_window": a.time_window,
            "evidence_count": a.evidence_count,
            "affected_users": [redactor.user(u) for u in a.affected_users],
            "mitre_technique_id": a.mitre_technique_id,
            "mitre_technique_name": a.mitre_technique_name,
            "rationale": redactor.text(a.rationale, [a.source_ip], a.affected_users),
            "suggested_action": a.suggested_action,
        }
        for a in alerts
    ]

    # Preserve simple list structure when called with just alerts (backward compatible)
    if not source_name and not file_sha256 and not incidents and parse_result is None:
        return json.dumps(payload_alerts, indent=2)

    norm_meta: dict[str, Any] = {}
    if parse_result is not None:
        norm_meta = {
            "detected_format": parse_result.detected_format,
            "total_lines": parse_result.total_lines,
            "parsed_events": parse_result.parsed_count,
            "estimated_unique_auth_attempts": count_unique_auth_attempts(parse_result.events),
            "unsupported_records": parse_result.unsupported_count,
            "malformed_records": parse_result.malformed_count,
            "duplicates_removed": parse_result.duplicate_count,
            "yearless_syslog_events": parse_result.yearless_timestamp_count,
            "assumed_source_year": parse_result.assumed_year,
            "assumed_utc_offset_minutes": parse_result.assumed_utc_offset_minutes,
            "future_timestamp_count": parse_result.future_timestamp_count,
        }

    envelope = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "source_file": source_name,
        "file_sha256": file_sha256,
        "redacted": redactor.enabled,
        "ingestion_and_normalization": norm_meta,
        "alerts": payload_alerts,
        "incidents": [
            {
                "incident_id": inc.incident_id,
                "alert_id": inc.alert_id,
                "rule_id": inc.rule_id,
                "title": redactor.text(inc.title, [inc.source_ip], inc.affected_users),
                "severity": inc.severity,
                "status": inc.status,
                "source_ip": redactor.ip(inc.source_ip),
                "affected_users": [redactor.user(u) for u in inc.affected_users],
                "notes": redactor.text(inc.notes, [inc.source_ip], inc.affected_users),
                "remediation": inc.remediation,
                "created_at": inc.created_at,
                "updated_at": inc.updated_at,
            }
            for inc in incidents
        ],
    }
    return json.dumps(envelope, indent=2)


def events_to_dataframe(events: Sequence[NormalizedEvent]) -> pd.DataFrame:
    """Convert NormalizedEvent objects to a DataFrame sorted chronologically."""
    if not events:
        return pd.DataFrame(
            columns=[
                "timestamp",
                "log_format",
                "source_ip",
                "username",
                "event_type",
                "http_method",
                "http_path",
                "http_status",
                "raw_message",
            ]
        )
    rows = [
        {
            "timestamp": ev.timestamp,
            "log_format": ev.log_format,
            "source_ip": ev.source_ip,
            "username": ev.username,
            "event_type": ev.event_type,
            "http_method": ev.http_method,
            "http_path": ev.http_path,
            "http_status": ev.http_status,
            "raw_message": ev.raw_message,
        }
        for ev in sorted(events, key=lambda e: e.timestamp)
    ]
    return pd.DataFrame(rows)


class _CyberSentinelPDF(FPDF):
    """Custom FPDF document with header and numbered footer."""

    def header(self) -> None:
        self.set_x(self.l_margin)
        self.set_font("Helvetica", "B", 9)
        self.set_text_color(100, 116, 139)
        self.cell(self.epw, 6, "CyberSentinel V3 | Security Log Analysis Report", align="L")
        self.ln(8)

    def footer(self) -> None:
        self.set_y(-15)
        self.set_x(self.l_margin)
        self.set_font("Helvetica", "I", 8)
        self.set_text_color(100, 116, 139)
        self.cell(
            self.epw,
            8,
            f"Confidential - Local SOC Analysis | Page {self.page_no()}/{{nb}}",
            align="C",
        )


def generate_pdf_report(
    source_name: str,
    parse_result: ParseResult,
    alerts: Sequence[Alert],
    incidents: Sequence[IncidentRecord] = (),
    redact_sensitive: bool = False,
    redactor: Redactor | None = None,
) -> bytes:
    """Generate a structured, multi-section PDF security report with safe wrapping."""
    if redactor is None:
        redactor = Redactor(enabled=redact_sensitive)
        redactor.preregister(alerts=alerts, incidents=incidents)

    pdf = _CyberSentinelPDF()
    pdf.set_margins(left=15, top=15, right=15)
    pdf.alias_nb_pages()
    pdf.set_auto_page_break(auto=True, margin=18)
    pdf.add_page()

    def ensure_space(needed_mm: float) -> None:
        if pdf.get_y() + needed_mm > pdf.page_break_trigger:
            pdf.add_page()

    def section_heading(title: str) -> None:
        ensure_space(42)
        pdf.ln(3)
        pdf.set_x(pdf.l_margin)
        pdf.set_font("Helvetica", "B", 12)
        pdf.set_text_color(15, 23, 42)
        pdf.multi_cell(pdf.epw, 7, _safe_pdf_text(title))
        pdf.set_draw_color(45, 155, 145)
        pdf.line(pdf.l_margin, pdf.get_y(), pdf.w - pdf.r_margin, pdf.get_y())
        pdf.ln(3)

    def body_text(text: str) -> None:
        pdf.set_x(pdf.l_margin)
        pdf.set_font("Helvetica", "", 9.5)
        pdf.set_text_color(30, 41, 59)
        pdf.multi_cell(pdf.epw, 5.2, _safe_pdf_text(text), wrapmode=WrapMode.WORD)
        pdf.ln(1)

    # Title Banner
    pdf.set_x(pdf.l_margin)
    pdf.set_font("Helvetica", "B", 17)
    pdf.set_text_color(12, 21, 32)
    pdf.multi_cell(pdf.epw, 9, "CyberSentinel Security Investigation Report")
    pdf.set_x(pdf.l_margin)
    pdf.set_font("Helvetica", "", 9.5)
    pdf.set_text_color(71, 85, 105)
    generated_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    pdf.multi_cell(
        pdf.epw,
        5.5,
        _safe_pdf_text(
            f"Generated: {generated_str} | Redaction: {'Enabled' if redactor.enabled else 'Disabled'}"
        ),
    )
    pdf.ln(3)

    # 1. Executive Summary
    section_heading("1. Executive Summary")
    sev_counts = {s: 0 for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW")}
    for a in alerts:
        sev_counts[a.severity] = sev_counts.get(a.severity, 0) + 1
    unique_ips = len({a.source_ip for a in alerts})
    unique_attempts = count_unique_auth_attempts(parse_result.events)
    body_text(
        f"Analysis of '{source_name}' ({parse_result.detected_format}) processed "
        f"{parse_result.parsed_count} normalized security events (estimated {unique_attempts} "
        f"unique authentication/access attempts) from {parse_result.total_lines} non-empty lines. "
        f"Correlation produced {len(alerts)} alert(s) across {unique_ips} unique flagged source IP(s) "
        f"(CRITICAL: {sev_counts['CRITICAL']}, HIGH: {sev_counts['HIGH']}, "
        f"MEDIUM: {sev_counts['MEDIUM']}, LOW: {sev_counts['LOW']}). "
        f"Alerts represent indicators of suspicious activity, not confirmed compromise."
    )

    # 2. Scope, Fingerprint, Ingestion & Normalization Assumptions
    section_heading("2. Analysis Scope & Ingestion Statistics")
    coverage_pct = (
        (parse_result.parsed_count / parse_result.total_lines * 100.0)
        if parse_result.total_lines > 0
        else 0.0
    )
    yr_str = (
        f"Year: {parse_result.assumed_year}, UTC Offset: {parse_result.assumed_utc_offset_minutes:+d} min "
        f"({parse_result.yearless_timestamp_count} yearless event(s))"
        if parse_result.yearless_timestamp_count > 0 and parse_result.assumed_year is not None
        else "Explicit timestamps in source logs (no yearless syslog fallback used)"
    )
    scope_rows = [
        ("Source File", source_name),
        ("SHA-256 Fingerprint", parse_result.file_sha256 or "N/A"),
        ("Detected Format", parse_result.detected_format),
        ("Total Non-Empty Lines", str(parse_result.total_lines)),
        ("Parsed Events", f"{parse_result.parsed_count} ({coverage_pct:.1f}% line coverage)"),
        ("Est. Unique Attempts", str(unique_attempts)),
        ("Unsupported Records", str(parse_result.unsupported_count)),
        ("Malformed Records", str(parse_result.malformed_count)),
        ("Duplicates Removed", str(parse_result.duplicate_count)),
        ("Timestamp Assumptions", yr_str),
    ]
    label_w = 50.0
    val_w = pdf.epw - label_w
    for k, v in scope_rows:
        ensure_space(12)
        y_start = pdf.get_y()
        pdf.set_x(pdf.l_margin + label_w)
        pdf.set_font("Helvetica", "", 8.8)
        pdf.set_text_color(30, 41, 59)
        pdf.multi_cell(val_w, 5.5, _safe_pdf_text(v), border=1, wrapmode=WrapMode.CHAR)
        y_end = pdf.get_y()
        row_h = max(5.5, y_end - y_start)
        pdf.set_xy(pdf.l_margin, y_start)
        pdf.set_font("Helvetica", "B", 8.8)
        pdf.cell(label_w, row_h, _safe_pdf_text(k), border=1)
        pdf.set_y(y_end)

    if parse_result.future_timestamp_count > 0:
        pdf.ln(2)
        body_text(
            f"WARNING: {parse_result.future_timestamp_count} normalized timestamp(s) are later than "
            "the ingestion date. Verify the configured Source Year if analyzing a historical log."
        )

    # 3. Detection Methodology
    section_heading("3. Detection Methodology")
    body_text(
        "CyberSentinel applies deterministic, sliding-window correlation rules over chronologically "
        "sorted and deduplicated events. No statistical or black-box ML inference is used. "
        "Note: OpenSSH often logs both 'Invalid user' and 'Failed password for invalid user' for "
        "a single login attempt; event counts reflect normalized log lines while estimated unique "
        "attempts collapse paired messages within 5 seconds."
    )

    # 4. Identified Alerts & Supporting Evidence
    section_heading("4. Identified Security Alerts")
    if not alerts:
        body_text("No detection rules were triggered for the analyzed dataset.")
    else:
        sorted_alerts = sorted(alerts, key=lambda x: (-SEVERITY_ORDER.get(x.severity, 0), x.alert_id))
        for a in sorted_alerts:
            # Keep alert heading together with its metadata and rationale
            ensure_space(42)
            ip_disp = redactor.ip(a.source_ip)
            users_disp = ", ".join(redactor.user(u) for u in a.affected_users) or "-"

            pdf.set_x(pdf.l_margin)
            pdf.set_font("Helvetica", "B", 10)
            pdf.set_text_color(15, 23, 42)
            pdf.multi_cell(
                pdf.epw,
                5.8,
                _safe_pdf_text(f"[{a.severity}] {a.alert_id} | {a.rule_id} - {a.rule_name}"),
            )

            pdf.set_x(pdf.l_margin)
            pdf.set_font("Helvetica", "", 8.5)
            pdf.set_text_color(51, 65, 85)
            pdf.multi_cell(
                pdf.epw,
                4.8,
                _safe_pdf_text(
                    f"Source IP: {ip_disp} | Window: {a.time_window} | "
                    f"Evidence: {a.evidence_count} | Users: {users_disp}"
                ),
                wrapmode=WrapMode.WORD,
            )

            body_text(f"Rationale: {redactor.text(a.rationale, [a.source_ip], a.affected_users)}")
            body_text(f"Recommended Action: {a.suggested_action}")

            if a.evidence_events:
                pdf.set_font("Courier", "", 7.5)
                pdf.set_text_color(30, 41, 59)
                for ev in a.evidence_events[:3]:
                    ensure_space(10)
                    pdf.set_x(pdf.l_margin)
                    line_txt = sanitize_raw_evidence(ev, redactor)
                    pdf.multi_cell(
                        pdf.epw,
                        4.2,
                        _safe_pdf_text(f"  > {line_txt[:160]}"),
                        wrapmode=WrapMode.CHAR,
                    )
                if len(a.evidence_events) > 3:
                    pdf.set_x(pdf.l_margin)
                    pdf.multi_cell(
                        pdf.epw,
                        4.2,
                        _safe_pdf_text(
                            f"  ... ({len(a.evidence_events) - 3} additional evidence event(s))"
                        ),
                    )
            pdf.ln(2.5)

    # 5. MITRE ATT&CK Mappings
    section_heading("5. Relevant MITRE ATT&CK Mappings")
    seen_rules = sorted({a.rule_id for a in alerts})
    if not seen_rules:
        body_text("No MITRE ATT&CK techniques mapped (no alerts triggered).")
    else:
        for rid in seen_rules:
            m = get_mitre_mapping(rid)
            if m:
                ensure_space(28)
                body_text(
                    f"{rid} -> {m.technique_id}: {m.technique_name} ({m.tactic})\n"
                    f"Rationale: {m.detection_rationale}\n"
                    f"Limitation: {m.limitations}\n"
                    f"Reference: {m.reference_url}"
                )

    # 6. Incident Status, Notes & Remediation
    section_heading("6. Incident Management & Analyst Notes")
    if not incidents:
        body_text("No formal incidents have been recorded for this dataset.")
    else:
        for inc in incidents:
            ensure_space(28)
            ip_disp = redactor.ip(inc.source_ip)
            title_disp = redactor.text(inc.title, [inc.source_ip], inc.affected_users)
            notes_disp = redactor.text(inc.notes, [inc.source_ip], inc.affected_users) or "None"
            body_text(
                f"{inc.incident_id} [{inc.status} | {inc.severity}] - {title_disp} (IP: {ip_disp})\n"
                f"Notes: {notes_disp}\n"
                f"Remediation: {inc.remediation or 'None'}\n"
                f"Updated: {inc.updated_at}"
            )

    # 7. Known Limitations
    section_heading("7. Known Limitations")
    body_text(
        "- RFC 3164 syslog timestamps omit year and timezone; UTC normalization relies on explicit analyst assumptions.\n"
        "- Batch file analysis only; does not correlate across separate uploads or live network telemetry.\n"
        "- Rule-based alerts and heuristic risk scores indicate suspicious patterns, not confirmed compromise.\n"
        "- Optional external IP reputation (if enabled) reflects third-party community reports and approximate metadata."
    )

    output = pdf.output()
    return bytes(output)
