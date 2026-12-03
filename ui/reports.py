"""Reports export page (PDF, CSV, JSON) for CyberSentinel V3."""

from __future__ import annotations

import streamlit as st

from database import IncidentRecord
from detection_engine import Alert
from log_parser import ParseResult
from reports import (
    Redactor,
    alerts_to_json,
    alerts_to_safe_csv,
    generate_pdf_report,
)
from ui.styles import render_empty_state


def render_reports_page(
    parse_result: ParseResult | None,
    alerts: list[Alert],
    incidents: list[IncidentRecord],
    source_name: str,
) -> None:
    st.subheader("Security Reports & Exports")

    if parse_result is None:
        render_empty_state(
            "No Analysis Available for Reporting",
            "Upload and analyze a security log file first. Reports are generated exclusively "
            "from actual ingested events, correlated alerts, and SQLite incident records.",
        )
        return

    st.caption(
        f"Report Scope: `{source_name}` | SHA-256: `{parse_result.file_sha256[:16]}...` | "
        f"Alerts: {len(alerts)} | Incidents: {len(incidents)}"
    )

    redact = st.checkbox(
        "Redact IP addresses and usernames in exported reports",
        value=True,
        key=f"redact_export_{parse_result.file_sha256[:12]}",
        help="Replaces IP addresses and usernames with deterministic [REDACTED_IP_N] and [REDACTED_USER_N] tokens.",
    )
    st.caption(f"Current Export Redaction Mode: **{'Enabled' if redact else 'Disabled'}**")

    shared_redactor = Redactor(enabled=redact)
    shared_redactor.preregister(alerts=alerts, incidents=incidents)

    pdf_bytes = generate_pdf_report(
        source_name=source_name,
        parse_result=parse_result,
        alerts=alerts,
        incidents=incidents,
        redact_sensitive=redact,
        redactor=shared_redactor,
    )
    csv_data = alerts_to_safe_csv(alerts, redact=redact, redactor=shared_redactor)
    json_data = alerts_to_json(
        alerts,
        redact=redact,
        source_name=source_name,
        file_sha256=parse_result.file_sha256,
        incidents=incidents,
        parse_result=parse_result,
        redactor=shared_redactor,
    )

    scope_key = f"{parse_result.file_sha256[:12]}_{'redacted' if redact else 'full'}"
    suffix = "_redacted" if redact else ""

    c1, c2, c3 = st.columns(3)
    with c1:
        st.download_button(
            label="Download PDF Report",
            data=pdf_bytes,
            file_name=f"cybersentinel_report{suffix}.pdf",
            mime="application/pdf",
            type="primary",
            use_container_width=True,
            key=f"dl_pdf_{scope_key}",
        )
    with c2:
        st.download_button(
            label="Download Alerts CSV",
            data=csv_data,
            file_name=f"cybersentinel_alerts{suffix}.csv",
            mime="text/csv",
            use_container_width=True,
            key=f"dl_csv_{scope_key}",
        )
    with c3:
        st.download_button(
            label="Download Investigation JSON",
            data=json_data,
            file_name=f"cybersentinel_report{suffix}.json",
            mime="application/json",
            use_container_width=True,
            key=f"dl_json_{scope_key}",
        )

    st.divider()
    st.markdown("#### Included PDF Report Sections")
    st.markdown(
        "1. Executive Summary & Threat Severity Counts\n"
        "2. Analysis Scope, SHA-256 Fingerprint & Ingestion Statistics\n"
        "3. Detection Methodology\n"
        "4. Identified Alerts & Supporting Raw Log Evidence\n"
        "5. MITRE ATT&CK Technique Mappings & Limitations\n"
        "6. SQLite Incident Status, Analyst Notes & Remediation\n"
        "7. Known Limitations"
    )
