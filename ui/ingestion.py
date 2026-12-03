"""Log Ingestion page for CyberSentinel V3."""

from __future__ import annotations

from datetime import datetime, timezone
import streamlit as st

from config import SUPPORTED_LOG_FORMATS
from database import CyberSentinelDB
from log_parser import ParseResult
from ui.styles import render_empty_state


def render_ingestion_page(
    parse_result: ParseResult | None,
    source_name: str,
    db: CyberSentinelDB,
    on_clear_dataset: callable,
) -> None:
    st.subheader("Log Ingestion & Normalization")
    st.caption(
        "Upload authorized security logs from the sidebar or inspect ingestion diagnostics below. "
        "Supported formats: Linux/OpenSSH auth, Syslog (PAM/sudo), Apache/Nginx access logs, CSV, and JSON/NDJSON."
    )

    if parse_result is None:
        render_empty_state(
            "Awaiting Log Upload",
            "Use the Log Ingestion uploader in the left sidebar to load a log file (up to 5 MB). "
            "CyberSentinel validates file extensions, computes a SHA-256 fingerprint, normalizes "
            "timestamps to UTC, and reports all skipped or malformed lines.",
        )
    else:
        c1, c2, c3, c4, c5 = st.columns(5)
        c1.metric("Total Non-Empty Lines", parse_result.total_lines)
        c2.metric("Parsed Events", parse_result.parsed_count)
        c3.metric("Unsupported Records", parse_result.unsupported_count)
        c4.metric("Malformed Records", parse_result.malformed_count)
        c5.metric("Duplicates Removed", parse_result.duplicate_count)

        coverage_pct = (
            (parse_result.parsed_count / parse_result.total_lines * 100.0)
            if parse_result.total_lines > 0
            else 0.0
        )
        yr_note = (
            f"Year {parse_result.assumed_year}, UTC {parse_result.assumed_utc_offset_minutes:+d} min "
            f"({parse_result.yearless_timestamp_count} yearless event(s))"
            if parse_result.yearless_timestamp_count > 0 and parse_result.assumed_year is not None
            else "Explicit timestamps in source logs"
        )

        st.markdown("#### Dataset Fingerprint & Metadata")
        st.code(
            f"Filename        : {source_name}\n"
            f"Detected Format : {SUPPORTED_LOG_FORMATS.get(parse_result.detected_format, parse_result.detected_format)}\n"
            f"Parsing Coverage: {parse_result.parsed_count}/{parse_result.total_lines} ({coverage_pct:.1f}%)\n"
            f"Timestamp Norm. : {yr_note}\n"
            f"SHA-256         : {parse_result.file_sha256}\n"
            f"Ingested (UTC)  : {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}",
            language="text",
        )

        for w in parse_result.warnings:
            st.warning(w)

        if parse_result.error_reasons:
            with st.expander(f"Parsing Error Summary ({parse_result.skipped_count} skipped lines)", expanded=True):
                for reason, cnt in sorted(parse_result.error_reasons.items(), key=lambda x: -x[1]):
                    st.write(f"- `{reason}`: {cnt} line(s)")
                if parse_result.sample_errors:
                    st.markdown("**Sample Unparsed Lines (first 10):**")
                    st.code("\n".join(parse_result.sample_errors), language="text")

        if st.button("Unload Current Dataset", type="secondary"):
            on_clear_dataset()
            st.rerun()

    st.divider()
    st.markdown("#### Ingestion Limitations & Schema Notes")
    st.markdown(
        "- **RFC 3164 Timestamps:** Classic syslog timestamps (`Dec  2 10:15:01`) omit year and timezone; "
        "CyberSentinel applies the configured source year and UTC offset.\n"
        "- **Upload Cap:** Files are capped at 5 MB and validated against allowed extensions "
        "(`.log`, `.txt`, `.csv`, `.json`, `.ndjson`, `.jsonl`).\n"
        "- **Local Privacy:** Raw log lines stay in local session memory and are never transmitted externally."
    )

    datasets = db.list_datasets()
    if datasets:
        st.divider()
        st.markdown("#### Previously Recorded Dataset Metadata (SQLite)")
        st.dataframe(
            [
                {
                    "filename": d.filename,
                    "format": d.log_format,
                    "parsed": d.parsed_count,
                    "skipped": d.skipped_count,
                    "sha256_prefix": d.file_sha256[:16],
                    "ingested_at": d.ingested_at,
                }
                for d in datasets
            ],
            use_container_width=True,
            hide_index=True,
        )
