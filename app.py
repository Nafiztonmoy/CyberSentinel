"""CyberSentinel V3 — Security Log Analysis & Threat Investigation Platform."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import os
from pathlib import Path
from typing import Any

import streamlit as st

from config import (
    DEFAULT_DETECTION_CONFIG,
    DEFAULT_RISK_WEIGHTS,
    SUPPORTED_LOG_FORMATS,
    DetectionConfig,
    ParserConfig,
    RiskWeightsConfig,
)
from database import CyberSentinelDB
from detection_engine import Alert, run_detection
from log_parser import (
    ParseResult,
    UploadSizeError,
    UploadValidationError,
    parse_log_bytes,
)
from reports import (  # Re-exported for backward compatibility with tests
    alerts_to_dataframe,
    alerts_to_json,
    alerts_to_safe_csv,
    events_to_dataframe,
    sanitize_csv_cell,
)
from ui.detection import render_detection_page
from ui.events import render_events_page
from ui.incidents import render_incidents_page
from ui.ingestion import render_ingestion_page
from ui.ip_intel import render_ip_intel_page
from ui.overview import render_overview_page
from ui.reports import render_reports_page
from ui.rules import render_rules_page
from ui.settings import render_settings_page
from ui.styles import inject_soc_styles

NAV_PAGES: tuple[str, ...] = (
    "Security Overview",
    "Log Ingestion",
    "Threat Detection",
    "Event Explorer",
    "IP Intelligence",
    "Incident Management",
    "Detection Rules",
    "Reports",
    "Settings",
)


def _resolve_api_key() -> str:
    session_key = st.session_state.get("session_abuseipdb_key", "").strip()
    if session_key:
        return session_key
    env_key = os.environ.get("ABUSEIPDB_API_KEY", "").strip()
    if env_key:
        return env_key
    try:
        return str(st.secrets.get("ABUSEIPDB_API_KEY", "")).strip()
    except Exception:
        return ""


def _clear_dataset() -> None:
    for k in ("active_parse_result", "active_source_name", "active_dataset_id", "uploader_key_bump"):
        if k == "uploader_key_bump":
            st.session_state[k] = st.session_state.get(k, 0) + 1
        else:
            st.session_state.pop(k, None)


def _ingest_uploaded_file(
    uploaded_file: Any,
    parser_config: ParserConfig,
    db: CyberSentinelDB,
) -> tuple[ParseResult | None, str, str | None]:
    if uploaded_file is None:
        return (
            st.session_state.get("active_parse_result"),
            st.session_state.get("active_source_name", ""),
            st.session_state.get("active_dataset_id"),
        )

    safe_name = Path(uploaded_file.name).name
    payload = uploaded_file.getvalue()

    try:
        result = parse_log_bytes(payload, config=parser_config, filename=safe_name)
    except (UploadSizeError, UploadValidationError) as exc:
        st.sidebar.error(str(exc))
        return None, safe_name, None
    except Exception:
        st.sidebar.error("Failed to parse the uploaded file safely. Verify its encoding and format.")
        return None, safe_name, None

    dataset_id = result.file_sha256
    db.upsert_dataset(
        dataset_id=dataset_id,
        filename=safe_name,
        file_sha256=result.file_sha256,
        log_format=result.detected_format,
        total_lines=result.total_lines,
        parsed_count=result.parsed_count,
        skipped_count=result.skipped_count,
        duplicate_count=result.duplicate_count,
    )

    st.session_state["active_parse_result"] = result
    st.session_state["active_source_name"] = safe_name
    st.session_state["active_dataset_id"] = dataset_id
    return result, safe_name, dataset_id


def main() -> None:
    st.set_page_config(
        page_title="CyberSentinel V3 | Security Operations Platform",
        page_icon="🛡️",
        layout="wide",
    )
    inject_soc_styles()

    db = CyberSentinelDB()
    detection_config: DetectionConfig = st.session_state.get("detection_config", DEFAULT_DETECTION_CONFIG)
    risk_weights: RiskWeightsConfig = st.session_state.get("risk_weights", DEFAULT_RISK_WEIGHTS)
    ext_enabled: bool = st.session_state.get("external_lookup_enabled", False)

    st.markdown(
        '<div class="workspace-kicker">SECURITY OPERATIONS / LOCAL INVESTIGATION PLATFORM</div>',
        unsafe_allow_html=True,
    )
    st.title("CyberSentinel V3")
    st.caption("Multi-format log analysis, sliding-window threat correlation & SQLite incident workspace")

    with st.sidebar:
        st.markdown("### Navigation")
        active_page = st.radio("Workspace", options=NAV_PAGES, label_visibility="collapsed")
        st.divider()

        st.markdown("### Log Ingestion")
        bump = st.session_state.get("uploader_key_bump", 0)
        uploaded_file = st.file_uploader(
            "Upload Security Log (max 5 MB)",
            type=["log", "txt", "csv", "json", "ndjson", "jsonl"],
            key=f"log_uploader_{bump}",
        )
        selected_format = st.selectbox(
            "Log Format",
            options=list(SUPPORTED_LOG_FORMATS.keys()),
            format_func=lambda k: SUPPORTED_LOG_FORMATS[k],
            index=0,
        )
        with st.expander("Timestamp Normalization (Required for Yearless Syslog)", expanded=True):
            year = st.number_input(
                "Explicit Source Year",
                min_value=1970,
                max_value=2100,
                value=datetime.now(timezone.utc).year,
                help="RFC 3164 syslog lines omit the year. Set this to the dataset's actual year.",
            )
            offset = st.number_input(
                "Source UTC offset (minutes)",
                min_value=-720,
                max_value=840,
                value=0,
                step=15,
            )
            st.caption("Explicit ISO-8601/CLF offsets take precedence. Historical yearless logs are not guessed.")

        parser_config = ParserConfig(
            default_year=int(year),
            assumed_timezone=timezone(timedelta(minutes=int(offset))),
            log_format=selected_format,
        )

    parse_result, source_name, dataset_id = _ingest_uploaded_file(uploaded_file, parser_config, db)
    events = parse_result.events if parse_result is not None else []
    has_data = parse_result is not None and len(events) > 0

    all_alerts: list[Alert] = run_detection(events, detection_config) if has_data else []

    # Sidebar Analyst Filters when data is loaded
    filtered_events = events
    filtered_alerts = all_alerts

    if has_data:
        with st.sidebar:
            st.divider()
            st.markdown("### Analyst Filters")
            selected_severities = st.multiselect(
                "Alert Severity",
                options=["CRITICAL", "HIGH", "MEDIUM", "LOW"],
                default=["CRITICAL", "HIGH", "MEDIUM", "LOW"],
            )
            ip_query = st.text_input("Source IP contains", value="").strip()

            timestamps = [ev.timestamp.date() for ev in events]
            min_date, max_date = min(timestamps), max(timestamps)
            date_range = st.date_input(
                "UTC Date Range",
                value=(min_date, max_date),
                min_value=min_date,
                max_value=max_date,
                key=f"date-{dataset_id}-{year}-{offset}",
            )

        if isinstance(date_range, (tuple, list)) and len(date_range) == 2:
            start_date, end_date = date_range
        elif isinstance(date_range, (tuple, list)) and date_range:
            start_date = end_date = date_range[0]
        else:
            start_date = end_date = date_range or min_date

        filtered_events = [
            ev
            for ev in events
            if start_date <= ev.timestamp.date() <= end_date
            and (not ip_query or ip_query.lower() in ev.source_ip.lower())
        ]
        filtered_alerts = [
            a
            for a in all_alerts
            if a.severity in selected_severities
            and (not ip_query or ip_query.lower() in a.source_ip.lower())
            and (a.window_end.date() >= start_date and a.window_start.date() <= end_date)
        ]

    dataset_incidents = db.list_incidents(dataset_id=dataset_id) if dataset_id else []
    api_key = _resolve_api_key()

    if active_page == "Security Overview":
        render_overview_page(parse_result, filtered_events, filtered_alerts, dataset_incidents, source_name)
    elif active_page == "Log Ingestion":
        render_ingestion_page(parse_result, source_name, db, _clear_dataset)
    elif active_page == "Threat Detection":
        render_detection_page(filtered_alerts, dataset_id or "", db, has_data)
    elif active_page == "Event Explorer":
        render_events_page(filtered_events, has_data)
    elif active_page == "IP Intelligence":
        render_ip_intel_page(filtered_events, filtered_alerts, db, risk_weights, ext_enabled, api_key)
    elif active_page == "Incident Management":
        render_incidents_page(dataset_id, source_name, db)
    elif active_page == "Detection Rules":
        render_rules_page(detection_config)
    elif active_page == "Reports":
        render_reports_page(parse_result, filtered_alerts, dataset_incidents, source_name)
    elif active_page == "Settings":
        render_settings_page(risk_weights, db)


if __name__ == "__main__":
    main()
