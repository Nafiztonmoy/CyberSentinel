"""Security Overview page for CyberSentinel V3."""

from __future__ import annotations

import altair as alt
import pandas as pd
import streamlit as st

from config import FAILURE_EVENT_TYPES
from database import IncidentRecord
from detection_engine import Alert
from log_parser import NormalizedEvent, ParseResult, count_unique_auth_attempts
from ui.styles import render_empty_state


def render_overview_page(
    parse_result: ParseResult | None,
    events: list[NormalizedEvent],
    alerts: list[Alert],
    incidents: list[IncidentRecord],
    source_name: str,
) -> None:
    st.subheader("Security Overview")

    if parse_result is None or not events:
        render_empty_state(
            "No Security Logs Ingested",
            "CyberSentinel operates exclusively on user-provided security logs. "
            "Navigate to Log Ingestion (or use the sidebar quick uploader) to upload "
            "an authorized SSH, Syslog, Apache, Nginx, CSV, or JSON log file. "
            "No sample data, alerts, or metrics are generated automatically.",
        )
        col_a, col_b, col_c = st.columns(3)
        col_a.info("**Supported Formats**\nSSH/Auth, Syslog, Apache, Nginx, CSV, JSON")
        col_b.info("**Detection Engine**\n8 sliding-window rules + MITRE ATT&CK")
        col_c.info("**Privacy Posture**\n100% local processing; SQLite incident tracking")
        return

    st.caption(
        f"Active dataset: `{source_name}` | Format: `{parse_result.detected_format}` | "
        f"SHA-256: `{parse_result.file_sha256[:16]}...` | "
        "Alerts indicate suspicious patterns, not confirmed compromise."
    )

    for w in parse_result.warnings:
        st.warning(w)

    if parse_result.yearless_timestamp_count > 0 and parse_result.assumed_year is not None:
        st.info(
            f"Timestamp normalization assumption: {parse_result.yearless_timestamp_count} yearless "
            f"syslog event(s) normalized using explicit Source Year **{parse_result.assumed_year}** "
            f"and UTC offset **{parse_result.assumed_utc_offset_minutes:+d} min**."
        )

    failure_count = sum(1 for ev in events if ev.event_type in FAILURE_EVENT_TYPES)
    unique_attempts = count_unique_auth_attempts(events)
    flagged_ips = len({a.source_ip for a in alerts})
    open_incidents = sum(1 for inc in incidents if inc.status in ("Open", "Investigating"))

    m1, m2, m3, m4, m5, m6 = st.columns(6)
    m1.metric("Parsed Events", len(events))
    m2.metric("Est. Unique Attempts", unique_attempts)
    m3.metric("Failed Auth Events", failure_count)
    m4.metric("Correlated Alerts", len(alerts))
    m5.metric("Unique Flagged IPs", flagged_ips)
    m6.metric("Open Incidents", open_incidents)

    events_df = pd.DataFrame(
        [
            {
                "timestamp": ev.timestamp,
                "event_type": ev.event_type,
                "source_ip": ev.source_ip,
            }
            for ev in events
        ]
    )

    st.divider()
    c1, c2 = st.columns([2, 1])

    with c1:
        st.markdown("#### Activity Timeline (UTC)")
        timeline = (
            events_df.assign(minute=events_df["timestamp"].dt.floor("min"))
            .groupby(["minute", "event_type"])
            .size()
            .reset_index(name="count")
        )
        chart_tl = (
            alt.Chart(timeline)
            .mark_bar()
            .encode(
                x=alt.X("minute:T", title="UTC Time"),
                y=alt.Y("count:Q", title="Events"),
                color=alt.Color("event_type:N", title="Event Type"),
                tooltip=["minute:T", "event_type:N", "count:Q"],
            )
            .properties(height=270)
        )
        st.altair_chart(chart_tl, use_container_width=True)

    with c2:
        st.markdown("#### Event Type Distribution")
        type_counts = (
            events_df["event_type"]
            .value_counts()
            .reset_index()
        )
        type_counts.columns = ["event_type", "count"]
        chart_types = (
            alt.Chart(type_counts)
            .mark_bar(color="#5EEAD4")
            .encode(
                x=alt.X("count:Q", title="Count"),
                y=alt.Y("event_type:N", sort="-x", title=""),
                tooltip=["event_type:N", "count:Q"],
            )
            .properties(height=270)
        )
        st.altair_chart(chart_types, use_container_width=True)

    c3, c4, c5 = st.columns(3)

    with c3:
        st.markdown("#### Threat Severity Distribution")
        if alerts:
            sev_order = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
            sev_counts = pd.Series([a.severity for a in alerts]).value_counts()
            sev_df = pd.DataFrame(
                {"Severity": sev_order, "Alerts": [int(sev_counts.get(s, 0)) for s in sev_order]}
            )
            sev_colors = alt.Scale(
                domain=sev_order,
                range=["#EF4444", "#F97316", "#EAB308", "#5EEAD4"],
            )
            chart_sev = (
                alt.Chart(sev_df)
                .mark_bar()
                .encode(
                    x=alt.X("Alerts:Q", title="Alerts"),
                    y=alt.Y("Severity:N", sort=sev_order, title=""),
                    color=alt.Color("Severity:N", scale=sev_colors, legend=None),
                    tooltip=["Severity:N", "Alerts:Q"],
                )
                .properties(height=220)
            )
            st.altair_chart(chart_sev, use_container_width=True)
        else:
            st.info("No alerts triggered for this dataset.")

    with c4:
        st.markdown("#### Frequently Flagged Source IPs")
        if alerts:
            ip_df = (
                pd.Series([a.source_ip for a in alerts])
                .value_counts()
                .head(8)
                .reset_index()
            )
            ip_df.columns = ["source_ip", "alerts"]
            chart_ips = (
                alt.Chart(ip_df)
                .mark_bar(color="#38BDF8")
                .encode(
                    x=alt.X("alerts:Q", title="Alerts"),
                    y=alt.Y("source_ip:N", sort="-x", title=""),
                    tooltip=["source_ip:N", "alerts:Q"],
                )
                .properties(height=220)
            )
            st.altair_chart(chart_ips, use_container_width=True)
        else:
            st.info("No flagged IP addresses.")

    with c5:
        st.markdown("#### Detection Rule Activity")
        if alerts:
            rule_df = (
                pd.Series([a.rule_id for a in alerts])
                .value_counts()
                .reset_index()
            )
            rule_df.columns = ["rule_id", "alerts"]
            chart_rules = (
                alt.Chart(rule_df)
                .mark_bar(color="#2DD4BF")
                .encode(
                    x=alt.X("alerts:Q", title="Alerts"),
                    y=alt.Y("rule_id:N", sort="-x", title=""),
                    tooltip=["rule_id:N", "alerts:Q"],
                )
                .properties(height=220)
            )
            st.altair_chart(chart_rules, use_container_width=True)
        else:
            st.info("No detection rules triggered.")
