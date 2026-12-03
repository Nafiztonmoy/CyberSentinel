"""Threat Detection & Alert Triage page for CyberSentinel V3."""

from __future__ import annotations

import html
import streamlit as st

from config import SEVERITY_ORDER
from database import CyberSentinelDB
from detection_engine import Alert
from mitre_attack import get_mitre_mapping
from reports import alerts_to_dataframe, events_to_dataframe
from ui.styles import render_empty_state, severity_badge_html


def render_detection_page(
    alerts: list[Alert],
    dataset_id: str,
    db: CyberSentinelDB,
    has_data: bool,
) -> None:
    st.subheader("Threat Detection & Alert Triage")

    if not has_data:
        render_empty_state(
            "No Dataset Loaded",
            "Upload a security log file to run sliding-window correlation rules and inspect alerts.",
        )
        return

    if not alerts:
        st.info(
            "No alerts match the active detection rules and filters. "
            "This does not establish that the system is secure."
        )
        return

    alerts_df = alerts_to_dataframe(alerts)
    st.dataframe(
        alerts_df[
            [
                "alert_id",
                "rule_id",
                "rule_name",
                "severity",
                "source_ip",
                "time_window",
                "evidence_count",
                "affected_users",
                "mitre_technique",
            ]
        ],
        use_container_width=True,
        hide_index=True,
    )

    st.divider()
    st.markdown("#### Selected-Alert Evidence & Triage")

    alert_options = {
        f"{a.alert_id} | {a.severity} | {a.rule_id} | {a.source_ip}": a
        for a in sorted(
            alerts,
            key=lambda x: (-SEVERITY_ORDER.get(x.severity, 0), x.alert_id),
        )
    }
    selected_label = st.selectbox("Select alert to inspect", options=list(alert_options.keys()))
    selected = alert_options[selected_label]

    safe_rule = html.escape(f"{selected.rule_id} - {selected.rule_name}")
    safe_ip = html.escape(selected.source_ip)
    safe_window = html.escape(selected.time_window)
    safe_users = html.escape(", ".join(selected.affected_users) or "-")

    st.markdown(
        f"{severity_badge_html(selected.severity)} "
        f"<strong>{safe_rule}</strong> | Source IP: <code>{safe_ip}</code> | "
        f"Window: <code>{safe_window}</code> | Users: <code>{safe_users}</code>",
        unsafe_allow_html=True,
    )

    t_col1, t_col2 = st.columns([3, 1])
    with t_col1:
        st.markdown(f"**Rationale:** {html.escape(selected.rationale)}")
        st.markdown(f"**Suggested Action:** {html.escape(selected.suggested_action)}")
    with t_col2:
        if st.button("Create Incident from Alert", type="primary", use_container_width=True):
            inc = db.create_incident(
                dataset_id=dataset_id,
                alert_id=selected.alert_id,
                rule_id=selected.rule_id,
                title=f"{selected.rule_id}: {selected.rule_name} ({selected.source_ip})",
                severity=selected.severity,
                source_ip=selected.source_ip,
                affected_users=selected.affected_users,
                notes=f"Created from {selected.alert_id}. {selected.rationale}",
                remediation=selected.suggested_action,
            )
            st.success(f"Created incident `{inc.incident_id}` in SQLite.")

    mitre = get_mitre_mapping(selected.rule_id)
    if mitre:
        with st.expander(f"MITRE ATT&CK Context: {mitre.technique_id} - {mitre.technique_name}", expanded=False):
            st.markdown(f"- **Technique:** `{mitre.technique_id}` — {mitre.technique_name}")
            st.markdown(f"- **Tactic:** {mitre.tactic}")
            st.markdown(f"- **Detection Rationale:** {mitre.detection_rationale}")
            st.markdown(f"- **Mapping Limitations:** {mitre.limitations}")
            st.markdown(f"- **Reference:** [{mitre.reference_url}]({mitre.reference_url})")

    st.markdown("**Supporting Log Evidence**")
    ev_df = events_to_dataframe(list(selected.evidence_events))
    st.dataframe(ev_df, use_container_width=True, hide_index=True)
