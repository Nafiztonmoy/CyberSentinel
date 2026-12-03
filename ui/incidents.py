"""Incident Management workspace for CyberSentinel V3."""

from __future__ import annotations

import streamlit as st

from database import INCIDENT_SEVERITIES, INCIDENT_STATUSES, CyberSentinelDB
from ui.styles import render_empty_state, severity_badge_html


def render_incidents_page(
    dataset_id: str | None,
    source_name: str,
    db: CyberSentinelDB,
) -> None:
    st.subheader("Incident Management")
    st.caption(
        "SQLite-backed incident tracking logically isolated per uploaded dataset. "
        "Create incidents from Threat Detection alerts or manage existing investigations below."
    )

    show_all = st.checkbox("Show incidents across all stored datasets", value=False)
    incidents = db.list_incidents(dataset_id=None if show_all else dataset_id)

    if dataset_id and not show_all:
        st.caption(f"Filtered to active dataset: `{source_name}` (`{dataset_id[:12]}...`)")

    if not incidents:
        render_empty_state(
            "No Incidents Recorded",
            "Create an incident from any alert on the Threat Detection page, or use the "
            "form below once a dataset is loaded.",
        )
    else:
        st.dataframe(
            [
                {
                    "incident_id": inc.incident_id,
                    "severity": inc.severity,
                    "status": inc.status,
                    "rule_id": inc.rule_id,
                    "source_ip": inc.source_ip,
                    "title": inc.title,
                    "updated_at": inc.updated_at,
                }
                for inc in incidents
            ],
            use_container_width=True,
            hide_index=True,
        )

        st.divider()
        st.markdown("#### Investigate & Update Incident")
        inc_map = {f"{inc.incident_id} | [{inc.status}] {inc.title}": inc for inc in incidents}
        selected_key = st.selectbox("Select incident", options=list(inc_map.keys()))
        inc = inc_map[selected_key]

        st.markdown(
            f"{severity_badge_html(inc.severity)} **{inc.incident_id}** — "
            f"Status: `{inc.status}` | Source IP: `{inc.source_ip}` | "
            f"Users: `{', '.join(inc.affected_users) or '-'}`",
            unsafe_allow_html=True,
        )
        st.caption(f"Dataset ID: `{inc.dataset_id[:16]}...` | Created: `{inc.created_at}` | Updated: `{inc.updated_at}`")

        with st.form(key=f"update_inc_{inc.incident_id}"):
            u1, u2 = st.columns(2)
            with u1:
                new_severity = st.selectbox(
                    "Severity",
                    options=list(INCIDENT_SEVERITIES),
                    index=list(INCIDENT_SEVERITIES).index(inc.severity),
                )
            with u2:
                new_status = st.selectbox(
                    "Status",
                    options=list(INCIDENT_STATUSES),
                    index=list(INCIDENT_STATUSES).index(inc.status),
                )
            new_notes = st.text_area("Investigation Notes", value=inc.notes, height=110)
            new_remediation = st.text_area("Remediation Recommendations", value=inc.remediation, height=90)

            if st.form_submit_button("Save Incident Changes", type="primary"):
                db.update_incident(
                    incident_id=inc.incident_id,
                    severity=new_severity,
                    status=new_status,
                    notes=new_notes,
                    remediation=new_remediation,
                )
                st.success(f"Updated `{inc.incident_id}`.")
                st.rerun()

        with st.expander("Delete Incident Record", expanded=False):
            st.warning("Deleting an incident permanently removes it from the local SQLite database.")
            confirm_del = st.checkbox(
                f"I confirm I want to permanently delete {inc.incident_id}",
                key=f"confirm_del_{inc.incident_id}",
            )
            if st.button("Delete Incident", type="secondary", disabled=not confirm_del):
                db.delete_incident(inc.incident_id)
                st.success(f"Deleted `{inc.incident_id}`.")
                st.rerun()

    if dataset_id:
        st.divider()
        with st.expander("Create Manual Incident for Active Dataset", expanded=False):
            with st.form("create_manual_incident"):
                m_title = st.text_input("Incident Title", placeholder="e.g. Repeated SSH brute-force against bastion")
                m1, m2, m3 = st.columns(3)
                with m1:
                    m_sev = st.selectbox("Severity", options=list(INCIDENT_SEVERITIES), index=1)
                with m2:
                    m_ip = st.text_input("Related Source IP", placeholder="e.g. 198.51.100.44")
                with m3:
                    m_users = st.text_input("Related Usernames (comma-separated)", placeholder="root, admin")
                m_notes = st.text_area("Initial Investigation Notes")
                m_rem = st.text_area("Remediation Recommendations")
                if st.form_submit_button("Create Incident"):
                    if not m_title.strip():
                        st.error("Incident title is required.")
                    else:
                        users_tuple = tuple(u.strip() for u in m_users.split(",") if u.strip())
                        created = db.create_incident(
                            dataset_id=dataset_id,
                            alert_id="MANUAL",
                            rule_id="MANUAL",
                            title=m_title.strip(),
                            severity=m_sev,
                            source_ip=m_ip.strip() or "-",
                            affected_users=users_tuple,
                            notes=m_notes.strip(),
                            remediation=m_rem.strip(),
                        )
                        st.success(f"Created incident `{created.incident_id}`.")
                        st.rerun()
