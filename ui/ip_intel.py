"""IP Intelligence & Risk Scoring page for CyberSentinel V3."""

from __future__ import annotations

import streamlit as st

from config import RiskWeightsConfig
from database import CyberSentinelDB
from detection_engine import Alert
from ip_intel import build_ip_profile, lookup_abuseipdb, validate_and_classify_ip
from log_parser import NormalizedEvent
from ui.styles import severity_badge_html


def render_ip_intel_page(
    events: list[NormalizedEvent],
    alerts: list[Alert],
    db: CyberSentinelDB,
    weights: RiskWeightsConfig,
    external_lookup_enabled: bool,
    api_key: str,
) -> None:
    st.subheader("IP Intelligence & Risk Investigation")
    st.caption(
        "Validate IPv4/IPv6 addresses, inspect observed log activity, review explainable "
        "heuristic risk scores (0-100), and optionally query AbuseIPDB for public IPs."
    )

    observed_ips = sorted({ev.source_ip for ev in events})
    c1, c2 = st.columns([1, 1])
    with c1:
        selected_observed = st.selectbox(
            "Select observed IP from current dataset",
            options=["(Manual entry)"] + observed_ips,
        )
    with c2:
        manual_ip = st.text_input(
            "Or enter IPv4 / IPv6 address",
            value="" if selected_observed == "(Manual entry)" else selected_observed,
            placeholder="e.g. 198.51.100.44 or 2001:db8::99",
        ).strip()

    target_ip = manual_ip if manual_ip else ("" if selected_observed == "(Manual entry)" else selected_observed)

    if not target_ip:
        st.info("Select an observed IP or enter an IPv4/IPv6 address above to inspect.")
        return

    classification = validate_and_classify_ip(target_ip)
    if classification is None:
        st.error(f"`{target_ip}` is not a valid IPv4 or IPv6 address.")
        return

    # Check cached external reputation if available
    cached_rep = db.get_cached_ip_intel(classification.ip) if external_lookup_enabled and classification.is_public else None
    ext_score = cached_rep.abuse_confidence_score if cached_rep else None

    profile = build_ip_profile(
        ip_address=classification.ip,
        events=events,
        alerts=alerts,
        weights=weights,
        external_abuse_confidence=ext_score,
    )
    if profile is None:
        return

    k1, k2, k3, k4, k5 = st.columns(5)
    k1.metric("Address Type", f"IPv{classification.version} ({classification.category})")
    k2.metric("Observed Events", profile.total_events)
    k3.metric("Auth Failures", profile.failure_count)
    k4.metric("Related Alerts", len(profile.related_alerts))
    k5.metric("Risk Score (0-100)", f"{profile.risk.score} ({profile.risk.level})")

    st.caption(profile.risk.disclaimer)

    col_left, col_right = st.columns([1, 1])
    with col_left:
        st.markdown("#### Observed Activity Summary")
        first_str = profile.first_seen.strftime("%Y-%m-%d %H:%M:%S UTC") if profile.first_seen else "Not observed"
        last_str = profile.last_seen.strftime("%Y-%m-%d %H:%M:%S UTC") if profile.last_seen else "Not observed"
        users_str = ", ".join(profile.affected_users) if profile.affected_users else "None"
        st.markdown(
            f"- **Canonical IP:** `{classification.ip}`\n"
            f"- **Classification:** `{classification.category}` (Public: `{classification.is_public}`)\n"
            f"- **First Seen:** `{first_str}`\n"
            f"- **Last Seen:** `{last_str}`\n"
            f"- **Success / Web Events:** {profile.success_count} / {profile.web_count}\n"
            f"- **Affected Usernames:** `{users_str}`"
        )

    with col_right:
        st.markdown("#### Explainable Risk Score Breakdown")
        factor_rows = [
            {
                "Factor": f.name,
                "Points": f"{f.points} / {f.max_points}",
                "Explanation": f.explanation,
            }
            for f in profile.risk.factors
        ]
        st.dataframe(factor_rows, use_container_width=True, hide_index=True)

    st.divider()
    st.markdown("#### Optional External Threat Intelligence (AbuseIPDB)")
    if not external_lookup_enabled:
        st.info(
            "External IP reputation lookups are disabled. Enable them in **Settings** "
            "and provide an AbuseIPDB API key to query public IP addresses."
        )
    elif not classification.is_public:
        st.warning(
            f"External lookup skipped: `{classification.ip}` is classified as "
            f"`{classification.category}`, not a public routable IP address."
        )
    else:
        if cached_rep is not None:
            st.success(
                f"**Source:** {cached_rep.provider} (cached) | **Lookup Timestamp:** `{cached_rep.fetched_at}`"
            )
            st.markdown(
                f"- **Abuse Confidence Score:** `{cached_rep.abuse_confidence_score}/100` ({cached_rep.total_reports} reports)\n"
                f"- **Approximate Network / Country:** `{cached_rep.country_code or 'N/A'}` | "
                f"ISP: `{cached_rep.isp or 'N/A'}` | Usage: `{cached_rep.usage_type or 'N/A'}`\n"
                f"- *Note: IP geolocation/ASN metadata is approximate and does not identify physical location or an individual.*"
            )

        if st.button("Query AbuseIPDB Now", type="secondary"):
            res = lookup_abuseipdb(
                ip_address=classification.ip,
                api_key=api_key,
                enabled=external_lookup_enabled,
                db=db,
            )
            if res.error:
                st.error(res.error)
            else:
                st.success(
                    f"**Source:** {res.provider} | **Lookup Timestamp:** `{res.fetched_at}` | "
                    f"**Abuse Confidence:** `{res.abuse_confidence_score}/100` ({res.total_reports} reports)"
                )
                st.rerun()

    if profile.related_alerts:
        st.divider()
        st.markdown("#### Related Security Alerts")
        for a in profile.related_alerts:
            st.markdown(
                f"{severity_badge_html(a.severity)} **{a.alert_id}** ({a.rule_id}) — {a.time_window} | "
                f"Evidence: {a.evidence_count}",
                unsafe_allow_html=True,
            )
