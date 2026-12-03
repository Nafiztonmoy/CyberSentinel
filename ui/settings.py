"""Settings & Security Posture page for CyberSentinel V3."""

from __future__ import annotations

import os
import streamlit as st

from config import RiskWeightsConfig
from database import CyberSentinelDB


def _has_env_or_secret_key() -> bool:
    if os.environ.get("ABUSEIPDB_API_KEY", "").strip():
        return True
    try:
        return bool(st.secrets.get("ABUSEIPDB_API_KEY", "").strip())
    except Exception:
        return False


def render_settings_page(
    current_weights: RiskWeightsConfig,
    db: CyberSentinelDB,
) -> tuple[RiskWeightsConfig, bool, str]:
    """Render Risk Weights & External Threat Intel settings."""
    st.subheader("Settings & Security Configuration")

    st.markdown("#### Explainable Risk Scoring Weights")
    st.caption("Adjust factor weights (recommended total: 100). Scores are clamped to 0-100.")
    with st.form("risk_weights_form"):
        w1, w2, w3 = st.columns(3)
        with w1:
            f_fail = st.number_input("Auth Failure Frequency", 0, 100, current_weights.failure_frequency_weight)
            f_users = st.number_input("Targeted Usernames", 0, 100, current_weights.targeted_users_weight)
        with w2:
            f_saf = st.number_input("Success After Failure", 0, 100, current_weights.success_after_failure_weight)
            f_rules = st.number_input("Correlated Rules", 0, 100, current_weights.correlated_rules_weight)
        with w3:
            f_web = st.number_input("Suspicious Web Activity", 0, 100, current_weights.suspicious_web_activity_weight)
            f_ext = st.number_input("External IP Reputation", 0, 100, current_weights.external_reputation_weight)

        if st.form_submit_button("Save Risk Weights"):
            updated_w = RiskWeightsConfig(
                failure_frequency_weight=int(f_fail),
                targeted_users_weight=int(f_users),
                success_after_failure_weight=int(f_saf),
                correlated_rules_weight=int(f_rules),
                suspicious_web_activity_weight=int(f_web),
                external_reputation_weight=int(f_ext),
            )
            st.session_state["risk_weights"] = updated_w
            st.success("Risk scoring weights updated.")
            current_weights = updated_w

    st.divider()
    st.markdown("#### Optional External IP Intelligence (AbuseIPDB)")
    st.caption(
        "Disabled by default. When enabled, only valid public IP addresses are queried on-demand "
        "from the IP Intelligence page. API keys are never written to SQLite, logs, or exported reports."
    )

    ext_enabled = st.checkbox(
        "Enable on-demand AbuseIPDB lookups for public IPs",
        value=st.session_state.get("external_lookup_enabled", False),
    )
    st.session_state["external_lookup_enabled"] = ext_enabled

    has_env_key = _has_env_or_secret_key()
    if has_env_key:
        st.success("AbuseIPDB API key detected in environment variable or Streamlit secrets.")

    session_key = st.text_input(
        "Session-only AbuseIPDB API Key (optional override)",
        value=st.session_state.get("session_abuseipdb_key", ""),
        type="password",
        help="Stored only in temporary session memory; cleared when the browser session ends.",
    )
    st.session_state["session_abuseipdb_key"] = session_key

    resolved_key = session_key.strip()
    if not resolved_key:
        resolved_key = os.environ.get("ABUSEIPDB_API_KEY", "").strip()
        if not resolved_key:
            try:
                resolved_key = str(st.secrets.get("ABUSEIPDB_API_KEY", "")).strip()
            except Exception:
                resolved_key = ""

    st.divider()
    st.markdown("#### Local Storage & Security Posture")
    st.markdown(
        f"- **SQLite Database Path:** `{db.db_path}`\n"
        "- **Server Binding:** `127.0.0.1` (localhost default in `.streamlit/config.toml`)\n"
        "- **Upload Limit:** 5 MB max; extension-validated; CSV formula-injection neutralized."
    )

    return current_weights, ext_enabled, resolved_key
