"""Detection Rules management page for CyberSentinel V3."""

from __future__ import annotations

import streamlit as st

from config import RULE_CATALOG, DetectionConfig, validate_rule_parameters
from mitre_attack import get_mitre_mapping
from ui.styles import severity_badge_html


def render_rules_page(current_config: DetectionConfig) -> DetectionConfig:
    """Render rule catalog & tuning controls; return updated DetectionConfig."""
    st.subheader("Detection Rules & Correlation Tuning")
    st.caption(
        "Configure thresholds, sliding time windows, and enable/disable states for built-in "
        "deterministic rules. Arbitrary code execution is not permitted."
    )

    # Map rule_id -> (threshold_attr, window_attr)
    attr_map = {
        "CS-SSH-001": ("brute_force_threshold", "brute_force_window_seconds"),
        "CS-SSH-002": ("multi_user_threshold", "multi_user_window_seconds"),
        "CS-SSH-003": ("success_after_fail_threshold", "success_after_fail_window_seconds"),
        "CS-SSH-004": ("invalid_user_threshold", "invalid_user_window_seconds"),
        "CS-WEB-001": ("web_suspicious_path_threshold", "web_suspicious_path_window_seconds"),
        "CS-WEB-002": ("web_error_burst_threshold", "web_error_burst_window_seconds"),
        "CS-WEB-003": ("web_unauthorized_threshold", "web_unauthorized_window_seconds"),
        "CS-WEB-004": ("web_rate_threshold", "web_rate_window_seconds"),
    }

    with st.form("detection_rules_form"):
        new_values: dict[str, int] = {}
        new_disabled: set[str] = set()

        for rule in RULE_CATALOG:
            t_attr, w_attr = attr_map[rule.rule_id]
            cur_thresh = getattr(current_config, t_attr)
            cur_win_min = max(1, getattr(current_config, w_attr) // 60)
            cur_enabled = current_config.is_rule_enabled(rule.rule_id)
            mitre = get_mitre_mapping(rule.rule_id)

            with st.expander(
                f"{rule.rule_id} | {rule.name} ({rule.default_severity}) — {'Enabled' if cur_enabled else 'Disabled'}",
                expanded=False,
            ):
                st.markdown(
                    f"{severity_badge_html(rule.default_severity)} "
                    f"**Supported Logs:** `{', '.join(rule.supported_log_types)}`",
                    unsafe_allow_html=True,
                )
                st.write(rule.description)
                st.code(f"Logic: {rule.logic_summary}", language="text")
                if mitre:
                    st.caption(
                        f"MITRE ATT&CK: {mitre.technique_id} ({mitre.technique_name}) — {mitre.tactic}"
                    )

                c1, c2, c3 = st.columns([1, 1, 1])
                with c1:
                    enabled = st.checkbox(
                        "Rule Enabled",
                        value=cur_enabled,
                        key=f"en_{rule.rule_id}",
                    )
                with c2:
                    thresh = st.number_input(
                        f"Threshold ({rule.min_threshold}-{rule.max_threshold})",
                        min_value=rule.min_threshold,
                        max_value=rule.max_threshold,
                        value=cur_thresh,
                        key=f"th_{rule.rule_id}",
                    )
                with c3:
                    win_min = st.number_input(
                        f"Window (min, {rule.min_window_minutes}-{rule.max_window_minutes})",
                        min_value=rule.min_window_minutes,
                        max_value=rule.max_window_minutes,
                        value=cur_win_min,
                        key=f"win_{rule.rule_id}",
                    )

                if not enabled:
                    new_disabled.add(rule.rule_id)
                new_values[t_attr] = int(thresh)
                new_values[w_attr] = int(win_min) * 60

        submitted = st.form_submit_button("Apply Rule Configuration", type="primary")
        if submitted:
            errors: list[str] = []
            for rule in RULE_CATALOG:
                t_attr, w_attr = attr_map[rule.rule_id]
                ok, msg = validate_rule_parameters(
                    rule.rule_id,
                    new_values[t_attr],
                    new_values[w_attr] // 60,
                )
                if not ok:
                    errors.append(msg)
            if errors:
                for err in errors:
                    st.error(err)
                return current_config

            updated = DetectionConfig(
                **new_values,
                disabled_rules=frozenset(new_disabled),
            )
            st.session_state["detection_config"] = updated
            st.success("Detection rule configuration updated and applied.")
            return updated

    return current_config
