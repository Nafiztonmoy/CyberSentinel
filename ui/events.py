"""Event Explorer page for CyberSentinel V3."""

from __future__ import annotations

import streamlit as st

from log_parser import NormalizedEvent
from reports import events_to_dataframe
from ui.styles import render_empty_state


def render_events_page(events: list[NormalizedEvent], has_data: bool) -> None:
    st.subheader("Event Explorer")

    if not has_data:
        render_empty_state(
            "No Events to Explore",
            "Upload a security log file to inspect normalized events, timestamps, IPs, and raw messages.",
        )
        return

    df = events_to_dataframe(events)
    if df.empty:
        st.info("No normalized events match the active sidebar filters.")
        return

    f1, f2, f3 = st.columns(3)
    with f1:
        event_types = sorted(df["event_type"].unique().tolist())
        chosen_types = st.multiselect("Event Type", options=event_types, default=event_types)
    with f2:
        user_filter = st.text_input("Username contains", value="").strip()
    with f3:
        msg_filter = st.text_input("Raw message / path contains", value="").strip()

    view_df = df[df["event_type"].isin(chosen_types)]
    if user_filter:
        view_df = view_df[view_df["username"].str.contains(user_filter, case=False, na=False, regex=False)]
    if msg_filter:
        view_df = view_df[view_df["raw_message"].str.contains(msg_filter, case=False, na=False, regex=False)]

    st.caption(f"Showing {len(view_df)} of {len(df)} filtered normalized event(s).")
    st.dataframe(view_df, use_container_width=True, hide_index=True)
