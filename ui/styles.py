"""Styling, empty states, and shared HTML-safe helpers for CyberSentinel V3."""

from __future__ import annotations

import html
import streamlit as st


def inject_soc_styles() -> None:
    """Apply clean dark-navy & muted-teal SOC workspace styling."""
    st.markdown(
        """
        <style>
        .block-container {
            max-width: 1440px;
            padding-top: 1.75rem;
            padding-bottom: 2.5rem;
        }
        .workspace-kicker {
            color: #5EEAD4;
            font-size: 0.72rem;
            font-weight: 700;
            letter-spacing: 0.14em;
            text-transform: uppercase;
            margin-bottom: 0.25rem;
        }
        [data-testid="stSidebar"] {
            border-right: 1px solid #223244;
        }
        [data-testid="stMetric"] {
            background: #111D2B;
            border: 1px solid #223244;
            border-radius: 8px;
            padding: 0.9rem 1rem;
        }
        [data-testid="stMetricValue"] {
            font-variant-numeric: tabular-nums;
            font-size: 1.6rem;
        }
        [data-testid="stDataFrame"] {
            border: 1px solid #223244;
            border-radius: 8px;
        }
        h1 {
            font-size: 1.75rem !important;
            font-weight: 700 !important;
            letter-spacing: -0.02em;
            margin-bottom: 0.2rem !important;
        }
        h2 {
            font-size: 1.25rem !important;
            font-weight: 600 !important;
            letter-spacing: -0.015em;
        }
        h3 {
            font-size: 1.05rem !important;
            font-weight: 600 !important;
        }
        .soc-card {
            background: #111D2B;
            border: 1px solid #223244;
            border-radius: 8px;
            padding: 1.15rem 1.25rem;
            margin-bottom: 1rem;
        }
        .empty-state-box {
            background: #111D2B;
            border: 1px dashed #2E445B;
            border-radius: 10px;
            padding: 2rem 1.75rem;
            margin: 1rem 0;
        }
        .empty-state-title {
            color: #E6EDF5;
            font-size: 1.1rem;
            font-weight: 600;
            margin-bottom: 0.4rem;
        }
        .empty-state-desc {
            color: #94A3B8;
            font-size: 0.92rem;
            line-height: 1.5;
        }
        .sev-badge {
            display: inline-block;
            padding: 0.14rem 0.5rem;
            border-radius: 4px;
            font-weight: 700;
            font-size: 0.74rem;
            letter-spacing: 0.04em;
        }
        .sev-CRITICAL { background: rgba(239,68,68,0.18); color: #FCA5A5; border: 1px solid rgba(239,68,68,0.6); }
        .sev-HIGH     { background: rgba(249,115,22,0.18); color: #FDBA74; border: 1px solid rgba(249,115,22,0.6); }
        .sev-MEDIUM   { background: rgba(234,179,8,0.16); color: #FDE047; border: 1px solid rgba(234,179,8,0.55); }
        .sev-LOW      { background: rgba(94,234,212,0.14); color: #99F6E4; border: 1px solid rgba(94,234,212,0.45); }
        .status-pill {
            display: inline-block;
            padding: 0.12rem 0.5rem;
            border-radius: 999px;
            font-size: 0.74rem;
            font-weight: 600;
            background: #1A2B3D;
            color: #CBD5E1;
            border: 1px solid #334155;
        }
        </style>
        """,
        unsafe_allow_html=True,
    )


def render_empty_state(title: str, description: str) -> None:
    """Render a clean, professional empty state without fake data."""
    st.markdown(
        f"""
        <div class="empty-state-box">
            <div class="empty-state-title">{html.escape(title)}</div>
            <div class="empty-state-desc">{html.escape(description)}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def severity_badge_html(severity: str) -> str:
    safe_sev = html.escape(severity)
    return f'<span class="sev-badge sev-{safe_sev}">{safe_sev}</span>'
