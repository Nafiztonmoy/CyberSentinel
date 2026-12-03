"""Sliding-window threat detection engine for CyberSentinel V3.

Independent of Streamlit. Correlates normalized SSH, syslog, and web access
events into explainable, deduplicated security alerts with MITRE ATT&CK
context. Alerts are indicators of suspicious activity, not proof of compromise.
"""

from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta
import re
from typing import Callable, Iterable
from urllib.parse import unquote

from config import (
    DEFAULT_DETECTION_CONFIG,
    EVENT_INVALID_USER,
    FAILURE_EVENT_TYPES,
    SEVERITY_ORDER,
    SUCCESS_EVENT_TYPES,
    WEB_EVENT_TYPES,
    DetectionConfig,
)
from log_parser import NormalizedEvent
from mitre_attack import get_mitre_mapping

# Defensive indicators for suspicious web request paths (CS-WEB-001).
_SUSPICIOUS_PATH_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(\.\./|\.\.\\|%2e%2e)", re.IGNORECASE), "Directory Traversal"),
    (re.compile(r"(/\.env|/\.git|/\.htaccess|/etc/passwd|/proc/self)", re.IGNORECASE), "Sensitive File Probe"),
    (re.compile(r"(/wp-admin|/wp-login\.php|/phpmyadmin|/xmlrpc\.php|/actuator)", re.IGNORECASE), "Admin/CMS Endpoint Probe"),
    (re.compile(r"(union\s+select|select\s+.*\s+from|or\s+1=1|sleep\(\d+\))", re.IGNORECASE), "SQL Injection Pattern"),
    (re.compile(r"(<script|javascript:|onerror=|onload=)", re.IGNORECASE), "XSS Pattern"),
    (re.compile(r"(cmd=|exec\(|eval\(|/bin/sh|/bin/bash|powershell)", re.IGNORECASE), "Command Injection Pattern"),
)


@dataclass(frozen=True)
class Alert:
    """Explainable security alert produced by a correlation rule."""

    alert_id: str
    rule_id: str
    rule_name: str
    severity: str
    source_ip: str
    window_start: datetime
    window_end: datetime
    time_window: str
    evidence_count: int
    affected_users: tuple[str, ...]
    rationale: str
    suggested_action: str
    evidence_events: tuple[NormalizedEvent, ...]
    mitre_technique_id: str = ""
    mitre_technique_name: str = ""


def _format_window(start: datetime, end: datetime) -> str:
    """Format a UTC time window concisely for analyst review and exports."""
    return f"{start.strftime('%Y-%m-%d %H:%M:%S')}Z -> {end.strftime('%Y-%m-%d %H:%M:%S')}Z"


def _prepare_events(events: Iterable[NormalizedEvent]) -> list[NormalizedEvent]:
    """Deduplicate identical normalized events and sort chronologically."""
    unique_events = list(dict.fromkeys(events))
    unique_events.sort(key=lambda ev: ev.timestamp)
    return unique_events


def _sliding_window_episodes(
    events_by_ip: dict[str, list[NormalizedEvent]],
    window_seconds: int,
    threshold: int,
    metric_fn: Callable[[deque[NormalizedEvent]], int] | None = None,
) -> list[tuple[str, list[NormalizedEvent]]]:
    """Shared sliding-window burst detector returning (source_ip, episode_events)."""
    episodes: list[tuple[str, list[NormalizedEvent]]] = []
    window_delta = timedelta(seconds=window_seconds)
    count_fn = metric_fn or len

    for source_ip, ip_events in events_by_ip.items():
        window: deque[NormalizedEvent] = deque()
        episode_events: list[NormalizedEvent] = []
        episode_active = False

        for event in ip_events:
            while window and (event.timestamp - window[0].timestamp) > window_delta:
                window.popleft()
            window.append(event)

            if count_fn(window) >= threshold:
                if not episode_active:
                    episode_active = True
                    episode_events = list(window)
                elif event not in episode_events:
                    episode_events.append(event)
            elif episode_active:
                episodes.append((source_ip, episode_events))
                episode_active = False
                episode_events = []

        if episode_active and episode_events:
            episodes.append((source_ip, episode_events))

    return episodes


def _make_alert(
    rule_id: str,
    rule_name: str,
    severity: str,
    source_ip: str,
    episode_events: list[NormalizedEvent],
    rationale: str,
    suggested_action: str,
) -> Alert:
    start = episode_events[0].timestamp
    end = episode_events[-1].timestamp
    users = tuple(sorted({ev.username for ev in episode_events if ev.username and ev.username != "-"}))
    mitre = get_mitre_mapping(rule_id)
    return Alert(
        alert_id="",
        rule_id=rule_id,
        rule_name=rule_name,
        severity=severity,
        source_ip=source_ip,
        window_start=start,
        window_end=end,
        time_window=_format_window(start, end),
        evidence_count=len(episode_events),
        affected_users=users,
        rationale=rationale,
        suggested_action=suggested_action,
        evidence_events=tuple(episode_events),
        mitre_technique_id=mitre.technique_id if mitre else "",
        mitre_technique_name=mitre.technique_name if mitre else "",
    )


def _detect_brute_force(
    failures_by_ip: dict[str, list[NormalizedEvent]],
    config: DetectionConfig,
) -> list[Alert]:
    """CS-SSH-001: Detect >= N failed logins from one IP within a sliding window."""
    window_minutes = max(1, config.brute_force_window_seconds // 60)
    episodes = _sliding_window_episodes(
        failures_by_ip,
        config.brute_force_window_seconds,
        config.brute_force_threshold,
    )
    alerts: list[Alert] = []
    for source_ip, episode in episodes:
        alerts.append(
            _make_alert(
                rule_id="CS-SSH-001",
                rule_name="SSH Brute-Force Failure Burst",
                severity="HIGH",
                source_ip=source_ip,
                episode_events=episode,
                rationale=(
                    f"Observed {len(episode)} failed authentication attempts from {source_ip} "
                    f"(threshold: {config.brute_force_threshold} within {window_minutes} min). "
                    f"Indicator of automated password guessing; verify whether source IP is a known "
                    f"scanner, NAT gateway, or misconfigured automation host."
                ),
                suggested_action=(
                    "Check if the source IP belongs to an authorized user or CI/CD runner. "
                    "If unauthorized, block or rate-limit the IP at the firewall/fail2ban and "
                    "verify that password authentication is disabled in favor of SSH keys."
                ),
            )
        )
    return alerts


def _detect_multi_user_spray(
    failures_by_ip: dict[str, list[NormalizedEvent]],
    config: DetectionConfig,
) -> list[Alert]:
    """CS-SSH-002: Detect failed logins targeting >= N distinct users from one IP."""
    window_minutes = max(1, config.multi_user_window_seconds // 60)
    episodes = _sliding_window_episodes(
        failures_by_ip,
        config.multi_user_window_seconds,
        config.multi_user_threshold,
        metric_fn=lambda w: len({ev.username for ev in w if ev.username and ev.username != "-"}),
    )
    alerts: list[Alert] = []
    for source_ip, episode in episodes:
        users = tuple(sorted({ev.username for ev in episode if ev.username and ev.username != "-"}))
        alerts.append(
            _make_alert(
                rule_id="CS-SSH-002",
                rule_name="Multi-User SSH Enumeration / Password Spray",
                severity="MEDIUM",
                source_ip=source_ip,
                episode_events=episode,
                rationale=(
                    f"Observed failed logins from {source_ip} targeting {len(users)} distinct "
                    f"usernames ({', '.join(users[:5])}{'...' if len(users) > 5 else ''}) "
                    f"(threshold: {config.multi_user_threshold} distinct users within {window_minutes} min). "
                    f"Consistent with username enumeration or low-and-slow password spraying."
                ),
                suggested_action=(
                    "Review targeted usernames for valid accounts vs. invalid-user probes. "
                    "Confirm non-existent service accounts are locked and monitor for any "
                    "subsequent successful logins from this IP."
                ),
            )
        )
    return alerts


def _detect_success_after_failure(
    events_by_ip: dict[str, list[NormalizedEvent]],
    config: DetectionConfig,
) -> list[Alert]:
    """CS-SSH-003: Detect a successful login following a burst of failures from the same IP."""
    alerts: list[Alert] = []
    window_delta = timedelta(seconds=config.success_after_fail_window_seconds)
    window_minutes = max(1, config.success_after_fail_window_seconds // 60)

    for source_ip, ip_events in events_by_ip.items():
        recent_failures: deque[NormalizedEvent] = deque()

        for event in ip_events:
            if event.event_type in FAILURE_EVENT_TYPES:
                recent_failures.append(event)
                continue

            if event.event_type in SUCCESS_EVENT_TYPES:
                while recent_failures and (event.timestamp - recent_failures[0].timestamp) > window_delta:
                    recent_failures.popleft()

                if len(recent_failures) >= config.success_after_fail_threshold:
                    evidence = list(recent_failures) + [event]
                    alerts.append(
                        _make_alert(
                            rule_id="CS-SSH-003",
                            rule_name="Successful SSH Login After Failure Burst",
                            severity="CRITICAL",
                            source_ip=source_ip,
                            episode_events=evidence,
                            rationale=(
                                f"Successful {event.event_type.replace('_', ' ')} for user "
                                f"'{event.username}' from {source_ip} after {len(recent_failures)} "
                                f"failed attempts within {window_minutes} min "
                                f"(threshold: {config.success_after_fail_threshold}). "
                                f"Strong indicator of potential credential compromise, "
                                f"though benign fat-finger retries from a valid user are possible."
                            ),
                            suggested_action=(
                                "Immediately verify with the account owner whether this login was "
                                "authorized. Inspect post-login session activity, sudo usage, and "
                                "authorized_keys; rotate credentials and terminate active sessions if unauthorized."
                            ),
                        )
                    )
                    recent_failures.clear()

    return alerts


def _detect_invalid_user_burst(
    invalid_by_ip: dict[str, list[NormalizedEvent]],
    config: DetectionConfig,
) -> list[Alert]:
    """CS-SSH-004: Detect repeated invalid username probing from one IP."""
    window_minutes = max(1, config.invalid_user_window_seconds // 60)
    episodes = _sliding_window_episodes(
        invalid_by_ip,
        config.invalid_user_window_seconds,
        config.invalid_user_threshold,
    )
    alerts: list[Alert] = []
    for source_ip, episode in episodes:
        users = sorted({ev.username for ev in episode if ev.username and ev.username != "-"})
        alerts.append(
            _make_alert(
                rule_id="CS-SSH-004",
                rule_name="Invalid Username Probing Burst",
                severity="MEDIUM",
                source_ip=source_ip,
                episode_events=episode,
                rationale=(
                    f"Observed {len(episode)} attempts against non-existent usernames "
                    f"({', '.join(users[:5])}{'...' if len(users) > 5 else ''}) from {source_ip} "
                    f"(threshold: {config.invalid_user_threshold} within {window_minutes} min). "
                    f"Consistent with dictionary account discovery."
                ),
                suggested_action=(
                    "Monitor for any subsequent valid-user authentication from this IP. "
                    "Ensure PermitRootLogin is disabled and restrict SSH access via allowlists or fail2ban."
                ),
            )
        )
    return alerts


def _match_suspicious_path(path: str) -> list[str]:
    """Return matched defensive pattern categories for an HTTP request path."""
    if not path:
        return []
    decoded = unquote(path)
    matches: list[str] = []
    for pattern, label in _SUSPICIOUS_PATH_PATTERNS:
        if pattern.search(path) or pattern.search(decoded):
            matches.append(label)
    return matches


def _detect_web_suspicious_paths(
    web_by_ip: dict[str, list[NormalizedEvent]],
    config: DetectionConfig,
) -> list[Alert]:
    """CS-WEB-001: Detect suspicious HTTP request path patterns."""
    suspicious_by_ip: dict[str, list[NormalizedEvent]] = defaultdict(list)
    categories_by_ip: dict[str, set[str]] = defaultdict(set)

    for source_ip, ip_events in web_by_ip.items():
        for ev in ip_events:
            cats = _match_suspicious_path(ev.http_path)
            if cats:
                suspicious_by_ip[source_ip].append(ev)
                categories_by_ip[source_ip].update(cats)

    window_minutes = max(1, config.web_suspicious_path_window_seconds // 60)
    episodes = _sliding_window_episodes(
        suspicious_by_ip,
        config.web_suspicious_path_window_seconds,
        config.web_suspicious_path_threshold,
    )
    alerts: list[Alert] = []
    for source_ip, episode in episodes:
        cats = sorted(categories_by_ip[source_ip])
        alerts.append(
            _make_alert(
                rule_id="CS-WEB-001",
                rule_name="Suspicious Web Request Path Pattern",
                severity="HIGH",
                source_ip=source_ip,
                episode_events=episode,
                rationale=(
                    f"Observed {len(episode)} HTTP request(s) from {source_ip} matching suspicious "
                    f"path indicators ({', '.join(cats)}) within {window_minutes} min "
                    f"(threshold: {config.web_suspicious_path_threshold}). "
                    f"Indicates potential probing or exploit attempts; does not confirm exploitation."
                ),
                suggested_action=(
                    "Inspect HTTP status codes and server responses for the flagged paths. "
                    "Verify sensitive files (.env, .git) are blocked at the web server and review WAF rules."
                ),
            )
        )
    return alerts


def _detect_web_error_burst(
    web_by_ip: dict[str, list[NormalizedEvent]],
    config: DetectionConfig,
) -> list[Alert]:
    """CS-WEB-002: Detect unusual HTTP 4xx/5xx error bursts from one IP."""
    errors_by_ip: dict[str, list[NormalizedEvent]] = {
        ip: [ev for ev in evs if ev.http_status is not None and ev.http_status >= 400]
        for ip, evs in web_by_ip.items()
    }
    errors_by_ip = {ip: evs for ip, evs in errors_by_ip.items() if evs}

    window_minutes = max(1, config.web_error_burst_window_seconds // 60)
    episodes = _sliding_window_episodes(
        errors_by_ip,
        config.web_error_burst_window_seconds,
        config.web_error_burst_threshold,
    )
    alerts: list[Alert] = []
    for source_ip, episode in episodes:
        statuses = sorted({str(ev.http_status) for ev in episode if ev.http_status is not None})
        alerts.append(
            _make_alert(
                rule_id="CS-WEB-002",
                rule_name="Unusual HTTP Error Burst (4xx/5xx)",
                severity="MEDIUM",
                source_ip=source_ip,
                episode_events=episode,
                rationale=(
                    f"Observed {len(episode)} HTTP error responses (statuses: {', '.join(statuses)}) "
                    f"to {source_ip} within {window_minutes} min (threshold: {config.web_error_burst_threshold}). "
                    f"Consistent with directory/vulnerability scanning or broken client automation."
                ),
                suggested_action=(
                    "Review requested paths to distinguish automated scanning (404 bursts) "
                    "from application faults (500 bursts) or misconfigured crawlers."
                ),
            )
        )
    return alerts


def _detect_web_unauthorized_burst(
    web_by_ip: dict[str, list[NormalizedEvent]],
    config: DetectionConfig,
) -> list[Alert]:
    """CS-WEB-003: Detect repeated HTTP 401/403 unauthorized access attempts."""
    unauth_by_ip: dict[str, list[NormalizedEvent]] = {
        ip: [ev for ev in evs if ev.http_status in (401, 403)]
        for ip, evs in web_by_ip.items()
    }
    unauth_by_ip = {ip: evs for ip, evs in unauth_by_ip.items() if evs}

    window_minutes = max(1, config.web_unauthorized_window_seconds // 60)
    episodes = _sliding_window_episodes(
        unauth_by_ip,
        config.web_unauthorized_window_seconds,
        config.web_unauthorized_threshold,
    )
    alerts: list[Alert] = []
    for source_ip, episode in episodes:
        alerts.append(
            _make_alert(
                rule_id="CS-WEB-003",
                rule_name="Repeated Unauthorized Web Access (401/403)",
                severity="HIGH",
                source_ip=source_ip,
                episode_events=episode,
                rationale=(
                    f"Observed {len(episode)} HTTP 401/403 responses to {source_ip} within "
                    f"{window_minutes} min (threshold: {config.web_unauthorized_threshold}). "
                    f"Suggests credential brute-forcing or forced-browsing against protected endpoints."
                ),
                suggested_action=(
                    "Check targeted endpoints (e.g., /login, /api/auth, /admin) and verify "
                    "rate-limiting or account lockout controls are enforced."
                ),
            )
        )
    return alerts


def _detect_web_rate_burst(
    web_by_ip: dict[str, list[NormalizedEvent]],
    config: DetectionConfig,
) -> list[Alert]:
    """CS-WEB-004: Detect excessive HTTP request volume from a single IP."""
    window_minutes = max(1, config.web_rate_window_seconds // 60)
    episodes = _sliding_window_episodes(
        web_by_ip,
        config.web_rate_window_seconds,
        config.web_rate_threshold,
    )
    alerts: list[Alert] = []
    for source_ip, episode in episodes:
        alerts.append(
            _make_alert(
                rule_id="CS-WEB-004",
                rule_name="Excessive HTTP Request Rate",
                severity="MEDIUM",
                source_ip=source_ip,
                episode_events=episode,
                rationale=(
                    f"Observed {len(episode)} HTTP requests from {source_ip} within "
                    f"{window_minutes} min (threshold: {config.web_rate_threshold}). "
                    f"May indicate aggressive scanning, scraping, or high-rate traffic from a shared NAT."
                ),
                suggested_action=(
                    "Inspect User-Agent strings and request distribution; apply rate-limiting "
                    "if traffic is unauthorized automated scraping or scanning."
                ),
            )
        )
    return alerts


def run_detection(
    events: Iterable[NormalizedEvent],
    config: DetectionConfig = DEFAULT_DETECTION_CONFIG,
) -> list[Alert]:
    """Run all enabled correlation rules on normalized events and return deduplicated alerts."""
    prepared = _prepare_events(events)
    if not prepared:
        return []

    events_by_ip: dict[str, list[NormalizedEvent]] = defaultdict(list)
    failures_by_ip: dict[str, list[NormalizedEvent]] = defaultdict(list)
    invalid_by_ip: dict[str, list[NormalizedEvent]] = defaultdict(list)
    web_by_ip: dict[str, list[NormalizedEvent]] = defaultdict(list)

    for event in prepared:
        events_by_ip[event.source_ip].append(event)
        if event.event_type in FAILURE_EVENT_TYPES:
            failures_by_ip[event.source_ip].append(event)
        if event.event_type == EVENT_INVALID_USER:
            invalid_by_ip[event.source_ip].append(event)
        if event.event_type in WEB_EVENT_TYPES or event.http_status is not None:
            web_by_ip[event.source_ip].append(event)

    raw_alerts: list[Alert] = []
    if config.is_rule_enabled("CS-SSH-001"):
        raw_alerts.extend(_detect_brute_force(failures_by_ip, config))
    if config.is_rule_enabled("CS-SSH-002"):
        raw_alerts.extend(_detect_multi_user_spray(failures_by_ip, config))
    if config.is_rule_enabled("CS-SSH-003"):
        raw_alerts.extend(_detect_success_after_failure(events_by_ip, config))
    if config.is_rule_enabled("CS-SSH-004"):
        raw_alerts.extend(_detect_invalid_user_burst(invalid_by_ip, config))

    if web_by_ip:
        if config.is_rule_enabled("CS-WEB-001"):
            raw_alerts.extend(_detect_web_suspicious_paths(web_by_ip, config))
        if config.is_rule_enabled("CS-WEB-002"):
            raw_alerts.extend(_detect_web_error_burst(web_by_ip, config))
        if config.is_rule_enabled("CS-WEB-003"):
            raw_alerts.extend(_detect_web_unauthorized_burst(web_by_ip, config))
        if config.is_rule_enabled("CS-WEB-004"):
            raw_alerts.extend(_detect_web_rate_burst(web_by_ip, config))

    # Sort by severity (CRITICAL -> LOW), then most recent window_end, then rule_id.
    raw_alerts.sort(
        key=lambda a: (
            -SEVERITY_ORDER.get(a.severity, 0),
            -a.window_end.timestamp(),
            a.rule_id,
            a.source_ip,
        )
    )

    # Assign deterministic human-readable alert IDs.
    final_alerts: list[Alert] = []
    for idx, alert in enumerate(raw_alerts, start=1):
        final_alerts.append(
            Alert(
                alert_id=f"ALERT-{idx:03d}",
                rule_id=alert.rule_id,
                rule_name=alert.rule_name,
                severity=alert.severity,
                source_ip=alert.source_ip,
                window_start=alert.window_start,
                window_end=alert.window_end,
                time_window=alert.time_window,
                evidence_count=alert.evidence_count,
                affected_users=alert.affected_users,
                rationale=alert.rationale,
                suggested_action=alert.suggested_action,
                evidence_events=alert.evidence_events,
                mitre_technique_id=alert.mitre_technique_id,
                mitre_technique_name=alert.mitre_technique_name,
            )
        )

    return final_alerts
