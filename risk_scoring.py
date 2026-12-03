"""Explainable rule-based risk scoring (0-100) for CyberSentinel.

Computes a transparent, weighted heuristic score from observed log indicators
and optional externally verified IP reputation. Risk scores are prioritization
aids for analysts, NOT statistical probabilities or proof of compromise.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Sequence

from config import FAILURE_EVENT_TYPES, RiskWeightsConfig
from detection_engine import Alert
from log_parser import NormalizedEvent

RISK_DISCLAIMER = (
    "Heuristic priority score (0-100) derived from weighted log indicators and "
    "optional external reputation. It is not a statistical probability or confirmed "
    "attack confidence."
)


@dataclass(frozen=True)
class RiskFactor:
    """Single contributing factor in an explainable risk score."""

    name: str
    points: int
    max_points: int
    explanation: str


@dataclass(frozen=True)
class RiskScoreResult:
    """Complete risk assessment with factor breakdown."""

    score: int
    level: str
    factors: tuple[RiskFactor, ...]
    disclaimer: str = RISK_DISCLAIMER


def score_to_level(score: int) -> str:
    """Map a 0-100 heuristic score to a qualitative priority tier."""
    if score >= 80:
        return "CRITICAL"
    if score >= 60:
        return "HIGH"
    if score >= 30:
        return "MEDIUM"
    return "LOW"


def calculate_ip_risk_score(
    source_ip: str,
    events: Sequence[NormalizedEvent],
    alerts: Sequence[Alert],
    weights: RiskWeightsConfig = RiskWeightsConfig(),
    external_abuse_confidence: int | None = None,
) -> RiskScoreResult:
    """Calculate an explainable 0-100 risk score for a specific source IP."""
    ip_events = [ev for ev in events if ev.source_ip == source_ip]
    ip_alerts = [al for al in alerts if al.source_ip == source_ip]

    factors: list[RiskFactor] = []

    # 1. Authentication failure frequency (saturates at 20 failures)
    auth_failures = sum(1 for ev in ip_events if ev.event_type in FAILURE_EVENT_TYPES)
    fail_max = weights.failure_frequency_weight
    fail_pts = min(fail_max, round((min(auth_failures, 20) / 20) * fail_max)) if fail_max > 0 else 0
    factors.append(
        RiskFactor(
            name="Authentication Failure Frequency",
            points=fail_pts,
            max_points=fail_max,
            explanation=f"{auth_failures} failed authentication event(s) observed.",
        )
    )

    # 2. Targeted distinct usernames (saturates at 5 distinct users)
    distinct_users = {
        ev.username
        for ev in ip_events
        if ev.username and ev.username != "-" and ev.event_type in FAILURE_EVENT_TYPES
    }
    user_max = weights.targeted_users_weight
    user_pts = min(user_max, round((min(len(distinct_users), 5) / 5) * user_max)) if user_max > 0 else 0
    factors.append(
        RiskFactor(
            name="Targeted Usernames",
            points=user_pts,
            max_points=user_max,
            explanation=f"{len(distinct_users)} distinct username(s) targeted in failed attempts.",
        )
    )

    # 3. Successful authentication after failures (CS-SSH-003 triggered)
    has_success_after_fail = any(al.rule_id == "CS-SSH-003" for al in ip_alerts)
    saf_max = weights.success_after_failure_weight
    saf_pts = saf_max if has_success_after_fail else 0
    factors.append(
        RiskFactor(
            name="Success After Failure Burst",
            points=saf_pts,
            max_points=saf_max,
            explanation=(
                "Successful login correlated after prior failure burst (CS-SSH-003)."
                if has_success_after_fail
                else "No success-after-failure correlation observed."
            ),
        )
    )

    # 4. Multiple correlated detection rules (saturates at 3 distinct rules)
    distinct_rules = {al.rule_id for al in ip_alerts}
    rules_max = weights.correlated_rules_weight
    rules_pts = min(rules_max, round((min(len(distinct_rules), 3) / 3) * rules_max)) if rules_max > 0 else 0
    factors.append(
        RiskFactor(
            name="Correlated Detection Rules",
            points=rules_pts,
            max_points=rules_max,
            explanation=f"{len(distinct_rules)} distinct detection rule(s) triggered.",
        )
    )

    # 5. Repeated suspicious web activity (web alerts or suspicious web events)
    web_alerts = [al for al in ip_alerts if al.rule_id.startswith("CS-WEB-")]
    web_max = weights.suspicious_web_activity_weight
    web_pts = min(web_max, round((min(len(web_alerts), 3) / 3) * web_max)) if web_max > 0 else 0
    factors.append(
        RiskFactor(
            name="Suspicious Web Activity",
            points=web_pts,
            max_points=web_max,
            explanation=f"{len(web_alerts)} web-layer detection alert(s) triggered.",
        )
    )

    # 6. Externally verified IP reputation (optional AbuseIPDB confidence 0-100)
    rep_max = weights.external_reputation_weight
    if external_abuse_confidence is not None and rep_max > 0:
        clamped_conf = max(0, min(100, int(external_abuse_confidence)))
        rep_pts = min(rep_max, round((clamped_conf / 100) * rep_max))
        rep_expl = f"External AbuseIPDB confidence score: {clamped_conf}/100."
    else:
        rep_pts = 0
        rep_expl = "No external IP reputation lookup performed or available."
    factors.append(
        RiskFactor(
            name="External IP Reputation",
            points=rep_pts,
            max_points=rep_max,
            explanation=rep_expl,
        )
    )

    total_score = max(0, min(100, sum(f.points for f in factors)))
    return RiskScoreResult(
        score=total_score,
        level=score_to_level(total_score),
        factors=tuple(factors),
    )
