"""IP validation, classification, activity aggregation, and optional AbuseIPDB lookup.

Operates 100% locally by default. External AbuseIPDB lookups occur ONLY when
explicitly enabled by the user, only for valid public IP addresses, and with
strict timeouts, caching, rate-limit handling, and zero credential exposure.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
import ipaddress
import os
from typing import Sequence

import requests

from config import FAILURE_EVENT_TYPES, SUCCESS_EVENT_TYPES, WEB_EVENT_TYPES, RiskWeightsConfig
from database import CyberSentinelDB
from detection_engine import Alert
from log_parser import NormalizedEvent
from risk_scoring import RiskScoreResult, calculate_ip_risk_score

# Explicit RFC 5737 (IPv4) & RFC 3849 (IPv6) documentation networks
_DOC_NETWORKS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("2001:db8::/32"),
)

ABUSEIPDB_ENDPOINT = "https://api.abuseipdb.com/api/v2/check"


@dataclass(frozen=True)
class IpClassification:
    ip: str
    version: int
    category: str  # Public, Private, Loopback, Documentation, Reserved, Link-Local, Multicast
    is_public: bool


@dataclass(frozen=True)
class IpProfile:
    classification: IpClassification
    total_events: int
    failure_count: int
    success_count: int
    web_count: int
    first_seen: datetime | None
    last_seen: datetime | None
    affected_users: tuple[str, ...]
    related_alerts: tuple[Alert, ...]
    risk: RiskScoreResult


@dataclass(frozen=True)
class ExternalReputationResult:
    ip_address: str
    provider: str
    abuse_confidence_score: int | None
    total_reports: int | None
    country_code: str
    isp: str
    domain: str
    usage_type: str
    fetched_at: str
    from_cache: bool
    error: str = ""


def validate_and_classify_ip(raw_ip: str) -> IpClassification | None:
    """Validate IPv4/IPv6 and classify into Public, Private, Loopback, Documentation, or Reserved."""
    candidate = raw_ip.strip().split("%", 1)[0].strip("[]")
    if not candidate:
        return None
    try:
        addr = ipaddress.ip_address(candidate)
    except ValueError:
        return None

    canonical = str(addr)
    version = addr.version

    for net in _DOC_NETWORKS:
        if addr in net:
            return IpClassification(canonical, version, "Documentation", False)

    if addr.is_loopback:
        return IpClassification(canonical, version, "Loopback", False)
    if addr.is_link_local:
        return IpClassification(canonical, version, "Link-Local", False)
    if addr.is_multicast:
        return IpClassification(canonical, version, "Multicast", False)
    if addr.is_private:
        return IpClassification(canonical, version, "Private", False)
    if addr.is_reserved or addr.is_unspecified:
        return IpClassification(canonical, version, "Reserved", False)
    if addr.is_global:
        return IpClassification(canonical, version, "Public", True)

    return IpClassification(canonical, version, "Reserved", False)


def build_ip_profile(
    ip_address: str,
    events: Sequence[NormalizedEvent],
    alerts: Sequence[Alert],
    weights: RiskWeightsConfig = RiskWeightsConfig(),
    external_abuse_confidence: int | None = None,
) -> IpProfile | None:
    """Aggregate observed log activity, alerts, and explainable risk score for an IP."""
    classification = validate_and_classify_ip(ip_address)
    if classification is None:
        return None

    canonical = classification.ip
    ip_events = [ev for ev in events if ev.source_ip == canonical]
    ip_alerts = [al for al in alerts if al.source_ip == canonical]

    timestamps = [ev.timestamp for ev in ip_events]
    users = tuple(sorted({ev.username for ev in ip_events if ev.username and ev.username != "-"}))

    failure_count = sum(1 for ev in ip_events if ev.event_type in FAILURE_EVENT_TYPES)
    success_count = sum(1 for ev in ip_events if ev.event_type in SUCCESS_EVENT_TYPES)
    web_count = sum(1 for ev in ip_events if ev.event_type in WEB_EVENT_TYPES or ev.http_status is not None)

    risk = calculate_ip_risk_score(
        source_ip=canonical,
        events=ip_events,
        alerts=ip_alerts,
        weights=weights,
        external_abuse_confidence=external_abuse_confidence,
    )

    return IpProfile(
        classification=classification,
        total_events=len(ip_events),
        failure_count=failure_count,
        success_count=success_count,
        web_count=web_count,
        first_seen=min(timestamps) if timestamps else None,
        last_seen=max(timestamps) if timestamps else None,
        affected_users=users,
        related_alerts=tuple(ip_alerts),
        risk=risk,
    )


def lookup_abuseipdb(
    ip_address: str,
    api_key: str | None = None,
    enabled: bool = False,
    db: CyberSentinelDB | None = None,
    timeout_seconds: float = 5.0,
) -> ExternalReputationResult:
    """Query AbuseIPDB for a valid public IP if explicitly enabled by the user.

    Never exposes API keys in returned objects or error messages.
    """
    classification = validate_and_classify_ip(ip_address)
    if classification is None:
        return ExternalReputationResult(
            ip_address=ip_address,
            provider="AbuseIPDB",
            abuse_confidence_score=None,
            total_reports=None,
            country_code="",
            isp="",
            domain="",
            usage_type="",
            fetched_at="",
            from_cache=False,
            error="Invalid IP address format.",
        )

    if not enabled:
        return ExternalReputationResult(
            ip_address=classification.ip,
            provider="AbuseIPDB",
            abuse_confidence_score=None,
            total_reports=None,
            country_code="",
            isp="",
            domain="",
            usage_type="",
            fetched_at="",
            from_cache=False,
            error="External IP reputation lookups are disabled.",
        )

    if not classification.is_public:
        return ExternalReputationResult(
            ip_address=classification.ip,
            provider="AbuseIPDB",
            abuse_confidence_score=None,
            total_reports=None,
            country_code="",
            isp="",
            domain="",
            usage_type="",
            fetched_at="",
            from_cache=False,
            error=f"Skipped external lookup: {classification.category} IP addresses are not public.",
        )

    if db is not None:
        cached = db.get_cached_ip_intel(classification.ip)
        if cached is not None:
            return ExternalReputationResult(
                ip_address=cached.ip_address,
                provider=cached.provider,
                abuse_confidence_score=cached.abuse_confidence_score,
                total_reports=cached.total_reports,
                country_code=cached.country_code,
                isp=cached.isp,
                domain=cached.domain,
                usage_type=cached.usage_type,
                fetched_at=cached.fetched_at,
                from_cache=True,
            )

    resolved_key = (api_key or os.environ.get("ABUSEIPDB_API_KEY") or "").strip()
    if not resolved_key:
        return ExternalReputationResult(
            ip_address=classification.ip,
            provider="AbuseIPDB",
            abuse_confidence_score=None,
            total_reports=None,
            country_code="",
            isp="",
            domain="",
            usage_type="",
            fetched_at="",
            from_cache=False,
            error="No AbuseIPDB API key configured.",
        )

    try:
        resp = requests.get(
            ABUSEIPDB_ENDPOINT,
            headers={"Key": resolved_key, "Accept": "application/json"},
            params={"ipAddress": classification.ip, "maxAgeInDays": 90},
            timeout=timeout_seconds,
        )
    except requests.Timeout:
        return ExternalReputationResult(
            ip_address=classification.ip,
            provider="AbuseIPDB",
            abuse_confidence_score=None,
            total_reports=None,
            country_code="",
            isp="",
            domain="",
            usage_type="",
            fetched_at="",
            from_cache=False,
            error="AbuseIPDB request timed out.",
        )
    except requests.RequestException:
        return ExternalReputationResult(
            ip_address=classification.ip,
            provider="AbuseIPDB",
            abuse_confidence_score=None,
            total_reports=None,
            country_code="",
            isp="",
            domain="",
            usage_type="",
            fetched_at="",
            from_cache=False,
            error="Network error while contacting AbuseIPDB.",
        )

    if resp.status_code == 429:
        return ExternalReputationResult(
            ip_address=classification.ip,
            provider="AbuseIPDB",
            abuse_confidence_score=None,
            total_reports=None,
            country_code="",
            isp="",
            domain="",
            usage_type="",
            fetched_at="",
            from_cache=False,
            error="AbuseIPDB rate limit exceeded (HTTP 429). Try again later.",
        )
    if resp.status_code in (401, 403):
        return ExternalReputationResult(
            ip_address=classification.ip,
            provider="AbuseIPDB",
            abuse_confidence_score=None,
            total_reports=None,
            country_code="",
            isp="",
            domain="",
            usage_type="",
            fetched_at="",
            from_cache=False,
            error="AbuseIPDB authentication failed. Verify your API key.",
        )
    if resp.status_code != 200:
        return ExternalReputationResult(
            ip_address=classification.ip,
            provider="AbuseIPDB",
            abuse_confidence_score=None,
            total_reports=None,
            country_code="",
            isp="",
            domain="",
            usage_type="",
            fetched_at="",
            from_cache=False,
            error=f"AbuseIPDB returned HTTP {resp.status_code}.",
        )

    try:
        data = resp.json().get("data", {})
        score = int(data.get("abuseConfidenceScore", 0))
        reports = int(data.get("totalReports", 0))
        country = str(data.get("countryCode") or "")
        isp = str(data.get("isp") or "")
        domain = str(data.get("domain") or "")
        usage_type = str(data.get("usageType") or "")
    except (ValueError, TypeError, AttributeError):
        return ExternalReputationResult(
            ip_address=classification.ip,
            provider="AbuseIPDB",
            abuse_confidence_score=None,
            total_reports=None,
            country_code="",
            isp="",
            domain="",
            usage_type="",
            fetched_at="",
            from_cache=False,
            error="Unexpected response format from AbuseIPDB.",
        )

    if db is not None:
        saved = db.save_ip_intel(
            ip_address=classification.ip,
            provider="AbuseIPDB",
            abuse_confidence_score=score,
            total_reports=reports,
            country_code=country,
            isp=isp,
            domain=domain,
            usage_type=usage_type,
        )
        fetched_at = saved.fetched_at
    else:
        from datetime import timezone
        fetched_at = datetime.now(timezone.utc).isoformat()

    return ExternalReputationResult(
        ip_address=classification.ip,
        provider="AbuseIPDB",
        abuse_confidence_score=score,
        total_reports=reports,
        country_code=country,
        isp=isp,
        domain=domain,
        usage_type=usage_type,
        fetched_at=fetched_at,
        from_cache=False,
    )
