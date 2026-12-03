"""Central configuration for CyberSentinel V3 Security Log Analysis Platform.

All detection thresholds, risk scoring weights, ingestion limits, and supported
log formats are defined here so analysts can tune sensitivity without modifying
engine logic.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import timezone
from pathlib import Path


@dataclass(frozen=True)
class DetectionConfig:
    """Configurable thresholds, time windows, and enable/disable controls."""

    # Rule CS-SSH-001: Brute-force failed logins from a single IP
    brute_force_threshold: int = 5
    brute_force_window_seconds: int = 300  # 5 minutes

    # Rule CS-SSH-002: Password spraying / multi-user targeting from a single IP
    multi_user_threshold: int = 3
    multi_user_window_seconds: int = 600  # 10 minutes

    # Rule CS-SSH-003: Successful login after a burst of failures from the same IP
    success_after_fail_threshold: int = 3
    success_after_fail_window_seconds: int = 600  # 10 minutes

    # Rule CS-SSH-004: Repeated invalid username probing from a single IP
    invalid_user_threshold: int = 3
    invalid_user_window_seconds: int = 600  # 10 minutes

    # Rule CS-WEB-001: Suspicious request path patterns (traversal, .env, SQLi, XSS, etc.)
    web_suspicious_path_threshold: int = 2
    web_suspicious_path_window_seconds: int = 300  # 5 minutes

    # Rule CS-WEB-002: Unusual HTTP 4xx/5xx error bursts from a single IP
    web_error_burst_threshold: int = 10
    web_error_burst_window_seconds: int = 300  # 5 minutes

    # Rule CS-WEB-003: Repeated HTTP 401/403 unauthorized access attempts
    web_unauthorized_threshold: int = 5
    web_unauthorized_window_seconds: int = 300  # 5 minutes

    # Rule CS-WEB-004: Excessive HTTP requests from a single IP
    web_rate_threshold: int = 50
    web_rate_window_seconds: int = 60  # 1 minute

    # Disabled rule IDs (all rules enabled by default)
    disabled_rules: frozenset[str] = frozenset()

    def is_rule_enabled(self, rule_id: str) -> bool:
        return rule_id not in self.disabled_rules


@dataclass(frozen=True)
class RiskWeightsConfig:
    """Configurable weights (summing to 100) for explainable IP risk scoring."""

    failure_frequency_weight: int = 25
    targeted_users_weight: int = 15
    success_after_failure_weight: int = 25
    correlated_rules_weight: int = 15
    suspicious_web_activity_weight: int = 10
    external_reputation_weight: int = 10


@dataclass(frozen=True)
class ParserConfig:
    """Configuration for multi-format log ingestion and normalization."""

    # RFC 3164 syslog timestamps (e.g. "Dec  2 10:15:01") omit year and timezone.
    # We explicitly normalize them to UTC using the configured default_year.
    default_year: int = 2026
    assumed_timezone: timezone = timezone.utc

    # Enforce a 5 MB upload cap to prevent memory exhaustion on untrusted inputs.
    max_upload_bytes: int = 5 * 1024 * 1024

    # "auto" or an explicit format key from SUPPORTED_LOG_FORMATS
    log_format: str = "auto"


@dataclass(frozen=True)
class RuleDefinition:
    """Static metadata and validation bounds for a built-in detection rule."""

    rule_id: str
    name: str
    description: str
    supported_log_types: tuple[str, ...]
    default_severity: str
    logic_summary: str
    default_threshold: int
    min_threshold: int
    max_threshold: int
    default_window_minutes: int
    min_window_minutes: int
    max_window_minutes: int


RULE_CATALOG: tuple[RuleDefinition, ...] = (
    RuleDefinition(
        rule_id="CS-SSH-001",
        name="SSH Brute-Force Failure Burst",
        description="Detects >= N failed authentication attempts from a single source IP within a sliding window.",
        supported_log_types=("ssh_auth", "syslog", "csv", "json"),
        default_severity="HIGH",
        logic_summary="Count(failed_password | invalid_user | auth_failure per source_ip within window) >= threshold",
        default_threshold=5,
        min_threshold=2,
        max_threshold=100,
        default_window_minutes=5,
        min_window_minutes=1,
        max_window_minutes=120,
    ),
    RuleDefinition(
        rule_id="CS-SSH-002",
        name="Multi-User SSH Enumeration / Password Spray",
        description="Detects failed authentication attempts targeting >= N distinct usernames from a single IP.",
        supported_log_types=("ssh_auth", "syslog", "csv", "json"),
        default_severity="MEDIUM",
        logic_summary="Count_Distinct(username in failed auth events per source_ip within window) >= threshold",
        default_threshold=3,
        min_threshold=2,
        max_threshold=50,
        default_window_minutes=10,
        min_window_minutes=1,
        max_window_minutes=120,
    ),
    RuleDefinition(
        rule_id="CS-SSH-003",
        name="Successful SSH Login After Failure Burst",
        description="Detects a successful authentication following >= N prior failures from the same IP.",
        supported_log_types=("ssh_auth", "syslog", "csv", "json"),
        default_severity="CRITICAL",
        logic_summary="Success event preceded by >= threshold failures from same source_ip within window",
        default_threshold=3,
        min_threshold=1,
        max_threshold=50,
        default_window_minutes=10,
        min_window_minutes=1,
        max_window_minutes=120,
    ),
    RuleDefinition(
        rule_id="CS-SSH-004",
        name="Invalid Username Probing Burst",
        description="Detects >= N authentication attempts against non-existent/invalid usernames from one IP.",
        supported_log_types=("ssh_auth", "syslog", "csv", "json"),
        default_severity="MEDIUM",
        logic_summary="Count(invalid_user events per source_ip within window) >= threshold",
        default_threshold=3,
        min_threshold=2,
        max_threshold=100,
        default_window_minutes=10,
        min_window_minutes=1,
        max_window_minutes=120,
    ),
    RuleDefinition(
        rule_id="CS-WEB-001",
        name="Suspicious Web Request Path Pattern",
        description="Detects HTTP requests containing traversal, sensitive config, SQLi, XSS, or command-injection patterns.",
        supported_log_types=("apache_access", "nginx_access", "csv", "json"),
        default_severity="HIGH",
        logic_summary="Count(http requests matching defensive suspicious-path signatures per source_ip within window) >= threshold",
        default_threshold=2,
        min_threshold=1,
        max_threshold=50,
        default_window_minutes=5,
        min_window_minutes=1,
        max_window_minutes=120,
    ),
    RuleDefinition(
        rule_id="CS-WEB-002",
        name="Unusual HTTP Error Burst (4xx/5xx)",
        description="Detects >= N HTTP 4xx/5xx error responses returned to a single source IP within a sliding window.",
        supported_log_types=("apache_access", "nginx_access", "csv", "json"),
        default_severity="MEDIUM",
        logic_summary="Count(http_status >= 400 per source_ip within window) >= threshold",
        default_threshold=10,
        min_threshold=3,
        max_threshold=500,
        default_window_minutes=5,
        min_window_minutes=1,
        max_window_minutes=120,
    ),
    RuleDefinition(
        rule_id="CS-WEB-003",
        name="Repeated Unauthorized Web Access (401/403)",
        description="Detects >= N HTTP 401/403 unauthorized responses to a single IP within a sliding window.",
        supported_log_types=("apache_access", "nginx_access", "csv", "json"),
        default_severity="HIGH",
        logic_summary="Count(http_status in {401, 403} per source_ip within window) >= threshold",
        default_threshold=5,
        min_threshold=2,
        max_threshold=100,
        default_window_minutes=5,
        min_window_minutes=1,
        max_window_minutes=120,
    ),
    RuleDefinition(
        rule_id="CS-WEB-004",
        name="Excessive HTTP Request Rate",
        description="Detects >= N total HTTP requests from a single source IP within a short sliding window.",
        supported_log_types=("apache_access", "nginx_access", "csv", "json"),
        default_severity="MEDIUM",
        logic_summary="Count(all http events per source_ip within window) >= threshold",
        default_threshold=50,
        min_threshold=5,
        max_threshold=2000,
        default_window_minutes=1,
        min_window_minutes=1,
        max_window_minutes=60,
    ),
)


def validate_rule_parameters(rule_id: str, threshold: int, window_minutes: int) -> tuple[bool, str]:
    """Validate rule threshold and window bounds against RULE_CATALOG."""
    for rule in RULE_CATALOG:
        if rule.rule_id == rule_id:
            if not (rule.min_threshold <= threshold <= rule.max_threshold):
                return (
                    False,
                    f"{rule_id}: Threshold must be between {rule.min_threshold} and {rule.max_threshold}.",
                )
            if not (rule.min_window_minutes <= window_minutes <= rule.max_window_minutes):
                return (
                    False,
                    f"{rule_id}: Window must be between {rule.min_window_minutes} and {rule.max_window_minutes} minutes.",
                )
            return True, ""
    return False, f"Unknown rule ID: {rule_id}"


# Supported log format options
SUPPORTED_LOG_FORMATS: dict[str, str] = {
    "auto": "Auto-Detect Format",
    "ssh_auth": "Linux / OpenSSH Authentication Log",
    "syslog": "Syslog (Auth / PAM / Sudo)",
    "apache_access": "Apache Access Log (Common / Combined)",
    "nginx_access": "Nginx Access Log",
    "csv": "Structured Security CSV",
    "json": "Structured Security JSON / NDJSON",
}

# Event type constants used across parser, detection engine, and UI
EVENT_ACCEPTED_PASSWORD = "accepted_password"
EVENT_ACCEPTED_PUBLICKEY = "accepted_publickey"
EVENT_FAILED_PASSWORD = "failed_password"
EVENT_INVALID_USER = "invalid_user"
EVENT_SUDO_FAILED = "sudo_failed"
EVENT_SUDO_SUCCESS = "sudo_success"
EVENT_PAM_AUTH_FAILURE = "pam_auth_failure"
EVENT_HTTP_REQUEST = "http_request"
EVENT_HTTP_CLIENT_ERROR = "http_client_error"
EVENT_HTTP_SERVER_ERROR = "http_server_error"
EVENT_HTTP_UNAUTHORIZED = "http_unauthorized"

FAILURE_EVENT_TYPES = frozenset(
    {EVENT_FAILED_PASSWORD, EVENT_INVALID_USER, EVENT_SUDO_FAILED, EVENT_PAM_AUTH_FAILURE}
)
SUCCESS_EVENT_TYPES = frozenset(
    {EVENT_ACCEPTED_PASSWORD, EVENT_ACCEPTED_PUBLICKEY, EVENT_SUDO_SUCCESS}
)
WEB_EVENT_TYPES = frozenset(
    {EVENT_HTTP_REQUEST, EVENT_HTTP_CLIENT_ERROR, EVENT_HTTP_SERVER_ERROR, EVENT_HTTP_UNAUTHORIZED}
)

# Severity ordering for sorting and filtering
SEVERITY_ORDER = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
}

# Local SQLite database path
DEFAULT_DB_PATH = Path(__file__).resolve().parent / "data" / "cybersentinel.db"

DEFAULT_DETECTION_CONFIG = DetectionConfig()
DEFAULT_PARSER_CONFIG = ParserConfig()
DEFAULT_RISK_WEIGHTS = RiskWeightsConfig()
