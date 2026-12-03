"""MITRE ATT&CK technique mappings for CyberSentinel detection rules.

Mappings are strictly defensive reference annotations for analyst triage.
An alert matching a technique indicates behavioral similarity to that
technique in observed logs; it does not imply a complete attack lifecycle
or confirmed compromise.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class MitreMapping:
    """MITRE ATT&CK Enterprise technique reference for a detection rule."""

    rule_id: str
    technique_id: str
    technique_name: str
    tactic: str
    detection_rationale: str
    reference_url: str
    limitations: str


MITRE_MAPPINGS: dict[str, MitreMapping] = {
    "CS-SSH-001": MitreMapping(
        rule_id="CS-SSH-001",
        technique_id="T1110.001",
        technique_name="Brute Force: Password Guessing",
        tactic="Credential Access",
        detection_rationale=(
            "Repeated failed SSH authentication attempts from a single source IP "
            "within a short sliding window are consistent with automated password guessing."
        ),
        reference_url="https://attack.mitre.org/techniques/T1110/001/",
        limitations=(
            "Cannot distinguish malicious password guessing from misconfigured "
            "automation scripts or multiple users behind a shared NAT gateway."
        ),
    ),
    "CS-SSH-002": MitreMapping(
        rule_id="CS-SSH-002",
        technique_id="T1110.003",
        technique_name="Brute Force: Password Spraying",
        tactic="Credential Access",
        detection_rationale=(
            "Failed SSH logins from one source IP targeting multiple distinct usernames "
            "within a correlation window align with password spraying or account enumeration."
        ),
        reference_url="https://attack.mitre.org/techniques/T1110/003/",
        limitations=(
            "Authorized vulnerability scanners or jump-host misconfigurations can "
            "produce similar multi-user failure patterns."
        ),
    ),
    "CS-SSH-003": MitreMapping(
        rule_id="CS-SSH-003",
        technique_id="T1078",
        technique_name="Valid Accounts",
        tactic="Initial Access / Persistence",
        detection_rationale=(
            "A successful SSH login immediately following a burst of authentication "
            "failures from the same IP may indicate an attacker authenticating with a "
            "guessed or compromised valid account."
        ),
        reference_url="https://attack.mitre.org/techniques/T1078/",
        limitations=(
            "A legitimate user mistyping their password or passphrase multiple times "
            "before succeeding triggers the same pattern; requires owner verification."
        ),
    ),
    "CS-SSH-004": MitreMapping(
        rule_id="CS-SSH-004",
        technique_id="T1087.001",
        technique_name="Account Discovery: Local Account",
        tactic="Discovery",
        detection_rationale=(
            "Repeated SSH authentication attempts against non-existent ('invalid user') "
            "accounts indicate probing to discover valid local usernames."
        ),
        reference_url="https://attack.mitre.org/techniques/T1087/001/",
        limitations=(
            "Internet-facing SSH daemons routinely receive opportunistic dictionary "
            "probes; does not by itself indicate targeted reconnaissance."
        ),
    ),
    "CS-WEB-001": MitreMapping(
        rule_id="CS-WEB-001",
        technique_id="T1190",
        technique_name="Exploit Public-Facing Application",
        tactic="Initial Access",
        detection_rationale=(
            "HTTP requests containing path traversal, sensitive config paths (.env, "
            ".git), SQL injection, or command-injection indicators suggest probing or "
            "exploitation attempts against a web application."
        ),
        reference_url="https://attack.mitre.org/techniques/T1190/",
        limitations=(
            "Pattern matching on URLs only observes request strings, not whether the "
            "application was vulnerable or whether exploitation succeeded."
        ),
    ),
    "CS-WEB-002": MitreMapping(
        rule_id="CS-WEB-002",
        technique_id="T1595.002",
        technique_name="Active Scanning: Vulnerability Scanning",
        tactic="Reconnaissance",
        detection_rationale=(
            "High bursts of HTTP 4xx/5xx error responses to a single source IP are "
            "characteristic of automated directory brute-forcing or vulnerability scanning."
        ),
        reference_url="https://attack.mitre.org/techniques/T1595/002/",
        limitations=(
            "Broken client links, missing static assets, or application outages can "
            "also generate elevated 4xx/5xx error bursts."
        ),
    ),
    "CS-WEB-003": MitreMapping(
        rule_id="CS-WEB-003",
        technique_id="T1110",
        technique_name="Brute Force",
        tactic="Credential Access",
        detection_rationale=(
            "Repeated HTTP 401/403 unauthorized responses to a single IP within a "
            "sliding window suggest credential brute-forcing or forced-browsing against "
            "protected endpoints."
        ),
        reference_url="https://attack.mitre.org/techniques/T1110/",
        limitations=(
            "Expired API tokens or misconfigured service clients retrying failed "
            "requests can produce identical 401/403 bursts."
        ),
    ),
    "CS-WEB-004": MitreMapping(
        rule_id="CS-WEB-004",
        technique_id="T1595",
        technique_name="Active Scanning",
        tactic="Reconnaissance",
        detection_rationale=(
            "Excessive HTTP request volume from a single IP within a short time window "
            "can indicate automated scraping, aggressive scanning, or application-layer "
            "flooding."
        ),
        reference_url="https://attack.mitre.org/techniques/T1595/",
        limitations=(
            "High-traffic NAT gateways, load-test tools, or legitimate crawlers may "
            "exceed static request-rate thresholds."
        ),
    ),
}


def get_mitre_mapping(rule_id: str) -> MitreMapping | None:
    """Return the MITRE ATT&CK mapping for a rule ID, or None if unmapped."""
    return MITRE_MAPPINGS.get(rule_id)
