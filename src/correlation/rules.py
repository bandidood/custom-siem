"""Predefined correlation rules for common security threats."""
from typing import List
from src.correlation.models import (
    CorrelationRule,
    RuleCondition,
    Severity,
    ConditionType,
)


def get_default_rules() -> List[CorrelationRule]:
    """
    Get list of predefined correlation rules.

    Returns:
        List of default correlation rules
    """
    return [
        create_brute_force_ssh_rule(),
        create_brute_force_web_rule(),
        create_port_scan_rule(),
        create_privilege_escalation_rule(),
        create_suspicious_file_access_rule(),
        create_multiple_failed_logins_rule(),
        create_data_exfiltration_rule(),
        create_lateral_movement_rule(),
    ]


def create_brute_force_ssh_rule() -> CorrelationRule:
    """Create rule to detect SSH brute force attempts."""
    return CorrelationRule(
        rule_id="ssh_brute_force",
        name="SSH Brute Force Detection",
        description="Detects multiple failed SSH login attempts from same IP",
        enabled=True,
        severity=Severity.HIGH,
        conditions=[
            RuleCondition(
                condition_type=ConditionType.PATTERN,
                field="message",
                operator="regex",
                value=r"(failed|failure|invalid|authentication failure).*ssh",
            ),
        ],
        group_by=["ip_address"],
        time_window=300,  # 5 minutes
        threshold=5,
        tags=["brute_force", "ssh", "authentication"],
        mitre_attack=["T1110.001"],  # Brute Force: Password Guessing
    )


def create_brute_force_web_rule() -> CorrelationRule:
    """Create rule to detect web application brute force."""
    return CorrelationRule(
        rule_id="web_brute_force",
        name="Web Application Brute Force",
        description="Detects multiple failed login attempts to web application",
        enabled=True,
        severity=Severity.HIGH,
        conditions=[
            RuleCondition(
                condition_type=ConditionType.PATTERN,
                field="message",
                operator="regex",
                value=r"(401|403|login failed|invalid credentials)",
            ),
        ],
        group_by=["ip_address"],
        time_window=180,  # 3 minutes
        threshold=10,
        tags=["brute_force", "web", "authentication"],
        mitre_attack=["T1110.001"],
    )


def create_port_scan_rule() -> CorrelationRule:
    """Create rule to detect port scanning activity."""
    return CorrelationRule(
        rule_id="port_scan_detection",
        name="Port Scan Detection",
        description="Detects potential port scanning from single source",
        enabled=True,
        severity=Severity.MEDIUM,
        conditions=[
            RuleCondition(
                condition_type=ConditionType.PATTERN,
                field="message",
                operator="regex",
                value=r"(connection attempt|connection refused|port|syn)",
            ),
        ],
        group_by=["ip_address"],
        time_window=60,  # 1 minute
        threshold=20,
        tags=["reconnaissance", "port_scan", "network"],
        mitre_attack=["T1046"],  # Network Service Discovery
    )


def create_privilege_escalation_rule() -> CorrelationRule:
    """Create rule to detect privilege escalation attempts."""
    return CorrelationRule(
        rule_id="privilege_escalation",
        name="Privilege Escalation Detection",
        description="Detects suspicious privilege escalation activity",
        enabled=True,
        severity=Severity.CRITICAL,
        conditions=[
            RuleCondition(
                condition_type=ConditionType.PATTERN,
                field="message",
                operator="regex",
                value=r"(sudo|su -|privilege|escalat|root access|admin access)",
            ),
        ],
        group_by=["user", "host"],
        time_window=600,  # 10 minutes
        threshold=3,
        tags=["privilege_escalation", "authorization"],
        mitre_attack=["T1068", "T1548"],  # Exploitation, Abuse Elevation Control
    )


def create_suspicious_file_access_rule() -> CorrelationRule:
    """Create rule to detect suspicious file access patterns."""
    return CorrelationRule(
        rule_id="suspicious_file_access",
        name="Suspicious File Access",
        description="Detects multiple accesses to sensitive files",
        enabled=True,
        severity=Severity.HIGH,
        conditions=[
            RuleCondition(
                condition_type=ConditionType.PATTERN,
                field="message",
                operator="regex",
                value=r"(passwd|shadow|\.ssh|id_rsa|credentials|config|\.env)",
            ),
        ],
        group_by=["user"],
        time_window=300,  # 5 minutes
        threshold=5,
        tags=["file_access", "data_access", "sensitive_data"],
        mitre_attack=["T1005", "T1552"],  # Data from Local System, Credentials
    )


def create_multiple_failed_logins_rule() -> CorrelationRule:
    """Create rule to detect multiple failed login attempts."""
    return CorrelationRule(
        rule_id="multiple_failed_logins",
        name="Multiple Failed Logins",
        description="Detects multiple failed login attempts from any user",
        enabled=True,
        severity=Severity.MEDIUM,
        conditions=[
            RuleCondition(
                condition_type=ConditionType.PATTERN,
                field="message",
                operator="regex",
                value=r"(failed login|authentication failed|invalid password|login denied)",
            ),
        ],
        group_by=["user"],
        time_window=600,  # 10 minutes
        threshold=5,
        tags=["authentication", "failed_login"],
        mitre_attack=["T1110"],  # Brute Force
    )


def create_data_exfiltration_rule() -> CorrelationRule:
    """Create rule to detect potential data exfiltration."""
    return CorrelationRule(
        rule_id="data_exfiltration",
        name="Potential Data Exfiltration",
        description="Detects unusual outbound data transfer patterns",
        enabled=True,
        severity=Severity.CRITICAL,
        conditions=[
            RuleCondition(
                condition_type=ConditionType.PATTERN,
                field="message",
                operator="regex",
                value=r"(upload|transfer|exfil|outbound|ftp|scp|rsync)",
            ),
        ],
        group_by=["user", "ip_address"],
        time_window=300,  # 5 minutes
        threshold=10,
        tags=["exfiltration", "data_transfer", "network"],
        mitre_attack=["T1041", "T1048"],  # Exfiltration Over C2, Alternative Protocol
    )


def create_lateral_movement_rule() -> CorrelationRule:
    """Create rule to detect lateral movement attempts."""
    return CorrelationRule(
        rule_id="lateral_movement",
        name="Lateral Movement Detection",
        description="Detects potential lateral movement within network",
        enabled=True,
        severity=Severity.HIGH,
        conditions=[
            RuleCondition(
                condition_type=ConditionType.PATTERN,
                field="message",
                operator="regex",
                value=r"(psexec|wmic|remote|rdp|smb|winrm|ssh.*multiple hosts)",
            ),
        ],
        group_by=["user"],
        time_window=900,  # 15 minutes
        threshold=3,
        tags=["lateral_movement", "network", "persistence"],
        mitre_attack=["T1021"],  # Remote Services
    )
