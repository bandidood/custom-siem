"""Predefined threat detection signatures."""
from typing import List
from src.detection.models import (
    ThreatSignature,
    IOCIndicator,
    SignatureType,
    ThreatLevel,
    MitreTactic,
    IOCType,
)


def get_default_signatures() -> List[ThreatSignature]:
    """Get list of predefined threat signatures."""
    return [
        # Web Attacks
        create_sql_injection_signature(),
        create_xss_signature(),
        create_rce_signature(),
        create_lfi_rfi_signature(),
        create_webshell_signature(),
        
        # Malware
        create_ransomware_signature(),
        create_cryptominer_signature(),
        create_backdoor_signature(),
        
        # C2 Communication
        create_c2_beaconing_signature(),
        create_dns_tunneling_signature(),
        
        # Exploits
        create_eternal_blue_signature(),
        create_log4shell_signature(),
        
        # Privilege Escalation
        create_sudo_exploit_signature(),
        create_token_manipulation_signature(),
        
        # Credential Access
        create_credential_dumping_signature(),
        create_password_spraying_signature(),
    ]


def create_sql_injection_signature() -> ThreatSignature:
    """SQL Injection detection."""
    return ThreatSignature(
        signature_id="web_sql_injection",
        name="SQL Injection Attack",
        description="Detects SQL injection attempts in web requests",
        signature_type=SignatureType.WEB_ATTACK,
        threat_level=ThreatLevel.HIGH,
        patterns=[
            r"('|\"|;|--|#|/\*|\*/)\s*(union|select|insert|update|delete|drop|create|alter|exec|execute)",
            r"(\bor\b|\band\b)\s+\d+\s*=\s*\d+",
            r"(union.*select|select.*from|insert.*into|update.*set|delete.*from)",
            r"(char\(|concat\(|substring\(|ascii\(|benchmark\(|sleep\()",
        ],
        keywords=[
            "' or '1'='1",
            "admin'--",
            "' union select",
            "1=1",
            "'; drop table",
        ],
        mitre_tactics=[MitreTactic.INITIAL_ACCESS],
        mitre_techniques=["T1190"],  # Exploit Public-Facing Application
        tags=["web", "sql_injection", "injection"],
        references=[
            "https://owasp.org/www-community/attacks/SQL_Injection",
        ],
        confidence_threshold=0.6,
    )


def create_xss_signature() -> ThreatSignature:
    """Cross-Site Scripting detection."""
    return ThreatSignature(
        signature_id="web_xss",
        name="Cross-Site Scripting (XSS)",
        description="Detects XSS attack attempts",
        signature_type=SignatureType.WEB_ATTACK,
        threat_level=ThreatLevel.MEDIUM,
        patterns=[
            r"<script[^>]*>.*?</script>",
            r"javascript:\s*",
            r"on(load|error|click|mouse)\s*=",
            r"<iframe[^>]*>",
            r"eval\s*\(",
            r"document\.(cookie|write|location)",
        ],
        keywords=[
            "<script>",
            "javascript:",
            "onerror=",
            "onload=",
            "alert(",
            "<iframe",
        ],
        mitre_tactics=[MitreTactic.INITIAL_ACCESS],
        mitre_techniques=["T1189"],  # Drive-by Compromise
        tags=["web", "xss", "injection"],
        references=["https://owasp.org/www-community/attacks/xss/"],
        confidence_threshold=0.6,
    )


def create_rce_signature() -> ThreatSignature:
    """Remote Code Execution detection."""
    return ThreatSignature(
        signature_id="web_rce",
        name="Remote Code Execution",
        description="Detects remote code execution attempts",
        signature_type=SignatureType.EXPLOIT,
        threat_level=ThreatLevel.CRITICAL,
        patterns=[
            r"(bash|sh|cmd|powershell)\s+-c",
            r"(wget|curl)\s+http",
            r"\|\s*(nc|netcat|bash|sh)",
            r"`;.*`",
            r"\$\(.*\)",
            r"eval\s*\(.+\)",
        ],
        keywords=[
            "/bin/bash",
            "/bin/sh",
            "cmd.exe",
            "powershell.exe",
            "system(",
            "exec(",
            "shell_exec",
        ],
        mitre_tactics=[MitreTactic.EXECUTION],
        mitre_techniques=["T1059"],  # Command and Scripting Interpreter
        tags=["web", "rce", "exploit"],
        confidence_threshold=0.7,
    )


def create_lfi_rfi_signature() -> ThreatSignature:
    """Local/Remote File Inclusion detection."""
    return ThreatSignature(
        signature_id="web_lfi_rfi",
        name="File Inclusion Attack",
        description="Detects LFI/RFI attacks",
        signature_type=SignatureType.WEB_ATTACK,
        threat_level=ThreatLevel.HIGH,
        patterns=[
            r"\.\./\.\./",
            r"(etc/passwd|boot\.ini|win\.ini)",
            r"(file|php|data|expect)://",
            r"%00",
            r"(include|require).*\.(txt|log)",
        ],
        keywords=[
            "../../../",
            "/etc/passwd",
            "file://",
            "php://filter",
            "php://input",
        ],
        mitre_tactics=[MitreTactic.INITIAL_ACCESS],
        mitre_techniques=["T1190"],
        tags=["web", "lfi", "rfi", "file_inclusion"],
        confidence_threshold=0.7,
    )


def create_webshell_signature() -> ThreatSignature:
    """Web shell detection."""
    return ThreatSignature(
        signature_id="web_webshell",
        name="Web Shell Activity",
        description="Detects web shell indicators",
        signature_type=SignatureType.PERSISTENCE,
        threat_level=ThreatLevel.CRITICAL,
        patterns=[
            r"c99|r57|wso|b374k|shell",
            r"(passthru|shell_exec|system|exec|popen)\s*\(",
            r"base64_decode.*eval",
            r"FilesMan|Backdoor",
        ],
        keywords=[
            "c99.php",
            "r57.php",
            "wso.php",
            "shell.php",
            "backdoor.php",
            "cmd.php",
        ],
        file_paths=[
            "/var/www/html/shell.php",
            "/var/www/html/cmd.php",
            "C:\\inetpub\\wwwroot\\shell.aspx",
        ],
        mitre_tactics=[MitreTactic.PERSISTENCE, MitreTactic.COMMAND_AND_CONTROL],
        mitre_techniques=["T1505.003"],  # Web Shell
        tags=["web", "webshell", "backdoor", "persistence"],
        confidence_threshold=0.8,
    )


def create_ransomware_signature() -> ThreatSignature:
    """Ransomware detection."""
    return ThreatSignature(
        signature_id="malware_ransomware",
        name="Ransomware Activity",
        description="Detects ransomware indicators",
        signature_type=SignatureType.MALWARE,
        threat_level=ThreatLevel.CRITICAL,
        patterns=[
            r"(encrypt|decrypt|ransom|bitcoin|payment|recover).*files?",
            r"\.encrypted|\.locked|\.crypto",
            r"DECRYPT_INSTRUCTION|HOW_TO_DECRYPT|README",
        ],
        keywords=[
            "encrypted",
            "ransom",
            "bitcoin",
            "decrypt",
            "locked",
            "payment",
            "wannacry",
            "locky",
            "ryuk",
            "maze",
        ],
        file_paths=[
            "README.txt",
            "DECRYPT_INSTRUCTIONS.txt",
            "HOW_TO_DECRYPT.html",
        ],
        mitre_tactics=[MitreTactic.IMPACT],
        mitre_techniques=["T1486"],  # Data Encrypted for Impact
        tags=["malware", "ransomware", "encryption"],
        confidence_threshold=0.8,
    )


def create_cryptominer_signature() -> ThreatSignature:
    """Cryptocurrency miner detection."""
    return ThreatSignature(
        signature_id="malware_cryptominer",
        name="Cryptocurrency Miner",
        description="Detects cryptomining malware",
        signature_type=SignatureType.MALWARE,
        threat_level=ThreatLevel.MEDIUM,
        patterns=[
            r"(xmrig|ccminer|cgminer|ethminer|phoenixminer)",
            r"(stratum\+tcp|mining\.pool)",
            r"--donate-level|--algo|--pool",
        ],
        keywords=[
            "xmrig",
            "ccminer",
            "cryptonight",
            "monero",
            "mining",
            "stratum",
            "minergate",
        ],
        process_names=[
            "xmrig.exe",
            "ccminer.exe",
            "minergate.exe",
            "nscpucnminer",
        ],
        mitre_tactics=[MitreTactic.IMPACT],
        mitre_techniques=["T1496"],  # Resource Hijacking
        tags=["malware", "cryptominer", "mining"],
        confidence_threshold=0.7,
    )


def create_backdoor_signature() -> ThreatSignature:
    """Backdoor detection."""
    return ThreatSignature(
        signature_id="malware_backdoor",
        name="Backdoor Activity",
        description="Detects backdoor malware indicators",
        signature_type=SignatureType.MALWARE,
        threat_level=ThreatLevel.CRITICAL,
        patterns=[
            r"(nc|netcat).*-l.*-p",
            r"(reverse|bind).*shell",
            r"meterpreter|msf|metasploit",
            r"empire|covenant|cobalt",
        ],
        keywords=[
            "backdoor",
            "reverse shell",
            "bind shell",
            "meterpreter",
            "metasploit",
            "cobalt strike",
            "empire",
        ],
        process_names=[
            "nc.exe",
            "netcat.exe",
            "ncat.exe",
        ],
        mitre_tactics=[MitreTactic.PERSISTENCE, MitreTactic.COMMAND_AND_CONTROL],
        mitre_techniques=["T1059", "T1071"],
        tags=["malware", "backdoor", "rat"],
        confidence_threshold=0.8,
    )


def create_c2_beaconing_signature() -> ThreatSignature:
    """C2 beaconing detection."""
    return ThreatSignature(
        signature_id="c2_beaconing",
        name="C2 Beaconing Pattern",
        description="Detects command and control beaconing",
        signature_type=SignatureType.C2_COMMUNICATION,
        threat_level=ThreatLevel.HIGH,
        patterns=[
            r"beacon|heartbeat|checkin",
            r"(GET|POST).*/(update|check|status|ping)",
        ],
        keywords=[
            "beacon",
            "c2",
            "command and control",
            "callback",
            "checkin",
        ],
        network_patterns=[
            r".*:\d{4,5}/[a-zA-Z0-9]{8,}",  # Suspicious URLs
        ],
        mitre_tactics=[MitreTactic.COMMAND_AND_CONTROL],
        mitre_techniques=["T1071", "T1095"],  # Application Layer Protocol, Non-Application Layer Protocol
        tags=["c2", "beaconing", "network"],
        confidence_threshold=0.7,
    )


def create_dns_tunneling_signature() -> ThreatSignature:
    """DNS tunneling detection."""
    return ThreatSignature(
        signature_id="c2_dns_tunneling",
        name="DNS Tunneling",
        description="Detects DNS tunneling for data exfiltration or C2",
        signature_type=SignatureType.C2_COMMUNICATION,
        threat_level=ThreatLevel.HIGH,
        patterns=[
            r"[a-zA-Z0-9]{30,}\.",  # Long subdomains
            r"([a-f0-9]{8,}\.){3,}",  # Hex encoded subdomains
        ],
        keywords=[
            "dns tunnel",
            "iodine",
            "dnscat",
        ],
        mitre_tactics=[MitreTactic.COMMAND_AND_CONTROL, MitreTactic.EXFILTRATION],
        mitre_techniques=["T1071.004", "T1048.003"],  # DNS, Exfiltration Over Alternative Protocol
        tags=["c2", "dns", "tunneling", "exfiltration"],
        confidence_threshold=0.7,
    )


def create_eternal_blue_signature() -> ThreatSignature:
    """EternalBlue exploit detection."""
    return ThreatSignature(
        signature_id="exploit_eternalblue",
        name="EternalBlue Exploit",
        description="Detects EternalBlue (MS17-010) exploitation attempts",
        signature_type=SignatureType.EXPLOIT,
        threat_level=ThreatLevel.CRITICAL,
        patterns=[
            r"MS17-010|CVE-2017-0144",
            r"\\\\.*\\\\IPC\$|\\\\.*\\\\pipe",
            r"SMB.*exploit",
        ],
        keywords=[
            "eternalblue",
            "ms17-010",
            "cve-2017-0144",
            "doublepulsar",
            "smb exploit",
        ],
        mitre_tactics=[MitreTactic.LATERAL_MOVEMENT],
        mitre_techniques=["T1210"],  # Exploitation of Remote Services
        tags=["exploit", "smb", "eternalblue", "wannacry"],
        confidence_threshold=0.8,
    )


def create_log4shell_signature() -> ThreatSignature:
    """Log4Shell exploit detection."""
    return ThreatSignature(
        signature_id="exploit_log4shell",
        name="Log4Shell Exploit",
        description="Detects Log4j (Log4Shell) exploitation attempts",
        signature_type=SignatureType.EXPLOIT,
        threat_level=ThreatLevel.CRITICAL,
        patterns=[
            r"\$\{jndi:(ldap|rmi|dns)://",
            r"CVE-2021-44228|log4shell",
        ],
        keywords=[
            "${jndi:ldap://",
            "${jndi:rmi://",
            "log4shell",
            "cve-2021-44228",
        ],
        mitre_tactics=[MitreTactic.INITIAL_ACCESS, MitreTactic.EXECUTION],
        mitre_techniques=["T1190", "T1059"],
        tags=["exploit", "log4j", "log4shell", "rce"],
        confidence_threshold=0.9,
    )


def create_sudo_exploit_signature() -> ThreatSignature:
    """Sudo vulnerability exploit detection."""
    return ThreatSignature(
        signature_id="privesc_sudo_exploit",
        name="Sudo Privilege Escalation",
        description="Detects sudo vulnerability exploitation",
        signature_type=SignatureType.PRIVILEGE_ESCALATION,
        threat_level=ThreatLevel.HIGH,
        patterns=[
            r"sudo.*NOPASSWD",
            r"sudo\s+-u#-1",
            r"CVE-2019-14287|CVE-2021-3156",
            r"sudoedit|sudo -s",
        ],
        keywords=[
            "sudo exploit",
            "privilege escalation",
            "sudoedit",
            "baron samedit",
        ],
        mitre_tactics=[MitreTactic.PRIVILEGE_ESCALATION],
        mitre_techniques=["T1068", "T1548.003"],  # Exploitation for Privilege Escalation, Sudo
        tags=["privilege_escalation", "sudo", "exploit"],
        confidence_threshold=0.7,
    )


def create_token_manipulation_signature() -> ThreatSignature:
    """Windows token manipulation detection."""
    return ThreatSignature(
        signature_id="privesc_token_manipulation",
        name="Token Manipulation",
        description="Detects Windows access token manipulation",
        signature_type=SignatureType.PRIVILEGE_ESCALATION,
        threat_level=ThreatLevel.HIGH,
        patterns=[
            r"(SeDebugPrivilege|SeImpersonatePrivilege|SeTcbPrivilege)",
            r"token.*impersonat",
            r"incognito|token_hunter",
        ],
        keywords=[
            "impersonate",
            "token manipulation",
            "privilege",
            "incognito",
        ],
        mitre_tactics=[MitreTactic.PRIVILEGE_ESCALATION, MitreTactic.DEFENSE_EVASION],
        mitre_techniques=["T1134"],  # Access Token Manipulation
        tags=["privilege_escalation", "token", "windows"],
        confidence_threshold=0.7,
    )


def create_credential_dumping_signature() -> ThreatSignature:
    """Credential dumping detection."""
    return ThreatSignature(
        signature_id="credaccess_dumping",
        name="Credential Dumping",
        description="Detects credential dumping tools and techniques",
        signature_type=SignatureType.CREDENTIAL_ACCESS,
        threat_level=ThreatLevel.CRITICAL,
        patterns=[
            r"(mimikatz|procdump|pwdump|gsecdump)",
            r"lsass\.exe.*dump",
            r"sekurlsa::(logonpasswords|pth|tickets)",
        ],
        keywords=[
            "mimikatz",
            "procdump",
            "lsass",
            "credential dump",
            "sekurlsa",
            "hashdump",
        ],
        process_names=[
            "mimikatz.exe",
            "procdump.exe",
            "pwdump.exe",
        ],
        mitre_tactics=[MitreTactic.CREDENTIAL_ACCESS],
        mitre_techniques=["T1003"],  # OS Credential Dumping
        tags=["credential_access", "dumping", "lsass"],
        confidence_threshold=0.8,
    )


def create_password_spraying_signature() -> ThreatSignature:
    """Password spraying detection."""
    return ThreatSignature(
        signature_id="credaccess_password_spraying",
        name="Password Spraying Attack",
        description="Detects password spraying attempts",
        signature_type=SignatureType.CREDENTIAL_ACCESS,
        threat_level=ThreatLevel.HIGH,
        patterns=[
            r"password.*spray",
            r"(kerbrute|sprayhound|dafthack)",
        ],
        keywords=[
            "password spray",
            "credential stuffing",
            "kerbrute",
            "sprayhound",
        ],
        mitre_tactics=[MitreTactic.CREDENTIAL_ACCESS],
        mitre_techniques=["T1110.003"],  # Password Spraying
        tags=["credential_access", "password_spray", "brute_force"],
        confidence_threshold=0.7,
    )
