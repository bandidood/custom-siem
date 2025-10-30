# Advanced Threat Detection Module

## Overview

Signature-based threat detection system with 16 predefined signatures covering web attacks, malware, C2 communication, exploits, and more.

## Components

### 1. Models (`models.py`)
- **ThreatSignature**: Signature definition with patterns, IOCs, and MITRE mapping
- **ThreatDetection**: Detected threat instance with confidence scoring
- **IOCIndicator**: Indicators of Compromise (IPs, domains, hashes, etc.)
- **ThreatIntelFeed**: Threat intelligence feed configuration
- **AttackChain**: Multi-stage attack detection
- **BehavioralAnomaly**: Behavioral analysis results

### 2. Signature Detector (`signature_detector.py`)
- Pattern matching (regex)
- Keyword detection
- IOC checking with caching
- Auto-extraction of IPs, domains, URLs, hashes, emails
- Confidence scoring
- Severity calculation

### 3. Predefined Signatures (`signatures.py`)

#### Web Attacks (5 signatures)
1. **SQL Injection** - Detects SQLi patterns (HIGH)
2. **XSS** - Cross-site scripting attempts (MEDIUM)
3. **RCE** - Remote code execution (CRITICAL)
4. **LFI/RFI** - File inclusion attacks (HIGH)
5. **Web Shell** - Web shell indicators (CRITICAL)

#### Malware (3 signatures)
6. **Ransomware** - Encryption/ransom patterns (CRITICAL)
7. **Cryptominer** - Mining malware (MEDIUM)
8. **Backdoor** - Backdoor/RAT indicators (CRITICAL)

#### C2 Communication (2 signatures)
9. **C2 Beaconing** - Command & control patterns (HIGH)
10. **DNS Tunneling** - DNS exfiltration (HIGH)

#### Exploits (2 signatures)
11. **EternalBlue** - MS17-010 exploitation (CRITICAL)
12. **Log4Shell** - Log4j exploit (CRITICAL)

#### Privilege Escalation (2 signatures)
13. **Sudo Exploit** - Sudo vulnerabilities (HIGH)
14. **Token Manipulation** - Windows token abuse (HIGH)

#### Credential Access (2 signatures)
15. **Credential Dumping** - Mimikatz, lsass dumping (CRITICAL)
16. **Password Spraying** - Password spray attacks (HIGH)

## Usage

### Basic Detection

```python
from src.detection import SignatureDetector, get_default_signatures

# Initialize detector
detector = SignatureDetector()

# Load default signatures
for sig in get_default_signatures():
    detector.add_signature(sig)

# Scan a log entry
log_entry = {
    "message": "User admin attempted SQL injection: ' OR '1'='1",
    "ip_address": "192.168.1.100",
    "timestamp": "2025-10-30T00:00:00Z"
}

detections = detector.scan_log(log_entry)

for detection in detections:
    print(f"Threat: {detection.signature_name}")
    print(f"Severity: {detection.threat_level.value}")
    print(f"Confidence: {detection.confidence:.2f}")
    print(f"MITRE: {detection.mitre_techniques}")
```

### Custom Signatures

```python
from src.detection import ThreatSignature, SignatureType, ThreatLevel, MitreTactic

custom_sig = ThreatSignature(
    signature_id="custom_threat",
    name="Custom Threat Pattern",
    description="Detects custom malicious activity",
    signature_type=SignatureType.MALWARE,
    threat_level=ThreatLevel.HIGH,
    patterns=[r"malicious.*pattern"],
    keywords=["malware", "virus"],
    mitre_tactics=[MitreTactic.EXECUTION],
    mitre_techniques=["T1059"],
    confidence_threshold=0.7
)

detector.add_signature(custom_sig)
```

### Adding IOCs

```python
from src.detection import IOCIndicator, IOCType, ThreatLevel

ioc = IOCIndicator(
    ioc_type=IOCType.IP_ADDRESS,
    value="1.2.3.4",
    description="Known C2 server",
    threat_level=ThreatLevel.CRITICAL,
    confidence=1.0,
    tags=["c2", "malware"]
)

detector.add_ioc(ioc)
```

## MITRE ATT&CK Coverage

All signatures are mapped to MITRE ATT&CK tactics and techniques:

- **Initial Access**: T1190 (Exploit Public-Facing Application), T1189 (Drive-by Compromise)
- **Execution**: T1059 (Command and Scripting Interpreter)
- **Persistence**: T1505.003 (Web Shell)
- **Privilege Escalation**: T1068, T1548.003, T1134
- **Defense Evasion**: T1134
- **Credential Access**: T1003, T1110.003
- **Discovery**: (Future)
- **Lateral Movement**: T1210
- **Collection**: (Future)
- **Command and Control**: T1071, T1095
- **Exfiltration**: T1048.003
- **Impact**: T1486, T1496

## Performance

- **IOC Cache**: O(1) lookup for IOCs
- **Pattern Matching**: Compiled regex for fast matching
- **Batch Processing**: Support for bulk log scanning
- **Memory Efficient**: Cached IOCs, no log storage in detector

## Statistics

```python
stats = detector.get_statistics()
# {
#   "total_signatures": 16,
#   "enabled_signatures": 16,
#   "signatures_by_type": {...},
#   "signatures_by_level": {...},
#   "total_iocs": 0,
#   "iocs_by_type": {...}
# }
```

## Next Steps (TODO)

### Integration with API
- [ ] Add signature management endpoints
- [ ] Integrate with log ingestion pipeline
- [ ] Create threat detection dashboard

### Threat Intelligence
- [ ] IP blocklist integration (AbuseIPDB, Spamhaus)
- [ ] Domain reputation (VirusTotal, URLhaus)
- [ ] File hash lookups (VirusTotal, MalwareBazaar)
- [ ] Automated feed updates

### Advanced Detection
- [ ] Behavioral analysis engine
- [ ] Attack chain correlation
- [ ] Multi-stage attack detection
- [ ] Machine learning enhancement

### Testing & Documentation
- [ ] Unit tests for signature detector
- [ ] Integration tests with API
- [ ] Performance benchmarks
- [ ] User documentation

## References

- [MITRE ATT&CK](https://attack.mitre.org/)
- [OWASP Top 10](https://owasp.org/www-project-top-ten/)
- [CVE Database](https://cve.mitre.org/)
- [Sigma Rules](https://github.com/SigmaHQ/sigma)
