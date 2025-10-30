# Correlation Engine Documentation

## Overview

The Correlation Engine is a core component of the SIEM platform that detects security threats by analyzing patterns across multiple log events. It uses predefined and custom rules to identify attack scenarios like brute force attempts, port scanning, privilege escalation, and data exfiltration.

## Features

- **Real-time Correlation**: Processes events in real-time and triggers alerts when patterns match
- **Time-based Aggregation**: Groups events within configurable time windows
- **Flexible Grouping**: Groups events by fields like IP address, user, or host
- **Pattern Matching**: Supports regex, exact match, and comparison operators
- **Alert Deduplication**: Prevents duplicate alerts within time windows
- **MITRE ATT&CK Mapping**: Links alerts to MITRE ATT&CK framework techniques

## Architecture

```
Log Ingestion → Correlation Engine → Alert Generation
                      ↓
              Event Buffer (1 hour)
                      ↓
              Rule Matching
                      ↓
              Group & Aggregate
                      ↓
              Threshold Check
```

### Components

1. **Event Buffer**: Stores recent events (default: 1 hour) for pattern matching
2. **Rule Engine**: Evaluates events against active correlation rules
3. **Alert Cache**: Tracks recent alerts to prevent duplicates

## Correlation Rules

### Rule Structure

```python
{
    "rule_id": "unique_identifier",
    "name": "Human-readable name",
    "description": "What this rule detects",
    "enabled": true,
    "severity": "high|medium|low|critical",
    "conditions": [
        {
            "condition_type": "pattern",
            "field": "message",
            "operator": "regex|contains|eq|ne|gt|lt|gte|lte",
            "value": "pattern to match"
        }
    ],
    "group_by": ["ip_address", "user"],
    "time_window": 300,  // seconds
    "threshold": 5,      // minimum events to trigger
    "tags": ["category", "subcategory"],
    "mitre_attack": ["T1110.001"]
}
```

### Condition Operators

| Operator | Description | Example |
|----------|-------------|---------|
| `eq` | Exact equality | `field == value` |
| `ne` | Not equal | `field != value` |
| `gt` | Greater than | `field > value` |
| `lt` | Less than | `field < value` |
| `gte` | Greater than or equal | `field >= value` |
| `lte` | Less than or equal | `field <= value` |
| `contains` | String contains | `value in field` |
| `regex` | Regular expression | `re.search(value, field)` |

## Predefined Rules

### 1. SSH Brute Force Detection
- **Rule ID**: `ssh_brute_force`
- **Threshold**: 5 failed attempts in 5 minutes
- **Groups By**: IP address
- **MITRE**: T1110.001 (Brute Force: Password Guessing)

### 2. Web Application Brute Force
- **Rule ID**: `web_brute_force`
- **Threshold**: 10 failed attempts in 3 minutes
- **Groups By**: IP address
- **MITRE**: T1110.001

### 3. Port Scan Detection
- **Rule ID**: `port_scan_detection`
- **Threshold**: 20 connection attempts in 1 minute
- **Groups By**: IP address
- **MITRE**: T1046 (Network Service Discovery)

### 4. Privilege Escalation
- **Rule ID**: `privilege_escalation`
- **Threshold**: 3 attempts in 10 minutes
- **Groups By**: User and Host
- **MITRE**: T1068, T1548

### 5. Suspicious File Access
- **Rule ID**: `suspicious_file_access`
- **Threshold**: 5 accesses in 5 minutes
- **Groups By**: User
- **MITRE**: T1005, T1552

### 6. Data Exfiltration
- **Rule ID**: `data_exfiltration`
- **Threshold**: 10 transfer events in 5 minutes
- **Groups By**: User and IP
- **MITRE**: T1041, T1048

### 7. Lateral Movement
- **Rule ID**: `lateral_movement`
- **Threshold**: 3 remote access attempts in 15 minutes
- **Groups By**: User
- **MITRE**: T1021

### 8. Multiple Failed Logins
- **Rule ID**: `multiple_failed_logins`
- **Threshold**: 5 failures in 10 minutes
- **Groups By**: User
- **MITRE**: T1110

## API Endpoints

### List All Rules
```http
GET /api/correlation/rules?enabled_only=false
```

**Response:**
```json
{
    "total": 8,
    "rules": [...]
}
```

### Get Specific Rule
```http
GET /api/correlation/rules/{rule_id}
```

### Create/Update Rule
```http
POST /api/correlation/rules
Content-Type: application/json

{
    "rule_id": "custom_rule",
    "name": "Custom Detection Rule",
    ...
}
```

### Delete Rule
```http
DELETE /api/correlation/rules/{rule_id}
```

### Get Correlation Statistics
```http
GET /api/correlation/stats
```

**Response:**
```json
{
    "total_rules": 8,
    "enabled_rules": 8,
    "buffered_events": 1234,
    "cached_alerts": 5
}
```

## Usage Examples

### Creating a Custom Rule

```python
from src.correlation import CorrelationRule, RuleCondition, Severity, ConditionType

custom_rule = CorrelationRule(
    rule_id="custom_malware_detection",
    name="Malware Detection",
    description="Detects potential malware execution patterns",
    enabled=True,
    severity=Severity.CRITICAL,
    conditions=[
        RuleCondition(
            condition_type=ConditionType.PATTERN,
            field="message",
            operator="regex",
            value=r"(malware|virus|trojan|ransomware)",
        ),
    ],
    group_by=["host"],
    time_window=600,
    threshold=3,
    tags=["malware", "execution"],
    mitre_attack=["T1204"],
)

# Add via API
import requests
response = requests.post(
    "http://localhost:8000/api/correlation/rules",
    json=custom_rule.dict()
)
```

### Testing Rules with Sample Events

```bash
# Send test logs via API
curl -X POST http://localhost:8000/api/logs/ingest \
  -H "Content-Type: application/json" \
  -d '{
    "message": "Failed SSH authentication for user admin",
    "source": "ssh",
    "severity": "warning",
    "ip_address": "192.168.1.100"
  }'
```

## Configuration

### Environment Variables

```bash
# Correlation Engine Settings
CORRELATION_BUFFER_MAX_AGE=3600  # Event buffer retention (seconds)
```

### Tuning Recommendations

#### High-Traffic Environments
- Increase `time_window` for rules to reduce false positives
- Increase `threshold` values for noisy events
- Consider enabling only critical rules

#### Low-Traffic Environments
- Decrease `time_window` for faster detection
- Decrease `threshold` values for better coverage
- Enable all available rules

## Performance Considerations

### Event Buffer Management
- Events older than 1 hour are automatically removed
- Buffer is cleaned on each event processing
- Memory usage scales with event rate

### Rule Complexity
- More conditions = slower evaluation
- Regex patterns can be CPU-intensive
- Group-by fields increase memory usage

### Optimization Tips
1. Use specific regex patterns (avoid `.*` when possible)
2. Limit number of active rules to essential detections
3. Use appropriate time windows (shorter = faster processing)
4. Monitor correlation statistics regularly

## Alert Deduplication

The engine prevents duplicate alerts using a cache mechanism:

```python
cache_key = f"{rule_id}:{group_values}"
# Alert suppressed if same key triggered within time_window
```

This prevents alert fatigue from repeated pattern matches.

## Integration with SIEM

### Log Ingestion Flow

```
1. Log arrives via API
2. Parsed and indexed to Elasticsearch
3. Converted to CorrelationEvent
4. Processed by correlation engine
5. Matching rules trigger alerts
6. Alerts indexed to siem-alerts
```

### Alert Structure

```json
{
    "alert_id": "uuid",
    "rule_id": "ssh_brute_force",
    "rule_name": "SSH Brute Force Detection",
    "severity": "high",
    "description": "Detects multiple failed SSH login attempts",
    "triggered_at": "2025-10-30T00:00:00Z",
    "event_count": 5,
    "matched_events": [...],
    "group_key": {"ip_address": "192.168.1.100"},
    "confidence": 1.0,
    "status": "open",
    "tags": ["brute_force", "ssh"],
    "mitre_attack": ["T1110.001"]
}
```

## Troubleshooting

### Rules Not Triggering

1. **Check rule is enabled**: `GET /api/correlation/rules/{rule_id}`
2. **Verify conditions match**: Test with sample events
3. **Check time window**: Events may be outside window
4. **Review threshold**: May be too high for event rate

### High Memory Usage

1. Reduce `buffer_max_age` (default: 3600 seconds)
2. Disable unused rules
3. Increase time between buffer cleanups

### False Positives

1. Increase `threshold` values
2. Refine regex patterns to be more specific
3. Add additional conditions to narrow matches
4. Adjust `time_window` to longer periods

## Best Practices

1. **Start with Default Rules**: Test predefined rules before creating custom ones
2. **Monitor False Positives**: Review alerts regularly and tune thresholds
3. **Use MITRE Mapping**: Tag rules with ATT&CK techniques for context
4. **Document Custom Rules**: Add clear descriptions and tags
5. **Test Before Deploying**: Validate rules in test environment
6. **Regular Review**: Audit rules quarterly and remove outdated ones
7. **Group Strategically**: Use appropriate grouping fields for detection type
8. **Balance Sensitivity**: Too low = false positives, too high = missed threats

## Advanced Topics

### Multi-Stage Attack Detection

Create rule sequences for complex attack chains:

```python
# Stage 1: Reconnaissance
recon_rule = CorrelationRule(
    rule_id="recon_stage",
    threshold=10,
    tags=["attack_stage_1"]
)

# Stage 2: Exploitation
exploit_rule = CorrelationRule(
    rule_id="exploit_stage",
    threshold=1,
    tags=["attack_stage_2"]
)

# Correlate stages in application logic
```

### Machine Learning Integration

Combine correlation rules with ML anomaly detection:

1. ML detects anomalous patterns
2. Correlation rules provide context
3. Combined confidence scores improve accuracy

### Threat Intelligence Integration

Enhance rules with external threat intel:

```python
# Check IP against threat feeds
if event.ip_address in threat_intel_ips:
    severity = Severity.CRITICAL
```

## References

- [MITRE ATT&CK Framework](https://attack.mitre.org/)
- [OWASP Security Logging Guide](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html)
- [NIST Cybersecurity Framework](https://www.nist.gov/cyberframework)
