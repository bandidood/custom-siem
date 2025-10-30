"""Simple test script for correlation engine."""
from datetime import datetime
from src.correlation import (
    CorrelationEngine,
    CorrelationEvent,
    get_default_rules,
)

# Initialize engine
engine = CorrelationEngine()

# Load default rules
print("Loading default rules...")
default_rules = get_default_rules()
for rule in default_rules:
    engine.add_rule(rule)

print(f"✓ Loaded {len(default_rules)} correlation rules")

# Show loaded rules
print("\nLoaded rules:")
for i, rule in enumerate(engine.list_rules(), 1):
    print(f"  {i}. {rule.name} (ID: {rule.rule_id})")
    print(f"     Threshold: {rule.threshold} events in {rule.time_window}s")
    print(f"     Severity: {rule.severity.value}")
    print()

# Test with sample events
print("Testing SSH brute force detection...")
for i in range(6):
    event = CorrelationEvent(
        timestamp=datetime.utcnow(),
        source="ssh",
        severity="warning",
        message=f"Failed SSH authentication for user admin attempt {i+1}",
        ip_address="192.168.1.100",
        user="admin",
    )
    alerts = engine.process_event(event)
    
    if alerts:
        print(f"\n✓ Alert triggered after {i+1} events!")
        print(f"  Rule: {alerts[0].rule_name}")
        print(f"  Severity: {alerts[0].severity.value}")
        print(f"  Event count: {alerts[0].event_count}")
        print(f"  Description: {alerts[0].description}")
        break
else:
    print("✗ No alert triggered")

# Show statistics
print("\n" + "="*50)
print("Correlation Engine Statistics:")
stats = engine.get_statistics()
for key, value in stats.items():
    print(f"  {key}: {value}")

print("\n✓ Correlation engine test completed successfully!")
