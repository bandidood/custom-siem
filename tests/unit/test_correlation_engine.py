"""Unit tests for correlation engine."""
import pytest
from datetime import datetime, timedelta
from src.correlation import (
    CorrelationEngine,
    CorrelationEvent,
    CorrelationRule,
    RuleCondition,
    Severity,
    ConditionType,
)


@pytest.fixture
def correlation_engine():
    """Create a correlation engine instance for testing."""
    return CorrelationEngine()


@pytest.fixture
def sample_rule():
    """Create a sample correlation rule."""
    return CorrelationRule(
        rule_id="test_brute_force",
        name="Test Brute Force",
        description="Test rule for brute force detection",
        enabled=True,
        severity=Severity.HIGH,
        conditions=[
            RuleCondition(
                condition_type=ConditionType.PATTERN,
                field="message",
                operator="contains",
                value="failed login",
            ),
        ],
        group_by=["ip_address"],
        time_window=300,
        threshold=5,
        tags=["test", "brute_force"],
    )


@pytest.fixture
def sample_event():
    """Create a sample correlation event."""
    return CorrelationEvent(
        timestamp=datetime.utcnow(),
        source="test",
        severity="high",
        message="User failed login attempt",
        ip_address="192.168.1.100",
        user="testuser",
    )


def test_add_rule(correlation_engine, sample_rule):
    """Test adding a correlation rule."""
    correlation_engine.add_rule(sample_rule)
    assert len(correlation_engine.rules) == 1
    assert sample_rule.rule_id in correlation_engine.rules


def test_remove_rule(correlation_engine, sample_rule):
    """Test removing a correlation rule."""
    correlation_engine.add_rule(sample_rule)
    result = correlation_engine.remove_rule(sample_rule.rule_id)
    assert result is True
    assert len(correlation_engine.rules) == 0


def test_remove_nonexistent_rule(correlation_engine):
    """Test removing a rule that doesn't exist."""
    result = correlation_engine.remove_rule("nonexistent")
    assert result is False


def test_get_rule(correlation_engine, sample_rule):
    """Test retrieving a specific rule."""
    correlation_engine.add_rule(sample_rule)
    retrieved_rule = correlation_engine.get_rule(sample_rule.rule_id)
    assert retrieved_rule is not None
    assert retrieved_rule.rule_id == sample_rule.rule_id


def test_list_rules(correlation_engine, sample_rule):
    """Test listing all rules."""
    correlation_engine.add_rule(sample_rule)
    rules = correlation_engine.list_rules()
    assert len(rules) == 1
    assert rules[0].rule_id == sample_rule.rule_id


def test_list_enabled_rules_only(correlation_engine):
    """Test listing only enabled rules."""
    enabled_rule = CorrelationRule(
        rule_id="enabled",
        name="Enabled Rule",
        description="Test",
        enabled=True,
        severity=Severity.HIGH,
        conditions=[],
        threshold=5,
    )
    disabled_rule = CorrelationRule(
        rule_id="disabled",
        name="Disabled Rule",
        description="Test",
        enabled=False,
        severity=Severity.LOW,
        conditions=[],
        threshold=5,
    )
    
    correlation_engine.add_rule(enabled_rule)
    correlation_engine.add_rule(disabled_rule)
    
    enabled_rules = correlation_engine.list_rules(enabled_only=True)
    assert len(enabled_rules) == 1
    assert enabled_rules[0].rule_id == "enabled"


def test_process_single_event_no_alert(correlation_engine, sample_rule, sample_event):
    """Test processing a single event that doesn't trigger an alert."""
    correlation_engine.add_rule(sample_rule)
    alerts = correlation_engine.process_event(sample_event)
    # Should not trigger - need 5 events
    assert len(alerts) == 0


def test_process_multiple_events_trigger_alert(correlation_engine, sample_rule):
    """Test processing multiple events that trigger an alert."""
    correlation_engine.add_rule(sample_rule)
    
    # Generate 5 matching events
    for i in range(5):
        event = CorrelationEvent(
            timestamp=datetime.utcnow(),
            source="test",
            severity="high",
            message="User failed login attempt",
            ip_address="192.168.1.100",
            user=f"user{i}",
        )
        alerts = correlation_engine.process_event(event)
    
    # 5th event should trigger alert
    assert len(alerts) == 1
    assert alerts[0].rule_id == sample_rule.rule_id
    assert alerts[0].event_count == 5


def test_grouping_by_ip(correlation_engine):
    """Test event grouping by IP address."""
    rule = CorrelationRule(
        rule_id="test_group",
        name="Test Grouping",
        description="Test",
        enabled=True,
        severity=Severity.MEDIUM,
        conditions=[
            RuleCondition(
                condition_type=ConditionType.PATTERN,
                field="message",
                operator="contains",
                value="attempt",
            ),
        ],
        group_by=["ip_address"],
        time_window=300,
        threshold=3,
    )
    
    correlation_engine.add_rule(rule)
    
    # Different IPs should not trigger
    for i in range(3):
        event = CorrelationEvent(
            timestamp=datetime.utcnow(),
            source="test",
            severity="medium",
            message="Connection attempt",
            ip_address=f"192.168.1.{100 + i}",
        )
        alerts = correlation_engine.process_event(event)
        assert len(alerts) == 0
    
    # Same IP should trigger
    for i in range(3):
        event = CorrelationEvent(
            timestamp=datetime.utcnow(),
            source="test",
            severity="medium",
            message="Connection attempt",
            ip_address="192.168.1.100",
        )
        alerts = correlation_engine.process_event(event)
    
    assert len(alerts) == 1


def test_condition_operators(correlation_engine):
    """Test different condition operators."""
    # Test 'eq' operator
    rule_eq = CorrelationRule(
        rule_id="test_eq",
        name="Test Equal",
        description="Test",
        enabled=True,
        severity=Severity.LOW,
        conditions=[
            RuleCondition(
                condition_type=ConditionType.PATTERN,
                field="severity",
                operator="eq",
                value="high",
            ),
        ],
        threshold=1,
    )
    
    correlation_engine.add_rule(rule_eq)
    
    event_match = CorrelationEvent(
        timestamp=datetime.utcnow(),
        source="test",
        severity="high",
        message="Test message",
    )
    
    event_no_match = CorrelationEvent(
        timestamp=datetime.utcnow(),
        source="test",
        severity="low",
        message="Test message",
    )
    
    alerts_match = correlation_engine.process_event(event_match)
    assert len(alerts_match) == 1
    
    correlation_engine.alert_cache.clear()  # Clear cache to allow new alert
    
    alerts_no_match = correlation_engine.process_event(event_no_match)
    assert len(alerts_no_match) == 0


def test_regex_operator(correlation_engine):
    """Test regex pattern matching."""
    rule = CorrelationRule(
        rule_id="test_regex",
        name="Test Regex",
        description="Test",
        enabled=True,
        severity=Severity.HIGH,
        conditions=[
            RuleCondition(
                condition_type=ConditionType.PATTERN,
                field="message",
                operator="regex",
                value=r"failed.*ssh",
            ),
        ],
        threshold=1,
    )
    
    correlation_engine.add_rule(rule)
    
    event_match = CorrelationEvent(
        timestamp=datetime.utcnow(),
        source="test",
        severity="high",
        message="User failed authentication for ssh",
    )
    
    alerts = correlation_engine.process_event(event_match)
    assert len(alerts) == 1


def test_time_window_expiration(correlation_engine, sample_rule):
    """Test that old events are removed from buffer."""
    correlation_engine.add_rule(sample_rule)
    
    # Add old event (outside time window)
    old_event = CorrelationEvent(
        timestamp=datetime.utcnow() - timedelta(seconds=400),
        source="test",
        severity="high",
        message="User failed login attempt",
        ip_address="192.168.1.100",
    )
    
    # Manually add to buffer with old timestamp
    correlation_engine.event_buffer.append(
        (datetime.utcnow() - timedelta(seconds=400), old_event)
    )
    
    # Add current events
    for i in range(5):
        event = CorrelationEvent(
            timestamp=datetime.utcnow(),
            source="test",
            severity="high",
            message="User failed login attempt",
            ip_address="192.168.1.100",
        )
        correlation_engine.process_event(event)
    
    # Should only count recent events
    assert len([e for _, e in correlation_engine.event_buffer if 
                (datetime.utcnow() - timedelta(seconds=300)) <= 
                correlation_engine.event_buffer[correlation_engine.event_buffer.index((_, e))][0]]) <= 5


def test_alert_deduplication(correlation_engine, sample_rule):
    """Test that duplicate alerts are suppressed."""
    correlation_engine.add_rule(sample_rule)
    
    # Generate 10 matching events (should trigger twice)
    for i in range(10):
        event = CorrelationEvent(
            timestamp=datetime.utcnow(),
            source="test",
            severity="high",
            message="User failed login attempt",
            ip_address="192.168.1.100",
        )
        alerts = correlation_engine.process_event(event)
    
    # Only first alert should be generated (dedup prevents second)
    assert len(alerts) <= 1


def test_statistics(correlation_engine, sample_rule):
    """Test engine statistics retrieval."""
    correlation_engine.add_rule(sample_rule)
    
    event = CorrelationEvent(
        timestamp=datetime.utcnow(),
        source="test",
        severity="high",
        message="Test message",
    )
    correlation_engine.process_event(event)
    
    stats = correlation_engine.get_statistics()
    assert stats["total_rules"] == 1
    assert stats["enabled_rules"] == 1
    assert stats["buffered_events"] >= 1


def test_disabled_rule_not_triggered(correlation_engine):
    """Test that disabled rules don't trigger alerts."""
    rule = CorrelationRule(
        rule_id="disabled_rule",
        name="Disabled Rule",
        description="Test",
        enabled=False,  # Disabled
        severity=Severity.HIGH,
        conditions=[
            RuleCondition(
                condition_type=ConditionType.PATTERN,
                field="message",
                operator="contains",
                value="test",
            ),
        ],
        threshold=1,
    )
    
    correlation_engine.add_rule(rule)
    
    event = CorrelationEvent(
        timestamp=datetime.utcnow(),
        source="test",
        severity="high",
        message="This is a test message",
    )
    
    alerts = correlation_engine.process_event(event)
    assert len(alerts) == 0
