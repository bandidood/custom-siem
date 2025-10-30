"""Correlation engine for detecting security patterns across events."""
from typing import List, Dict, Any, Optional, Tuple
from datetime import datetime, timedelta
from collections import defaultdict
import re
import uuid
from loguru import logger

from src.correlation.models import (
    CorrelationRule,
    RuleCondition,
    CorrelationEvent,
    CorrelationAlert,
    Severity,
    ConditionType,
)


class CorrelationEngine:
    """Engine for correlating security events and detecting attack patterns."""

    def __init__(self) -> None:
        """Initialize correlation engine."""
        self.rules: Dict[str, CorrelationRule] = {}
        self.event_buffer: List[Tuple[datetime, CorrelationEvent]] = []
        self.alert_cache: Dict[str, datetime] = {}  # Prevent duplicate alerts
        self.buffer_max_age = 3600  # Keep events for 1 hour
        logger.info("Correlation engine initialized")

    def add_rule(self, rule: CorrelationRule) -> None:
        """
        Add or update a correlation rule.

        Args:
            rule: Correlation rule to add
        """
        self.rules[rule.rule_id] = rule
        logger.info(f"Added correlation rule: {rule.rule_id} - {rule.name}")

    def remove_rule(self, rule_id: str) -> bool:
        """
        Remove a correlation rule.

        Args:
            rule_id: ID of rule to remove

        Returns:
            True if rule was removed, False if not found
        """
        if rule_id in self.rules:
            del self.rules[rule_id]
            logger.info(f"Removed correlation rule: {rule_id}")
            return True
        return False

    def get_rule(self, rule_id: str) -> Optional[CorrelationRule]:
        """
        Get a correlation rule by ID.

        Args:
            rule_id: Rule identifier

        Returns:
            Correlation rule or None if not found
        """
        return self.rules.get(rule_id)

    def list_rules(self, enabled_only: bool = False) -> List[CorrelationRule]:
        """
        List all correlation rules.

        Args:
            enabled_only: If True, only return enabled rules

        Returns:
            List of correlation rules
        """
        rules = list(self.rules.values())
        if enabled_only:
            rules = [r for r in rules if r.enabled]
        return rules

    def process_event(self, event: CorrelationEvent) -> List[CorrelationAlert]:
        """
        Process a single event against all active rules.

        Args:
            event: Event to process

        Returns:
            List of alerts generated
        """
        # Clean old events from buffer
        self._clean_event_buffer()

        # Add event to buffer
        self.event_buffer.append((datetime.utcnow(), event))

        # Check event against all enabled rules
        alerts = []
        for rule in self.rules.values():
            if not rule.enabled:
                continue

            alert = self._check_rule(rule, event)
            if alert:
                # Check if we recently alerted for this pattern
                cache_key = self._get_alert_cache_key(rule, alert)
                if not self._is_duplicate_alert(cache_key, rule.time_window):
                    alerts.append(alert)
                    self.alert_cache[cache_key] = datetime.utcnow()
                    logger.warning(
                        f"Correlation alert triggered: {rule.name} "
                        f"({alert.event_count} events)"
                    )

        return alerts

    def _check_rule(
        self, rule: CorrelationRule, current_event: CorrelationEvent
    ) -> Optional[CorrelationAlert]:
        """
        Check if a rule matches current event and historical buffer.

        Args:
            rule: Rule to check
            current_event: Current event being processed

        Returns:
            Alert if rule matches, None otherwise
        """
        # Get relevant events from buffer
        cutoff_time = datetime.utcnow() - timedelta(seconds=rule.time_window)
        relevant_events = [
            event
            for timestamp, event in self.event_buffer
            if timestamp >= cutoff_time
        ]

        # Filter events matching rule conditions
        matching_events = []
        for event in relevant_events:
            if self._event_matches_conditions(event, rule.conditions):
                matching_events.append(event)

        # Group events if needed
        if rule.group_by:
            grouped_events = self._group_events(matching_events, rule.group_by)

            # Check each group against threshold
            for group_key, events in grouped_events.items():
                if len(events) >= rule.threshold:
                    return self._create_alert(rule, events, group_key)
        else:
            # No grouping - check total count
            if len(matching_events) >= rule.threshold:
                return self._create_alert(rule, matching_events)

        return None

    def _event_matches_conditions(
        self, event: CorrelationEvent, conditions: List[RuleCondition]
    ) -> bool:
        """
        Check if an event matches all conditions.

        Args:
            event: Event to check
            conditions: List of conditions to match

        Returns:
            True if all conditions match
        """
        for condition in conditions:
            if not self._evaluate_condition(event, condition):
                return False
        return True

    def _evaluate_condition(
        self, event: CorrelationEvent, condition: RuleCondition
    ) -> bool:
        """
        Evaluate a single condition against an event.

        Args:
            event: Event to evaluate
            condition: Condition to check

        Returns:
            True if condition matches
        """
        # Get field value from event
        field_value = getattr(event, condition.field, None)
        if field_value is None:
            field_value = event.raw_data.get(condition.field)
        
        if field_value is None:
            return False

        # Evaluate based on operator
        operator = condition.operator.lower()
        target_value = condition.value

        try:
            if operator == "eq":
                return field_value == target_value
            elif operator == "ne":
                return field_value != target_value
            elif operator == "gt":
                return float(field_value) > float(target_value)
            elif operator == "lt":
                return float(field_value) < float(target_value)
            elif operator == "gte":
                return float(field_value) >= float(target_value)
            elif operator == "lte":
                return float(field_value) <= float(target_value)
            elif operator == "contains":
                return target_value in str(field_value)
            elif operator == "regex":
                return bool(re.search(target_value, str(field_value)))
            else:
                logger.warning(f"Unknown operator: {operator}")
                return False
        except (ValueError, TypeError) as e:
            logger.debug(f"Error evaluating condition: {e}")
            return False

    def _group_events(
        self, events: List[CorrelationEvent], group_by: List[str]
    ) -> Dict[Tuple[str, ...], List[CorrelationEvent]]:
        """
        Group events by specified fields.

        Args:
            events: Events to group
            group_by: Fields to group by

        Returns:
            Dictionary mapping group keys to event lists
        """
        grouped: Dict[Tuple[str, ...], List[CorrelationEvent]] = defaultdict(list)

        for event in events:
            # Create group key from specified fields
            key_values = []
            for field in group_by:
                value = getattr(event, field, None)
                if value is None:
                    value = event.raw_data.get(field, "unknown")
                key_values.append(str(value))

            group_key = tuple(key_values)
            grouped[group_key].append(event)

        return grouped

    def _create_alert(
        self,
        rule: CorrelationRule,
        events: List[CorrelationEvent],
        group_key: Optional[Tuple[str, ...]] = None,
    ) -> CorrelationAlert:
        """
        Create an alert from matched events.

        Args:
            rule: Rule that was triggered
            events: Matching events
            group_key: Optional group key for grouped alerts

        Returns:
            Correlation alert
        """
        # Convert events to dictionaries for alert
        matched_events = []
        for event in events[-10:]:  # Limit to last 10 events
            matched_events.append({
                "timestamp": event.timestamp.isoformat(),
                "source": event.source,
                "message": event.message,
                "ip_address": event.ip_address,
                "user": event.user,
                "host": event.host,
            })

        # Create group key dict if applicable
        group_key_dict = None
        if group_key and rule.group_by:
            group_key_dict = dict(zip(rule.group_by, group_key))

        alert = CorrelationAlert(
            alert_id=str(uuid.uuid4()),
            rule_id=rule.rule_id,
            rule_name=rule.name,
            severity=rule.severity,
            description=rule.description,
            triggered_at=datetime.utcnow(),
            event_count=len(events),
            matched_events=matched_events,
            group_key=group_key_dict,
            tags=rule.tags,
            mitre_attack=rule.mitre_attack,
        )

        return alert

    def _get_alert_cache_key(
        self, rule: CorrelationRule, alert: CorrelationAlert
    ) -> str:
        """
        Generate cache key for alert deduplication.

        Args:
            rule: Rule that triggered
            alert: Generated alert

        Returns:
            Cache key string
        """
        key_parts = [rule.rule_id]
        if alert.group_key:
            key_parts.extend(alert.group_key.values())
        return ":".join(str(p) for p in key_parts)

    def _is_duplicate_alert(self, cache_key: str, time_window: int) -> bool:
        """
        Check if alert is a duplicate within time window.

        Args:
            cache_key: Alert cache key
            time_window: Time window in seconds

        Returns:
            True if duplicate alert exists
        """
        if cache_key not in self.alert_cache:
            return False

        last_alert_time = self.alert_cache[cache_key]
        cutoff = datetime.utcnow() - timedelta(seconds=time_window)
        return last_alert_time >= cutoff

    def _clean_event_buffer(self) -> None:
        """Remove old events from buffer to prevent memory bloat."""
        cutoff_time = datetime.utcnow() - timedelta(seconds=self.buffer_max_age)
        self.event_buffer = [
            (timestamp, event)
            for timestamp, event in self.event_buffer
            if timestamp >= cutoff_time
        ]

    def get_statistics(self) -> Dict[str, Any]:
        """
        Get engine statistics.

        Returns:
            Dictionary with statistics
        """
        return {
            "total_rules": len(self.rules),
            "enabled_rules": sum(1 for r in self.rules.values() if r.enabled),
            "buffered_events": len(self.event_buffer),
            "cached_alerts": len(self.alert_cache),
        }
