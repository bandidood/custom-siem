"""Correlation module for event correlation and threat detection."""
from src.correlation.engine import CorrelationEngine
from src.correlation.models import (
    CorrelationRule,
    CorrelationEvent,
    CorrelationAlert,
    RuleCondition,
    Severity,
    ConditionType,
)
from src.correlation.rules import get_default_rules

__all__ = [
    "CorrelationEngine",
    "CorrelationRule",
    "CorrelationEvent",
    "CorrelationAlert",
    "RuleCondition",
    "Severity",
    "ConditionType",
    "get_default_rules",
]