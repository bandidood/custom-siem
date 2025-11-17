"""Prometheus metrics for SIEM platform."""
from prometheus_client import Counter, Gauge, Histogram, Info
from typing import Dict
from loguru import logger


# Application info
siem_info = Info("siem_application", "SIEM application information")
siem_info.info({
    "version": "0.1.0",
    "name": "Custom SIEM Platform"
})

# Log metrics
logs_ingested_total = Counter(
    "siem_logs_ingested_total",
    "Total number of logs ingested",
    ["source"]
)

logs_ingestion_errors_total = Counter(
    "siem_logs_ingestion_errors_total",
    "Total number of log ingestion errors"
)

# Alert metrics
alerts_generated_total = Counter(
    "siem_alerts_generated_total",
    "Total number of alerts generated",
    ["alert_type", "severity"]
)

alerts_active = Gauge(
    "siem_alerts_active",
    "Number of active alerts",
    ["severity"]
)

# Detection metrics
threats_detected_total = Counter(
    "siem_threats_detected_total",
    "Total number of threats detected",
    ["signature_type", "threat_level"]
)

correlation_alerts_total = Counter(
    "siem_correlation_alerts_total",
    "Total number of correlation alerts",
    ["rule_name", "severity"]
)

anomalies_detected_total = Counter(
    "siem_anomalies_detected_total",
    "Total number of ML anomalies detected"
)

# Notification metrics
notifications_sent_total = Counter(
    "siem_notifications_sent_total",
    "Total number of notifications sent",
    ["channel", "success"]
)

# API metrics
api_requests_total = Counter(
    "siem_api_requests_total",
    "Total number of API requests",
    ["endpoint", "method", "status"]
)

api_request_duration_seconds = Histogram(
    "siem_api_request_duration_seconds",
    "API request duration in seconds",
    ["endpoint", "method"]
)

# Authentication metrics
auth_attempts_total = Counter(
    "siem_auth_attempts_total",
    "Total number of authentication attempts",
    ["result"]  # success or failure
)

auth_failures_by_ip = Counter(
    "siem_auth_failures_by_ip",
    "Authentication failures by IP address",
    ["ip_address"]
)

# Rate limiting metrics
rate_limit_exceeded_total = Counter(
    "siem_rate_limit_exceeded_total",
    "Total number of rate limit violations",
    ["endpoint"]
)

# Cache metrics
cache_hits_total = Counter(
    "siem_cache_hits_total",
    "Total number of cache hits",
    ["cache_key_prefix"]
)

cache_misses_total = Counter(
    "siem_cache_misses_total",
    "Total number of cache misses",
    ["cache_key_prefix"]
)

# System metrics
correlation_rules_active = Gauge(
    "siem_correlation_rules_active",
    "Number of active correlation rules"
)

threat_signatures_active = Gauge(
    "siem_threat_signatures_active",
    "Number of active threat signatures"
)

event_buffer_size = Gauge(
    "siem_event_buffer_size",
    "Size of correlation event buffer"
)

# Performance metrics
ml_model_prediction_duration_seconds = Histogram(
    "siem_ml_model_prediction_duration_seconds",
    "ML model prediction duration in seconds"
)

signature_scan_duration_seconds = Histogram(
    "siem_signature_scan_duration_seconds",
    "Signature scan duration in seconds"
)

correlation_processing_duration_seconds = Histogram(
    "siem_correlation_processing_duration_seconds",
    "Correlation processing duration in seconds"
)


class MetricsCollector:
    """Centralized metrics collector for SIEM platform."""

    @staticmethod
    def record_log_ingested(source: str = "unknown") -> None:
        """Record a log ingestion."""
        logs_ingested_total.labels(source=source).inc()

    @staticmethod
    def record_log_ingestion_error() -> None:
        """Record a log ingestion error."""
        logs_ingestion_errors_total.inc()

    @staticmethod
    def record_alert(alert_type: str, severity: str) -> None:
        """Record an alert generation."""
        alerts_generated_total.labels(
            alert_type=alert_type,
            severity=severity
        ).inc()

    @staticmethod
    def record_threat_detection(signature_type: str, threat_level: str) -> None:
        """Record a threat detection."""
        threats_detected_total.labels(
            signature_type=signature_type,
            threat_level=threat_level
        ).inc()

    @staticmethod
    def record_correlation_alert(rule_name: str, severity: str) -> None:
        """Record a correlation alert."""
        correlation_alerts_total.labels(
            rule_name=rule_name,
            severity=severity
        ).inc()

    @staticmethod
    def record_anomaly_detection() -> None:
        """Record an anomaly detection."""
        anomalies_detected_total.inc()

    @staticmethod
    def record_notification(channel: str, success: bool) -> None:
        """Record a notification sent."""
        notifications_sent_total.labels(
            channel=channel,
            success=str(success).lower()
        ).inc()

    @staticmethod
    def record_api_request(endpoint: str, method: str, status: int) -> None:
        """Record an API request."""
        api_requests_total.labels(
            endpoint=endpoint,
            method=method,
            status=str(status)
        ).inc()

    @staticmethod
    def record_auth_attempt(success: bool) -> None:
        """Record an authentication attempt."""
        result = "success" if success else "failure"
        auth_attempts_total.labels(result=result).inc()

    @staticmethod
    def record_auth_failure_by_ip(ip_address: str) -> None:
        """Record an authentication failure by IP."""
        auth_failures_by_ip.labels(ip_address=ip_address).inc()

    @staticmethod
    def record_rate_limit_exceeded(endpoint: str) -> None:
        """Record a rate limit violation."""
        rate_limit_exceeded_total.labels(endpoint=endpoint).inc()

    @staticmethod
    def record_cache_hit(cache_key_prefix: str) -> None:
        """Record a cache hit."""
        cache_hits_total.labels(cache_key_prefix=cache_key_prefix).inc()

    @staticmethod
    def record_cache_miss(cache_key_prefix: str) -> None:
        """Record a cache miss."""
        cache_misses_total.labels(cache_key_prefix=cache_key_prefix).inc()

    @staticmethod
    def update_system_metrics(stats: Dict) -> None:
        """Update system-level gauge metrics."""
        if "correlation_engine" in stats:
            correlation_rules_active.set(
                stats["correlation_engine"].get("enabled_rules", 0)
            )
            event_buffer_size.set(
                stats["correlation_engine"].get("buffered_events", 0)
            )

        if "signature_detector" in stats:
            threat_signatures_active.set(
                stats["signature_detector"].get("enabled_signatures", 0)
            )


# Global metrics collector
metrics = MetricsCollector()

logger.info("Prometheus metrics initialized")
