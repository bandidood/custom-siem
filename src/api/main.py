"""FastAPI application for SIEM platform."""
from fastapi import FastAPI, HTTPException, Query, Depends, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import OAuth2PasswordRequestForm
from typing import List, Optional
from datetime import datetime, timedelta
from pydantic import BaseModel
from loguru import logger
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded

from src.config import settings
from src.ingestion.elasticsearch_client import ElasticsearchClient
from src.ingestion.log_parser import LogParser
from src.ml_models.anomaly_detector import AnomalyDetector
from src.correlation import (
    CorrelationEngine,
    CorrelationEvent,
    CorrelationRule,
    get_default_rules,
)
from src.detection.signature_detector import SignatureDetector
from src.detection.signatures import get_default_signatures
from src.alerting.notifier import AlertNotifier
from src.cache import cache
from src.monitoring import metrics
from src.api.auth import (
    authenticate_user,
    create_access_token,
    get_current_active_user,
    Token,
    User,
    ACCESS_TOKEN_EXPIRE_MINUTES,
)
from prometheus_client import generate_latest, CONTENT_TYPE_LATEST


# Pydantic models
class LogEntry(BaseModel):
    """Log entry model."""
    message: str
    source: Optional[str] = "api"
    severity: Optional[str] = "info"
    host: Optional[str] = None
    user: Optional[str] = None
    ip_address: Optional[str] = None


class Alert(BaseModel):
    """Alert model."""
    alert_type: str
    severity: str
    description: str
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    user: Optional[str] = None


# Initialize rate limiter
limiter = Limiter(key_func=get_remote_address)

# Initialize FastAPI app
app = FastAPI(
    title="Custom SIEM Platform",
    description="Open-source SIEM platform for SMBs with AI-based threat detection",
    version="0.1.0"
)

# Add rate limiter to app
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

# CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Initialize components
es_client = ElasticsearchClient()
log_parser = LogParser()
anomaly_detector = AnomalyDetector()
correlation_engine = CorrelationEngine()
signature_detector = SignatureDetector()
alert_notifier = AlertNotifier()


def prepare_alert_for_notification(alert_data: dict, alert_type: str) -> dict:
    """
    Prepare alert data for notification system.

    Args:
        alert_data: Raw alert data from detection engine
        alert_type: Type of alert (anomaly, signature, correlation)

    Returns:
        Formatted alert dict for notifier
    """
    notification_alert = {
        "alert_type": alert_type,
        "severity": alert_data.get("severity", "medium"),
        "confidence": alert_data.get("confidence", 0.5),
        "description": alert_data.get("description", ""),
        "detected_at": alert_data.get("timestamp", datetime.utcnow().isoformat()),
        "triggered_at": alert_data.get("timestamp", datetime.utcnow().isoformat()),
        "source_ip": alert_data.get("source_ip"),
        "destination_ip": alert_data.get("destination_ip"),
        "user": alert_data.get("user"),
        "host": alert_data.get("host"),
        "process": alert_data.get("process"),
    }

    # Add type-specific fields
    if alert_type == "signature":
        notification_alert["signature_name"] = alert_data.get("signature_name")
        notification_alert["mitre_techniques"] = alert_data.get("mitre_techniques", [])
    elif alert_type == "correlation":
        notification_alert["rule_name"] = alert_data.get("rule_name")
        notification_alert["mitre_techniques"] = alert_data.get("mitre_attack", {}).get("techniques", [])
    elif alert_type == "anomaly":
        notification_alert["signature_name"] = "ML Anomaly Detection"
        notification_alert["mitre_techniques"] = []

    return notification_alert


@app.on_event("startup")
async def startup_event() -> None:
    """Initialize services on startup."""
    logger.info("Starting SIEM application...")
    await es_client.create_indices()

    # Connect to Redis cache
    await cache.connect()

    # Load default correlation rules
    default_rules = get_default_rules()
    for rule in default_rules:
        correlation_engine.add_rule(rule)
    logger.info(f"Loaded {len(default_rules)} correlation rules")

    # Load default threat signatures
    default_signatures = get_default_signatures()
    for signature in default_signatures:
        signature_detector.add_signature(signature)
    logger.info(f"Loaded {len(default_signatures)} threat signatures")

    # Configure alert notification channels
    alert_notifier.enabled_channels["email"] = bool(
        settings.SMTP_HOST and settings.SMTP_FROM and settings.SMTP_TO
    )
    alert_notifier.enabled_channels["slack"] = bool(settings.SLACK_WEBHOOK_URL)
    alert_notifier.enabled_channels["discord"] = bool(settings.DISCORD_WEBHOOK_URL)
    alert_notifier.enabled_channels["webhook"] = bool(settings.CUSTOM_WEBHOOK_URL)

    enabled_channels = [ch for ch, enabled in alert_notifier.enabled_channels.items() if enabled]
    logger.info(f"Alert notification channels: {', '.join(enabled_channels) if enabled_channels else 'none configured'}")

    logger.info("SIEM application started successfully")


@app.on_event("shutdown")
async def shutdown_event() -> None:
    """Cleanup on shutdown."""
    logger.info("Shutting down SIEM application...")
    await es_client.close()
    await cache.close()


@app.get("/")
async def root() -> dict:
    """Root endpoint."""
    return {
        "name": "Custom SIEM Platform",
        "version": "0.1.0",
        "status": "operational"
    }


@app.get("/health")
async def health_check() -> dict:
    """Health check endpoint."""
    return {
        "status": "healthy",
        "timestamp": datetime.utcnow().isoformat()
    }


@app.get("/metrics")
async def metrics_endpoint():
    """
    Prometheus metrics endpoint.

    Returns:
        Prometheus metrics in text format
    """
    from fastapi.responses import Response

    # Update system metrics before exposing
    try:
        stats = {
            "correlation_engine": correlation_engine.get_statistics(),
            "signature_detector": signature_detector.get_statistics(),
        }
        metrics.update_system_metrics(stats)
    except Exception as e:
        logger.error(f"Error updating metrics: {e}")

    # Generate Prometheus metrics
    prometheus_data = generate_latest()

    return Response(content=prometheus_data, media_type=CONTENT_TYPE_LATEST)


@app.post("/api/auth/login", response_model=Token)
@limiter.limit("5/minute")
async def login(request: Request, form_data: OAuth2PasswordRequestForm = Depends()) -> Token:
    """
    Authenticate user and return JWT token.

    Args:
        form_data: OAuth2 password request form

    Returns:
        JWT access token

    Raises:
        HTTPException: If authentication fails
    """
    user = authenticate_user(form_data.username, form_data.password)
    if not user:
        # Record failed authentication attempt
        metrics.record_auth_attempt(success=False)
        remote_addr = request.client.host if request.client else "unknown"
        metrics.record_auth_failure_by_ip(remote_addr)

        raise HTTPException(
            status_code=401,
            detail="Incorrect username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # Record successful authentication
    metrics.record_auth_attempt(success=True)

    access_token_expires = timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    access_token = create_access_token(
        data={"sub": user.username}, expires_delta=access_token_expires
    )

    logger.info(f"User {user.username} authenticated successfully")

    return Token(access_token=access_token, token_type="bearer")


@app.post("/api/logs/ingest")
@limiter.limit("100/minute")
async def ingest_log(
    request: Request,
    log: LogEntry,
    current_user: User = Depends(get_current_active_user)
) -> dict:
    """
    Ingest a single log entry.

    Args:
        log: Log entry to ingest
        current_user: Authenticated user

    Returns:
        Confirmation of ingestion
    """
    try:
        # Parse log
        parsed_log = log_parser.parse(log.message)
        
        # Override with provided metadata
        if log.source:
            parsed_log["source"] = log.source
        if log.severity:
            parsed_log["severity"] = log.severity
        if log.host:
            parsed_log["host"] = log.host
        if log.user:
            parsed_log["user"] = log.user
        if log.ip_address:
            parsed_log["ip_address"] = log.ip_address
        
        # Index log
        await es_client.index_log(parsed_log)

        # Record log ingestion metric
        metrics.record_log_ingested(source=parsed_log.get("source", "unknown"))

        # Check for anomalies
        anomalies = anomaly_detector.detect_anomalies([parsed_log])
        if anomalies:
            # Record anomaly detection
            metrics.record_anomaly_detection()
            metrics.record_alert("anomaly", "high")

            alert_data = {
                "timestamp": datetime.utcnow().isoformat(),
                "alert_type": "anomaly",
                "severity": "high",
                "description": f"Anomalous behavior detected: {parsed_log['message'][:100]}",
                "confidence": float(anomalies[0][1]),
                "status": "open"
            }
            await es_client.index_alert(alert_data)

            # Send notification for anomaly
            notification_data = prepare_alert_for_notification(alert_data, "anomaly")
            notification_results = await alert_notifier.send_alert(notification_data, severity_threshold="medium")

            # Record notification metrics
            for channel, success in notification_results.items():
                metrics.record_notification(channel, success)

        # Check for signature-based threats
        threat_detections = signature_detector.scan_log(parsed_log)
        for detection in threat_detections:
            # Record threat detection metric
            metrics.record_threat_detection(
                detection.signature_type.value,
                detection.threat_level.value
            )
            metrics.record_alert("signature", detection.threat_level.value)

            alert_data = {
                "timestamp": datetime.utcnow().isoformat(),
                "alert_type": "signature",
                "severity": detection.threat_level.value,
                "description": f"{detection.signature_name}: {detection.signature_type.value}",
                "signature_id": detection.signature_id,
                "signature_name": detection.signature_name,
                "confidence": detection.confidence,
                "threat_level": detection.threat_level.value,
                "matched_patterns": detection.matched_patterns,
                "matched_iocs": detection.matched_iocs,
                "matched_keywords": detection.matched_keywords,
                "source_ip": detection.source_ip,
                "destination_ip": detection.destination_ip,
                "user": detection.user,
                "host": detection.host,
                "process": detection.process,
                "severity_score": detection.severity_score,
                "mitre_tactics": [t.value for t in detection.mitre_tactics],
                "mitre_techniques": detection.mitre_techniques,
                "tags": detection.tags,
                "status": "open"
            }
            await es_client.index_alert(alert_data)

            # Send notification for signature detection
            notification_data = prepare_alert_for_notification(alert_data, "signature")
            notification_results = await alert_notifier.send_alert(notification_data, severity_threshold="medium")

            # Record notification metrics
            for channel, success in notification_results.items():
                metrics.record_notification(channel, success)

        # Check correlation rules
        correlation_event = CorrelationEvent(
            timestamp=datetime.fromisoformat(parsed_log["timestamp"]),
            source=parsed_log.get("source", "unknown"),
            severity=parsed_log.get("severity", "info"),
            message=parsed_log["message"],
            ip_address=parsed_log.get("ip_address"),
            user=parsed_log.get("user"),
            host=parsed_log.get("host"),
            raw_data=parsed_log,
        )
        
        correlation_alerts = correlation_engine.process_event(correlation_event)
        for corr_alert in correlation_alerts:
            # Record correlation alert metric
            metrics.record_correlation_alert(
                corr_alert.rule_name,
                corr_alert.severity.value
            )
            metrics.record_alert("correlation", corr_alert.severity.value)

            alert_data = {
                "timestamp": corr_alert.triggered_at.isoformat(),
                "alert_type": "correlation",
                "severity": corr_alert.severity.value,
                "description": f"{corr_alert.rule_name}: {corr_alert.description}",
                "rule_id": corr_alert.rule_id,
                "rule_name": corr_alert.rule_name,
                "event_count": corr_alert.event_count,
                "confidence": corr_alert.confidence,
                "status": corr_alert.status,
                "tags": corr_alert.tags,
                "mitre_attack": corr_alert.mitre_attack,
            }
            await es_client.index_alert(alert_data)

            # Send notification for correlation alert
            notification_data = prepare_alert_for_notification(alert_data, "correlation")
            notification_results = await alert_notifier.send_alert(notification_data, severity_threshold="medium")

            # Record notification metrics
            for channel, success in notification_results.items():
                metrics.record_notification(channel, success)
        
        return {
            "status": "success",
            "message": "Log ingested successfully",
            "correlation_alerts": len(correlation_alerts),
            "signature_detections": len(threat_detections),
        }
    
    except Exception as e:
        logger.error(f"Error ingesting log: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/api/logs/bulk-ingest")
@limiter.limit("50/minute")
async def bulk_ingest_logs(
    request: Request,
    logs: List[LogEntry],
    current_user: User = Depends(get_current_active_user)
) -> dict:
    """
    Ingest multiple log entries at once.

    Args:
        logs: List of log entries
        current_user: Authenticated user

    Returns:
        Confirmation of bulk ingestion
    """
    try:
        parsed_logs = []
        for log in logs:
            parsed = log_parser.parse(log.message)
            if log.source:
                parsed["source"] = log.source
            if log.severity:
                parsed["severity"] = log.severity
            if log.host:
                parsed["host"] = log.host
            if log.user:
                parsed["user"] = log.user
            if log.ip_address:
                parsed["ip_address"] = log.ip_address
            parsed_logs.append(parsed)

        await es_client.bulk_index_logs(parsed_logs)

        # Check for anomalies in batch
        anomalies = anomaly_detector.detect_anomalies(parsed_logs)
        if anomalies:
            logger.warning(f"Detected {len(anomalies)} anomalies in batch")

        # Check for signature-based threats in batch
        total_threat_detections = 0
        for parsed_log in parsed_logs:
            threat_detections = signature_detector.scan_log(parsed_log)
            total_threat_detections += len(threat_detections)

            for detection in threat_detections:
                alert_data = {
                    "timestamp": datetime.utcnow().isoformat(),
                    "alert_type": "signature",
                    "severity": detection.threat_level.value,
                    "description": f"{detection.signature_name}: {detection.signature_type.value}",
                    "signature_id": detection.signature_id,
                    "signature_name": detection.signature_name,
                    "confidence": detection.confidence,
                    "threat_level": detection.threat_level.value,
                    "matched_patterns": detection.matched_patterns,
                    "matched_iocs": detection.matched_iocs,
                    "matched_keywords": detection.matched_keywords,
                    "source_ip": detection.source_ip,
                    "destination_ip": detection.destination_ip,
                    "user": detection.user,
                    "host": detection.host,
                    "process": detection.process,
                    "severity_score": detection.severity_score,
                    "mitre_tactics": [t.value for t in detection.mitre_tactics],
                    "mitre_techniques": detection.mitre_techniques,
                    "tags": detection.tags,
                    "status": "open"
                }
                await es_client.index_alert(alert_data)

                # Send notification for signature detection
                notification_data = prepare_alert_for_notification(alert_data, "signature")
                await alert_notifier.send_alert(notification_data, severity_threshold="high")

            # Process correlation for each log
            correlation_event = CorrelationEvent(
                timestamp=datetime.fromisoformat(parsed_log["timestamp"]),
                source=parsed_log.get("source", "unknown"),
                severity=parsed_log.get("severity", "info"),
                message=parsed_log["message"],
                ip_address=parsed_log.get("ip_address"),
                user=parsed_log.get("user"),
                host=parsed_log.get("host"),
                raw_data=parsed_log,
            )

            correlation_alerts = correlation_engine.process_event(correlation_event)
            for corr_alert in correlation_alerts:
                alert_data = {
                    "timestamp": corr_alert.triggered_at.isoformat(),
                    "alert_type": "correlation",
                    "severity": corr_alert.severity.value,
                    "description": f"{corr_alert.rule_name}: {corr_alert.description}",
                    "rule_id": corr_alert.rule_id,
                    "rule_name": corr_alert.rule_name,
                    "event_count": corr_alert.event_count,
                    "confidence": corr_alert.confidence,
                    "status": corr_alert.status,
                    "tags": corr_alert.tags,
                    "mitre_attack": corr_alert.mitre_attack,
                }
                await es_client.index_alert(alert_data)

                # Send notification for correlation alert
                notification_data = prepare_alert_for_notification(alert_data, "correlation")
                await alert_notifier.send_alert(notification_data, severity_threshold="high")

        return {
            "status": "success",
            "message": f"Ingested {len(logs)} logs",
            "anomalies_detected": len(anomalies),
            "signature_detections": total_threat_detections,
        }

    except Exception as e:
        logger.error(f"Error in bulk ingestion: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/logs/search")
async def search_logs(
    query: Optional[str] = None,
    start_time: Optional[str] = None,
    end_time: Optional[str] = None,
    size: int = Query(default=100, le=1000),
    current_user: User = Depends(get_current_active_user)
) -> dict:
    """
    Search logs with optional filters.

    Args:
        query: Search query string
        start_time: Start time filter (ISO format)
        end_time: End time filter (ISO format)
        size: Number of results to return

    Returns:
        Matching log entries
    """
    try:
        # Generate cache key
        cache_key = cache.cache_key(
            "search", query=query, start=start_time, end=end_time, size=size
        )
        full_cache_key = f"logs:search:{cache_key}"

        # Try cache first
        cached_result = await cache.get(full_cache_key)
        if cached_result:
            return cached_result

        start_dt = datetime.fromisoformat(start_time) if start_time else None
        end_dt = datetime.fromisoformat(end_time) if end_time else None

        search_query = None
        if query:
            search_query = {"match": {"message": query}}

        logs = await es_client.search_logs(
            query=search_query,
            start_time=start_dt,
            end_time=end_dt,
            size=size
        )

        result = {"total": len(logs), "logs": logs}

        # Cache result for 5 minutes
        await cache.set(full_cache_key, result, ttl=300)

        return result

    except Exception as e:
        logger.error(f"Error searching logs: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/alerts")
async def get_alerts(
    severity: Optional[str] = None,
    limit: int = Query(default=100, le=1000),
    current_user: User = Depends(get_current_active_user)
) -> dict:
    """
    Retrieve recent alerts.
    
    Args:
        severity: Filter by severity level
        limit: Maximum number of alerts to return
        
    Returns:
        List of alerts
    """
    try:
        alerts = await es_client.get_recent_alerts(severity=severity, limit=limit)
        return {"total": len(alerts), "alerts": alerts}
    
    except Exception as e:
        logger.error(f"Error retrieving alerts: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/api/ml/train")
async def train_ml_model(current_user: User = Depends(get_current_active_user)) -> dict:
    """
    Train anomaly detection model on recent logs.

    Args:
        current_user: Authenticated user

    Returns:
        Training status
    """
    try:
        # Get last 7 days of logs for training
        end_time = datetime.utcnow()
        start_time = end_time - timedelta(days=7)
        
        logs = await es_client.search_logs(
            start_time=start_time,
            end_time=end_time,
            size=10000
        )
        
        if len(logs) < 100:
            raise HTTPException(
                status_code=400,
                detail="Insufficient data for training. Need at least 100 logs."
            )
        
        anomaly_detector.train(logs)
        
        return {
            "status": "success",
            "message": f"Model trained on {len(logs)} logs",
            "training_period": {
                "start": start_time.isoformat(),
                "end": end_time.isoformat()
            }
        }
    
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error training model: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/stats")
async def get_stats(current_user: User = Depends(get_current_active_user)) -> dict:
    """
    Get system statistics.

    Args:
        current_user: Authenticated user

    Returns:
        System statistics
    """
    try:
        # Try cache first (cached for 1 minute)
        cache_key = "stats:system"
        cached_result = await cache.get(cache_key)
        if cached_result:
            return cached_result

        # Get recent logs count
        end_time = datetime.utcnow()
        start_time = end_time - timedelta(hours=24)

        recent_logs = await es_client.search_logs(
            start_time=start_time,
            end_time=end_time,
            size=1000
        )

        recent_alerts = await es_client.get_recent_alerts(limit=1000)
        correlation_stats = correlation_engine.get_statistics()
        signature_stats = signature_detector.get_statistics()

        result = {
            "logs_last_24h": len(recent_logs),
            "alerts_total": len(recent_alerts),
            "correlation_engine": correlation_stats,
            "signature_detector": signature_stats,
            "timestamp": datetime.utcnow().isoformat()
        }

        # Cache for 1 minute
        await cache.set(cache_key, result, ttl=60)

        return result

    except Exception as e:
        logger.error(f"Error getting stats: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/correlation/rules")
async def list_correlation_rules(
    enabled_only: bool = False,
    current_user: User = Depends(get_current_active_user)
) -> dict:
    """
    List all correlation rules.
    
    Args:
        enabled_only: If True, only return enabled rules
        
    Returns:
        List of correlation rules
    """
    try:
        rules = correlation_engine.list_rules(enabled_only=enabled_only)
        return {
            "total": len(rules),
            "rules": [rule.dict() for rule in rules]
        }
    except Exception as e:
        logger.error(f"Error listing correlation rules: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/correlation/rules/{rule_id}")
async def get_correlation_rule(
    rule_id: str,
    current_user: User = Depends(get_current_active_user)
) -> dict:
    """
    Get a specific correlation rule.
    
    Args:
        rule_id: Rule identifier
        
    Returns:
        Correlation rule details
    """
    try:
        rule = correlation_engine.get_rule(rule_id)
        if not rule:
            raise HTTPException(status_code=404, detail=f"Rule {rule_id} not found")
        return rule.dict()
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error getting correlation rule: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/api/correlation/rules")
@limiter.limit("20/minute")
async def create_correlation_rule(
    request: Request,
    rule: CorrelationRule,
    current_user: User = Depends(get_current_active_user)
) -> dict:
    """
    Create or update a correlation rule.
    
    Args:
        rule: Correlation rule to create/update
        
    Returns:
        Confirmation message
    """
    try:
        correlation_engine.add_rule(rule)
        return {
            "status": "success",
            "message": f"Rule {rule.rule_id} created/updated successfully"
        }
    except Exception as e:
        logger.error(f"Error creating correlation rule: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.delete("/api/correlation/rules/{rule_id}")
@limiter.limit("20/minute")
async def delete_correlation_rule(
    request: Request,
    rule_id: str,
    current_user: User = Depends(get_current_active_user)
) -> dict:
    """
    Delete a correlation rule.
    
    Args:
        rule_id: Rule identifier to delete
        
    Returns:
        Confirmation message
    """
    try:
        success = correlation_engine.remove_rule(rule_id)
        if not success:
            raise HTTPException(status_code=404, detail=f"Rule {rule_id} not found")
        return {
            "status": "success",
            "message": f"Rule {rule_id} deleted successfully"
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error deleting correlation rule: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/correlation/stats")
async def get_correlation_stats(current_user: User = Depends(get_current_active_user)) -> dict:
    """
    Get correlation engine statistics.

    Returns:
        Correlation engine statistics
    """
    try:
        return correlation_engine.get_statistics()
    except Exception as e:
        logger.error(f"Error getting correlation stats: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/signatures")
async def list_signatures(
    enabled_only: bool = False,
    signature_type: Optional[str] = None,
    current_user: User = Depends(get_current_active_user)
) -> dict:
    """
    List all threat signatures.

    Args:
        enabled_only: If True, only return enabled signatures
        signature_type: Filter by signature type

    Returns:
        List of threat signatures
    """
    try:
        from src.detection.models import SignatureType

        sig_type = None
        if signature_type:
            try:
                sig_type = SignatureType(signature_type)
            except ValueError:
                raise HTTPException(
                    status_code=400,
                    detail=f"Invalid signature type: {signature_type}"
                )

        signatures = signature_detector.list_signatures(
            enabled_only=enabled_only,
            signature_type=sig_type
        )

        return {
            "total": len(signatures),
            "signatures": [sig.dict() for sig in signatures]
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error listing signatures: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/signatures/{signature_id}")
async def get_signature(
    signature_id: str,
    current_user: User = Depends(get_current_active_user)
) -> dict:
    """
    Get a specific threat signature.

    Args:
        signature_id: Signature identifier

    Returns:
        Threat signature details
    """
    try:
        signature = signature_detector.get_signature(signature_id)
        if not signature:
            raise HTTPException(
                status_code=404,
                detail=f"Signature {signature_id} not found"
            )
        return signature.dict()
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error getting signature: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/signatures/stats")
async def get_signature_stats(current_user: User = Depends(get_current_active_user)) -> dict:
    """
    Get signature detector statistics.

    Returns:
        Signature detector statistics
    """
    try:
        return signature_detector.get_statistics()
    except Exception as e:
        logger.error(f"Error getting signature stats: {e}")
        raise HTTPException(status_code=500, detail=str(e))
