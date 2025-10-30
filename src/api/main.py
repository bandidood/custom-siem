"""FastAPI application for SIEM platform."""
from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from typing import List, Optional
from datetime import datetime, timedelta
from pydantic import BaseModel
from loguru import logger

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


# Initialize FastAPI app
app = FastAPI(
    title="Custom SIEM Platform",
    description="Open-source SIEM platform for SMBs with AI-based threat detection",
    version="0.1.0"
)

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


@app.on_event("startup")
async def startup_event() -> None:
    """Initialize services on startup."""
    logger.info("Starting SIEM application...")
    await es_client.create_indices()
    
    # Load default correlation rules
    default_rules = get_default_rules()
    for rule in default_rules:
        correlation_engine.add_rule(rule)
    logger.info(f"Loaded {len(default_rules)} correlation rules")
    
    logger.info("SIEM application started successfully")


@app.on_event("shutdown")
async def shutdown_event() -> None:
    """Cleanup on shutdown."""
    logger.info("Shutting down SIEM application...")
    await es_client.close()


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


@app.post("/api/logs/ingest")
async def ingest_log(log: LogEntry) -> dict:
    """
    Ingest a single log entry.
    
    Args:
        log: Log entry to ingest
        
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
        
        # Check for anomalies
        anomalies = anomaly_detector.detect_anomalies([parsed_log])
        if anomalies:
            alert_data = {
                "timestamp": datetime.utcnow().isoformat(),
                "alert_type": "anomaly",
                "severity": "high",
                "description": f"Anomalous behavior detected: {parsed_log['message'][:100]}",
                "confidence": float(anomalies[0][1]),
                "status": "open"
            }
            await es_client.index_alert(alert_data)
        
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
            alert_data = {
                "timestamp": corr_alert.triggered_at.isoformat(),
                "alert_type": "correlation",
                "severity": corr_alert.severity.value,
                "description": f"{corr_alert.rule_name}: {corr_alert.description}",
                "rule_id": corr_alert.rule_id,
                "event_count": corr_alert.event_count,
                "confidence": corr_alert.confidence,
                "status": corr_alert.status,
                "tags": corr_alert.tags,
                "mitre_attack": corr_alert.mitre_attack,
            }
            await es_client.index_alert(alert_data)
        
        return {
            "status": "success",
            "message": "Log ingested successfully",
            "correlation_alerts": len(correlation_alerts),
        }
    
    except Exception as e:
        logger.error(f"Error ingesting log: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/api/logs/bulk-ingest")
async def bulk_ingest_logs(logs: List[LogEntry]) -> dict:
    """
    Ingest multiple log entries at once.
    
    Args:
        logs: List of log entries
        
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
            parsed_logs.append(parsed)
        
        await es_client.bulk_index_logs(parsed_logs)
        
        # Check for anomalies in batch
        anomalies = anomaly_detector.detect_anomalies(parsed_logs)
        if anomalies:
            logger.warning(f"Detected {len(anomalies)} anomalies in batch")
        
        return {
            "status": "success",
            "message": f"Ingested {len(logs)} logs",
            "anomalies_detected": len(anomalies)
        }
    
    except Exception as e:
        logger.error(f"Error in bulk ingestion: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/logs/search")
async def search_logs(
    query: Optional[str] = None,
    start_time: Optional[str] = None,
    end_time: Optional[str] = None,
    size: int = Query(default=100, le=1000)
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
        
        return {"total": len(logs), "logs": logs}
    
    except Exception as e:
        logger.error(f"Error searching logs: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/alerts")
async def get_alerts(
    severity: Optional[str] = None,
    limit: int = Query(default=100, le=1000)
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
async def train_ml_model() -> dict:
    """
    Train anomaly detection model on recent logs.
    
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
async def get_stats() -> dict:
    """
    Get system statistics.
    
    Returns:
        System statistics
    """
    try:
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
        
        return {
            "logs_last_24h": len(recent_logs),
            "alerts_total": len(recent_alerts),
            "correlation_engine": correlation_stats,
            "timestamp": datetime.utcnow().isoformat()
        }
    
    except Exception as e:
        logger.error(f"Error getting stats: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/correlation/rules")
async def list_correlation_rules(enabled_only: bool = False) -> dict:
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
async def get_correlation_rule(rule_id: str) -> dict:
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
async def create_correlation_rule(rule: CorrelationRule) -> dict:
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
async def delete_correlation_rule(rule_id: str) -> dict:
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
async def get_correlation_stats() -> dict:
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
