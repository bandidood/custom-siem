"""Elasticsearch client for log ingestion and querying."""
from typing import Dict, List, Any, Optional
from datetime import datetime
from elasticsearch import Elasticsearch, AsyncElasticsearch
from elasticsearch.helpers import async_bulk
from loguru import logger

from src.config import settings


class ElasticsearchClient:
    """Handles all Elasticsearch operations for SIEM."""
    
    def __init__(self) -> None:
        """Initialize Elasticsearch client."""
        self.host = settings.elasticsearch_host
        self.port = settings.elasticsearch_port
        self.index_prefix = settings.elasticsearch_index_prefix
        
        self.client = Elasticsearch(
            hosts=[f"http://{self.host}:{self.port}"],
            request_timeout=30,
            max_retries=3,
            retry_on_timeout=True
        )
        
        self.async_client = AsyncElasticsearch(
            hosts=[f"http://{self.host}:{self.port}"],
            request_timeout=30
        )
        
    async def create_indices(self) -> None:
        """Create necessary Elasticsearch indices with proper mappings."""
        indices = {
            f"{self.index_prefix}-logs": {
                "mappings": {
                    "properties": {
                        "timestamp": {"type": "date"},
                        "source": {"type": "keyword"},
                        "severity": {"type": "keyword"},
                        "message": {"type": "text"},
                        "host": {"type": "keyword"},
                        "user": {"type": "keyword"},
                        "ip_address": {"type": "ip"},
                        "event_type": {"type": "keyword"},
                        "raw_log": {"type": "text"}
                    }
                }
            },
            f"{self.index_prefix}-alerts": {
                "mappings": {
                    "properties": {
                        "timestamp": {"type": "date"},
                        "alert_type": {"type": "keyword"},
                        "severity": {"type": "keyword"},
                        "description": {"type": "text"},
                        "source_ip": {"type": "ip"},
                        "destination_ip": {"type": "ip"},
                        "user": {"type": "keyword"},
                        "rule_id": {"type": "keyword"},
                        "confidence": {"type": "float"},
                        "status": {"type": "keyword"}
                    }
                }
            },
            f"{self.index_prefix}-anomalies": {
                "mappings": {
                    "properties": {
                        "timestamp": {"type": "date"},
                        "anomaly_score": {"type": "float"},
                        "feature_name": {"type": "keyword"},
                        "expected_value": {"type": "float"},
                        "actual_value": {"type": "float"},
                        "context": {"type": "object"}
                    }
                }
            }
        }
        
        for index_name, index_config in indices.items():
            if not await self.async_client.indices.exists(index=index_name):
                await self.async_client.indices.create(
                    index=index_name,
                    body=index_config
                )
                logger.info(f"Created index: {index_name}")
    
    async def index_log(self, log_data: Dict[str, Any]) -> None:
        """Index a single log entry."""
        index_name = f"{self.index_prefix}-logs"
        await self.async_client.index(
            index=index_name,
            document=log_data
        )
    
    async def bulk_index_logs(self, logs: List[Dict[str, Any]]) -> None:
        """Bulk index multiple log entries for better performance."""
        actions = [
            {
                "_index": f"{self.index_prefix}-logs",
                "_source": log
            }
            for log in logs
        ]
        
        success, failed = await async_bulk(self.async_client, actions)
        logger.info(f"Bulk indexed {success} logs, {failed} failed")
    
    async def search_logs(
        self,
        query: Optional[Dict[str, Any]] = None,
        start_time: Optional[datetime] = None,
        end_time: Optional[datetime] = None,
        size: int = 100
    ) -> List[Dict[str, Any]]:
        """Search logs with optional time range and query."""
        search_query: Dict[str, Any] = {"bool": {"must": []}}
        
        if query:
            search_query["bool"]["must"].append(query)
        
        if start_time or end_time:
            time_range: Dict[str, Any] = {}
            if start_time:
                time_range["gte"] = start_time.isoformat()
            if end_time:
                time_range["lte"] = end_time.isoformat()
            
            search_query["bool"]["must"].append({
                "range": {"timestamp": time_range}
            })
        
        response = await self.async_client.search(
            index=f"{self.index_prefix}-logs",
            query=search_query,
            size=size,
            sort=[{"timestamp": {"order": "desc"}}]
        )
        
        return [hit["_source"] for hit in response["hits"]["hits"]]
    
    async def index_alert(self, alert_data: Dict[str, Any]) -> None:
        """Index a security alert."""
        index_name = f"{self.index_prefix}-alerts"
        await self.async_client.index(
            index=index_name,
            document=alert_data
        )
        logger.warning(f"Alert indexed: {alert_data.get('alert_type', 'unknown')}")
    
    async def get_recent_alerts(
        self,
        severity: Optional[str] = None,
        limit: int = 100
    ) -> List[Dict[str, Any]]:
        """Retrieve recent alerts, optionally filtered by severity."""
        query: Dict[str, Any] = {"match_all": {}}
        
        if severity:
            query = {"term": {"severity": severity}}
        
        response = await self.async_client.search(
            index=f"{self.index_prefix}-alerts",
            query=query,
            size=limit,
            sort=[{"timestamp": {"order": "desc"}}]
        )
        
        return [hit["_source"] for hit in response["hits"]["hits"]]
    
    async def close(self) -> None:
        """Close Elasticsearch connections."""
        await self.async_client.close()
        self.client.close()
