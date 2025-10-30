# Production Deployment Guide

## Table of Contents
1. [Prerequisites](#prerequisites)
2. [Security Hardening](#security-hardening)
3. [Performance Optimization](#performance-optimization)
4. [Alerting Configuration](#alerting-configuration)
5. [Monitoring & Maintenance](#monitoring--maintenance)
6. [Backup & Recovery](#backup--recovery)

## Prerequisites

### System Requirements
- **CPU**: 4+ cores recommended
- **RAM**: 8GB minimum, 16GB recommended
- **Disk**: 100GB+ SSD (logs grow quickly)
- **OS**: Ubuntu 20.04+ / RHEL 8+ / Docker

### Required Services
- Elasticsearch 8.x
- Kibana 8.x
- Redis 7.x (for caching)
- Python 3.11+

## Security Hardening

### 1. Elasticsearch Authentication

Enable X-Pack security in `docker-compose.yml`:

```yaml
elasticsearch:
  environment:
    - xpack.security.enabled=true
    - ELASTIC_PASSWORD=your-strong-password
```

Update `.env`:
```bash
ELASTICSEARCH_USER=elastic
ELASTICSEARCH_PASSWORD=your-strong-password
```

### 2. API Security

#### Enable JWT Authentication

Add to `src/api/main.py`:

```python
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from jose import JWTError, jwt
from datetime import datetime, timedelta

security = HTTPBearer()

def create_access_token(data: dict) -> str:
    to_encode = data.copy()
    expire = datetime.utcnow() + timedelta(seconds=settings.jwt_expiration)
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, settings.secret_key, algorithm=settings.jwt_algorithm)

def verify_token(credentials: HTTPAuthorizationCredentials = Depends(security)):
    try:
        payload = jwt.decode(
            credentials.credentials,
            settings.secret_key,
            algorithms=[settings.jwt_algorithm]
        )
        return payload
    except JWTError:
        raise HTTPException(status_code=401, detail="Invalid authentication credentials")

# Protect endpoints
@app.post("/api/logs/ingest", dependencies=[Depends(verify_token)])
async def ingest_log(log: LogEntry):
    ...
```

#### Rate Limiting

Install slowapi:
```bash
pip install slowapi
```

Add to API:
```python
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded

limiter = Limiter(key_func=get_remote_address, default_limits=["100/minute"])
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

@app.post("/api/logs/ingest")
@limiter.limit("10/second")
async def ingest_log(request: Request, log: LogEntry):
    ...
```

### 3. TLS/SSL Configuration

#### NGINX Reverse Proxy

`/etc/nginx/sites-available/siem`:

```nginx
server {
    listen 443 ssl http2;
    server_name siem.yourdomain.com;

    ssl_certificate /etc/ssl/certs/siem.crt;
    ssl_certificate_key /etc/ssl/private/siem.key;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ciphers HIGH:!aNULL:!MD5;

    # Security headers
    add_header Strict-Transport-Security "max-age=31536000" always;
    add_header X-Frame-Options "SAMEORIGIN" always;
    add_header X-Content-Type-Options "nosniff" always;
    add_header X-XSS-Protection "1; mode=block" always;

    location /api/ {
        proxy_pass http://localhost:8000;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        
        # Rate limiting
        limit_req zone=api_limit burst=20 nodelay;
    }

    location / {
        proxy_pass http://localhost:5601;  # Kibana
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
    }
}

# HTTP to HTTPS redirect
server {
    listen 80;
    server_name siem.yourdomain.com;
    return 301 https://$server_name$request_uri;
}
```

Enable rate limiting:
```nginx
http {
    limit_req_zone $binary_remote_addr zone=api_limit:10m rate=100r/m;
}
```

### 4. Secrets Management

Use environment variables or secret managers:

```bash
# AWS Secrets Manager
aws secretsmanager get-secret-value --secret-id siem/prod/api-key

# HashiCorp Vault
vault kv get secret/siem/api-key

# Azure Key Vault
az keyvault secret show --vault-name siem-vault --name api-key
```

Update `.env` to load from secrets:
```bash
export SECRET_KEY=$(vault kv get -field=value secret/siem/api-key)
export ELASTICSEARCH_PASSWORD=$(aws secretsmanager get-secret-value --secret-id siem/elastic-pass --query SecretString --output text)
```

## Performance Optimization

### 1. Redis Caching

Add to `docker-compose.yml`:

```yaml
redis:
  image: redis:7-alpine
  command: redis-server --requirepass your-redis-password
  ports:
    - "6379:6379"
  volumes:
    - redis_data:/data
```

Create cache utility `src/utils/cache.py`:

```python
import redis
from functools import wraps
import json
from src.config import settings

cache = redis.Redis(
    host=settings.redis_host,
    port=settings.redis_port,
    password=settings.redis_password,
    db=settings.redis_db,
    decode_responses=True
)

def cached(ttl: int = 3600):
    """Cache decorator for functions."""
    def decorator(func):
        @wraps(func)
        async def wrapper(*args, **kwargs):
            # Generate cache key
            cache_key = f"{func.__name__}:{str(args)}:{str(kwargs)}"
            
            # Try to get from cache
            cached_value = cache.get(cache_key)
            if cached_value:
                return json.loads(cached_value)
            
            # Execute function
            result = await func(*args, **kwargs)
            
            # Store in cache
            cache.setex(cache_key, ttl, json.dumps(result))
            return result
        return wrapper
    return decorator

# Usage
@cached(ttl=300)
async def get_recent_alerts():
    return await es_client.get_recent_alerts()
```

### 2. Database Query Optimization

Optimize Elasticsearch queries:

```python
# Use query_string instead of match for better performance
query = {
    "query": {
        "bool": {
            "must": [
                {"range": {"timestamp": {"gte": "now-1h"}}},
                {"term": {"severity.keyword": "high"}}
            ]
        }
    },
    "_source": ["timestamp", "severity", "message"],  # Only fetch needed fields
    "size": 100
}

# Use scroll API for large result sets
response = await es_client.search(index="siem-logs", body=query, scroll="2m")
```

### 3. Data Retention Policy

Create ILM policy in Elasticsearch:

```bash
curl -X PUT "localhost:9200/_ilm/policy/siem-policy" -H 'Content-Type: application/json' -d'
{
  "policy": {
    "phases": {
      "hot": {
        "actions": {
          "rollover": {
            "max_age": "7d",
            "max_size": "50gb"
          }
        }
      },
      "warm": {
        "min_age": "7d",
        "actions": {
          "shrink": {
            "number_of_shards": 1
          },
          "forcemerge": {
            "max_num_segments": 1
          }
        }
      },
      "cold": {
        "min_age": "30d",
        "actions": {
          "freeze": {}
        }
      },
      "delete": {
        "min_age": "90d",
        "actions": {
          "delete": {}
        }
      }
    }
  }
}
'
```

### 4. Connection Pooling

Optimize Elasticsearch client:

```python
from elasticsearch import AsyncElasticsearch

es_client = AsyncElasticsearch(
    hosts=[f"http://{settings.elasticsearch_host}:{settings.elasticsearch_port}"],
    max_retries=3,
    retry_on_timeout=True,
    http_compress=True,  # Enable compression
    maxsize=25,  # Connection pool size
    timeout=30
)
```

## Alerting Configuration

### 1. Email Notifications (Gmail)

1. Enable 2FA in Gmail
2. Generate App Password: https://myaccount.google.com/apppasswords
3. Update `.env`:

```bash
SMTP_HOST=smtp.gmail.com
SMTP_PORT=587
SMTP_TLS=true
SMTP_USER=your-email@gmail.com
SMTP_PASSWORD=your-app-password
SMTP_FROM=siem-alerts@yourdomain.com
SMTP_TO=security-team@yourdomain.com
```

### 2. Slack Notifications

1. Create Slack App: https://api.slack.com/apps
2. Enable Incoming Webhooks
3. Add webhook URL to `.env`:

```bash
SLACK_WEBHOOK_URL=https://hooks.slack.com/services/T00000000/B00000000/XXXXXXXXXXXXXXXXXXXX
```

### 3. Discord Notifications

1. Server Settings → Integrations → Webhooks
2. Create webhook, copy URL
3. Add to `.env`:

```bash
DISCORD_WEBHOOK_URL=https://discord.com/api/webhooks/123456789/abcdefghijklmnopqrstuvwxyz
```

### 4. Test Notifications

```bash
curl -X POST http://localhost:8000/api/test-alert \
  -H "Content-Type: application/json" \
  -d '{
    "alert_type": "test",
    "severity": "high",
    "description": "Test alert notification",
    "confidence": 0.9
  }'
```

## Monitoring & Maintenance

### 1. Health Checks

Add monitoring endpoint:

```python
@app.get("/api/health/detailed")
async def detailed_health():
    return {
        "api": "healthy",
        "elasticsearch": await es_client.ping(),
        "redis": cache.ping(),
        "timestamp": datetime.utcnow().isoformat()
    }
```

### 2. Prometheus Metrics

Install prometheus-client:

```bash
pip install prometheus-client
```

Add metrics:

```python
from prometheus_client import Counter, Histogram, generate_latest

log_counter = Counter('siem_logs_total', 'Total logs ingested')
alert_counter = Counter('siem_alerts_total', 'Total alerts generated', ['severity'])
request_duration = Histogram('siem_request_duration_seconds', 'Request duration')

@app.get("/metrics")
async def metrics():
    return Response(generate_latest(), media_type="text/plain")
```

### 3. Log Rotation

Configure loguru:

```python
from loguru import logger

logger.add(
    "logs/siem_{time:YYYY-MM-DD}.log",
    rotation="1 day",
    retention="30 days",
    compression="zip",
    level="INFO"
)
```

### 4. Automated Backups

Elasticsearch snapshot script:

```bash
#!/bin/bash
# backup_elasticsearch.sh

DATE=$(date +%Y%m%d_%H%M%S)
BACKUP_DIR="/backups/elasticsearch"

curl -X PUT "localhost:9200/_snapshot/backup_repo" -H 'Content-Type: application/json' -d"
{
  \"type\": \"fs\",
  \"settings\": {
    \"location\": \"$BACKUP_DIR\"
  }
}
"

curl -X PUT "localhost:9200/_snapshot/backup_repo/snapshot_$DATE?wait_for_completion=true"

# Cleanup old backups (keep last 7 days)
find $BACKUP_DIR -type d -mtime +7 -exec rm -rf {} \;
```

Add to crontab:
```bash
0 2 * * * /opt/siem/scripts/backup_elasticsearch.sh
```

## Deployment Checklist

### Pre-Deployment
- [ ] Update all passwords and secrets
- [ ] Configure TLS certificates
- [ ] Set up reverse proxy (NGINX/Traefik)
- [ ] Enable Elasticsearch authentication
- [ ] Configure rate limiting
- [ ] Set up monitoring and alerting
- [ ] Test backup and restore procedures

### Deployment
- [ ] Deploy with docker-compose or Kubernetes
- [ ] Verify all services are running
- [ ] Test API endpoints
- [ ] Verify Kibana dashboards
- [ ] Test alert notifications
- [ ] Run security scan

### Post-Deployment
- [ ] Monitor logs for errors
- [ ] Check performance metrics
- [ ] Verify backups are running
- [ ] Test incident response procedures
- [ ] Document any customizations

## Troubleshooting

### High CPU Usage
```bash
# Check Elasticsearch queries
curl -X GET "localhost:9200/_nodes/stats/thread_pool?pretty"
curl -X GET "localhost:9200/_cat/thread_pool?v"

# Optimize slow queries
curl -X GET "localhost:9200/_nodes/stats/indices/search?pretty"
```

### High Memory Usage
```bash
# Check Elasticsearch heap
curl -X GET "localhost:9200/_nodes/stats/jvm?pretty"

# Adjust heap size in docker-compose.yml
ES_JAVA_OPTS: "-Xms4g -Xmx4g"
```

### Connection Issues
```bash
# Check Elasticsearch cluster health
curl -X GET "localhost:9200/_cluster/health?pretty"

# Check connectivity
docker-compose logs elasticsearch
docker-compose logs siem-app
```

## Support & Resources

- **Documentation**: `/docs` directory
- **Issue Tracker**: GitHub Issues
- **MITRE ATT&CK**: https://attack.mitre.org/
- **Elasticsearch Docs**: https://www.elastic.co/guide/
- **Security Best Practices**: OWASP SIEM Guidelines
