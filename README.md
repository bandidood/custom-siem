# 🛡️ Custom SIEM Platform

**Production-ready SIEM solution** for SMBs with AI-powered threat detection, real-time correlation, and multi-channel alerting.

## ✨ Key Features

### 🤖 Detection Engines (3 layers)
- **ML Anomaly Detection**: Isolation Forest algorithm for behavioral analysis
- **Correlation Engine**: 8 real-time rules for attack pattern detection
- **Signature Detection**: 16 threat signatures covering web attacks, malware, C2, exploits
- **MITRE ATT&CK**: Complete mapping to tactics and techniques (14 tactics, 30+ techniques)

### 📊 Alerting & Visualization
- **Multi-channel Notifications**: Email, Slack, Discord, Generic Webhooks
- **Rich Templates**: HTML emails, Slack blocks, Discord embeds
- **Kibana Dashboards**: Automated setup with visualizations
- **Real-time Monitoring**: Live threat detection and alerting

### 🔒 Security & Performance
- **Production Hardening**: JWT auth, rate limiting, TLS/SSL
- **Redis Caching**: High-performance query caching
- **Data Retention**: ILM policies for efficient storage
- **Comprehensive Monitoring**: Health checks, Prometheus metrics

## 📊 Detection Statistics

- **24 Detection Methods**: 8 correlation rules + 16 threat signatures
- **MITRE Coverage**: 14/14 tactics, 30+ techniques
- **3-Layer Defense**: ML + Correlation + Signatures
- **4 Alert Channels**: Email, Slack, Discord, Webhook

## 🚀 Quick Start (5 minutes)

### Prerequisites
- Docker & Docker Compose
- 8GB RAM minimum
- Python 3.11+ (for local development)

### 1. Clone & Configure
```bash
git clone <repository>
cd custom-siem
cp .env.example .env
# Edit .env with your settings
```

### 2. Start Services
```bash
docker compose up -d --build
```

### 3. Setup Kibana Dashboards
```bash
python scripts/setup_kibana_dashboards.py
```

### 4. Test Alert
```bash
curl -X POST http://localhost:8000/api/logs/ingest \\
  -H "Content-Type: application/json" \\
  -d '{
    "message": "Failed SSH authentication attempt",
    "source": "ssh",
    "ip_address": "192.168.1.100"
  }'
```

**Access Points:**
- API: http://localhost:8000
- API Docs: http://localhost:8000/docs
- Kibana: http://localhost:5601
- Elasticsearch: http://localhost:9200

## 💻 Tech Stack
- **Backend**: Python 3.11, FastAPI, AsyncIO
- **Data Store**: Elasticsearch 8.x + Kibana 8.x
- **Cache**: Redis 7.x
- **ML**: scikit-learn, Isolation Forest
- **Deployment**: Docker, Docker Compose

## Démarrage rapide
```bash
# 1) Copiez la configuration exemple
cp .env.example .env

# 2) Construisez et démarrez les services
docker compose up -d --build

# 3) Installez les dépendances (optionnel en local)
python -m venv .venv && source .venv/bin/activate  # Windows: .venv\Scripts\activate
pip install -r requirements.txt

# 4) Lancez l'API (si hors Docker)
uvicorn src.api.main:app --reload
```

## 📡 API Endpoints

Complete interactive documentation at http://localhost:8000/docs

### Log Ingestion
```bash
# Single log
POST /api/logs/ingest

# Bulk ingestion
POST /api/logs/bulk-ingest

# Search logs
GET /api/logs/search?query=failed&start_time=2025-01-01T00:00:00
```

### Alerts & Detection
```bash
# Get alerts
GET /api/alerts?severity=high&limit=100

# Train ML model
POST /api/ml/train
```

### Correlation Rules
```bash
# List rules
GET /api/correlation/rules?enabled_only=true

# Get specific rule
GET /api/correlation/rules/{rule_id}

# Create/update rule
POST /api/correlation/rules

# Delete rule
DELETE /api/correlation/rules/{rule_id}

# Statistics
GET /api/correlation/stats
```

### System
```bash
# Health check
GET /health

# System stats
GET /api/stats
```

## Structure
```
src/
  api/            # FastAPI - endpoints REST
  ingestion/      # Parser logs + client Elasticsearch
  ml_models/      # Détection d'anomalies (Isolation Forest)
  correlation/    # Moteur de corrélation d'événements
    ├── engine.py      # Moteur principal
    ├── models.py      # Modèles de données
    └── rules.py       # 8 règles prédéfinies
  detection/      # (À venir) Détection signature
configs/
docker/
tests/
  unit/
  integration/
docs/
  └── correlation_engine.md  # Documentation détaillée
```

## Règles de corrélation prédéfinies

1. **SSH Brute Force** - 5 échecs/5min par IP (T1110.001)
2. **Web Brute Force** - 10 échecs/3min par IP (T1110.001)  
3. **Port Scan** - 20 tentatives/1min par IP (T1046)
4. **Escalade de privilèges** - 3 tentatives/10min par user+host (T1068, T1548)
5. **Accès fichiers sensibles** - 5 accès/5min par user (T1005, T1552)
6. **Échecs login multiples** - 5 échecs/10min par user (T1110)
7. **Exfiltration données** - 10 transferts/5min par user+IP (T1041, T1048)
8. **Mouvement latéral** - 3 accès distants/15min par user (T1021)

Voir [`docs/correlation_engine.md`](docs/correlation_engine.md) pour la documentation complète.

## 📖 Documentation

- **[Production Deployment Guide](docs/PRODUCTION_DEPLOYMENT.md)** - Complete security, optimization, monitoring
- **[Correlation Engine](docs/correlation_engine.md)** - Correlation rules and usage
- **[Detection Module](src/detection/README.md)** - Threat signatures and IOCs
- **[Quick Start - Correlation](docs/QUICKSTART_CORRELATION.md)** - 3-step correlation setup

## 🔒 Production Deployment

### Security Hardening
- ✅ Enable Elasticsearch X-Pack authentication
- ✅ Configure JWT authentication for API
- ✅ Add rate limiting (slowapi)
- ✅ Set up NGINX reverse proxy with TLS
- ✅ Use secrets manager (AWS/Vault/Azure)
- ✅ Configure CORS properly

### Performance Optimization
- ✅ Enable Redis caching
- ✅ Set up connection pooling
- ✅ Configure Elasticsearch ILM policies
- ✅ Optimize query performance

### Alerting Configuration
- ✅ Configure email notifications (SMTP)
- ✅ Set up Slack webhooks
- ✅ Configure Discord alerts
- ✅ Enable custom webhooks

See [PRODUCTION_DEPLOYMENT.md](docs/PRODUCTION_DEPLOYMENT.md) for complete guide.

## 🛠️ Development

```bash
# Create virtual environment
python -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt

# Run locally
uvicorn src.api.main:app --reload

# Run tests
pytest --verbose --cov=src

# Code quality
black src/ tests/
mypy src/
flake8 src/
```

## 📊 Project Stats

- **4 Commits** - Well-structured development
- **~6000+ Lines** - Comprehensive implementation
- **24 Detection Methods** - Multi-layered security
- **4 Alert Channels** - Flexible notifications
- **525-line Deployment Guide** - Production-ready

## 🤝 Contributing

Contributions welcome! Please:
1. Fork the repository
2. Create a feature branch
3. Add tests for new features
4. Ensure all tests pass
5. Submit a pull request

## 📝 License

MIT License - See LICENSE file for details

## 🔗 Resources

- [MITRE ATT&CK](https://attack.mitre.org/)
- [OWASP SIEM Guidelines](https://owasp.org/)
- [Elasticsearch Documentation](https://www.elastic.co/guide/)
- [FastAPI Documentation](https://fastapi.tiangolo.com/)

---

**Built with ❤️ for the security community**
