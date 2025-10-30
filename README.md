# Plateforme SIEM Personnalisée

Une solution SIEM open-source pour PME avec détection d'anomalies par IA.

## Points forts
- **Détection ML**: Détection automatique d'anomalies avec Isolation Forest
- **Corrélation en temps réel**: 8 règles prédéfinies pour détecter brute force, port scans, escalade de privilèges
- **MITRE ATT&CK**: Mapping des alertes aux techniques d'attaque
- **Dashboard interactif**: Visualisation avec Kibana (logs, alertes, métriques)

## Stack
- Python (FastAPI)
- Elasticsearch + Kibana
- Docker / Docker Compose
- Machine Learning (Isolation Forest, scikit-learn)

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

API disponible sur http://localhost:8000, Kibana sur http://localhost:5601, Elasticsearch sur http://localhost:9200.

## Endpoints principaux

### Logs & Alertes
- POST `/api/logs/ingest` — ingestion simple
- POST `/api/logs/bulk-ingest` — ingestion en lots
- GET `/api/logs/search` — recherche de logs
- GET `/api/alerts` — récupération des alertes

### Machine Learning
- POST `/api/ml/train` — entraînement modèle d'anomalies

### Corrélation (Nouveau!)
- GET `/api/correlation/rules` — liste des règles
- GET `/api/correlation/rules/{rule_id}` — détail d'une règle
- POST `/api/correlation/rules` — créer/modifier règle
- DELETE `/api/correlation/rules/{rule_id}` — supprimer règle
- GET `/api/correlation/stats` — statistiques moteur

### Statistiques
- GET `/api/stats` — stats système globales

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

## Sécurité et production
- Activez l'authentification Elasticsearch en prod
- Gérez `SECRET_KEY` via variables d'environnement/secret manager
- Ajoutez un reverse proxy (NGINX/Traefik) et TLS
- Configurez les seuils de corrélation selon votre environnement

## Licence
MIT
