# Plateforme SIEM Personnalisée

Une solution SIEM open-source pour PME avec détection d'anomalies par IA.

## Points forts
- Détection automatique de menaces avec ML
- Corrélation d'événements en temps réel
- Dashboard interactif personnalisable (Kibana)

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
- POST `/api/logs/ingest` — ingestion simple
- POST `/api/logs/bulk-ingest` — ingestion en lots
- GET `/api/logs/search` — recherche
- GET `/api/alerts` — alertes
- POST `/api/ml/train` — entraînement modèle
- GET `/api/stats` — stats système

## Structure
```
src/
  api/            # FastAPI
  ingestion/      # Parser + client Elasticsearch
  ml_models/      # Détection d'anomalies
configs/
docker/
tests/
```

## Sécurité et production
- Activez l’authentification Elasticsearch en prod
- Gérez `SECRET_KEY` via variables d’environnement/secret manager
- Ajoutez un reverse proxy (NGINX/Traefik) et TLS

## Licence
MIT
