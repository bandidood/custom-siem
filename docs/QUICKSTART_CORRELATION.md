# Quick Start - Moteur de Corrélation

## 🚀 Démarrage rapide en 3 étapes

### 1. Démarrer le système

```bash
# Démarrer tous les services
docker compose up -d --build

# Vérifier que l'API est disponible
curl http://localhost:8000/health
```

### 2. Lister les règles de corrélation

```bash
curl http://localhost:8000/api/correlation/rules | jq
```

Vous devriez voir 8 règles prédéfinies :
- SSH Brute Force
- Web Application Brute Force  
- Port Scan Detection
- Privilege Escalation
- Suspicious File Access
- Multiple Failed Logins
- Data Exfiltration
- Lateral Movement

### 3. Tester avec des événements simulés

```bash
# Simuler 5 tentatives de brute force SSH (déclenchera une alerte)
for i in {1..5}; do
  curl -X POST http://localhost:8000/api/logs/ingest \
    -H "Content-Type: application/json" \
    -d "{
      \"message\": \"Failed SSH authentication for user admin\",
      \"source\": \"ssh\",
      \"severity\": \"warning\",
      \"ip_address\": \"192.168.1.100\"
    }"
  echo "Event $i sent"
  sleep 1
done

# Vérifier les alertes générées
curl http://localhost:8000/api/alerts | jq '.alerts[] | select(.alert_type=="correlation")'
```

## 📊 Visualiser les résultats

### Via l'API

```bash
# Statistiques du moteur de corrélation
curl http://localhost:8000/api/correlation/stats | jq

# Toutes les alertes récentes
curl http://localhost:8000/api/alerts | jq

# Stats globales du système
curl http://localhost:8000/api/stats | jq
```

### Via Kibana

1. Ouvrir http://localhost:5601
2. Aller dans "Discover"
3. Créer un index pattern `siem-*`
4. Filtrer par `alert_type:correlation`

## 🎯 Cas d'usage courants

### Détecter un brute force SSH

```bash
# Envoyer 5+ événements de la même IP en 5 minutes
curl -X POST http://localhost:8000/api/logs/ingest \
  -H "Content-Type: application/json" \
  -d '{
    "message": "Failed SSH authentication",
    "ip_address": "10.0.0.50"
  }'
```

### Détecter un port scan

```bash
# Envoyer 20+ connexions de la même IP en 1 minute
for i in {1..25}; do
  curl -X POST http://localhost:8000/api/logs/ingest \
    -H "Content-Type: application/json" \
    -d "{
      \"message\": \"Connection attempt to port $((8000 + i))\",
      \"ip_address\": \"192.168.1.200\"
    }"
done
```

### Détecter une escalade de privilèges

```bash
# 3+ tentatives sudo/su du même user en 10 minutes
for i in {1..3}; do
  curl -X POST http://localhost:8000/api/logs/ingest \
    -H "Content-Type: application/json" \
    -d '{
      "message": "User attempted sudo escalation",
      "user": "attacker",
      "host": "web-server-01"
    }'
done
```

## ⚙️ Gestion des règles

### Créer une règle personnalisée

```bash
curl -X POST http://localhost:8000/api/correlation/rules \
  -H "Content-Type: application/json" \
  -d '{
    "rule_id": "custom_sql_injection",
    "name": "SQL Injection Detection",
    "description": "Detects SQL injection attempts",
    "enabled": true,
    "severity": "critical",
    "conditions": [
      {
        "condition_type": "pattern",
        "field": "message",
        "operator": "regex",
        "value": "(union.*select|or.*1=1|drop.*table)"
      }
    ],
    "group_by": ["ip_address"],
    "time_window": 60,
    "threshold": 3,
    "tags": ["web", "sql_injection"],
    "mitre_attack": ["T1190"]
  }'
```

### Désactiver une règle

```bash
# Récupérer la règle
RULE=$(curl -s http://localhost:8000/api/correlation/rules/ssh_brute_force)

# Modifier et renvoyer avec enabled=false
echo $RULE | jq '.enabled = false' | \
  curl -X POST http://localhost:8000/api/correlation/rules \
    -H "Content-Type: application/json" \
    -d @-
```

### Supprimer une règle

```bash
curl -X DELETE http://localhost:8000/api/correlation/rules/custom_sql_injection
```

## 🔧 Configuration avancée

### Ajuster les seuils

Modifier une règle existante pour l'adapter à votre environnement :

```python
# Exemple : augmenter le seuil SSH de 5 à 10 tentatives
# pour réduire les faux positifs dans un environnement à fort trafic
{
  "rule_id": "ssh_brute_force",
  "threshold": 10,  # Était 5
  "time_window": 300
}
```

### Variables d'environnement

Ajouter dans `.env` :

```bash
# Durée de rétention du buffer d'événements (secondes)
CORRELATION_BUFFER_MAX_AGE=3600

# Activer les logs détaillés
LOG_LEVEL=DEBUG
```

## 📈 Monitoring en temps réel

### Suivre les logs en direct

```bash
# Logs de l'application
docker compose logs -f siem-app

# Filtrer uniquement les alertes de corrélation
docker compose logs -f siem-app | grep "Correlation alert triggered"
```

### Dashboard en temps réel

```bash
# Stats toutes les 5 secondes
watch -n 5 "curl -s http://localhost:8000/api/correlation/stats | jq"
```

## 🐛 Dépannage

### Les règles ne se déclenchent pas

```bash
# 1. Vérifier que la règle est activée
curl http://localhost:8000/api/correlation/rules/ssh_brute_force | jq '.enabled'

# 2. Vérifier les stats du moteur
curl http://localhost:8000/api/correlation/stats | jq

# 3. Augmenter le niveau de log
# Dans .env: LOG_LEVEL=DEBUG
```

### Trop de faux positifs

```bash
# Solution : augmenter threshold ou time_window
curl -X POST http://localhost:8000/api/correlation/rules \
  -H "Content-Type: application/json" \
  -d '{
    "rule_id": "existing_rule",
    "threshold": 10,  # Plus élevé = moins sensible
    "time_window": 600  # Fenêtre plus longue
  }'
```

## 📚 Ressources

- [Documentation complète](correlation_engine.md)
- [Exemples de règles](../src/correlation/rules.py)
- [Tests unitaires](../tests/unit/test_correlation_engine.py)
- [MITRE ATT&CK](https://attack.mitre.org/)

## 💡 Bonnes pratiques

1. **Commencer léger** : Activez d'abord les règles critiques uniquement
2. **Monitorer** : Surveillez les faux positifs pendant 1-2 semaines
3. **Ajuster** : Adaptez thresholds et time_windows à votre trafic
4. **Documenter** : Notez pourquoi vous créez des règles custom
5. **Tester** : Validez toujours en environnement de test d'abord

## 🎓 Exemples complets

Voir le fichier [`test_correlation.py`](../test_correlation.py) pour un exemple Python complet.

```bash
# Exécuter le test de démonstration
python test_correlation.py
```

## ✅ Checklist de déploiement

- [ ] Services Docker démarrés
- [ ] API accessible (http://localhost:8000/health)
- [ ] Elasticsearch opérationnel (http://localhost:9200)
- [ ] Kibana accessible (http://localhost:5601)
- [ ] Règles de corrélation chargées (8 par défaut)
- [ ] Test avec événements simulés réussi
- [ ] Alertes visibles dans `/api/alerts`
- [ ] Dashboard Kibana configuré

---

**Prêt à détecter des menaces !** 🛡️
