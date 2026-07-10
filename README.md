# ◈ HARMATTAN Cortex v2 — IA cybersécurité

Plateforme d’**IA défensive** pour le SOC : phishing, email, NIDS, logs, malware, beaconing C2, playbooks MITRE, historique SQLite, bridge Sahel, explications RF, batch, retrain, export case/STIX.

| Moteur | Tech | Usage |
|--------|------|--------|
| **Phishing URL** | RandomForest + heuristiques + **explain** | Classer URL / sujet |
| **Email** | RF + headers/body | Phishing mail raw |
| **NIDS** | RF NSL-KDD | Connexion / démo |
| **PCAP flows** | Agreg. paquets → NIDS | JSON packets Harmattan |
| **Logs** | IsolationForest | Auth SSH anomalies |
| **Malware** | Patterns + RF + explain | Scripts / binaires |
| **Beaconing** | CV intervalles | C2 périodique |
| **SOC** | MITRE playbooks + Ollama opt. | Réponse incident |
| **Pipeline** | Multi-moteurs + case | Triage complet |

> Usage **autorisé** uniquement. Aide à la décision — pas un EDR/AV.

---

## Démarrage

```bash
cd ~/harmattan-cortex
./cortex.sh
# http://127.0.0.1:8100
```

```bash
# Docker
docker compose up --build
```

Variables utiles :

```bash
export CORTEX_TOKEN='secret'          # auth API (sinon auto-token)
export SAHEL_URL=http://127.0.0.1:8099
export HARMATTAN_URL=http://127.0.0.1:8088
export OLLAMA_URL=http://127.0.0.1:11434   # LLM optionnel
```

Retrain :

```bash
./venv/bin/python train/train_all.py
# ou UI Dashboard → Réentraîner / POST /api/retrain
```

---

## API (extrait)

```
GET  /api/health
GET  /api/history · /api/audit
POST /api/phishing · /api/phishing/batch
POST /api/email
POST /api/nids · /api/nids/pcap-flows
POST /api/logs · /api/malware · /api/beaconing
POST /api/soc · /api/pipeline
POST /api/export/case  { pipeline, format: json|stix }
POST /api/sahel/push
POST /api/retrain · /api/feedback · /api/llm
```

Header auth : `X-Cortex-Token: …`

---

## Intégration suite

| Outil | Port | Lien |
|-------|------|------|
| Network | 8088 | Envoyer `packets` → `/api/nids/pcap-flows` |
| Sahel | 8099 | Push alertes via `/api/sahel/push` |
| Hub | 8077 | Health-check Cortex 8100 |

---

## Tests

```bash
source venv/bin/activate
python -m pytest tests/ -q
```

---

## Auteur

Mohamed Adoungouss Ibrahim / **NACF** — suite HARMATTAN
