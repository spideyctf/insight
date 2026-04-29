# 🛡️ InSight - Insider Threat Detection

AI-powered threat detection system that analyzes security logs in real-time using anomaly detection + intent classification + risk scoring.

## 🚀 What's Working

✅ **Log Collection** - Remote agents collect system logs (auth, sudo, commands) every 30s  
✅ **Security Filtering** - Filters noise, keeps only security-relevant events (~80% reduction)  
✅ **ML Analysis** - Anomaly detection + intent classification to identify threats  
✅ **Risk Scoring** - 0-100 scale (HIGH: >75, MEDIUM: 30-75, LOW: <30)  
✅ **REST API** - FastAPI endpoint for log ingestion and querying  
✅ **Explainability** - SHAP-based explanations for each detection  

## ⚡ Quick Start

**Terminal 1: Start API Server**
```bash
python -m uvicorn insight.api.main:app --host 0.0.0.0 --port 8000
# Docs: http://localhost:8000/docs
```

**Terminal 2: Run Log Collector (on remote device)**
```bash
python scripts/log_collector_agent.py --host <YOUR_IP> --port 8000 --device-id "kali-vm-01"
```

**Query Results**
```bash
# High-risk events
curl http://localhost:8000/api/logs/high-risk?threshold=75

# Query by device
curl http://localhost:8000/api/logs/query?device_id=kali-vm-01&limit=10
```

## 📊 How It Works

1. **Remote Collection**: Device logs → filter → batch → send to API
2. **API Ingestion**: `/api/logs/ingest` (async, <100ms response)
3. **ML Analysis**: Feature extraction → Anomaly detection → Intent classification → Risk scoring
4. **Storage**: Enriched logs saved with risk_score, intent_label, anomaly_score, explanations
5. **Querying**: REST API endpoints for high-risk events and device-specific logs

## 📋 API Endpoints

| Endpoint | Purpose |
|----------|---------|
| `POST /api/logs/ingest` | Ingest logs from remote device |
| `GET /api/logs/query` | Query logs by device_id |
| `GET /api/logs/high-risk` | Get high-risk events (threshold=75) |
| `GET /status` | Check API & model status |
| `/docs` | API documentation |

## 🏗️ Project Structure

```
insight/
├── api/main.py              # FastAPI endpoints
├── models/                  # Trained ML models (anomaly detector, intent classifier)
├── scoring/risk_engine.py   # Risk scoring logic
├── explainability/          # SHAP explanations
└── logs/                    # Ingested logs storage

scripts/
├── log_collector_agent.py   # Remote log collector (main tool)
└── log_viewer.py            # Log visualization
```

## 🔧 Requirements

- Python 3.9+
- `pip install -r requirements.txt`

## 📄 Guides

- [QUICKSTART.md](QUICKSTART.md) - Quick reference
- [LOG_COLLECTOR_SETUP.md](LOG_COLLECTOR_SETUP.md) - Collector setup & testing
