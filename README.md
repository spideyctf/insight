# 🛡️ InSight - Explainable Insider Threat Detection

AI-powered behavioral analytics for detecting insider threats with explainable predictions using anomaly detection + intent classification + SHAP explanations.

## 🔄 System Architecture

### High-Level Flow

```
Remote Devices (VMs, Servers, Workstations)
    ↓ [Log Collection every 30s]
    ├─ journalctl (systemd logs)
    ├─ /var/log/auth.log (authentication)
    ├─ /var/log/syslog (system events)
    └─ Application logs
    
    ↓ [Security Event Filtering]
    Filter: Keep only security-relevant events
    - Authentication (sudo, ssh, login attempts)
    - Process execution (commands, scripts)
    - File/Permission changes
    - Network connections
    - Suspicious activities
    
    ✗ Filtered Out: Kernel noise, routine messages
    (Reduces 530 logs → ~100 security events per cycle)
    
    ↓ [HTTP POST to Central API]
    POST /api/logs/ingest with batch of logs
    
Central InSight API (FastAPI on port 8000)
    ↓ [Async Processing]
    Returns immediately (<100ms) ✅
    
    Background: Full ML Analysis per log
    1. Feature extraction
    2. Anomaly detection (Isolation Forest)
    3. Intent classification (Random Forest)
    4. Risk scoring (0-100 scale)
    5. SHAP explanations
    
    ↓ [Storage]
    Save enriched logs to JSON with:
    - Original log message
    - Extracted features
    - risk_score (0-100)
    - intent_label (Normal/Careless/Malicious/Suspicious)
    - anomaly_score (0-1)
    - confidence (0-1)
    - explanations (human-readable factors)
    
Dashboard/Query
    ↓ [Results]
    Query API for high-risk users, events, patterns
```

## 📊 How It Works

### 1️⃣ **Log Collection & Filtering**
Remote agents collect system logs and filter for security-relevant events using keyword matching:

**SECURITY_KEYWORDS** (kept):
- Authentication: sudo, ssh, login, failed, denied, permission
- Process: executed, command, bash, spawn, process
- File: chmod, chown, created, deleted, modified
- Network: connection, port, address, tcp, udp
- Service: started, stopped, installed, upgraded, package

**NOISE_KEYWORDS** (filtered):
- Kernel: NMI, memory management, scheduling, paging
- Routine: heartbeat, keepalive, cron, timer
- Library: debug, trace, telemetry

**Result**: ~80% noise reduction (530 → 100 logs/cycle)

### 2️⃣ **Fast API Ingestion**
- Receives batch of filtered logs via `/api/logs/ingest`
- Returns immediately (async background processing)
- No timeout issues even with large log volumes
- Queues rich ML analysis in background

### 3️⃣ **ML-Based Threat Analysis**
Each log is analyzed through a trained pipeline:

**Anomaly Detection** (Isolation Forest)
- Trained on 5,210 real insider threat logs
- Detects behavioral deviations
- Output: anomaly_score (0-1)

**Intent Classification** (Random Forest)
- 4 classes: Normal (77.9%), Careless (20.2%), Malicious (1.8%), Suspicious (0.1%)
- Predicts user behavior intent
- Output: intent_label + confidence

**Risk Scoring**
- Combines anomaly + intent + context
- Produces 0-100 risk score
- HIGH RISK: >75 (immediate investigation)
- MEDIUM RISK: 30-75 (pattern analysis)
- LOW RISK: <30 (normal activity)

### 4️⃣ **Explainability**
SHAP-based feature importance explains each prediction:
- Which features increased/decreased risk
- Human-readable explanations
- Top contributing factors
- Enables security team to understand "why" each alert triggered

## ⚡ Quick Start

**Start API server**
```bash
python -m uvicorn insight.api.main:app --host 0.0.0.0 --port 8000
# API documentation: http://localhost:8000/docs
```

**Collect remote logs**
```bash
# On remote device (VM, server, workstation)
python scripts/log_collector_agent.py \
  --host <MAIN_PC_IP> \
  --port 8000 \
  --device-id "device-01"
```

**Monitor incoming logs**
```bash
# Query API for logs from a device
curl http://localhost:8000/api/logs/query?device_id=device-01&limit=10

# Get high-risk events
curl http://localhost:8000/api/logs/high-risk?threshold=75
```

## 📋 API Endpoints

| Endpoint | Purpose |
|----------|---------|
| `POST /api/logs/ingest` | Ingest logs from remote device |
| `GET /api/logs/query` | Query stored logs by device |
| `GET /api/logs/high-risk` | Get high-risk events |
| `GET /status` | Check API status and models |
| `GET /health` | Health check |
| `/docs` | Interactive API documentation |

## 📊 Response Format

```json
{
  "device_id": "kaliVM",
  "ingested_at": "2024-01-01T12:00:00",
  "message": "sudo user1 executed /bin/bash",
  "analysis": {
    "risk_score": 72.5,
    "risk_level": "HIGH",
    "intent_label": "Careless",
    "intent_confidence": 0.89,
    "anomaly_score": 0.65,
    "anomaly_label": "anomaly",
    "explanations": [
      "Elevated privilege escalation (sudo)",
      "Behavior pattern deviates from user baseline",
      "After-hours activity detected"
    ]
  }
}
```

## 🏗️ Project Structure

```
insight/
├── api/
│   └── main.py                 # FastAPI endpoints, log ingestion
├── models/
│   ├── anomaly_detector.py     # Isolation Forest model
│   ├── intent_classifier.py    # Random Forest classifier
│   └── saved/                  # Trained model files
├── scoring/
│   └── risk_engine.py          # Risk scoring logic
├── explainability/
│   └── shap_explainer.py       # SHAP feature importance
├── pipeline/
│   ├── realtime.py             # Real-time ML analysis
│   └── batch_pipeline.py       # Batch processing
├── preprocessing/
│   └── pipeline.py             # Feature extraction
├── data/
│   └── generator.py            # Training data utilities
└── logs/                       # Ingested logs storage

scripts/
├── log_collector_agent.py      # Remote log collector (filtering + batching)
└── log_viewer.py               # Log visualization utility
```

## 🎯 Key Features

- ✅ **Security-Focused Filtering**: Only analyzes relevant security events
- ✅ **Real-Time Processing**: Async background analysis, fast API response
- ✅ **Multi-Model Detection**: Anomaly + intent + risk synthesis
- ✅ **Explainable AI**: SHAP-based feature importance explanations
- ✅ **0-100 Risk Scoring**: Industry-standard scoring scale
- ✅ **Scalable Architecture**: Distributed log collection from multiple devices
- ✅ **REST API**: FastAPI with automatic documentation
- ✅ **Production-Ready**: ~5 second processing for 100 security events

## 🔧 Requirements

- Python 3.9+
- Dependencies: `pip install -r requirements.txt`

## 📈 Performance

| Metric | Value |
|--------|-------|
| Logs collected per cycle | ~530 (raw) → ~100 (filtered) |
| API response time | <100ms (async) |
| Background processing | ~5 seconds/100 logs |
| ML model inference | ~50ms/log |
| No timeout issues | ✅ Guaranteed |

## 📜 License

MIT - See LICENSE file
