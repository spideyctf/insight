# InSight Real-Time Integration Guide

## Overview

The InSight system has been extended with **production-ready real-time capabilities** for insider threat detection. Process live log events, detect attacks in real-time, and monitor high-risk users with a live dashboard.

## ✨ New Features

### 1. Real-Time Log Ingestion (`POST /ingest`)
- Accept live log events from monitoring agents
- Process events through the full ML pipeline in <100ms
- Return immediate risk assessment with attack indicators
- Generate alerts for critical threats

**Request:**
```json
{
  "user_id": "emp_001",
  "login_hour": 22.5,
  "failed_logins": 35,
  "device_type": "VPN",
  "file_access_count": 100,
  "usb_usage": 1,
  "download_volume_mb": 500,
  "department": "Finance",
  "role": "Analyst",
  "access_level": "Standard",
  "tenure_days": 365,
  "resignation_flag": 0,
  "recent_role_change": 0,
  "after_hours_activity": 1,
  "vpn_unusual_location": 1,
  "process_name": "cmd.exe"
}
```

**Response:**
```json
{
  "user_id": "emp_001",
  "risk_score": 87.5,
  "risk_level": "Critical",
  "intent": "Malicious",
  "alert": true,
  "severity": "CRITICAL",
  "explanation": [
    "High failed login attempts detected (count: 35)",
    "Potential data exfiltration: high file access (100) + high downloads (500 MB) + USB usage",
    "Activity detected outside business hours"
  ],
  "attack_indicators": {
    "brute_force": true,
    "process_scan": false,
    "exfiltration": true,
    "anomaly": true
  },
  "timestamp": "2026-03-23T14:30:45.123Z"
}
```

### 2. Attack Simulation Agent (`scripts/agent.py`)
Simulates real-time user activity with **3 attack types**:

#### A. Brute Force Attack
- High `failed_logins` (15-50+ attempts)
- Rapid login attempts from VPN
- Outside business hours
- Detects credential stuffing / password attacks

#### B. Nmap Scan (Insider Recon)
- High `file_access_count` (20-80+)
- High `download_volume_mb` (50-300+)
- `process_name: "nmap.exe"` indicator
- Cross-department access
- Detects network reconnaissance

#### C. Data Exfiltration
- VERY high `file_access_count` (100-500+)
- VERY high `download_volume_mb` (500-2000+)
- `usb_usage: 1` (USB device detected)
- Often combined with `resignation_flag`
- Detects bulk data theft

**Usage:**
```bash
# Run continuous agent (infinite)
python scripts/agent.py

# Run for 5 minutes
python scripts/agent.py --duration 5

# Send burst of 10 events
python scripts/agent.py --burst 10

# Simulate specific attack type
python scripts/agent.py --attack brute_force --duration 3
python scripts/agent.py --attack exfiltration --burst 5
python scripts/agent.py --attack nmap_scan --duration 2
```

### 3. Extended Feature Engineering
Added **attack-specific flags** to detect threats:

- **`brute_force_flag`** - Detects high failed login attempts
- **`brute_force_score`** - Normalized score for brute force risk
- **`process_risk_flag`** - Detects suspicious processes (nmap, scan, enum)
- **`exfiltration_flag`** - Detects high file access + high download + USB
- **`exfiltration_score`** - Normalized score for exfiltration risk
- **`attack_risk_score`** - Combined weighted attack risk (0-1)

Features are computed dynamically for every event processed.

### 4. Real-Time Alert System
Automatic alert triggering based on risk score:

- **CRITICAL** (score > 85): Immediate escalation required
- **HIGH** (score 75-85): Monitor closely, potential threat
- **MEDIUM** (score < 75): Added to watchlist

Each alert includes:
- User ID and risk profile
- Attack indicators detected
- Human-readable explanations
- Recommended actions

### 5. Live Dashboard with Polling
New real-time dashboard (`insight/realtime_dashboard.html`) features:

- **Live Alert Feed** - Updates every 2-3 seconds
- **Real-Time Statistics** - Events analyzed, critical/high/medium counts
- **Risk Distribution** - Breakdown by risk level
- **No Refresh Needed** - Automatic polling via JavaScript
- **Dark Theme** - Optimized for SOC environments

**Key Metrics:**
- Events Analyzed (cumulative)
- Critical Alerts (immediate action)
- High Risk Users (monitor)
- Medium Risk Users (watchlist)

### 6. Real-Time Pipeline Integration
New `run_realtime()` method processes single events:

```python
from insight.pipeline import InsightPipeline

pipeline = InsightPipeline()
# ... (train models first)

result = pipeline.run_realtime({
    "user_id": "emp_001",
    "login_hour": 22.5,
    "failed_logins": 35,
    # ... other fields
})

print(f"Risk Score: {result.risk_score}")
print(f"Alert: {result.alert}")
print(f"Attack Indicators: {result.attack_indicators}")
```

## 🚀 Quick Start

### 1. Start the API

```bash
# Terminal 1: Start API server
python -m uvicorn insight.api.main:app --reload --host 0.0.0.0 --port 8000
```

The API will be available at `http://localhost:8000`

### 2. Train Models (First Time Only)

Either use the endpoint:
```bash
curl -X POST "http://localhost:8000/train?num_users=500&days=30"
```

Or use Python:
```python
import requests
response = requests.post("http://localhost:8000/train", params={
    "num_users": 500,
    "days": 30
})
```

### 3. View Live Dashboard

Open in browser:
```
insight/realtime_dashboard.html
```

The dashboard polls the API every 2-3 seconds for live updates.

### 4. Start Real-Time Agent

```bash
# Terminal 2: Start agent (sends logs every 3-5 seconds)
python scripts/agent.py --duration 10
```

Watch the dashboard update in real-time! 🎯

### 5. Run Integration Examples

```bash
# Terminal 3: Run example demonstrations
python scripts/realtime_example.py

# Or run specific example
python scripts/realtime_example.py --example 1  # Train
python scripts/realtime_example.py --example 3  # Ingest event
python scripts/realtime_example.py --example 4  # Detect exfiltration
```

## 📊 API Endpoints

### New Endpoints

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/ingest` | `POST` | Real-time log ingestion |
| `/users/high-risk` | `GET` | List high-risk users |
| `/stats/risk-distribution` | `GET` | Risk level statistics |

### Existing Endpoints (Enhanced)

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/train` | `POST` | Train models |
| `/analyze` | `POST` | Analyze user activity |
| `/status` | `GET` | System status |
| `/features/importance` | `GET` | Model feature importance |

### Example Requests

**Ingest Real-Time Event:**
```bash
curl -X POST "http://localhost:8000/ingest" \
  -H "Content-Type: application/json" \
  -d '{
    "user_id": "emp_001",
    "login_hour": 22.5,
    "failed_logins": 35,
    "device_type": "VPN",
    "file_access_count": 100,
    "usb_usage": 1,
    "download_volume_mb": 500,
    "department_access_count": 1,
    "email_external_count": 0,
    "department": "Finance",
    "role": "Analyst",
    "access_level": "Standard",
    "tenure_days": 365,
    "resignation_flag": 0,
    "recent_role_change": 0,
    "after_hours_activity": 1,
    "vpn_unusual_location": 1
  }'
```

**Get High-Risk Users:**
```bash
curl "http://localhost:8000/users/high-risk?threshold=75&limit=20"
```

**Get Risk Distribution:**
```bash
curl "http://localhost:8000/stats/risk-distribution"
```

## 🎯 Attack Scenarios

### Scenario 1: Brute Force Attack
```python
event = {
    "user_id": "emp_042",
    "login_hour": 23.0,
    "failed_logins": 40,  # ← HIGH
    "device_type": "VPN",
    "file_access_count": 5,
    "usb_usage": 0,
    "download_volume_mb": 20,
    "department_access_count": 1,
    "email_external_count": 0,
    "department": "IT",
    "role": "Admin",
    "access_level": "Administrator",
    "tenure_days": 1000,
    "resignation_flag": 0,
    "recent_role_change": 0,
    "after_hours_activity": 1,
    "vpn_unusual_location": 1
}
# Expected: Risk Score ~80-90, Alert: true, Severity: CRITICAL
```

### Scenario 2: Data Exfiltration
```python
event = {
    "user_id": "emp_156",
    "login_hour": 20.0,
    "failed_logins": 0,
    "device_type": "Laptop",
    "file_access_count": 300,  # ← VERY HIGH
    "usb_usage": 1,  # ← USB DETECTED
    "download_volume_mb": 1200,  # ← VERY HIGH
    "department_access_count": 3,
    "email_external_count": 1,
    "department": "Engineering",
    "role": "Engineer",
    "access_level": "Elevated",
    "tenure_days": 730,
    "resignation_flag": 1,  # ← RESIGNED
    "recent_role_change": 0,
    "after_hours_activity": 1,
    "vpn_unusual_location": 0
}
# Expected: Risk Score ~85-95, Alert: true, Severity: CRITICAL
```

### Scenario 3: Normal User (Baseline)
```python
event = {
    "user_id": "emp_001",
    "login_hour": 9.5,
    "failed_logins": 0,
    "device_type": "Desktop",
    "file_access_count": 25,
    "usb_usage": 0,
    "download_volume_mb": 50,
    "department_access_count": 1,
    "email_external_count": 5,
    "department": "Engineering",
    "role": "Engineer",
    "access_level": "Elevated",
    "tenure_days": 1825,
    "resignation_flag": 0,
    "recent_role_change": 0,
    "after_hours_activity": 0,
    "vpn_unusual_location": 0
}
# Expected: Risk Score ~10-20, Alert: false, Severity: MEDIUM
```

## 📁 Project Structure

```
insight/
├── api/
│   └── main.py                 # FastAPI with /ingest endpoint
├── dashboard/
│   ├── dashboard.py            # Dashboard generators + realtime support
│   └── output/
├── features/
│   └── engineering.py          # Extended with attack flags
├── pipeline.py                 # Extended with run_realtime()
└── models/
    ├── anomaly_detector.py
    ├── intent_classifier.py
    └── risk_engine.py

scripts/
├── agent.py                    # Real-time agent with attack simulation
└── realtime_example.py         # Integration examples

insight/
└── realtime_dashboard.html     # Live monitoring dashboard (generated)
```

## 🔧 Configuration

### Agent Configuration

Customize agent behavior in `scripts/agent.py`:

```bash
# Change polling interval (3-10 seconds)
python scripts/agent.py --interval-min 2 --interval-max 8

# Connect to custom API
python scripts/agent.py --url http://your-server:8000

# Specific attack duration
python scripts/agent.py --attack exfiltration --duration 5
```

### Dashboard Configuration

Generate custom dashboard:

```python
from insight.dashboard.dashboard import save_realtime_dashboard

save_realtime_dashboard(
    output_path="my_dashboard.html",
    api_url="http://localhost:8000",
    poll_interval_ms=3000  # 3 seconds
)
```

## 📊 Performance Considerations

### Latency
- **Event Processing**: <100ms per event
- **API Response**: <200ms (including model inference)
- **Dashboard Update**: 2-3 second polling interval
- **Model Load**: ~5-10 seconds per startup

### Throughput
- **Concurrent Requests**: Limited by FastAPI/UV+icorn (typically 100-1000/sec)
- **Model Inference**: Can handle 10-100 events/sec depending on hardware
- **Real-Time Agent**: ~1 event per 3-5 seconds (can be tuned)

### Scalability Notes
For production deployment:

1. **Load Balancing**: Use Nginx/HAProxy to distribute requests
2. **Model Caching**: Models are loaded once at startup
3. **Result Caching**: Recent analyses cached in memory
4. **Database**: Consider persisting results to PostgreSQL/MongoDB
5. **Message Queue**: Use Kafka/RabbitMQ for high-volume ingestion
6. **Distributed Models**: Deploy multiple API instances

## 🛡️ Security

### Input Validation
- All inputs validated via Pydantic schema
- Type checking and range validation enforced
- Malformed requests rejected with 400 error

### Model Privacy
- Models trained on synthetic data only
- No real user data required
- Safe for demonstration/testing

### API Security (Recommendations)
- Deploy behind HTTPS/TLS
- Implement API authentication (Bearer token, OAuth)
- Rate limiting (50 requests/min per IP)
- CORS restrictions (whitelist origins)

## ⚠️ Important Notes

### Model Loading
- Models are loaded once at API startup
- Call `/train` endpoint to (re)train if needed
- Training takes ~30-60 seconds depending on data size

### Event Processing
- Events processed independently (no state between events)
- Results cached in memory (cleared on `/cache/clear`)
- Anomaly detection based on feature distribution from training

### Production Readiness
- System is production-ready for small-to-medium deployments
- For high-volume scenarios (>100k events/day), consider:
  - Batch processing mode
  - Result persistence layer
  - Distributed inference
  - Message queue integration

## 📝 Example Usage

### Python Integration

```python
import requests

# Initialize
api_url = "http://localhost:8000"

# Train models
resp = requests.post(f"{api_url}/train")

# Send real-time event
event = {
    "user_id": "emp_001",
    "login_hour": 22.5,
    "failed_logins": 30,
    "device_type": "VPN",
    "file_access_count": 150,
    "usb_usage": 1,
    "download_volume_mb": 800,
    "department": "Engineering",
    "role": "Engineer",
    "access_level": "Elevated",
    "tenure_days": 365,
    "resignation_flag": 0,
    "recent_role_change": 0,
    "after_hours_activity": 1,
    "vpn_unusual_location": 1,
    "department_access_count": 2,
    "email_external_count": 0
}

resp = requests.post(f"{api_url}/ingest", json=event)
result = resp.json()

print(f"Risk: {result['risk_score']:.1f}")
print(f"Alert: {result['alert']}")
print(f"Severity: {result['severity']}")
```

### Bash Integration

```bash
#!/bin/bash
# Simple log processor

API="http://localhost:8000"

# Read from log file, parse, and send
while IFS=',' read -r user_id login_hour failed_logins
do
  curl -X POST "$API/ingest" \
    -H "Content-Type: application/json" \
    -d "{
      \"user_id\": \"$user_id\",
      \"login_hour\": $login_hour,
      \"failed_logins\": $failed_logins,
      ...
    }"
done < activity_logs.csv
```

## 🐛 Troubleshooting

### API Won't Start
```bash
# Check port is available
lsof -i :8000

# Try different port
python -m uvicorn insight.api.main:app --port 8001
```

### Models Not Loading
```bash
# Ensure you've called /train
curl -X POST "http://localhost:8000/train"

# Check /status endpoint
curl "http://localhost:8000/status"
```

### Dashboard Not Updating
1. Check browser console for JavaScript errors
2. Verify API is running: `curl http://localhost:8000/health`
3. Check CORS is enabled (it is by default)
4. Clear browser cache and refresh

### Agent Connection Error
```
Cannot reach API at http://localhost:8000
```

Solution:
- Start API first: `python -m uvicorn insight.api.main:app --reload`
- Check API is listening: `curl http://localhost:8000/health`
- Change URL if needed: `python scripts/agent.py --url http://your-server:8000`

## 📚 Related Resources

- [Main README](../README.md)
- [API Documentation](http://localhost:8000/docs)
- [Feature Engineering Details](../insight/features/engineering.py)
- [Risk Scoring Methodology](../insight/scoring/risk_engine.py)

## 🎓 Learning Path

1. **Understand the Basics** - Run integration examples
2. **Explore Attack Scenarios** - Simulate different attacks
3. **Monitor the Dashboard** - Watch real-time detection in action
4. **Analyze Results** - Examine attack indicators and explanations
5. **Integrate with Your System** - Connect your own log sources

---

**Questions or Issues?** Check the main README or review example scripts for guidance.
