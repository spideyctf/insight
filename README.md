# InSight - Insider Threat Detection

The InSight system analyzes security logs in real-time to detect potential insider threats using anomaly detection, intent classification, and risk scoring. It provides a comprehensive backend with a FastAPI-based REST API and an integrated dashboard for monitoring high-risk activities.

## Core Features

- **Real-time Log Collection**: Remote agents collect and stream system logs (auth, sudo, command execution) at 30-second intervals.
- **Automated Security Profiling**: Filters system noise by approximately 80% to retain only security-relevant events.
- **Multi-Model ML Pipeline**: 
    - **Anomaly Detection**: Identifies deviations from normal user behavior patterns.
    - **Intent Classification**: Categorizes activities into specific threat types (e.g., privilege escalation, data exfiltration).
    - **Risk Engine**: Calculates risk scores (0-100) based on multiple security rules and model outputs.
- **SHAP-based Explainability (XAI)**: Provides detailed explanations for why a specific event was flagged as high-risk.
- **Integrated Monitoring Dashboard**: A frontend interface for visualizing risk distribution, activity timelines, and device-specific alerts.

## Quick Start

**1. Start the API Server**
```bash
python -m uvicorn insight.api.main:app --host 0.0.0.0 --port 8000
```
- API Documentation: [http://localhost:8000/docs](http://localhost:8000/docs)
- Health Check: [http://localhost:8000/health](http://localhost:8000/health)

**2. Deploy the Log Collector Agent**
On the remote system you wish to monitor:
```bash
python scripts/log_collector_agent.py --host <API_SERVER_IP> --port 8000 --device-id "target-device-01"
```

## Dashboard Endpoints

The system includes a suite of dashboard-specific API endpoints for data visualization:
- `GET /api/dashboard/stats`: Summary statistics for detections.
- `GET /api/dashboard/risk-distribution`: Breakdown of risk levels across the system.
- `GET /api/dashboard/high-risk-users`: List of users requiring immediate attention.
- `GET /api/dashboard/activity-timeline`: Time-series data of security events.

## API Documentation

| Endpoint | Description |
|----------|-------------|
| `POST /api/logs/ingest` | Ingest log batches from remote collectors |
| `GET /api/logs` | Query all processed logs |
| `GET /api/alerts` | Retrieve active security alerts |
| `GET /api/devices` | List all monitored devices |
| `GET /api/xai/explanations` | Get SHAP explanations for high-risk events |
| `GET /status` | System and model health status |

## Project Structure

```
insight/
├── api/                     # FastAPI implementation and endpoints
├── dashboard/               # Dashboard data logic and log monitoring
├── models/                  # ML models (Anomaly Detector, Intent Classifier)
├── scoring/                 # Risk engine and rule-based scoring logic
├── pipeline/                # Real-time processing pipeline
├── explainability/          # SHAP explanation generation
└── logs/                    # Local storage for ingested log data

scripts/
├── log_collector_agent.py   # Primary log collection tool for monitored systems
├── log_filter_soc.py        # Logic for filtering and profiling security logs
└── log_viewer.py            # Local CLI utility for inspecting logs
```

## Installation

1. Ensure Python 3.9+ is installed.
2. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```
3. Optional: set `GEMINI_API_KEY` in your environment to turn on AI log explanations. Without it, InSight uses its built-in rules.

## Documentation

- [QUICKSTART.md](QUICKSTART.md): Step-by-step setup instructions.
- [LOG_COLLECTOR_SETUP.md](LOG_COLLECTOR_SETUP.md): Detailed agent configuration.
