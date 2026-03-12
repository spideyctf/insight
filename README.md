# 🛡️ InSight - Explainable Insider Threat Detection System

An AI-powered insider threat detection system using behavioral analytics, machine learning, and explainable AI (XAI) to identify and explain potential security risks in enterprise environments.

## 🎯 Overview

InSight analyzes user activity logs, contextual employee data, and behavioral patterns to detect insider threats. The system classifies risk and provides clear explanations for why a user was flagged, enabling Security Operations Center (SOC) analysts to make informed decisions.

### Key Features

- **Synthetic Data Generator**: Creates realistic enterprise activity data for testing
- **Behavioral Analytics**: Analyzes user activity patterns and anomalies
- **Multi-model Detection**: Combines Isolation Forest anomaly detection with Random Forest classification
- **Risk Scoring**: Unified 0-100 risk scoring system
- **Explainable AI**: SHAP-based explanations for all predictions
- **REST API**: FastAPI-based API for integration
- **SOC Dashboard**: Interactive visualization dashboard

## 📁 Project Structure

```
insight/
├── data/                    # Data generation and management
│   ├── __init__.py
│   └── generator.py         # Synthetic dataset generator
├── preprocessing/           # Data preprocessing
│   ├── __init__.py
│   └── pipeline.py          # Preprocessing pipeline
├── features/                # Feature engineering
│   ├── __init__.py
│   └── engineering.py       # Feature extraction
├── models/                  # ML models
│   ├── __init__.py
│   ├── anomaly_detector.py  # Isolation Forest
│   └── intent_classifier.py # Random Forest classifier
├── scoring/                 # Risk scoring
│   ├── __init__.py
│   └── risk_engine.py       # Risk scoring engine
├── explainability/          # XAI module
│   ├── __init__.py
│   └── shap_explainer.py    # SHAP explanations
├── api/                     # REST API
│   ├── __init__.py
│   └── main.py              # FastAPI application
├── dashboard/               # Visualization
│   ├── __init__.py
│   └── dashboard.py         # Plotly dashboard
├── __init__.py
└── pipeline.py              # Main orchestrator
├── run.py                   # Entry point
├── requirements.txt         # Dependencies
└── README.md
```

## 🚀 Quick Start

### Installation

```bash
# Clone the repository
cd insight-xai-insider-threat-detection

# Create virtual environment
python -m venv venv
venv\Scripts\activate  # Windows
# source venv/bin/activate  # Linux/Mac

# Install dependencies
pip install -r requirements.txt
```

### Run Demo

```bash
# Quick demo with sample data
python run.py --mode demo
```

### Run Full Pipeline

```bash
# Full pipeline with 500 users, 30 days
python run.py --mode pipeline --users 500 --days 30

# With custom output directory
python run.py --mode pipeline --output ./results --dashboard
```

### Start API Server

```bash
# Start FastAPI server
python run.py --mode api --port 8000

# Access API docs at http://localhost:8000/docs
```

## 🔌 API Usage

### Train Models

```bash
curl -X POST "http://localhost:8000/train?num_users=500&days=30"
```

### Analyze User Activity

```bash
curl -X POST "http://localhost:8000/analyze" \
  -H "Content-Type: application/json" \
  -d '{
    "user_id": "emp_0102",
    "login_hour": 23,
    "failed_logins": 5,
    "device_type": "Laptop",
    "file_access_count": 150,
    "usb_usage": 1,
    "download_volume_mb": 2500,
    "department_access_count": 4,
    "email_external_count": 25,
    "department": "Engineering",
    "role": "Senior",
    "access_level": "Admin",
    "tenure_days": 365,
    "resignation_flag": 1,
    "recent_role_change": 0,
    "after_hours_activity": 1,
    "vpn_unusual_location": 1
  }'
```

### Response Example

```json
{
  "user_id": "emp_0102",
  "risk_score": 81.5,
  "risk_level": "Critical",
  "intent": "Suspicious",
  "confidence": 0.87,
  "explanation": [
    {"factor": "Resignation submitted (increases risk)", "impact": "increases_risk", "value": 0.15},
    {"factor": "High file access activity (unusual pattern)", "impact": "increases_risk", "value": 0.12},
    {"factor": "USB device usage detected", "impact": "increases_risk", "value": 0.09},
    {"factor": "After-hours activity detected", "impact": "increases_risk", "value": 0.08}
  ],
  "timestamp": "2026-03-12T14:30:00"
}
```

### Get High-Risk Users

```bash
curl "http://localhost:8000/users/high-risk?threshold=50&limit=10"
```

### Get Feature Importance

```bash
curl "http://localhost:8000/features/importance"
```

## 📊 Intent Classification

The system classifies user intent into four categories:

| Intent | Code | Description |
|--------|------|-------------|
| Normal | 0 | Standard user behavior within policy |
| Careless | 1 | Unintentional policy violations |
| Suspicious | 2 | Potentially harmful behavior |
| Malicious | 3 | Deliberate malicious activity |

## 🎚️ Risk Scoring

Risk scores range from 0-100 with the following levels:

| Level | Score Range | Action |
|-------|-------------|--------|
| Low | 0-24 | Standard monitoring |
| Medium | 25-49 | Enhanced monitoring |
| High | 50-74 | Investigation recommended |
| Critical | 75-100 | Immediate action required |

## 📈 Data Features

The system analyzes the following features:

| Feature | Description |
|---------|-------------|
| login_hour | Hour of login (0-24) |
| failed_logins | Number of failed login attempts |
| device_type | Device used (Desktop, Laptop, Mobile, Tablet) |
| file_access_count | Number of files accessed |
| usb_usage | USB device connection (0/1) |
| download_volume_mb | Data downloaded in MB |
| department_access_count | Number of departments accessed |
| email_external_count | External emails sent |
| department | User's department |
| role | User's role level |
| access_level | Privilege level |
| tenure_days | Days employed |
| resignation_flag | Resignation submitted (0/1) |
| recent_role_change | Recent role change (0/1) |
| after_hours_activity | Activity outside business hours (0/1) |
| vpn_unusual_location | VPN from unusual location (0/1) |

## 🔬 Technical Architecture

```
User Activity Logs + Context Data
           ↓
    Data Preprocessing
           ↓
    Feature Engineering
           ↓
    ┌──────────────────────┐
    │  Anomaly Detection   │ ← Isolation Forest
    │  (Behavioral Score)  │
    └──────────────────────┘
           ↓
    ┌──────────────────────┐
    │ Intent Classification│ ← Random Forest
    │  (4-class Classifier)│
    └──────────────────────┘
           ↓
    ┌──────────────────────┐
    │  Risk Scoring Engine │ ← Weighted Combination
    │    (0-100 Scale)     │
    └──────────────────────┘
           ↓
    ┌──────────────────────┐
    │ Explainability Layer │ ← SHAP Values
    │  (Why flagged?)      │
    └──────────────────────┘
           ↓
    Dashboard / API Alerts
```

## 🖥️ Dashboard

The system generates an interactive HTML dashboard showing:

- Risk level distribution
- Intent classification breakdown
- Top risk users table
- Feature importance chart
- Risk score gauges
- Factor contribution waterfall charts

Access the dashboard at `insight/output/dashboard.html` after running the pipeline.

## 🧪 Testing

```bash
# Run tests
pytest tests/

# Run with coverage
pytest --cov=insight tests/
```

## 📝 Example Output

```
User: emp_0102
Risk Score: 81
Intent: Suspicious

Explanation:
  ▲ Resignation submitted (increases risk)
  ▲ High file download activity (unusual pattern)
  ▲ USB device connected
  ▲ After-hours activity detected
  ▲ Access to 4 departments (unusual pattern)

Summary: User classified as 'Suspicious' with 87% confidence. 
Key risk indicators: Resignation submitted; High download activity; USB device usage
```

## 🔧 Configuration

Edit `PipelineConfig` in `insight/pipeline.py`:

```python
@dataclass
class PipelineConfig:
    num_users: int = 500          # Number of users to simulate
    days: int = 30                # Days of data
    contamination: float = 0.1   # Expected anomaly rate
    risk_threshold: float = 50.0  # Alert threshold
    output_dir: str = "insight/output"
    model_dir: str = "insight/models/saved"
    random_state: int = 42
```

## 📚 Dependencies

- Python 3.9+
- pandas, numpy - Data manipulation
- scikit-learn - ML models
- shap - Explainability
- FastAPI, uvicorn - REST API
- plotly - Visualizations
- SQLAlchemy - Database ORM

## 🛠️ Development

```bash
# Install dev dependencies
pip install -r requirements.txt pytest pytest-cov httpx

# Format code
black insight/

# Type checking
mypy insight/
```

## 📜 License

MIT License - See LICENSE file for details.

## 🤝 Contributing

1. Fork the repository
2. Create a feature branch
3. Commit changes
4. Push to the branch
5. Open a Pull Request

---

**InSight** - Protecting enterprises through explainable AI-powered insider threat detection.
