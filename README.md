# 🛡️ InSight - Explainable Insider Threat Detection

AI-powered behavioral analytics for detecting insider threats with explainable predictions (SHAP-based).

## ⚡ Quick Start

**Start API server**
```bash
python run.py --mode api
# API documentation: http://localhost:8000/docs
```

**Run detection pipeline with real data**
```bash
python run.py --mode pipeline --input <data_file.csv>
```

**Collect remote logs**
```bash
# Main PC (receiver)
python -m uvicorn insight.api.main:app --reload

# Remote Device (sender)
python log_collector_agent.py --host <YOUR_MAIN_PC_IP> --device-id "device-01"

# View logs
python scripts/log_viewer.py --api http://<YOUR_MAIN_PC_IP>:8000
```

See [QUICKSTART.md](QUICKSTART.md) for detailed guide.

## 📋 Documentation

| Doc | Purpose |
|-----|---------|
| **[QUICKSTART.md](QUICKSTART.md)** | 5-minute interactive demo |
| **[REMOTE_AGENT.md](REMOTE_AGENT.md)** | Deploy log collection to VMs |
| **API** | http://localhost:8000/docs |

## 🏗️ Project Structure

```
insight/
├── models/          # Isolation Forest + Random Forest
├── scoring/         # Risk scoring (0-100)
├── explainability/  # SHAP explanations
├── api/             # FastAPI endpoints
└── data/            # Data loading utilities (real data)

scripts/
├── log_collector_agent.py      # Remote log collector
└── log_viewer.py               # Interactive viewer
```

## 🎯 Features

- **Risk Scoring**: 0-100 scale with automated explanations
- **Multi-Model Detection**: Anomaly detection + intent classification
- **Explainable AI**: SHAP-based feature importance
- **REST API**: FastAPI with real-time scoring
- **Remote Collection**: Windows/Linux/custom log collection
- **Dashboard**: Interactive risk visualizations
- **Distributed**: Collect logs from multiple devices

## 🔧 Requirements

- Python 3.9+
- `pip install -r requirements.txt`

## 📜 License

MIT - See LICENSE file
