# 🚀 InSight Real-Time System - Quick Reference

## ⚡ 5-Minute Setup

### Terminal 1: Start API
```bash
python -m uvicorn insight.api.main:app --reload
```

### Terminal 2: Train Models (first time only)
```bash
curl -X POST "http://localhost:8000/train?num_users=500&days=30"
```

### Terminal 3: Start Agent
```bash
python scripts/agent.py --duration 5
```

### Browser: Open Dashboard
```
insight/realtime_dashboard.html
```

**Watch real-time alerts appear! 🎯**

---

## 🎯 Common Commands

### Run Individual Examples
```bash
# Example 1: Train models
python scripts/realtime_example.py --example 1

# Example 2: Analyze single user
python scripts/realtime_example.py --example 2

# Example 3: Ingest event
python scripts/realtime_example.py --example 3

# Example 4: Detect exfiltration
python scripts/realtime_example.py --example 4

# Example 5: Query high-risk users
python scripts/realtime_example.py --example 5

# Example 6: Get statistics
python scripts/realtime_example.py --example 6
```

### Agent Operations
```bash
# Normal mode (continuous)
python scripts/agent.py

# Simulate for 10 minutes
python scripts/agent.py --duration 10

# Send 20 events at once
python scripts/agent.py --burst 20

# Only brute force attacks
python scripts/agent.py --attack brute_force --duration 5

# Only data exfiltration
python scripts/agent.py --attack exfiltration --burst 10

# Only nmap scans
python scripts/agent.py --attack nmap_scan --duration 3

# Custom polling interval
python scripts/agent.py --interval-min 1 --interval-max 3
```

### API Queries (curl)
```bash
# Health check
curl http://localhost:8000/health

# Check status
curl http://localhost:8000/status

# Get high-risk users
curl "http://localhost:8000/users/high-risk?threshold=75&limit=20"

# Get risk distribution
curl "http://localhost:8000/stats/risk-distribution"

# Get feature importance
curl "http://localhost:8000/features/importance"

# Ingest event
curl -X POST "http://localhost:8000/ingest" \
  -H "Content-Type: application/json" \
  -d '{"user_id":"emp_001","login_hour":22,"failed_logins":35,...}'
```

---

## 🎭 Attack Simulation Examples

### Brute Force
```bash
python scripts/agent.py --attack brute_force --burst 5
```
Expected: High failed_logins → Risk ~80-90 → Alert: CRITICAL

### Data Exfiltration
```bash
python scripts/agent.py --attack exfiltration --burst 5
```
Expected: High file_access + high download + USB → Risk ~85-95 → Alert: CRITICAL

### Nmap Scan (Recon)
```bash
python scripts/agent.py --attack nmap_scan --burst 5
```
Expected: High cross-dept access + process indicator → Risk ~70-80 → Alert: HIGH

---

## 📊 Dashboard Features

- **Live Alert Feed** - Top 10 high-risk users
- **Statistics** - Events, critical, high, medium counts
- **Auto-Refresh** - Every 2-3 seconds
- **Color-Coded** - Red (critical), Orange (high), Yellow (medium)

Open: `insight/realtime_dashboard.html` in any browser

---

## 🔗 Important URLs

| URL | Purpose |
|-----|---------|
| `http://localhost:8000/docs` | Interactive API docs (Swagger) |
| `http://localhost:8000/redoc` | Alternative API docs |
| `http://localhost:8000/health` | Health check |
| `http://localhost:8000/status` | System status |
| `http://localhost:8000/ingest` | Real-time log endpoint |

---

## 📋 Event Schema (for /ingest)

**Minimal Required Fields:**
```json
{
  "user_id": "emp_001",
  "login_hour": 14.5,
  "failed_logins": 2,
  "device_type": "Desktop",
  "file_access_count": 25,
  "usb_usage": 0,
  "download_volume_mb": 50,
  "department_access_count": 1,
  "email_external_count": 5,
  "department": "Engineering",
  "role": "Engineer",
  "access_level": "Standard",
  "tenure_days": 365,
  "resignation_flag": 0,
  "recent_role_change": 0,
  "after_hours_activity": 0,
  "vpn_unusual_location": 0
}
```

---

## 🚨 Alert Thresholds

- **CRITICAL**: Risk Score > 85 → Severity = CRITICAL
- **HIGH**: Risk Score 75-85 → Severity = HIGH
- **MEDIUM**: Risk Score < 75 → Severity = MEDIUM

---

## 🛠️ Troubleshooting

### "Cannot connect to API"
```bash
# Make sure API is running
python -m uvicorn insight.api.main:app --reload

# Check it's listening
curl http://localhost:8000/health
```

### "Models not loaded"
```bash
# Call train endpoint
curl -X POST "http://localhost:8000/train"

# Or check status
curl http://localhost:8000/status
```

### "Dashboard not updating"
1. Hard refresh browser: Ctrl+Shift+R (Windows) or Cmd+Shift+R (Mac)
2. Check browser console for errors: F12 → Console
3. Verify API is running: `curl http://localhost:8000/health`

### "Agent can't connect"
```bash
# Verify API URL
curl http://localhost:8000/health

# Try with explicit URL
python scripts/agent.py --url http://localhost:8000 --burst 1
```

---

## 💡 Tips & Tricks

1. **Monitor Multiple Attacks**: Open 3 agent terminals, each simulating different attacks
2. **Stress Test**: Use `--burst 100` to send many events at once
3. **Custom API URL**: `python scripts/agent.py --url http://your-server:8000`
4. **Background Mode**: Run agent in background with `nohup` or `&`
5. **Log Output**: Redirect to file: `python scripts/agent.py >> agent.log 2>&1`

---

## 📚 Full Documentation

- **`REALTIME_INTEGRATION.md`** - Complete reference
- **`IMPLEMENTATION_SUMMARY.md`** - Technical details
- **`scripts/realtime_example.py`** - Working code examples

---

## ⏱️ Typical Workflow

```
1. Start API (Terminal 1)
   ↓
2. Train models (one-time)
   ↓
3. Open dashboard (Browser)
   ↓
4. Start agent (Terminal 2)
   ↓
5. Watch dashboard update in real-time
   ↓
6. Run examples to understand features
   ↓
7. Integrate with your data
```

---

## 🎓 Learning Resources

1. **Quick Start** → Run this file's commands
2. **Examples** → `python scripts/realtime_example.py`
3. **API Docs** → `http://localhost:8000/docs`
4. **Full Guide** → `REALTIME_INTEGRATION.md`
5. **Code** → Source files have detailed comments

---

**Ready to detect insider threats in real-time? Start now! 🚀**
