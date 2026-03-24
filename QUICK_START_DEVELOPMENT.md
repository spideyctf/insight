# Quick Start Development Guide

## For Development & Testing (This Machine)

### 1. Install Dependencies
```bash
pip install -r requirements.txt
```

### 2. Run Test Suite
Verify all components work:
```bash
python test_enhanced_collector.py
```

Should see ✓ for all 6 tests.

## For Kali VM Deployment

### 1. Copy Enhanced Collector to Kali VM
```bash
scp scripts/enhanced_soc_collector.py kali@192.168.29.60:/home/kali/
scp scripts/log_collector_agent.py kali@192.168.29.60:/home/kali/
```

### 2. Install Dependencies on Kali (if needed)
```bash
pip install requests
```

### 3. Start Enhanced Collector
```bash
python enhanced_soc_collector.py \
  --device-id "kali-vm-01" \
  --host 192.168.29.60 \
  --port 8000 \
  --interval 30
```

Expected output:
```
2026-03-24 22:30:00 - INFO - Starting Enhanced SOC Collector
2026-03-24 22:30:00 - INFO - Connected to API at http://192.168.29.60:8000
2026-03-24 22:30:30 - INFO - Collected 12 events (8 new, 4 duplicates filtered)
```

### 4. Test with Attack Scenario

#### Terminal 1: Start Collector
```bash
python enhanced_soc_collector.py --device-id kali-vm-01 --host 192.168.29.60 --port 8000 --interval 30
```

#### Terminal 2: Execute Nmap Scan
```bash
nmap -sV -O 192.168.1.100
```

#### Terminal 3: Monitor Logs
```bash
# Watch high-risk events
curl -s http://192.168.29.60:8000/api/logs/high-risk?threshold=75 | jq .

# Watch all logs
curl -s http://192.168.29.60:8000/api/logs | jq '.logs[-10:]'

# Watch for this collector only
curl -s "http://192.168.29.60:8000/api/logs?device_id=kali-vm-01" | jq '.logs[-5:]'
```

## Expected Detection Coverage

### CRITICAL Events
- 🚨 nmap scans (network reconnaissance)
- 🚨 netcat listeners (reverse shell setup)
- 🚨 /etc/shadow access (credential theft)
- 🚨 chmod 777 /etc/passwd (privilege escalation)
- 🚨 dd device access (data exfil/destruction)
- 🚨 metasploit patterns

### HIGH Events
- ⚠️ sudo -i (interactive root)
- ⚠️ su - root (root login)
- ⚠️ curl|bash patterns (code injection)
- ⚠️ history -c (covering tracks)
- ⚠️ msfvenom usage

### Bonus Anti-Duplication
Each event hashed with SHA256. State tracked in `/tmp/insight_agent_state.json`:
```json
{
  "journalctl_cursor": "...",
  "bash_history_line": 1234,
  "seen_event_hashes": ["abc...", "def...", ...]
}
```

Run collector twice - 2nd run should have 0 duplicates from same commands.

## Development Workflow

### To Add New High-Risk Commands
Edit `enhanced_soc_collector.py`:

```python
# In CommandExecutionMonitor._classify_command_severity()
CRITICAL_PATTERNS = [
    # Add new pattern here:
    r'your_new_pattern',
]
```

Then test:
```python
python -c "
from scripts.enhanced_soc_collector import CommandExecutionMonitor, StateManager
cmd_mon = CommandExecutionMonitor('test', StateManager())
severity = cmd_mon._classify_command_severity('your_new_pattern some args')
print(f'Severity: {severity}')
"
```

### To Debug Issues

**Issue: Not seeing nmap detections**
- ✓ Verify bash history enabled: `set +o history` to disable, `set -o history` to enable
- ✓ Run test: `python test_enhanced_collector.py`
- ✓ Check state file: `cat /tmp/insight_agent_state.json`

**Issue: Too many duplicates**
- ✓ Clear state: `rm /tmp/insight_agent_state.json`
- ✓ Restart collector: `python enhanced_soc_collector.py ...`

**Issue: API connection refused**
- ✓ Verify API running: `curl http://192.168.29.60:8000/api/logs`
- ✓ Check firewall: `sudo ufw status`
- ✓ Verify IP reachable: `ping 192.168.29.60`

## Files Overview

| File | Purpose |
|------|---------|
| `enhanced_soc_collector.py` | Main production SOC collector (NEW - 700+ lines) |
| `test_enhanced_collector.py` | Test suite for development (NEW) |
| `scripts/log_collector_agent.py` | Legacy collector (unchanged, kept for compatibility) |
| `scripts/log_filter_soc.py` | Security event filter (updated) |
| `ENHANCED_COLLECTOR_GUIDE.md` | Detailed production guide |
| `QUICK_START_DEVELOPMENT.md` | This file |

## Next Milestones

- [ ] Deploy to Kali VM
- [ ] Execute nmap → verify CRITICAL detection
- [ ] Port scan detection (10+ ports)
- [ ] Privilege escalation detection (sudo patterns)
- [ ] Dashboard visualization of collected events
- [ ] Historical trend analysis
