# InSight Project - Session Summary

## Project Overview
InSight is an explainable AI insider threat detection system that analyzes user activity logs and behavioral patterns to identify security risks. The system combines anomaly detection, intent classification, and SHAP-based explanations.

## Session Accomplishments (March 23-24, 2026)

### 1. **Remote Log Collection System** ✅ OPERATIONAL
- **Problem**: Needed to collect logs from remote Windows/Linux VMs and send to central API
- **Solution**: Built distributed log collection architecture
  - Created `log_collector_agent.py` (700+ lines) - deploys to remote devices
  - Created `log_viewer.py` (400+ lines) - interactive log viewer on main PC
  - Added 6 new API endpoints for log ingestion & querying
- **Status**: Successfully collecting 518 systemd logs from Kali Linux VM

### 2. **Systemd/Journalctl Support** ✅ IMPLEMENTED
- **Problem**: Agent was collecting 0 logs from Kali Linux (uses systemd, not traditional syslog)
- **Root Cause**: Kali doesn't have `/var/log/syslog` or `/var/log/auth.log`
- **Solution**: 
  - Added `_check_journalctl()` to detect systemd systems
  - Added `_get_journalctl_logs()` to query journalctl for last 500 lines
  - Prioritized systemd over traditional logs, maintains backward compatibility
- **Result**: Agent now collects 200+ logs per cycle from modern Linux systems

### 3. **Documentation Cleanup** ✅ COMPLETE
- **Before**: 7 markdown files (350-600 lines each) with heavy duplication
- **After**: 3 focused files
  - `README.md` - 65 lines (concise overview with links)
  - `QUICKSTART.md` - 5-minute interactive demo guide
  - `REMOTE_AGENT.md` - Consolidated remote deployment guide
- **Deleted**: IMPLEMENTATION_REPORT, IMPLEMENTATION_SUMMARY, REALTIME_INTEGRATION, REMOTE_SETUP_GUIDE, REMOTE_LOG_COLLECTION
- **Benefit**: Cleaner GitHub repo, less maintenance

### 4. **Testing & Deployed** ✅ VERIFIED
- Agent runs on Kali Linux with sudo privileges
- Successfully sends logs to Central API (192.168.29.60:8000)
- Log viewer correctly displays connected devices and collected logs
- Network connectivity verified (0% packet loss, HTTP endpoints working)

## Architecture

```
Remote Devices (Windows/Linux)
    ↓ (log_collector_agent.py)
    ↓ HTTP POST /api/logs/ingest
Central API (FastAPI on Main PC)
    ↓ JSON storage & indexing
Log Viewer (Interactive CLI)
    ↓ REST API queries
Dashboard & CSV Export
```

## Key Files
- `scripts/log_collector_agent.py` - Remote log collector agent
- `scripts/log_viewer.py` - Interactive log viewer CLI
- `insight/api/main.py` - FastAPI endpoints for log ingestion
- `REMOTE_AGENT.md` - Deployment guide
- `README.md` - Project overview

## Latest Commits (GitHub)
1. `37347d2` - Initial push (22 files, 6,639 insertions)
2. `fbcbd1b` - Debug logging: identify 0 logs collected
3. `14b6fe4` - File path debugging: discover missing syslog paths
4. `8c936f4` - Fix: Add journalctl support for systemd-based Linux
5. `d249713` - Docs: Consolidate 7→3 markdown files

## Current Status
- ✅ Remote log collection: **WORKING**
- ✅ Central API: **OPERATIONAL** 
- ✅ Log viewer: **FUNCTIONAL**
- ✅ Documentation: **CLEAN**
- ⏳ Next: Add more devices, enable threat detection on collected logs

## To Recreate/Continue
```bash
# Start API
python -m uvicorn insight.api.main:app --reload

# Deploy agent to remote (change IP)
python log_collector_agent.py --host 192.168.29.60 --device-id "device-name"

# View logs
python scripts/log_viewer.py --api http://192.168.29.60:8000
```

## Lessons Learned
1. Kali Linux uses systemd/journalctl, not traditional syslog - modern default
2. Systemd detection via `which journalctl` is reliable cross-platform marker
3. Remote agent buffering handles disconnections gracefully
4. 30-second collection interval works well for log aggregation
