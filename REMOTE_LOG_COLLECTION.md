# Remote Log Collection System

## Overview

The InSight system now includes a **distributed log collection architecture** that allows you to:

✅ **Collect real system logs** from Windows Event Viewer, Linux syslog, and application logs  
✅ **Run agents on remote devices** (VMs, other PCs, servers)  
✅ **Send logs to central API** for centralized monitoring  
✅ **Query and analyze logs** from a single dashboard  
✅ **Offline resilience** - agents buffer logs if connection is lost  

---

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│ Your Main PC (Central Monitoring)                            │
│                                                              │
│  ┌──────────────────────────────────────────────────────┐  │
│  │ InSight API (Port 8000)                              │  │
│  │ - POST /api/logs/ingest (receive logs)               │  │
│  │ - GET /api/logs (query logs)                         │  │
│  │ - GET /api/logs/devices (list devices)               │  │
│  │ - GET /api/logs/summary (statistics)                 │  │
│  └──────────────────────────────────────────────────────┘  │
│                           ▲                                  │
│                           │ HTTP/HTTPS                       │
│          ┌────────────────┼────────────────┐                 │
└──────────┼────────────────┼────────────────┼─────────────────┘
           │                │                │
    ┌──────▼──────┐  ┌──────▼──────┐  ┌──────▼──────┐
    │  VM #1      │  │  VM #2      │  │  Server     │
    │ (Windows)   │  │  (Linux)    │  │  (Linux)    │
    │             │  │             │  │             │
    │ Agent       │  │ Agent       │  │ Agent       │
    │ - Collects  │  │ - Collects  │  │ - Collects  │
    │   Event Log │  │   syslog    │  │  app logs   │
    │ - Buffers   │  │ - Buffers   │  │ - Buffers   │
    │ - Sends     │  │ - Sends     │  │ - Sends     │
    └─────────────┘  └─────────────┘  └─────────────┘
```

---

## Setup Guide

### 1. Central API (Main PC)

The central API is already running with the new log endpoints. Verify it's working:

```bash
# Check that log endpoints are available
curl http://localhost:8000/api/logs/summary

# Response:
# {
#   "total_logs": 0,
#   "by_device": {},
#   "by_source": {},
#   "by_severity": {},
#   "timestamp": "2026-03-23T22:35:00..."
# }
```

### 2. Remote Agent Deployment

#### **Option A: Windows (Event Viewer Logs)**

**Step 1: Install dependencies**

```bash
# On the remote Windows machine
pip install requests wmi pywin32

# Run this to initialize WMI (one time)
python -m pip install pywin32
pywin32_postinstall.py -install
```

**Step 2: Copy agent to remote PC**

```bash
# Copy scripts/log_collector_agent.py to remote PC
```

**Step 3: Run the agent**

```bash
# Basic usage (replace IP with your main PC's IP)
python log_collector_agent.py --host 192.168.1.100 --device-id "office-pc-01"

# With HTTPS and auth token
python log_collector_agent.py --host 192.168.1.100 --ssl --token abc123 --device-id "office-pc-01"

# Custom collection interval (every 60 seconds)
python log_collector_agent.py --host 192.168.1.100 --device-id "office-pc-01" --interval 60
```

#### **Option B: Linux (Syslog + Auth Logs)**

**Step 1: Install dependencies**

```bash
# On the remote Linux machine
pip install requests

# The agent will read from /var/log/syslog and /var/log/auth.log
# Make sure the user running the agent can read these files:
sudo usermod -a -G adm $(whoami)
```

**Step 2: Copy agent to remote PC**

```bash
scp scripts/log_collector_agent.py remote_user@remote_ip:/home/remote_user/
```

**Step 3: Run the agent**

```bash
# Basic usage
python log_collector_agent.py --host 192.168.1.100 --device-id "linux-server-01"

# Run in background with nohup
nohup python log_collector_agent.py --host 192.168.1.100 --device-id "linux-server-01" > agent.log 2>&1 &

# Or use systemd service (see Advanced Setup below)
```

---

## API Reference

### **Ingest Logs** (POST /api/logs/ingest)

**Used by**: Remote agents (automatic)

```bash
curl -X POST http://localhost:8000/api/logs/ingest \
  -H "Content-Type: application/json" \
  -d '{
    "device_id": "vm-01",
    "hostname": "VM-PROD-01",
    "os": "Windows",
    "logs": [
      {
        "source": "windows_event_viewer",
        "logfile": "Security",
        "timestamp": "2026-03-23T22:35:00",
        "event_id": 4624,
        "severity": "LOW",
        "message": "An account was successfully logged on.",
        "user": "DOMAIN\\username"
      }
    ],
    "timestamp": "2026-03-23T22:35:00"
  }'
```

**Response**:
```json
{
  "status": "success",
  "message": "Received 5 logs from vm-01",
  "logs_received": 5,
  "device_id": "vm-01",
  "timestamp": "2026-03-23T22:35:01"
}
```

---

### **Query Logs** (GET /api/logs)

**Format**: `GET /api/logs?device_id=vm-01&limit=100&source=windows_event_viewer&severity=HIGH`

```bash
# Get all logs from a specific device
curl "http://localhost:8000/api/logs?device_id=vm-01&limit=100"

# Get Windows Event Viewer logs only
curl "http://localhost:8000/api/logs?device_id=vm-01&source=windows_event_viewer"

# Get HIGH severity logs
curl "http://localhost:8000/api/logs?device_id=vm-01&severity=HIGH"

# Get all logs with limit
curl "http://localhost:8000/api/logs?limit=500"
```

**Response**:
```json
{
  "total_logs": 5,
  "device_id": "vm-01",
  "hostname": "VM-PROD-01",
  "os": "Windows",
  "logs": [
    {
      "source": "windows_event_viewer",
      "logfile": "Security",
      "timestamp": "2026-03-23T22:35:00",
      "event_id": 4624,
      "severity": "LOW",
      "message": "Login successful"
    }
  ],
  "timestamp": "2026-03-23T22:35:10"
}
```

---

### **List Connected Devices** (GET /api/logs/devices)

```bash
curl http://localhost:8000/api/logs/devices
```

**Response**:
```json
{
  "total_devices": 3,
  "devices": [
    {
      "device_id": "vm-01",
      "log_count": 245,
      "last_update": "2026-03-23T22:35:00",
      "os": "Windows",
      "hostname": "VM-PROD-01"
    },
    {
      "device_id": "linux-server-01",
      "log_count": 1203,
      "last_update": "2026-03-23T22:35:05",
      "os": "Linux",
      "hostname": "prod-app-server"
    }
  ],
  "timestamp": "2026-03-23T22:35:10"
}
```

---

### **Get Summary** (GET /api/logs/summary)

```bash
curl http://localhost:8000/api/logs/summary
```

**Response**:
```json
{
  "total_logs": 1502,
  "by_device": {
    "vm-01": 245,
    "linux-server-01": 1203,
    "server-02": 54
  },
  "by_source": {
    "windows_event_viewer": 245,
    "linux_syslog": 1203,
    "application_log": 54
  },
  "by_severity": {
    "LOW": 1200,
    "MEDIUM": 200,
    "HIGH": 80,
    "CRITICAL": 22
  },
  "timestamp": "2026-03-23T22:35:10"
}
```

---

## Log Storage

Collected logs are stored in two ways:

### **In-Memory Cache** (Fast)
- Latest logs for each device
- Limited to 10,000 logs per device
- Lost on API restart
- Used for real-time queries

### **JSON Files** (Persistent)
- Stored in `insight/logs/` directory
- One file per device: `device_id_logs.json`
- Survives API restart
- Used as backup

**Example file structure**:
```
insight/logs/
├── vm-01_logs.json
├── linux-server-01_logs.json
└── server-02_logs.json
```

---

## Advanced Setup

### **Running Agent as Windows Service**

Create a batch file to run at startup:

```batch
@echo off
cd C:\Path\To\insight-xai-insider-threat-detection
python scripts/log_collector_agent.py --host 192.168.1.100 --device-id "office-pc-01" --interval 60
```

Add to Task Scheduler:
1. Open Task Scheduler
2. Create Basic Task
3. Set trigger: "At startup"
4. Set action: Run the batch file above

---

### **Running Agent as Linux Systemd Service**

Create `/etc/systemd/system/insight-agent.service`:

```ini
[Unit]
Description=InSight Log Collector Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=insight
WorkingDirectory=/opt/insight
ExecStart=/usr/bin/python3 /opt/insight/log_collector_agent.py \
  --host 192.168.1.100 \
  --device-id "linux-server-01" \
  --interval 30

Restart=always
RestartSec=10
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
```

Enable and start:
```bash
sudo systemctl enable insight-agent
sudo systemctl start insight-agent
sudo journalctl -u insight-agent -f  # View logs
```

---

### **Network Configuration**

#### **Same Network (LAN)**

```bash
# Find your main PC's IP
ipconfig getifaddr en0  # macOS
ipconfig  # Windows
hostname -I  # Linux

# Use that IP in the agent command
python log_collector_agent.py --host 192.168.1.100 --device-id "remote-pc-01"
```

#### **Different Network (VPN)**

```bash
# Make sure you can ping the central PC
ping vpn.example.com

# Use the VPN DNS name
python log_collector_agent.py --host api.example.com --ssl --token xyz123 --device-id "remote-dc-01"
```

#### **HTTPS with Authentication**

```bash
# Generate token (you manage this in your auth system)
export TOKEN="sk-abc123def456"

# Run agent with HTTPS
python log_collector_agent.py \
  --host api.example.com \
  --ssl \
  --token $TOKEN \
  --device-id "secure-server-01"
```

---

## Usage Examples

### **Example 1: Monitor a Windows VM**

```bash
# On Windows VM
python log_collector_agent.py --host 192.168.1.50 --device-id "windows-vm-01" --interval 30

# On main PC - query Event Viewer logs
curl "http://localhost:8000/api/logs?device_id=windows-vm-01&source=windows_event_viewer&limit=50"
```

### **Example 2: Monitor a Linux Server**

```bash
# On Linux server
nohup python log_collector_agent.py --host 192.168.1.50 --device-id "app-server-01" &

# On main PC - get suspicious activity
curl "http://localhost:8000/api/logs?device_id=app-server-01&severity=HIGH"
```

### **Example 3: Monitor Multiple Devices**

```bash
# Start agents on all devices
# VM 1 (Windows):
python log_collector_agent.py --host 192.168.1.50 --device-id "vm-windows-01"

# VM 2 (Linux):
python log_collector_agent.py --host 192.168.1.50 --device-id "vm-linux-01"

# Server 1:
python log_collector_agent.py --host 192.168.1.50 --device-id "prod-server-01"

# On main PC - see all devices
curl http://localhost:8000/api/logs/devices

# See overall statistics
curl http://localhost:8000/api/logs/summary
```

---

## Troubleshooting

### **Agent can't connect to API**

```bash
# Check if API is running
curl http://localhost:8000/health

# Check firewall (if using different network)
telnet <central_pc_ip> 8000

# Check if port 8000 is open
# Windows: netstat -ano | findstr :8000
# Linux: ss -tlnp | grep 8000
```

### **Permission denied reading logs (Linux)**

```bash
# Add your user to adm group
sudo usermod -a -G adm $(whoami)
sudo usermod -a -G syslog $(whoami)

# Re-login for changes to take effect
exit
```

### **WMI errors (Windows)**

```bash
# Reinstall pywin32
pip install --force-reinstall pywin32

# Run post-install
python -m pip install pywin32
pywin32_postinstall.py -install
```

### **Logs not appearing**

```bash
# Check agent is running
ps aux | grep log_collector_agent  # Linux
Get-Process | Select-String python  # Windows

# Manually send test logs
curl -X POST http://localhost:8000/api/logs/ingest \
  -H "Content-Type: application/json" \
  -d '{"device_id":"test","hostname":"test","os":"Test","logs":[],"timestamp":"2026-03-23T22:35:00"}'

# Check API logs directory
ls -la insight/logs/
```

---

## Performance & Scaling

### **Agent Overhead**
- CPU: ~1-2% (minimal)
- Memory: ~50-100 MB
- Network: ~10-50 KB per collection interval

### **API Scalability**
- Supports 10+ concurrent agents
- In-memory cache: 10k logs/device max
- JSON persistence: Handles 100k+ logs total

### **Optimization Tips**
- Increase collection interval on high-traffic systems: `--interval 120`
- Use larger buffer for poor connectivity: `--buffer-size 5000`
- Deploy multiple agents per large server (one per log type)

---

## Log Sources Reference

### **Windows Event Viewer**
- **File**: NOT_APPLICABLE (uses WMI API)
- **Types**: Security, System, Application
- **Key fields**: EventID, Type, Category, User, Message

### **Linux Syslog**
- **File**: `/var/log/syslog`
- **Fields**: Timestamp, Hostname, Process, Message

### **Linux Auth**
- **File**: `/var/log/auth.log`
- **Fields**: Timestamp, Process, PID, User, Action

### **Apache Access**
- **File**: `/var/log/apache2/access.log`
- **Fields**: IP, User, Timestamp, Method, Path, Status

### **Nginx Access**
- **File**: `/var/log/nginx/access.log`
- **Fields**: IP, User, Timestamp, Method, Path, Status

---

## See Also

- [REALTIME_INTEGRATION.md](../REALTIME_INTEGRATION.md) - Real-time threat detection
- [QUICKSTART.md](../QUICKSTART.md) - Quick start guide
- API Docs: `http://localhost:8000/docs`
