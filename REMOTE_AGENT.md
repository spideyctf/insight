# Remote Log Collection Agent

Deploy agents on Windows/Linux VMs to collect logs and send them to the central API.

## Quick Start (5 min)

### Step 1: Start API (Main PC)
```bash
python -m uvicorn insight.api.main:app --reload
# API at http://localhost:8000
```

### Step 2: Deploy Agent (Remote Device)

**Find your main PC's IP:**
```bash
# Windows
ipconfig | findstr "IPv4"

# Linux/Mac
hostname -I
```

**Run agent on remote:**
```bash
# Copy log_collector_agent.py to remote device

# Linux
python log_collector_agent.py --host <YOUR_MAIN_PC_IP> --device-id "kaliVM"

# Windows  
python log_collector_agent.py --host <YOUR_MAIN_PC_IP> --device-id "office-pc-01"
```

### Step 3: View Logs (Main PC)

```bash
python scripts/log_viewer.py --api http://localhost:8000
insight-logs> devices              # List all connected devices
insight-logs> logs kaliVM 50        # View last 50 logs from device
insight-logs> export kaliVM         # Export to CSV
```

## Usage Examples

### Deploy Multiple Devices

**Windows VM:**
```bash
python log_collector_agent.py --host 192.168.1.50 --device-id "win-vm-01"

# Run in background (new window)
start "InSight Agent" python log_collector_agent.py --host 192.168.1.50 --device-id "win-vm-01"

# Custom collection interval (60 second)
python log_collector_agent.py --host 192.168.1.50 --device-id "win-vm-01" --interval 60
```

**Linux Server:**
```bash
scp log_collector_agent.py user@linuxserver:/home/user/

# Run in foreground
ssh user@linuxserver
cd ~/
python log_collector_agent.py --host 192.168.1.50 --device-id "prod-app-01"

# Run in background
nohup python log_collector_agent.py --host 192.168.1.50 --device-id "prod-app-01" &

# Systemd service (auto-start)
sudo tee /etc/systemd/system/insight-agent.service <<EOF
[Unit]
Description=InSight Log Collector
After=network.target

[Service]
Type=simple
User=root
ExecStart=/usr/bin/python3 /home/user/log_collector_agent.py \
  --host 192.168.1.50 \
  --device-id "prod-app-01"
Restart=always

[Install]
WantedBy=multi-user.target
EOF

sudo systemctl daemon-reload
sudo systemctl enable insight-agent
sudo systemctl start insight-agent
```

## Command Reference

```bash
# Basic
python log_collector_agent.py --host <IP> --device-id "name"

# Advanced options
python log_collector_agent.py \
  --host 192.168.1.50 \
  --device-id "office-pc" \
  --interval 60 \              # Collection interval (seconds)
  --ssl \                       # Use HTTPS
  --token secret123             # Auth token
  --port 8000                   # API port

# Help
python log_collector_agent.py --help
```

## What Gets Collected

**Windows:**
- Event Viewer logs (Security, System, Application, PowerShell)
- Windows Defender activity
- Firewall events

**Linux (systemd):**
- System logs via journalctl
- Package manager (apt, dpkg)
- Boot logs
- Nginx/Apache access logs

**All platforms:**
- Custom application log files
- Syslog entries (if available)

## Log Viewer Commands

```bash
# List all connected devices
devices

# View logs from specific device
logs kaliVM              # Last 50
logs kaliVM 100         # Last 100

# Show summary statistics
summary

# Export to CSV
export kaliVM

# Clear logs
clear kaliVM            # Clear device logs
clear                   # Clear all logs

# Filter by severity
high-risk               # Show all HIGH/CRITICAL logs

# Exit
exit
```

## Troubleshooting

**Agent not connecting?**
```bash
# Check API is running
curl http://localhost:8000/health

# Check firewall (port 8000)
netstat -an | grep 8000

# Check network connectivity
ping <YOUR_MAIN_PC_IP>
```

**No logs appearing?**
```bash
# Agent shows detailed output - check for errors
# Linux: journalctl system logs
journalctl -n 50

# Windows: Check Event Viewer for collection errors
wevtutil el | head
```

**Connection issues?**
- Try increasing `--interval` (slower networks)
- Use `--ssl` for encrypted connection
- Check firewall allows outbound port 8000
- Verify IP address is correct (not localhost!)

## API Reference

### Endpoints

| Method | Endpoint | Purpose |
|--------|----------|---------|
| POST | `/api/logs/ingest` | Agent sends logs |
| GET | `/api/logs/devices` | List connected devices |
| GET | `/api/logs` | Query logs (filters) |
| GET | `/api/logs/summary` | Log statistics |
| DELETE | `/api/logs/clear` | Clear logs |

### Example API Calls

**Query logs from device:**
```bash
curl "http://localhost:8000/api/logs?device_id=kaliVM&limit=50"
```

**Get device list:**
```bash
curl "http://localhost:8000/api/logs/devices"
# Response:
# {
#   "total_devices": 2,
#   "devices": [
#     {"device_id": "kaliVM", "log_count": 518, "os": "Linux"},
#     {"device_id": "win-vm", "log_count": 1024, "os": "Windows"}
#   ]
# }
```

## Production Deployment

1. **Find your main PC's IP** (internal network IP, not localhost)
2. **Test locally first** - run demo on main PC
3. **Deploy to first device** - verify logs appear
4. **Scale to more devices** - repeat as needed
5. **Monitor health** - periodically check `devices` command

## Common Scenarios

### Single PC Remote Monitoring
```bash
# Main PC (receiver)
python -m uvicorn insight.api.main:app --reload

# Remote Device (sender)
python log_collector_agent.py --host 192.168.29.60 --device-id "kaliVM"

# Monitor
python scripts/log_viewer.py --api http://192.168.29.60:8000
```

### Multi-VMs in Lab
```bash
# Deploy agent to each VM with unique device-id
vm1: python log_collector_agent.py --host 10.0.1.50 --device-id "vm-lab-01"
vm2: python log_collector_agent.py --host 10.0.1.50 --device-id "vm-lab-02"
vm3: python log_collector_agent.py --host 10.0.1.50 --device-id "vm-lab-03"

# View all on main PC
python scripts/log_viewer.py --api http://10.0.1.50:8000
insight-logs> devices
insight-logs> logs vm-lab-01
```

### Production Servers
```bash
# Use SSL and authentication
python log_collector_agent.py \
  --host api.company.com \
  --device-id "prod-server-01" \
  --ssl \
  --token $AUTH_TOKEN

# Auto-start on boot (systemd)
sudo systemctl enable insight-agent
sudo systemctl start insight-agent

# Monitor remotely
python scripts/log_viewer.py --api http://api.company.com:8000
```

## Notes

- Agent buffers logs locally if connection lost (auto-retry)
- Collection interval is configurable (default: 30s)
- Each device should have unique `device-id`
- Use internal IP address (192.168.x.x or 10.x.x.x), not localhost
- For VPN/remote access, use FQDN with `--ssl --token` authentication
