# Fluent Bit Log Collector Setup Guide

## Overview

The Fluent Bit-based collector replaces the unified SOC collector with a lightweight, production-ready log aggregation solution. It features:

- **Multi-source collection**: auditd, journalctl, syslog (auth.log, secure, messages)
- **Fluent Bit daemon**: Native C-based log processor (low overhead)
- **Python orchestrator**: Manages daemon lifecycle and API communication
- **Offline buffering**: Automatically buffers logs when API is unavailable
- **State persistence**: Cursor-based log tailing to prevent duplicates

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                     System Log Sources                       │
│  (auditd, journalctl, syslog, auth.log, secure, messages)   │
└────────────────────┬────────────────────────────────────────┘
                     │
                     ▼
         ┌───────────────────────────┐
         │  Fluent Bit Daemon        │
         │ ═════════════════════════ │
         │ • Tail logs               │
         │ • Parse with regex        │
         │ • Add metadata            │
         │ • Buffer to disk if down  │
         └────────────┬──────────────┘
                      │ (localhost:9001)
                      ▼
      ┌─────────────────────────────────┐
      │  Log Batching Server (Python)   │
      │ (fluent_bit_log_collector.py)   │
      │ ═════════════════════════════   │
      │ • Receives individual logs      │
      │ • Buffers in memory (batch: 10) │
      │ • Transforms to API format      │
      │ • Manages timeouts (5 sec)      │
      └────────────┬────────────────────┘
                   │ (HTTP POST with retry)
                   ▼
         ┌──────────────────────┐
         │  InSight API         │
         │ /api/logs/ingest     │
         │ ════════════════════ │
         │ • SOC Filter         │
         │ • ML Pipeline        │
         │ • Risk Scoring       │
         │ • Persistence        │
         └──────────────────────┘
```

## Installation

### 1. Install Fluent Bit

**On Ubuntu/Debian:**
```bash
curl https://raw.githubusercontent.com/fluent/fluent-bit/master/install.sh | sh
sudo systemctl start fluent-bit
```

**On CentOS/RHEL:**
```bash
wget https://packages.fluentbit.io/centos/fluent-bit.repo -O /etc/yum.repos.d/fluent-bit.repo
sudo yum install -y td-agent-bit
sudo systemctl start td-agent-bit
```

**On Kali/Debian (without system integration):**
```bash
sudo apt-get update
sudo apt-get install -y fluent-bit
```

### 2. Verify Installation

```bash
fluent-bit --version
which fluent-bit
```

### 3. Install Python Dependencies

```bash
pip install requests psutil
```

## Configuration Files

The collector uses three configuration files:

### fluent-bit.conf
Main Fluent Bit configuration containing:
- **SERVICE**: Global settings, daemon mode, HTTP server
- **INPUT plugins**:
  - `tail` for auditd, syslog, auth.log
  - `systemd` for journalctl
- **FILTER plugins**: Add metadata (device_id, hostname, os)
- **OUTPUT plugins**:
  - `http` output to InSight API
  - `file` output for local backup

### parsers.conf
Log parsing rules:
- **auditd parser**: Regex for auditd format
- **syslog parsers**: RFC 3164 and ISO 8601 formats
- **json parser**: For pre-structured logs
- **Multiline parser**: For stack traces

### fluent_bit_log_collector.py
Python orchestrator that:
- Generates dynamic Fluent Bit config
- Manages daemon lifecycle
- Monitors health and status
- Handles graceful shutdown

## Usage

### Starting the Collector

```bash
# Basic usage (Linux)
python fluent_bit_log_collector.py \
  --device-id kali-vm-01 \
  --host 192.168.29.60 \
  --port 8000

# With custom flush interval
python fluent_bit_log_collector.py \
  --device-id server-01 \
  --host api.example.com \
  --port 8000 \
  --interval 30

# With SSL
python fluent_bit_log_collector.py \
  --device-id secure-server \
  --host api.example.com \
  --port 443 \
  --ssl
```

### Checking Status

```bash
python fluent_bit_log_collector.py --status --device-id kali-vm-01
```

Output:
```
============================================================
InSight Fluent Bit Collector Status
============================================================

Configuration:
  Device ID: kali-vm-01
  Hostname: bb
  OS Type: Linux
  API: 192.168.29.60:8000

Fluent Bit Status:
  Running: Yes ✓
  PID: 12345
  Memory: 15.3 MB
  CPU: 0.2%
  Uptime: 3600 seconds

Key Locations:
  State Dir: /path/to/scripts/.fluent-bit-state
  Log File: /path/to/scripts/.fluent-bit-state/fluent-bit.log
```

### Stopping the Collector

```bash
python fluent_bit_log_collector.py --stop
```

## Log Flow

### 1. Collection
- Fluent Bit tails `/var/log/audit/audit.log`, `/var/log/auth.log`, etc.
- Uses cursor-based tailing (DB files in `/tmp/`) to track position
- Only reads new log lines after startup

### 2. Parsing
- **auditd logs**: Regex extracts message type, timestamp, sequence
- **syslog logs**: Regex extracts priority, timestamp, hostname, program, message
- **systemd logs**: JSON parsing from journal

### 3. Metadata Enrichment
- Adds device_id, hostname, os fields
- Adds source: "fluent-bit"
- Adds collection timestamp

### 4. Batching (NEW - Critical Bridge)
Fluent Bit sends individual records to **local HTTP server (localhost:9001)**:

**Single record from Fluent Bit:**
```json
{
  "source": "fluent-bit",
  "message": "sudo session opened",
  "device_id": "kali-vm-01",
  "hostname": "bb",
  "os": "Linux",
  "timestamp": "2026-03-25T10:30:45.123Z"
}
```

**Batching Server:**
- Accumulates logs in memory (buffer size: 10 records)
- Or flushes after 5 seconds (whichever comes first)
- Transforms into API-compatible payload
- Adds retry logic (5 attempts, 1 second between)

**API-compatible batch:**
```json
{
  "device_id": "kali-vm-01",
  "hostname": "bb",
  "os": "Linux",
  "logs": [
    {
      "source": "fluent-bit",
      "message": "sudo session opened",
      "timestamp": "...",
      ...
    },
    {...},
    {...}
  ],
  "timestamp": "2026-03-25T10:30:50.456Z"
}
```

### 5. Output
**Post to /api/logs/ingest:**
- API validates batch structure
- Applies SOC security filter (keeps security-relevant only)
- Runs ML pipeline (anomaly detection, intent classification)
- Calculates risk scores (CRITICAL, HIGH, MEDIUM, LOW)
- Persists to device-specific JSON file

**Backup:**
- Local JSON backup to `.fluent-bit-state/logs-*.json`

## Log Batching Server (Important!)

The **Log Batching Server** is a critical component that bridges Fluent Bit and the InSight API:

### Why It Exists

Fluent Bit's HTTP output sends **individual records** one at a time:
```
POST /logs HTTP/1.1
{record1}

POST /logs HTTP/1.1
{record2}
```

But InSight API expects **batched records** with device metadata:
```
POST /api/logs/ingest HTTP/1.1
{
  "device_id": "kali-vm-01",
  "hostname": "bb",
  "os": "Linux",
  "logs": [{record1}, {record2}, ...],
  "timestamp": "..."
}
```

### How It Works

1. **Listens** on `http://127.0.0.1:9001/logs`
2. **Receives** individual records from Fluent Bit
3. **Buffers** logs in memory (default: 10 logs or 5 seconds)
4. **Transforms** into API-compatible format
5. **Posts** to `http://{api_host}:{api_port}/api/logs/ingest`
6. **Retries** up to 5 times if API is unavailable
7. **Repeats** continuously

### Configuration (Non-Configurable - Built-in)

```python
batch_size = 10          # Flush every 10 logs
flush_interval = 5       # OR after 5 seconds
retry_limit = 5          # Retry up to 5 times
retry_wait = 1           # 1 second between retries
listen_port = 9001       # Fixed to localhost:9001
```

### Debugging the Batching Server

**Check if server is running:**
```bash
curl http://127.0.0.1:9001/logs -v
# Should respond with 400 (POST expected, not data provided)
```

**View logs:**
```bash
tail -f scripts/.fluent-bit-state/fluent-bit.log | grep FORWARDER
```

**Expected output:**
```
[2026-03-25 10:30:45] [INFO] ✓ Log batching server started on 127.0.0.1:9001
[2026-03-25 10:30:50] [INFO] [FORWARDER] Sent 3 logs to API (batch: 3)
[2026-03-25 10:30:55] [INFO] [FORWARDER] Sent 5 logs to API (batch: 5)
```

## API Integration - Complete Flow

### 1. Log Batching Server Payload

The **batching server** (not Fluent Bit directly) sends batches to the API:

```json
POST http://192.168.29.60:8000/api/logs/ingest

{
  "device_id": "kali-vm-01",
  "hostname": "bb",
  "os": "Linux",
  "logs": [
    {
      "source": "fluent-bit",
      "message": "sudo[7492]: pam_unix(sudo:session): session opened for user root",
      "timestamp": "2026-03-25T11:27:27.010967",
      "severity": "MEDIUM",
      "logfile": "/var/log/audit/audit.log",
      "msg_type": "CRED_ACQ",
      "sequence": "12345",
      "device_id": "kali-vm-01",
      "hostname": "bb",
      "os": "Linux"
    },
    {
      "source": "fluent-bit",
      "message": "sudo[28810]: bb : TTY=pts/0 USER=root COMMAND=/usr/bin/apt-get install python3-pip",
      "timestamp": "2026-03-25T11:28:30.234567",
      "severity": "MEDIUM",
      "logfile": "/var/log/auth.log",
      ...
    }
  ],
  "timestamp": "2026-03-25T20:57:50.456Z"
}
```

### 2. API Processing Pipeline

The API receives the batch and:

1. ✅ **Validates** structure and required fields
2. ✅ **Applies SOC Filter** - keeps only security-relevant logs (54 → 2 example)
3. ✅ **Runs ML Pipeline** - anomaly detection and intent classification
4. ✅ **Calculates Risk Scores** - CRITICAL/HIGH/MEDIUM/LOW severity
5. ✅ **Enriches Logs** - adds analysis metadata
6. ✅ **Persists** to `insight/logs/kali-vm-01_logs.json`

### 3. Expected Log Output

File: `insight/logs/kali-vm-01_logs.json`

```json
[
  {
    "source": "fluent-bit",
    "message": "sudo session opened for user root",
    "timestamp": "2026-03-25T11:27:27.010967",
    "severity": "MEDIUM",
    "logfile": "/var/log/audit/audit.log",
    "device_id": "kali-vm-01",
    "hostname": "bb",
    "os": "Linux",
    "ingested_at": "2026-03-25T20:57:50.456789",
    "analysis": {
      "risk_score": 42.3,
      "risk_level": "MEDIUM",
      "intent_label": "Privilege Escalation",
      "intent_confidence": 0.81,
      "anomaly_score": 0.38,
      "anomaly_label": "unusual_activity",
      "explanations": [
        "Risk classification: Medium (42.3/100)",
        "Privilege escalation detected",
        "Root access granted to user"
      ],
      "timestamp": "2026-03-25T20:57:50.456789"
    }
  }
]
```

## State and Persistence

### State Directory: `.fluent-bit-state/`

```
.fluent-bit-state/
├── fluent-bit.pid          # Process ID
├── fluent-bit.log          # Collector logs
└── logs-*.json             # Backup logs (daily rotation)
```

### Fluent Bit State: `/tmp/`

```
/tmp/
├── fluent-bit-auditd.db    # auditd cursor position
├── fluent-bit-journalctl.db  # journalctl cursor position
├── fluent-bit-syslog.db    # syslog cursor position
└── fluent-bit-offload/     # Offline buffering
```

## Troubleshooting

### Logs not appearing

1. **Check Fluent Bit is running:**
   ```bash
   python fluent_bit_log_collector.py --status --device-id kali-vm-01
   ```

2. **Check API connectivity:**
   ```bash
   curl http://192.168.29.60:8000/api/health
   ```

3. **Check log file permissions:**
   ```bash
   ls -la /var/log/audit/audit.log
   ls -la /var/log/auth.log
   ```

4. **Check Fluent Bit logs:**
   ```bash
   tail -f .fluent-bit-state/fluent-bit.log
   ```

### High memory usage

- Reduce `Mem_Buf_Limit` in `fluent-bit.conf` (default: 50MB)
- Increase `Flush` interval (default: 1 second)
- Check for large log files with `du -sh /var/log/`

### Logs are duplicated

- Fluent Bit uses cursor tracking in `/tmp/` to prevent duplicates
- If cursors are deleted, simply restart the collector
- Old duplicates in API can be cleaned with the status endpoint

## Comparison: Unified SOC Collector vs Fluent Bit

| Feature | Unified SOC | Fluent Bit |
|---------|------------|-----------|
| Language | Python | C (daemon) |
| Memory | ~50MB | ~15MB |
| Collection | ~30 sec interval | Real-time (1 sec flush) |
| Sources | Limited (journalctl, bash, /proc) | Comprehensive (auditd, syslog, systemd) |
| Parsing | Simple regex | Advanced with plugins |
| Offline buffering | Manual | Automatic |
| State persistence | Custom implementation | Built-in cursor tracking |
| Production-ready | MVP | Enterprise |
| Maintenance | Custom code | Community-supported |

## Migration Path

**If you want to keep the unified collector temporarily:**

1. ✅ Backups created:
   - `unified_soc_collector.py.backup`
   - `enhanced_soc_collector.py.backup`
   - `log_collector_agent.py.backup`

2. Run Fluent Bit side-by-side (different devices):
   ```bash
   # Terminal 1: Old collector for device A
   python unified_soc_collector.py --device-id device-a ...
   
   # Terminal 2: New Fluent Bit for device B
   python fluent_bit_log_collector.py --device-id kali-vm-01 ...
   ```

3. Validate results match
4. Gradually migrate to Fluent Bit only

## Production Deployment

### systemd Service (Linux)

Create `/etc/systemd/system/insight-collector.service`:

```ini
[Unit]
Description=InSight Fluent Bit Log Collector
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=insight
WorkingDirectory=/opt/insight/scripts
ExecStart=/usr/bin/python3 fluent_bit_log_collector.py \
  --device-id kali-vm-01 \
  --host 192.168.29.60 \
  --port 8000
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
```

Enable and start:
```bash
sudo systemctl daemon-reload
sudo systemctl enable insight-collector
sudo systemctl start insight-collector
sudo systemctl status insight-collector
```

## Additional Resources

- **Fluent Bit Docs**: https://docs.fluentbit.io/
- **Fluent Bit Configuration**: https://docs.fluentbit.io/manual/administration/configuring-fluent-bit
- **auditd Log Format**: https://access.redhat.com/documentation/en-us/red_hat_enterprise_linux/6/html/security_guide/sec-Understanding_Audit_Log_Files
- **InSight API**: See `/api/logs/ingest` endpoint documentation
